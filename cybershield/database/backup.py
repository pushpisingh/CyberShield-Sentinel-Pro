"""Safe online SQLite backup and verified restore."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path
from typing import Tuple

from cybershield.core.time_utils import utc_now
from cybershield.security.crypto import compute_file_sha256


def backup_database(source_db: Path, backups_dir: Path) -> Tuple[Path, str]:
    """Perform a consistent SQLite backup using the SQLite backup API and return (path, sha256)."""
    backups_dir.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    dest = backups_dir / f"cybershield_backup_{stamp}.db"
    src_conn = sqlite3.connect(str(source_db), timeout=30.0)
    dst_conn = sqlite3.connect(str(dest))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()
    digest = compute_file_sha256(dest)
    (backups_dir / f"{dest.name}.sha256").write_text(digest, encoding="utf-8")
    return dest, digest


def restore_database(backup_path: Path, target_db: Path, verify_checksum: bool = True) -> None:
    """Verify backup integrity (and optional SHA-256 sidecar) before replacing target DB."""
    if not backup_path.exists():
        raise FileNotFoundError(f"Backup not found: {backup_path}")
    sidecar = backup_path.parent / f"{backup_path.name}.sha256"
    if verify_checksum and sidecar.exists():
        expected = sidecar.read_text(encoding="utf-8").strip().lower()
        actual = compute_file_sha256(backup_path).lower()
        if expected != actual:
            raise ValueError("Backup checksum mismatch — refusing to restore.")

    check_conn = sqlite3.connect(str(backup_path))
    try:
        res = check_conn.execute("PRAGMA integrity_check;").fetchone()
        if not res or str(res[0]).lower() != "ok":
            raise ValueError(f"Backup SQLite integrity check failed: {res}")
    finally:
        check_conn.close()

    target_db.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(backup_path, target_db)
    # Remove stale WAL/SHM sidecars if present
    for suffix in ("-wal", "-shm"):
        side = Path(str(target_db) + suffix)
        if side.exists():
            side.unlink()
