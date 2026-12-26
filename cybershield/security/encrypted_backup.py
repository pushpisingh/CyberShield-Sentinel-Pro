"""Authenticated AES-256-GCM encrypted backup & verified restore using `cryptography`."""

from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
import uuid
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.backup import backup_database, restore_database
from cybershield.database.connection import Database

_MAGIC = b"CSBAK1"
_SALT_LEN = 16
_NONCE_LEN = 12
_PBKDF2_ITERS = 210_000


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _PBKDF2_ITERS, dklen=32)


def create_encrypted_backup(
    source_db: Path,
    out_dir: Path,
    passphrase: str,
    *,
    audit_db: Optional[Database] = None,
    created_by: str = "local-admin",
) -> tuple[Path, str]:
    """Create a consistent SQLite backup then encrypt it with AES-256-GCM (random salt + nonce)."""
    if not passphrase or len(passphrase) < 8:
        raise ValueError("Backup passphrase must be at least 8 characters.")
    plain_path, _digest = backup_database(source_db, out_dir)
    try:
        plaintext = plain_path.read_bytes()
        salt = secrets.token_bytes(_SALT_LEN)
        nonce = secrets.token_bytes(_NONCE_LEN)
        key = _derive_key(passphrase, salt)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, _MAGIC)
        enc_path = plain_path.with_suffix(".db.enc")
        enc_path.write_bytes(_MAGIC + salt + nonce + ciphertext)
        try:
            os.chmod(enc_path, 0o600)
        except OSError:
            pass
        sha = hashlib.sha256(enc_path.read_bytes()).hexdigest()
        if audit_db is not None:
            record_backup_history(audit_db, enc_path, encrypted=True, sha256=sha, created_by=created_by)
        return enc_path, sha
    finally:
        # Remove temporary plaintext backup after encryption succeeds
        if plain_path.exists():
            plain_path.unlink()
        side = plain_path.parent / f"{plain_path.name}.sha256"
        if side.exists():
            side.unlink()


def restore_encrypted_backup(enc_path: Path, target_db: Path, passphrase: str) -> None:
    """Authenticate and decrypt AES-256-GCM backup, verify SQLite integrity, then restore."""
    raw = enc_path.read_bytes()
    header_len = len(_MAGIC) + _SALT_LEN + _NONCE_LEN
    if len(raw) <= header_len or not raw.startswith(_MAGIC):
        raise ValueError("Invalid encrypted backup format.")
    salt = raw[len(_MAGIC) : len(_MAGIC) + _SALT_LEN]
    nonce = raw[len(_MAGIC) + _SALT_LEN : header_len]
    ciphertext = raw[header_len:]
    key = _derive_key(passphrase, salt)
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, _MAGIC)
    tmp_plain = enc_path.with_suffix(".restore.tmp.db")
    try:
        tmp_plain.write_bytes(plaintext)
        restore_database(tmp_plain, target_db, verify_checksum=False)
    finally:
        if tmp_plain.exists():
            tmp_plain.unlink()


def verify_encrypted_backup(
    enc_path: Path,
    passphrase: str,
    *,
    hmac_key: Optional[bytes] = None,
    audit_db: Optional[Database] = None,
) -> dict[str, Any]:
    """Isolated restore verification: decrypts to temp dir, verifies schema, integrity, & HMAC chain."""
    with tempfile.TemporaryDirectory(prefix="cybershield_verify_") as tmp_dir:
        target = Path(tmp_dir) / "verify.db"
        restore_encrypted_backup(enc_path, target, passphrase)
        check_db = Database(target, hmac_key=hmac_key)
        try:
            ok, msg = check_db.integrity_check()
            ev_count = int(check_db.fetch_scalar("SELECT COUNT(*) FROM security_events"))
            hw_count = int(check_db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices"))
            base_count = int(check_db.fetch_scalar("SELECT COUNT(*) FROM trusted_baselines"))
            ev_ok, _ev_n, ev_err = check_db.verify_event_chain() if hmac_key else (None, 0, "HMAC key not supplied")
        finally:
            check_db.close()

    verified_at = utc_now_iso()
    if audit_db is not None and ok:
        audit_db.execute(
            "UPDATE backup_history SET verified_restore_at = ?, verification_status = 'verified' WHERE backup_path = ?",
            (verified_at, str(enc_path)),
        )
    return {
        "ok": bool(ok),
        "integrity_message": msg,
        "events": ev_count,
        "devices": hw_count,
        "baselines": base_count,
        "event_chain_ok": ev_ok,
        "event_chain_note": ev_err or "verified",
        "verified_at": verified_at,
    }


def record_backup_history(
    db: Database,
    backup_path: Path,
    *,
    encrypted: bool,
    sha256: str,
    created_by: str,
) -> str:
    bid = str(uuid.uuid4())
    size = backup_path.stat().st_size if backup_path.exists() else 0
    db.execute(
        """
        INSERT INTO backup_history
            (backup_uuid, backup_path, encrypted, sha256, size_bytes, verification_status, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, 'unverified', ?, ?)
        """,
        (bid, str(backup_path), 1 if encrypted else 0, sha256, size, created_by, utc_now_iso()),
    )
    return bid


def list_backup_history(db: Database, limit: int = 50) -> list[dict[str, Any]]:
    rows = db.fetch_all(
        "SELECT backup_uuid, backup_path, encrypted, sha256, size_bytes, verified_restore_at, verification_status, created_by, created_at FROM backup_history ORDER BY created_at DESC LIMIT ?",
        (limit,),
    )
    return [dict(r) for r in rows]


def recovery_readiness_status(db: Database) -> dict[str, Any]:
    """Never reports recovery ready until a representative restore has succeeded."""
    row = db.fetch_one(
        "SELECT backup_path, verified_restore_at, encrypted FROM backup_history WHERE verification_status = 'verified' ORDER BY verified_restore_at DESC LIMIT 1"
    )
    if not row:
        return {"ready": False, "status": "NOT_VERIFIED", "detail": "No verified restore test completed yet."}
    return {
        "ready": True,
        "status": "RECOVERY_READY",
        "detail": f"Verified restore at {row['verified_restore_at']} ({'AES-256-GCM' if row['encrypted'] else 'plaintext'})",
        "backup_path": row["backup_path"],
    }
