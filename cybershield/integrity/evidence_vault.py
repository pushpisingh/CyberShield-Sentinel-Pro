"""Offline Evidence Vault with integrity verification, access logging, and safe export."""

from __future__ import annotations

import json
import os
import shutil
import uuid
from pathlib import Path
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import compute_file_sha256

ALLOWED_VAULT_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".pdf", ".txt", ".json", ".xml", ".csv", ".cfg", ".conf"}
MAX_VAULT_FILE_BYTES = 20 * 1024 * 1024  # 20 MB


class EvidenceVault:
    """Protected local evidence store maintaining digests, provenance, and access history."""

    def __init__(self, db: Database, vault_dir: Path, audit: Optional[AuditLogger] = None) -> None:
        self.db = db
        self.vault_dir = vault_dir
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.audit = audit
        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence_vault_items (
                evidence_uuid TEXT PRIMARY KEY,
                asset_uuid TEXT,
                case_uuid TEXT,
                evidence_type TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                file_ext TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                sha256_digest TEXT NOT NULL,
                imported_by TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                description TEXT,
                access_log_json TEXT DEFAULT '[]'
            );
            """
        )

    def store_file(
        self,
        source_path: Path,
        *,
        evidence_type: str = "photograph",
        asset_uuid: Optional[str] = None,
        case_uuid: Optional[str] = None,
        description: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        if not source_path.exists() or not source_path.is_file():
            raise FileNotFoundError(f"Evidence file not found: {source_path}")
        ext = source_path.suffix.lower()
        if ext not in ALLOWED_VAULT_EXTS:
            raise ValueError(f"Unsupported evidence extension '{ext}'. Never executes imported files.")
        size = source_path.stat().st_size
        if size > MAX_VAULT_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_VAULT_FILE_BYTES // (1024 * 1024)} MB vault limit.")

        ev_uuid = str(uuid.uuid4())
        digest = compute_file_sha256(source_path)
        dest = self.vault_dir / f"{ev_uuid}{ext}"
        shutil.copy2(source_path, dest)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass

        now = utc_now_iso()
        access_log = [{"actor": actor, "action": "imported", "timestamp": now}]
        self.db.execute(
            """
            INSERT INTO evidence_vault_items (
                evidence_uuid, asset_uuid, case_uuid, evidence_type, original_filename,
                stored_path, file_ext, file_size_bytes, sha256_digest, imported_by,
                imported_at, description, access_log_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ev_uuid, asset_uuid, case_uuid, evidence_type, source_path.name,
                str(dest), ext, size, digest, actor, now, description, json.dumps(access_log),
            ),
        )
        if self.audit:
            self.audit.record(actor, "evidence_stored", "evidence_vault", ev_uuid, {"sha256": digest, "type": evidence_type, "size": size})
        return {"evidence_uuid": ev_uuid, "stored_path": str(dest), "sha256_digest": digest, "file_size_bytes": size}

    def verify_integrity(self, evidence_uuid: str, actor: str = "local-admin") -> tuple[bool, str]:
        row = self.db.fetch_one("SELECT * FROM evidence_vault_items WHERE evidence_uuid = ?", (evidence_uuid,))
        if not row:
            return False, "Evidence item not found"
        stored = Path(row["stored_path"])
        if not stored.exists():
            return False, "Stored evidence file is missing from vault"
        actual = compute_file_sha256(stored)
        ok = actual.lower() == str(row["sha256_digest"]).lower()
        log = json.loads(row["access_log_json"] or "[]")
        log.append({"actor": actor, "action": "verify_ok" if ok else "verify_failed", "timestamp": utc_now_iso()})
        self.db.execute("UPDATE evidence_vault_items SET access_log_json = ? WHERE evidence_uuid = ?", (json.dumps(log), evidence_uuid))
        return ok, ("SHA-256 integrity verified" if ok else f"Digest mismatch (expected {row['sha256_digest'][:16]}..., got {actual[:16]}...)")

    def list_items(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.fetch_all("SELECT * FROM evidence_vault_items ORDER BY imported_at DESC")]
