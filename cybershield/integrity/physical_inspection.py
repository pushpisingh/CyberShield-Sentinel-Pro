"""Physical inspection record workflow with tamper-evident seal & photo SHA-256 tracking."""

from __future__ import annotations

import json
import shutil
import uuid
from pathlib import Path
from typing import Optional

from cybershield.core.constants import InspectionStatus
from cybershield.core.time_utils import utc_now_iso
from cybershield.database.connection import Database
from cybershield.security.audit import AuditLogger
from cybershield.security.crypto import compute_file_sha256

ALLOWED_ATTACHMENT_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".pdf", ".txt", ".json"}
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024  # 10 MB


class PhysicalInspectionManager:
    def __init__(self, db: Database, audit: Optional[AuditLogger] = None) -> None:
        self.db = db
        self.audit = audit

    def create_inspection(
        self,
        asset_tag: str,
        *,
        asset_uuid: Optional[str] = None,
        installation_location: str = "",
        seal_number: str = "",
        inspector_name: str = "",
        status: str = InspectionStatus.PENDING.value,
        approved_components: Optional[list[str]] = None,
        original_photo_path: Optional[str] = None,
        reference_photo_path: Optional[str] = None,
        notes: str = "",
    ) -> str:
        insp_uuid = str(uuid.uuid4())
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO physical_inspections (
                inspection_uuid, asset_uuid, asset_tag, installation_location, seal_number,
                original_photo_path, reference_photo_path, approved_components_json,
                inspection_date, inspector_name, status, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                insp_uuid, asset_uuid, asset_tag, installation_location, seal_number,
                original_photo_path, reference_photo_path,
                json.dumps(approved_components or []),
                now, inspector_name, status, notes,
            ),
        )
        if self.audit:
            self.audit.record(
                inspector_name or "local-admin",
                "inspection_created",
                "physical_inspection",
                insp_uuid,
                {"asset_tag": asset_tag, "seal_number": seal_number, "status": status},
            )
        return insp_uuid

    def attach_evidence(
        self,
        inspection_uuid: str,
        file_path: Path,
        description: str,
        actor: str = "local-admin",
        storage_dir: Optional[Path] = None,
    ) -> str:
        """Validate attachment type & size, optionally copy to protected storage, and record SHA-256."""
        if not file_path.exists() or not file_path.is_file():
            raise FileNotFoundError(f"Attachment not found: {file_path}")
        ext = file_path.suffix.lower()
        if ext not in ALLOWED_ATTACHMENT_EXTS:
            raise ValueError(f"Disallowed attachment type '{ext}'. Permitted: {sorted(ALLOWED_ATTACHMENT_EXTS)}")
        size = file_path.stat().st_size
        if size > MAX_ATTACHMENT_BYTES:
            raise ValueError(f"Attachment exceeds maximum allowed size ({MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB).")

        digest = compute_file_sha256(file_path)
        ev_uuid = str(uuid.uuid4())
        stored_path = file_path
        if storage_dir is not None:
            storage_dir.mkdir(parents=True, exist_ok=True)
            stored_path = storage_dir / f"{ev_uuid}{ext}"
            shutil.copy2(file_path, stored_path)

        self.db.execute(
            """
            INSERT INTO inspection_evidence
                (evidence_uuid, inspection_uuid, file_path, sha256_digest, description, attached_by, attached_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ev_uuid, inspection_uuid, str(stored_path), digest, description, actor, utc_now_iso()),
        )
        if self.audit:
            self.audit.record(actor, "inspection_evidence_attached", "inspection_evidence", ev_uuid, {"sha256": digest, "size": size})
        return ev_uuid

    def update_status(self, inspection_uuid: str, status: str, notes: str, actor: str = "local-admin") -> None:
        self.db.execute(
            "UPDATE physical_inspections SET status = ?, notes = ? WHERE inspection_uuid = ?",
            (status, notes, inspection_uuid),
        )
        if self.audit:
            self.audit.record(actor, "inspection_updated", "physical_inspection", inspection_uuid, {"status": status})

    def list_inspections(self) -> list[dict]:
        return [dict(r) for r in self.db.fetch_all("SELECT * FROM physical_inspections ORDER BY inspection_date DESC")]
