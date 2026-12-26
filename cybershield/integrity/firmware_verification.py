"""Firmware evidence registry and honest multi-layer verification engine (Section 09)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any, Optional

from cybershield.core.constants import FirmwareStatus
from cybershield.core.time_utils import parse_iso, utc_now, utc_now_iso
from cybershield.database.connection import Database
from cybershield.models.schemas import FirmwareVerificationResult
from cybershield.security.crypto import compute_file_sha256, verify_signature


class FirmwareVerificationEngine:
    """Separates reference authenticity, installed version, installed measurement, attestation, and config integrity."""

    def __init__(self, db: Database, stale_days: int = 90) -> None:
        self.db = db
        self.stale_days = stale_days

    def register_reference_file(
        self,
        file_path: Path,
        *,
        manufacturer: Optional[str] = None,
        model: Optional[str] = None,
        hardware_revision: Optional[str] = None,
        version: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        signature_b64: Optional[str] = None,
        vendor_public_key_pem: Optional[bytes] = None,
        imported_by: str = "local-admin",
        notes: str = "",
    ) -> dict[str, Any]:
        """Compute local SHA-256 and optionally verify vendor Ed25519 signature of an offline firmware package."""
        digest = compute_file_sha256(file_path)
        sig_status = "unavailable"
        if expected_sha256 and expected_sha256.strip().lower() != digest.lower():
            sig_status = "checksum_mismatch"
        elif signature_b64 and vendor_public_key_pem:
            sig_status = "valid" if verify_signature(vendor_public_key_pem, digest, signature_b64) else "invalid"
        elif expected_sha256:
            sig_status = "checksum_match"

        ref_uuid = str(uuid.uuid4())
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO firmware_reference_files
                (ref_uuid, manufacturer, model, hardware_revision, version, filename, file_path,
                 sha256_digest, signature_status, signer_info, imported_by, imported_at, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ref_uuid, manufacturer, model, hardware_revision, version,
                file_path.name, str(file_path), digest, sig_status,
                "Ed25519 vendor key" if vendor_public_key_pem else None,
                imported_by, now, notes,
            ),
        )
        return {
            "ref_uuid": ref_uuid,
            "filename": file_path.name,
            "sha256_digest": digest,
            "signature_status": sig_status,
            "note": "Verifying a downloaded firmware package does NOT prove the same firmware is installed on the device.",
        }

    def evaluate_device(
        self,
        device_name: str,
        *,
        asset_uuid: Optional[str] = None,
        installed_version: Optional[str] = None,
        approved_version: Optional[str] = None,
        observed_measurement: Optional[str] = None,
        approved_measurement: Optional[str] = None,
        reference_sig_status: str = "unavailable",
        secure_boot_state: Optional[str] = None,
        tpm_present: Optional[bool] = None,
        config_integrity: str = "unavailable",
        last_verified_at: Optional[str] = None,
        evidence_source: str = "unavailable",
    ) -> FirmwareVerificationResult:
        """Compute explicit, non-fabricated firmware verification status."""
        now = utc_now_iso()
        ref_status = reference_sig_status
        ver_status = "unavailable"
        meas_status = "unavailable"
        att_status = "unavailable"

        # 1. Version comparison
        if installed_version and approved_version:
            ver_status = "match" if installed_version.strip() == approved_version.strip() else "mismatch"
        elif installed_version:
            ver_status = "observed_no_baseline"

        # 2. Installed measurement comparison (independent cryptographic evidence)
        if observed_measurement and approved_measurement:
            meas_status = "match" if observed_measurement.strip().lower() == approved_measurement.strip().lower() else "mismatch"

        # 3. Hardware-backed attestation
        if tpm_present is True and secure_boot_state == "enabled":
            att_status = "supported_enabled"
        elif tpm_present is True or secure_boot_state in ("enabled", "disabled"):
            att_status = f"partial (TPM={tpm_present}, SecureBoot={secure_boot_state})"

        # 4. Overall status — never conflate version match with cryptographic verification
        details_parts: list[str] = []
        if ref_status == "invalid" or ref_status == "checksum_mismatch":
            overall = FirmwareStatus.SIGNATURE_INVALID.value
            details_parts.append("Reference package signature or checksum failed.")
        elif meas_status == "mismatch":
            overall = FirmwareStatus.MEASUREMENT_MISMATCH.value
            details_parts.append("Installed firmware measurement differs from approved reference.")
        elif ver_status == "mismatch":
            overall = FirmwareStatus.UNEXPECTED_VERSION.value
            details_parts.append(f"Installed version ({installed_version}) != approved ({approved_version}).")
        elif last_verified_at and self._is_stale(last_verified_at):
            overall = FirmwareStatus.EVIDENCE_STALE.value
            details_parts.append(f"Evidence older than {self.stale_days} days.")
        elif meas_status == "match" and ref_status in ("valid", "checksum_match"):
            overall = FirmwareStatus.VERIFIED.value
            details_parts.append("Reference authenticity and installed measurement both match.")
        elif meas_status == "match":
            overall = FirmwareStatus.MEASUREMENT_MATCH.value
            details_parts.append("Installed measurement matches approved value (reference signature unverified).")
        elif ver_status == "match":
            overall = FirmwareStatus.VERSION_MATCH_ONLY.value
            details_parts.append("Version matches baseline, but matching version alone does NOT prove authenticity.")
        else:
            overall = FirmwareStatus.VERIFICATION_UNAVAILABLE.value
            details_parts.append("Insufficient cryptographic measurement or approved baseline evidence.")

        res = FirmwareVerificationResult(
            asset_uuid=asset_uuid,
            device_name=device_name,
            overall_status=overall,
            reference_package_status=ref_status,
            installed_version_status=ver_status,
            installed_measurement_status=meas_status,
            hardware_attestation_status=att_status,
            configuration_integrity_status=config_integrity,
            details=" ".join(details_parts),
            evidence_source=evidence_source,
            verified_at=now,
        )

        self.db.execute(
            """
            INSERT INTO verification_results (
                result_uuid, asset_uuid, device_name, overall_status,
                reference_package_status, installed_version_status, installed_measurement_status,
                hardware_attestation_status, configuration_integrity_status, details,
                evidence_source, verified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()), res.asset_uuid, res.device_name, res.overall_status,
                res.reference_package_status, res.installed_version_status,
                res.installed_measurement_status, res.hardware_attestation_status,
                res.configuration_integrity_status, res.details, res.evidence_source, res.verified_at,
            ),
        )
        return res

    def _is_stale(self, timestamp_iso: str) -> bool:
        dt = parse_iso(timestamp_iso)
        if dt is None:
            return True
        return (utc_now() - dt) > timedelta(days=self.stale_days)

    def sync_firmware_inventory_from_devices(self) -> int:
        """Populate/refresh firmware_inventory from observed BIOS/UEFI, storage, TPM, and routers."""
        rows = self.db.fetch_all(
            "SELECT * FROM hardware_devices WHERE hardware_class IN ('bios_uefi', 'storage', 'tpm', 'network_controller') OR firmware_version IS NOT NULL"
        )
        count = 0
        now = utc_now_iso()
        for r in rows:
            fw_uuid = f"FW:{r['device_uuid']}"
            status = FirmwareStatus.VERIFICATION_UNAVAILABLE.value
            if r["firmware_version"]:
                status = FirmwareStatus.VERIFICATION_UNAVAILABLE.value
            self.db.execute(
                """
                INSERT INTO firmware_inventory
                    (fw_uuid, asset_uuid, device_name, device_class, manufacturer, model,
                     hardware_revision, installed_version, status, evidence_source, last_checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fw_uuid) DO UPDATE SET
                    installed_version = excluded.installed_version,
                    last_checked_at = excluded.last_checked_at
                """,
                (
                    fw_uuid, r["device_uuid"], r["name"], r["hardware_class"],
                    r["manufacturer"], r["model"], r["hardware_revision"],
                    r["firmware_version"], status, r["monitoring_source"], now,
                ),
            )
            count += 1
        return count
