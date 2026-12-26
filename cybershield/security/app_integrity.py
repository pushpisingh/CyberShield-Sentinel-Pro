"""Authenticated release manifest builder & startup/runtime application integrity verifier."""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path
from typing import Any, Iterable, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.security.crypto import canonical_json, compute_file_sha256, sign_payload, verify_signature


def create_signed_manifest(
    root_dir: Path,
    relative_files: Iterable[str],
    signing_private_pem: bytes,
    *,
    version: str = "1.4.0-SECURITY-RC1",
    publisher: str = "Centorion Consultancies",
    build_id: str = "dev-local",
    trust_tier: str = "development",
) -> dict[str, Any]:
    """Generate an Ed25519-signed release manifest over immutable application files."""
    entries: dict[str, dict[str, Any]] = {}
    for rel in sorted(relative_files):
        fp = (root_dir / rel).resolve()
        fp.relative_to(root_dir.resolve())  # containment guard
        if not fp.is_file():
            continue
        entries[rel.replace("\\", "/")] = {
            "size": fp.stat().st_size,
            "sha256": compute_file_sha256(fp),
        }
    manifest = {
        "product": "CyberShield Sentinel Pro",
        "version": version,
        "build_id": build_id,
        "trust_tier": trust_tier,
        "platform": platform.system(),
        "publisher": publisher,
        "released_at": utc_now_iso(),
        "files": entries,
    }
    signature = sign_payload(signing_private_pem, canonical_json(manifest))
    return {"manifest": manifest, "signature": signature}


def verify_application_integrity(
    root_dir: Path,
    signed_envelope: dict[str, Any],
    trusted_public_key_pem: bytes,
) -> dict[str, Any]:
    """Verify manifest signature, sizes, and SHA-256 digests without deleting modified files."""
    manifest = signed_envelope.get("manifest")
    sig = signed_envelope.get("signature")
    if not isinstance(manifest, dict) or not isinstance(sig, str):
        return {"status": "VERIFICATION_FAILED", "reason": "Malformed release manifest envelope", "modified": [], "missing": [], "checked_files": 0}

    if not verify_signature(trusted_public_key_pem, canonical_json(manifest), sig):
        return {"status": "VERIFICATION_FAILED", "reason": "Invalid publisher manifest signature", "modified": [], "missing": [], "checked_files": 0}

    modified: list[str] = []
    missing: list[str] = []
    checked = 0
    for rel, meta in (manifest.get("files") or {}).items():
        try:
            fp = (root_dir / rel).resolve()
            fp.relative_to(root_dir.resolve())
        except ValueError:
            modified.append(rel)
            continue
        if not fp.is_file():
            missing.append(rel)
            continue
        checked += 1
        if fp.stat().st_size != meta.get("size") or compute_file_sha256(fp).lower() != str(meta.get("sha256", "")).lower():
            modified.append(rel)

    ok = not modified and not missing
    trust_tier = str(manifest.get("trust_tier", "development"))
    status = "VERIFIED" if ok and trust_tier == "production" else ("DEVELOPMENT_MANIFEST_VERIFIED" if ok else "VERIFICATION_FAILED")
    return {
        "status": status,
        "trust_tier": trust_tier,
        "publisher_authenticated": trust_tier == "production" and ok,
        "checked_files": checked,
        "modified": modified,
        "missing": missing,
        "publisher": manifest.get("publisher"),
        "version": manifest.get("version"),
        "build_id": manifest.get("build_id"),
        "checked_at": utc_now_iso(),
        "limitation": "Local self-verification cannot detect a fully compromised operating system administrator controlling both files and trust anchor.",
    }


def runtime_install_root() -> Path:
    """Resolve installation root for either frozen PyInstaller binary or source checkout."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def verify_runtime_manifest(base_dir: Optional[Path] = None) -> dict[str, Any]:
    """Check `release_manifest.json` + `release_manifest.pub.pem` without deleting any files."""
    root = base_dir or runtime_install_root()
    manifest_path = root / "release_manifest.json"
    anchor_path = root / "release_manifest.pub.pem"
    if not manifest_path.exists() or not anchor_path.exists():
        return {
            "status": "NOT_CONFIGURED",
            "trust_tier": "none",
            "publisher_authenticated": False,
            "checked_files": 0,
            "modified": [],
            "missing": [],
            "root": str(root),
            "checked_at": utc_now_iso(),
            "reason": "No release_manifest.json / public trust anchor found in installation directory.",
        }
    try:
        envelope = json.loads(manifest_path.read_text(encoding="utf-8"))
        pub_pem = anchor_path.read_bytes()
    except (OSError, ValueError) as exc:
        return {
            "status": "VERIFICATION_FAILED",
            "trust_tier": "unknown",
            "publisher_authenticated": False,
            "checked_files": 0,
            "modified": [],
            "missing": [],
            "root": str(root),
            "checked_at": utc_now_iso(),
            "reason": f"Failed to read manifest or trust anchor: {exc}",
        }
    result = verify_application_integrity(root, envelope, pub_pem)
    result["root"] = str(root)
    return result
