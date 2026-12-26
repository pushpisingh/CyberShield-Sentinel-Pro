"""Offline signed update package verifier (Ed25519 manifest, downgrade & path-traversal protection)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from cybershield.security.crypto import canonical_json, compute_sha256, verify_signature

VALID_UPDATE_CATEGORIES = (
    "application_update",
    "security_policy_update",
    "manufacturer_reference_update",
    "vendor_database_update",
    "router_adapter_update",
    "firmware_manifest_update",
)


def _ver_tuple(v: str) -> tuple[int, ...]:
    parts: list[int] = []
    for p in v.strip().split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def verify_offline_update_package(
    package_zip: Path,
    trusted_public_key_pem: bytes,
    current_version: str = "1.3.0",
) -> dict[str, Any]:
    """Validate an offline signed `.zip` update package WITHOUT extracting or executing it."""
    if not package_zip.exists():
        raise FileNotFoundError(f"Update package not found: {package_zip}")
    with zipfile.ZipFile(package_zip, "r") as zf:
        names = zf.namelist()
        # Reject any path traversal entries immediately
        for name in names:
            if name.startswith("/") or ".." in Path(name).parts or ":" in name:
                raise ValueError(f"Unsafe path inside update archive rejected: {name}")
        if "manifest.json" not in names or "manifest.sig" not in names:
            raise ValueError("Missing required manifest.json or manifest.sig in offline update package.")

        manifest_bytes = zf.read("manifest.json")
        sig_b64 = zf.read("manifest.sig").decode("ascii").strip()
        manifest = json.loads(manifest_bytes.decode("utf-8"))

        if not verify_signature(trusted_public_key_pem, canonical_json(manifest), sig_b64):
            raise ValueError("Invalid publisher signature on update manifest — package rejected.")

        category = manifest.get("category")
        if category not in VALID_UPDATE_CATEGORIES:
            raise ValueError(f"Unsupported update category: {category}")

        new_ver = str(manifest.get("version") or "0.0.0")
        if _ver_tuple(new_ver) < _ver_tuple(current_version):
            raise ValueError(f"Downgrade rejected ({new_ver} < current {current_version}).")

        # Verify every declared payload file checksum
        for rel_path, expected_hash in (manifest.get("files") or {}).items():
            if rel_path not in names:
                raise ValueError(f"Manifest declares missing file: {rel_path}")
            actual = compute_sha256(zf.read(rel_path))
            if actual.lower() != str(expected_hash).lower():
                raise ValueError(f"SHA-256 mismatch for payload file: {rel_path}")

    return {
        "valid": True,
        "category": category,
        "publisher": manifest.get("publisher"),
        "version": new_ver,
        "file_count": len(manifest.get("files") or {}),
    }
