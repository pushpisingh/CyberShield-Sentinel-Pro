"""Cross-platform purpose-separated key management with OS protection levels (A/B/C/D)."""

from __future__ import annotations

import getpass
import json
import os
import platform
import secrets
from pathlib import Path
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso

KEY_PURPOSES: tuple[str, ...] = (
    "endpoint_auth",
    "admin_auth",
    "checkpoint_signing",
    "backup_protection",
    "db_encryption",
    "policy_verify",
    "update_verify",
)

LEVEL_A = "LEVEL_A_HARDWARE_BACKED"
LEVEL_B = "LEVEL_B_OS_PROTECTED"
LEVEL_C = "LEVEL_C_PORTABLE_PROTECTED"
LEVEL_D = "LEVEL_D_UNAVAILABLE"


class KeyUnavailableError(RuntimeError):
    """Raised when an existing protected key cannot be safely loaded (never silently regenerated)."""

    def __init__(self, purpose: str, reason: str, detail: str = "") -> None:
        self.purpose = purpose
        self.reason = reason
        self.detail = detail
        msg = f"Key '{purpose}' unavailable ({reason})" + (f": {detail}" if detail else "")
        super().__init__(msg)


def _dpapi_available() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        import win32crypt  # type: ignore  # noqa: F401
        return True
    except ImportError:
        return False


def _dpapi_protect(data: bytes, description: str = "CyberShield Key") -> bytes:
    import win32crypt  # type: ignore
    return win32crypt.CryptProtectData(data, description, None, None, None, 0)


def _dpapi_unprotect(blob: bytes) -> bytes:
    import win32crypt  # type: ignore
    _desc, raw = win32crypt.CryptUnprotectData(blob, None, None, None, 0)
    return raw


def current_os_identity() -> str:
    """Return the current OS user/service account owning DPAPI-protected keys."""
    domain = os.environ.get("USERDOMAIN", "")
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
    return f"{domain}\\{user}" if domain else user


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


class KeyManager:
    """Manages purpose-separated keys with atomic persistence, version archival, and anti-downgrade."""

    def __init__(self, keys_dir: Path, *, portable_mode: bool = False) -> None:
        self.keys_dir = keys_dir
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.portable_mode = portable_mode
        self.meta_path = self.keys_dir / "key_registry.json"

    def active_protection_level(self) -> str:
        if self.portable_mode:
            return LEVEL_C
        if _dpapi_available():
            return LEVEL_B
        if platform.system() == "Linux":
            return LEVEL_B
        return LEVEL_D

    def _load_meta(self) -> dict[str, Any]:
        if self.meta_path.exists():
            try:
                return json.loads(self.meta_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                return {}
        return {}

    def _save_meta(self, meta: dict[str, Any]) -> None:
        _atomic_write_bytes(self.meta_path, json.dumps(meta, indent=2, sort_keys=True).encode("utf-8"))

    def _unprotect_blob(self, purpose: str, raw: bytes, stored_level: str) -> bytes:
        if not raw:
            raise KeyUnavailableError(purpose, "corrupted_key", "Key file is empty.")
        if stored_level == LEVEL_B and _dpapi_available():
            try:
                return _dpapi_unprotect(raw)
            except Exception as exc:
                raise KeyUnavailableError(purpose, "dpapi_unprotect_failed", str(exc)) from exc
        if stored_level == LEVEL_B and not _dpapi_available() and platform.system() == "Windows":
            raise KeyUnavailableError(purpose, "unsupported_provider", "DPAPI unavailable for Windows-protected key.")
        return raw

    def _protect_blob(self, purpose: str, raw: bytes, level: str, label: str = "") -> bytes:
        if level == LEVEL_B and _dpapi_available():
            return _dpapi_protect(raw, description=label or f"CyberShield:{purpose}")
        return raw

    def get_or_create_key(
        self,
        purpose: str,
        *,
        key_bytes: int = 32,
        allow_downgrade: bool = False,
    ) -> tuple[bytes, str]:
        """Return (key_material, protection_level). Never silently regenerates a missing existing key."""
        if purpose not in KEY_PURPOSES:
            raise ValueError(f"Unsupported key purpose: {purpose}")
        level = self.active_protection_level()
        meta = self._load_meta()
        existing_meta = meta.get(purpose)

        # Anti-silent-downgrade check
        if existing_meta and existing_meta.get("level") == LEVEL_A and level != LEVEL_A and not allow_downgrade:
            raise RuntimeError(f"Refusing silent downgrade of hardware-backed key '{purpose}' to {level}.")

        key_file = self.keys_dir / f"{purpose}.key.bin"
        if key_file.exists():
            try:
                raw = key_file.read_bytes()
            except PermissionError as exc:
                raise KeyUnavailableError(purpose, "permission_denied", str(exc)) from exc
            except OSError as exc:
                raise KeyUnavailableError(purpose, "corrupted_key", str(exc)) from exc
            stored_level = (existing_meta or {}).get("level", level)
            return self._unprotect_blob(purpose, raw, stored_level), stored_level

        # Existing metadata without key file = missing key! Never silently overwrite history.
        if existing_meta:
            raise KeyUnavailableError(
                purpose,
                "missing_existing_key",
                f"Registry records v{existing_meta.get('version', 1)} created {existing_meta.get('created_at')}, but key file is missing.",
            )

        new_key = secrets.token_bytes(key_bytes)
        stored = self._protect_blob(purpose, new_key, level, f"CyberShield:{purpose}:v1")
        try:
            _atomic_write_bytes(key_file, stored)
        except PermissionError as exc:
            raise KeyUnavailableError(purpose, "permission_denied", str(exc)) from exc
        now = utc_now_iso()
        meta[purpose] = {
            "level": level,
            "created_at": now,
            "version": 1,
            "rotated_at": None,
            "owner_identity": current_os_identity(),
            "archived_versions": [],
        }
        self._save_meta(meta)
        return new_key, level

    def rotate_key(self, purpose: str, *, key_bytes: int = 32) -> dict[str, Any]:
        """Rotate a key while archiving the previous version so historical evidence stays verifiable."""
        if purpose not in KEY_PURPOSES:
            raise ValueError(f"Unsupported key purpose: {purpose}")
        meta = self._load_meta()
        entry = meta.get(purpose) or {}
        prev_v = int(entry.get("version", 0))
        level = self.active_protection_level()
        key_file = self.keys_dir / f"{purpose}.key.bin"
        archived = list(entry.get("archived_versions") or [])

        # Preserve previous key material for historical verification
        if key_file.exists() and prev_v > 0:
            archive_path = self.keys_dir / f"{purpose}.v{prev_v}.key.bin"
            _atomic_write_bytes(archive_path, key_file.read_bytes())
            archived.append({"version": prev_v, "level": entry.get("level", level), "archived_at": utc_now_iso()})

        new_v = prev_v + 1
        new_key = secrets.token_bytes(key_bytes)
        stored = self._protect_blob(purpose, new_key, level, f"CyberShield:{purpose}:v{new_v}")
        _atomic_write_bytes(key_file, stored)

        now = utc_now_iso()
        meta[purpose] = {
            "level": level,
            "created_at": entry.get("created_at", now),
            "version": new_v,
            "rotated_at": now,
            "owner_identity": current_os_identity(),
            "archived_versions": archived,
        }
        self._save_meta(meta)
        return {"purpose": purpose, "version": new_v, "level": level, "rotated_at": now, "archived_count": len(archived)}

    def load_key_version(self, purpose: str, version: int) -> tuple[bytes, str]:
        """Load an archived or active key version for verifying historical signatures/evidence."""
        meta = self._load_meta()
        entry = meta.get(purpose)
        if not entry:
            raise KeyUnavailableError(purpose, "missing_existing_key", "Purpose not registered.")
        if int(entry.get("version", 1)) == version:
            key_file = self.keys_dir / f"{purpose}.key.bin"
            stored_level = entry.get("level", self.active_protection_level())
        else:
            arch = next((a for a in entry.get("archived_versions", []) if int(a["version"]) == version), None)
            if not arch:
                raise KeyUnavailableError(purpose, "missing_existing_key", f"Archived version v{version} not found.")
            key_file = self.keys_dir / f"{purpose}.v{version}.key.bin"
            stored_level = arch.get("level", self.active_protection_level())
        if not key_file.exists():
            raise KeyUnavailableError(purpose, "missing_existing_key", f"File {key_file.name} missing.")
        return self._unprotect_blob(purpose, key_file.read_bytes(), stored_level), stored_level

    def inspect_all_keys(self) -> list[dict[str, Any]]:
        """Return honest per-purpose key inventory without exposing key material."""
        meta = self._load_meta()
        rows: list[dict[str, Any]] = []
        for purpose in KEY_PURPOSES:
            entry = meta.get(purpose)
            key_file = self.keys_dir / f"{purpose}.key.bin"
            if not entry:
                rows.append({
                    "purpose": purpose, "status": "NOT_INITIALIZED", "level": self.active_protection_level(),
                    "version": 0, "owner_identity": current_os_identity(), "archived_versions": 0, "rotated_at": None,
                })
                continue
            status = "ACTIVE" if key_file.exists() else "MISSING_KEY_FILE"
            rows.append({
                "purpose": purpose,
                "status": status,
                "level": entry.get("level", LEVEL_D),
                "version": int(entry.get("version", 1)),
                "owner_identity": entry.get("owner_identity", current_os_identity()),
                "archived_versions": len(entry.get("archived_versions") or []),
                "rotated_at": entry.get("rotated_at"),
            })
        return rows

    def status_summary(self) -> dict[str, Any]:
        return {
            "active_level": self.active_protection_level(),
            "dpapi_available": _dpapi_available(),
            "portable_mode": self.portable_mode,
            "owner_identity": current_os_identity(),
            "registered_purposes": list(self._load_meta().keys()),
        }
