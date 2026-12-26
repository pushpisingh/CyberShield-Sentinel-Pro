"""Offline IEEE OUI vendor prefix database with manual import support."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from cybershield.core.config import resources_dir
from cybershield.security.validation import validate_mac

_OUI_TXT_RE = re.compile(r"^\s*([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$")


class VendorLookup:
    def __init__(self, db_path: Optional[Path] = None) -> None:
        self._prefixes: dict[str, str] = {}
        default_file = db_path or (resources_dir() / "vendor_database" / "oui_sample.json")
        if default_file.exists():
            try:
                data = json.loads(default_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._prefixes = {k.upper().replace("-", ":"): str(v) for k, v in data.items()}
            except Exception:
                pass

    def lookup(self, mac: Optional[str]) -> Optional[str]:
        norm = validate_mac(mac)
        if not norm:
            return None
        prefix = norm[:8]
        return self._prefixes.get(prefix)

    def import_ieee_oui_txt(self, file_path: Path) -> int:
        """Manually import an offline IEEE oui.txt file."""
        added = 0
        for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _OUI_TXT_RE.match(line)
            if m:
                prefix = m.group(1).replace("-", ":").upper()
                self._prefixes[prefix] = m.group(2).strip()
                added += 1
        return added

    def __len__(self) -> int:
        return len(self._prefixes)
