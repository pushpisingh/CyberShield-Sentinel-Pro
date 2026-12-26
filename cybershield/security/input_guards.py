"""Strict defensive validation limits for untrusted external inputs (JSON depth, strings, ZIP bombs)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

MAX_STRING_LEN = 2048
MAX_JSON_DEPTH = 16
MAX_ZIP_ENTRIES = 1000
MAX_ZIP_TOTAL_UNCOMPRESSED = 250 * 1024 * 1024  # 250 MB


def sanitize_untrusted_text(value: Any, max_len: int = MAX_STRING_LEN) -> str:
    """Strip unsafe ASCII control characters (preserving tab/newline) and enforce max length."""
    if value is None:
        return ""
    s = str(value)
    cleaned = "".join(ch for ch in s if ch >= " " or ch in ("\t", "\n"))
    return cleaned[:max_len]


def _check_depth(node: Any, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise ValueError(f"JSON nesting depth exceeds security limit ({max_depth}).")
    if isinstance(node, dict):
        for v in node.values():
            _check_depth(v, depth + 1, max_depth)
    elif isinstance(node, list):
        for v in node:
            _check_depth(v, depth + 1, max_depth)


def parse_safe_json(raw_text: str, *, max_bytes: int = 5 * 1024 * 1024, max_depth: int = MAX_JSON_DEPTH) -> Any:
    if len(raw_text.encode("utf-8")) > max_bytes:
        raise ValueError(f"JSON payload exceeds max allowed size ({max_bytes} bytes).")
    data = json.loads(raw_text)
    _check_depth(data, 0, max_depth)
    return data


def validate_safe_zip(zip_path: Path, *, max_entries: int = MAX_ZIP_ENTRIES, max_total_bytes: int = MAX_ZIP_TOTAL_UNCOMPRESSED) -> dict[str, int]:
    """Reject path traversal entries, excessive entry counts, and decompression bombs."""
    total = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ValueError(f"ZIP exceeds maximum entry count ({max_entries}).")
        for info in infos:
            if info.filename.startswith("/") or ".." in Path(info.filename).parts or ":" in info.filename:
                raise ValueError(f"Unsafe ZIP entry path rejected: {info.filename}")
            total += info.file_size
            if total > max_total_bytes:
                raise ValueError("ZIP uncompressed size exceeds security limit (possible decompression bomb).")
    return {"entries": len(infos), "uncompressed_bytes": total}
