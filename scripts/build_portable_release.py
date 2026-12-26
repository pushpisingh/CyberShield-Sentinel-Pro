"""Build actual offline Portable ZIP release + SHA-256 checksums."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path


def build_portable_release(root: Path, version: str = "1.3.0") -> tuple[Path, Path]:
    dist_dir = root / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dist_dir / f"CyberShield-Sentinel-Pro-{version}-Portable.zip"

    include_dirs = ("cybershield", "packaging", "scripts")
    include_files = (
        "main.py", "agent_main.py", "console_main.py", "pyproject.toml",
        "requirements.txt", "requirements-windows.txt", "requirements-linux.txt",
        "README.md", "INSTALLATION.md", "OFFLINE_INSTALLATION_GUIDE.md",
        "USER_MANUAL.md", "SECURITY.md", "KNOWN_LIMITATIONS.md",
    )
    skip_parts = {"__pycache__", ".checkpoints", ".pytest_cache", "dist", "bench_out", ".benchmarks_tmp"}

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in include_files:
            p = root / fname
            if p.exists():
                zf.write(p, f"CyberShield-Sentinel-Pro-{version}-Portable/{fname}")
        for dname in include_dirs:
            base = root / dname
            if not base.exists():
                continue
            for p in base.rglob("*"):
                if not p.is_file():
                    continue
                if any(part in skip_parts for part in p.parts):
                    continue
                if p.suffix in (".pyc", ".pyo", ".db", ".pem", ".key"):
                    continue
                rel = p.relative_to(root)
                zf.write(p, f"CyberShield-Sentinel-Pro-{version}-Portable/{rel.as_posix()}")

    h = hashlib.sha256()
    with zip_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    sha_path = dist_dir / f"{zip_path.name}.sha256"
    sha_path.write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
    return zip_path, sha_path


if __name__ == "__main__":
    zp, sp = build_portable_release(Path(__file__).resolve().parent.parent)
    print(f"PORTABLE_ZIP={zp}")
    print(f"PORTABLE_SHA={sp.read_text(encoding='utf-8').strip()}")
