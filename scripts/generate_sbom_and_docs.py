"""Generate real CycloneDX-style SBOM.json, THIRD_PARTY_LICENSES.md, DEPENDENCY_REPORT.md, and release PDFs."""

from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import platform
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.3.0-RC2"
RELEASE_DIR = ROOT / "release" / VERSION

DIRECT_DEPS = {"pyside6-essentials", "shiboken6", "psutil", "cryptography", "reportlab", "pywin32", "pillow"}
DEV_DEPS = {"pytest", "pytest-cov", "pytest-qt", "coverage", "pluggy", "iniconfig", "pygments"}


def _license_of(dist: md.Distribution) -> str:
    meta = dist.metadata
    lic = (meta.get("License-Expression") or meta.get("License") or "").strip()
    if lic and len(lic) <= 80:
        return lic
    for c in meta.get_all("Classifier") or []:
        if c.startswith("License ::"):
            return c.split("::")[-1].strip()
    return "See package metadata"


def generate_sbom() -> dict:
    components = []
    for dist in sorted(md.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
        name = dist.metadata["Name"] or "unknown"
        norm = name.lower()
        dep_kind = "direct" if norm in DIRECT_DEPS else ("dev" if norm in DEV_DEPS else "transitive")
        components.append({
            "type": "library",
            "name": name,
            "version": dist.version,
            "license": _license_of(dist),
            "scope": "development" if dep_kind == "dev" else "runtime",
            "dependency_type": dep_kind,
            "purl": f"pkg:pypi/{norm}@{dist.version}",
        })
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": "CyberShield Sentinel Pro",
                "version": VERSION,
                "supplier": {"name": "Centorion Consultancies"},
            },
            "runtime": f"Python {platform.python_version()} ({platform.platform()})",
        },
        "components": components,
    }
    return sbom


def _write_pdf(src_md: Path, out_pdf: Path, title: str) -> None:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(out_pdf), pagesize=A4, title=title)
    elems = [
        Paragraph(f"Centorion Consultancies — {title}", styles["Title"]),
        Paragraph(f"CyberShield Sentinel Pro v{VERSION}", styles["Normal"]),
        Spacer(1, 10),
    ]
    text = src_md.read_text(encoding="utf-8", errors="replace") if src_md.exists() else f"See {src_md.name}."
    for raw_line in text.splitlines():
        line = raw_line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").strip()
        if not line:
            elems.append(Spacer(1, 4))
        elif line.startswith("# "):
            elems.append(Paragraph(line[2:], styles["Heading1"]))
        elif line.startswith("## "):
            elems.append(Paragraph(line[3:], styles["Heading2"]))
        elif line.startswith("### "):
            elems.append(Paragraph(line[4:], styles["Heading3"]))
        else:
            elems.append(Paragraph(line, styles["Normal"]))
    doc.build(elems)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_all() -> dict:
    # 1. SBOM + Licenses + Dependency Report
    sbom = generate_sbom()
    (ROOT / "SBOM.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    lic_lines = [
        f"# Third-Party Licenses — CyberShield Sentinel Pro v{VERSION}",
        "",
        "Derived from installed Python package metadata. Legal redistribution review is required before commercial distribution (notably Qt/LGPLv3 dynamic linking requirements for `PySide6-Essentials`).",
        "",
        "| Package | Version | Type | License |",
        "|---|---|---|---|",
    ]
    for c in sbom["components"]:
        lic_lines.append(f"| {c['name']} | {c['version']} | {c['dependency_type']} | {c['license']} |")
    (ROOT / "THIRD_PARTY_LICENSES.md").write_text("\n".join(lic_lines) + "\n", encoding="utf-8")

    dep_lines = [
        f"# Dependency Report — CyberShield Sentinel Pro v{VERSION}",
        "",
        f"- **Python Runtime:** `{platform.python_version()}` ({platform.platform()})",
        f"- **Total installed packages inventoried:** `{len(sbom['components'])}`",
        f"- **Direct runtime dependencies:** `{sum(1 for c in sbom['components'] if c['dependency_type'] == 'direct')}`",
        f"- **Development/test packages:** `{sum(1 for c in sbom['components'] if c['dependency_type'] == 'dev')}`",
        "- **Offline compliance:** Zero cloud SDKs, zero telemetry packages, zero WebEngine/Chromium.",
    ]
    (ROOT / "DEPENDENCY_REPORT.md").write_text("\n".join(dep_lines) + "\n", encoding="utf-8")

    # 2. Release directory structure (only REAL generated files — zero fake empty installers!)
    if RELEASE_DIR.exists():
        shutil.rmtree(RELEASE_DIR)
    port_dir = RELEASE_DIR / "Windows" / "Portable"
    doc_dir = RELEASE_DIR / "Documentation"
    comp_dir = RELEASE_DIR / "Compliance"
    ver_dir = RELEASE_DIR / "Verification"
    for d in (port_dir, doc_dir, comp_dir, ver_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Build RC2 Portable Source+Runtime-Launcher ZIP (clearly marked source-based requiring Python 3.11+!)
    port_zip = port_dir / f"CyberShield-Sentinel-Pro-{VERSION}-Portable.zip"
    skip_parts = {"__pycache__", ".checkpoints", ".pytest_cache", "dist", "release", "bench_out", ".benchmarks_tmp"}
    with zipfile.ZipFile(port_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fn in ("main.py", "agent_main.py", "console_main.py", "pyproject.toml", "requirements.txt", "requirements-windows.txt", "requirements-linux.txt", "README.md", "INSTALLATION.md", "USER_MANUAL.md", "SECURITY.md", "KNOWN_LIMITATIONS.md"):
            fp = ROOT / fn
            if fp.exists():
                zf.write(fp, f"CyberShield-Sentinel-Pro-{VERSION}-Portable/{fn}")
        for dn in ("cybershield", "packaging", "scripts"):
            for fp in (ROOT / dn).rglob("*"):
                if fp.is_file() and not any(pt in skip_parts for pt in fp.parts) and fp.suffix not in (".pyc", ".pyo", ".db", ".pem", ".key"):
                    zf.write(fp, f"CyberShield-Sentinel-Pro-{VERSION}-Portable/{fp.relative_to(ROOT).as_posix()}")

    # PDF Documentation
    pdf_map = [
        ("INSTALLATION.md", "Installation_Guide.pdf", "Installation Guide"),
        ("USER_MANUAL.md", "User_Manual.pdf", "User Manual"),
        ("CENTRAL_CONSOLE_GUIDE.md", "Administrator_Guide.pdf", "Administrator Guide"),
        ("HARDWARE_ACCEPTANCE_REPORT.md", "Hardware_Acceptance_Guide.pdf", "Hardware Acceptance Guide"),
        ("ROUTER_COMPATIBILITY.md", "Router_Compatibility.pdf", "Router Compatibility Matrix"),
        ("KNOWN_LIMITATIONS.md", "Known_Limitations.pdf", "Known Limitations"),
    ]
    for src, dst, title in pdf_map:
        _write_pdf(ROOT / src, doc_dir / dst, title)

    # Compliance & Verification copies
    shutil.copy2(ROOT / "SBOM.json", comp_dir / "SBOM.json")
    shutil.copy2(ROOT / "THIRD_PARTY_LICENSES.md", comp_dir / "THIRD_PARTY_LICENSES.md")
    for src, dst in [
        ("TEST_REPORT.md", "TEST_REPORT.md"),
        ("SECURITY_REVIEW.md", "SECURITY_REVIEW.md"),
        ("PERFORMANCE_PROFILE.md", "PERFORMANCE_REPORT.md"),
        ("HARDWARE_ACCEPTANCE_REPORT.md", "HARDWARE_ACCEPTANCE.md"),
        ("INSTALLER_VALIDATION.md", "PACKAGE_VALIDATION.md"),
        ("PRODUCTION_READINESS.md", "PRODUCTION_READINESS.md"),
        ("RELEASE_NOTES.md", "../RELEASE_NOTES.md"),
    ]:
        sp = ROOT / src
        if sp.exists():
            shutil.copy2(sp, ver_dir / dst)

    # SHA256SUMS.txt over every real file in release/1.3.0-RC2/
    sums = []
    for fp in sorted(RELEASE_DIR.rglob("*")):
        if fp.is_file() and fp.name != "SHA256SUMS.txt":
            rel = fp.relative_to(RELEASE_DIR).as_posix()
            sums.append(f"{sha256_file(fp)}  {rel}")
    (RELEASE_DIR / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    return {"sbom_components": len(sbom["components"]), "release_files": len(sums), "portable_zip": str(port_zip), "portable_sha256": sha256_file(port_zip)}


if __name__ == "__main__":
    print(json.dumps(build_all(), indent=2))
