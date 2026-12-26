"""Package Sprint 10 v1.4.0-SECURITY-RC2 release tree, dev manifests (zero private keys), ZIPs & SHA256SUMS."""

from __future__ import annotations

import hashlib
import json
import shutil
import zipfile
from pathlib import Path

from cybershield.security.app_integrity import create_signed_manifest
from cybershield.security.crypto import generate_ed25519_keypair

ROOT = Path(__file__).resolve().parent.parent
REL = ROOT / "release" / "1.4.0-SECURITY-RC2"
VERSION = "1.4.0-SECURITY-RC2"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_bundle(bundle_dir: Path, priv_pem: bytes, pub_pem: bytes, build_id: str) -> int:
    rels = [
        p.relative_to(bundle_dir).as_posix()
        for p in bundle_dir.rglob("*")
        if p.is_file() and p.name not in ("release_manifest.json", "release_manifest.pub.pem")
    ]
    env = create_signed_manifest(
        bundle_dir, rels, priv_pem, version=VERSION, publisher="Centorion Consultancies (DEV UNSIGNED)", build_id=build_id, trust_tier="development"
    )
    (bundle_dir / "release_manifest.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    (bundle_dir / "release_manifest.pub.pem").write_bytes(pub_pem)
    return len(env["manifest"]["files"])


def build_zip(src_dir: Path, out_zip: Path, *, skip_dirs: set[str] | None = None, skip_ext: set[str] | None = None) -> tuple[int, int]:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(src_dir)
            if skip_dirs and any(part in skip_dirs for part in rel.parts):
                continue
            if skip_ext and p.suffix.lower() in skip_ext:
                continue
            zf.write(p, rel.as_posix())
            n += 1
    return n, out_zip.stat().st_size


def main() -> None:
    if REL.exists():
        shutil.rmtree(REL)
    for sub in (
        "Windows/Standalone", "Windows/Agent", "Windows/Console", "Windows/Portable", "Windows/Installer",
        "Linux/Debian", "Source", "Documentation", "Verification", "Compliance",
    ):
        (REL / sub).mkdir(parents=True, exist_ok=True)

    priv_pem, pub_pem = generate_ed25519_keypair()

    targets = [
        ("CyberShield-Sentinel-Pro-1.4.0-SECURITY-RC2", REL / "Windows" / "Standalone", "gui-dev-rc2"),
        ("CyberShield-Agent-1.4.0-SECURITY-RC2", REL / "Windows" / "Agent", "agent-dev-rc2"),
        ("CyberShield-Console-1.4.0-SECURITY-RC2", REL / "Windows" / "Console", "console-dev-rc2"),
    ]
    for name, dest_parent, bid in targets:
        built = ROOT / "dist" / name
        if not built.is_dir():
            raise FileNotFoundError(f"Missing compiled bundle: {built}")
        dst = dest_parent / name
        shutil.copytree(built, dst)
        cnt = sign_bundle(dst, priv_pem, pub_pem, bid)
        print(f"MANIFEST_SIGNED {name} files={cnt}")

    gui_bundle = REL / "Windows" / "Standalone" / "CyberShield-Sentinel-Pro-1.4.0-SECURITY-RC2"
    portable_zip = REL / "Windows" / "Portable" / f"CyberShield-Sentinel-Pro-{VERSION}-Portable-x64.zip"
    pn, psz = build_zip(gui_bundle, portable_zip)
    print(f"PORTABLE_ZIP {portable_zip.name} files={pn} bytes={psz}")

    src_zip = REL / "Source" / f"CyberShield-Sentinel-Pro-{VERSION}-Source.zip"
    sn, ssz = build_zip(
        ROOT, src_zip,
        skip_dirs={".git", ".build_venv", ".checkpoints", ".pytest_cache", "__pycache__", "build", "dist", "release", "data", "logs", "keys", "certs", "backups"},
        skip_ext={".db", ".db-wal", ".db-shm", ".key", ".pem", ".pfx", ".p12", ".zip", ".exe", ".dll", ".pyd", ".pyc", ".sqlite", ".sqlite3"},
    )
    print(f"SOURCE_ZIP {src_zip.name} files={sn} bytes={ssz}")

    for zp in (portable_zip, src_zip):
        with zipfile.ZipFile(zp, "r") as zf:
            bad = [n for n in zf.namelist() if n.endswith((".key", ".key.pem", ".pfx", ".p12", ".db", ".sqlite"))]
            if bad:
                raise RuntimeError(f"Secret/DB leaked into {zp.name}: {bad}")

    # Copy real Compliance & Documentation/Verification artifacts (never empty fake installers!)
    for fn in ("SBOM.json", "THIRD_PARTY_LICENSES.md", "DEPENDENCY_REPORT.md"):
        if (ROOT / fn).exists():
            shutil.copy2(ROOT / fn, REL / "Compliance" / fn)
    for fn in (
        "FULL_REGRESSION_REPORT.md", "DATABASE_SCHEMA_AUDIT.md", "AUTHORIZATION_MATRIX.md",
        "KEY_LIFECYCLE_REPORT.md", "SERVICE_IDENTITY_REPORT.md", "PHYSICAL_ACCEPTANCE_RESULTS.md",
        "SECURITY_PERFORMANCE_REPORT.md", "DATABASE_1M_BENCHMARK.md", "ENDURANCE_REPORT.md",
        "INDEPENDENT_EVIDENCE_REPORT.md", "RECOVERY_VALIDATION.md", "ROUTER_COMPATIBILITY.md",
        "GUI_INTERACTIVE_VALIDATION.md", "RELEASE_ACCEPTANCE_MATRIX.md", "KNOWN_LIMITATIONS.md",
    ):
        if (ROOT / fn).exists():
            shutil.copy2(ROOT / fn, REL / "Verification" / fn)
    for fn in ("README.md", "USER_MANUAL.md", "INSTALLATION.md", "SECURITY.md", "ADMINISTRATOR_SETUP.md", "MFA_RECOVERY.md", "DUAL_APPROVAL_GUIDE.md"):
        if (ROOT / fn).exists():
            shutil.copy2(ROOT / fn, REL / "Documentation" / fn)

    # Checksum every real binary, manifest, ZIP, and compliance file
    entries = [
        gui_bundle / "CyberShield-Sentinel-Pro.exe",
        gui_bundle / "release_manifest.json",
        REL / "Windows" / "Agent" / "CyberShield-Agent-1.4.0-SECURITY-RC2" / "CyberShield-Agent.exe",
        REL / "Windows" / "Agent" / "CyberShield-Agent-1.4.0-SECURITY-RC2" / "release_manifest.json",
        REL / "Windows" / "Console" / "CyberShield-Console-1.4.0-SECURITY-RC2" / "CyberShield-Console.exe",
        REL / "Windows" / "Console" / "CyberShield-Console-1.4.0-SECURITY-RC2" / "release_manifest.json",
        portable_zip,
        src_zip,
    ]
    for d in (REL / "Compliance", REL / "Verification"):
        entries.extend(sorted(p for p in d.iterdir() if p.is_file()))
    lines = [f"{sha256_file(p)}  {p.relative_to(REL).as_posix()}" for p in entries]
    (REL / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"SHA256SUMS_WRITTEN entries={len(lines)}")


if __name__ == "__main__":
    main()
