#!/usr/bin/env bash
# Build Linux x86-64 Debian package (.deb) for CyberShield Sentinel Pro v1.3.0-RC3
set -euo pipefail
VERSION="1.3.0~rc3"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/release/1.3.0-RC3/Linux/Debian"
PKG="$OUT/cybershield-sentinel-pro_${VERSION}_amd64"
rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN" "$PKG/opt/cybershield-sentinel-pro" "$PKG/etc/systemd/system" "$PKG/usr/share/applications"

cp -r "$ROOT/cybershield" "$ROOT/main.py" "$ROOT/agent_main.py" "$ROOT/console_main.py" "$ROOT/requirements-linux.txt" "$PKG/opt/cybershield-sentinel-pro/"
cp "$ROOT/packaging/cybershield-agent.service" "$PKG/etc/systemd/system/cybershield-agent.service"

cat > "$PKG/DEBIAN/control" <<EOF
Package: cybershield-sentinel-pro
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Centorion Consultancies <security@centorion.local>
Depends: python3 (>= 3.11), python3-psutil, python3-cryptography
Description: Offline hardware integrity, router config, and endpoint device security platform.
EOF

cat > "$PKG/usr/share/applications/cybershield-sentinel-pro.desktop" <<EOF
[Desktop Entry]
Name=CyberShield Sentinel Pro
Comment=Offline Hardware & Network Integrity Monitoring
Exec=/usr/bin/python3 /opt/cybershield-sentinel-pro/main.py
Terminal=false
Type=Application
Categories=Security;System;
EOF

dpkg-deb --build "$PKG" "$OUT/cybershield-sentinel-pro_${VERSION}_amd64.deb"
sha256sum "$OUT/cybershield-sentinel-pro_${VERSION}_amd64.deb" > "$OUT/cybershield-sentinel-pro_${VERSION}_amd64.deb.sha256"
echo "DEB_BUILT=$OUT/cybershield-sentinel-pro_${VERSION}_amd64.deb"
