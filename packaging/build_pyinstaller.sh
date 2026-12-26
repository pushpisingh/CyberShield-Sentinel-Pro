#!/usr/bin/env bash
# Build standalone PyInstaller bundle for Windows or Linux
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m PyInstaller --noconfirm --clean --windowed \
    --name "CyberShield-Sentinel-Pro" \
    --add-data "cybershield/resources:cybershield/resources" \
    main.py
