# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for CyberShield Sentinel Pro v1.4.0-SECURITY-RC2 (Windows / Linux)

block_cipher = None

a = Analysis(
    ['../main.py'],
    pathex=['..'],
    binaries=[],
    datas=[('../cybershield/resources', 'cybershield/resources')],
    hiddenimports=[
        'win32com.client', 'pythoncom', 'win32gui', 'win32con', 'win32crypt',
        'cryptography', 'cryptography.hazmat.primitives.ciphers.aead',
        'cryptography.hazmat.primitives.asymmetric.ed25519',
        'reportlab',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['PySide6.QtWebEngineWidgets', 'PySide6.QtWebEngineCore'],
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='CyberShield-Sentinel-Pro',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    name='CyberShield-Sentinel-Pro-1.4.0-SECURITY-RC18',
)
