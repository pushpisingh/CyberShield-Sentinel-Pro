# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for CyberShield-Console v1.4.0-SECURITY-RC18 (mTLS central management console)

a = Analysis(
    ['../console_main.py'],
    pathex=['..'],
    binaries=[],
    datas=[('../cybershield/resources', 'cybershield/resources')],
    hiddenimports=[
        'win32crypt',
        'cryptography', 'cryptography.hazmat.primitives.ciphers.aead',
        'cryptography.hazmat.primitives.asymmetric.ed25519',
    ],
    excludes=['PySide6', 'shiboken6', 'reportlab', 'PIL'],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='CyberShield-Console', console=True)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, name='CyberShield-Console-1.4.0-SECURITY-RC18')
