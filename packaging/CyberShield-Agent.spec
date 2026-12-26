# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for CyberShield-Agent v1.4.0-SECURITY-RC18 (headless background monitoring agent)

a = Analysis(
    ['../agent_main.py'],
    pathex=['..'],
    binaries=[],
    datas=[('../cybershield/resources', 'cybershield/resources')],
    hiddenimports=[
        'win32com.client', 'pythoncom', 'win32gui', 'win32con', 'win32crypt',
        'cryptography', 'cryptography.hazmat.primitives.ciphers.aead',
        'cryptography.hazmat.primitives.asymmetric.ed25519',
    ],
    excludes=['PySide6', 'shiboken6', 'reportlab', 'PIL'],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='CyberShield-Agent', console=True)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, name='CyberShield-Agent-1.4.0-SECURITY-RC18')
