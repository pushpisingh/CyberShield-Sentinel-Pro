"""Linux systemd integration helper and unit generator."""

from __future__ import annotations

from pathlib import Path


def render_systemd_unit(
    exec_python: str = "/usr/bin/python3",
    install_dir: str = "/opt/cybershield-sentinel-pro",
    service_user: str = "cybershield",
) -> str:
    return f"""[Unit]
Description=CyberShield Sentinel Pro Monitoring Agent (Centorion Consultancies)
After=network.target local-fs.target

[Service]
Type=simple
User={service_user}
Group={service_user}
WorkingDirectory={install_dir}
ExecStart={exec_python} {install_dir}/agent_main.py
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/cybershield-sentinel-pro
PrivateTmp=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""


def write_systemd_unit(target_path: Path, **kwargs) -> Path:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(render_systemd_unit(**kwargs), encoding="utf-8")
    return target_path
