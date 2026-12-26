"""Application configuration loader with safe local defaults."""

from __future__ import annotations

import json
import os
import platform
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def default_data_dir() -> Path:
    """Return OS-appropriate local data directory for CyberShield Sentinel Pro."""
    env_override = os.environ.get("CYBERSHIELD_DATA_DIR")
    if env_override:
        return Path(env_override).expanduser().resolve()
    if platform.system() == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "CentorionConsultancies" / "CyberShieldSentinelPro"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "cybershield-sentinel-pro"
    return Path.home() / ".local" / "share" / "cybershield-sentinel-pro"


def resources_dir() -> Path:
    """Return the package resources directory, supporting PyInstaller frozen bundles."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "cybershield" / "resources"
        if bundled.exists():
            return bundled
    return Path(__file__).resolve().parent.parent / "resources"


@dataclass
class AppConfig:
    data_dir: str = field(default_factory=lambda: str(default_data_dir()))
    db_filename: str = "cybershield.db"
    deployment_mode: str = "standalone"  # standalone | agent | console
    theme: str = "dark"  # dark | light
    timezone: str = "local"
    organization: str = "Centorion Consultancies"
    endpoint_name: str = field(default_factory=lambda: platform.node() or "LOCAL-ENDPOINT")
    low_resource_mode: bool = True
    inventory_poll_interval_sec: int = 30
    network_poll_interval_sec: int = 60
    event_queue_maxsize: int = 4096
    retention_days: int = 365
    ipc_host: str = "127.0.0.1"
    ipc_port: int = 49173
    console_host: str = "127.0.0.1"
    console_port: int = 8443
    notifications_enabled: bool = True
    notification_cooldown_sec: int = 60
    log_level: str = "INFO"
    log_max_bytes: int = 5 * 1024 * 1024
    log_backup_count: int = 5
    current_admin: str = "local-admin"
    firmware_stale_days: int = 90
    anomaly_window_days: int = 30

    @property
    def data_path(self) -> Path:
        p = Path(self.data_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def db_path(self) -> Path:
        return self.data_path / self.db_filename

    @property
    def logs_path(self) -> Path:
        p = self.data_path / "logs"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def backups_path(self) -> Path:
        p = self.data_path / "backups"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def reports_path(self) -> Path:
        p = self.data_path / "reports"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def keys_path(self) -> Path:
        p = self.data_path / "keys"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def certs_path(self) -> Path:
        p = self.data_path / "certs"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_config(config_path: Path | None = None) -> AppConfig:
    """Load configuration from JSON, falling back to package defaults."""
    defaults_file = resources_dir() / "default_settings.json"
    merged: dict[str, Any] = {}
    if defaults_file.exists():
        try:
            merged.update(json.loads(defaults_file.read_text(encoding="utf-8")))
        except Exception:
            pass

    target = config_path or (default_data_dir() / "settings.json")
    if target.exists():
        try:
            merged.update(json.loads(target.read_text(encoding="utf-8")))
        except Exception:
            pass

    known = {f for f in AppConfig.__dataclass_fields__}
    filtered = {k: v for k, v in merged.items() if k in known}
    return AppConfig(**filtered)


def save_config(cfg: AppConfig, config_path: Path | None = None) -> Path:
    """Persist configuration to JSON."""
    target = config_path or (cfg.data_path / "settings.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(cfg.to_dict(), indent=2), encoding="utf-8")
    return target
