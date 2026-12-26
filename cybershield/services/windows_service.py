"""Windows Service Control Manager (SCM) wrapper using pywin32."""

from __future__ import annotations

import logging
import platform

logger = logging.getLogger("cybershield.win_service")

SERVICE_NAME = "CyberShieldSentinelAgent"
SERVICE_DISPLAY = "CyberShield Sentinel Pro Monitoring Agent"
SERVICE_DESCRIPTION = "Read-only offline hardware integrity and endpoint security monitoring service by Centorion Consultancies."


def build_service_class():
    """Lazily construct the pywin32 ServiceFramework subclass only on Windows with pywin32."""
    if platform.system() != "Windows":
        raise RuntimeError("Windows SCM service is only supported on Windows.")
    import servicemanager  # type: ignore
    import win32event  # type: ignore
    import win32service  # type: ignore
    import win32serviceutil  # type: ignore

    from cybershield.core.config import load_config
    from cybershield.database.connection import Database
    from cybershield.security.crypto import load_or_create_hmac_key
    from cybershield.services.agent import MonitoringAgent

    class CyberShieldWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args):
            super().__init__(args)
            self._stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._agent = None
            self._db = None

        def SvcStop(self):  # noqa: N802
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self._agent:
                self._agent.stop()
            if self._db:
                self._db.close()
            win32event.SetEvent(self._stop_event)

        def SvcDoRun(self):  # noqa: N802
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            cfg = load_config()
            hmac_key = load_or_create_hmac_key(cfg.keys_path / "hmac_chain.key")
            self._db = Database(cfg.db_path, hmac_key=hmac_key)
            self._agent = MonitoringAgent(cfg, self._db, enable_native_listener=True, deployment_role="service")
            self._agent.start()
            win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)

    return CyberShieldWindowsService


def service_management_commands() -> dict[str, str]:
    """Documented commands for explicit authorized installation/uninstallation."""
    return {
        "install": "python -m cybershield.services.windows_service install",
        "start": "python -m cybershield.services.windows_service start",
        "stop": "python -m cybershield.services.windows_service stop",
        "remove": "python -m cybershield.services.windows_service remove",
    }
