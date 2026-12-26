"""Cross-platform read-only hardware, network neighbor, and system collectors."""

from __future__ import annotations

import platform
from typing import Optional

from cybershield.collectors.base import BaseHardwareCollector, CollectionResult


def create_platform_collector(endpoint_id: str = "local") -> BaseHardwareCollector:
    """Instantiate the appropriate read-only collector for the current OS."""
    system = platform.system().lower()
    if system == "windows":
        from cybershield.collectors.windows.collector import WindowsHardwareCollector
        return WindowsHardwareCollector(endpoint_id=endpoint_id)
    if system == "linux":
        from cybershield.collectors.linux.collector import LinuxHardwareCollector
        return LinuxHardwareCollector(endpoint_id=endpoint_id)
    return BaseHardwareCollector(endpoint_id=endpoint_id)


__all__ = ["BaseHardwareCollector", "CollectionResult", "create_platform_collector"]
