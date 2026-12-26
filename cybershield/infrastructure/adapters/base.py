"""Common interface for vendor-specific router/switch/ONT configuration adapters."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from cybershield.infrastructure.configuration_diff import diff_configurations
from cybershield.infrastructure.configuration_importer import parse_configuration_text
from cybershield.infrastructure.configuration_normalizer import normalize_configuration
from cybershield.models.schemas import ConfigDiffItem
from cybershield.security.secrets import redact_dict, redact_text


def safe_xml_guard(text: str) -> None:
    """Reject XML containing DOCTYPE / ENTITY declarations to prevent XXE/billion-laughs attacks."""
    if re.search(r"(?i)<!\s*(DOCTYPE|ENTITY)\b", text):
        raise ValueError("Unsafe XML declaration (DOCTYPE/ENTITY) rejected for security.")


@dataclass(frozen=True)
class AdapterMetadata:
    adapter_id: str
    manufacturer: str
    model_families: tuple[str, ...]
    supported_formats: tuple[str, ...]
    priority: int  # 0 | 1 | 2
    support_status: str  # IMPLEMENTED_FIXTURE_TESTED | DOCUMENTED_FORMAT_REQUIRED | NATIVE_DEVICE_TEST_REQUIRED | ...
    evidence_fields: tuple[str, ...] = field(default_factory=lambda: (
        "identity", "lan", "dns", "dhcp", "gateway", "vlans", "ssids",
        "wireless_security", "guest_network", "remote_admin", "admin_accounts",
        "firewall", "port_forwarding", "routing", "interfaces", "vpn",
        "upnp", "wps", "logging", "ntp", "firmware_version",
    ))
    notes: str = ""


class BaseInfrastructureAdapter(ABC):
    """Contract implemented by all router, switch, AP, firewall, and ONT adapters."""

    metadata: AdapterMetadata

    def detect(self, raw_text: str) -> bool:
        """Return True if raw configuration text strongly matches this adapter."""
        return False

    def validate(self, raw_text: str) -> tuple[bool, str]:
        stripped = (raw_text or "").strip()
        if not stripped:
            return False, "Configuration export is empty."
        if "\x00" in stripped[:512]:
            return False, "Binary/encrypted proprietary backup is unsupported."
        if stripped.startswith("<"):
            try:
                safe_xml_guard(stripped)
            except ValueError as exc:
                return False, str(exc)
        return True, "OK"

    @abstractmethod
    def parse(self, raw_text: str) -> dict[str, Any]:
        """Parse raw exported configuration into a normalized, secret-redacted semantic dict."""

    def normalize(self, parsed: dict[str, Any]) -> dict[str, Any]:
        return normalize_configuration(redact_dict(parsed))

    def redact(self, raw_text: str) -> str:
        return redact_text(raw_text)

    def compare_running(self, approved: dict[str, Any], current: dict[str, Any], source: str = "offline_import") -> list[ConfigDiffItem]:
        return diff_configurations(approved, current, evidence_source=source, config_scope="running")

    def compare_startup(self, approved: dict[str, Any], startup: dict[str, Any], source: str = "offline_import") -> list[ConfigDiffItem]:
        return diff_configurations(approved, startup, evidence_source=source, config_scope="startup")

    def capabilities(self) -> dict[str, Any]:
        return {
            "adapter_id": self.metadata.adapter_id,
            "manufacturer": self.metadata.manufacturer,
            "priority": self.metadata.priority,
            "support_status": self.metadata.support_status,
            "formats": list(self.metadata.supported_formats),
            "evidence_fields": list(self.metadata.evidence_fields),
            "model_families": list(self.metadata.model_families),
            "notes": self.metadata.notes,
        }


class GenericAdapter(BaseInfrastructureAdapter):
    metadata = AdapterMetadata(
        adapter_id="generic",
        manufacturer="Generic / Unknown",
        model_families=("Any JSON/XML/Text/CSV export",),
        supported_formats=("json", "xml", "text", "csv"),
        priority=2,
        support_status="IMPLEMENTED_FIXTURE_TESTED",
        notes="Fallback adapter for documented JSON, XML, plain-text, and CSV configuration exports.",
    )

    def parse(self, raw_text: str) -> dict[str, Any]:
        ok, msg = self.validate(raw_text)
        if not ok:
            raise ValueError(msg)
        parsed, _safe_raw, _fmt = parse_configuration_text(self.redact(raw_text))
        return self.normalize(parsed)
