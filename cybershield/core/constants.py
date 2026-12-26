"""Canonical enumerations and constants used across CyberShield Sentinel Pro."""

from __future__ import annotations

from enum import Enum


class StrEnum(str, Enum):
    """String enum compatible with Python 3.11+ JSON serialization."""

    def __str__(self) -> str:
        return self.value


class ApprovalStatus(StrEnum):
    UNREVIEWED = "unreviewed"
    APPROVED = "approved"
    RESTRICTED = "restricted"
    MAINTENANCE = "maintenance"
    RETIRED = "retired"
    UNKNOWN = "unknown"


class Certainty(StrEnum):
    """Distinguishes verified facts, observed changes, inferred conditions, and missing evidence."""

    VERIFIED_FACT = "verified_fact"
    OBSERVED_CHANGE = "observed_change"
    INFERRED = "inferred"
    SUSPECTED = "suspected"
    UNAVAILABLE = "unavailable"


class BaselineCategory(StrEnum):
    MANUFACTURER_REFERENCE = "manufacturer_reference"
    ORGANIZATION_APPROVED = "organization_approved"
    INITIAL_OBSERVED = "initial_observed"
    PREVIOUS_APPROVED = "previous_approved"
    TEMPORARY_MAINTENANCE = "temporary_maintenance"


class DiffCategory(StrEnum):
    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"
    UNCHANGED = "unchanged"
    UNAVAILABLE = "unavailable"
    UNVERIFIED = "unverified"
    EXPECTED_MAINTENANCE = "expected_maintenance"


class FirmwareStatus(StrEnum):
    VERIFIED = "VERIFIED"
    VERSION_MATCH_ONLY = "VERSION_MATCH_ONLY"
    MEASUREMENT_MATCH = "MEASUREMENT_MATCH"
    MEASUREMENT_MISMATCH = "MEASUREMENT_MISMATCH"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"
    UNEXPECTED_VERSION = "UNEXPECTED_VERSION"
    VERIFICATION_UNAVAILABLE = "VERIFICATION_UNAVAILABLE"
    EVIDENCE_STALE = "EVIDENCE_STALE"
    PHYSICAL_INSPECTION_REQUIRED = "PHYSICAL_INSPECTION_REQUIRED"


class InspectionStatus(StrEnum):
    PENDING = "Inspection pending"
    COMPLETED = "Inspection completed"
    NO_DISCREPANCY = "No discrepancy observed"
    DISCREPANCY = "Discrepancy observed"
    SPECIALIST_REQUIRED = "Requires specialist examination"


class InvestigationStatus(StrEnum):
    OPEN = "Open"
    UNDER_REVIEW = "Under review"
    WAITING_FOR_EVIDENCE = "Waiting for evidence"
    AUTHORIZED_MAINTENANCE = "Authorized maintenance"
    FALSE_POSITIVE = "False positive"
    RESOLVED = "Resolved"
    ESCALATED = "Escalated"


class NetworkAssetState(StrEnum):
    RECENTLY_OBSERVED = "recently_observed"
    CONNECTED_TRUSTED = "connected_according_to_trusted_infrastructure"
    STALE = "stale"
    CONFIRMED_DISCONNECTED = "confirmed_disconnected"
    UNKNOWN = "unknown"
    MONITORING_UNAVAILABLE = "monitoring_unavailable"


class RiskSeverity(StrEnum):
    INFORMATIONAL = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @classmethod
    def from_score(cls, score: int) -> "RiskSeverity":
        clamped = max(0, min(100, int(score)))
        if clamped < 20:
            return cls.INFORMATIONAL
        if clamped < 40:
            return cls.LOW
        if clamped < 60:
            return cls.MEDIUM
        if clamped < 80:
            return cls.HIGH
        return cls.CRITICAL


class EventType(StrEnum):
    DEVICE_CONNECTED = "DEVICE_CONNECTED"
    DEVICE_DISCONNECTED = "DEVICE_DISCONNECTED"
    DEVICE_CHANGED = "DEVICE_CHANGED"
    DEVICE_RECONNECTED = "DEVICE_RECONNECTED"
    DEVICE_OBSERVED = "DEVICE_OBSERVED"
    DEVICE_REPLACED = "DEVICE_REPLACED"
    DEVICE_IDENTITY_CHANGED = "DEVICE_IDENTITY_CHANGED"
    DEVICE_INTERFACE_ADDED = "DEVICE_INTERFACE_ADDED"
    DEVICE_INTERFACE_REMOVED = "DEVICE_INTERFACE_REMOVED"
    STORAGE_MOUNTED = "STORAGE_MOUNTED"
    STORAGE_UNMOUNTED = "STORAGE_UNMOUNTED"
    NETWORK_ADAPTER_ADDED = "NETWORK_ADAPTER_ADDED"
    NETWORK_ADAPTER_REMOVED = "NETWORK_ADAPTER_REMOVED"
    BLUETOOTH_CONNECTED = "BLUETOOTH_CONNECTED"
    BLUETOOTH_DISCONNECTED = "BLUETOOTH_DISCONNECTED"
    HARDWARE_BASELINE_CHANGED = "HARDWARE_BASELINE_CHANGED"
    FIRMWARE_VERSION_CHANGED = "FIRMWARE_VERSION_CHANGED"
    FIRMWARE_VERIFICATION_FAILED = "FIRMWARE_VERIFICATION_FAILED"
    ROUTER_CONFIGURATION_CHANGED = "ROUTER_CONFIGURATION_CHANGED"
    SECURITY_POLICY_CHANGED = "SECURITY_POLICY_CHANGED"
    MONITORING_GAP = "MONITORING_GAP"
    MONITORING_RECOVERED = "MONITORING_RECOVERED"


# Device categories for universal hardware inventory abstraction
DEVICE_CATEGORIES: tuple[str, ...] = (
    "processor",
    "motherboard",
    "ram",
    "bios_uefi",
    "graphics",
    "pci_device",
    "storage_controller",
    "audio_controller",
    "network_controller",
    "battery",
    "tpm",
    "secure_boot",
    "chassis_intrusion",
    "storage",
    "usb_storage",
    "usb_keyboard",
    "usb_mouse",
    "usb_hub",
    "usb_composite",
    "usb_network",
    "usb_bluetooth",
    "usb_camera",
    "usb_microphone",
    "usb_serial",
    "usb_printer",
    "usb_scanner",
    "usb_dock",
    "usb_card_reader",
    "usb_security_token",
    "usb_mobile",
    "usb_tethering",
    "usb_unknown",
    "bluetooth_peripheral",
    "camera",
    "microphone",
    "monitor",
    "printer",
    "scanner",
    "smart_card_reader",
    "biometric",
    "ups",
    "thunderbolt",
    "network_router",
    "network_switch",
    "network_ap",
    "network_firewall",
    "network_modem",
    "network_ont",
    "network_storage",
    "ip_camera",
    "nvr_dvr",
    "iot_asset",
    "industrial_device",
    "unknown",
)

# Color tokens matching Section 16 of specification
DARK_PALETTE: dict[str, str] = {
    "background": "#080F1E",
    "sidebar": "#0E1728",
    "panel": "#142136",
    "panel_alt": "#1A2942",
    "border": "#263954",
    "primary": "#38BDF8",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "critical": "#EF4444",
    "text": "#F1F5F9",
    "text_secondary": "#94A3B8",
}

LIGHT_PALETTE: dict[str, str] = {
    "background": "#F1F5F9",
    "sidebar": "#FFFFFF",
    "panel": "#FFFFFF",
    "panel_alt": "#E2E8F0",
    "border": "#CBD5E1",
    "primary": "#0284C7",
    "success": "#16A34A",
    "warning": "#D97706",
    "critical": "#DC2626",
    "text": "#0F172A",
    "text_secondary": "#475569",
}

# Sentinel text used when evidence is missing (never fabricate values)
UNAVAILABLE = "Unavailable"
REDACTED = "[REDACTED]"
