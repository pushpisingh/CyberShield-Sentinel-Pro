"""Structured data contracts shared across collectors, engines, database, and GUI."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from cybershield.core.constants import (
    ApprovalStatus,
    BaselineCategory,
    Certainty,
    DiffCategory,
    FirmwareStatus,
    InspectionStatus,
    InvestigationStatus,
    NetworkAssetState,
    RiskSeverity,
)
from cybershield.core.time_utils import utc_now_iso


def new_uuid() -> str:
    return str(uuid.uuid4())


@dataclass
class DeviceRecord:
    """Universal normalized hardware record (Section 06).

    Every optional attribute defaults to None — missing identifiers are never fabricated.
    """

    device_uuid: str = field(default_factory=new_uuid)
    name: str = "Unknown Device"
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    vendor_id: Optional[str] = None
    product_id: Optional[str] = None
    serial_number: Optional[str] = None
    hardware_revision: Optional[str] = None
    firmware_version: Optional[str] = None
    driver_version: Optional[str] = None
    instance_id: Optional[str] = None
    hardware_class: str = "unknown"
    device_subclass: Optional[str] = None
    bus_type: Optional[str] = None
    connection_type: Optional[str] = None
    port_info: Optional[str] = None
    parent_device: Optional[str] = None
    child_interfaces: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    storage_capacity_bytes: Optional[int] = None
    mac_address: Optional[str] = None
    ip_address: Optional[str] = None
    os_path: Optional[str] = None
    endpoint_id: str = "local"
    first_observed: str = field(default_factory=utc_now_iso)
    last_observed: str = field(default_factory=utc_now_iso)
    connected: bool = True
    approval_status: str = ApprovalStatus.UNREVIEWED.value
    owner: Optional[str] = None
    department: Optional[str] = None
    asset_tag: Optional[str] = None
    baseline_version: Optional[int] = None
    integrity_status: str = "unverified"
    identity_confidence: float = 0.0
    risk_score: int = 0
    monitoring_source: str = "unknown"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ObservationEvent:
    event_uuid: str = field(default_factory=new_uuid)
    event_type: str = "DEVICE_OBSERVED"
    endpoint_id: str = "local"
    device_uuid: Optional[str] = None
    asset_name: Optional[str] = None
    timestamp: str = field(default_factory=utc_now_iso)
    certainty: str = Certainty.VERIFIED_FACT.value
    source: str = "collector"
    severity: str = RiskSeverity.INFORMATIONAL.value
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    dedup_key: Optional[str] = None
    prev_hash: Optional[str] = None
    record_hash: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkAssetRecord:
    asset_uuid: str = field(default_factory=new_uuid)
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    manufacturer: Optional[str] = None
    category: str = "unknown"
    network_segment: Optional[str] = None
    vlan: Optional[str] = None
    switch_port: Optional[str] = None
    access_point: Optional[str] = None
    observation_source: str = "neighbor_table"
    first_observed: str = field(default_factory=utc_now_iso)
    last_observed: str = field(default_factory=utc_now_iso)
    state: str = NetworkAssetState.RECENTLY_OBSERVED.value
    approval_status: str = ApprovalStatus.UNREVIEWED.value
    identity_confidence: float = 0.5
    integrity_status: str = "unverified"
    is_randomized_mac: bool = False
    is_virtual: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BaselineRecord:
    baseline_uuid: str = field(default_factory=new_uuid)
    asset_uuid: str = ""
    asset_type: str = "endpoint"  # endpoint | infrastructure
    category: str = BaselineCategory.ORGANIZATION_APPROVED.value
    version: int = 1
    hardware_inventory: list[dict[str, Any]] = field(default_factory=list)
    device_identifiers: dict[str, Any] = field(default_factory=dict)
    firmware_measurements: list[dict[str, Any]] = field(default_factory=list)
    approved_configuration: dict[str, Any] = field(default_factory=dict)
    expected_interfaces: list[str] = field(default_factory=list)
    expected_components: list[str] = field(default_factory=list)
    exceptions: list[dict[str, Any]] = field(default_factory=list)
    evidence_source: str = "collector"
    collection_timestamp: str = field(default_factory=utc_now_iso)
    approved_by: Optional[str] = None
    approval_timestamp: Optional[str] = None
    integrity_digest: str = ""
    signature: Optional[str] = None
    notes: str = ""
    is_active: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ConfigDiffItem:
    parameter: str
    approved_value: Any
    current_value: Any
    category: str = DiffCategory.MODIFIED.value
    severity: str = RiskSeverity.MEDIUM.value
    evidence_source: str = "config_snapshot"
    observed_at: str = field(default_factory=utc_now_iso)
    recommended_action: str = "Review configuration change against approved maintenance records."
    config_scope: str = "running"  # running | startup

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FirmwareEvidenceRecord:
    evidence_uuid: str = field(default_factory=new_uuid)
    asset_uuid: Optional[str] = None
    device_class: str = "unknown"
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    hardware_revision: Optional[str] = None
    installed_version: Optional[str] = None
    approved_version: Optional[str] = None
    release_info: Optional[str] = None
    reference_sha256: Optional[str] = None
    observed_measurement: Optional[str] = None
    signature_status: str = "unavailable"
    secure_boot_state: Optional[str] = None
    tpm_evidence: Optional[str] = None
    measurement_source: str = "unavailable"
    verification_timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FirmwareVerificationResult:
    asset_uuid: Optional[str]
    device_name: str
    overall_status: str = FirmwareStatus.VERIFICATION_UNAVAILABLE.value
    reference_package_status: str = "unavailable"
    installed_version_status: str = "unavailable"
    installed_measurement_status: str = "unavailable"
    hardware_attestation_status: str = "unavailable"
    configuration_integrity_status: str = "unavailable"
    details: str = ""
    evidence_source: str = "unavailable"
    verified_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InspectionRecord:
    inspection_uuid: str = field(default_factory=new_uuid)
    asset_uuid: Optional[str] = None
    asset_tag: str = ""
    installation_location: str = ""
    seal_number: str = ""
    original_photo_path: Optional[str] = None
    reference_photo_path: Optional[str] = None
    approved_components: list[str] = field(default_factory=list)
    inspection_date: str = field(default_factory=utc_now_iso)
    inspector_name: str = ""
    status: str = InspectionStatus.PENDING.value
    supporting_evidence: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RuleDefinition:
    rule_id: str
    display_name: str
    description: str
    event_types: list[str] = field(default_factory=list)
    conditions: dict[str, Any] = field(default_factory=dict)
    severity: str = RiskSeverity.LOW.value
    risk_weight: int = 10
    evidence_requirements: str = ""
    scope: str = "endpoint"
    exceptions: list[dict[str, Any]] = field(default_factory=list)
    cooldown_sec: int = 300
    enabled: bool = True
    recommended_response: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskAssessmentResult:
    score: int
    severity: str
    confidence: float
    requires_verification: bool
    breakdown: list[dict[str, Any]] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityAlert:
    alert_uuid: str = field(default_factory=new_uuid)
    rule_id: str = ""
    title: str = ""
    asset_id: Optional[str] = None
    asset_name: str = "Unknown Asset"
    endpoint_id: str = "local"
    description: str = ""
    changed_parameter: Optional[str] = None
    previous_value: Optional[str] = None
    current_value: Optional[str] = None
    evidence_source: str = "collector"
    certainty: str = Certainty.OBSERVED_CHANGE.value
    severity: str = RiskSeverity.LOW.value
    risk_score: int = 0
    confidence: float = 0.0
    status: str = "open"  # open | acknowledged | resolved
    recommended_action: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InvestigationCase:
    case_uuid: str = field(default_factory=new_uuid)
    title: str = ""
    asset_id: Optional[str] = None
    asset_name: Optional[str] = None
    alert_uuid: Optional[str] = None
    status: str = InvestigationStatus.OPEN.value
    severity: str = RiskSeverity.MEDIUM.value
    assigned_to: str = "local-admin"
    summary: str = ""
    comments: list[dict[str, str]] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
