"""Normalized SQLite schema covering all 36 required tables (Section 15)."""

from __future__ import annotations

SCHEMA_VERSION = 1

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS database_migrations (
    version INTEGER PRIMARY KEY,
    description TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_groups (
    group_uuid TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    endpoint_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    group_uuid TEXT REFERENCES endpoint_groups(group_uuid) ON DELETE SET NULL,
    os_name TEXT,
    os_version TEXT,
    architecture TEXT,
    manufacturer TEXT,
    model TEXT,
    bios_version TEXT,
    deployment_mode TEXT DEFAULT 'standalone',
    last_seen TEXT,
    health_status TEXT DEFAULT 'unknown',
    coverage_status TEXT DEFAULT 'unknown',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hardware_devices (
    device_uuid TEXT PRIMARY KEY,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(endpoint_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    manufacturer TEXT,
    model TEXT,
    vendor_id TEXT,
    product_id TEXT,
    serial_number TEXT,
    hardware_revision TEXT,
    firmware_version TEXT,
    driver_version TEXT,
    instance_id TEXT,
    hardware_class TEXT NOT NULL DEFAULT 'unknown',
    device_subclass TEXT,
    bus_type TEXT,
    connection_type TEXT,
    port_info TEXT,
    parent_device TEXT,
    child_interfaces_json TEXT DEFAULT '[]',
    capabilities_json TEXT DEFAULT '[]',
    storage_capacity_bytes INTEGER,
    mac_address TEXT,
    ip_address TEXT,
    os_path TEXT,
    first_observed TEXT NOT NULL,
    last_observed TEXT NOT NULL,
    connected INTEGER NOT NULL DEFAULT 1,
    approval_status TEXT NOT NULL DEFAULT 'unreviewed',
    owner TEXT,
    department TEXT,
    asset_tag TEXT,
    baseline_version INTEGER,
    integrity_status TEXT NOT NULL DEFAULT 'unverified',
    identity_confidence REAL NOT NULL DEFAULT 0.0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    monitoring_source TEXT NOT NULL DEFAULT 'unknown',
    metadata_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS hardware_components (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_uuid TEXT NOT NULL REFERENCES hardware_devices(device_uuid) ON DELETE CASCADE,
    component_type TEXT NOT NULL,
    name TEXT NOT NULL,
    slot_or_location TEXT,
    manufacturer TEXT,
    model TEXT,
    serial_number TEXT,
    capacity_text TEXT,
    attributes_json TEXT DEFAULT '{}',
    observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_identifiers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_uuid TEXT NOT NULL REFERENCES hardware_devices(device_uuid) ON DELETE CASCADE,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.5,
    source TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_interfaces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_uuid TEXT NOT NULL REFERENCES hardware_devices(device_uuid) ON DELETE CASCADE,
    interface_name TEXT NOT NULL,
    interface_type TEXT,
    parent_instance_id TEXT,
    child_instance_id TEXT,
    mac_address TEXT,
    status TEXT,
    observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_uuid TEXT NOT NULL UNIQUE,
    device_uuid TEXT NOT NULL REFERENCES hardware_devices(device_uuid) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL,
    connected_at TEXT NOT NULL,
    disconnected_at TEXT,
    duration_seconds REAL,
    certainty TEXT NOT NULL DEFAULT 'verified_fact',
    source TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hardware_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_uuid TEXT NOT NULL REFERENCES hardware_devices(device_uuid) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    snapshot_hash TEXT NOT NULL,
    connected INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_assets (
    asset_uuid TEXT PRIMARY KEY,
    ip_address TEXT,
    mac_address TEXT,
    hostname TEXT,
    manufacturer TEXT,
    category TEXT NOT NULL DEFAULT 'unknown',
    network_segment TEXT,
    vlan TEXT,
    switch_port TEXT,
    access_point TEXT,
    observation_source TEXT NOT NULL DEFAULT 'neighbor_table',
    first_observed TEXT NOT NULL,
    last_observed TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'recently_observed',
    approval_status TEXT NOT NULL DEFAULT 'unreviewed',
    identity_confidence REAL NOT NULL DEFAULT 0.5,
    integrity_status TEXT NOT NULL DEFAULT 'unverified',
    is_randomized_mac INTEGER NOT NULL DEFAULT 0,
    is_virtual INTEGER NOT NULL DEFAULT 0,
    metadata_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS network_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_uuid TEXT NOT NULL REFERENCES network_assets(asset_uuid) ON DELETE CASCADE,
    observed_at TEXT NOT NULL,
    ip_address TEXT,
    mac_address TEXT,
    state TEXT NOT NULL,
    source TEXT NOT NULL,
    raw_meta_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS managed_infrastructure (
    infra_uuid TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    asset_type TEXT NOT NULL DEFAULT 'router',
    manufacturer TEXT,
    model TEXT,
    serial_number TEXT,
    hardware_revision TEXT,
    firmware_version TEXT,
    approved_firmware_version TEXT,
    management_ip TEXT,
    management_identity TEXT,
    location TEXT,
    department TEXT,
    asset_tag TEXT,
    config_integrity_status TEXT NOT NULL DEFAULT 'unverified',
    firmware_evidence_status TEXT NOT NULL DEFAULT 'VERIFICATION_UNAVAILABLE',
    monitoring_source TEXT NOT NULL DEFAULT 'offline_import',
    last_verified_at TEXT,
    last_config_change_at TEXT,
    created_at TEXT NOT NULL,
    metadata_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS infrastructure_configurations (
    config_uuid TEXT PRIMARY KEY,
    infra_uuid TEXT NOT NULL REFERENCES managed_infrastructure(infra_uuid) ON DELETE CASCADE,
    config_scope TEXT NOT NULL DEFAULT 'running',
    adapter_type TEXT NOT NULL DEFAULT 'generic',
    is_baseline INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    normalized_json TEXT NOT NULL,
    raw_redacted TEXT,
    sha256_digest TEXT NOT NULL,
    source TEXT NOT NULL,
    approved_by TEXT,
    collected_at TEXT NOT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS configuration_snapshots (
    snapshot_uuid TEXT PRIMARY KEY,
    infra_uuid TEXT NOT NULL REFERENCES managed_infrastructure(infra_uuid) ON DELETE CASCADE,
    config_scope TEXT NOT NULL DEFAULT 'running',
    sha256_digest TEXT NOT NULL,
    normalized_json TEXT NOT NULL,
    source TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS configuration_differences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    diff_uuid TEXT NOT NULL UNIQUE,
    infra_uuid TEXT NOT NULL REFERENCES managed_infrastructure(infra_uuid) ON DELETE CASCADE,
    baseline_config_uuid TEXT,
    current_config_uuid TEXT,
    parameter TEXT NOT NULL,
    approved_value TEXT,
    current_value TEXT,
    change_category TEXT NOT NULL,
    severity TEXT NOT NULL,
    evidence_source TEXT NOT NULL,
    config_scope TEXT NOT NULL DEFAULT 'running',
    observed_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    recommended_action TEXT
);

CREATE TABLE IF NOT EXISTS trusted_baselines (
    baseline_uuid TEXT PRIMARY KEY,
    asset_uuid TEXT NOT NULL,
    asset_type TEXT NOT NULL DEFAULT 'endpoint',
    category TEXT NOT NULL DEFAULT 'organization_approved',
    version INTEGER NOT NULL DEFAULT 1,
    hardware_inventory_json TEXT NOT NULL DEFAULT '[]',
    device_identifiers_json TEXT NOT NULL DEFAULT '{}',
    firmware_measurements_json TEXT NOT NULL DEFAULT '[]',
    approved_configuration_json TEXT NOT NULL DEFAULT '{}',
    expected_interfaces_json TEXT NOT NULL DEFAULT '[]',
    expected_components_json TEXT NOT NULL DEFAULT '[]',
    exceptions_json TEXT NOT NULL DEFAULT '[]',
    evidence_source TEXT NOT NULL,
    collection_timestamp TEXT NOT NULL,
    approved_by TEXT,
    approval_timestamp TEXT,
    integrity_digest TEXT NOT NULL,
    signature TEXT,
    notes TEXT DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS baseline_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_uuid TEXT NOT NULL REFERENCES trusted_baselines(baseline_uuid) ON DELETE CASCADE,
    asset_uuid TEXT NOT NULL,
    version INTEGER NOT NULL,
    category TEXT NOT NULL,
    integrity_digest TEXT NOT NULL,
    signature TEXT,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS firmware_inventory (
    fw_uuid TEXT PRIMARY KEY,
    asset_uuid TEXT,
    device_name TEXT NOT NULL,
    device_class TEXT NOT NULL,
    manufacturer TEXT,
    model TEXT,
    hardware_revision TEXT,
    installed_version TEXT,
    approved_version TEXT,
    release_info TEXT,
    secure_boot_state TEXT,
    tpm_evidence TEXT,
    status TEXT NOT NULL DEFAULT 'VERIFICATION_UNAVAILABLE',
    evidence_source TEXT NOT NULL DEFAULT 'unavailable',
    last_checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS firmware_reference_files (
    ref_uuid TEXT PRIMARY KEY,
    manufacturer TEXT,
    model TEXT,
    hardware_revision TEXT,
    version TEXT,
    filename TEXT NOT NULL,
    file_path TEXT,
    sha256_digest TEXT NOT NULL,
    signature_status TEXT NOT NULL DEFAULT 'unavailable',
    signer_info TEXT,
    imported_by TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS firmware_evidence (
    evidence_uuid TEXT PRIMARY KEY,
    asset_uuid TEXT,
    device_class TEXT NOT NULL,
    manufacturer TEXT,
    model TEXT,
    hardware_revision TEXT,
    installed_version TEXT,
    approved_version TEXT,
    reference_sha256 TEXT,
    observed_measurement TEXT,
    signature_status TEXT NOT NULL DEFAULT 'unavailable',
    secure_boot_state TEXT,
    tpm_evidence TEXT,
    measurement_source TEXT NOT NULL DEFAULT 'unavailable',
    verification_timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verification_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    result_uuid TEXT NOT NULL UNIQUE,
    asset_uuid TEXT,
    device_name TEXT NOT NULL,
    overall_status TEXT NOT NULL,
    reference_package_status TEXT NOT NULL,
    installed_version_status TEXT NOT NULL,
    installed_measurement_status TEXT NOT NULL,
    hardware_attestation_status TEXT NOT NULL,
    configuration_integrity_status TEXT NOT NULL,
    details TEXT,
    evidence_source TEXT,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS physical_inspections (
    inspection_uuid TEXT PRIMARY KEY,
    asset_uuid TEXT,
    asset_tag TEXT NOT NULL,
    installation_location TEXT,
    seal_number TEXT,
    original_photo_path TEXT,
    reference_photo_path TEXT,
    approved_components_json TEXT DEFAULT '[]',
    inspection_date TEXT NOT NULL,
    inspector_name TEXT,
    status TEXT NOT NULL DEFAULT 'Inspection pending',
    notes TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS inspection_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_uuid TEXT NOT NULL UNIQUE,
    inspection_uuid TEXT NOT NULL REFERENCES physical_inspections(inspection_uuid) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    sha256_digest TEXT,
    description TEXT,
    attached_by TEXT,
    attached_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_approvals (
    approval_uuid TEXT PRIMARY KEY,
    device_uuid TEXT,
    asset_type TEXT NOT NULL DEFAULT 'hardware',
    fingerprint TEXT,
    approval_status TEXT NOT NULL,
    approved_by TEXT,
    department TEXT,
    owner TEXT,
    asset_tag TEXT,
    notes TEXT,
    expires_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_rules (
    rule_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL,
    event_types_json TEXT NOT NULL DEFAULT '[]',
    conditions_json TEXT NOT NULL DEFAULT '{}',
    severity TEXT NOT NULL,
    risk_weight INTEGER NOT NULL DEFAULT 10,
    evidence_requirements TEXT DEFAULT '',
    scope TEXT NOT NULL DEFAULT 'endpoint',
    exceptions_json TEXT DEFAULT '[]',
    cooldown_sec INTEGER NOT NULL DEFAULT 300,
    enabled INTEGER NOT NULL DEFAULT 1,
    recommended_response TEXT DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uuid TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    device_uuid TEXT,
    asset_name TEXT,
    timestamp TEXT NOT NULL,
    certainty TEXT NOT NULL DEFAULT 'verified_fact',
    source TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Informational',
    summary TEXT NOT NULL,
    details_json TEXT DEFAULT '{}',
    dedup_key TEXT,
    prev_hash TEXT,
    record_hash TEXT
);

CREATE TABLE IF NOT EXISTS security_alerts (
    alert_uuid TEXT PRIMARY KEY,
    rule_id TEXT,
    title TEXT NOT NULL,
    asset_id TEXT,
    asset_name TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    description TEXT NOT NULL,
    changed_parameter TEXT,
    previous_value TEXT,
    current_value TEXT,
    evidence_source TEXT NOT NULL,
    certainty TEXT NOT NULL DEFAULT 'observed_change',
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'open',
    recommended_action TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS risk_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_uuid TEXT NOT NULL UNIQUE,
    asset_id TEXT,
    score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    requires_verification INTEGER NOT NULL DEFAULT 0,
    breakdown_json TEXT NOT NULL DEFAULT '[]',
    rationale TEXT,
    assessed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_cases (
    case_uuid TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    asset_id TEXT,
    asset_name TEXT,
    alert_uuid TEXT,
    status TEXT NOT NULL DEFAULT 'Open',
    severity TEXT NOT NULL DEFAULT 'Medium',
    assigned_to TEXT,
    summary TEXT,
    comments_json TEXT DEFAULT '[]',
    evidence_refs_json TEXT DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    window_uuid TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    asset_scope TEXT,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    approved_by TEXT,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_health (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id TEXT NOT NULL,
    reported_at TEXT NOT NULL,
    status TEXT NOT NULL,
    cpu_percent REAL,
    memory_mb REAL,
    queue_depth INTEGER DEFAULT 0,
    dropped_events INTEGER DEFAULT 0,
    active_collectors_json TEXT DEFAULT '[]',
    unavailable_collectors_json TEXT DEFAULT '[]',
    notes TEXT
);

CREATE TABLE IF NOT EXISTS agent_enrollment (
    endpoint_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    cert_serial TEXT,
    cert_fingerprint TEXT,
    group_uuid TEXT,
    status TEXT NOT NULL DEFAULT 'enrolled',
    enrolled_at TEXT NOT NULL,
    last_heartbeat TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS synchronization_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_uuid TEXT NOT NULL UNIQUE,
    endpoint_id TEXT NOT NULL,
    item_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    synced_at TEXT
);

CREATE TABLE IF NOT EXISTS administrative_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_uuid TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT,
    details_json TEXT DEFAULT '{}',
    prev_hash TEXT,
    record_hash TEXT
);

CREATE TABLE IF NOT EXISTS application_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_history (
    report_uuid TEXT PRIMARY KEY,
    report_type TEXT NOT NULL,
    format TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256_digest TEXT,
    generated_by TEXT,
    redacted INTEGER NOT NULL DEFAULT 0,
    generated_at TEXT NOT NULL
);

-- Indexes for fast paginated queries at 1M+ events
CREATE INDEX IF NOT EXISTS idx_hw_devices_endpoint ON hardware_devices(endpoint_id);
CREATE INDEX IF NOT EXISTS idx_hw_devices_class ON hardware_devices(hardware_class);
CREATE INDEX IF NOT EXISTS idx_hw_devices_serial ON hardware_devices(serial_number);
CREATE INDEX IF NOT EXISTS idx_hw_devices_approval ON hardware_devices(approval_status);
CREATE INDEX IF NOT EXISTS idx_hw_devices_last_obs ON hardware_devices(last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_device_sessions_device ON device_sessions(device_uuid, connected_at DESC);
CREATE INDEX IF NOT EXISTS idx_hw_obs_device ON hardware_observations(device_uuid, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_net_assets_mac ON network_assets(mac_address);
CREATE INDEX IF NOT EXISTS idx_net_assets_ip ON network_assets(ip_address);
CREATE INDEX IF NOT EXISTS idx_net_assets_last_obs ON network_assets(last_observed DESC);
CREATE INDEX IF NOT EXISTS idx_net_obs_asset ON network_observations(asset_uuid, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_cfg_diffs_infra ON configuration_differences(infra_uuid, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_baselines_asset ON trusted_baselines(asset_uuid, is_active, version DESC);
CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON security_events(event_type, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_device ON security_events(device_uuid, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_dedup ON security_events(dedup_key);
CREATE INDEX IF NOT EXISTS idx_alerts_status_sev ON security_alerts(status, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_asset ON security_alerts(asset_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON administrative_audit(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_agent_health_ep ON agent_health(endpoint_id, reported_at DESC);
CREATE INDEX IF NOT EXISTS idx_sync_queue_status ON synchronization_queue(status, id ASC);
"""
