"""Database 36-table schema, backup/restore, retention, 10k-event batching, and report generation tests."""

from pathlib import Path
import time

from cybershield.database.backup import backup_database, restore_database
from cybershield.database.connection import Database
from cybershield.database.retention import apply_retention_policy
from cybershield.reports.generator import ReportGenerator


EXPECTED_TABLES = {
    "endpoints", "endpoint_groups", "hardware_devices", "hardware_components",
    "device_identifiers", "device_interfaces", "device_sessions", "hardware_observations",
    "network_assets", "network_observations", "managed_infrastructure",
    "infrastructure_configurations", "configuration_snapshots", "configuration_differences",
    "trusted_baselines", "baseline_versions", "firmware_inventory", "firmware_reference_files",
    "firmware_evidence", "verification_results", "physical_inspections", "inspection_evidence",
    "device_approvals", "security_rules", "security_events", "security_alerts",
    "risk_assessments", "investigation_cases", "maintenance_windows", "agent_health",
    "agent_enrollment", "synchronization_queue", "administrative_audit",
    "application_settings", "report_history", "database_migrations",
}


def test_schema_has_all_36_tables_and_backup_restore(tmp_path: Path):
    db_path = tmp_path / "cs.db"
    db = Database(db_path, hmac_key=b"d" * 32)
    tables = {r[0] for r in db.fetch_all("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    assert EXPECTED_TABLES.issubset(tables)
    assert db.integrity_check()[0] is True

    db.execute("INSERT INTO endpoints (endpoint_id, hostname, created_at) VALUES ('ep1', 'HOST1', '2026-01-01T00:00:00Z')")
    db.execute("INSERT INTO hardware_devices (device_uuid, endpoint_id, name, serial_number, mac_address, first_observed, last_observed) VALUES ('u1', 'ep1', 'Disk', 'ABCDEF1234', '14:CC:20:AA:BB:CC', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")

    # Test 10,000 event batch insertion speed
    t0 = time.perf_counter()
    rows = [
        (f"ev-{i}", "DEVICE_OBSERVED", "ep1", "Batch test", "2026-01-01T00:00:00Z", "verified_fact", "test", "Informational")
        for i in range(10_000)
    ]
    db.executemany(
        "INSERT INTO security_events (event_uuid, event_type, endpoint_id, summary, timestamp, certainty, source, severity) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    elapsed = time.perf_counter() - t0
    assert db.fetch_scalar("SELECT COUNT(*) FROM security_events") == 10_000
    assert elapsed < 10.0

    # Reports in all 4 formats with identifier redaction
    rg = ReportGenerator(db, tmp_path / "reports")
    for fmt in ("json", "csv", "html", "pdf"):
        out = rg.generate("hardware_inventory", fmt=fmt, redact_ids=True)
        assert out.exists() and out.stat().st_size > 100
        if fmt in ("json", "csv"):
            txt = out.read_text(encoding="utf-8")
            assert "ABCDEF1234" not in txt
            assert "14:CC:20:AA:BB:CC" not in txt

    # Backup & restore
    bak_path, _digest = backup_database(db_path, tmp_path / "backups")
    assert bak_path.exists()
    db.close()

    restored_path = tmp_path / "restored.db"
    restore_database(bak_path, restored_path, verify_checksum=True)
    db2 = Database(restored_path)
    assert db2.fetch_scalar("SELECT COUNT(*) FROM security_events") == 10_000
    apply_retention_policy(db2, retention_days=30)
    db2.close()
