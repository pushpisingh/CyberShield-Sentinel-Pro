"""Additional targeted unit tests covering edge cases, validation, permissions, config, logging, and GUI dialogs."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cybershield.core.config import AppConfig, load_config, save_config
from cybershield.core.constants import RiskSeverity
from cybershield.core.logging_config import setup_logging
from cybershield.core.time_utils import format_local, parse_iso, seconds_between, to_iso
from cybershield.database.backup import backup_database, restore_database
from cybershield.database.connection import Database
from cybershield.database.retention import apply_retention_policy
from cybershield.infrastructure.adapters import ADAPTER_BY_ID
from cybershield.infrastructure.configuration_diff import diff_configurations
from cybershield.infrastructure.configuration_importer import import_configuration_file, parse_configuration_text
from cybershield.network.vendor_lookup import VendorLookup
from cybershield.security.authentication import constant_time_equal, hash_password, verify_password
from cybershield.security.crypto import compute_sha256, load_or_create_hmac_key, load_or_create_signing_keys, sign_payload, verify_signature
from cybershield.security.secrets import redact_dict, redact_identifier, redact_text
from cybershield.security.validation import validate_ip_or_empty, validate_mac, validate_safe_path


def test_config_save_and_load_roundtrip(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path), endpoint_name="ROUNDTRIP-PC", theme="light", retention_days=90)
    saved = save_config(cfg, tmp_path / "settings.json")
    loaded = load_config(saved)
    assert loaded.endpoint_name == "ROUNDTRIP-PC" and loaded.theme == "light" and loaded.retention_days == 90
    assert cfg.logs_path.exists() and cfg.backups_path.exists() and cfg.reports_path.exists()


def test_logging_setup_writes_file(tmp_path: Path):
    cfg = AppConfig(data_dir=str(tmp_path))
    logger = setup_logging(cfg, name="cs_test_logger")
    logger.error("test line")
    assert (cfg.logs_path / "cs_test_logger.log").exists()


def test_time_utils_edge_cases():
    assert parse_iso(None) is None
    assert parse_iso("not-a-date") is None
    assert to_iso(None) is None
    assert format_local(None) == "Unavailable"
    assert seconds_between(None, "2026-01-01T00:00:00Z") is None
    assert format_local("2026-01-01T12:00:00Z", "America/New_York").startswith("2026-01-01")


def test_risk_severity_boundaries():
    assert RiskSeverity.from_score(-5) == RiskSeverity.INFORMATIONAL
    assert RiskSeverity.from_score(25) == RiskSeverity.LOW
    assert RiskSeverity.from_score(50) == RiskSeverity.MEDIUM
    assert RiskSeverity.from_score(70) == RiskSeverity.HIGH
    assert RiskSeverity.from_score(120) == RiskSeverity.CRITICAL


def test_crypto_key_persistence_and_bad_signatures(tmp_path: Path):
    k1 = load_or_create_hmac_key(tmp_path / "h.key")
    k2 = load_or_create_hmac_key(tmp_path / "h.key")
    assert k1 == k2 and len(k1) >= 32
    priv, pub = load_or_create_signing_keys(tmp_path / "keys")
    sig = sign_payload(priv, b"hello")
    assert verify_signature(pub, b"hello", sig) is True
    assert verify_signature(pub, b"tampered", sig) is False
    assert verify_signature(pub, b"hello", "!!!bad!!!") is False
    assert compute_sha256("abc") == compute_sha256(b"abc")


def test_secret_redaction_regressions():
    pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADAN\n-----END PRIVATE KEY-----"
    assert "[REDACTED]" in redact_text(pem) and "MIIBVQIBADAN" not in redact_text(pem)
    assert "[REDACTED]" in redact_text("Authorization: Bearer my-secret-token")
    assert redact_dict({"nested": {"snmp_auth_key": "abc"}})["nested"]["snmp_auth_key"] == "[REDACTED]"
    assert redact_identifier(None) == "Unavailable"
    assert redact_identifier("123", keep_tail=4) == "***"
    assert redact_identifier("ABCDEF123456", keep_tail=4).endswith("3456")


def test_auth_and_validation_edge_cases(tmp_path: Path):
    assert constant_time_equal("a", "a") is True
    assert constant_time_equal("a", "b") is False
    assert verify_password("pw", "malformed-hash") is False
    assert verify_password("pw", "wrongalgo$1$aa$bb") is False
    assert validate_ip_or_empty(None) is None
    assert validate_mac("not-mac") is None
    with pytest.raises(FileNotFoundError):
        validate_safe_path(tmp_path / "missing.txt", must_exist=True)


def test_vendor_oui_import_ieee_txt(tmp_path: Path):
    oui = tmp_path / "oui.txt"
    oui.write_text("AA-BB-CC   (hex)\t\tTestCorp Labs\n", encoding="utf-8")
    vl = VendorLookup()
    assert vl.import_ieee_oui_txt(oui) == 1
    assert vl.lookup("aa:bb:cc:11:22:33") == "TestCorp Labs"


def test_csv_config_import_and_empty_rejection(tmp_path: Path):
    csv_f = tmp_path / "cfg.csv"
    csv_f.write_text("param,value\ndns,1.1.1.1\npassword,hide_me\n", encoding="utf-8")
    parsed, raw, fmt = import_configuration_file(csv_f)
    assert fmt == "csv" and parsed["rows"][1]["value"] == "[REDACTED]"
    with pytest.raises(ValueError, match="empty"):
        parse_configuration_text("   ")


def test_config_diff_added_removed_modified():
    diffs = diff_configurations({"a": 1, "b": 2, "dns": "1.1.1.1"}, {"b": 2, "c": 3, "dns": "8.8.8.8"})
    cats = {d.parameter: d.category for d in diffs}
    assert cats["a"] == "removed" and cats["c"] == "added" and cats["dns"] == "modified"


def test_vendor_adapters_parse_all_remaining_documented_exports():
    sample_json = '{"dns": ["1.1.1.1"], "wifi_password": "secret"}'
    for aid in ("tplink", "dlink", "ubiquiti", "huawei_ont", "zte_ont", "syrotech_ont", "netlink_ont", "sophos", "aruba"):
        parsed = ADAPTER_BY_ID[aid].parse(sample_json)
        assert "secret" not in json.dumps(parsed)


def test_backup_checksum_mismatch_rejected(tmp_path: Path):
    db_p = tmp_path / "orig.db"
    db = Database(db_p)
    db.close()
    bak, _ = backup_database(db_p, tmp_path / "baks")
    # Corrupt backup file
    bak.write_bytes(bak.read_bytes() + b"CORRUPT")
    with pytest.raises(ValueError, match="checksum mismatch"):
        restore_database(bak, tmp_path / "out.db", verify_checksum=True)
    with pytest.raises(FileNotFoundError):
        restore_database(tmp_path / "nope.db", tmp_path / "out.db")


def test_retention_zero_days_noop(tmp_path: Path):
    db = Database(tmp_path / "ret.db")
    assert apply_retention_policy(db, retention_days=0) == {}
    db.close()
