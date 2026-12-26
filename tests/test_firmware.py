"""Firmware evidence & verification engine tests."""

from datetime import timedelta
from pathlib import Path

from cybershield.core.constants import FirmwareStatus
from cybershield.core.time_utils import to_iso, utc_now
from cybershield.database.connection import Database
from cybershield.integrity.firmware_verification import FirmwareVerificationEngine
from cybershield.security.crypto import compute_file_sha256, generate_ed25519_keypair, sign_payload


def test_firmware_reference_and_status_separation(tmp_path: Path):
    db = Database(tmp_path / "fw.db")
    eng = FirmwareVerificationEngine(db, stale_days=90)
    priv, pub = generate_ed25519_keypair()

    fw_file = tmp_path / "router_fw_v2.bin"
    fw_file.write_bytes(b"OFFICIAL-VENDOR-FIRMWARE-PAYLOAD")
    digest = compute_file_sha256(fw_file)
    sig = sign_payload(priv, digest)

    ref_ok = eng.register_reference_file(fw_file, version="2.0.0", expected_sha256=digest, signature_b64=sig, vendor_public_key_pem=pub)
    assert ref_ok["signature_status"] == "valid"

    ref_bad_sum = eng.register_reference_file(fw_file, expected_sha256="0" * 64)
    assert ref_bad_sum["signature_status"] == "checksum_mismatch"

    # Version match alone must NOT return VERIFIED
    v_only = eng.evaluate_device("Router-01", installed_version="2.0.0", approved_version="2.0.0")
    assert v_only.overall_status == FirmwareStatus.VERSION_MATCH_ONLY.value

    # Full verification requires matching measurement + valid ref signature
    full_ok = eng.evaluate_device(
        "Router-01", installed_version="2.0.0", approved_version="2.0.0",
        observed_measurement=digest, approved_measurement=digest,
        reference_sig_status="valid", secure_boot_state="enabled", tpm_present=True,
    )
    assert full_ok.overall_status == FirmwareStatus.VERIFIED.value

    # Measurement mismatch with identical version -> CRITICAL mismatch
    mismatch = eng.evaluate_device(
        "Router-02", installed_version="2.0.0", approved_version="2.0.0",
        observed_measurement="a" * 64, approved_measurement="b" * 64,
    )
    assert mismatch.overall_status == FirmwareStatus.MEASUREMENT_MISMATCH.value

    # Invalid signature
    bad_sig = eng.evaluate_device("Router-03", reference_sig_status="invalid")
    assert bad_sig.overall_status == FirmwareStatus.SIGNATURE_INVALID.value

    # Stale evidence
    old_ts = to_iso(utc_now() - timedelta(days=120))
    stale = eng.evaluate_device("AP-01", installed_version="1.0", approved_version="1.0", last_verified_at=old_ts)
    assert stale.overall_status == FirmwareStatus.EVIDENCE_STALE.value

    # Missing evidence
    unav = eng.evaluate_device("Switch-01")
    assert unav.overall_status == FirmwareStatus.VERIFICATION_UNAVAILABLE.value
    db.close()
