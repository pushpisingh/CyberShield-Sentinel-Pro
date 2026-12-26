"""Sprint 4 tests: two-stage pipeline, Asset Registry, 10 Policy Profiles, Change Mgmt, Scheduler, Coverage, Offline Updater, Multi-Agent mTLS."""

from __future__ import annotations

import json
import ssl
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from cybershield.assets.registry import AssetRegistry
from cybershield.collectors.windows.collector import WindowsHardwareCollector
from cybershield.database.connection import Database
from cybershield.hardware.event_dispatcher import RawDeviceNotification
from cybershield.hardware.two_stage_pipeline import TwoStageEventPipeline, parse_preliminary_path
from cybershield.integrity.change_management import ChangeManagement
from cybershield.integrity.coverage_matrix import compute_coverage_matrix
from cybershield.intelligence.policy_profiles import PolicyProfileManager
from cybershield.intelligence.rule_engine import RuleEngine
from cybershield.management.enrollment import EnrollmentManager
from cybershield.security.certificate_manager import CertificateManager
from cybershield.security.crypto import canonical_json, compute_sha256, generate_ed25519_keypair, sign_payload
from cybershield.security.offline_updater import verify_offline_update_package
from cybershield.services.scheduler import IntegrityScheduler


# ---- Two-Stage Pipeline ----
def test_parse_preliminary_path_extracts_ids_without_wmi():
    p = parse_preliminary_path(r"\\?\USB#VID_0781&PID_5581#4C53000123#{A5DCBF10-6530-11D2-901F-00C04FB951ED}")
    assert p["vendor_id"] == "0781"
    assert p["product_id"] == "5581"
    assert p["serial_hint"] == "4C53000123"
    assert p["interface_guid"] == "{A5DCBF10-6530-11D2-901F-00C04FB951ED}"


def test_parse_preliminary_path_handles_empty():
    assert parse_preliminary_path(None)["vendor_id"] is None
    assert parse_preliminary_path("")["interface_guid"] is None


def test_two_stage_pipeline_updates_same_event_row(tmp_path: Path):
    db = Database(tmp_path / "ts.db", hmac_key=b"p" * 32)
    rules = RuleEngine(db)
    notifs_sent = []
    pipe = TwoStageEventPipeline(
        db, "EP-1", rule_engine=rules,
        enricher=lambda n, pre: {"manufacturer": "SanDisk", "model": "Ultra Fit", "name": "SanDisk Ultra Fit"},
        notify_callback=notifs_sent.append,
    )
    pipe.start()
    res = pipe.handle_notification(RawDeviceNotification(action="arrival", instance_id=r"\\?\USB#VID_0781&PID_5581#SN1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"))
    assert res["persisted"] is True and res["queued_for_enrichment"] is True
    assert res["callback_ms"] < 500.0
    time.sleep(0.25)
    pipe.stop()

    # Original Stage A event stays immutable (HMAC chain valid) & enriched view has Stage B fields
    assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type = 'DEVICE_CONNECTED'") == 1
    ev_ok, _, ev_err = db.verify_event_chain()
    assert ev_ok, ev_err
    enr_ok, enr_n, enr_err = pipe.verify_enrichment_chain()
    assert enr_ok and enr_n == 1, enr_err

    enriched = pipe.get_enriched_event(res["event_uuid"])
    assert enriched is not None
    assert enriched["asset_name"] == "SanDisk Ultra Fit"
    assert enriched["details"]["enrichment_status"] == "complete"
    assert enriched["details"]["manufacturer"] == "SanDisk"
    m = pipe.metrics()
    assert m["enriched_count"] == 1 and m["callback_ms"]["p50"] >= 0.0
    db.close()


def test_two_stage_pipeline_handles_device_removed_before_enrichment(tmp_path: Path):
    db = Database(tmp_path / "ts_rm.db")
    pipe = TwoStageEventPipeline(db, "EP-1", enricher=lambda n, pre: {"manufacturer": "Slow"})
    # Enqueue arrival AND immediate removal BEFORE starting worker
    path = r"\\?\USB#VID_1234&PID_5678#RM1#{A5DCBF10-6530-11D2-901F-00C04FB951ED}"
    a = pipe.handle_notification(RawDeviceNotification(action="arrival", instance_id=path))
    pipe.handle_notification(RawDeviceNotification(action="removal", instance_id=path))
    pipe.start()
    time.sleep(0.2)
    pipe.stop()
    enriched = pipe.get_enriched_event(a["event_uuid"])
    assert enriched is not None and enriched["details"]["enrichment_status"] == "partial_removed"
    assert pipe.partial_removed_count == 1
    db.close()


def test_two_stage_pipeline_queue_overflow_records_gap(tmp_path: Path):
    db = Database(tmp_path / "ts_ovf.db")
    pipe = TwoStageEventPipeline(db, "EP-1", enricher=lambda n, pre: {"ok": True}, max_queue=16)
    for i in range(25):
        pipe.handle_notification(RawDeviceNotification(action="arrival", instance_id=f"USB\\D{i}"))
    assert pipe.overflow_count > 0
    assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_type = 'MONITORING_GAP'") >= 1
    db.close()


def test_windows_permission_cache_skips_denied_tpm_until_invalidated():
    col = WindowsHardwareCollector()
    col._denied_cache["tpm"] = ("Access denied", time.monotonic())
    col.invalidate_static_cache()
    assert "tpm" not in col._denied_cache


# ---- Enterprise Asset Registry ----
def test_asset_registry_lifecycle_transfer_qr_and_csv(tmp_path: Path):
    db = Database(tmp_path / "assets.db")
    reg = AssetRegistry(db)
    aid = reg.register_asset("AST-001", "Accounts Laptop", "laptop", manufacturer="Lenovo", serial_number="SENSITIVE-SN", department="Finance", operational_state="Assigned")
    reg.transfer_ownership(aid, "Bob", "Audit")
    qr = json.loads(reg.qr_label_payload(aid))
    assert qr["tag"] == "AST-001" and "SENSITIVE-SN" not in json.dumps(qr)

    csv_path = reg.export_csv(tmp_path / "assets.csv")
    assert csv_path.exists()
    db2 = Database(tmp_path / "assets2.db")
    assert AssetRegistry(db2).import_csv(csv_path) == 1
    db.close()
    db2.close()


def test_asset_registry_rejects_bad_state(tmp_path: Path):
    db = Database(tmp_path / "ab.db")
    with pytest.raises(ValueError, match="Invalid lifecycle state"):
        AssetRegistry(db).register_asset("X", "Bad", operational_state="Flying")
    db.close()


# ---- 10 Security Policy Profiles ----
def test_10_policy_profiles_and_inheritance(tmp_path: Path):
    db = Database(tmp_path / "pol.db")
    pm = PolicyProfileManager(db)
    assert len(pm.list_profiles()) == 10
    assert pm.resolve_effective(endpoint_id="PC-X")["profile_id"] == "business"
    pm.assign("organization", "default", "corporate")
    assert pm.resolve_effective(endpoint_id="PC-X")["profile_id"] == "corporate"
    pm.assign("department", "Accounts", "finance")
    assert pm.resolve_effective(endpoint_id="PC-X", department="Accounts")["profile_id"] == "finance"
    pm.assign("endpoint", "PC-X", "restricted")
    eff = pm.resolve_effective(endpoint_id="PC-X", department="Accounts")
    assert eff["profile_id"] == "restricted" and eff["resolved_from"] == "endpoint:PC-X"
    db.close()


def test_policy_profile_invalid_scope_and_unknown_profile(tmp_path: Path):
    db = Database(tmp_path / "pol2.db")
    pm = PolicyProfileManager(db)
    with pytest.raises(ValueError):
        pm.assign("planet", "earth", "business")
    with pytest.raises(LookupError):
        pm.assign("endpoint", "PC-1", "nonexistent")
    db.close()


# ---- Change Management ----
def test_change_management_strict_component_scoping(tmp_path: Path):
    db = Database(tmp_path / "chg.db")
    cm = ChangeManagement(db)
    cid = cm.create_change_request("PC-1", "RAM upgrade", ["RAM:DIMM0"], approved_by="admin")
    assert cm.matches_approved_change("PC-1", "RAM:DIMM0") == cid
    # Unexpected extra component must NOT be auto-approved
    assert cm.matches_approved_change("PC-1", "USB:UNKNOWN") is None
    with pytest.raises(ValueError):
        cm.create_change_request("PC-1", "Blanket approve", [], approved_by="admin")
    db.close()


# ---- Scheduler ----
def test_integrity_scheduler_runs_pauses_and_tracks_failures(tmp_path: Path):
    db = Database(tmp_path / "sch.db")
    sch = IntegrityScheduler(db)
    sch.register("ok_task", 10.0, lambda: "ok")
    sch.register("fail_task", 10.0, lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    res = sch.run_due()
    assert len(res) == 2
    assert any(r["ok"] for r in res) and any(not r["ok"] for r in res)
    sch.set_paused("ok_task", True)
    assert len(sch.history()) == 2
    db.close()


# ---- 4-Axis Coverage Matrix ----
def test_4_axis_coverage_never_claims_full_when_evidence_missing():
    mat = compute_coverage_matrix({"hardware_inventory": "Verified", "tpm": "Permission denied", "secure_boot": "Unsupported"}, risk_score=30, evidence_confidence=0.6)
    assert mat["can_claim_fully_verified"] is False
    assert mat["verification_coverage"] < 1.0
    assert any("tpm:Permission denied" in g for g in mat["gaps"])


# ---- Offline Signed Update Manager ----
def _build_update_zip(path: Path, priv_pem: bytes, *, version: str = "1.4.0", category: str = "security_policy_update", payload_name: str = "rules.json", payload_bytes: bytes = b"{}", tamper_payload: bool = False, bad_sig: bool = False, extra_entry: str | None = None) -> Path:
    manifest = {"publisher": "Centorion Consultancies", "category": category, "version": version, "files": {payload_name: compute_sha256(payload_bytes)}}
    sig = sign_payload(priv_pem, canonical_json(manifest))
    if bad_sig:
        sig = "AAAA" + sig[4:]
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr("manifest.sig", sig)
        zf.writestr(payload_name, b"TAMPERED" if tamper_payload else payload_bytes)
        if extra_entry:
            zf.writestr(extra_entry, b"evil")
    return path


def test_offline_update_valid(tmp_path: Path):
    priv, pub = generate_ed25519_keypair()
    zp = _build_update_zip(tmp_path / "ok.zip", priv)
    res = verify_offline_update_package(zp, pub, current_version="1.3.0")
    assert res["valid"] is True and res["version"] == "1.4.0"


def test_offline_update_rejects_bad_sig_tamper_downgrade_and_traversal(tmp_path: Path):
    priv, pub = generate_ed25519_keypair()
    with pytest.raises(ValueError, match="Invalid publisher signature"):
        verify_offline_update_package(_build_update_zip(tmp_path / "bs.zip", priv, bad_sig=True), pub)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_offline_update_package(_build_update_zip(tmp_path / "tp.zip", priv, tamper_payload=True), pub)
    with pytest.raises(ValueError, match="Downgrade rejected"):
        verify_offline_update_package(_build_update_zip(tmp_path / "dg.zip", priv, version="1.0.0"), pub, current_version="1.3.0")
    with pytest.raises(ValueError, match="Unsafe path"):
        verify_offline_update_package(_build_update_zip(tmp_path / "tr.zip", priv, extra_entry="../escape.txt"), pub)


# ---- Multi-Agent mTLS Integration Test (1 console + 3 simulated agents + rogue cert + revoked cert) ----
def test_multi_agent_mtls_console_integration(tmp_path: Path):
    db = Database(tmp_path / "console.db", hmac_key=b"c" * 32)
    certs = CertificateManager(tmp_path / "certs")
    ca_cert, _ = certs.ensure_ca()
    srv_cert, srv_key, _ = certs.issue_cert("console-srv", is_server=True, dns_names=["localhost"], ip_addrs=["127.0.0.1"])
    em = EnrollmentManager(db, certs)

    agents = [em.enroll_agent(f"SIM-AGENT-{i}", f"SIM-AGENT-{i}") for i in (1, 2, 3)]
    rogue_cm = CertificateManager(tmp_path / "rogue_certs")
    rogue_cert, rogue_key, _ = rogue_cm.issue_cert("ROGUE-AGENT", is_server=False)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            try:
                acc = em.ingest_event_batch(body["endpoint_id"], body["events"])
                code, resp = 200, {"ok": True, "accepted": acc}
            except PermissionError as exc:
                code, resp = 403, {"ok": False, "error": str(exc)}
            data = json.dumps(resp).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(srv_cert), str(srv_key))
    ctx.load_verify_locations(cafile=str(ca_cert))
    ctx.verify_mode = ssl.CERT_REQUIRED

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    def _post(ep: str, events: list[dict], cert_p: str, key_p: str) -> dict:
        cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cctx.load_verify_locations(cafile=str(ca_cert))
        cctx.load_cert_chain(cert_p, key_p)
        req = urllib.request.Request(
            f"https://127.0.0.1:{port}/api/v1/events",
            data=json.dumps({"endpoint_id": ep, "events": events}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, context=cctx, timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    try:
        # 3 enrolled agents deliver + duplicate replay ignored
        for idx, ag in enumerate(agents, 1):
            r1 = _post(ag["endpoint_id"], [{"event_uuid": f"mtls-ev-{idx}", "summary": "Hello"}], ag["cert_path"], ag["key_path"])
            assert r1 == {"ok": True, "accepted": 1}
            r_dup = _post(ag["endpoint_id"], [{"event_uuid": f"mtls-ev-{idx}", "summary": "Dup"}], ag["cert_path"], ag["key_path"])
            assert r_dup == {"ok": True, "accepted": 0}

        # Untrusted/rogue certificate MUST fail TLS handshake (Windows TLS 1.3 may raise ConnectionResetError)
        with pytest.raises((ssl.SSLError, urllib.error.URLError, ConnectionResetError)):
            _post("ROGUE", [{"event_uuid": "bad", "summary": "x"}], str(rogue_cert), str(rogue_key))

        # Revoked enrolled agent MUST get HTTP 403 and valid agent 1 MUST still work afterward
        em.revoke_agent(agents[2]["endpoint_id"])
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            _post(agents[2]["endpoint_id"], [{"event_uuid": "after-rev", "summary": "blocked"}], agents[2]["cert_path"], agents[2]["key_path"])
        assert exc_info.value.code == 403
        exc_info.value.close()
        assert db.fetch_scalar("SELECT COUNT(*) FROM security_events WHERE event_uuid IN ('bad', 'after-rev')") == 0
        r_after = _post(agents[0]["endpoint_id"], [{"event_uuid": "mtls-ev-after", "summary": "still-alive"}], agents[0]["cert_path"], agents[0]["key_path"])
        assert r_after == {"ok": True, "accepted": 1}
    finally:
        httpd.shutdown()
        httpd.server_close()
        db.close()
