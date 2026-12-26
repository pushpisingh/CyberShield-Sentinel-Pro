"""CyberShield Sentinel Pro — Optional Internal LAN mTLS Central Management Console."""

from __future__ import annotations

import argparse
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cybershield.core.config import load_config
from cybershield.core.logging_config import setup_logging
from cybershield.database.connection import Database
from cybershield.management.enrollment import EnrollmentManager
from cybershield.security.audit import AuditLogger
from cybershield.security.certificate_manager import CertificateManager
from cybershield.security.crypto import load_or_create_hmac_key
from cybershield.security.input_guards import parse_safe_json
from cybershield.security.runtime import SecurityRuntime


def create_console_server(
    host: str,
    port: int,
    db: Database,
    certs: CertificateManager,
    enrollment: EnrollmentManager,
    sec_runtime: SecurityRuntime,
    *,
    logger: Any = None,
) -> tuple[ThreadingHTTPServer, dict[str, int]]:
    """Create mTLS central console server with peer identity checks and server-side rejection stats."""
    ca_cert, _ca_key = certs.ensure_ca()
    srv_cert, srv_key, _ = certs.issue_cert("cybershield-console", is_server=True, dns_names=["localhost"], ip_addrs=[host])
    stats = {"accepted_batches": 0, "rejected_auth": 0, "rejected_malformed": 0, "checkpoints_received": 0}

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            payload = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/v1/health":
                self._send_json(200, {
                    "ok": True,
                    "manifest_status": sec_runtime.last_manifest_result.get("status"),
                    "stats": dict(stats),
                })
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 5 * 1024 * 1024:
                stats["rejected_malformed"] += 1
                self._send_json(400, {"ok": False, "error": "invalid_content_length"})
                return
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                body = parse_safe_json(raw)
                if not isinstance(body, dict):
                    raise ValueError("Expected JSON object.")
            except Exception as exc:
                stats["rejected_malformed"] += 1
                self._send_json(400, {"ok": False, "error": str(exc)})
                return

            # Inspect peer certificate CN when available to bind endpoint identity
            peer_cn = None
            try:
                peercert = self.connection.getpeercert()
                if peercert:
                    for rdn in peercert.get("subject", ()):
                        for k, v in rdn:
                            if k == "commonName":
                                peer_cn = v
            except Exception:
                peer_cn = None

            if self.path == "/api/v1/events":
                try:
                    ep_id = str(body["endpoint_id"])
                    if peer_cn and peer_cn != ep_id:
                        stats["rejected_auth"] += 1
                        sec_runtime.audit.record(peer_cn, "console_identity_mismatch", "mtls_console", ep_id)
                        self._send_json(403, {"ok": False, "error": f"Certificate identity '{peer_cn}' does not match endpoint '{ep_id}'."})
                        return
                    accepted = enrollment.ingest_event_batch(ep_id, body.get("events", []))
                    stats["accepted_batches"] += 1
                    self._send_json(200, {"ok": True, "accepted": accepted})
                except PermissionError as exc:
                    stats["rejected_auth"] += 1
                    sec_runtime.audit.record(peer_cn or "unknown", "console_auth_rejected", "mtls_console", str(body.get("endpoint_id", "")), {"reason": str(exc)})
                    self._send_json(403, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    stats["rejected_malformed"] += 1
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            if self.path == "/api/v1/checkpoint":
                try:
                    ep_id = str(body["endpoint_id"])
                    if peer_cn and peer_cn != ep_id:
                        stats["rejected_auth"] += 1
                        self._send_json(403, {"ok": False, "error": "Certificate identity mismatch."})
                        return
                    row = db.fetch_one("SELECT status FROM agent_enrollment WHERE endpoint_id = ?", (ep_id,))
                    if not row or row["status"] != "enrolled":
                        stats["rejected_auth"] += 1
                        self._send_json(403, {"ok": False, "error": "Endpoint not enrolled or revoked."})
                        return
                    stats["checkpoints_received"] += 1
                    sec_runtime.audit.record(ep_id, "console_checkpoint_received", "evidence_checkpoint", ep_id)
                    self._send_json(200, {"ok": True, "stored": "console_audit"})
                except Exception as exc:
                    stats["rejected_malformed"] += 1
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            self._send_json(404, {"ok": False, "error": "not_found"})

        def log_message(self, format, *args) -> None:  # noqa: A002
            if logger:
                logger.info("%s - %s", self.address_string(), format % args)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
    ctx.load_verify_locations(cafile=str(ca_cert))
    ctx.verify_mode = ssl.CERT_REQUIRED

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd, stats


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberShield Sentinel Pro Central LAN Management Console (mTLS)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default loopback 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443, help="Listening port (default 8443)")
    args = parser.parse_args()

    cfg = load_config()
    logger = setup_logging(cfg, name="cybershield.console")
    hmac_key = load_or_create_hmac_key(cfg.keys_path / "hmac_chain.key")
    db = Database(cfg.db_path, hmac_key=hmac_key)
    audit = AuditLogger(db, hmac_key=hmac_key)
    certs = CertificateManager(cfg.certs_path)
    enrollment = EnrollmentManager(db, certs)
    sec_runtime = SecurityRuntime(cfg, db, audit, endpoint_id="central-console")

    httpd, _stats = create_console_server(args.host, args.port, db, certs, enrollment, sec_runtime, logger=logger)
    print(f"CyberShield Central Console (mTLS) listening on https://{args.host}:{httpd.server_address[1]}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
