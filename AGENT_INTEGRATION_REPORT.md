# Multi-Agent Integration Report (v1.3.0)

**Test Type:** Isolated **simulated** integration test (`tests/test_sprint4_mtls_and_enterprise.py::test_multi_agent_mtls_console_integration`). Physical multi-PC LAN testing is `VALIDATION_PENDING`.

Verified scenarios:
- 1 real TLS 1.2+ `ThreadingHTTPServer` enforcing mandatory ECDSA mTLS (`ssl.CERT_REQUIRED`)
- 3 simulated enrolled endpoint agents (`SIM-AGENT-1..3`) delivering event batches over mTLS
- Duplicate event replay deduplication (`accepted: 0` on replay)
- Untrusted/rogue client certificate rejected during TLS handshake (`SSLError` / `URLError`)
- Revoked agent rejected with **HTTP `403`**
