# Database Resource Audit (v1.3.0-RC3)

## Root Cause of the 9 Previously Reported `ResourceWarning` Messages
`cybershield/database/connection.py` stored per-thread `sqlite3.Connection` instances inside `threading.local()`. When background threads (`stage-b-enricher`, `ThreadingHTTPServer`, `QThread` workers) accessed SQLite, their connections were never tracked by the main thread — so calling `db.close()` only closed the calling thread's connection, leaving worker-thread connections open until GC.

## Deterministic Fix Implemented
- Added thread-safe `self._all_conns: set[sqlite3.Connection]` protected by `self._conn_lock`.
- Every connection opened on **any** thread is registered on creation and explicitly closed during `db.close()`.
- Added context manager support (`__enter__` / `__exit__`).
- Also closed `HTTPError` response body in `test_multi_agent_mtls_console_integration` to clean up the final test `SSLSocket` warning.

## Verification
- Ran `pytest -W error::ResourceWarning` (warnings treated as errors, NOT suppressed).
- **Result:** **0 SQLite `unclosed database` warnings** across all **66 passing tests**.
