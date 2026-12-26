# Dual-Administrator Approval Guide — v1.4.0-SECURITY-RC1

## Overview
`DualControlManager` (`cybershield/security/dual_control.py`, persisted in SQLite `dual_control_requests`) provides optional two-person authorization for high-impact administrative changes while keeping single-administrator standalone installations usable.

## Supported Operations
- `policy_change`
- `baseline_replace`
- `privilege_elevation`
- `monitoring_exception`
- `sensitive_export`
- `backup_restore`
- `ca_replacement`
- `update_approval`

## Enforced Security Invariants
1. **No self-approval:** `approver.lower() == requester.lower()` raises `PermissionError`.
2. **Expiration check:** Requests past `expires_at` transition to `expired` and cannot be approved or executed.
3. **Finality:** Already `approved`, `rejected`, or `executed` requests cannot be re-decided.
4. **Parameter-hash binding:** `payload_sha256` binds the approval to the exact `operation` and canonical `changes` dictionary. `verify_approved_binding()` rejects execution if any parameter changed after approval.
5. **Audit trail:** Submission, approval, rejection, and execution are recorded in the HMAC-chained `administrative_audit` table.
