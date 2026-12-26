# Windows Pilot Operator Acceptance Checklist — CyberShield Sentinel Pro v1.4.0-SECURITY-RC9

**Status:** `G2_PENDING` *(Requires authorized human operator + physical USB flash drive + negative-control peripheral)*

> Automatic OS receipt (`automatic_receipt_verified`) confirms collector delivery only and **never** substitutes for operator confirmation (`operator_confirmed`).

## Pre-Flight Checks
- [ ] Launch compiled `CyberShield-Agent.exe` (or confirm running via `ping` IPC).
- [ ] Launch compiled `CyberShield-Sentinel-Pro.exe` in `managed_gui` mode and verify `TopBar` shows no overlap at `1366×768` / `1920×1080` (`100%` and `125%`).
- [ ] Open **Live Monitoring → Open Hardware Acceptance Wizard**.
- [ ] Confirm **Monitoring State** shows `native_monitoring_registered_waiting_first_event` (or `native_monitoring_active`).
- [ ] Confirm **Operator Confirmed (G2)** displays `Pending`.

## Automated + Human 20-Cycle Test (`USB flash drive`)
- [ ] Select Category: `USB flash drive`, Target Cycles: `20`, Mode: `physical`.
- [ ] Click **Start** and record `Run ID` (`test_run_uuid`): `__________________________`.
- [ ] Execute 20 distinct physical insert → wait for `WAITING_FOR_REMOVAL` → safe remove → wait for `WAITING_FOR_INSERTION` cycles:

| Cycle | Physical Insert Time | Physical Remove Time | Event UUIDs (Arr / Rem) | Session UUID | Verified Credit? | Notes |
|---:|---|---|---|---|---|---|
| 1–20 | *(record each cycle)* | | | | [ ] | |

## Negative Control Peripheral
- [ ] Insert and remove an unrelated peripheral (e.g., USB mouse, keyboard, webcam, or USB optical drive) during an active `USB flash drive` run.
- [ ] Confirm **Verified Count** does **NOT** increment and **Last Rejection** shows `unrelated_category` / `CATEGORY_UNKNOWN`.

## Restart Recovery Verification
- [ ] Pause mid-run, stop and restart `CyberShield-Agent.exe`, click **Resume** in `AcceptanceControlDialog`.
- [ ] Confirm **Run ID** and **Verified Count** match prior state before restart.

## Post-Run Evidence Audit
- [ ] Verify `security_events` HMAC chain (`OK`), `event_enrichments` HMAC chain (`OK`), and `event_session_links` rows exist for every credited cycle.
- [ ] Export `PHYSICAL_ACCEPTANCE_RESULTS.md` and compare against operator log: zero false credits, zero lost pairs.
- [ ] Record human sign-off separately: Operator: `______________` | Date: `__________` | Verdict: `PENDING`
