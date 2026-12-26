# CyberShield Sentinel Pro — Operator User Manual (`v1.4.0-SECURITY-RC18`)

## 1. Starting the Application
- **Portable Windows EXE:** Run `CyberShield-Sentinel-Pro.exe`.
- **From Source:** Run `python main.py` (GUI), `python agent_main.py` (headless agent), or `python console_main.py --port 8443` (optional mTLS central console).

## 2. First-Time Security Setup (`Security Setup` button)
1. Click **`Security Setup`** in the top-right bar.
2. Follow the **12-step wizard**: pick `standalone`, enter an administrator username & strong password (min 8 chars), optionally check **TOTP MFA** and **dual-administrator approval**, review key storage and backup directory, pick a policy profile, and click **Finish**.
3. Save the displayed **one-time recovery codes** (and **TOTP Seed** if MFA was enabled) **offline**.

## 3. Signing In & Locking (`Sign In / Lock` button)
- **Sign In:** Enter username, password, and 6-digit TOTP code (if enrolled).
- **Recover Password:** Click **`Recover with Code`**, enter a saved one-time recovery code, and set a new password.
- **Lock Session:** While signed in, click **`Sign In / Lock`** to lock sensitive UI actions without stopping background hardware monitoring.

## 4. Day-to-Day Monitoring Workflow
- **`01 Dashboard`:** Compact 12-card overview (every card is clickable), physical category & alert charts, and `2-second` auto-refreshing **Live Security Activity** (with **`Hide bus-change noise`** toggle and double-click event details).
- **`02 Live Monitoring`:** Full live event stream + **`Open Hardware Acceptance Wizard`** for guided physical USB insert/remove tests.
- **`03 Hardware Inventory`:** Default **`Physical Devices Only`** view (switch to **Expert** for raw Windows PnP entries), **`Clean Misclassified Labels`**, right-click **Approve / Restrict**, and double-click for the **12-tab Hardware Digital Passport**.
- **`04 USB Security`:** Default **`External Plugged-in USB Only`** view (collapses composite dongle sub-interfaces & hides disconnected ghosts).
- **`05 Network Inventory`:** Shows passive LAN neighbors discovered in your ARP table and the interactive **3D Graph View** (`Left-drag` rotate, `Right-drag/Shift+drag` pan, `Scroll` zoom, hover tooltip, click-to-inspect).
- **`10 Trusted Baselines` & `09 Hardware Integrity`:** Click **`Approve Current Endpoint as Baseline`** after reviewing devices. Compare live hardware (including per-slot RAM serial numbers!) against your signed baseline anytime.
- **`13 Security Alerts`:** Defaults to **`Open Alerts Only`**. Use **`Show:`** → **`Resolved / History`** to view solved alerts. Use tick boxes (`✓`), **`Select All`**, **`Resolve Selected`**, or **`Resolve All Low/Info`**.
- **`15 Device Approvals`:** Use tick boxes (`✓`), **`Select All`**, **`Approve Selected`**, **`Restrict Selected`**, or **`Mark Unreviewed`** (bulk transactional updates with full audit trail).
- **`20 System Health`:** Check collector health, database integrity, HMAC chains, key protection, MFA status, and backups.
- **`21 Settings`:** Configure theme (Dark/Light), scan interval (`>= 10 s`), retention days, and low-resource mode.
