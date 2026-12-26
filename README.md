# CyberShield Sentinel Pro

**Offline-First Hardware Integrity, USB Security, Network Asset Visibility & Endpoint Device Monitoring**  
*Built by Centorion Consultancies • Current Release: `v1.4.0-SECURITY-RC18` • Python 3.11+ • PySide6 • SQLite WAL*

> **Know what is plugged into your computer, what changed while you were away, and what you can actually prove — with 100% offline operation, zero cloud, zero telemetry, and zero external AI.**

---

## Screenshots

*Sanitized screenshots from CyberShield Sentinel Pro `v1.4.0-SECURITY-RC18` (`DEMO-PC`, LAN hosts/MACs redacted).*

### Security Operations Dashboard
![Security Operations Dashboard](docs/screenshots/dashboard.jpg)

### Network Inventory & Interactive 3D Device Relationship Map
![Network Inventory and 3D Device Relationship Map](docs/screenshots/network-3d-map.jpg)

### Security Alerts (Bulk Triage Checkboxes & Open-Alerts-Only Filter)
![Security Alerts](docs/screenshots/security-alerts.jpg)

---

## Why CyberShield Sentinel Pro?

Most endpoint security tools need the cloud, heavy RAM, subscriptions, and send telemetry off your machine. **CyberShield Sentinel Pro** takes the opposite approach:

- **100% Offline & Private** — No cloud services, no telemetry, no ads, no external APIs, no internet required.
- **Read-Only by Default** — Never silently alters router configs, firmware, drivers, or OS security settings.
- **Evidence-First Integrity** — Clearly separates *verified facts*, *observed changes*, *suspected conditions*, and *unavailable evidence* (never labels a device "secure" just because nothing suspicious was seen).
- **Real-Time Native Detection** — Instant Windows `WM_DEVICECHANGE` (hidden top-level window + `RegisterDeviceNotificationW`) and Linux `pyudev` monitoring paired with periodic reconciliation recovery.
- **Tamper-Evident Audit Trails** — Append-only **HMAC-SHA256** event & enrichment chains, signed **Ed25519** hardware baselines, independent checkpoints, and AES-256-GCM encrypted backups.
- **Lightweight on Older Hardware** — Engineered for legacy laptops (tested on Intel Core i3-4030U, 16 GB RAM, mechanical HDD) with ~`97 MB` GUI RSS, ~`45 MB` background agent RSS, and **no Electron / no WebEngine / no GPU required**.

---

## Key Features at a Glance

| Capability | Details |
|---|---|
| **22 Desktop Modules** | Dashboard, Live Monitoring, Hardware Inventory, USB Security, Network Inventory & 3D Map, Router Security, Switch & APs, Firmware Integrity, Hardware Integrity, Trusted Baselines, Bluetooth Security, Physical Inspections, Security Alerts, Investigation Center, Device Approvals, Security Policies, Event History, Endpoint Management, Reports, System Health, Settings, About |
| **Smart Physical Counting** | Distinguishes **real plugged-in external USB devices** from internal laptop hubs/webcams/Bluetooth, `ACPI` PS/2 keyboards/touchpads, composite child `MI_`/`Col` interfaces, and raw `\\?\...` path duplicates |
| **Interactive 3D Topology Map** | Pure native `QPainter` pseudo-3D orbital graph (`Left-drag` rotate, `Right-drag`/`Shift+drag` pan, `Scroll` zoom, hover info cards, click-to-inspect, `Auto-Rotate`, `2D Top`, `Reset 3D`, `Physical Only`) showing your PC, USB, Bluetooth, Internal PC, and ARP-table LAN neighbors |
| **RAM / Component Swap Detection** | Captures per-slot (`DIMM0`/`DIMM2`) serial numbers, brand, model, capacity, and speed — flags swapped sticks even when the capacity (e.g. 8 GB → 8 GB) stays identical |
| **72 Security Rules** | Declarative offline rule engine (hardware, USB, firmware, routers, network, monitoring gaps) with `SYS002` deduplication so missing TPM/Secure Boot chips don't spam alerts hourly |
| **Bulk Multi-Select Workflows** | Tick boxes (`✓`), `Select All`, `Clear`, `Ctrl`/`Shift` multi-select, right-click **Approve / Restrict**, **`Resolve All Low/Info`**, and **Open-Alerts-Only** default filtering |
| **Offline RBAC + MFA** | 12-step First-Run Security Setup Wizard, offline RFC 6238 **TOTP MFA**, one-time recovery codes, optional **dual-administrator approval**, and DPAPI key protection |
| **Router & Switch Config Integrity** | 14 modular read-only infrastructure adapters with secret redaction and configuration drift comparison |
| **Hardware Acceptance Wizard** | Guided physical USB cycle testing with `CLASSIFICATION_PENDING` async correlation, parent/child `USB#` + `USBSTOR#` lifecycle grouping, `Retry Failed Cycle`, and privacy-preserving JSONL diagnostics |
| **Offline Reports & Backups** | Export **PDF** and **CSV** reports (with optional ID redaction), SHA-256 verified backups, and encrypted backup/restore |

---

## Quick Start

### Option A — Run from Source (Windows / Linux)

**Prerequisites:** Python `3.11` or newer (tested on Python `3.14.11` Windows 10 x64).

```powershell
# 1. Clone the repository
git clone https://github.com/pushpisingh/CyberShield-Sentinel-Pro.git
cd CyberShield-Sentinel-Pro

# 2. Install platform dependencies
python -m pip install -r requirements-windows.txt   # Windows 10 / 11
# OR on Linux (Ubuntu / Debian / Kali / Parrot / Mint):
python -m pip install -r requirements-linux.txt

# 3. Optional: development & test dependencies
python -m pip install -r requirements-dev.txt
```

**Launch modes:**

```powershell
# Standalone Desktop GUI (includes built-in live monitoring)
python main.py

# Headless Background Endpoint Agent (IPC on 127.0.0.1:49173)
python agent_main.py

# Optional Central LAN Management Console (mTLS on port 8443)
python console_main.py --host 127.0.0.1 --port 8443
```

### Option B — Run Pre-Built Windows Standalone / Portable ZIP
Extract the `CyberShield-Sentinel-Pro-1.4.0-SECURITY-RC18-Portable-x64.zip` release asset and run:
```
CyberShield-Sentinel-Pro.exe
```
*(No Python installation required. Note: development builds are currently unsigned — see [Known Limitations](#honest-limitations).)*

---

## How to Use (5-Minute First-Time Walkthrough)

1. **Secure the App (`Security Setup`)**  
   Click **`Security Setup`** in the top-right bar to run the **12-step offline wizard**: choose `standalone`, create your administrator username & password (min 8 chars — *no default password exists*), optionally enable offline **TOTP MFA** and **dual-admin approval**, and **save your one-time recovery codes offline**.
2. **Use `Sign In / Lock`**  
   - **Signed out:** Enter your username, password, and 6-digit TOTP code (if enabled). Use **`Recover with Code`** if you ever lose your password.
   - **Signed in:** Click **`Sign In / Lock`** to lock the UI while **background hardware monitoring keeps running**.
3. **Clean & Review Inventory (`03 Hardware Inventory` & `04 USB Security`)**  
   - Default view shows **Physical Devices Only** / **External Plugged-in USB Only** (switch to **Expert** view anytime to inspect every raw Windows PnP interface).
   - Click **`Clean Misclassified Labels`** once if upgrading from an older database.
   - Double-click any device to open its **12-tab Hardware Digital Passport**.
4. **Approve Known Devices (`15 Device Approvals`)**  
   - Use **tick boxes (`✓`)**, **`Select All`**, or `Ctrl`/`Shift`-click, then click **`Approve Selected`** or **`Restrict Selected`** (you can also right-click any row in `03 Hardware Inventory` or `04 USB Security`).
5. **Save a Signed Baseline (`10 Trusted Baselines`)**  
   - Unplug anything untrusted, then click **`Approve Current Endpoint as Baseline`**.
   - Check **`09 Hardware Integrity`** anytime to detect added, removed, replaced, or identity-changed hardware (including swapped RAM sticks!).
6. **Triage Alerts (`13 Security Alerts`)**  
   - Defaults to **`Open Alerts Only`** so clicking **`Open Alerts`** on the Dashboard shows strictly active items. Switch **`Show:`** → **`Resolved / History`** to review solved alerts anytime. Use **`Resolve All Low/Info`** for quick initial cleanup.
7. **Explore Your Network in 3D (`05 Network Inventory`)**  
   - Lists passive LAN neighbors observed via your ARP table and renders the interactive **3D Graph View** — drag the splitter upward, **left-drag** to orbit in 3D, **right-drag / Shift+drag** to pan, **scroll** to zoom, and hover/click nodes to inspect.
8. **Test Live USB Detection (`02 Live Monitoring` → `Open Hardware Acceptance Wizard`)**  
   - Run guided physical insert/remove cycle checks with automatic `750 ms` refresh, **`Retry Failed Cycle`**, expandable copyable full paths, and privacy-preserving diagnostics (`logs/acceptance_diagnostics.jsonl`).

---

## Architecture Overview

```mermaid
flowchart LR
    WIN["Windows WM_DEVICECHANGE + WMI"] --> DISP["HardwareEventDispatcher"]
    LIN["Linux pyudev + sysfs"] --> DISP
    DISP --> PIPE["TwoStageEventPipeline (Stage A sync + Stage B async)"]
    PIPE --> DB[("SQLite WAL + HMAC-SHA256 Chains")]
    PIPE --> RULES["Declarative Rule Engine (72 rules)"]
    RULES --> ALERTS["Security Alerts + Local Notifications"]
    DB --> GUI["PySide6 Desktop GUI (22 Modules + 3D Map)"]
    DB --> IPC["Authenticated Local IPC"]
    IPC --> CON["Optional mTLS Central Console"]
```

- **Local data directory (Windows):** `%LOCALAPPDATA%\CentorionConsultancies\CyberShieldSentinelPro`
- **Scan vs Live Detection:** USB plug/unplug events arrive **in milliseconds** via native OS notifications. Periodic reconciliation scans default to **`30 s`** (min `10 s`, configurable in `21 Settings`) so full WMI scans never overload HDD-based laptops. The **Dashboard & Live Monitoring** UI refreshes from local SQLite every **`2 s`** (never wiping checkboxes on Alerts/Approvals).

---

## Running Tests & Building Executables

```powershell
# Run automated test suite (strict ResourceWarning check)
pytest tests -q -W error::ResourceWarning

# Run production 1,000-observation event pipeline benchmark
python -m scripts.production_event_benchmark --observations 1000

# Build Windows executables with PyInstaller (using isolated build venv)
.\.build_venv\Scripts\pyinstaller.exe --noconfirm --clean packaging\CyberShield-Sentinel-Pro.spec
.\.build_venv\Scripts\pyinstaller.exe --noconfirm --clean packaging\CyberShield-Agent.spec
.\.build_venv\Scripts\pyinstaller.exe --noconfirm --clean packaging\CyberShield-Console.spec
```

### Latest Verified Engineering Metrics
- **Full single-pass pytest (RC15 baseline):** `176 passed / 0 failed / 0 skipped / 0 warnings` (`82.53%` coverage across `10,398` statements)
- **Immutable independent regression suites (RC15):** `40 / 40` passed (`0` ResourceWarnings)
- **Production benchmark (RC12, 1,000 obs):** `62.8 obs/sec`, `35.11 MB` RSS, `0` dropped, both HMAC chains verified
- **Compiled Windows 10 smoke (RC18, Unicode path):** GUI `6.43 MB` EXE / `2.91 s` ready / `97.36 MB` RSS / `54` tables | Agent `3.09 MB` | Console `3.87 MB`
- **Targeted RC18 tests:** `7 passed / 0 failed / 0 warnings`

---

## Honest Limitations

CyberShield Sentinel Pro intentionally documents what it *cannot* guarantee:
- **Unsigned dev builds:** No Authenticode / GPG production code-signing certificate is bundled yet.
- **Live DB confidentiality:** Live SQLite WAL is unencrypted at rest (use BitLocker/LUKS plus the built-in AES-256-GCM encrypted backup workflow).
- **Hardware TPM `LEVEL_A`:** Current Windows builds default to `LEVEL_B_OS_PROTECTED` (DPAPI) until validated on an elevated TPM 2.0 host.
- **Physical `G2` acceptance, Linux live host testing, installer compilers (`ISCC`/`makensis`/`dpkg-deb`), and 1M-event / 24h endurance:** Tracked honestly in [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).
- **Local administrator boundary & passive hardware implants:** A compromised OS administrator controlling the host can alter local files, and software cannot see completely passive hardware interposers exposing no digital interface.

---

## Documentation Index

- [USER_MANUAL.md](USER_MANUAL.md) — Step-by-step operator guide
- [INSTALLATION.md](INSTALLATION.md) / [OFFLINE_INSTALLATION_GUIDE.md](OFFLINE_INSTALLATION_GUIDE.md) — Setup & air-gapped deployment
- [ARCHITECTURE.md](ARCHITECTURE.md) — System design & data flow
- [SECURITY.md](SECURITY.md) / [THREAT_MODEL.md](THREAT_MODEL.md) — Security boundaries & threat model
- [AUTHENTICATION_SECURITY.md](AUTHENTICATION_SECURITY.md) / [MFA_RECOVERY.md](MFA_RECOVERY.md) — Offline RBAC, TOTP & recovery
- [FIRMWARE_VERIFICATION.md](FIRMWARE_VERIFICATION.md) / [ROUTER_COMPATIBILITY.md](ROUTER_COMPATIBILITY.md) — Infrastructure integrity
- [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) — Honest release limitations
- [CHANGELOG.md](CHANGELOG.md) — Complete release history

---

## Commercial Licensing

CyberShield Sentinel Pro is available under a proprietary commercial license:

| Package | Price | Scope |
|---|---:|---|
| Individual endpoint | ₹999 | 1 endpoint, 1 year |
| Small organization | ₹4,999 | Up to 25 endpoints, 1 year |
| Enterprise | ₹9,999 | Up to 100 endpoints, 1 year |

For a license, pay the selected package using one of these routes:

- UPI: `pushpender295@ptaxis`
- USDT: TRON/TRC20 `TJgyWbtYYbXCdPw7ysPZXzafijiAQRqmh2`
- ETH: Ethereum/ERC20 `0xd6509a521463a4dad62976f19804074424af3973`
- WLD: World Chain `0xd6509a521463a4dad62976f19804074424af3973`

Then send the Payment Transaction ID or hash, selected package, organization name, and intended endpoint count through a [GitHub issue](https://github.com/pushpisingh/CyberShield-Sentinel-Pro/issues/new). Access and license terms are confirmed after payment verification.

This listing is for the Windows portable release. The public bundle remains unsigned and requires checksum verification. Product limitations are disclosed in [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

---

## License & Notice

**Proprietary — Centorion Consultancies.** All rights reserved unless a separate open-source license file is explicitly added by the organization.  
Use only on authorized organizational endpoints and network equipment.
