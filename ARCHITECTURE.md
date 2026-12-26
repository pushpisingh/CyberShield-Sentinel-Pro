# CyberShield Sentinel Pro — Architecture Specification

**Organization:** Centorion Consultancies  
**Version:** 1.0.0  
**Mode:** Offline-First, Read-Only Default, Cross-Platform (Windows / Linux)

## 1. Architectural Principles

1. **Zero Cloud / Zero Telemetry**: All collection, normalization, baseline comparison, rule evaluation, risk scoring, intelligence, and reporting execute locally.
2. **Read-Only by Default**: Never modifies router configs, firmware, OS security policies, or hardware drivers automatically.
3. **GUI-Independent Background Agent**: `agent_main.py` owns hardware collection, event processing, database writes, and rule evaluation. `main.py` (PySide6 Qt Widgets GUI) reads SQLite and communicates with the agent over authenticated local IPC (`127.0.0.1` loopback or Unix domain socket/named pipe).
4. **Evidence Epistemology**: Every finding separates:
   - **Verified Fact** (direct OS/cryptographic measurement)
   - **Observed Change** (delta between two observations or against baseline)
   - **Suspected Condition** (rule/anomaly inference requiring review)
   - **Unavailable Evidence** (sensor/interface/permission missing — never reported as "secure")
5. **Trusted Hardware Baseline Engine at the Core**: Every collector, router adapter, firmware verifier, and rule links back to an immutable, versioned, administrator-approved baseline with SHA-256 integrity digest and optional Ed25519 signature.
6. **Lightweight for Legacy Hardware**: Targets Lenovo IdeaPad G50-70 class systems (Core i3-4030U, 16 GB RAM, HDD, Windows 10 / Linux). Bounded queues, WAL-mode SQLite, lazy paginated GUI tables, native `QPainter` charts (no WebEngine/Chromium), low-resource mode.

## 2. Layered Module Architecture

```
+----------------------------------------------------------------------+
|  Presentation Layer: PySide6 Qt Widgets (22 modules, Dark/Light)     |
|  main.py  |  Tray  |  QPainter Charts  |  Local IPC Client           |
+----------------------------------------------------------------------+
                                | (local IPC / read-only WAL queries)
+----------------------------------------------------------------------+
|  Service & Management Layer                                          |
|  agent_main.py | services/agent.py | notifications | local_ipc       |
|  console_main.py | management/ (mTLS LAN console, enrollment, queue) |
+----------------------------------------------------------------------+
                                |
+----------------------------------------------------------------------+
|  Domain Engines                                                      |
|  hardware/        inventory, identity, topology, usb, bt, tracker    |
|  integrity/       baseline_manager, baseline_comparison,             |
|                   hardware_integrity, config_integrity,              |
|                   firmware_evidence, firmware_verification,          |
|                   attestation, physical_inspection                   |
|  infrastructure/  router/switch/AP managers, importer, normalizer,   |
|                   diff, adapters (json/xml/text/csv/generic)         |
|  network/         inventory, neighbor_observer, interface_monitor,   |
|                   vendor_lookup (offline OUI), infrastructure_import |
|  intelligence/    rule_engine, risk_engine, correlation_engine,      |
|                   anomaly_engine, evidence_engine                    |
|  reports/         pdf (ReportLab), csv, json, html (redaction)       |
+----------------------------------------------------------------------+
                                |
+----------------------------------------------------------------------+
|  Data & Security Layer                                               |
|  database/        SQLite WAL, foreign keys, migrations,              |
|                   coordinated writer queue, backup, retention        |
|  security/        HMAC tamper-evident event chain, Ed25519 signing,  |
|                   secret redaction, path/input validation, RBAC,     |
|                   audit log, mTLS certificate manager                |
+----------------------------------------------------------------------+
                                |
+----------------------------------------------------------------------+
|  Cross-Platform Collectors (read-only, normalized DeviceRecord)      |
|  collectors/windows/        CIM/WMI, SetupAPI/PnP, EventLog, IPHelp  |
|  collectors/linux/          pyudev, sysfs, procfs, pyroute2, BlueZ   |
|  collectors/infrastructure/ offline imports, read-only SNMPv3/API    |
+----------------------------------------------------------------------+
```

## 3. Core Data Contracts

- `DeviceRecord`: Normalized hardware record with optional/nullable fields (never fabricated).
- `ObservationEvent`: UTC-timestamped event with `certainty` (`confirmed` | `inferred` | `unavailable`), deduplication key, and parent/child lineage.
- `TrustedBaseline`: Versioned snapshot with explicit approving admin, category (`manufacturer_ref`, `org_approved`, `initial_observed`, `previous_approved`, `temp_maintenance`), SHA-256 digest, and optional Ed25519 signature.
- `ConfigDiff`: Ordered, secret-redacted parameter difference between approved and current configuration snapshots, with dynamic fields normalized out.
- `FirmwareVerificationResult`: Separate statuses for reference package authenticity, installed firmware version, installed measurement, hardware attestation, and configuration integrity.
- `RiskAssessment`: Score 0–100, separate `confidence` (0.0–1.0), triggered rules list, and full calculation breakdown.

## 4. Tamper-Evident Logging Limits

Events and administrative audit rows are chained via HMAC-SHA256 (`prev_hash` + canonical JSON payload) using a local key stored in OS-protected storage (DPAPI on Windows where available, `0600` file otherwise). This detects accidental corruption and casual editing of the SQLite file; it **cannot** stop a local administrator with full access to both the database and the key host from rewriting the entire chain unless backups/hashes are exported off-host or synced to the Central Management Console.
