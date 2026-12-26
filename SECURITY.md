# CyberShield Sentinel Pro — Security Policy & Boundaries

## Authorized Use Only
CyberShield Sentinel Pro operates solely on explicitly authorized organizational computers, connected hardware, and managed network infrastructure.

## Non-Goals & Prohibited Operations
- No automatic modification of router/switch/AP configurations.
- No automatic firmware flashing or unsupported firmware extraction.
- No automatic disabling of OS drivers, USB ports, or network interfaces.
- No keyboard input capture, password capture, private file access, camera/microphone recording, or personal communication inspection.
- No credential guessing, authentication bypass, intrusive network probing, or traffic interception.
- No arbitrary Python code execution from rule files (rules are strictly declarative JSON).
- No remote shell, arbitrary remote command execution, or hidden installation.
- No telemetry, cloud dependency, or external API calls.

## Secret Redaction
All router/switch/AP configuration importers pass content through `cybershield/security/secrets.py` **before** persisting to SQLite, displaying in the GUI, or exporting reports. Passwords, PSKs, WPA keys, SNMP community strings, private keys, API tokens, certificates' private material, and authorization headers are replaced with `[REDACTED]`.

## Tamper-Evident Event Chain Limitations
The SQLite database uses an HMAC-SHA256 hash chain over `security_events` and `administrative_audit`. A local attacker with full administrator privileges who can read the local HMAC key can recompute the chain. To protect against privileged tampering, export periodic audit digests offline or enable the Central Management Console over mTLS.

## Physical Tampering Limitations
Software cannot guarantee detection of completely passive hardware keyloggers, interposers that expose no extra digital interface, hidden circuit-board implants, or modified firmware that spoofs its own version/measurement without independent hardware-backed attestation (TPM / vendor-signed boot chain). Whenever evidence is unavailable, CyberShield Sentinel Pro explicitly labels the asset `VERIFICATION_UNAVAILABLE` or `PHYSICAL_INSPECTION_REQUIRED`.

## Reporting Security Issues
Internal security team: Centorion Consultancies Internal Security Operations.
