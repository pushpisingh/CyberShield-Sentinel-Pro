# Firmware Verification Guide & Evidence Separation

CyberShield Sentinel Pro **never** combines separate evidence types into a misleading single "verified" badge.

| Evidence Layer | What It Proves | What It Does NOT Prove |
|---|---|---|
| **A. Manufacturer Reference Package** | Downloaded file matches vendor SHA-256 / Ed25519 signature | Does NOT prove the firmware is installed on the device |
| **B. Installed Firmware Version** | Reported version matches approved baseline version | Does NOT prove the firmware contents are unmodified |
| **C. Installed Firmware Measurement** | Independent cryptographic hash matches approved measurement | Depends on trustworthy measurement source |
| **D. Hardware-Backed Attestation** | TPM / Secure Boot state reported by platform firmware | May be unavailable on legacy BIOS or non-elevated accounts |
| **E. Configuration Integrity** | Exported settings match approved golden configuration | Does NOT prove firmware authenticity |

## Verification Outcomes
`VERIFIED` / `REFERENCE_VERIFIED`, `VERSION_MATCH_ONLY`, `MEASUREMENT_MATCH`, `MEASUREMENT_MISMATCH`, `SIGNATURE_INVALID`, `UNEXPECTED_VERSION`, `VERIFICATION_UNAVAILABLE`, `EVIDENCE_STALE` / `EVIDENCE_EXPIRED`, `PHYSICAL_INSPECTION_REQUIRED`.

CyberShield Sentinel Pro never performs automatic firmware flashing or unsupported firmware extraction.
