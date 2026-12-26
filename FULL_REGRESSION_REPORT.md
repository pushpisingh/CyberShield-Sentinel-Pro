# Full Regression Report — CyberShield Sentinel Pro v1.4.0-SECURITY-RC2

Single-pass full test suite results (never combined from separate partial reruns).

## Environment
- **Host:** `DESKTOP-ARR0LSB` (`LENOVO 20351`, Windows 10 Enterprise LTSC 2021 `10.0.19044`, AMD64)
- **Python:** `3.14.11` | **pytest:** `9.2.0` | **PySide6:** `6.12.1` | **pytest-qt:** `4.5.0` | **pytest-cov:** `7.1.0`
- **Strict warning mode:** `-W error::ResourceWarning`

## Single-Pass Test Executions
| Run | Tests Collected | Passed | Failed | Skipped | Warnings | Duration | Coverage | Artifacts |
|---|---|---|---|---|---|---|---|---|
| RC1 Baseline | `102` | `102` | `0` | `0` | `0` | `97.36 s` | `82.04%` (`8,092` stmts) | `build/sprint10/baseline_junit.xml`, `baseline_cov.json` |
| **RC2 Final** | **`106`** | **`106`** | **`0`** | **`0`** | **`0`** | **`138.91 s`** | **`84.65%`** (`8,092` stmts, `39` files at `100%`) | `build/sprint10/final_junit.xml`, `final_cov.json` |

## Security-Critical Module Coverage (RC2 Final Single Pass)
| Module | Coverage |
|---|---|
| `cybershield/security/self_diagnostics.py` | `100.0%` |
| `cybershield/security/authentication.py` | `100.0%` |
| `cybershield/security/permissions.py` | `100.0%` |
| `cybershield/security/input_guards.py` | `97.7%` |
| `cybershield/security/runtime.py` | `96.9%` |
| `cybershield/security/encrypted_backup.py` | `95.5%` |
| `cybershield/security/dual_control.py` | `95.2%` |
| `cybershield/security/policy_signing.py` | `94.7%` |
| `cybershield/security/audit.py` | `94.6%` |
| `cybershield/security/validation.py` | `94.1%` |
| `cybershield/security/checkpoints.py` | `94.0%` |
| `cybershield/security/secrets.py` | `93.0%` |
| `cybershield/security/certificate_manager.py` | `91.7%` |
| `cybershield/security/admin_auth.py` | `91.4%` |
| `cybershield/security/app_integrity.py` | `90.6%` |
| `cybershield/security/crypto.py` | `90.4%` |
| `cybershield/security/offline_updater.py` | `90.2%` |
| `cybershield/security/key_manager.py` | `84.8%` |
| `cybershield/gui/widgets/enterprise_panel.py` | `89.0%` |
| `cybershield/gui/dialogs/security_dialogs.py` | `88.7%` |
| `cybershield/gui/widgets/security_command_center.py` | `79.4%` |
