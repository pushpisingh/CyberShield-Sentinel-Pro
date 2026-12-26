# Background Service Acceptance Status (v1.3.0-RC3)

- **Headless Agent (`agent_main.py`)**: Independent of GUI; uses authenticated loopback IPC with timestamp freshness (±60 s) and nonce replay protection.
- **Windows SCM Wrapper (`cybershield/services/windows_service.py`)**: Implemented with explicit `install` / `start` / `stop` / `remove` commands (never auto-installed without admin authorization).
- **Linux `systemd` Unit (`packaging/cybershield-agent.service`)**: Hardened template (`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`).
- **Pending Live Scenarios:** Full Windows SCM service installation, user logout/reboot persistence, and sleep/resume live physical test remain `PENDING_PHYSICAL_TEST` (no unauthorized privileged service installed automatically).
