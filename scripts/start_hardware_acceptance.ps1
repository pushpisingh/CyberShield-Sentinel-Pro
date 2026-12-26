# Launch CyberShield Sentinel Pro Hardware Acceptance Workflow
# Prefers an existing running background agent via authenticated IPC (never spawns a duplicate collector
# and never terminates a service it did not start).
param(
    [string]$Category = "USB flash drive",
    [ValidateRange(1, 100)]
    [int]$Cycles = 20,
    [ValidateRange(1, 86400)]
    [int]$TimeoutSec = 120,
    [ValidateSet("physical", "synthetic")]
    [string]$Mode = "physical",
    [string]$DataDir = "",
    [string]$PythonPath = "",
    [switch]$DryRun
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

# Resolve Python interpreter portably (no user-specific hardcoded paths)
if ($PythonPath -and (Test-Path -LiteralPath $PythonPath)) {
    $Py = $PythonPath
} elseif (Test-Path -LiteralPath (Join-Path $Root ".venv\Scripts\python.exe")) {
    $Py = Join-Path $Root ".venv\Scripts\python.exe"
} elseif (Test-Path -LiteralPath (Join-Path $Root ".build_venv\Scripts\python.exe")) {
    $Py = Join-Path $Root ".build_venv\Scripts\python.exe"
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $Py = (Get-Command python).Source
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $Py = (Get-Command py).Source
} else {
    throw "Python interpreter not found. Pass -PythonPath explicitly."
}

$env:PYTHONPATH = $Root
if ($DataDir) {
    $env:CYBERSHIELD_DATA_DIR = $DataDir
}

# Read application version dynamically from package source
$AppVersion = (& $Py -c "import cybershield; print(cybershield.__version__)").Trim()
Write-Output "Starting CyberShield Sentinel Pro v$AppVersion Hardware Acceptance..."
Write-Output "Category: $Category | Mode: $Mode | Target cycles: $Cycles | Timeout: $TimeoutSec s"

$RunnerPy = @'
import json, os, sys, time
from pathlib import Path
from cybershield.core.config import load_config
from cybershield.services.local_ipc import send_ipc_command

category, cycles_s, timeout_s, mode, dry_run_s = sys.argv[1:6]
cycles = int(cycles_s)
timeout_sec = int(timeout_s)
dry_run = dry_run_s.lower() == "true"

cfg = load_config()
tok_path = cfg.keys_path / "ipc.token"
active_agent = False
tok = ""
if tok_path.is_file():
    try:
        tok = tok_path.read_text(encoding="utf-8").strip()
        resp = send_ipc_command(cfg.ipc_host, cfg.ipc_port, tok, "ping", timeout=2.0)
        active_agent = bool(resp.get("ok"))
    except Exception:
        active_agent = False

if dry_run:
    print(json.dumps({
        "dry_run": True,
        "mode": "managed_ipc" if active_agent else "standalone",
        "data_dir": str(cfg.data_path),
        "category": category,
        "cycles": cycles,
        "active_agent_detected": active_agent,
    }, indent=2))
    raise SystemExit(0)

if active_agent:
    print("Connected to active monitoring agent via authenticated IPC (no duplicate collector started).")
    start_resp = send_ipc_command(cfg.ipc_host, cfg.ipc_port, tok, "acceptance_start", {
        "category": category,
        "cycles": cycles,
        "mode": mode,
    }, timeout=5.0)
    if not start_resp.get("ok"):
        print(json.dumps(start_resp, indent=2), file=sys.stderr)
        raise SystemExit(2)
    print("MONITORING_STATUS=", json.dumps(start_resp.get("monitoring_status"), indent=2))
    deadline = time.monotonic() + timeout_sec
    last_snap = start_resp.get("acceptance")
    try:
        while time.monotonic() < deadline:
            time.sleep(1.0)
            st = send_ipc_command(cfg.ipc_host, cfg.ipc_port, tok, "acceptance_status", timeout=3.0)
            if not st.get("ok"):
                print("IPC_ERROR=", st, file=sys.stderr)
                break
            last_snap = st.get("acceptance")
            if not last_snap or last_snap.get("awaiting_action") == "complete":
                break
    finally:
        # Finalize acceptance only; NEVER stop/kill the external agent!
        try:
            send_ipc_command(cfg.ipc_host, cfg.ipc_port, tok, "acceptance_stop", timeout=3.0)
        except Exception:
            pass
    print("RESULT=", json.dumps(last_snap, indent=2))
else:
    print("No active agent detected; starting standalone in-process MonitoringAgent.")
    from cybershield.database.connection import Database
    from cybershield.hardware.acceptance_wizard import AcceptanceWizardController
    from cybershield.security.crypto import load_or_create_hmac_key
    from cybershield.services.agent import MonitoringAgent

    db = Database(cfg.db_path, hmac_key=load_or_create_hmac_key(cfg.keys_path / "hmac_chain.key"))
    agent = MonitoringAgent(cfg, db, enable_native_listener=True, deployment_role="standalone")
    wiz = AcceptanceWizardController(cfg.data_path / "acceptance_progress.json", target_cycles=cycles)
    agent.attach_acceptance_controller(wiz)
    agent.start()
    try:
        inv_n = int(db.fetch_scalar("SELECT COUNT(*) FROM hardware_devices"))
        wiz.start_session(category, initial_inventory_count=inv_n, target_cycles=cycles, mode=mode)
        print("MONITORING_STATUS=", json.dumps(agent.monitoring_status(), indent=2))
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline and wiz.awaiting_action != "complete":
            time.sleep(0.5)
    finally:
        agent.stop()
        db.close()
    out = wiz.export_markdown(cfg.data_path / "PHYSICAL_ACCEPTANCE_RESULTS.md")
    rec = wiz.records[category]
    print("SAVED_REPORT=", str(out), "CYCLES=", rec.cycles_completed, "STATUS=", rec.status)
'@

$RunnerTmp = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "cybershield_acceptance_$([System.Guid]::NewGuid().ToString('N')).py")
try {
    [System.IO.File]::WriteAllText($RunnerTmp, $RunnerPy, [System.Text.UTF8Encoding]::new($false))
    & $Py $RunnerTmp $Category "$Cycles" "$TimeoutSec" $Mode "$($DryRun.IsPresent)"
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    if (Test-Path -LiteralPath $RunnerTmp) {
        Remove-Item -LiteralPath $RunnerTmp -Force -ErrorAction SilentlyContinue
    }
}
