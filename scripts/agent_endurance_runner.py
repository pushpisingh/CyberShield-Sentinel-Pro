"""Production endurance runner observing the ACTUAL compiled CyberShield-Agent.exe process."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Optional

import psutil

from cybershield.services.local_ipc import send_ipc_command


def run_compiled_agent_endurance(
    agent_exe: Path,
    data_dir: Path,
    duration_sec: float = 30.0,
    sample_interval_sec: float = 5.0,
    output_json: Optional[Path] = None,
) -> dict:
    """Launch & continuously sample the real compiled CyberShield-Agent.exe without fabricating durations."""
    if not agent_exe.is_file():
        raise FileNotFoundError(f"Compiled agent executable not found: {agent_exe}")
    data_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CYBERSHIELD_DATA_DIR"] = str(data_dir)
    tok_file = data_dir / "keys" / "ipc.token"
    db_file = data_dir / "cybershield.db"

    proc = subprocess.Popen([str(agent_exe)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for _ in range(60):
        if tok_file.exists():
            break
        time.sleep(0.25)

    ps = psutil.Process(proc.pid)
    ps.cpu_percent(interval=None)
    samples: list[dict] = []
    restarts = 0
    t0 = time.monotonic()

    try:
        while (time.monotonic() - t0) < duration_sec:
            remaining = duration_sec - (time.monotonic() - t0)
            time.sleep(min(sample_interval_sec, max(0.1, remaining)))
            if proc.poll() is not None:
                restarts += 1
                break
            mon_state = "unknown"
            ping_ok = False
            try:
                tok = tok_file.read_text(encoding="utf-8").strip()
                resp = send_ipc_command("127.0.0.1", 49173, tok, "monitoring_status", timeout=3.0)
                ping_ok = bool(resp.get("ok"))
                mon_state = str((resp.get("monitoring_status") or {}).get("state", "unknown"))
            except Exception:
                ping_ok = False
            handles = None
            try:
                handles = ps.num_handles() if hasattr(ps, "num_handles") else ps.num_fds()
            except Exception:
                pass
            samples.append({
                "elapsed_s": round(time.monotonic() - t0, 2),
                "rss_mb": round(ps.memory_info().rss / (1024 * 1024), 2),
                "cpu_pct": ps.cpu_percent(interval=None),
                "threads": ps.num_threads(),
                "handles": handles,
                "ipc_ok": ping_ok,
                "monitoring_state": mon_state,
            })
            if output_json:
                output_json.parent.mkdir(parents=True, exist_ok=True)
                output_json.write_text(json.dumps({"partial": True, "samples": samples}, indent=2), encoding="utf-8")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)

    cp_count = 0
    ev_count = 0
    if db_file.exists():
        con = sqlite3.connect(str(db_file))
        try:
            cp_count = int(con.execute("SELECT COUNT(*) FROM evidence_checkpoints").fetchone()[0])
            ev_count = int(con.execute("SELECT COUNT(*) FROM security_events").fetchone()[0])
        finally:
            con.close()

    rss_v = [s["rss_mb"] for s in samples]
    cpu_v = [s["cpu_pct"] for s in samples]
    result = {
        "runner": "PRODUCTION_COMPILED_AGENT_ENDURANCE",
        "agent_exe": str(agent_exe),
        "target_duration_sec": duration_sec,
        "actual_elapsed_sec": round(time.monotonic() - t0, 2),
        "samples": len(samples),
        "avg_rss_mb": round(sum(rss_v) / max(1, len(rss_v)), 2),
        "peak_rss_mb": max(rss_v, default=0.0),
        "rss_growth_mb": round((rss_v[-1] - rss_v[0]) if len(rss_v) >= 2 else 0.0, 2),
        "avg_cpu_pct": round(sum(cpu_v) / max(1, len(cpu_v)), 2),
        "peak_cpu_pct": max(cpu_v, default=0.0),
        "final_threads": samples[-1]["threads"] if samples else 0,
        "final_handles": samples[-1]["handles"] if samples else None,
        "unexpected_exits": restarts,
        "ipc_ok_count": sum(1 for s in samples if s["ipc_ok"]),
        "last_monitoring_state": samples[-1]["monitoring_state"] if samples else "unknown",
        "evidence_checkpoints": cp_count,
        "security_events": ev_count,
    }
    if output_json:
        output_json.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--exe", required=True)
    p.add_argument("--data-dir", required=True)
    p.add_argument("--seconds", type=float, default=30.0)
    p.add_argument("--minutes", type=float, default=0.0)
    p.add_argument("--out", default="")
    args = p.parse_args()
    dur = args.minutes * 60.0 if args.minutes > 0 else args.seconds
    out_p = Path(args.out) if args.out else None
    print(json.dumps(run_compiled_agent_endurance(Path(args.exe), Path(args.data_dir), duration_sec=dur, output_json=out_p), indent=2))
