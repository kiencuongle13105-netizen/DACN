import json
import os
import subprocess
import time
import uuid

from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
AUDIT = ROOT / "data" / "decision_audit.jsonl"

OUT = ROOT / "evaluation" / "real_response_demo"
OUT.mkdir(parents=True, exist_ok=True)

PS = (
    Path(os.environ["SystemRoot"])
    / "System32"
    / "WindowsPowerShell"
    / "v1.0"
    / "powershell.exe"
)

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def read_new_audits(offset):
    with AUDIT.open("rb") as f:
        f.seek(offset)
        for line in f:
            try:
                yield json.loads(line.decode("utf-8-sig"))
            except (ValueError, UnicodeError):
                continue

if not AUDIT.is_file():
    raise RuntimeError("EDR audit file not found")

offset = AUDIT.stat().st_size

demo_id = uuid.uuid4().hex
started_utc = utc_now()

report = {
    "demo_id": demo_id,
    "started_utc": started_utc,
    "experiment": "MANAGED_CHILD_REAL_RESPONSE",
    "authorization": "OWNED_DEMO_CHILD_ONLY",
    "atomic_official_execution": False,
    "production_containment": False,
    "audit_matched": False,
    "automatic_response": False,
    "termination_verified": False,
    "cleanup_only": False
}

command = (
    "Write-Host 'DACN DEMO " + demo_id + "'; "
    "Get-Process | Out-Null; "
    "Start-Sleep -Seconds 180"
)

child = subprocess.Popen([
    str(PS),
    "-NoProfile",
    "-Command",
    command
])

report["pid"] = child.pid
started = time.monotonic()

print("[DEMO] Managed child PID:", child.pid, flush=True)
print("[DEMO] Waiting for real EDR audit", flush=True)

try:
    while time.monotonic() - started < 150:

        if child.poll() is not None:
            report["reason"] = "CHILD_EXITED_BEFORE_RESPONSE"
            break

        match = None

        for row in read_new_audits(offset):
            if str(row.get("pid")) != str(child.pid):
                continue

            if row.get("model_version") != (
                "V42_BOUNDED_REACT_V3_SCALE_100"
            ):
                continue

            if not row.get("process_guid"):
                continue

            if not row.get("record_id"):
                continue

            if str(row.get("event_time_utc", "")) < started_utc:
                # The process must belong to this demo run.
                try:
                    stamp = datetime.fromisoformat(
                        row["event_time_utc"].replace("Z", "+00:00")
                    )
                    if stamp < datetime.fromisoformat(started_utc):
                        continue
                except (ValueError, KeyError):
                    continue

            match = row
            break

        if match is None:
            time.sleep(0.5)
            continue

        report["audit_matched"] = True
        report["record_id"] = match["record_id"]
        report["process_guid"] = match["process_guid"]
        report["classification"] = match.get("classification")
        report["initial_classification"] = match.get(
            "initial_classification"
        )
        report["policy_status"] = match.get("policy_status")
        report["react_trace"] = match.get("react_trace", [])
        report["slm_latency_ms"] = match.get("slm_latency_ms")
        report["agent_executed_action"] = match.get("executed_action")
        report["audit_received_utc"] = utc_now()

        print("[EDR] Audit matched", flush=True)
        print("[EDR] Classification:", report["classification"], flush=True)
        print("[EDR] Policy:", report["policy_status"], flush=True)

        if child.poll() is not None:
            report["reason"] = "CHILD_ALREADY_EXITED"
            break

        # Explicitly authorized demo response.
        # Never acquire or terminate an arbitrary system PID.
        # The AI classification does not grant termination permission.

        report["alive_before_response"] = True

        response_started = time.perf_counter()

        child.terminate()
        child.wait(timeout=5)

        report["response_latency_ms"] = round(
            (time.perf_counter() - response_started) * 1000,
            3
        )

        report["automatic_response"] = True
        report["executed_demo_action"] = "TERMINATE_OWNED_CHILD"
        report["termination_verified"] = child.poll() is not None
        report["exit_code"] = child.returncode
        report["reason"] = "AUTHORIZED_DEMO_RESPONSE"

        print("[RESPONSE] REAL TERMINATION", flush=True)
        print("[VERIFY] Child stopped:", report["termination_verified"], flush=True)
        break

    else:
        report["reason"] = "AUDIT_TIMEOUT"

finally:
    if child.poll() is None:
        child.terminate()
        child.wait(timeout=5)
        report["cleanup_only"] = True

    report["finished_utc"] = utc_now()
    report["total_elapsed_ms"] = round(
        (time.monotonic() - started) * 1000, 3
    )

    report["pass"] = (
        report["audit_matched"]
        and report["automatic_response"]
        and report["termination_verified"]
        and not report["cleanup_only"]
    )

    path = OUT / ("demo_" + demo_id + ".json")

    path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print(json.dumps(report, indent=2))
    print("Saved:", path)


