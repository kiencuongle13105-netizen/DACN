"""Authorized one-child demo. No PID, executable or command-line input."""
import json
import os
import sys
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from agent import autostart as app
from agent.bo_nao_ai import BoNaoAIAgent
from agent.guarded_containment import parse_event_time
from agent.two_stage import TwoStageController
from benchmark_v5 import folder, save
from Sensor.event_listener import EventSensorAgent, parse_sysmon_event


SCOPE = "OWNED_DEMO_CHILD_ONLY"


def check_audit(path, event, pid, started, scope, *, expected_model=BoNaoAIAgent.audit_version):
    """Validate the one expected audit. Never infer authorization from a label."""
    if scope != SCOPE or expected_model not in ("V42_BOUNDED_REACT_V3_SCALE_100","V61_BOUNDED_REACT_V41_SCALE_100"):
        raise RuntimeError("Scope denied")
    lines = path.read_text(encoding="utf-8").splitlines()
    if len(lines) != 1:
        raise RuntimeError("Missing or ambiguous audit")
    row = json.loads(lines[0])
    if not isinstance(row, dict):
        raise RuntimeError("Invalid audit")
    expected = dict(pid=pid, process_id=pid, event_id=1, process_guid=event["process_guid"],
                    image=event["image"], event_time_utc=event["event_time_utc"],
                    record_id=event["record_id"], pipeline_version="V5", audit_phase="SLM",
                    model_version=expected_model, executed_action="NONE",
                    response_mode="SIMULATION_ONLY", response_authorized=False,
                    identity_status="BOUND", identity_conflict=False, fresh=True,
                    planner_errors=[], error_status=None)
    if any(k not in row or type(row[k]) is not type(v) or row[k] != v
           for k,v in expected.items()):
        raise RuntimeError("Audit identity or status mismatch")
    if (not event["process_guid"] or not event["record_id"] or event["pid"] != pid
            or row.get("classification") not in ("BENIGN","MALICIOUS","SUSPICIOUS","UNKNOWN")
            or row.get("classification") != row.get("final_ai_classification")
            or row.get("severity") not in ("INFO","MEDIUM")
            or row.get("tool_result_status") not in ("NOT_QUERIED","EMPTY","AVAILABLE")
            or not started <= parse_event_time(event) <= datetime.fromisoformat(row["utc"])
            <= datetime.now(timezone.utc)):
        raise RuntimeError("Invalid verdict, timing or observation")
    return row


@contextmanager
def model_session():
    cfg = app.load_benchmark_config(app.DEFAULT_CONFIG)
    if cfg["response_mode"] != "SIMULATION_ONLY" or not cfg["offline"]:
        raise RuntimeError("Simulation required")
    ai = BoNaoAIAgent(model=cfg["model"], base_model=cfg["base_model"], offline=True)
    ai.backend.load()
    try:
        yield cfg, ai
    finally:
        ai.backend.close()


def run():
    with model_session() as session:
        return _trial(*session)


def _trial(cfg, ai, *, investigation=None):
    out = folder("demo")
    print(out, flush=True)
    db = app.QueueDB(out / "queue.sqlite")
    controller = TwoStageController(out / "holds.sqlite", live=False)
    sensor = EventSensorAgent(state_path=out / "cursor.json")
    return _owned_trial(out, db, controller, sensor, ai, cfg, investigation=investigation)


def _owned_trial(out, db, controller, sensor, ai, cfg, *, investigation=None):
    if controller.live or cfg["response_mode"] != "SIMULATION_ONLY":
        raise RuntimeError("Simulation required")
    marker = uuid.uuid4().hex
    exe = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    report = dict(authorization=SCOPE, production_containment=False,
                  audit_matched=False, automatic_response=False, termination_verified=False,
                  cleanup_only=False, alive_before_response=False, started=app.utc_now())
    import hashlib
    save(out/"scope.json",dict(scope=SCOPE,owner=os.getpid(),registered=report["started"],
                               marker_hash=hashlib.sha256(marker.encode()).hexdigest()))
    start = time.perf_counter()
    child = subprocess.Popen([str(exe), "-NoProfile", "-NonInteractive", "-Command",
                              "Start-Sleep -Seconds 150 # V5-" + marker],
                             creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        query = f"*[System[EventID=1] and EventData[Data[@Name='ProcessId']='{child.pid}']]"
        event = None
        for _ in range(24):
            for xml in sensor._iter_event_xml(query, reverse=True):
                candidate = parse_sysmon_event(xml)
                if (candidate["command_line"].rstrip('"').endswith("# V5-" + marker)
                        and candidate["pid"] == child.pid and candidate["event_id"] == 1
                        and candidate["event_data"].get("ParentProcessId") == str(os.getpid())
                        and candidate["process_guid"] and Path(candidate["image"]) == exe
                        and datetime.fromisoformat(report["started"]) <= parse_event_time(candidate)
                        <= datetime.now(timezone.utc)):
                    event = candidate
                    break
            if event:
                break
            time.sleep(.5)
        if not event:
            raise RuntimeError("No correlated Sysmon event")
        audit = out / "decision_audit.jsonl"
        app.collector_loop(db, .2, out/"cursor.json", controller, audit, events=[event])
        app.worker_loop(db, cfg, out, threading.Event(), controller, ai, once=True)
        row = check_audit(audit, event, child.pid, datetime.fromisoformat(report["started"]),
                          report["authorization"],expected_model=cfg.get("audit_model","V42_BOUNDED_REACT_V3_SCALE_100"))
        if investigation is not None:
            # Additional veto only. Never pass the process handle to a plugin.
            from agent.evidence_context import corroborating_events
            _, related = db.get_creation_and_related(event["process_guid"])
            enriched = dict(event, corroborating_events=corroborating_events(event, related))
            if investigation(enriched, dict(row), marker) is not True:
                raise RuntimeError("Investigation veto")
        if time.perf_counter() - start >= 120 or controller.live:
            raise RuntimeError("Outside simulation or demo time limit")
        report.update(audit_matched=True, record_id=row["record_id"],
                      alive_before_response=child.poll() is None,
                      policy=row["policy_decision"], ai_ms=row["ai_latency_ms"])
        if not report["alive_before_response"]:
            raise RuntimeError("Child already exited")
        report["response_started"] = app.utc_now()
        timer = time.perf_counter()
        child.terminate()
        report["terminate_returned"] = True
        code = child.wait(timeout=5)
        report.update(automatic_response=True, termination_verified=code == 1 and child.poll() == code,
                      exit_code=code, termination_ms=(time.perf_counter()-timer)*1000)
    except Exception as exc:
        report["failure"] = type(exc).__name__
        raise
    finally:
        # No intervention on failed validation. The fixed sleep ends naturally.
        report["natural_exit_pending"] = child.poll() is None
        report.update(end_to_end_ms=(time.perf_counter()-start)*1000, finished=app.utc_now())
        save(out / "report.json", report)
        print(report)
    return out


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("Demo accepts no arguments")
    run()
