"""DACN Git agent: automatic, resilient Windows background monitoring.

The local AI is an analyst. Real containment is gated by local, independently
correlated Sysmon evidence and verified Windows process identity. Configurable
GUARDED_AUTO is opt-in through an Administrator installer switch.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import logging
import os
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, Optional

ROOT = Path(__file__).resolve().parents[1]
LOG = logging.getLogger("dacn.autostart")
DEFAULT_CONFIG = ROOT / "config" / "agent.json"


def load_config(path: Path) -> Dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError("agent config must be a JSON object")
    model = str(raw.get("model", "")).strip()
    if not model:
        raise ValueError("model is required")
    mode = str(raw.get("response_mode", "SIMULATION_ONLY")).upper()
    if mode != "SIMULATION_ONLY":
        raise ValueError("This integration build supports SIMULATION_ONLY")
    if str(raw.get("sensor_mode", "subscribe")).lower() not in ("subscribe", "poll"):
        raise ValueError("sensor_mode must be subscribe or poll")
    return {
        "base_model": str(raw.get("base_model", "AI_Training_Week7/models/qwen2.5-1.5b-instruct-q4_k_m.gguf")),
        "offline": bool(raw.get("offline", False)),
        "model": model,
        "polling_interval": max(.1, float(raw.get("polling_interval", .2))),
        "sensor_mode": str(raw.get("sensor_mode", "subscribe")).lower(),
        "retry_seconds": max(2, float(raw.get("retry_seconds", 10.0))),
        "response_mode": mode,
        "hold_timeout_sec": max(1., min(20., float(raw.get("hold_timeout_sec", 18)))),
        "ai_timeout_sec": max(1., min(600., float(raw.get("ai_timeout_sec", 120)))),
    }


def configure_logging(logs_dir: Path) -> None:
    logs_dir.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    handler = RotatingFileHandler(logs_dir / "dacn_agent.log", maxBytes=5_000_000, backupCount=4, encoding="utf-8")
    handler.setFormatter(formatter)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(formatter)
    root.addHandler(console)


class SingleInstance:
    def __init__(self, path: Path):
        self.path = path
        self.handle = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = self.path.open("a+b")
        if self.path.stat().st_size == 0:
            self.handle.write(b"0")
            self.handle.flush()
        self.handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, IOError):
            self.handle.close()
            raise RuntimeError("DACN Git Agent is already running") from None
        return self

    def __exit__(self, *args):
        if self.handle is not None:
            self.handle.close()


class QueueDB:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS events (
                record_id INTEGER PRIMARY KEY, payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                updated_utc TEXT NOT NULL,
                next_retry_at REAL NOT NULL DEFAULT 0
            )""")
            columns = {r[1] for r in db.execute("PRAGMA table_info(events)")}
            if "next_retry_at" not in columns:
                db.execute("ALTER TABLE events ADD COLUMN next_retry_at REAL NOT NULL DEFAULT 0")
            if "process_guid" not in columns:
                db.execute("ALTER TABLE events ADD COLUMN process_guid TEXT NOT NULL DEFAULT ''")
            if "event_id" not in columns:
                db.execute("ALTER TABLE events ADD COLUMN event_id INTEGER NOT NULL DEFAULT 0")
            # Backfill rows from the previous installation without losing any pending data.
            for rid, raw in db.execute("SELECT record_id,payload FROM events WHERE process_guid='' OR event_id=0").fetchall():
                try:
                    event = json.loads(raw)
                    db.execute("UPDATE events SET process_guid=?, event_id=? WHERE record_id=?",
                               (str(event.get("process_guid", "")).lower(), int(event.get("event_id", 0)), rid))
                except (ValueError, TypeError, KeyError):
                    pass
            db.execute("CREATE INDEX IF NOT EXISTS idx_events_status ON events(status, record_id)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_events_guid ON events(process_guid,event_id)")

    @contextmanager
    def _conn(self):
        """Commit/rollback and ALWAYS close SQLite connection (Windows-safe).

        sqlite3.Connection.__exit__ commits or rolls back but does not close.
        Open handles would prevent TemporaryDirectory cleanup on Windows.
        """
        db = sqlite3.connect(str(self.path), timeout=15)
        try:
            db.execute("PRAGMA busy_timeout=15000")
            with db:
                yield db
        finally:
            db.close()

    def put(self, event: Dict[str, Any]) -> None:
        record_id = int(event["record_id"])
        with self._conn() as db:
            db.execute(
                "INSERT OR IGNORE INTO events(record_id,payload,updated_utc,process_guid,event_id) VALUES(?,?,?,?,?)",
                (record_id, json.dumps(event, ensure_ascii=False), utc_now(),
                 str(event.get("process_guid", "")).lower(), int(event.get("event_id", 0))),
            )

    def next_pending(self, urgent_record_ids=None) -> Optional[Dict[str, Any]]:
        """Urgent HELD EID1 outranks old pending telemetry and slow SLM requests."""
        urgent = [int(rid) for rid in (urgent_record_ids or [])][:256]
        with self._conn() as db:
            row = None
            if urgent:
                # Prefer time-to-expiry order supplied by the hold controller.
                for rid in urgent:
                    row = db.execute("SELECT payload FROM events WHERE status='pending' AND next_retry_at<=? AND record_id=? AND event_id=1", (time.time(), rid)).fetchone()
                    if row:
                        break
            if row is None:
                row = db.execute("SELECT payload FROM events WHERE status='pending' AND next_retry_at<=? ORDER BY record_id LIMIT 1", (time.time(),)).fetchone()
        return json.loads(row[0]) if row else None

    def done(self, record_id: int) -> None:
        with self._conn() as db:
            db.execute("UPDATE events SET status='done', updated_utc=? WHERE record_id=?", (utc_now(), record_id))

    def failed(self, record_id: int, retry_seconds: float = 10) -> None:
        with self._conn() as db:
            db.execute("UPDATE events SET attempts=attempts+1, updated_utc=?, next_retry_at=? WHERE record_id=?",
                       (utc_now(), time.time() + float(retry_seconds), record_id))

    def get_creation_and_related(self, process_guid: str):
        """Correlate all local Sysmon evidence with one exact source ProcessGuid."""
        with self._conn() as db:
            rows = db.execute(
                "SELECT payload FROM events WHERE process_guid=? AND event_id IN (1,8,11,13) ORDER BY record_id DESC LIMIT 150",
                (process_guid.lower(),),
            ).fetchall()
        events = [json.loads(raw) for (raw,) in rows]
        creation = next((item for item in events if int(item.get("event_id", 0)) == 1), None)
        related = [item for item in events if int(item.get("event_id", 0)) in (8,11,13)]
        return creation, related

    def count_pending(self) -> int:
        with self._conn() as db:
            return int(db.execute("SELECT COUNT(*) FROM events WHERE status='pending'").fetchone()[0])


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_atomic_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    with temp.open("w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)


def collector_loop(db: QueueDB, interval: float, cursor_path: Path, controller=None, audit_path=None, sensor_mode="subscribe") -> None:
    from Sensor.event_listener import EventSensorAgent
    sensor = EventSensorAgent(polling_interval=interval, state_path=cursor_path)
    for event in sensor.quat_lang_nghe_lien_tuc(mode=sensor_mode):
        # Fast hold happens in the collector, before any SLM request is queued.
        if controller is not None and int(event.get('event_id', 0)) == 1:
            rule = __import__('agent.two_stage', fromlist=['fast_rule']).fast_rule(event)
            if rule['matched']:
                response = controller.hold(event)
                audit_verdict(audit_path, event, {'action': 'INVESTIGATE', 'severity': 'HIGH', 'reasoning': rule['rule_id'], 'mitre_technique': 'T1059.001'},
                              'GUARDED_AUTO' if controller.live else 'SIMULATION_ONLY', response)
        db.put(event)
        LOG.info("Queued Sysmon EID%s record=%s image=%s", event.get("event_id"), event.get("record_id"), event.get("image"))


def audit_verdict(path: Path, event: Dict[str, Any], verdict: Dict[str, Any],
                  mode: str = "SIMULATION_ONLY", response: Optional[Dict[str, Any]] = None,
                  evidence: Optional[list] = None,
                  context_summary: Optional[Dict[str, Any]] = None) -> None:
    allowed = {"IGNORE", "LOG_ONLY", "INVESTIGATE", "KILL_PROCESS"}
    action = str(verdict.get("action", "LOG_ONLY")).upper()
    response = response or {"executed_action": "NONE", "response_reason": "NO_ACTION"}
    entry = {
        "utc": utc_now(), "record_id": event.get("record_id"),
        "event_time_utc": event.get("event_time_utc"), "pid": event.get("pid"),
        "audit_phase": "FAST_HOLD" if verdict.get("action") == "INVESTIGATE" and response.get("rule_id", "").startswith("FR-") else "SLM",
        "process_guid": event.get("process_guid", ""), "image": event.get("image"),
        "ai_is_threat": verdict.get("is_threat") is True,
        "classification": verdict.get("classification"),
        "initial_classification": verdict.get("initial_classification"),
        "policy_status": verdict.get("policy_status"),
        "model_version": verdict.get("model_version"),
        "planner_errors": verdict.get("planner_errors", []),
        "react_trace": verdict.get("react_trace", []),
        "trained_recommendations": verdict.get("trained_recommendations", []),
        "ai_action": action if action in allowed else "LOG_ONLY",
        "severity": str(verdict.get("severity", "INFO")),
        "mitre_technique": str(verdict.get("mitre_technique", "N/A")),
        "reasoning": str(verdict.get("reasoning", ""))[:1000],
        "executed_action": response.get("executed_action", "NONE"),
        "response_reason": response.get("response_reason", "NO_ACTION"),
        "slm_policy_approved": (verdict.get("is_threat") is True and action == "KILL_PROCESS" and str(verdict.get("severity", "")).upper() in ("HIGH", "CRITICAL")),
        "response_mode": mode,
        "evidence_ids": [str(item.get("record_id")) for item in (evidence or [])],
        "rule_id": response.get("rule_id", ""),
        "time_to_hold_ms": response.get("time_to_hold_ms"),
        "hold_attempt_utc": response.get("hold_attempt_utc"),
        "hold_attempt_delay_ms": response.get("hold_attempt_delay_ms"),
        "sensor_received_utc": event.get("sensor_received_utc"),
        "sensor_delivery_source": event.get("sensor_delivery_source", "unknown"),
        "event_acquired_utc": event.get("event_acquired_utc"),
        "subscription_signal_utc": event.get("subscription_signal_utc"),
        "query_started_utc": event.get("query_started_utc"),
        "hold_utc": response.get("hold_utc"),
        "exited_before_hold": response.get("exited_before_hold"),
        "kill_verified": response.get("kill_verified", False),
        "slm_latency_ms": response.get("slm_latency_ms"),
        **(context_summary or {}),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


def collector_supervisor(db: QueueDB, interval: float, cursor_path: Path, controller=None, audit_path=None, sensor_mode="subscribe") -> None:
    while True:
        try:
            collector_loop(db, interval, cursor_path, controller, audit_path, sensor_mode)
        except Exception:
            LOG.exception("Collector stopped unexpectedly; restart in 5 seconds")
            time.sleep(5)


def _held_state(controller, event: Dict[str, Any]) -> str:
    if controller is None:
        return "NO_CONTROLLER"
    try:
        return "HELD" if int(event["record_id"]) in controller.held_record_ids() else "NOT_HELD"
    except (ValueError, TypeError, KeyError):
        return "NOT_HELD"


def _slm_evidence(db: QueueDB, event: Dict[str, Any], controller=None):
    """Read-only enrichment after FAST_RULE has already attempted Hold."""
    from agent.two_stage import fast_rule
    from agent.evidence_context import build_evidence_context
    from Sensor.powershell_4104 import read_script_blocks
    _, related = db.get_creation_and_related(str(event.get("process_guid", "")))
    rule = fast_rule(event)
    state = _held_state(controller, event)
    # Optional EID4104 evidence only for a live held process, and only after Hold.
    blocks = read_script_blocks(event) if rule.get("matched") and state == "HELD" else []
    return build_evidence_context(event, rule=rule, hold_status=state,
                                  related=related, script_blocks=blocks)


def worker_loop(db: QueueDB, config: Dict[str, Any], data_dir: Path, stop_event: threading.Event, controller=None, ai=None):
    from agent.bo_nao_ai import BoNaoAIAgent
    from agent.guarded_containment import (eligible_evidence, event_guid,
                                           policy_approves, terminate_verified)
    from utils.bo_giai_ma import BoGiaiMaPowerShell
    from agent.evidence_context import prepare_for_slm, audit_context

    # Fingerprints prevent repeated reviews of identical corroborating telemetry.
    reviewed_fingerprints = set()
    ai = ai if ai is not None else BoNaoAIAgent(model=config["model"], base_model=config["base_model"], offline=config["offline"], timeout_sec=config["ai_timeout_sec"])
    log_path = data_dir / "decision_audit.jsonl"
    heartbeat_path = data_dir / "heartbeat.json"
    mode = config["response_mode"]
    recent_error = None
    last_heartbeat = 0.0
    while not stop_event.is_set():
        if time.monotonic() - last_heartbeat >= 5:
            write_atomic_json(heartbeat_path, {
                "updated_utc": utc_now(), "pid": os.getpid(),
                "pending_events": db.count_pending(),
                "ai_backend": "embedded",
                "response_mode": mode,
                "sensor_mode_configured": config.get("sensor_mode", "poll"),
                "last_error": recent_error,
            })
            last_heartbeat = time.monotonic()
        event = db.next_pending(controller.held_record_ids() if controller is not None else [])
        if event is None:
            stop_event.wait(1)
            continue
        record_id = int(event["record_id"])
        eid = int(event.get("event_id", 0))
        try:
            if eid == 1:
                context = _slm_evidence(db, event, controller)
                processed = prepare_for_slm(BoGiaiMaPowerShell.tien_xu_ly_su_kien(event), context)
                # Budget the HTTP call for the remaining hold time; the watchdog
                # is the ultimate fail-safe if the host is offline.
                started = time.monotonic()
                ai.timeout_sec = config.get("ai_timeout_sec", 120)
                verdict = ai.phan_tich_su_kien(processed)
                elapsed_ms = round((time.monotonic() - started) * 1000, 3)
                if controller is not None and controller.live:
                    response = controller.resolve(event, verdict)
                else:
                    response = {"executed_action": "NONE", "response_reason": "SIMULATION_ONLY"}
                response["slm_latency_ms"] = elapsed_ms
                if str(verdict.get("severity", "")).upper() == "ERROR":
                    recent_error = str(verdict.get("reasoning", "AI unavailable"))[:300]
                    LOG.warning("SLM unavailable, fail-safe release for EID1=%s: %s", record_id, recent_error)
                audit_verdict(log_path, event, verdict, mode, response,
                              context_summary=audit_context(context))
                reviewed_fingerprints.add(context["evidence_fingerprint"])
                LOG.info("AI reviewed EID1 record=%s action=%s (guarded by actual held state)",
                         record_id, verdict.get("action"))
            elif eid == 5:
                # EID5 is stored for process-exit correlation, never a kill verdict.
                pass
            elif eid in (8, 11, 13):
                creation, related = db.get_creation_and_related(event_guid(event))
                if creation is not None:
                    processed = BoGiaiMaPowerShell.tien_xu_ly_su_kien(creation)
                    eligible, reason, matching = eligible_evidence(processed, related)
                    if eligible:
                        # Never re-review a process already released / expired.
                        # No late unheld termination, regardless of SLM opinion.
                        if controller is not None and _held_state(controller, creation) != "HELD":
                            LOG.info("Evidence %s for guid=%s: process no longer HELD; no second SLM call",
                                     record_id, event_guid(event))
                        else:
                            context = _slm_evidence(db, creation, controller)
                            fingerprint = context["evidence_fingerprint"]
                            if fingerprint in reviewed_fingerprints:
                                LOG.info("No new evidence for guid=%s; skip duplicate SLM", event_guid(event))
                            else:
                                enriched = prepare_for_slm(processed, context)
                                verdict = ai.phan_tich_su_kien(enriched)
                                if str(verdict.get("severity", "")).upper() == "ERROR":
                                    raise RuntimeError(str(verdict.get("reasoning", "AI unavailable"))[:300])
                                # Live termination is gated on the exact currently HELD EID1.
                                if controller is not None and controller.live:
                                    response = controller.resolve(creation, verdict)
                                else:
                                    response = {"executed_action": "NONE", "response_reason":
                                                "SIMULATED_POLICY_APPROVAL" if policy_approves(verdict) else "AI_DID_NOT_APPROVE"}
                                audit_verdict(log_path, creation, verdict, mode, response, matching,
                                              context_summary=audit_context(context))
                                reviewed_fingerprints.add(fingerprint)
                                LOG.info("New independent evidence guid=%s action=%s reason=%s",
                                         event_guid(event), response["executed_action"], response["response_reason"])
                    else:
                        LOG.info("Evidence record=%s ignored for response: %s", record_id, reason)
            db.done(record_id)
            recent_error = None
        except Exception as exc:
            db.failed(record_id, retry_seconds=config["retry_seconds"])
            recent_error = str(exc)[:300]
            LOG.warning("AI pending record=%s (retry in %.1fs): %s", record_id, config["retry_seconds"], recent_error)
            stop_event.wait(.2)


def run(config_path: Path, check: bool = False):
    config = load_config(config_path)
    data_dir = ROOT / "data"
    logs_dir = ROOT / "logs"
    data_dir.mkdir(parents=True, exist_ok=True)
    if check:
        db = QueueDB(data_dir / "pending_events.sqlite3")
        print("DACN Git Agent: configuration OK")
        print("AI backend: embedded GGUF; file:", config["base_model"])
        print("Model:", config["model"])
        print("Response mode:", config["response_mode"])
        print("Pending events:", db.count_pending())
        return

    configure_logging(logs_dir)
    with SingleInstance(data_dir / "agent.lock"):
        db = QueueDB(data_dir / "pending_events.sqlite3")
        from agent.two_stage import TwoStageController
        controller = TwoStageController(data_dir / "holds.sqlite3", timeout_sec=config["hold_timeout_sec"],
                                        live=config["response_mode"] == "GUARDED_AUTO")
        for restored in controller.watchdog(all_pending=True):
            LOG.warning("Recovered previous hold: %s", restored)
        LOG.info("DACN Git Agent starting; embedded AI model=%s", config["model"])
        LOG.warning("Response mode %s: kill requires FAST_RULE hold, AI approval and live identity verification", config["response_mode"])
        from agent.bo_nao_ai import BoNaoAIAgent
        ai = BoNaoAIAgent(model=config["model"], base_model=config["base_model"], offline=config["offline"], timeout_sec=config["ai_timeout_sec"])
        LOG.info("Loading bundled adapter before collector starts")
        ai.backend.load()
        LOG.info("Embedded model ready: %s", ai.backend.device)
        stop_event = threading.Event()
        def watchdog_loop():
            while not stop_event.wait(.2):
                for recovered in controller.watchdog():
                    LOG.warning("Hold timeout/recovery: %s", recovered)
                    with (data_dir / "decision_audit.jsonl").open("a", encoding="utf-8") as f:
                        f.write(json.dumps({"utc": utc_now(), **recovered}, ensure_ascii=False) + "\n")
        watchdog_thread = threading.Thread(target=watchdog_loop, daemon=True, name="hold-watchdog")
        watchdog_thread.start()
        collector = threading.Thread(target=collector_supervisor,
            args=(db, config["polling_interval"], data_dir / "sysmon_cursor.json", controller, data_dir / "decision_audit.jsonl", config["sensor_mode"]), daemon=True, name="sysmon-collector")
        collector.start()
        try:
            worker_loop(db, config, data_dir, stop_event, controller, ai=ai)
        except KeyboardInterrupt:
            LOG.info("Stopping DACN Git Agent")
        finally:
            stop_event.set()
            for recovered in controller.watchdog(all_pending=True):
                LOG.warning("Shutdown release: %s", recovered)


def main():
    parser = argparse.ArgumentParser(description="DACN Git auto-starting VM agent")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG if DEFAULT_CONFIG.exists() else ROOT / "config" / "agent.example.json")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--check-model", action="store_true")
    args = parser.parse_args()
    if args.check_model:
        from agent.local_model import LocalModel
        cfg = load_config(args.config)
        backend = LocalModel(cfg["base_model"], cfg["offline"])
        backend.load()
        print("Model loaded:", backend.device)
        print(backend.generate([{"role":"user","content":"Return JSON only: {\\\"status\\\":\\\"ok\\\"}"}], time.monotonic()+cfg["ai_timeout_sec"]))
        return
    run(args.config, check=args.check)


if __name__ == "__main__":
    main()
