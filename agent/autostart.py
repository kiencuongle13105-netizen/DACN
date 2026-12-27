"""DACN Git agent: automatic, resilient Windows background monitoring.

V6.2 controlled response: ordinary monitoring cannot authorize termination.
Only an explicitly confirmed, scoped lab session may perform live response.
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
from agent.review_v5 import assess
from agent.evidence_context import audit_context

ROOT = Path(__file__).resolve().parents[1]
LOG = logging.getLogger("dacn.autostart")
DEFAULT_CONFIG = ROOT / "config" / "agent.json"
CONTROLLED_MODE = "CONTROLLED_RESPONSE"


def load_config(path: Path) -> Dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError("agent config must be a JSON object")
    model = str(raw.get("model", "")).strip()
    from agent.q5_model import NAME, FILE
    if model == NAME:
        if raw.get("base_model") != FILE or raw.get("offline") is not True:
            raise ValueError("Q5 requires the pinned local file and offline mode")
        if any(k in raw for k in ("lora_path", "adapter", "lora_scale")):
            raise ValueError("Q5 is already merged")
    elif Path(str(raw.get("base_model", ""))).name == FILE:
        raise ValueError("Q5 weights require the Q5 profile")
    if not model:
        raise ValueError("model is required")
    mode = str(raw.get("response_mode", CONTROLLED_MODE)).upper()
    if mode != CONTROLLED_MODE:
        raise ValueError("Only CONTROLLED_RESPONSE is accepted in runtime configuration")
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


def load_benchmark_config(path: Path) -> Dict[str, Any]:
    """Historical offline replay only; cannot enter run() as a live profile."""
    config = load_config(path)
    if config.get("offline") is not True:
        raise ValueError("Benchmark must be offline")
    return dict(config, response_mode="SIMULATION_ONLY")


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
        self.work_available = threading.Event()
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
            if "priority" not in columns:
                db.execute("ALTER TABLE events ADD COLUMN priority INTEGER NOT NULL DEFAULT 0")
            db.execute("CREATE INDEX IF NOT EXISTS idx_priority ON events(status,priority DESC,record_id)")
            # Only the owner of SingleInstance constructs the production queue.
            db.execute("UPDATE events SET status='pending' WHERE status='processing'")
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
                "INSERT OR IGNORE INTO events(record_id,payload,updated_utc,process_guid,event_id,priority) VALUES(?,?,?,?,?,?)",
                (record_id, json.dumps(event, ensure_ascii=False), utc_now(),
                 str(event.get("process_guid", "")).lower(), int(event.get("event_id", 0)),
                 int(bool(event.get("stage_one", {}).get("matched")))),
            )
        self.work_available.set()

    def next_pending(self, urgent_record_ids=None) -> Optional[Dict[str, Any]]:
        """Urgent HELD EID1 outranks old pending telemetry and slow SLM requests."""
        urgent = [int(rid) for rid in (urgent_record_ids or [])][:256]
        with self._conn() as db:
            db.execute("BEGIN IMMEDIATE")
            row = None
            if urgent:
                # Prefer time-to-expiry order supplied by the hold controller.
                for rid in urgent:
                    row = db.execute("SELECT payload FROM events WHERE status='pending' AND next_retry_at<=? AND record_id=? AND event_id=1", (time.time(), rid)).fetchone()
                    if row:
                        break
            if row is None:
                row = db.execute("SELECT payload FROM events WHERE status='pending' AND next_retry_at<=? ORDER BY priority DESC, record_id LIMIT 1", (time.time(),)).fetchone()
            if row:
                event = json.loads(row[0])
                db.execute("UPDATE events SET status='processing', updated_utc=? WHERE record_id=?",
                           (utc_now(), int(event["record_id"])))
                return event
        return None

    def done(self, record_id: int) -> None:
        with self._conn() as db:
            db.execute("UPDATE events SET status='done', updated_utc=? WHERE record_id=?", (utc_now(), record_id))

    def failed(self, record_id: int, retry_seconds: float = 10) -> None:
        with self._conn() as db:
            db.execute("UPDATE events SET status='pending', attempts=attempts+1, updated_utc=?, next_retry_at=? WHERE record_id=?",
                       (utc_now(), time.time() + float(retry_seconds), record_id))

    def get_creation_and_related(self, process_guid: str):
        """Correlate all local Sysmon evidence with one exact source ProcessGuid."""
        if (not isinstance(process_guid, str) or process_guid.strip().lower() in
                {"", "none", "null", "-", "00000000-0000-0000-0000-000000000000",
                 "{00000000-0000-0000-0000-000000000000}"}):
            return None, []
        with self._conn() as db:
            rows = db.execute(
                "SELECT payload FROM events WHERE process_guid=? AND event_id=1 ORDER BY record_id DESC LIMIT 1",
                (process_guid.lower(),),
            ).fetchall()
            rows += db.execute(
                "SELECT payload FROM events WHERE process_guid=? AND event_id IN (8,11,13) ORDER BY record_id DESC LIMIT 150",
                (process_guid.lower(),),
            ).fetchall()
        events = [json.loads(raw) for (raw,) in rows]
        creation = next((item for item in events if int(item.get("event_id", 0)) == 1), None)
        related = [item for item in events if int(item.get("event_id", 0)) in (8,11,13)
                   and not item.get("observation_only")]
        return creation, related

    def queue_stats(self):
        """Separate runnable work from retries and the active worker."""
        with self._conn() as db:
            rows = db.execute("""
                SELECT status, next_retry_at > ?, event_id = 1, COUNT(*)
                FROM events WHERE status IN ('pending','processing')
                GROUP BY 1,2,3
            """, (time.time(),)).fetchall()
        counts = dict(ready=0, deferred=0, processing=0, ready_eid1=0)
        for status, delayed, creation, n in rows:
            key = "processing" if status == "processing" else "deferred" if delayed else "ready"
            counts[key] += n
            if key == "ready" and creation:
                counts["ready_eid1"] += n
        return counts

    def count_pending(self) -> int:
        with self._conn() as db:
            return int(db.execute("SELECT COUNT(*) FROM events WHERE status IN ('pending','processing')").fetchone()[0])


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


def collector_loop(db: QueueDB, interval: float, cursor_path: Path, controller=None, audit_path=None, sensor_mode="subscribe", *, events=None) -> None:
    from Sensor.event_listener import EventSensorAgent
    if events is None:
        sensor = EventSensorAgent(polling_interval=interval, state_path=cursor_path,
                                  extended=getattr(db, "extended_sensor", False) is True)
        events = sensor.quat_lang_nghe_lien_tuc(mode=sensor_mode)
    for event in events:
        # Fast hold happens in the collector, before any SLM request is queued.
        if int(event.get('event_id', 0)) == 1 or event.get('observation_only'):
            from agent.two_stage import fast_rule
            started = time.perf_counter()
            rule = fast_rule(event)
            event["fast_rule_latency_ms"] = round((time.perf_counter()-started)*1000, 6)
            event["stage_one"] = rule
            if rule['matched'] and controller is not None:
                response = controller.hold(event)
                audit_verdict(audit_path, event, {'action': 'INVESTIGATE', 'severity': 'HIGH', 'reasoning': rule['rule_id'], 'mitre_technique': 'T1059.001'},
                              ('GUARDED_AUTO' if controller.live else
                               'OWNED_CHILD_LAB' if getattr(controller, 'owned_lab', None) is not None else
                               CONTROLLED_MODE if getattr(controller, 'controlled_mode', False) is True else
                               'SIMULATION_ONLY'), response)
        event["queued_utc"] = utc_now()
        db.put(event)
        LOG.info("Queued Sysmon EID%s record=%s image=%s", event.get("event_id"), event.get("record_id"), event.get("image"))


def audit_verdict(path: Path, event: Dict[str, Any], verdict: Dict[str, Any],
                  mode: str = "SIMULATION_ONLY", response: Optional[Dict[str, Any]] = None,
                  evidence: Optional[list] = None,
                  context_summary: Optional[Dict[str, Any]] = None) -> bytes:
    allowed = {"IGNORE", "LOG_ONLY", "INVESTIGATE", "KILL_PROCESS"}
    action = str(verdict.get("action", "LOG_ONLY")).upper()
    response = response or {"executed_action": "NONE", "response_reason": "NO_ACTION"}
    stage = event.get("stage_one", {})
    now = datetime.now(timezone.utc)
    def elapsed(stamp):
        if not stamp:
            return None
        try:
            ms = (now - datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))).total_seconds()*1000
            return round(ms, 3) if ms >= 0 else None
        except (TypeError, ValueError):
            return None
    entry = {
        "pipeline_version": "V5", "event_id": event.get("event_id"),
        "process_id": event.get("pid"), "timestamp": now.isoformat(),
        "final_ai_classification": verdict.get("classification"),
        "confirmation_classification": verdict.get("confirmation_classification"),
        "inference_calls": verdict.get("inference_calls", 0),
        "fast_rule_matched": stage.get("matched"),
        "fast_rule_id": stage.get("rule_id"),
        "fast_rule_reason": stage.get("reason") or stage.get("rule_id"),
        "fast_rule_latency_ms": event.get("fast_rule_latency_ms"),
        "queue_latency_ms": response.get("queue_latency_ms", event.get("queue_latency_ms")),
        "ai_latency_ms": response.get("slm_latency_ms"),
        "total_latency_ms": elapsed(event.get("event_time_utc")),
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
        "planning": verdict.get("planning", {}),
        "planner_no_new_tool": verdict.get("planner_no_new_tool", False),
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
        "response_scope": "ACTIVE_FIXTURE_ONLY" if mode == "OWNED_CHILD_LAB" else "NO_AUTHORIZED_TARGET" if mode == CONTROLLED_MODE else "LEGACY",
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
    serialized = json.dumps(entry, ensure_ascii=False) + "\n"
    with path.open("a", encoding="utf-8") as f:
        f.write(serialized)
        f.flush()
        os.fsync(f.fileno())
    # Canonical UTF-8 logical line, returned only after the original audit is flushed.
    return serialized.encode("utf-8")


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
    from Sensor.powershell_4104 import read_script_blocks_status
    _, related = db.get_creation_and_related(str(event.get("process_guid", "")))
    rule = fast_rule(event)
    state = _held_state(controller, event)
    # Optional EID4104 evidence only for a live held process, and only after Hold.
    queried = rule.get("matched") and state == "HELD"
    blocks, status = read_script_blocks_status(event) if queried else ([], "NOT_QUERIED")
    context = build_evidence_context(event, rule=rule, hold_status=state,
                                     related=related, script_blocks=blocks)
    context["powershell_4104_status"] = status
    from agent.lineage import local_tree
    context["lineage"] = local_tree(db, event)
    return context


def _audit_summary(context, verdict, event):
    from agent.guarded_containment import parse_event_time, MAX_EVENT_AGE_SEC
    stamp = parse_event_time(event)
    # Inference can outlive the validity window.
    fresh = bool(stamp and 0 <= (datetime.now(timezone.utc) - stamp).total_seconds()
                 <= MAX_EVENT_AGE_SEC)
    indirect = context.get("lineage", {}).get("wmi")
    return {**({"wmi_context": indirect} if indirect else {}), **audit_context(context), **assess({**context, "fresh": fresh}, verdict)}


def worker_loop(db: QueueDB, config: Dict[str, Any], data_dir: Path, stop_event: threading.Event, controller=None, ai=None, *, once=False, demo_scope=None):
    from agent.bo_nao_ai import BoNaoAIAgent
    from agent.guarded_containment import eligible_evidence, event_guid
    from utils.bo_giai_ma import BoGiaiMaPowerShell
    from agent.evidence_context import prepare_for_slm

    # Fingerprints prevent repeated reviews of identical corroborating telemetry.
    from collections import OrderedDict
    reviewed_fingerprints = OrderedDict()
    def remember(key):
        reviewed_fingerprints[key] = True
        if len(reviewed_fingerprints) > 8192:
            reviewed_fingerprints.popitem(last=False)
    ai = ai if ai is not None else BoNaoAIAgent(model=config["model"], base_model=config["base_model"], offline=config["offline"], timeout_sec=config["ai_timeout_sec"])
    log_path = data_dir / "decision_audit.jsonl"
    heartbeat_path = data_dir / "heartbeat.json"
    mode = config["response_mode"]
    if mode == CONTROLLED_MODE and (controller is None or controller.live or
                                    getattr(controller, "controlled_mode", False) is not True):
        raise PermissionError("Controlled monitor requires a non-destructive controller")
    lab_mode = mode == "OWNED_CHILD_LAB"
    if lab_mode:
        from agent.two_stage import TwoStageController
        from agent.owned_lab import Q5_AUDIT
        bound = getattr(getattr(controller, 'owned_lab', None), '_q5', None)
        if (bound is not None or getattr(ai, 'audit_version', None) == Q5_AUDIT) and bound is not ai:
            raise PermissionError("Lab worker identity mismatch")
        if (not once or type(controller) is not TwoStageController or controller.live
                or controller.owned_lab is None or controller.owned_lab.root != data_dir
                or config.get("offline") is not True):
            raise PermissionError("Dedicated offline controller required")
    if demo_scope is not None:
        from agent.integrated_demo import IntegratedDemo
        from agent.rearmable_demo import RearmableDemo
        if (type(demo_scope) not in (IntegratedDemo, RearmableDemo) or demo_scope.ai is not ai
                or once or mode != CONTROLLED_MODE or lab_mode):
            raise PermissionError("Integrated demo must share the ordinary local worker")
    recent_error = config.get("load_error")
    error_count = config.get("load_error_count", 0)
    last_error_utc = config.get("load_error_utc")
    degraded = False
    last_heartbeat = 0.0
    while not stop_event.is_set():
        if demo_scope is not None:
            demo_scope.poll()
        if time.monotonic() - last_heartbeat >= 5:
            stats = db.queue_stats()
            pending = stats["ready"] + stats["deferred"] + stats["processing"]
            write_atomic_json(heartbeat_path, {
                "updated_utc": utc_now(), "pid": os.getpid(),
                "pending_events": pending,
                "queue": stats,
                "backlog": pending >= 50,
                "ai_status": "DEGRADED" if degraded else "READY",
                "ai_backend": "embedded",
                "response_mode": mode,
                "response_scope": "ACTIVE_FIXTURE_ONLY" if lab_mode else "NO_AUTHORIZED_TARGET" if mode == CONTROLLED_MODE else "OFFLINE_REPLAY",
                "sensor_mode_configured": config.get("sensor_mode", "poll"),
                "last_error": recent_error,
                "last_error_utc": last_error_utc,
                "error_count": error_count,
            })
            last_heartbeat = time.monotonic()
        wake = getattr(db, "work_available", None)
        if wake is not None:
            wake.clear()
        event = db.next_pending(controller.held_record_ids() if controller is not None else [])
        if event is None:
            if once:
                return
            (wake if wake is not None else stop_event).wait(1)
            continue
        record_id = int(event["record_id"])
        try:
            eid = int(event.get("event_id", 0))
            if event.get("queued_utc"):
                event["queue_latency_ms"] = max(0, round(
                    (time.time()-datetime.fromisoformat(event["queued_utc"]).timestamp())*1000, 3))
            if event.get("observation_only"):
                # Evidence stays in the queue. Never resolve a PID or request a hold.
                pass
            elif eid == 1:
                context = _slm_evidence(db, event, controller)
                from agent.q5_model import NAME as q5_name
                if mode in ("SIMULATION_ONLY", CONTROLLED_MODE, "OWNED_CHILD_LAB") and getattr(ai, "model", None) == q5_name:
                    from agent.script_context import enrich, observations
                    enrich(db, event, context)
                    import re
                    if re.search(r"\bwmic(?:\.exe)?\b", event.get("command_line") or "", re.I):
                        from agent.wmi_context import local_wmi
                        context["lineage"]["wmi"] = local_wmi(event)
                    if getattr(db, "extended_sensor", False) is True:
                        context["sysmon_metadata"] = observations(db,event)
                processed = prepare_for_slm(BoGiaiMaPowerShell.tien_xu_ly_su_kien(event), context)
                # No process is held during simulation.
                started = time.monotonic()
                ai.timeout_sec = config.get("ai_timeout_sec", 120)
                if lab_mode and getattr(controller.owned_lab, "require_investigation", False):
                    processed["request_investigation"] = True
                verdict = ai.phan_tich_su_kien(processed)
                elapsed_ms = round((time.monotonic() - started) * 1000, 3)
                if controller is not None and controller.live:
                    response = controller.resolve(event, verdict, permit_kill=False)
                else:
                    response = {"executed_action": "NONE", "response_reason": "NO_AUTHORIZED_TARGET" if mode == CONTROLLED_MODE else "SIMULATION_ONLY"}
                response["slm_latency_ms"] = elapsed_ms
                degraded = str(verdict.get("severity", "")).upper() == "ERROR"
                if str(verdict.get("severity", "")).upper() == "ERROR":
                    recent_error = str(verdict.get("reasoning", "AI unavailable"))[:300]
                    error_count += 1
                    last_error_utc = utc_now()
                    LOG.warning("SLM unavailable, fail-safe release for EID1=%s: %s", record_id, recent_error)
                if lab_mode:
                    response["response_reason"] = "PENDING_OWNED_LAB_VALIDATION"
                recorded_audit = audit_verdict(log_path, event, verdict, mode, response,
                              context_summary=_audit_summary(context, verdict, event))
                if demo_scope is not None:
                    demo_scope.remember_audit(event, recorded_audit)
                if lab_mode:
                    controller.resolve_owned_lab(event, log_path)
                remember(context["evidence_fingerprint"])
                LOG.info("AI reviewed EID1 record=%s action=%s (guarded by actual held state)",
                         record_id, verdict.get("action"))
            elif eid == 5 and mode in ("SIMULATION_ONLY", CONTROLLED_MODE) and getattr(db, "extended_sensor", False) is True:
                from agent.script_context import record_closed
                record_closed(db,event,data_dir)
            elif eid == 5 or event.get("observation_only"):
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
                        if controller is not None and controller.live and _held_state(controller, creation) != "HELD":
                            LOG.info("Evidence %s for guid=%s: process no longer HELD; no second SLM call",
                                     record_id, event_guid(event))
                        else:
                            context = _slm_evidence(db, creation, controller)
                            fingerprint = context["evidence_fingerprint"]
                            if fingerprint in reviewed_fingerprints:
                                LOG.info("No new evidence for guid=%s; skip duplicate SLM", event_guid(event))
                            else:
                                enriched = prepare_for_slm(processed, context)
                                started = time.monotonic()
                                verdict = ai.phan_tich_su_kien(enriched)
                                elapsed_ms = round((time.monotonic() - started) * 1000, 3)
                                degraded = str(verdict.get("severity", "")).upper() == "ERROR"
                                if degraded:
                                    recent_error = str(verdict.get("reasoning", "AI unavailable"))[:300]
                                    error_count += 1
                                    last_error_utc = utc_now()
                                # Live termination is gated on the exact currently HELD EID1.
                                if controller is not None and controller.live:
                                    response = controller.resolve(creation, verdict, permit_kill=False)
                                else:
                                    response = {"executed_action": "NONE", "response_reason": "NO_AUTHORIZED_TARGET" if mode == CONTROLLED_MODE else "SIMULATION_ONLY"}
                                response["slm_latency_ms"] = elapsed_ms
                                response["queue_latency_ms"] = event.get("queue_latency_ms")
                                recorded_audit = audit_verdict(log_path, creation, verdict, mode, response, matching,
                                              context_summary=_audit_summary(context, verdict, creation))
                                if demo_scope is not None:
                                    demo_scope.remember_audit(creation, recorded_audit)
                                remember(fingerprint)
                                LOG.info("New independent evidence guid=%s action=%s reason=%s",
                                         event_guid(event), response["executed_action"], response["response_reason"])
                    else:
                        LOG.info("Evidence record=%s ignored for response: %s", record_id, reason)
            db.done(record_id)
            if once:
                return
        except Exception as exc:
            db.failed(record_id, retry_seconds=config["retry_seconds"])
            if once:
                raise
            degraded = True
            recent_error = type(exc).__name__
            error_count += 1
            last_error_utc = utc_now()
            LOG.warning("AI pending record=%s (retry in %.1fs): %s", record_id, config["retry_seconds"], recent_error)
            stop_event.wait(.2)


def detect_running_edr_instances(exclude_pid: Optional[int] = None):
    """Best-effort detection of other running DACN main.py daemons (read-only)."""
    if os.name != "nt":
        return []
    me = os.getpid() if exclude_pid is None else exclude_pid
    excluded = {me, os.getppid()}
    found = []
    try:
        import psutil
        for proc in psutil.process_iter(["pid", "name", "cmdline", "memory_info"]):
            try:
                if proc.info["pid"] in excluded:
                    continue
                name = str(proc.info.get("name") or "").lower()
                if name not in ("python.exe", "pythonw.exe"):
                    continue
                cmd = " ".join(proc.info.get("cmdline") or [])
                cl = cmd.lower()
                if "main.py" in cl and "dacn" in cl and "--check" not in cl:
                    mem = proc.info.get("memory_info")
                    found.append({
                        "pid": proc.info["pid"],
                        "rss_mb": round(mem.rss / (1024 * 1024), 1) if mem else None,
                        "cmdline": cmd[:200],
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        return []
    return found


def run_owned_lab(config_path: Path, *, confirm_owned_lab: bool = False) -> Path:
    """Run one controlled live-response lab cycle through the main pipeline.

    Requires explicit --confirm-owned-lab flag. Only terminates the freshly
    created, pre-registered child process owned by this invocation.
    Never modifies config/agent.json or touches non-lab processes.
    """
    if not confirm_owned_lab:
        raise PermissionError("Controlled lab live response requires explicit confirmation (--confirm-owned-lab)")
    config = load_config(config_path)
    from agent.bo_nao_ai import BoNaoAIAgent
    from agent.q5_model import NAME as Q5_NAME
    from agent.two_stage import TwoStageController
    from v61_lab import enabled, status, events, utc
    ai = BoNaoAIAgent(model=config["model"], base_model=config["base_model"],
                      offline=config["offline"], timeout_sec=config["ai_timeout_sec"])
    with ai.backend:
        ctrl = TwoStageController.for_owned_lab()
        lab = ctrl.owned_lab
        if config["model"] == Q5_NAME:
            lab.bind_q5(ai)
        LOG.info("OWNED_CHILD_LAB root=%s model=%s", lab.root, config["model"])
        start = utc()
        try:
            db = QueueDB(lab.root / "queue.sqlite")
            event = lab.begin()
            collector_loop(db, config["polling_interval"], lab.root / "cursor.json",
                           ctrl, lab.audit, events=[event])
            worker_loop(db, dict(config, response_mode="OWNED_CHILD_LAB"), lab.root,
                        threading.Event(), ctrl, ai, once=True)
        except Exception as exc:
            lab.record("REVIEW_REQUIRED", error=type(exc).__name__)
            raise
        finally:
            if lab.control is not None:
                alive = lab.control.poll() is None
                lab.control.stdin.close()
                lab.record("CONTROL_EXIT", alive_before_release=alive,
                           code=lab.control.wait(timeout=10))
        end = utc()
        time.sleep(2)
        protected = enabled(status())
        window = events(start, end)
        lab.record("WINDOW", protected=protected, status=window.get("status"),
                   counts=window.get("counts"), start=start, end=end)
        if not protected or window.get("status") != "OK" or window.get("events") != []:
            raise RuntimeError("Attribution requires review")
        return lab.root


def run(config_path: Path, check: bool = False, *, integrated_demo=False, rearmable_demo=False):
    config = load_config(config_path)
    data_dir = ROOT / "data"
    logs_dir = ROOT / "logs"
    from agent.q5_model import NAME
    if config["model"] == NAME:
        data_dir = data_dir / "v41_q5"
        logs_dir = logs_dir / "v41_q5"
    if check:
        print("DACN Git Agent: configuration OK")
        print("AI backend: embedded GGUF; file:", config["base_model"])
        print("Model:", config["model"])
        print("Response mode:", config["response_mode"])
        print("Response scope: explicit confirmed lab only; other events are alert/review only")
        print("Live session: --controlled-response --confirm-controlled-response")
        print("External lab: --external-lab --confirm-external-lab (exact operator approval required)")
        print("One-shot normal close: --external-lab --confirm-external-lab --auto-close-external-lab")
        print("Integrated one-worker demo: --integrated-demo --confirm-integrated-demo")
        print("Rearmable demo: --rearmable-demo --confirm-rearmable-demo")
        print("Pipeline: V6.7 exact audit reuse demo (configuration check only)")
        others = detect_running_edr_instances()
        if others:
            print(f"WARNING: {len(others)} other DACN EDR instance(s) running:")
            for item in others:
                print(f"  PID={item['pid']} RSS={item['rss_mb']} MiB CMD={item['cmdline']}")
        return

    if integrated_demo or rearmable_demo:
        if os.name != "nt" or config["model"] != NAME or detect_running_edr_instances():
            raise PermissionError("Integrated demo requires the Windows VM, local Q5 and no other Agent")
    data_dir.mkdir(parents=True, exist_ok=True)
    configure_logging(logs_dir)
    with SingleInstance(data_dir / "agent.lock"):
        db = QueueDB(data_dir / "pending_events.sqlite3")
        db.extended_sensor = config["model"] == NAME
        from agent.two_stage import TwoStageController
        controller = TwoStageController(data_dir / "holds.sqlite3", timeout_sec=config["hold_timeout_sec"],
                                        live=False, controlled_mode=True)
        for restored in controller.watchdog(all_pending=True):
            LOG.warning("Recovered previous hold: %s", restored)
        LOG.info("DACN Git Agent starting; embedded AI model=%s", config["model"])
        LOG.info("Controlled response policy active; unregistered targets are alert/review only")
        from agent.bo_nao_ai import BoNaoAIAgent
        ai = BoNaoAIAgent(model=config["model"], base_model=config["base_model"], offline=config["offline"], timeout_sec=config["ai_timeout_sec"])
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
            load_errors = 0
            while not stop_event.is_set():
                try:
                    ai.backend.load()
                    break
                except Exception as exc:
                    load_errors += 1
                    config.update(load_error=type(exc).__name__, load_error_count=load_errors,
                                  load_error_utc=utc_now())
                    LOG.exception("Model unavailable, collector remains active")
                    write_atomic_json(data_dir / "heartbeat.json", {
                        "updated_utc": utc_now(), "pid": os.getpid(), "ai_status": "UNAVAILABLE",
                        "response_mode": config["response_mode"], "pending_events": db.count_pending(),
                        "last_error": type(exc).__name__, "error_count": load_errors,
                        "last_error_utc": utc_now()})
                    stop_event.wait(config["retry_seconds"])
            if rearmable_demo:
                from agent.rearmable_demo import RearmableDemo
                scope = RearmableDemo.open(config, ai, ROOT)
                worker_loop(db, config, data_dir, stop_event, controller, ai=ai, demo_scope=scope)
            elif integrated_demo:
                from agent.integrated_demo import IntegratedDemo
                scope = IntegratedDemo.arm(config, ai, ROOT)
                worker_loop(db, config, data_dir, stop_event, controller, ai=ai, demo_scope=scope)
            else:
                worker_loop(db, config, data_dir, stop_event, controller, ai=ai)
        except KeyboardInterrupt:
            LOG.info("Stopping DACN Git Agent")
        finally:
            stop_event.set()
            ai.backend.close()
            for recovered in controller.watchdog(all_pending=True):
                LOG.warning("Shutdown release: %s", recovered)


def main():
    parser = argparse.ArgumentParser(description="DACN Git auto-starting VM agent")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG if DEFAULT_CONFIG.exists() else ROOT / "config" / "agent.example.json")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--check-model", action="store_true")
    parser.add_argument("--controlled-response", "--owned-lab", dest="owned_lab", action="store_true",
                        help="Run one controlled live-response validation on a newly registered owned child process")
    parser.add_argument("--confirm-controlled-response", "--confirm-owned-lab", dest="confirm_owned_lab", action="store_true",
                        help="Explicit operator confirmation required together with --owned-lab")
    parser.add_argument("--external-lab", action="store_true", help="Review a newly started external Atomic WMI blank Notepad fixture")
    parser.add_argument("--confirm-external-lab", action="store_true", help="Explicit confirmation of external lab session; exact target approval still required")
    parser.add_argument("--auto-close-external-lab", action="store_true", help="Preauthorize one normal, non-forced Notepad window close in the confirmed VM test session")
    parser.add_argument("--integrated-demo", action="store_true", help="One worker for ordinary monitoring and one preauthorized WMI normal-close demo")
    parser.add_argument("--confirm-integrated-demo", action="store_true", help="Authorize one fixed benign WMI normal-close session (10 minutes)")
    parser.add_argument("--rearmable-demo", action="store_true", help="Continuous ordinary monitor with interactive single-use WMI lab registration")
    parser.add_argument("--confirm-rearmable-demo", action="store_true", help="Enable the local ARM_WMI console command, not standing reaction authorization")
    args = parser.parse_args()
    if args.rearmable_demo or args.confirm_rearmable_demo:
        if (not args.rearmable_demo or not args.confirm_rearmable_demo
                or args.integrated_demo or args.confirm_integrated_demo
                or args.external_lab or args.confirm_external_lab or args.auto_close_external_lab
                or args.owned_lab or args.confirm_owned_lab or args.check or args.check_model):
            raise SystemExit("Use --rearmable-demo --confirm-rearmable-demo without other run modes")
        run(args.config, rearmable_demo=True)
        return
    if args.integrated_demo or args.confirm_integrated_demo:
        if (not args.integrated_demo or not args.confirm_integrated_demo
                or args.external_lab or args.confirm_external_lab or args.auto_close_external_lab
                or args.owned_lab or args.confirm_owned_lab or args.check or args.check_model):
            raise SystemExit("Use --integrated-demo --confirm-integrated-demo without other run modes")
        run(args.config, integrated_demo=True)
        return
    if args.auto_close_external_lab and (not args.external_lab or not args.confirm_external_lab):
        raise SystemExit("--auto-close-external-lab requires --external-lab --confirm-external-lab")
    if args.external_lab:
        if not args.confirm_external_lab or args.owned_lab or args.check or args.check_model:
            raise SystemExit("External lab requires --external-lab --confirm-external-lab and no other run option")
        from agent.external_lab import run_external_lab
        kwargs = {"confirm": True}
        if args.auto_close_external_lab:
            kwargs["auto_close"] = True
        root = run_external_lab(args.config, **kwargs)
        print("EXTERNAL LAB VERIFIED:", root)
        return
    if args.confirm_external_lab:
        raise SystemExit("--confirm-external-lab requires --external-lab")
    if args.owned_lab:
        if not args.confirm_owned_lab:
            raise SystemExit("ERROR: --controlled-response requires explicit --confirm-controlled-response confirmation")
        root = run_owned_lab(args.config, confirm_owned_lab=True)
        print("CONTROLLED_RESPONSE completed (scope=OWNED_CHILD_LAB):", root)
        return
    if args.check_model:
        from agent.bo_nao_ai import BoNaoAIAgent
        cfg = load_config(args.config)
        backend = BoNaoAIAgent(cfg["model"], base_model=cfg["base_model"], offline=cfg["offline"]).backend
        with backend:
            print("Model loaded:", backend.device)
            print(backend.generate([{"role":"user","content":"Return JSON only: {\"status\":\"ok\"}"}], time.monotonic()+cfg["ai_timeout_sec"]))
        return
    run(args.config, check=args.check)


if __name__ == "__main__":
    main()
