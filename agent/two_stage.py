"""Fast-rule hold + bounded SLM decision for the DACN Windows laboratory VM.

No shell commands from telemetry are executed. Actions verify process identity.
A dedicated watchdog resumes suspended processes on timeout or agent restart.
"""
from __future__ import annotations
import json
import ntpath
import re
import sqlite3
from contextlib import contextmanager
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional
from agent.guarded_containment import parse_event_time, high_risk_command
from utils.bo_giai_ma import BoGiaiMaPowerShell

SHELLS = {'powershell.exe', 'pwsh.exe'}
MAX_EVENT_DELAY_SEC = 8
MAX_CLOCK_SKEW_SEC = 10
SUPPORTED_RESPONSE_MODES = {
    'CONTROLLED_RESPONSE': 'Runtime mode; no action without an explicitly confirmed registered lab session.',
    'SIMULATION_ONLY': 'Historical offline benchmark only; not accepted in runtime configuration.',
    'OWNED_CHILD_LAB': 'Controlled live response restricted to a pre-registered owned child handle.',
    'GUARDED_AUTO': 'Controller-level fail-closed mode. Disabled in unattended config while SLM FPR > 5%.',
}
PROTECTED_PROCESS_NAMES = frozenset({
    'system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe', 'lsass.exe',
    'winlogon.exe', 'svchost.exe', 'explorer.exe', 'dwm.exe', 'conhost.exe',
    'msmpeng.exe', 'nissrv.exe', 'mpdefendercoreservice.exe', 'securityhealthservice.exe',
    'sysmon.exe', 'sysmon64.exe',
    'code.exe', 'devenv.exe', 'pycharm64.exe', 'python.exe', 'pythonw.exe',
})
PROTECTED_ACCOUNT_MARKERS = ('system', 'local service', 'network service', 'dwm-', 'umfd-')


def evaluate_response_gate(
    event: Dict[str, Any],
    audit_row: Optional[Dict[str, Any]] = None,
    *,
    mode: str = 'SIMULATION_ONLY',
    owner_pid: Optional[int] = None,
    parent_pid: Optional[int] = None,
    registered: bool = False,
    policy_authorization: Optional[str] = None,
    max_age_sec: float = 120.0,
) -> Dict[str, Any]:
    """Fail-closed 7-point pre-action gate before any real process termination.

    SLM classification alone can never authorize termination.
    Returns dict(allowed=bool, checks=dict, reasons=list).
    """
    from agent.lineage import guid as parse_guid
    checks: Dict[str, bool] = {}
    reasons = []
    mode_u = str(mode or '').upper()

    # 1. PID validity and protected executable guard
    pid = event.get('pid')
    image = ntpath.basename(str(event.get('image', '')).replace('/', '\\')).lower()
    checks['pid_valid'] = (type(pid) is int and pid > 4 and image not in PROTECTED_PROCESS_NAMES)
    if not checks['pid_valid']:
        reasons.append('PROTECTED_IMAGE' if image in PROTECTED_PROCESS_NAMES else 'INVALID_PID')

    # 2. ProcessGuid validity
    ev_guid = parse_guid(event.get('process_guid'))
    checks['process_guid_valid'] = bool(ev_guid)
    if not checks['process_guid_valid']:
        reasons.append('INVALID_PROCESS_GUID')

    # 3. Creation timestamp validity and freshness
    created = parse_event_time(event)
    age_ok = False
    if created is not None:
        age = (datetime.now(timezone.utc) - created).total_seconds()
        age_ok = (-MAX_CLOCK_SKEW_SEC <= age <= max_age_sec)
    checks['creation_time_valid'] = age_ok
    if not age_ok:
        reasons.append('NO_OR_STALE_EVENT_TIMESTAMP')

    # 4. Ownership / non-protected account (and parent owner match for lab)
    user = str(event.get('user', '')).strip().lower()
    account_ok = bool(user) and not any(m in user for m in PROTECTED_ACCOUNT_MARKERS)
    if owner_pid is not None and parent_pid is not None:
        account_ok = account_ok and (str(parent_pid) == str(owner_pid))
    checks['ownership_valid'] = account_ok
    if not account_ok:
        reasons.append('PROTECTED_OR_UNOWNED_ACCOUNT')

    # 5. Registered target check
    if mode_u == 'OWNED_CHILD_LAB':
        checks['registered_target'] = bool(registered)
        if not registered:
            reasons.append('TARGET_NOT_REGISTERED')
    elif mode_u == 'GUARDED_AUTO':
        checks['registered_target'] = image in SHELLS
        if not checks['registered_target']:
            reasons.append('NOT_ALLOWED_SHELL')
    else:
        checks['registered_target'] = False
        reasons.append('MODE_NOT_LIVE')

    # 6. Evidence Validation gate
    row = audit_row or {}
    ev_ok = (
        row.get('identity_status') == 'BOUND'
        and row.get('identity_conflict') is False
        and row.get('fresh') is True
        and row.get('error_status') is None
        and (row.get('planner_errors') or []) == []
        and (not ev_guid or parse_guid(row.get('process_guid')) == ev_guid)
        and (type(pid) is not int or row.get('pid') == pid)
    )
    checks['evidence_validated'] = ev_ok
    if not ev_ok:
        reasons.append('EVIDENCE_VALIDATION_FAILED')

    # 7. Policy Decision gate (never SLM label alone)
    if mode_u == 'OWNED_CHILD_LAB':
        policy_ok = (
            row.get('policy_decision') in ('ALLOW', 'REVIEW_REQUIRED')
            and policy_authorization == 'REGISTERED_CHILD_ONLY'
            and row.get('executed_action') == 'NONE'
        )
    elif mode_u == 'GUARDED_AUTO':
        from agent.guarded_containment import policy_approves
        policy_ok = (
            row.get('policy_decision') in ('SIMULATED_CONTAINMENT', 'KILL_APPROVED')
            and policy_approves(row)
            and policy_authorization == 'CORRELATED_GUARDED_AUTO'
        )
    else:
        policy_ok = False
    checks['policy_authorized'] = policy_ok
    if not policy_ok:
        reasons.append('POLICY_NOT_AUTHORIZED')

    return {
        'allowed': mode_u in ('OWNED_CHILD_LAB', 'GUARDED_AUTO') and all(checks.values()),
        'mode': mode_u,
        'checks': checks,
        'reasons': reasons,
    }


def ads_exec_command(cleaned: str) -> bool:
    """Generic behavioral check: PowerShell NTFS ADS access + dynamic execution.

    Benign read-only ADS inspections (e.g., Get-Content -Stream Zone.Identifier)
    without dynamic execution do not match.
    """
    s = (cleaned or '').lower()
    has_stream_cmd = bool(re.search(r'\b(add-content|set-content|get-content|ac|sc|gc)\b', s))
    has_stream_arg = bool(re.search(r'(?:^|\s)-stream(?:\s|:|$)', s))
    has_dyn_exec = bool(re.search(r'\b(iex|invoke-expression|invoke-command)\b', s))
    return has_stream_cmd and has_stream_arg and has_dyn_exec


def fast_rule(event: Dict[str, Any]) -> Dict[str, Any]:
    """Conservative precision-first local rule: no encoded-only or admin commands."""
    if event.get("observation_only"):
        from agent.lineage import guid
        eid = event.get("event_id")
        fields = event.get("event_data") or {}
        advisory = None
        if (eid == 8 and event.get("process_bound") and guid(fields.get("TargetProcessGuid"))
                and guid(event.get("process_guid")) != guid(fields["TargetProcessGuid"])):
            advisory = "CROSS_PROCESS_THREAD"
        elif eid == 21 and fields.get("Operation","").lower() == "created":
            advisory = "SUBSCRIPTION_BINDING"
        elif eid == 1 and event.get("document_reference") and event.get("process_bound"):
            advisory = "DOCUMENT_CONTEXT"
        return dict(matched=False, rule_id="OBSERVATION_ONLY", techniques=[], advisory=advisory)
    if str(event.get('event_id') or '') != '1':
        return {'matched': False, 'rule_id': 'NOT_PROCESS_CREATE', 'techniques': []}
    image = ntpath.basename(str(event.get('image', '')).replace('/', '\\')).lower()
    if image not in SHELLS:
        return {'matched': False, 'rule_id': 'NOT_POWERSHELL', 'techniques': []}
    if not isinstance(event.get("command_line"), str):
        return {"matched": False, "rule_id": "MISSING_COMMAND", "techniques": []}
    processed = BoGiaiMaPowerShell.tien_xu_ly_su_kien(event)
    command = processed.get('cleaned_command', '')
    if high_risk_command(command):
        return {'matched': True, 'rule_id': 'FR-PS-INMEM-001', 'techniques': ['T1059.001'], 'reason': 'PowerShell combined fetch+execute or base64 in-memory execution'}
    if ads_exec_command(command):
        return {'matched': True, 'rule_id': 'FR-PS-ADS-001', 'techniques': ['T1059.001', 'T1564.004'], 'reason': 'PowerShell NTFS Alternate Data Stream access combined with dynamic execution'}
    return {'matched': False, 'rule_id': 'NO_HIGH_CONFIDENCE_SIGNAL', 'techniques': []}


def _norm(path: str) -> str:
    return ntpath.normcase(path.replace('/', '\\').removeprefix('\\\\?\\').removeprefix('\\??\\'))


def checked_process(event: Dict[str, Any], factory: Optional[Callable] = None, max_age: float = MAX_EVENT_DELAY_SEC):
    """Return (process, reason); reject stale events, reused PID, system accounts."""
    try:
        created = parse_event_time(event)
        if created is None:
            return None, 'NO_EVENT_TIMESTAMP'
        age = (datetime.now(timezone.utc) - created).total_seconds()
        if age < -MAX_CLOCK_SKEW_SEC or age > max_age:
            return None, 'EVENT_TOO_OLD'
        pid = event.get('pid')
        if type(pid) is not int or pid <= 4:
            return None, 'INVALID_PID'
        user = str(event.get('user', '')).strip().lower()
        if not user or any(x in user for x in ('system', 'local service', 'network service', 'dwm-', 'umfd-')):
            return None, 'PROTECTED_ACCOUNT'
        image = _norm(str(event.get('image', '')))
        if ntpath.basename(image) in PROTECTED_PROCESS_NAMES or ntpath.basename(image) not in SHELLS:
            return None, 'NOT_POWERSHELL'
        if factory is None:
            import psutil
            factory = psutil.Process
        proc = factory(pid)
        if _norm(str(proc.exe())) != image or str(proc.username()).strip().lower() != user:
            return None, 'IDENTITY_MISMATCH'
        if abs(float(proc.create_time()) - created.timestamp()) > MAX_CLOCK_SKEW_SEC:
            return None, 'PID_REUSE_OR_TIME_MISMATCH'
        if not proc.is_running():
            return None, 'NOT_RUNNING'
        return proc, 'VERIFIED'
    except Exception as exc:
        return None, 'PROCESS_ERROR_' + type(exc).__name__


class TwoStageController:
    """SQLite holds persist across crashes. Operations synchronized with the watchdog."""
    def __init__(self, database: Path, *, timeout_sec: float = 5, process_factory=None, live: bool = False, clock=time.monotonic, controlled_mode: bool = False):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.timeout_sec = max(1., min(float(timeout_sec), 20.))
        self.process_factory = process_factory
        self.live = bool(live)
        self.controlled_mode = bool(controlled_mode)
        if self.controlled_mode and self.live:
            raise PermissionError("Unattended live response is not allowed")
        self._owned_lab = None
        self.clock = clock
        self.lock = threading.RLock()
        with self._db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS holds (record_id INTEGER PRIMARY KEY, event_json TEXT NOT NULL, deadline_utc REAL NOT NULL, status TEXT NOT NULL)')

    @classmethod
    def for_owned_lab(cls):
        """Create a single-use controller. No target arguments or config switch."""
        from agent.owned_lab import OwnedLab
        scope = OwnedLab()
        controller = cls(scope.root / "holds.sqlite", live=False, controlled_mode=True)
        controller._owned_lab = scope
        return controller

    @property
    def owned_lab(self):
        return self._owned_lab

    def resolve_owned_lab(self, event, audit_path):
        """Only the original Popen handle is actionable, never a PID lookup."""
        with self.lock:
            scope = self._owned_lab
            if self.live or scope is None or scope.consumed:
                raise PermissionError("No unused lab authorization")
            scope.consumed = True
            scope.authorize(event, audit_path)
            child = scope.child
            scope.record("AUTHORIZED", actor="TwoStageController", policy="OWNED_FIXTURE_ONLY")
            if child.poll() is not None or time.monotonic() >= scope.deadline:
                raise PermissionError("Child exited or authorization expired")
            started = datetime.now(timezone.utc)
            tick = time.perf_counter_ns()
            child.terminate()
            code = child.wait(timeout=5)
            elapsed_ns = time.perf_counter_ns()-tick
            scope.record("TERMINATE_RETURNED", alive_before=True, exit_code=code,
                         response_utc=started.isoformat(), cleanup_only=False,
                         termination_ms=elapsed_ns/1e6 if elapsed_ns>0 else None)
            if code != 1 or child.poll() != 1:
                raise RuntimeError("Unattributed exit")
            scope.verify_exit(started)
            try:
                scope.artifact.isolate()
                scope.record("QUARANTINED", sha256=scope.artifact.sha)
                scope.observe()
                scope.artifact.rollback_test()
                scope.verify_restore()
            except Exception as exc:
                scope.record("RECOVERY_REQUIRED", error=type(exc).__name__)
                raise

    @contextmanager
    def _db(self):
        db = sqlite3.connect(str(self.database), timeout=10)
        try:
            db.execute('PRAGMA busy_timeout=10000')
            with db:
                yield db
        finally:
            db.close()

    def _get(self, rid):
        with self._db() as db:
            row = db.execute('SELECT event_json,deadline_utc,status FROM holds WHERE record_id=?', (int(rid),)).fetchone()
        return row

    def _save(self, rid, event, deadline, status):
        with self._db() as db:
            db.execute('INSERT OR REPLACE INTO holds VALUES (?,?,?,?)', (int(rid), json.dumps(event, ensure_ascii=False), deadline, status))

    def held_record_ids(self):
        """Prioritize SLM analysis for processes currently suspended in Windows."""
        with self._db() as db:
            rows = db.execute("SELECT record_id FROM holds WHERE status='HELD' ORDER BY deadline_utc").fetchall()
        return [int(row[0]) for row in rows]

    def hold(self, event: Dict[str, Any]) -> Dict[str, Any]:
        matched = fast_rule(event)
        if not matched['matched']:
            return {'executed_action': 'NONE', 'response_reason': matched['rule_id'], 'rule_id': matched['rule_id']}
        rid = int(event['record_id'])
        attempt = datetime.now(timezone.utc)
        created = parse_event_time(event)
        timing = {
            'hold_attempt_utc': attempt.isoformat(),
            'hold_attempt_delay_ms': (round(max(0, (attempt-created).total_seconds()*1000), 3)
                                      if created is not None else None),
        }
        with self.lock:
            existing = self._get(rid)
            if existing:
                return {'executed_action': 'NONE', 'response_reason': 'ALREADY_SEEN', 'rule_id': matched['rule_id'], **timing}
            if self.controlled_mode:
                self._save(rid, event, time.time(), 'NOT_AUTHORIZED')
                return {'executed_action': 'NONE', 'response_reason': 'NO_AUTHORIZED_TARGET', 'rule_id': matched['rule_id'], **timing}
            if not self.live:
                self._save(rid, event, time.time(), 'SIMULATED')
                return {'executed_action': 'SIMULATED_HOLD', 'response_reason': 'SIMULATION_ONLY', 'rule_id': matched['rule_id'], **timing}
            proc, reason = checked_process(event, self.process_factory)
            if proc is None:
                self._save(rid, event, time.time(), reason)
                return {'executed_action': 'NONE', 'response_reason': reason, 'rule_id': matched['rule_id'],
                        'exited_before_hold': reason in ('NOT_RUNNING', 'PROCESS_ERROR_NoSuchProcess'), **timing}
            # Mark before suspending: on abrupt stop, recovery will attempt resume.
            self._save(rid, event, time.time() + self.timeout_sec, 'PENDING_SUSPEND')
            try:
                proc.suspend()
            except Exception as exc:
                self._save(rid, event, time.time(), 'SUSPEND_FAILED')
                return {'executed_action': 'NONE', 'response_reason': 'SUSPEND_FAILED_' + type(exc).__name__, 'rule_id': matched['rule_id'], **timing}
            self._save(rid, event, time.time() + self.timeout_sec, 'HELD')
            return {'executed_action': 'SUSPEND', 'response_reason': 'FAST_RULE', 'rule_id': matched['rule_id'],
                    'hold_utc': datetime.now(timezone.utc).isoformat(), 'time_to_hold_ms': round(max(0, (time.time()-created.timestamp())*1000), 3) if created is not None else None, **timing}

    def _resume(self, event):
        proc, reason = checked_process(event, self.process_factory, max_age=3600)
        if proc is None:
            return 'RESUME_NOT_POSSIBLE_' + reason
        try:
            proc.resume()
            return 'RESUMED'
        except Exception as exc:
            return 'RESUME_FAILED_' + type(exc).__name__

    def resolve(self, event, verdict: Dict[str, Any], *, permit_kill: bool = False):
        if not self.live:
            return {'executed_action': 'NONE', 'response_reason': 'NO_AUTHORIZED_TARGET' if getattr(self, 'controlled_mode', False) else 'SIMULATION_ONLY'}
        rid = int(event['record_id'])
        with self.lock:
            row = self._get(rid)
            if row is None or row[2] != 'HELD':
                return {'executed_action': 'NONE', 'response_reason': 'NOT_HELD_OR_EXPIRED'}
            previous, deadline, _ = row
            original = json.loads(previous)
            if time.time() >= deadline:
                status = self._resume(original)
                self._save(rid, original, deadline, status)
                return {'executed_action': 'RESUME' if status == 'RESUMED' else 'NONE', 'response_reason': 'AI_TIMEOUT_' + status}
            from agent.guarded_containment import policy_approves
            if permit_kill and policy_approves(verdict):
                proc, reason = checked_process(original, self.process_factory, max_age=3600)
                if proc is not None:
                    try:
                        # The Windows termination API is asynchronous: a successful
                        # kill() call is NOT proof that the process has exited.
                        proc.kill()
                        try:
                            proc.wait(timeout=3)
                            # Re-check the SAME psutil process object, never a new
                            # process selected by a potentially reused numeric PID.
                            exited = not proc.is_running()
                        except Exception as verify_exc:
                            exited = False
                            verify_error = type(verify_exc).__name__
                        if exited:
                            self._save(rid, original, deadline, 'TERMINATED_VERIFIED')
                            return {'executed_action': 'KILL_PROCESS',
                                    'response_reason': 'SLM_APPROVED_POST_VERIFY_OK',
                                    'kill_verified': True}
                        # Keep HELD under watchdog supervision so its deadline will
                        # release any still-running process after an uncertain kill.
                        return {'executed_action': 'KILL_REQUESTED',
                                'response_reason': 'POST_VERIFY_INCOMPLETE_' + locals().get('verify_error', 'STILL_RUNNING'),
                                'kill_verified': False}
                    except Exception as exc:
                        reason = 'KILL_FAILED_' + type(exc).__name__
                # Fail safe: try to release if kill fails.
                resumed = self._resume(original)
                self._save(rid, original, deadline, resumed)
                return {'executed_action': 'RESUME' if resumed == 'RESUMED' else 'NONE', 'response_reason': reason + '_' + resumed}
            status = self._resume(original)
            self._save(rid, original, deadline, status)
            return {'executed_action': 'RESUME' if status == 'RESUMED' else 'NONE', 'response_reason': 'SLM_RELEASE_' + status}

    def watchdog(self, *, all_pending: bool = False):
        """On restart call all_pending=True before subscribing to new events."""
        if not self.live:
            return []
        with self.lock:
            with self._db() as db:
                rows = db.execute("SELECT record_id,event_json,deadline_utc,status FROM holds WHERE status IN ('HELD','PENDING_SUSPEND')").fetchall()
            results = []
            for rid, raw, deadline, state in rows:
                if all_pending or state == 'PENDING_SUSPEND' or time.time() >= deadline:
                    event = json.loads(raw)
                    status = self._resume(event)
                    self._save(rid, event, deadline, status)
                    results.append({'record_id': rid, 'process_guid': event.get('process_guid', ''), 'pid': event.get('pid'), 'audit_phase': 'WATCHDOG', 'executed_action': 'RESUME' if status == 'RESUMED' else 'NONE', 'response_reason': 'WATCHDOG_' + status})
            return results
