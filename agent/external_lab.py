"""V6.4: single, explicitly authorized external Notepad lab trial.

The WMI correlation is advisory, not proof of malicious intent. No execution of
telemetry, no generic PID argument, no unattended forced termination, no changes
to Defender, Sysmon, files or persistence. A pre-authorized one-shot session can
request normal window closure of a fresh blank Notepad only; unsaved-work
prompts remain intact. Manual forced termination remains separately gated.
"""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path

from agent.guarded_containment import parse_event_time
from agent.lineage import guid, parent
from agent.wmi_context import correlate_wmi

SCOPE = "EXTERNAL_NOTEPAD_WMI_LAB"
Q5_AUDIT = "V62_BOUNDED_REACT_V41_MERGED_Q5_K_M"
MAX_AGE = 120


def require(ok, message):
    if not ok:
        raise PermissionError(message)


def now():
    return datetime.now(timezone.utc)


def norm(path):
    return ntpath.normcase(ntpath.normpath(str(path or "")))


def windows_paths(root):
    return {
        "notepad": {norm(ntpath.join(root, p)) for p in
                    ("notepad.exe", r"System32\notepad.exe", r"SysWOW64\notepad.exe")},
        "wmic": {norm(ntpath.join(root, p)) for p in
                 (r"System32\wbem\wmic.exe", r"SysWOW64\wbem\wmic.exe")},
        "broker": {norm(ntpath.join(root, p)) for p in
                   (r"System32\wbem\WmiPrvSE.exe", r"SysWOW64\wbem\WmiPrvSE.exe")},
        "cmd": {norm(ntpath.join(root, p)) for p in
                (r"System32\cmd.exe", r"SysWOW64\cmd.exe")},
    }


def fresh(ev, start, at):
    stamp = parse_event_time(ev)
    return bool(stamp and start <= stamp <= at and (at-stamp).total_seconds() <= MAX_AGE)


def blank_notepad(ev, paths, account):
    # No file argument, alternate executable, other user or protected process.
    text = str(ev.get("command_line") or "").strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    return (
        ev.get("event_id") == 1 and type(ev.get("pid")) is int and ev["pid"] > 4
        and bool(guid(ev.get("process_guid"))) and bool(parent(ev))
        and norm(ev.get("image")) in paths["notepad"]
        and norm(ev.get("parent_image")) in paths["broker"]
        and norm(text) in (paths["notepad"] | {"notepad.exe", "notepad"})
        and bool(account) and str(ev.get("user") or "").casefold() == account.casefold()
    )


def select_candidate(rows, start, at, system_root, account):
    """Only one fresh WMI association; never an action authorization by itself."""
    paths = windows_paths(system_root)
    rows = [e for e in rows if e.get("event_id") == 1 and fresh(e, start, at)]
    by_record = {str(e["record_id"]): e for e in rows}
    if len(by_record) != len(rows):
        return None
    matches = {}
    for root in rows:
        if norm(root.get("image")) not in (paths["wmic"] | paths["cmd"]):
            continue
        link = correlate_wmi(root, rows)
        if link.get("status") != "CANDIDATE_ONLY":
            continue
        client = by_record.get(str(link["client_record"]))
        target = by_record.get(str(link["target_record"]))
        if not client or not target or norm(client.get("image")) not in paths["wmic"]:
            continue
        if not blank_notepad(target, paths, account):
            continue
        if str(client.get("user") or "").casefold() != account.casefold():
            continue
        if len({client["pid"], target["pid"]}) != 2:
            continue
        if guid(link["target_guid"]) != guid(target["process_guid"]) or guid(link["broker_guid"]) != parent(target):
            continue
        key = (str(client["record_id"]), str(target["record_id"]))
        item = (root, client, target, link)
        # Prefer the observed direct cmd->wmic root as in the previous Atomic trial.
        if key not in matches or norm(root.get("image")) in paths["cmd"]:
            matches[key] = item
    # Never auto-select between multiple independent candidates.
    return next(iter(matches.values())) if len(matches) == 1 else None


def binding(ev):
    return tuple(str(ev.get(k)) for k in (
        "event_id", "record_id", "pid", "process_guid", "event_time_utc",
        "utc_time", "image", "command_line", "parent_image", "user"
    )) + (str(parent(ev)), str((ev.get("event_data") or {}).get("ParentProcessId")))


def detection_gate(row, root, target, link, start, at):
    """Exact live Q5 advisory ALERT plus independently retrieved source records."""
    require(fresh(root, start, at) and fresh(target, start, at), "STALE_EVIDENCE")
    require(
        row.get("audit_phase") == "SLM" and row.get("response_mode") == "CONTROLLED_RESPONSE"
        and row.get("response_authorized") is False and row.get("executed_action") == "NONE"
        and row.get("model_version") == Q5_AUDIT and row.get("policy_decision") == "ALERT"
        and row.get("identity_status") == "BOUND" and row.get("identity_conflict") is False
        and row.get("fresh") is True and row.get("error_status") is None
        and row.get("planner_errors") == [] and row.get("selected_tool") == "event_correlation"
        and row.get("tool_result_status") == "AVAILABLE"
        and row.get("indirect_target_confirmed") is False
        and row.get("pid") == root.get("pid")
        and str(row.get("record_id")) == str(root.get("record_id"))
        and guid(row.get("process_guid")) == guid(root.get("process_guid"))
        and row.get("event_time_utc") == root.get("event_time_utc")
        and row.get("final_ai_classification") in ("BENIGN", "SUSPICIOUS", "MALICIOUS"),
        "NO_VALID_LIVE_Q5_ALERT")
    require(link.get("status") == "CANDIDATE_ONLY" and row.get("wmi_context") == link
            and str(link.get("target_record")) == str(target.get("record_id"))
            and guid(link.get("target_guid")) == guid(target.get("process_guid"))
            and guid(link.get("broker_guid")) == parent(target),
            "WMI_LINK_MISMATCH")
    trace = row.get("react_trace") or []
    require(len(trace) == 1 and trace[0].get("tool") == "event_correlation"
            and (trace[0].get("observation") or {}).get("possible_wmi_link") == link,
            "NO_MATCHING_TOOL_EVIDENCE")
    return True


def approval_text(target):
    return f"APPROVE {target['pid']} {target['record_id']}"


def approval_gate(typed, target):
    require(typed.strip() == approval_text(target), "OPERATOR_NOT_AUTHORIZED")


def journal(path, state, **data):
    row = {"utc": now().isoformat(), "state": state, "scope": SCOPE, **data}
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    print(state, flush=True)


def read_recent(sensor, floor):
    from Sensor.event_listener import parse_sysmon_event
    query = f"*[System[EventID=1 and EventRecordID>{int(floor)}]]"
    rows = [parse_sysmon_event(x) for x in islice(sensor._iter_event_xml(query), 4097)]
    require(len(rows) <= 4096, "TELEMETRY_WINDOW_OVERFLOW")
    return rows


def latest_record(sensor):
    from Sensor.event_listener import parse_sysmon_event
    query = "*[System[EventID=1]]"
    row = next(iter(sensor._iter_event_xml(query, reverse=True)), None)
    require(row is not None, "NO_SYSMON_BASELINE")
    return int(parse_sysmon_event(row)["record_id"])


def wait_for_candidate(sensor, floor, start, system_root, account):
    deadline = time.monotonic() + 75
    while time.monotonic() < deadline:
        rows = read_recent(sensor, floor)
        candidate = select_candidate(rows, start, now(), system_root, account)
        if candidate:
            time.sleep(1)
            again = select_candidate(read_recent(sensor, floor), start, now(), system_root, account)
            if again and tuple(binding(e) for e in again[:3]) == tuple(binding(e) for e in candidate[:3]):
                return again
        time.sleep(.8)
    raise RuntimeError("NO_UNIQUE_FRESH_WMI_NOTEPAD_CANDIDATE")


def read_exact(sensor, event):
    from Sensor.event_listener import parse_sysmon_event
    query = f"*[System[EventID=1 and EventRecordID={int(event['record_id'])}]]"
    items = list(islice(sensor._iter_event_xml(query), 2))
    require(len(items) == 1, "SOURCE_RECORD_NOT_UNIQUE")
    exact = parse_sysmon_event(items[0])
    require(binding(exact) == binding(event), "SOURCE_RECORD_CHANGED")
    return exact


def wait_exit_record(sensor, event, operation_start):
    from Sensor.event_listener import parse_sysmon_event
    query = f"*[System[EventID=5 and EventRecordID>{int(event['record_id'])}] and EventData[Data[@Name='ProcessId']='{int(event['pid'])}']]"
    deadline = time.monotonic()+12
    while time.monotonic() < deadline:
        rows = [parse_sysmon_event(x) for x in islice(sensor._iter_event_xml(query, reverse=True), 32)]
        hits = [e for e in rows if guid(e.get("process_guid")) == guid(event.get("process_guid"))
                and e.get("pid") == event.get("pid") and norm(e.get("image")) == norm(event.get("image"))
                and parse_event_time(e) and operation_start <= parse_event_time(e) <= now()]
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            break
        time.sleep(.5)
    raise RuntimeError("NO_UNIQUE_MATCHING_EID5")


def get_windows_dir():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetWindowsDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    k.GetWindowsDirectoryW.restype = wintypes.UINT
    buf = ctypes.create_unicode_buffer(32768)
    count = k.GetWindowsDirectoryW(buf, len(buf))
    require(0 < count < len(buf), "WINDOWS_DIRECTORY_UNAVAILABLE")
    return buf.value


class ApprovedNotepadHandle:
    """Same native process handle is checked and used; only a blank Notepad."""
    def __init__(self, target, system_root, account, start, *, graceful_only=False):
        import ctypes
        import psutil
        from ctypes import wintypes as w
        self.ctypes, self.w = ctypes, w
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.target, self.paths = target, windows_paths(system_root)
        self.account, self.start = account, start
        self.handle = None
        self.used = False
        self.graceful_only = graceful_only
        require(fresh(target, start, now()) and blank_notepad(target, self.paths, account), "TARGET_OUT_OF_SCOPE")
        self.k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        self.k.OpenProcess.restype = w.HANDLE
        self.k.CloseHandle.argtypes = [w.HANDLE]
        self.k.CloseHandle.restype = w.BOOL
        self.k.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
        self.k.QueryFullProcessImageNameW.restype = w.BOOL
        self.k.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)]*4
        self.k.GetProcessTimes.restype = w.BOOL
        self.k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
        self.k.WaitForSingleObject.restype = w.DWORD
        self.k.ProcessIdToSessionId.argtypes = [w.DWORD, ctypes.POINTER(w.DWORD)]
        self.k.ProcessIdToSessionId.restype = w.BOOL
        self.k.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
        self.k.TerminateProcess.restype = w.BOOL
        access = 0x1000 | 0x00100000  # query limited information + synchronize
        if not graceful_only:
            access |= 0x0001  # terminate right is manual-only
        self.handle = self.k.OpenProcess(access, False, target["pid"])
        try:
            require(self.handle, "CANNOT_OPEN_APPROVED_NOTEPAD")
            self.verify_live()
        except BaseException:
            self.close()
            raise

    def verify_live(self):
        import psutil
        w, ct, k = self.w, self.ctypes, self.k
        ev = self.target
        require(not self.used and fresh(ev, self.start, now())
                and blank_notepad(ev, self.paths, self.account), "TARGET_EXPIRED_OR_OUT_OF_SCOPE")
        require(k.WaitForSingleObject(self.handle, 0) == 258, "TARGET_ALREADY_EXITED_OR_UNAVAILABLE")
        buf = ct.create_unicode_buffer(32768)
        size = w.DWORD(len(buf))
        require(k.QueryFullProcessImageNameW(self.handle, 0, buf, ct.byref(size)), "LIVE_IMAGE_UNAVAILABLE")
        require(norm(buf.value) == norm(ev["image"]) and norm(buf.value) in self.paths["notepad"], "LIVE_IMAGE_MISMATCH")
        created, exited, kernel, user = (w.FILETIME() for _ in range(4))
        require(k.GetProcessTimes(self.handle, ct.byref(created), ct.byref(exited), ct.byref(kernel), ct.byref(user)), "LIVE_TIME_UNAVAILABLE")
        ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
        stamp = (ticks - 116444736000000000) / 10_000_000
        source = parse_event_time({"event_time_utc": ev.get("utc_time") or ev.get("event_time_utc")})
        require(source and abs(source.timestamp()-stamp) <= 2.0, "CREATION_TIME_MISMATCH")
        current_session, target_session = w.DWORD(), w.DWORD()
        require(k.ProcessIdToSessionId(os.getpid(), ct.byref(current_session))
                and k.ProcessIdToSessionId(ev["pid"], ct.byref(target_session))
                and current_session.value != 0 and current_session.value == target_session.value,
                "NOT_CURRENT_INTERACTIVE_SESSION")
        p = psutil.Process(ev["pid"])
        require(p.username().casefold() == self.account.casefold()
                and abs(p.create_time()-stamp) <= 2.0, "LIVE_OWNER_OR_IDENTITY_MISMATCH")
        args = p.cmdline()
        require(len(args) == 1 and norm(args[0]) in (self.paths["notepad"] | {"notepad.exe", "notepad"}),
                "NOT_EMPTY_NOTEPAD_COMMAND")

    def end_approved_blank_notepad(self, typed):
        require(not self.graceful_only, "FORCED_TERMINATION_DISABLED")
        approval_gate(typed, self.target)
        self.verify_live()
        self.used = True
        require(self.k.TerminateProcess(self.handle, 1), "TERMINATION_REFUSED")
        require(self.k.WaitForSingleObject(self.handle, 5000) == 0, "EXIT_NOT_CONFIRMED")

    def request_preapproved_close(self):
        """Normal top-level Notepad close; never dismiss dialogs or force an exit."""
        require(self.graceful_only, "PREAPPROVED_CLOSE_MODE_REQUIRED")
        self.verify_live()
        ct, w = self.ctypes, self.w
        u = ct.WinDLL("user32", use_last_error=True)
        callback_type = ct.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
        u.EnumWindows.argtypes = [callback_type, w.LPARAM]
        u.EnumWindows.restype = w.BOOL
        u.GetWindowThreadProcessId.argtypes = [w.HWND, ct.POINTER(w.DWORD)]
        u.GetWindowThreadProcessId.restype = w.DWORD
        u.IsWindowVisible.argtypes = [w.HWND]
        u.IsWindowVisible.restype = w.BOOL
        u.IsWindowEnabled.argtypes = [w.HWND]
        u.IsWindowEnabled.restype = w.BOOL
        u.GetClassNameW.argtypes = [w.HWND, w.LPWSTR, ct.c_int]
        u.GetClassNameW.restype = ct.c_int
        u.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
        u.PostMessageW.restype = w.BOOL

        def belongs(hwnd):
            pid = w.DWORD()
            return bool(u.GetWindowThreadProcessId(hwnd, ct.byref(pid))) and pid.value == self.target["pid"]

        def is_notepad(hwnd):
            name = ct.create_unicode_buffer(128)
            return bool(u.GetClassNameW(hwnd, name, len(name))) and name.value.casefold() == "notepad"

        visible = []
        @callback_type
        def collect(hwnd, unused):
            if belongs(hwnd) and u.IsWindowVisible(hwnd):
                visible.append(hwnd)
            return True
        require(u.EnumWindows(collect, 0), "WINDOW_ENUMERATION_FAILED")
        require(len(visible) == 1, "NOT_SINGLE_DISPOSABLE_WINDOW")
        hwnd = visible[0]
        require(is_notepad(hwnd) and u.IsWindowEnabled(hwnd), "NOT_ORDINARY_NOTEPAD_WINDOW")
        self.verify_live()
        require(belongs(hwnd) and is_notepad(hwnd) and u.IsWindowVisible(hwnd)
                and u.IsWindowEnabled(hwnd), "WINDOW_IDENTITY_CHANGED")
        self.used = True
        require(u.PostMessageW(hwnd, 0x0010, 0, 0), "NORMAL_CLOSE_REFUSED")  # WM_CLOSE
        # Unsaved-work dialog remains untouched; no second request or force fallback.
        require(self.k.WaitForSingleObject(self.handle, 8000) == 0, "NORMAL_CLOSE_NOT_CONFIRMED")

    def close(self):
        if self.handle:
            self.k.CloseHandle(self.handle)
            self.handle = None


def validated_prior_audit(data, root, target, link, start, at):
    """Reject any ordinary audit that does not satisfy the original detection gate."""
    require(type(data) is bytes and 0 < len(data) <= 262144, "INVALID_PRIOR_AUDIT")
    rows = data.decode("utf-8").splitlines()
    require(len(rows) == 1, "PRIOR_AUDIT_NOT_UNIQUE")
    row = json.loads(rows[0])
    require(isinstance(row, dict) and row.get("event_id") == 1
            and row.get("process_id") == root.get("pid")
            and norm(row.get("image")) == norm(root.get("image"))
            and row.get("pipeline_version") == "V5", "PRIOR_AUDIT_IDENTITY_MISMATCH")
    stamp = parse_event_time({"event_time_utc": row.get("utc")})
    root_stamp = parse_event_time(root)
    require(stamp and root_stamp and start <= root_stamp <= stamp <= at,
            "PRIOR_AUDIT_TIME_MISMATCH")
    detection_gate(row, root, target, link, start, at)
    return row


def evaluate_external_candidate(cfg, ai, sensor, floor, start, account, system_root,
                                out, candidate, *, auto_close, deadline=None, prior_audit=None):
    """Process one fixed candidate with an already-loaded local model, not a new agent."""
    from agent.autostart import QueueDB, collector_loop, worker_loop
    from agent.two_stage import TwoStageController
    from lab_response_benchmark import enabled, status
    log = out/"controller.jsonl"
    audit = out/"decision_audit.jsonl"
    root, client, target, link = candidate
    guard = None
    try:
        journal(log, "EXTERNAL_CANDIDATE", client_record=client["record_id"], target_record=target["record_id"],
                pid=target["pid"], process_guid=target["process_guid"], link_status="CANDIDATE_ONLY",
                image=target["image"])
        reused = False
        require(deadline is None or time.monotonic() < deadline, "SESSION_AUTHORIZATION_EXPIRED")
        if auto_close and prior_audit is not None:
            try:
                validated_prior_audit(prior_audit, root, target, link, start, now())
            except (PermissionError, ValueError, TypeError, AttributeError) as exc:
                journal(log, "AUDIT_REUSE_REJECTED", reason=str(exc)[:200])
            else:
                # The original row was generated and fsynced by the same worker.
                # Copy its unchanged logical UTF-8 line to a separate sealed trial audit.
                with audit.open("xb") as f:
                    f.write(prior_audit)
                    f.flush()
                    os.fsync(f.fileno())
                reused = True
                journal(log, "AUDIT_REUSED", source="SAME_WORKER_FLUSHED_SLM_ROW",
                        root_record=root["record_id"],
                        source_line_sha256=hashlib.sha256(prior_audit).hexdigest(),
                        extra_inference_calls=0)
        if not reused:
            journal(log, "AUDIT_FRESH_INFERENCE", root_record=root["record_id"])
            # Same real pipeline as the ordinary controlled agent; store the corroborating births.
            db = QueueDB(out/"queue.sqlite")
            db.extended_sensor = True
            controller = TwoStageController(out/"holds.sqlite", live=False, controlled_mode=True)
            for ev in (client, target):
                if binding(ev) != binding(root):
                    db.put(dict(ev))
                    db.done(int(ev["record_id"]))
            collector_loop(db, .2, out/"cursor.json", controller, audit, events=[dict(root)])
            worker_loop(db, cfg, out, threading.Event(), controller, ai=ai, once=True)
        before = audit.read_bytes()
        all_rows = [json.loads(x) for x in before.decode("utf-8").splitlines()]
        slm = [x for x in all_rows if x.get("audit_phase") == "SLM"]
        require(len(slm) == 1, "SLM_AUDIT_NOT_UNIQUE")
        row = slm[0]
        detection_gate(row, root, target, link, start, now())
        digest = hashlib.sha256(before).hexdigest()
        journal(log, "ALERT_VALIDATED", root_record=root["record_id"], client_record=client["record_id"],
                target_record=target["record_id"], target_pid=target["pid"], target_guid=target["process_guid"],
                ai_label=row["final_ai_classification"], policy=row["policy_decision"],
                tool=row["selected_tool"], analysis_reused=reused, confidence_limit="WMI_CANDIDATE_NOT_PROOF_OF_MALWARE", audit_sha256=digest)
        for ev in (root, client, target):
            read_exact(sensor, ev)
        guard = ApprovedNotepadHandle(target, system_root, account, start, graceful_only=auto_close)
        print("Candidate: PID", target["pid"], "RecordId", target["record_id"], "GUID", target["process_guid"], flush=True)
        typed = None
        if not auto_close:
            print("Confirm this is your newly opened BLANK disposable Notepad (no unsaved work). Otherwise type anything else.", flush=True)
            typed = input("Type exactly " + approval_text(target) + ": ")
            approval_gate(typed, target)
        require(enabled(status()), "DEFENDER_MUST_REMAIN_ENABLED")
        again = select_candidate(read_recent(sensor, floor), start, now(), system_root, account)
        require(again and tuple(binding(e) for e in again[:3]) == tuple(binding(e) for e in (root, client, target)),
                "CANDIDATE_CHANGED_OR_AMBIGUOUS")
        for ev in (root, client, target):
            read_exact(sensor, ev)
        require(audit.read_bytes() == before, "AUDIT_CHANGED")
        detection_gate(row, root, target, link, start, now())
        guard.verify_live()
        journal(log, "AUTHORIZED_EXTERNAL_FIXTURE", pid=target["pid"], target_record=target["record_id"],
                process_guid=target["process_guid"], authorization="PREAUTHORIZED_ONE_SHOT_NORMAL_CLOSE" if auto_close else "EXACT_OPERATOR_APPROVAL",
                audit_sha256=digest)
        require(deadline is None or time.monotonic() < deadline, "SESSION_AUTHORIZATION_EXPIRED")
        operation_start = now()
        if auto_close:
            tick = time.monotonic()
            guard.request_preapproved_close()
            closed_at = now()
            target_stamp, root_stamp = parse_event_time(target), parse_event_time(root)
            journal(log, "NORMAL_CLOSE_RETURNED", pid=target["pid"], process_guid=target["process_guid"],
                    analysis_reused=reused,
                    close_call_ms=round((time.monotonic()-tick)*1000, 3),
                    target_to_close_ms=round((closed_at-target_stamp).total_seconds()*1000, 3) if target_stamp else None,
                    root_to_close_ms=round((closed_at-root_stamp).total_seconds()*1000, 3) if root_stamp else None)
        else:
            guard.end_approved_blank_notepad(typed)
            journal(log, "TERMINATE_RETURNED", pid=target["pid"], process_guid=target["process_guid"])
        exit_record = wait_exit_record(sensor, target, operation_start)
        journal(log, "CONTAINED", pid=target["pid"], process_guid=target["process_guid"],
                exit_record=exit_record["record_id"], exit_utc=exit_record["event_time_utc"],
                executed_action="CLOSED_EXTERNAL_LAB_NOTEPAD" if auto_close else "TERMINATED_EXTERNAL_LAB_NOTEPAD",
                exit_verified=True, kill_verified=not auto_close)
        # Do not claim malware eradication, quarantine, recovery, or absence of recurrence.
        journal(log, "VERIFIED_EXTERNAL_LAB_ONLY", production_containment=False, ai_label=row["final_ai_classification"],
                wmi_link="CANDIDATE_ONLY", operator_authorized=True,
                authorization="PREAUTHORIZED_ONE_SHOT_NORMAL_CLOSE" if auto_close else "EXACT_OPERATOR_APPROVAL",
                eid5=exit_record["record_id"])
        return out
    finally:
        if guard is not None:
            guard.close()


def run_external_lab(config_path, *, confirm=False, auto_close=False):
    """A fixed-scope, one-shot external trial; normal daemon never gains this capability."""
    require(confirm, "EXPLICIT_EXTERNAL_LAB_CONFIRMATION_REQUIRED")
    require(os.name == "nt", "WINDOWS_VM_REQUIRED")
    import psutil
    from agent.autostart import (load_config, detect_running_edr_instances, QueueDB,
                                  collector_loop, worker_loop, ROOT)
    from agent.two_stage import TwoStageController
    from agent.bo_nao_ai import BoNaoAIAgent
    from agent.q5_model import NAME
    from Sensor.event_listener import EventSensorAgent
    from v61_lab import vm_check
    from lab_response_benchmark import enabled, status, events
    vm_check()
    require(enabled(status()), "DEFENDER_MUST_REMAIN_ENABLED")
    require(not detect_running_edr_instances(), "OTHER_EDR_INSTANCE_RUNNING")
    cfg = load_config(config_path)
    require(cfg["model"] == NAME and cfg["offline"] is True, "PINNED_LOCAL_Q5_REQUIRED")
    account = psutil.Process(os.getpid()).username()
    system_root = get_windows_dir()
    out = ROOT/"evaluation"/("external_wmi_"+uuid.uuid4().hex)
    out.mkdir(parents=True, exist_ok=False)
    log = out/"controller.jsonl"
    journal(log, "SESSION_OPEN", mode="CONTROLLED_RESPONSE", production_containment=False,
            authorization_scope="ONE_SHOT_NOTEPAD_NORMAL_CLOSE" if auto_close else "EXACT_OPERATOR_APPROVAL")
    print("EVIDENCE_DIR:", out, flush=True)
    try:
        ai = BoNaoAIAgent(model=cfg["model"], base_model=cfg["base_model"], offline=True, timeout_sec=cfg["ai_timeout_sec"])
        with ai.backend:
            sensor = EventSensorAgent(state_path=out/"cursor.json")
            if auto_close:
                # Refuse sessions with a pre-existing Notepad; do not touch it.
                require(not any(str(p.info.get("name") or "").casefold() == "notepad.exe"
                                for p in psutil.process_iter(["name"])), "CLOSE_EXISTING_NOTEPAD_NORMALLY_FIRST")
                journal(log, "LAB_POLICY_REGISTERED", action="NORMAL_WINDOW_CLOSE_ONLY",
                        scope_limit="ONE_NEW_BLANK_NOTEPAD_WMI_TEST", max_actions=1,
                        forced_termination=False, production_containment=False)
            floor = latest_record(sensor)
            start = now()
            print("READY: Run exactly one authorized Atomic WMI Notepad test from a SECOND console. Do not open other Notepad instances.", flush=True)
            root, client, target, link = wait_for_candidate(sensor, floor, start, system_root, account)
            return evaluate_external_candidate(cfg, ai, sensor, floor, start, account,
                                               system_root, out, (root, client, target, link),
                                               auto_close=auto_close)
    except BaseException as exc:
        journal(log, "REVIEW_REQUIRED", reason=type(exc).__name__ + ": " + str(exc)[:300])
        raise
