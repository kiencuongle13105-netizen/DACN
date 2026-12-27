"""Opt-in one-shot WMI normal-close scope for the existing Q5 monitor.

No second model, concurrent inference, persistent response permission, arbitrary
PID selection or forced termination. The ordinary worker stays alert/review only.
"""
from __future__ import annotations

import os
import json
from collections import OrderedDict
import time
import uuid

from agent.external_lab import (binding, evaluate_external_candidate, get_windows_dir,
                                journal, latest_record, now, read_recent, require,
                                select_candidate)

SESSION_SECONDS = 600
POLL_SECONDS = 2.0


class IntegratedDemo:
    def __init__(self, cfg, ai, sensor, floor, start, account, system_root, out):
        self.cfg, self.ai = cfg, ai
        self.sensor, self.floor, self.start = sensor, floor, start
        self.account, self.system_root, self.out = account, system_root, out
        self.log = out / "controller.jsonl"
        self.deadline = time.monotonic() + SESSION_SECONDS
        self.next_poll = 0.0
        self.previous = None
        self.consumed = False
        self._audits = OrderedDict()

    @classmethod
    def arm(cls, cfg, ai, root):
        require(os.name == "nt", "WINDOWS_VM_REQUIRED")
        import psutil
        from agent.q5_model import NAME
        from Sensor.event_listener import EventSensorAgent
        from v61_lab import vm_check
        from lab_response_benchmark import enabled, status
        vm_check()
        require(enabled(status()), "DEFENDER_MUST_REMAIN_ENABLED")
        require(cfg["model"] == NAME and cfg["offline"] is True
                and cfg["response_mode"] == "CONTROLLED_RESPONSE"
                and ai.model == NAME, "PINNED_LOCAL_Q5_REQUIRED")
        require(not any(str(p.info.get("name") or "").casefold() == "notepad.exe"
                        for p in psutil.process_iter(["name"])), "CLOSE_EXISTING_NOTEPAD_NORMALLY_FIRST")
        out = root / "evaluation" / ("integrated_wmi_" + uuid.uuid4().hex)
        out.mkdir(parents=True, exist_ok=False)
        sensor = EventSensorAgent(state_path=out / "cursor.json")
        scope = cls(cfg, ai, sensor, latest_record(sensor), now(),
                    psutil.Process(os.getpid()).username(), get_windows_dir(), out)
        journal(scope.log, "LAB_POLICY_REGISTERED", action="NORMAL_WINDOW_CLOSE_ONLY",
                scope_limit="ONE_NEW_BLANK_NOTEPAD_WMI_TEST", max_actions=1,
                session_seconds=SESSION_SECONDS, forced_termination=False,
                production_containment=False, agent_pid=os.getpid())
        print("INTEGRATED_DEMO_READY: one Q5 worker; run the three authorized lab tests; "
              "WMI normal-close preauthorization expires after 10 minutes.", flush=True)
        print("WMI_EVIDENCE_DIR:", out, flush=True)
        return scope

    def remember_audit(self, event, data):
        """Only same-worker, flushed WMI audit lines; no log injection or broad cache."""
        if self.consumed or time.monotonic() >= self.deadline or not isinstance(data, bytes):
            return
        try:
            if len(data) > 262144:
                return
            row = json.loads(data)
            key = binding(event)
            # A subsequent assessment of the same event invalidates the snapshot,
            # even if the newer assessment omits the WMI context.
            if key in self._audits:
                self._audits[key] = None
                return
            if (row.get("audit_phase") != "SLM"
                    or not isinstance(row.get("wmi_context"), dict)
                    or row["wmi_context"].get("status") != "CANDIDATE_ONLY"):
                return
            self._audits[key] = data
            if len(self._audits) > 16:
                self._audits.popitem(last=False)
        except (ValueError, TypeError, AttributeError):
            return

    def poll(self):
        """Called synchronously between tasks of the ordinary worker."""
        if self.consumed:
            return
        tick = time.monotonic()
        if tick >= self.deadline:
            self.consumed = True
            self._audits.clear()
            journal(self.log, "DEMO_SCOPE_EXPIRED", production_containment=False)
            return
        if tick < self.next_poll:
            return
        self.next_poll = tick + POLL_SECONDS
        try:
            candidate = select_candidate(read_recent(self.sensor, self.floor), self.start,
                                         now(), self.system_root, self.account)
            if candidate is None:
                self.previous = None
                return
            exact = tuple(binding(ev) for ev in candidate[:3])
            if exact != self.previous:
                self.previous = exact
                return
            # Consume authorization before processing. No retries or additional targets.
            self.consumed = True
            prior = self._audits.get(binding(candidate[0]))
            self._audits.clear()
            extra = {"prior_audit": prior} if prior is not None else {}
            evaluate_external_candidate(self.cfg, self.ai, self.sensor, self.floor,
                                        self.start, self.account, self.system_root,
                                        self.out, candidate, auto_close=True,
                                        deadline=self.deadline, **extra)
        except Exception as exc:
            self.consumed = True
            journal(self.log, "REVIEW_REQUIRED", reason=type(exc).__name__ + ": " + str(exc)[:300])
            print("WMI demo scope closed; ordinary monitoring continues.", flush=True)
        finally:
            if self.consumed:
                print("WMI_DEMO_SCOPE_CLOSED: ordinary alert/review monitoring continues.", flush=True)
