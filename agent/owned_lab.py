"""Private, single-use VMware capability. Never resolve user-supplied targets."""
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agent.guarded_containment import parse_event_time
from Sensor.event_listener import EventSensorAgent, parse_sysmon_event


def require(ok, reason):
    if not ok:
        raise PermissionError(reason)


def now():
    return datetime.now(timezone.utc)


def append(path, row):
    with path.open("a", encoding="utf8") as stream:
        stream.write(json.dumps(row)+"\n")
        stream.flush()
        os.fsync(stream.fileno())


V3_AUDIT = "V42_BOUNDED_REACT_V3_SCALE_100"
Q5_AUDIT = "V62_BOUNDED_REACT_V41_MERGED_Q5_K_M"

def validate(row, event, *, expected_model=V3_AUDIT):
    require(expected_model in (V3_AUDIT, Q5_AUDIT), "Unapproved backend")
    expected = dict(pid=event["pid"], process_id=event["pid"], event_id=1,
                    record_id=event["record_id"], process_guid=event["process_guid"],
                    image=event["image"], event_time_utc=event["event_time_utc"],
                    response_mode="OWNED_CHILD_LAB", identity_status="BOUND",
                    identity_conflict=False, fresh=True, planner_errors=[], error_status=None,
                    response_authorized=False, executed_action="NONE", audit_phase="SLM",
                    pipeline_version="V5", model_version=expected_model,
                    response_reason="PENDING_OWNED_LAB_VALIDATION")
    require(all(k in row and type(row[k]) is type(v) and row[k]==v for k,v in expected.items()),
            "Audit mismatch or invalid evidence")
    require(row.get("classification") in ("BENIGN","MALICIOUS","SUSPICIOUS")
            and row["classification"] == row.get("final_ai_classification")
            and row.get("severity") in ("INFO","MEDIUM")
            and row.get("tool_result_status") in ("NOT_QUERIED","EMPTY","AVAILABLE")
            and row.get("policy_decision") in ("ALLOW","REVIEW_REQUIRED")
            and parse_event_time(event) <= datetime.fromisoformat(row["utc"]) <= now(),
            "Invalid assessment")


class OwnedLab:
    def bind_q5(self, ai):
        from agent.bo_nao_ai import BoNaoAIAgent
        from agent.q5_model import MergedQ5, NAME, SHA, checksum
        require(self.child is None and not self.consumed and not hasattr(self, "_q5")
                and type(ai) is BoNaoAIAgent and ai.model == NAME
                and ai.audit_version == Q5_AUDIT and type(ai.backend) is MergedQ5
                and ai.backend.model is not None and ai.backend.load_count == 1
                and checksum(ai.backend.path) == SHA, "Invalid lab binding")
        self._q5 = ai
        self.record("MODEL_BOUND", version=Q5_AUDIT, sha256=SHA)

    def __init__(self):
        from v61_lab import vm_check, enabled, status
        from benchmark_v5 import folder
        vm_check()
        require(enabled(status()),"Defender required")
        self.root = folder("pipeline_owned")
        self.sensor = EventSensorAgent(state_path=self.root/"cursor.json")
        self.consumed = False
        self.marker = uuid.uuid4().hex
        self.owner = os.getpid()
        self.exe = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        self.audit = self.root/"decision_audit.jsonl"
        self.journal = self.root/"controller.jsonl"
        self.event = self.child = self.control = None
        self.start = now()
        self.record("REGISTERED", owner=self.owner, scope="ONLY_NEW_CHILD_AND_INERT_FILE",
                    nonce_hash=hashlib.sha256(self.marker.encode()).hexdigest())

    def record(self, state, **fields):
        row = dict(state=state,utc=now().isoformat(),**fields)
        if self.event:
            row.update(pid=self.event["pid"],record_id=self.event["record_id"],
                       process_guid=self.event["process_guid"])
        append(self.journal,row)
        print(state,flush=True)

    def begin(self):
        from v61_lab import Artifact
        require(self.control is None and not self.consumed,"Already used")
        self.control = subprocess.Popen([sys.executable,"-I","-B","-S","-c",
            "import sys;sys.stdin.buffer.read(1)"],stdin=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.artifact = Artifact(self.root,self.control)
        self.deadline = time.monotonic()+110
        self.command = "Start-Sleep -Seconds 180 # DACN-"+self.marker
        self.child = subprocess.Popen([str(self.exe),"-NoProfile","-NonInteractive",
            "-Command",self.command],creationflags=subprocess.CREATE_NO_WINDOW)
        self.original = self.child
        self.record("CREATED",target_pid=self.child.pid,control_pid=self.control.pid,
                    sha256=self.artifact.sha)
        self.event = self.lookup(1)
        self.record("DETECTED",event_utc=self.event["event_time_utc"])
        return dict(self.event)

    def lookup(self, eid):
        query = f"*[System[EventID={eid}] and EventData[Data[@Name='ProcessId']='{self.child.pid}']]"
        for _ in range(24):
            for xml in self.sensor._iter_event_xml(query,reverse=True):
                ev = parse_sysmon_event(xml)
                if parse_event_time(ev)<self.start:
                    break
                if (ev["pid"]!=self.child.pid or ev["event_id"]!=eid or not ev["process_guid"]
                        or not ev["record_id"] or Path(ev["image"])!=self.exe):
                    continue
                if eid==1:
                    if (ev["event_data"].get("ParentProcessId")==str(self.owner)
                            and ev["command_line"].rstrip('"').endswith(self.command)):
                        return ev
                elif ev["process_guid"]==self.event["process_guid"]:
                    return ev
            time.sleep(.4)
        raise RuntimeError("Sysmon identity unavailable")

    def authorize(self,event,path):
        from v61_lab import enabled, status, ordinary
        require(self.owner==os.getpid() and self.child is self.original and self.child is not self.control
                and self.child.poll() is None and time.monotonic()<self.deadline,"Ownership or expiry")
        require(path==self.audit and ordinary(path),"Invalid audit path")
        audit_bytes = path.read_bytes()
        row, = [json.loads(s) for s in audit_bytes.decode("utf8").splitlines()]
        actual = self.lookup(1)
        for key in ("record_id","process_guid","pid","image","command_line","event_time_utc","event_id"):
            require(actual[key]==event[key]==self.event[key],"Binding mismatch")
        validate(row,actual,expected_model=Q5_AUDIT if hasattr(self, "_q5") else V3_AUDIT)
        if getattr(self, "require_investigation", False):
            trace = row.get("react_trace") or []
            require(len(trace)==1 and row.get("selected_tool")
                    and row["tool_result_status"] in ("EMPTY", "AVAILABLE")
                    and row["policy_decision"]=="REVIEW_REQUIRED",
                    "Investigation absent or inconsistent")
        self.record("INVESTIGATED",initial=row["initial_classification"],
                    final=row["final_ai_classification"],tool=row["selected_tool"],
                    observation=row["tool_result_status"],policy=row["policy_decision"],
                    validated=row["validated_classification"],ai_ms=row["ai_latency_ms"],
                    audit_utc=row["utc"],rule=row["fast_rule_id"])
        require(enabled(status()),"Protection unavailable")
        from agent.two_stage import evaluate_response_gate
        gate = evaluate_response_gate(
            actual,
            row,
            mode="OWNED_CHILD_LAB",
            owner_pid=self.owner,
            parent_pid=actual.get("event_data", {}).get("ParentProcessId"),
            registered=True,
            policy_authorization="REGISTERED_CHILD_ONLY",
        )
        require(gate["allowed"], "Response gate denied: " + ",".join(gate["reasons"]))
        self.artifact.preflight()
        self.check_registration()
        require(ordinary(path) and path.read_bytes()==audit_bytes,"Audit changed")
        self.detection_digest = hashlib.sha256(audit_bytes).hexdigest()
        self.record("EVIDENCE_VALIDATED",identity="BOUND",hash_verified=True,
                    response_gate=gate["checks"],
                    audit_sha256=self.detection_digest)

    def check_registration(self):
        from v61_lab import ordinary
        path=self.artifact.root/"registration.json"
        require(ordinary(path),"Invalid registration file")
        registration=json.loads(path.read_text(encoding="utf8"))
        require(registration==self.artifact.log and registration.get("initial_empty") is True
                and registration.get("scope")=="OWNED_DEMO_CHILD_ONLY"
                and registration.get("control_pid")==self.control.pid
                and registration.get("sha256")==self.artifact.sha,"Registration mismatch")

    def verify_exit(self,started):
        ev = self.lookup(5)
        require(started<=parse_event_time(ev)<=now() and self.child.poll()==1,"Unattributed exit")
        self.artifact.preflight()
        row = dict(utc=now().isoformat(),audit_phase="CONTROLLER_RESPONSE",
                   actor="TwoStageController",response_mode="OWNED_CHILD_LAB",
                   executed_action="TERMINATED_OWNED_CHILD",kill_verified=True,
                   response_authorized=True,authorization="REGISTERED_CHILD_ONLY",
                   pid=ev["pid"],process_guid=ev["process_guid"],record_id=self.event["record_id"],
                   detection_sha256=self.detection_digest,
                   eid5=ev["record_id"],exit_utc=ev["event_time_utc"],exit_code=1)
        append(self.audit,row)
        self.record("CONTAINED",eid5=row["eid5"],exit_utc=row["exit_utc"])

    def observe(self):
        origin = time.monotonic()
        checkpoints = (5, 30, 60, 120) if hasattr(self, "_q5") else (5, 30, 60)
        for mark in checkpoints:
            while time.monotonic()-origin<mark:
                if self.artifact.reappeared():
                    self.record("RECOVERY_REQUIRED",recurrence=True)
                    raise RuntimeError("Fixture returned")
                self.artifact.final_check()
                time.sleep(.25)
            self.artifact.final_check()
            require(self.child.poll()==1,"Unexpected child status")
            # Re-read the Sysmon window for any additional start with this nonce.
            found=[]
            query=f"*[System[EventID=1 and EventRecordID>={int(self.event['record_id'])}]]"
            for xml in self.sensor._iter_event_xml(query,reverse=True):
                ev=parse_sysmon_event(xml)
                if self.marker in ev.get("command_line",""):
                    found.append(ev["process_guid"])
            self.record("OBSERVED",checkpoint=mark,seconds=time.monotonic()-origin,
                        control_alive=True,starts=len(found),recurrence=len(found)>1)
            require(found==[self.event["process_guid"]],"Missing original or unexpected restart")
        self.record("REMEDIATED",scope="ACTIVE_FIXTURE_ONLY")

    def verify_restore(self):
        from benchmark_v5 import digest
        self.artifact.final_check()
        require(self.artifact.log.get("initial_state_restored") and self.artifact.log.get("restore_verified")
                and digest(self.artifact.copy)==self.artifact.sha,"Rollback failed")
        self.record("RECOVERED",restored_sha256=digest(self.artifact.copy),control_alive=True)
        self.record("VERIFIED",production_containment=False)

