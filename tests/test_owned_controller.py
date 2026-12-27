import unittest
from unittest.mock import Mock
from pathlib import Path
from tempfile import TemporaryDirectory
from agent.two_stage import TwoStageController
from agent.owned_lab import validate, now
from agent.autostart import worker_loop


class OwnedTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ctrl=TwoStageController(Path(tmp.name)/"holds.sqlite")

    def test_disabled(self):
        with self.assertRaises(PermissionError):
            self.ctrl.resolve_owned_lab({},None)
        with self.assertRaises(PermissionError):
            worker_loop(None,dict(response_mode="OWNED_CHILD_LAB",offline=True),Path("."),None,
                        self.ctrl,object(),once=True)

    def test_veto(self):
        for reason in ("identity","audit","control","artifact","outside"):
            scope=Mock(consumed=False)
            self.ctrl._owned_lab=scope
            scope.authorize.side_effect=PermissionError(reason)
            with self.assertRaises(PermissionError):
                self.ctrl.resolve_owned_lab({},None)
            scope.child.terminate.assert_not_called()

    def test_expired_or_exited(self):
        for code,deadline in ((None,0),(0,float("inf"))):
            scope=Mock(consumed=False,deadline=deadline)
            self.ctrl._owned_lab=scope
            scope.child.poll.return_value=code
            with self.assertRaises(PermissionError):
                self.ctrl.resolve_owned_lab({},None)
            scope.child.terminate.assert_not_called()

    def test_duplicate(self):
        scope=Mock(consumed=True)
        self.ctrl._owned_lab=scope
        with self.assertRaises(PermissionError):
            self.ctrl.resolve_owned_lab({},None)
        scope.child.terminate.assert_not_called()

    def test_exit_code_veto(self):
        scope=Mock(consumed=False,deadline=float("inf"))
        self.ctrl._owned_lab=scope
        scope.child.poll.return_value=None
        scope.child.wait.return_value=0
        with self.assertRaises(RuntimeError):
            self.ctrl.resolve_owned_lab({},None)
        scope.artifact.isolate.assert_not_called()

    def test_audit_gate(self):
        ev=dict(pid=1,record_id="5",process_guid="bound",image="fixture",event_time_utc=now().isoformat())
        row=dict(**ev,process_id=1,event_id=1,response_mode="OWNED_CHILD_LAB",identity_status="BOUND",
                 identity_conflict=False,fresh=True,planner_errors=[],error_status=None,
                 response_authorized=False,executed_action="NONE",audit_phase="SLM",pipeline_version="V5",
                 model_version="V42_BOUNDED_REACT_V3_SCALE_100",response_reason="PENDING_OWNED_LAB_VALIDATION",
                 classification="MALICIOUS",final_ai_classification="MALICIOUS",severity="INFO",
                 tool_result_status="EMPTY",policy_decision="REVIEW_REQUIRED",utc=now().isoformat())
        validate(row,ev)
        for k,v in dict(pid=2,process_guid="other",record_id="6",fresh=False,identity_conflict=True,
                        error_status="AI_ERROR",tool_result_status="UNAVAILABLE",planner_errors=["error"],
                        response_mode="SIMULATION_ONLY").items():
            with self.assertRaises(PermissionError):
                validate(dict(row,**{k:v}),ev)


    def test_artifact_rollback_and_reappearance(self):
        from v61_lab import Artifact
        with TemporaryDirectory() as tmp:
            control=Mock(pid=123)
            control.poll.return_value=None
            art=Artifact(Path(tmp),control)
            art.isolate()
            art.rollback_test()
            self.assertTrue(art.log["initial_state_restored"])
            art.file.write_bytes(b"inert recurrence")
            self.assertTrue(art.reappeared())
            with self.assertRaises(RuntimeError):
                art.final_check()

    def test_altered_artifact_denied(self):
        from v61_lab import Artifact
        with TemporaryDirectory() as tmp:
            control=Mock(pid=123)
            control.poll.return_value=None
            art=Artifact(Path(tmp),control)
            art.file.write_bytes(b"changed fixture")
            with self.assertRaises(RuntimeError):
                art.isolate()
            self.assertTrue(art.file.exists())
            self.assertFalse(art.held.exists())

    def test_unowned_and_missing_audit(self):
        from agent.owned_lab import OwnedLab
        import os,time
        scope=object.__new__(OwnedLab)
        scope.owner=os.getpid()
        scope.child=Mock()
        scope.original=Mock()
        scope.control=Mock()
        scope.deadline=time.monotonic()+30
        scope.audit=Path("never_created_lab_audit.jsonl")
        with self.assertRaises(PermissionError):
            scope.authorize({},scope.audit)
        scope.original=scope.child
        scope.child.poll.return_value=None
        with self.assertRaises((OSError,PermissionError)):
            scope.authorize({},scope.audit)
        scope.child.terminate.assert_not_called()
