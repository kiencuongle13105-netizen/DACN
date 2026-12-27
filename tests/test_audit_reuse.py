import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from agent.external_lab import validated_prior_audit, evaluate_external_candidate, binding, now
from agent.integrated_demo import IntegratedDemo
from agent.rearmable_demo import RearmableDemo
import test_external_lab


class AuditReuseTests(unittest.TestCase):
    def setUp(self):
        f=test_external_lab.ExternalLabTests("test_unique_candidate_prefers_client_parent")
        f.setUp()
        self.f=f
        self.row=dict(f.row, event_id=1, process_id=f.root["pid"], image=f.root["image"],
                      pipeline_version="V5", utc=now().isoformat())
        self.data=self.encode(self.row)
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out=Path(self.tmp.name)
        self.ai=Mock()
        self.scope=IntegratedDemo({},self.ai,Mock(),99,f.start,f.account,f.win,self.out)

    def encode(self,row):
        return (json.dumps(row)+"\n").encode()

    def validate(self,data):
        return validated_prior_audit(data,self.f.root,self.f.target,self.f.link,self.f.start,now())

    def test_original_audit_returns_flushed_logical_line(self):
        from agent.autostart import audit_verdict
        path=self.out/"ordinary.jsonl"
        data=audit_verdict(path,self.f.root,{"action":"LOG_ONLY"})
        self.assertEqual(path.read_text(encoding="utf-8").encode("utf-8"),data)
        self.assertEqual(json.loads(data)["record_id"],self.f.root["record_id"])

    def test_matching_live_row_reusable(self):
        self.assertEqual(self.validate(self.data),self.row)

    def test_wrong_evidence_or_identity_refused(self):
        for changed in ({"model_version":"other"},{"event_id":5},{"image":"bad"},
                        {"process_id":123},{"process_guid":"bad"},{"record_id":"99"},
                        {"wmi_context":{}},{"response_authorized":True},
                        {"policy_decision":"ALLOW"},{"selected_tool":"network"},
                        {"utc":self.f.start.isoformat()}):
            with self.subTest(changed=changed),self.assertRaises(PermissionError):
                self.validate(self.encode(dict(self.row,**changed)))

    def test_duplicate_serialized_rows_refused(self):
        with self.assertRaises(PermissionError):
            self.validate(self.data+self.data)

    def test_remember_exact_event_and_invalidate_repeated_assessment(self):
        self.scope.remember_audit(self.f.root,self.data)
        key=binding(self.f.root)
        self.assertEqual(self.scope._audits[key],self.data)
        self.scope.remember_audit(self.f.root,self.encode({"audit_phase":"SLM"}))
        self.assertIsNone(self.scope._audits[key])

    def test_expired_or_consumed_scope_cannot_cache(self):
        self.scope.consumed=True
        self.scope.remember_audit(self.f.root,self.data)
        self.assertFalse(self.scope._audits)

    def test_rearmable_only_forwards_active_scope(self):
        re=RearmableDemo({},self.ai,self.out,Mock())
        re.remember_audit(self.f.root,self.data)
        re.scope=self.scope
        re.remember_audit(self.f.root,self.data)
        self.assertEqual(self.scope._audits[binding(self.f.root)],self.data)

    def test_cache_passes_same_worker_snapshot(self):
        self.scope.remember_audit(self.f.root,self.data)
        selected=self.f.pick()
        self.scope.previous=tuple(binding(e) for e in selected[:3])
        with patch("agent.integrated_demo.read_recent",return_value=[]),patch("agent.integrated_demo.select_candidate",return_value=selected),patch("agent.integrated_demo.evaluate_external_candidate") as evaluate:
            self.scope.poll()
            self.assertEqual(evaluate.call_args.kwargs["prior_audit"],self.data)
            self.assertIs(evaluate.call_args.args[1],self.ai)
            self.assertTrue(self.scope.consumed)
            self.assertFalse(self.scope._audits)

    def simulate(self, prior):
        selected=self.f.pick()
        guard=Mock()
        with patch("agent.external_lab.read_exact") as read,patch("agent.external_lab.read_recent",return_value=[]),patch("agent.external_lab.select_candidate",return_value=selected),patch("agent.external_lab.ApprovedNotepadHandle",return_value=guard),patch("agent.external_lab.wait_exit_record",return_value={"record_id":"999","event_time_utc":now().isoformat()}) as eid5,patch("lab_response_benchmark.enabled",return_value=True),patch("lab_response_benchmark.status"),patch("agent.autostart.QueueDB"),patch("agent.two_stage.TwoStageController"),patch("agent.autostart.collector_loop"),patch("agent.autostart.worker_loop") as worker:
            worker.side_effect=lambda *args,**kwargs:(self.out/"decision_audit.jsonl").write_bytes(self.data)
            evaluate_external_candidate({},self.ai,Mock(),99,self.f.start,self.f.account,self.f.win,self.out,selected,
                                        auto_close=True,prior_audit=prior)
            self.assertEqual(read.call_count,6)
            guard.request_preapproved_close.assert_called_once()
            guard.end_approved_blank_notepad.assert_not_called()
            eid5.assert_called_once()
            self.assertEqual((self.out/"decision_audit.jsonl").read_bytes(),self.data)
            self.assertIn("VERIFIED_EXTERNAL_LAB_ONLY",(self.out/"controller.jsonl").read_text())
            return worker.call_count

    def test_reuse_skips_inference_but_preserves_guards(self):
        self.assertEqual(self.simulate(self.data),0)
        self.assertIn("AUDIT_REUSED",(self.out/"controller.jsonl").read_text())

    def test_invalid_cache_falls_back_to_real_worker_path(self):
        self.assertEqual(self.simulate(self.encode(dict(self.row,policy_decision="ALLOW"))),1)
        self.assertIn("AUDIT_REUSE_REJECTED",(self.out/"controller.jsonl").read_text())

if __name__=="__main__":unittest.main()
