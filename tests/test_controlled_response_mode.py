"""Non-destructive checks for the controlled-response configuration."""
import json
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from agent import autostart as app
from agent.two_stage import TwoStageController, evaluate_response_gate

class ControlledResponseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.event = dict(event_id=1, record_id=100, pid=12345,
                          image="pwsh.exe", process_guid="{11111111-2222-3333-4444-555555555555}",
                          user="VM\\analyst", event_time_utc=datetime.now(timezone.utc).isoformat(),
                          command_line="Get-Date")
        self.factory = Mock(side_effect=AssertionError("Must not look up arbitrary process"))
        self.controller = TwoStageController(self.root / "holds.sqlite",
                                             controlled_mode=True, process_factory=self.factory)
    def test_runtime_profile_only(self):
        profile = app.ROOT / "config" / "agent_v41_q5.json"
        self.assertEqual(app.load_config(profile)["response_mode"], "CONTROLLED_RESPONSE")
        for mode in ("SIMULATION_ONLY", "GUARDED_AUTO", "OWNED_CHILD_LAB", "UNKNOWN"):
            raw = json.loads(profile.read_text())
            raw["response_mode"] = mode
            p = self.root / "profile.json"
            p.write_text(json.dumps(raw))
            with self.assertRaises(ValueError):
                app.load_config(p)
        self.assertEqual(app.load_benchmark_config(profile)["response_mode"], "SIMULATION_ONLY")
    def test_reject_unattended_live(self):
        with self.assertRaises(PermissionError):
            TwoStageController(self.root / "bad.sqlite", controlled_mode=True, live=True)
    def test_fast_rule_no_fake_hold(self):
        with patch("agent.two_stage.fast_rule", return_value={"matched": True, "rule_id":"FR-TEST"}):
            result = self.controller.hold(self.event)
        self.assertEqual(result["executed_action"], "NONE")
        self.assertEqual(result["response_reason"], "NO_AUTHORIZED_TARGET")
        self.assertEqual(self.controller.held_record_ids(), [])
        self.factory.assert_not_called()
    def test_malicious_label_does_not_authorize(self):
        verdict = dict(classification="MALICIOUS", action="KILL_PROCESS", severity="CRITICAL", is_threat=True)
        result = self.controller.resolve(self.event, verdict, permit_kill=True)
        self.assertEqual(result["executed_action"], "NONE")
        gate = evaluate_response_gate(self.event, verdict, mode="CONTROLLED_RESPONSE", registered=True)
        self.assertFalse(gate["allowed"])
        self.factory.assert_not_called()
    def test_worker_audits_controlled_without_termination(self):
        db = app.QueueDB(self.root / "queue.sqlite")
        db.put(self.event)
        ai = Mock()
        ai.phan_tich_su_kien.return_value = dict(classification="MALICIOUS", severity="CRITICAL", action="KILL_PROCESS", is_threat=True)
        app.worker_loop(db, dict(response_mode="CONTROLLED_RESPONSE", retry_seconds=1), self.root,
                        threading.Event(), self.controller, ai, once=True)
        row = json.loads((self.root/"decision_audit.jsonl").read_text().splitlines()[-1])
        self.assertEqual(row["response_mode"], "CONTROLLED_RESPONSE")
        self.assertEqual(row["executed_action"], "NONE")
        self.assertEqual(row["response_reason"], "NO_AUTHORIZED_TARGET")
        self.factory.assert_not_called()
    def test_cli_denies_missing_confirmation(self):
        with patch("sys.argv", ["main.py", "--controlled-response"]), patch.object(app,"run_owned_lab") as live:
            with self.assertRaises(SystemExit):
                app.main()
            live.assert_not_called()
    def test_cli_dispatches_confirmed_real_session(self):
        with patch("sys.argv", ["main.py", "--controlled-response", "--confirm-controlled-response"]), patch.object(app,"run_owned_lab", return_value=self.root) as live:
            app.main()
            live.assert_called_once_with(app.DEFAULT_CONFIG, confirm_owned_lab=True)

if __name__ == "__main__":
    unittest.main()
