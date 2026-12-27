import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from agent import autostart
from agent.integrated_demo import IntegratedDemo


class IntegratedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ai = Mock()
        self.cfg = {"response_mode": "CONTROLLED_RESPONSE"}
        self.scope = IntegratedDemo(self.cfg, self.ai, Mock(), 100, Mock(), "user",
                                    r"C:\Windows", Path(self.tmp.name))
        self.scope.deadline = 600
        self.candidate = ({"record_id": "1"}, {"record_id": "2"}, {"record_id": "3"}, {})
        self.reader = patch("agent.integrated_demo.read_recent", return_value=[]).start()
        self.select = patch("agent.integrated_demo.select_candidate", return_value=self.candidate).start()
        self.eval = patch("agent.integrated_demo.evaluate_external_candidate").start()
        self.journal = patch("agent.integrated_demo.journal").start()
        self.addCleanup(patch.stopall)

    def poll(self, at):
        with patch("agent.integrated_demo.time.monotonic", return_value=at):
            self.scope.poll()

    def test_one_shot_shared_worker(self):
        self.poll(10)
        self.eval.assert_not_called()
        self.poll(13)
        self.eval.assert_called_once_with(self.cfg,self.ai,self.scope.sensor,100,
            self.scope.start,"user",r"C:\Windows",self.scope.out,self.candidate,
            auto_close=True,deadline=600)
        self.assertTrue(self.scope.consumed)
        self.poll(17)
        self.eval.assert_called_once()

    def test_no_candidate_or_ambiguous_does_not_act(self):
        self.select.return_value=None
        self.poll(1);self.poll(4)
        self.eval.assert_not_called()
        self.assertFalse(self.scope.consumed)

    def test_changed_candidate_not_immediately_executed(self):
        self.poll(1)
        self.select.return_value=({"record_id":"11"},{"record_id":"12"},{"record_id":"13"},{})
        self.poll(4);self.eval.assert_not_called()
        self.select.return_value=None
        self.poll(7);self.eval.assert_not_called()

    def test_expired_scope_stays_closed(self):
        self.poll(600);self.poll(601)
        self.eval.assert_not_called()
        self.reader.assert_not_called()
        self.assertTrue(self.scope.consumed)

    def test_failure_consumes_scope_no_retry(self):
        self.eval.side_effect=PermissionError("no matching evidence")
        self.poll(1);self.poll(4);self.poll(8)
        self.eval.assert_called_once()
        self.assertTrue(self.scope.consumed)
        self.journal.assert_called_once()
        self.assertEqual(self.journal.call_args.args[1],"REVIEW_REQUIRED")

    def test_overflow_disables_scope(self):
        self.reader.side_effect=PermissionError("TELEMETRY_WINDOW_OVERFLOW")
        self.poll(1);self.poll(4)
        self.eval.assert_not_called()
        self.assertTrue(self.scope.consumed)

    def test_cli_requires_both_and_no_other_mode(self):
        for flags in (["--integrated-demo"],["--confirm-integrated-demo"],
                      ["--integrated-demo","--confirm-integrated-demo","--check"],
                      ["--integrated-demo","--confirm-integrated-demo","--external-lab"]):
            with patch("sys.argv",["main.py"]+flags),patch("agent.autostart.run") as run:
                with self.assertRaises(SystemExit):autostart.main()
                run.assert_not_called()

    def test_cli_explicit_dispatch(self):
        with patch("sys.argv",["main.py","--integrated-demo","--confirm-integrated-demo"]),patch("agent.autostart.run") as run:
            autostart.main()
            run.assert_called_once_with(autostart.DEFAULT_CONFIG,integrated_demo=True)

    def test_default_command_does_not_arm(self):
        with patch("sys.argv",["main.py"]),patch("agent.autostart.run") as run:
            autostart.main()
            run.assert_called_once_with(autostart.DEFAULT_CONFIG,check=False)

if __name__ == "__main__":
    unittest.main()
