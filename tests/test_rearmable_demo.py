import unittest
from collections import deque
from pathlib import Path
from unittest.mock import Mock, patch

from agent import autostart
from agent.rearmable_demo import ConsoleCommands, RearmableDemo


class RearmableTests(unittest.TestCase):
    def setUp(self):
        self.commands = Mock()
        self.commands.read.return_value = []
        self.ai = Mock()
        self.cfg = {"response_mode": "CONTROLLED_RESPONSE"}
        self.demo = RearmableDemo(self.cfg,self.ai,Path("root"),self.commands)
        self.arm = patch("agent.rearmable_demo.IntegratedDemo.arm").start()
        self.addCleanup(patch.stopall)

    def test_no_auto_registration(self):
        self.demo.poll()
        self.arm.assert_not_called()

    def test_shared_backend_advance_registration_only(self):
        self.commands.read.return_value = ["ARM_WMI"]
        scope=Mock(consumed=False)
        self.arm.return_value=scope
        self.demo.poll()
        self.arm.assert_called_once_with(self.cfg,self.ai,Path("root"))
        self.assertIs(self.demo.scope,scope)
        self.demo.poll()
        self.arm.assert_called_once()
        scope.poll.assert_called_once()

    def test_rearm_after_scope_consumed_requires_new_command(self):
        first=Mock(consumed=True)
        self.demo.scope=first
        self.demo.poll()
        self.arm.assert_not_called()
        second=Mock(consumed=False)
        self.arm.return_value=second
        self.commands.read.return_value=["ARM_WMI"]
        self.demo.poll()
        self.assertIs(self.demo.scope,second)

    def test_active_scope_cannot_queue_renewal(self):
        old=Mock(consumed=False)
        old.poll.side_effect=lambda: setattr(old,"consumed",True)
        self.demo.scope=old
        self.commands.read.return_value=["ARM_WMI"]
        self.demo.poll()
        self.commands.read.return_value=[]
        self.demo.poll()
        self.arm.assert_not_called()

    def test_denied_arm_never_retries_automatically(self):
        self.arm.side_effect=PermissionError("no")
        self.commands.read.return_value=["ARM_WMI"]
        self.demo.poll()
        self.commands.read.return_value=[]
        self.demo.poll()
        self.arm.assert_called_once()
        self.assertIsNone(self.demo.scope)

    def test_console_exact_text(self):
        con=ConsoleCommands.__new__(ConsoleCommands)
        con.buffer="";con.invalid=False;con.skip_extended=False
        q=deque("ARM_WMI\rARM ALL\rARM_WMI EXTRA\r")
        con.api=Mock()
        con.api.kbhit.side_effect=lambda:bool(q)
        con.api.getwch.side_effect=q.popleft
        self.assertEqual(con.read(),["ARM_WMI"])

    def test_console_rejects_noninteractive(self):
        with patch("agent.rearmable_demo.os.name","nt"),patch("agent.rearmable_demo.sys.stdin") as stdin:
            stdin.isatty.return_value=False
            with self.assertRaises(PermissionError):ConsoleCommands()

    def test_only_explicit_paired_flags(self):
        for flags in (["--rearmable-demo"],["--confirm-rearmable-demo"],
                      ["--rearmable-demo","--confirm-rearmable-demo","--integrated-demo"]):
            with patch("sys.argv",["main.py"]+flags),patch("agent.autostart.run") as run:
                with self.assertRaises(SystemExit):autostart.main()
                run.assert_not_called()

    def test_cli_opt_in(self):
        with patch("sys.argv",["main.py","--rearmable-demo","--confirm-rearmable-demo"]),patch("agent.autostart.run") as run:
            autostart.main()
            run.assert_called_once_with(autostart.DEFAULT_CONFIG,rearmable_demo=True)

if __name__=="__main__":unittest.main()
