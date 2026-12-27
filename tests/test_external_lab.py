import copy
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, Mock
from agent.external_lab import (select_candidate, detection_gate, approval_gate, approval_text,
                                blank_notepad, windows_paths, Q5_AUDIT, run_external_lab, binding, ApprovedNotepadHandle)

class ExternalLabTests(unittest.TestCase):
    def setUp(self):
        self.at = datetime.now(timezone.utc)
        self.start = self.at - timedelta(seconds=8)
        self.account = r"VM\student"
        self.win = r"C:\Windows"
        self.g1 = "{11111111-2222-3333-4444-555555555555}"
        self.g2 = "{22222222-2222-3333-4444-555555555555}"
        self.g3 = "{33333333-2222-3333-4444-555555555555}"
        self.g4 = "{44444444-2222-3333-4444-555555555555}"
        def ev(rid,pid,g,image,cmd,parent_guid,parent_img,parent_pid,delta):
            t=self.start+timedelta(seconds=delta)
            return dict(event_id=1,record_id=str(rid),pid=pid,process_guid=g,image=image,
                        command_line=cmd,parent_image=parent_img,user=self.account,event_time_utc=t.isoformat(),
                        event_data=dict(ParentProcessGuid=parent_guid,ParentProcessId=str(parent_pid)))
        self.root=ev(100,1000,self.g1,r"C:\Windows\System32\cmd.exe","cmd /c wmic process call create notepad.exe",
                     self.g4,r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",500,1)
        self.client=ev(101,1001,self.g2,r"C:\Windows\System32\wbem\wmic.exe","wmic process call create notepad.exe",
                       self.g1,self.root["image"],1000,2)
        self.target=ev(102,1002,self.g3,r"C:\Windows\System32\notepad.exe","notepad.exe",
                       self.g4,r"C:\Windows\System32\wbem\WmiPrvSE.exe",500,3)
        self.rows=[self.root,self.client,self.target]
        selected=self.pick()
        self.assertIsNotNone(selected)
        self.link=selected[3]
        self.row=dict(audit_phase="SLM",response_mode="CONTROLLED_RESPONSE",response_authorized=False,
                      executed_action="NONE",model_version=Q5_AUDIT,policy_decision="ALERT",identity_status="BOUND",
                      identity_conflict=False,fresh=True,error_status=None,planner_errors=[],selected_tool="event_correlation",
                      tool_result_status="AVAILABLE",indirect_target_confirmed=False,pid=1000,record_id="100",
                      process_guid=self.g1,event_time_utc=self.root["event_time_utc"],final_ai_classification="BENIGN",
                      wmi_context=self.link,react_trace=[dict(tool="event_correlation",observation=dict(possible_wmi_link=self.link))])
    def pick(self, rows=None):
        return select_candidate(self.rows if rows is None else rows,self.start,self.at,self.win,self.account)
    def assert_detection(self, row=None, target=None, at=None):
        return detection_gate(row or self.row,self.root,target or self.target,self.link,self.start,at or self.at)
    def test_unique_candidate_prefers_client_parent(self):
        r,c,t,l=self.pick()
        self.assertEqual(r,self.root);self.assertEqual(c,self.client);self.assertEqual(t,self.target)
        self.assertEqual(l["status"],"CANDIDATE_ONLY")
        self.assertTrue(self.assert_detection())
    def test_wrong_image_rejected(self):
        self.assertFalse(blank_notepad(dict(self.target,image=r"C:\Temp\notepad.exe"),windows_paths(self.win),self.account))
        self.assertIsNone(self.pick([self.root,self.client,dict(self.target,image=r"C:\Temp\notepad.exe")]))
    def test_nonblank_or_wrong_user_rejected(self):
        for change in (dict(command_line="notepad.exe secret.txt"),dict(user=r"VM\other"),dict(parent_image="explorer.exe")):
            self.assertIsNone(self.pick([self.root,self.client,dict(self.target,**change)]))
    def test_no_multiple_targets(self):
        other=dict(self.target,record_id="103",pid=1003,process_guid="{55555555-2222-3333-4444-555555555555}")
        self.assertIsNone(self.pick(self.rows+[other]))
    def test_no_duplicate_record(self):
        self.assertIsNone(self.pick(self.rows+[self.target]))
    def test_stale_detection(self):
        with self.assertRaises(PermissionError):
            self.assert_detection(at=self.at+timedelta(seconds=130))
    def test_deny_changed_target(self):
        with self.assertRaises(PermissionError):
            self.assert_detection(target=dict(self.target,record_id="199"))
    def test_no_alert_no_response(self):
        for change in (dict(policy_decision="REVIEW_REQUIRED"),dict(error_status="AI_ERROR"),
                       dict(identity_conflict=True),dict(selected_tool="network"),dict(response_authorized=True),
                       dict(response_mode="SIMULATION_ONLY"),dict(model_version="OTHER"),
                       dict(planner_errors=["Timeout"]),dict(executed_action="KILL_PROCESS"),
                       dict(indirect_target_confirmed=True),dict(react_trace=[])):
            with self.subTest(change=change), self.assertRaises(PermissionError):
                self.assert_detection(row=dict(self.row,**change))
    def test_operator_exact_target(self):
        approval_gate(approval_text(self.target),self.target)
        for typed in ("yes","APPROVE ALL","APPROVE 123 102",""):
            with self.assertRaises(PermissionError):
                approval_gate(typed,self.target)
    def test_no_session_without_confirmation(self):
        with self.assertRaises(PermissionError):
            run_external_lab(None,confirm=False)
    def test_cli_missing_confirmation(self):
        from agent import autostart
        with patch("sys.argv",["main.py","--external-lab"]),patch("agent.external_lab.run_external_lab") as run:
            with self.assertRaises(SystemExit):autostart.main()
            run.assert_not_called()
    def test_cli_confirmed_dispatch(self):
        from agent import autostart
        with patch("sys.argv",["main.py","--external-lab","--confirm-external-lab"]),patch("agent.external_lab.run_external_lab",return_value="test-path") as run:
            autostart.main()
            run.assert_called_once_with(autostart.DEFAULT_CONFIG,confirm=True)

    def test_auto_requires_explicit_flags(self):
        from agent import autostart
        for argv in (["--auto-close-external-lab"], ["--external-lab","--auto-close-external-lab"],
                     ["--confirm-external-lab","--auto-close-external-lab"]):
            with patch("sys.argv",["main.py"]+argv),patch("agent.external_lab.run_external_lab") as run:
                with self.assertRaises(SystemExit):autostart.main()
                run.assert_not_called()
    def test_auto_explicit_dispatch(self):
        from agent import autostart
        with patch("sys.argv",["main.py","--external-lab","--confirm-external-lab","--auto-close-external-lab"]),patch("agent.external_lab.run_external_lab",return_value="test-path") as run:
            autostart.main()
            run.assert_called_once_with(autostart.DEFAULT_CONFIG,confirm=True,auto_close=True)
    def test_graceful_handle_cannot_force_terminate(self):
        g=ApprovedNotepadHandle.__new__(ApprovedNotepadHandle)
        g.graceful_only=True
        g.target=self.target
        g.k=Mock()
        with self.assertRaisesRegex(PermissionError,"FORCED_TERMINATION_DISABLED"):
            g.end_approved_blank_notepad(approval_text(self.target))
        g.k.TerminateProcess.assert_not_called()
    def fake_window_guard(self, *, visible=(123,), exit_status=0, mode=True, window_class="Notepad"):
        import ctypes
        from ctypes import wintypes
        from types import SimpleNamespace
        g=ApprovedNotepadHandle.__new__(ApprovedNotepadHandle)
        g.target=self.target
        g.graceful_only=mode
        g.used=False
        g.handle=55
        g.w=wintypes
        u=Mock()
        def enum(cb,unused):
            for hwnd in visible:
                cb(hwnd,unused)
            return True
        def pid(hwnd,ptr):
            ptr._obj.value=self.target["pid"]
            return 1
        def klass(hwnd,buf,size):
            buf.value=window_class
            return len(window_class)
        u.EnumWindows.side_effect=enum
        u.GetWindowThreadProcessId.side_effect=pid
        u.GetClassNameW.side_effect=klass
        u.IsWindowVisible.return_value=True
        u.IsWindowEnabled.return_value=True
        u.PostMessageW.return_value=True
        g.ctypes=SimpleNamespace(WinDLL=Mock(return_value=u),WINFUNCTYPE=ctypes.CFUNCTYPE,
                                 POINTER=ctypes.POINTER,byref=ctypes.byref,c_int=ctypes.c_int,
                                 create_unicode_buffer=ctypes.create_unicode_buffer)
        def live():
            if g.used: raise PermissionError("used")
        g.verify_live=Mock(side_effect=live)
        g.k=Mock()
        g.k.WaitForSingleObject.return_value=exit_status
        return g,u
    def test_auto_close_single_window_once(self):
        g,u=self.fake_window_guard()
        g.request_preapproved_close()
        u.PostMessageW.assert_called_once_with(123,0x0010,0,0)
        g.k.TerminateProcess.assert_not_called()
        with self.assertRaises(PermissionError):g.request_preapproved_close()
        u.PostMessageW.assert_called_once()
    def test_auto_close_no_force_on_unsaved_dialog_or_timeout(self):
        g,u=self.fake_window_guard(exit_status=258)
        with self.assertRaisesRegex(PermissionError,"NORMAL_CLOSE_NOT_CONFIRMED"):g.request_preapproved_close()
        u.PostMessageW.assert_called_once()
        g.k.TerminateProcess.assert_not_called()
        with self.assertRaises(PermissionError):g.request_preapproved_close()
        u.PostMessageW.assert_called_once()
    def test_auto_close_refuses_other_or_ambiguous_window(self):
        for opts in (dict(visible=()),dict(visible=(123,124)),dict(window_class="Other"),dict(mode=False)):
            g,u=self.fake_window_guard(**opts)
            with self.subTest(opts=opts),self.assertRaises(PermissionError):g.request_preapproved_close()
            u.PostMessageW.assert_not_called()
            g.k.TerminateProcess.assert_not_called()

if __name__=="__main__":unittest.main()
