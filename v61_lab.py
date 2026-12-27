"""V6.1 fixed-scope VMware trial. No supplied targets or operator commands."""
import os
import stat
import subprocess
import sys
import time
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from benchmark_v5 import folder,save,digest
from lab_response_benchmark import enabled,events,status
from measure_lab import sample
from v61_ai import session,VERSION
from v6_lab import run_case
from v6_recovery import Sandbox,WINDOW


def utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]+"Z"


def require(ok,message):
    if not ok:
        raise RuntimeError(message)


def vm_check():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"HARDWARE\DESCRIPTION\System\BIOS") as key:
        manufacturer = winreg.QueryValueEx(key,"SystemManufacturer")[0]
        product = winreg.QueryValueEx(key,"SystemProductName")[0]
    require(manufacturer=="VMware, Inc." and product=="VMware20,1","Unexpected guest")
    return product


def ordinary(path):
    info = path.lstat()
    return (not (getattr(info,"st_file_attributes",0)&stat.FILE_ATTRIBUTE_REPARSE_POINT)
            and stat.S_ISREG(info.st_mode) and info.st_nlink==1)


class Artifact:
    """One freshly created inert text file. Retain original and recovery evidence."""
    def __init__(self,parent,control):
        self.control = control
        self.root = parent/"fixture"
        self.root.mkdir()
        self.active = self.root/"active"
        self.active.mkdir()
        self.ids = {p:p.stat().st_ino for p in (parent,self.root,self.active)}
        self.file = self.active/"sample.txt"
        self.backup = self.root/"original.snapshot"
        self.held = self.root/"quarantined.txt"
        self.copy = self.root/"restored_evidence.txt"
        self.log = dict(initial_empty=not any(self.active.iterdir()),control_pid=control.pid)
        payload = ("DACN INERT FIXTURE "+uuid.uuid4().hex).encode()
        for path in (self.file,self.backup):
            with path.open("xb") as stream:
                stream.write(payload)
        self.file_id = self.file.stat().st_ino
        self.sha = digest(self.file)
        self.log.update(sha256=self.sha,registered=utc(),scope="OWNED_DEMO_CHILD_ONLY")
        self.preflight()
        save(self.root/"registration.json",self.log.copy())

    def check(self):
        for p,identity in self.ids.items():
            require(p.is_dir() and p.stat().st_ino==identity and not p.is_symlink()
                    and not p.is_junction(),"Directory changed")
        require(self.control.poll() is None,"Control exited")
        require(ordinary(self.backup) and digest(self.backup)==self.sha,"Snapshot changed")

    def preflight(self):
        self.check()
        require(self.log["initial_empty"] and list(self.active.iterdir())==[self.file]
                and ordinary(self.file) and self.file.stat().st_ino==self.file_id
                and digest(self.file)==self.sha and not os.path.lexists(self.held),"Out of scope")

    def confirm(self,report,audit,meta):
        require(report.get("terminate_returned") is True and meta["id"]==5
                and datetime.fromisoformat(meta["utc"])>=datetime.fromisoformat(report["response_started"]),
                "Exit not attributable")
        self.log.update(exit_code=report["exit_code"],alive=report["alive_before_response"],
                        response_started=report["response_started"],returned=True,
                        event_time=audit["event_time_utc"],audit_time=audit["utc"],
                        eid5_time=meta["utc"],model=audit["model_version"],
                        action=audit["executed_action"],policy=audit["policy_decision"],
                        cleanup_only=report["cleanup_only"],ai_ms=audit["ai_latency_ms"])

    def isolate(self):
        self.preflight()
        self.file.rename(self.held)
        self.log["isolated_at"] = utc()
        self.final_check()

    def reappeared(self):
        return any(self.active.iterdir())

    def final_check(self):
        self.check()
        require(not self.reappeared() and ordinary(self.held)
                and self.held.stat().st_ino==self.file_id and digest(self.held)==self.sha,
                "Quarantine not verified")
        self.log.update(control_alive=True,verified_at=utc())

    def rollback_test(self):
        self.final_check()
        require(not os.path.lexists(self.copy),"Evidence path occupied")
        with self.file.open("xb") as stream:
            stream.write(self.backup.read_bytes())
        require(ordinary(self.file) and digest(self.file)==self.sha,"Restore failed")
        self.log["restore_verified"] = True
        # Archive the restored copy only AFTER the recurrence window and scoring.
        self.file.rename(self.copy)
        self.check()
        require(not self.reappeared() and digest(self.copy)==self.sha,"Initial state not restored")
        self.log["initial_state_restored"] = True


def attribution(row,log,window,protected):
    if not protected or window.get("status")!="OK" or window.get("events")!=[]:
        return "BLOCKED"
    if not (row.get("contained") is True and log.get("returned") is True
            and log.get("exit_code")==1 and log.get("alive") is True
            and log.get("cleanup_only") is False and row.get("eid5") and log.get("action")=="NONE"):
        return "FAIL"
    return "PASS"


def trial(out,cfg,ai,variant,i):
    directory = out/f"{variant}_{i}"
    directory.mkdir()
    start = utc()
    before = status()
    require(enabled(before),"Defender unavailable")
    ctrl = subprocess.Popen([sys.executable,"-I","-B","-S","-c","import sys;sys.stdin.buffer.read(1)"],
                            stdin=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        art = Artifact(directory,ctrl)
        row = run_case(ai,cfg,directory/"case",fixture=art)
        end = utc()
        after = status()
        time.sleep(2)
        window = events(start,end)
        save(directory/"defender.json",dict(before=before,after=after,window=window))
        verdict = attribution(row,art.log,window,enabled(before) and enabled(after))
        ok = (verdict=="PASS" and row["verified"] and row["remediated"] and
              row["recurrence"] is False and row["seconds"]>=WINDOW and art.log.get("control_alive")
              and not art.reappeared())
        recovery = "NOT_APPLICABLE"
        if ok:
            try:
                art.rollback_test()
                recovery = "PASS"
            except Exception as exc:
                art.log["recovery_error"] = type(exc).__name__
                recovery = "FAIL"
        save(directory/"artifact.json",art.log)
    finally:
        ctrl.stdin.close()
        control_exit = ctrl.wait(timeout=10)
    require(control_exit==0,"Control did not exit normally")
    result = dict(model=variant,trial=i,start=start,end=end,containment=verdict,
                  eradication="PASS" if ok else "BLOCKED" if verdict=="BLOCKED" else "FAIL",
                  recovery=recovery,control_exit=control_exit,defender_events=len(window.get("events",[]))
                  if window.get("status")=="OK" else None, result=row,artifact=art.log)
    save(directory/"decision.json",result)
    print(variant,i,verdict,result["eradication"],recovery,flush=True)
    return result


def main():
    require(len(sys.argv)==1,"No arguments accepted")
    product = vm_check()
    out = folder("v61_lab")
    print(out,flush=True)
    snapshot = Sandbox(out)
    try:
        snapshot.remediate()
        require(snapshot.restore(),"SQLite rollback failed")
    finally:
        snapshot.close()
    save(out/"preflight.json",dict(guest=product,planned=6,sqlite_restore=True,
         vm_snapshot="UNVERIFIED",scope="OWNED_DEMO_CHILD_ONLY",window_s=WINDOW,
         registered=utc(),variants=list(VERSION),defender=status()))
    for variant in VERSION:
        stop = threading.Event()
        samples = []
        thread = threading.Thread(target=sample,args=(stop,samples),daemon=True)
        thread.start()
        try:
            with session(variant) as (cfg,ai):
                cfg = dict(cfg,audit_model=VERSION[variant])
                for i in range(3):
                    result = trial(out,cfg,ai,variant,i)
                    if result["eradication"]!="PASS" or result["recovery"]!="PASS":
                        return
        finally:
            stop.set()
            thread.join(5)
            save(out/f"{variant}_resources.json",dict(cores=os.cpu_count(),samples=samples))


if __name__=="__main__":
    main()
