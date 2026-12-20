"""Support for the registered, VM-only child and its reversible artifact."""
import hashlib
import json
import os
import stat
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def folder(kind):
    path = ROOT / "evaluation" / ("v5_" + kind + "_" + str(time.time_ns()))
    path.mkdir()
    return path


def save(path, obj):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(obj, stream, indent=2)


PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def now():
    return datetime.now(timezone.utc).isoformat()


def status():
    cmd = ("$ErrorActionPreference='Stop'; Get-MpComputerStatus | Select-Object "
           "AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AMProductVersion | "
           "ConvertTo-Json -Compress")
    raw = subprocess.check_output([PS,"-NoProfile","-NonInteractive","-Command",cmd],
                                  creationflags=subprocess.CREATE_NO_WINDOW)
    return dict(utc=now(), **json.loads(raw))


def enabled(s):
    return all(s.get(k) is True for k in
               ("AMServiceEnabled","AntivirusEnabled","RealTimeProtectionEnabled"))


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
