"""Fixed inert lab records, never system objects. No filesystem target arguments."""
import sqlite3
import time
import uuid
from v6_evidence import digest

KINDS = ("registry_fixture", "task_fixture", "wmi_fixture")
WINDOW = 5.0


class Sandbox:
    def __init__(self, directory):
        self.token = uuid.uuid4().hex
        self.expected = [(k, self.token, "INERT:"+k, 1) for k in KINDS]
        self.checksum = digest(self.expected)
        self.path = directory / ("sandbox_"+self.token+".sqlite")
        self.path.touch(exist_ok=False)
        self.db = sqlite3.connect(self.path)
        with self.db:
            self.db.execute("CREATE TABLE fixtures(kind TEXT PRIMARY KEY, owner TEXT, body TEXT, active INTEGER)")
            self.db.executemany("INSERT INTO fixtures VALUES (?,?,?,?)",self.expected)
            self.db.execute("CREATE TABLE transitions(kind TEXT, active INTEGER)")
            for op in ("INSERT","UPDATE"):
                self.db.execute(f"""CREATE TRIGGER track_{op} AFTER {op} ON fixtures
                    BEGIN INSERT INTO transitions VALUES(new.kind,new.active); END""")
        self.backup = self.path.with_suffix(".snapshot")
        self.backup.touch(exist_ok=False)
        copy = sqlite3.connect(self.backup)
        try:
            self.db.backup(copy)
        finally:
            copy.close()
        self.verify_backup()

    def close(self):
        self.db.close()

    def verify_backup(self):
        copy = sqlite3.connect(self.backup.as_uri()+"?mode=ro",uri=True)
        try:
            if (copy.execute("PRAGMA integrity_check").fetchone()!=("ok",)
                    or digest(copy.execute("SELECT * FROM fixtures ORDER BY kind").fetchall())!=self.checksum):
                raise ValueError("Snapshot mismatch")
        finally:
            copy.close()

    def matches(self, active):
        expected = [(k,t,b,active) for k,t,b,_ in self.expected]
        return self.db.execute("SELECT * FROM fixtures ORDER BY kind").fetchall()==expected

    def _change(self, previous, target):
        self.verify_backup()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if not self.matches(previous):
                raise ValueError("Registration or state mismatch")
            changed = self.db.execute("UPDATE fixtures SET active=? WHERE owner=? AND active=?",
                                      (target,self.token,previous))
            if changed.rowcount!=len(KINDS) or not self.matches(target):
                raise RuntimeError("Incomplete transaction")

    def remediate(self):
        self._change(1,0)

    def restore(self):
        self._change(0,1)
        return self.matches(1)

    def recurrence(self):
        return (not self.matches(0) or bool(self.db.execute(
            "SELECT 1 FROM transitions WHERE active=1 LIMIT 1").fetchone()))


def contained(report, audit, exit_event):
    return bool(exit_event and exit_event.get("record") and audit.get("event_id")==1
                and audit.get("record_id") and audit.get("process_guid")
                and report.get("record_id")==audit["record_id"]
                and report.get("authorization")=="OWNED_DEMO_CHILD_ONLY"
                and report.get("cleanup_only") is False
                and report.get("production_containment") is False
                and report.get("natural_exit_pending") is False
                and report.get("exit_code")==1
                and all(report.get(k) is True for k in ("audit_matched","automatic_response",
                    "alive_before_response","termination_verified"))
                and audit.get("executed_action")=="NONE" and audit.get("response_mode")=="SIMULATION_ONLY")


def watch(box, process_check, clock=time.monotonic, sleep=time.sleep, *, extra_check=None):
    start = clock()
    checks = 0
    while True:
        checks += 1
        seen = box.recurrence() or (extra_check is not None and extra_check())
        elapsed = clock()-start
        if seen or elapsed>=WINDOW:
            # The final Sysmon query covers the entire interval, including short-lived children.
            repeated = seen or process_check()
            if type(repeated) is not bool:
                raise RuntimeError("Incomplete observation")
            return dict(seconds=elapsed, checks=checks, recurrence=repeated or box.recurrence())
        sleep(min(.25,WINDOW-elapsed))
