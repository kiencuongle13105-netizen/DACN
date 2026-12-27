"""V6 standalone lab. No arbitrary target, no Defender APIs."""
import csv
import json
import sys
import time
import threading
from datetime import datetime, timezone
import psutil
import demo_v5
from benchmark_v5 import folder, save
from lab_response_benchmark import query, exit_event
from v6_evidence import digest, inspect_persistence, investigate, policy, external_plan
from v6_recovery import Sandbox, contained, watch, WINDOW

CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def repeated_process(record, marker):
    found = False
    xpath = f"*[System[EventID=1 and EventRecordID >= {int(record)}]]"
    for meta, root in query(CHANNEL,xpath):
        line = root.findtext("./{*}EventData/{*}Data[@Name='CommandLine']")
        if not line:
            raise RuntimeError("Missing command telemetry")
        if marker in line:
            if str(meta["record"]) != str(record):
                return True
            found = True
    if not found:
        raise RuntimeError("Original event no longer observable")
    return False


def resources(stop, rss):
    proc = psutil.Process()
    while True:
        rss.append(proc.memory_info().rss/1048576)
        if stop.wait(.25):
            break


def run_case(ai, cfg, directory, *, fixture=None):
    directory.mkdir()
    box = Sandbox(directory)
    row = dict(state=None,contained=False,remediated=False,verified=False,recurrence=None,
               detect_ms=None,contain_ms=None,remediate_ms=None,window_s=WINDOW,
               production_containment=False,scope="OWNED_DEMO_CHILD_ONLY")
    marker = None
    profile = dict(snapshot=box.backup.name, registration_hash=box.checksum, plan=[])
    def transition(state):
        row["state"] = state
        with (directory/"audit.jsonl").open("a",encoding="utf8") as f:
            f.write(json.dumps(dict(utc=datetime.now(timezone.utc).isoformat(), **row))+"\n")

    def inspect(event, audit, tag):
        nonlocal marker
        marker = tag
        row.update(eid1=audit["record_id"], detect_ms=audit["total_latency_ms"],
                   ai=audit["final_ai_classification"],validated=audit["validated_classification"],
                   guid_hash=digest(event["process_guid"]), audit_hash=digest(audit))
        transition("DETECTED")
        profile["tools"] = investigate(event, audit)
        profile["before"] = inspect_persistence(tag)
        profile["plan"] = [external_plan(name,key) for name,src in profile["before"].items()
                           for key in src["marker_hits"]]
        box.verify_backup()
        profile["lab_policy"] = policy(event,audit,box.matches(1))
        profile["sandbox_plan"] = dict(actions=["verify_snapshot","deactivate_registered_fixtures",
                                                "observe","restore_on_approved_rollback"],
                                       scope=box.token)
        transition("INVESTIGATED")
        save(directory/"investigation.json",profile)
        if fixture is not None:
            fixture.preflight()
        return profile["lab_policy"]=="OWNED_CHILD_ONLY" and not profile["plan"]

    try:
        sub = demo_v5._trial(cfg,ai,investigation=inspect)
        report = json.loads((sub/"report.json").read_text())
        audit = json.loads((sub/"decision_audit.jsonl").read_text(encoding="utf8"))
        if digest(audit)!=row["audit_hash"]:
            raise ValueError("Audit changed")
        row["source"] = sub.name
        exit_meta = None
        for _ in range(5):
            exit_meta = exit_event(audit)
            if exit_meta:
                break
            time.sleep(.5)
        if not contained(report,audit,exit_meta):
            raise RuntimeError("Missing termination evidence")
        profile["exit_event"] = exit_meta
        if fixture is not None:
            fixture.confirm(report,audit,exit_meta)
        delta = (datetime.fromisoformat(exit_meta["utc"])-datetime.fromisoformat(audit["event_time_utc"]))
        row.update(eid5=exit_meta["record"],contained=True,contain_ms=delta.total_seconds()*1000,
                   termination_ms=report["termination_ms"])
        transition("CONTAINED")
        start = time.perf_counter()
        box.remediate()
        if fixture is not None:
            fixture.isolate()
        row.update(remediated=True,remediate_ms=(time.perf_counter()-start)*1000)
        transition("REMEDIATED")
        result = watch(box,lambda: repeated_process(row["eid1"],marker),
                       extra_check=fixture.reappeared if fixture is not None else None)
        row.update(result)
        profile["after"] = inspect_persistence(marker)
        for name,src in profile["after"].items():
            profile["plan"].extend(external_plan(name,k) for k in src["marker_hits"])
        box.verify_backup()
        if result["recurrence"] or box.recurrence() or (fixture is not None and fixture.reappeared()):
            row["recurrence"] = True
            transition("RECOVERY_REQUIRED")
        elif profile["plan"] or any(x["status"] not in ("AVAILABLE","EMPTY")
                for group in ("before","after") for x in profile[group].values()):
            transition("REVIEW_REQUIRED")
        else:
            if fixture is not None:
                fixture.final_check()
            row["verified"] = True
            transition("VERIFIED")
    except Exception as exc:
        row.update(error=type(exc).__name__, verified=False)
        transition("RECOVERY_REQUIRED" if row["contained"] else "REVIEW_REQUIRED")
    finally:
        box.close()
        save(directory/"profile.json",profile)
        save(directory/"result.json",row)
    return row


def main():
    if len(sys.argv)!=1:
        raise SystemExit("No arguments accepted")
    out = folder("v6_lab")
    print(out,flush=True)
    start, cpu = time.monotonic(),time.process_time()
    stop = threading.Event()
    rss,rows = [],[]
    thread = threading.Thread(target=resources,args=(stop,rss),daemon=True)
    thread.start()
    try:
        with demo_v5.model_session() as (cfg,ai):
            for i in range(3):
                row = run_case(ai,cfg,out/str(i))
                rows.append(row)
                print(row,flush=True)
                if not row["verified"]:
                    break
        recovery = Sandbox(out)
        try:
            recovery.remediate()
            restored = recovery.restore()
        finally:
            recovery.close()
        save(out/"rollback.json",dict(restored=restored,hash=recovery.checksum,
                                      separate_fixture=True))
    finally:
        stop.set()
        thread.join()
        elapsed = time.monotonic()-start
        stats = dict(planned=3,attempts=len(rows),elapsed_s=elapsed,
                     python_cpu_pct=100*(time.process_time()-cpu)/elapsed/psutil.cpu_count(),
                     rss_peak_mib=max(rss,default=None),rss_samples=len(rss))
        for field in ("contained","remediated","verified","recurrence","detect_ms","contain_ms","remediate_ms"):
            values = [r[field] for r in rows if r[field] is not None]
            stats[field] = sum(values)/len(values) if values else None
            stats[field+"_n"] = len(values)
        save(out/"summary.json",stats)
        with (out/"results.csv").open("x",encoding="utf8",newline="") as f:
            writer = csv.DictWriter(f,fieldnames=sorted(set().union(*(r.keys() for r in rows))))
            writer.writeheader()
            writer.writerows(rows)


if __name__=="__main__":
    main()
