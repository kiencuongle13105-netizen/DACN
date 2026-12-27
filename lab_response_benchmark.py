"""Three sequential owned-child trials. No external targets or Atomic execution."""
import csv
from contextlib import ExitStack
import json
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from benchmark_v5 import ROOT, folder, save, digest
import demo_v5

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"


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


def query(channel, xpath):
    import win32evtlog as w
    handle = w.EvtQuery(channel,w.EvtQueryChannelPath|w.EvtQueryReverseDirection,xpath)
    try:
        while True:
            try:
                items = w.EvtNext(handle,32,3000)
            except Exception as exc:
                if getattr(exc,"winerror",None)==259:
                    return
                raise
            if not items:
                return
            for item in items:
                try:
                    root = ET.fromstring(w.EvtRender(item,w.EvtRenderEventXml))
                    system = root.find("{*}System")
                    yield dict(id=int(system.findtext("{*}EventID")),
                               record=system.findtext("{*}EventRecordID"),
                               utc=system.find("{*}TimeCreated").get("SystemTime")),root
                finally:
                    item.Close()
    finally:
        handle.Close()


def events(start,end):
    bounds = f"TimeCreated[@SystemTime>='{start}' and @SystemTime<='{end}']"
    ids = "EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=5001"
    try:
        data = [item for item,_ in query(DEFENDER,f"*[System[({ids}) and {bounds}]]")]
        return dict(status="OK",start=start,end=end,events=data,
                    attribution="TIME_ONLY",counts={i:sum(e["id"]==i for e in data)
                                                      for i in (1116,1117,1118,1119,5001)})
    except Exception as exc:
        return dict(status="BLOCKED",start=start,end=end,error=str(exc))


def exit_event(row):
    channel = "Microsoft-Windows-Sysmon/Operational"
    xpath = f"*[System[EventID=5] and EventData[Data[@Name='ProcessId']='{int(row['pid'])}']]"
    for meta,root in query(channel,xpath):
        fields = {v.get("Name"):v.text for v in root.findall("./{*}EventData/{*}Data")}
        if (fields.get("ProcessGuid")==row["process_guid"] and fields.get("Image")==row["image"]
                and datetime.fromisoformat(meta["utc"])>=datetime.fromisoformat(row["utc"])):
            return meta
    return None


def main():
    if sys.argv[1:] not in ([],["--one"]):
        raise SystemExit("Only --one is allowed")
    planned = 1 if sys.argv[1:] else 3
    out = folder("real_response")
    print(out,flush=True)
    snapshots = [status()]
    save(out/"before.json",snapshots[0])
    if not enabled(snapshots[0]):
        raise RuntimeError("Defender unavailable")
    start = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    save(out/"manifest.json",dict(planned=planned,start=start,scope="OWNED_DEMO_CHILD_ONLY",
         hashes={p.name:digest(p) for p in [Path(__file__),ROOT/"demo_v5.py",ROOT/"config/agent.json",
                  ROOT/"agent/autostart.py",ROOT/"agent/bo_nao_ai.py",ROOT/"agent/two_stage.py"]}))
    rows = []
    stack = ExitStack()
    try:
        cfg, ai = stack.enter_context(demo_v5.model_session())
        for i in range(1,planned+1):
            try:
                sub = demo_v5._trial(cfg, ai)
            except Exception as exc:
                save(out/f"failed_{i}.json",dict(trial=i,utc=now(),error=type(exc).__name__))
                raise
            report = json.loads((sub/"report.json").read_text())
            audit = json.loads((sub/"decision_audit.jsonl").read_text(encoding="utf-8"))
            record = dict(trial=i,path=sub.name,model_loads=ai.backend.load_count,
                          model_load_ms=ai.backend.last_load_ms,**report)
            for k in ("classification","initial_classification","selected_tool","tool_result_status",
                      "fast_rule_matched","fast_rule_id","fast_rule_latency_ms","queue_latency_ms",
                      "ai_latency_ms","total_latency_ms","policy_decision","executed_action",
                      "validated_classification","inference_calls","event_time_utc","utc"):
                record[k] = audit[k]
            rows.append(record)
            snapshots.append(status())
            save(out/f"status_{i}.json",snapshots[-1])
            try:
                for _ in range(4):
                    meta = exit_event(audit)
                    if meta:
                        record["eid5_record"] = meta["record"]
                        record["eid5_time"] = meta["utc"]
                        break
                    time.sleep(.5)
            except Exception as exc:
                record["eid5_error"] = str(exc)
            save(out/f"trial_{i}.json",record)
            if not enabled(snapshots[-1]) or not report["termination_verified"]:
                break
    finally:
        stack.close()
        snapshots.append(status())
        end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]+"Z"
        time.sleep(2)
        save(out/"defender.json",dict(snapshots=snapshots,window=events(start,end)))
        save(out/"results.json",rows)
        if rows:
            with (out/"results.csv").open("x",encoding="utf-8-sig",newline="") as f:
                writer = csv.DictWriter(f,fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
                writer.writeheader()
                writer.writerows(rows)
        print(out,len(rows),flush=True)


if __name__=="__main__":
    main()
