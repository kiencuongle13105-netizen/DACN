"""Read-only local Sysmon join. A possible broker edge is never authorization."""
import ntpath
import re
from agent.lineage import guid, parent
from agent.guarded_containment import parse_event_time


def correlate_wmi(root, events):
    key = guid(root.get("process_guid"))
    start = parse_event_time(root)
    if not key or not start or root.get("event_id") != 1:
        return {"status": "UNAVAILABLE"}
    clients, targets = [], []
    for e in events:
        stamp = parse_event_time(e)
        if e.get("event_id") != 1 or not stamp or not guid(e.get("process_guid")):
            continue
        if not 0 <= (stamp-start).total_seconds() <= 10:
            continue
        image = ntpath.basename(e["image"]).lower()
        if image == "wmic.exe" and (guid(e["process_guid"]) == key or
                (parent(e) == key and str(e["event_data"].get("ParentProcessId")) == str(root["pid"]))):
            match = re.search(r'\bprocess\s+call\s+create\s+"?([\w.-]+\.exe)"?\s*$', e["command_line"], re.I)
            if match and "/node" not in e["command_line"].lower():
                clients.append((e, match[1].lower()))
        if ntpath.basename(e["parent_image"]).lower() == "wmiprvse.exe" and parent(e):
            targets.append(e)
    pairs = []
    for client, name in clients:
        for target in targets:
            delta = (parse_event_time(target)-parse_event_time(client)).total_seconds()
            if (0 <= delta <= 5 and name == ntpath.basename(target["image"]).lower()
                    and client["user"] and client["user"].casefold() == target["user"].casefold()
                    and len({guid(client["process_guid"]), parent(target), guid(target["process_guid"])}) == 3
                    and int(client["record_id"]) < int(target["record_id"])):
                pairs.append(dict(client_record=client["record_id"], broker_guid=parent(target),
                                  target_record=target["record_id"], target_guid=target["process_guid"],
                                  offset_ms=round(delta*1000,3)))
    if len(pairs) == 1 and len(clients) == 1:
        return dict(status="CANDIDATE_ONLY", **pairs[0])
    return {"status": "AMBIGUOUS" if pairs else "EMPTY"}


def local_wmi(event):
    from Sensor.event_listener import EventSensorAgent, parse_sysmon_event
    try:
        rid = int(event["record_id"])
        query = f"*[System[EventID=1 and EventRecordID>={rid} and EventRecordID<={rid+512}]]"
        rows = [parse_sysmon_event(x) for x in EventSensorAgent()._iter_event_xml(query)]
        if not rows or any(rows[0][k] != event[k] for k in ("process_guid","pid","record_id","event_time_utc")):
            return {"status": "UNAVAILABLE"}
        return correlate_wmi(rows[0], rows)
    except Exception:
        return {"status": "UNAVAILABLE"}
