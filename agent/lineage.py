"""Evidence only: bounded Sysmon parent/child edges, never action targets."""
import json
import ntpath
import sqlite3
import uuid
from agent.guarded_containment import parse_event_time


def guid(value):
    try:
        key = uuid.UUID(str(value))
        return key.hex if key.int else None
    except ValueError:
        return None


def parent(event):
    return guid((event.get("event_data") or {}).get("ParentProcessGuid"))


def correlate(root, records):
    result = dict(status="UNAVAILABLE", parent=None, children=[], rejected=0,
                  exit_record=None, window_seconds=120)
    births, exits = {}, {}
    for item in records:
        key = guid(item.get("process_guid"))
        stamp = parse_event_time(item)
        if not key or not stamp or not item.get("record_id") or not item.get("pid"):
            continue
        if item.get("event_id")==1:
            births.setdefault(key, {})[str(item["record_id"])] = item
        elif item.get("event_id")==5:
            exits.setdefault(key, []).append(item)
    key = guid(root.get("process_guid"))
    if not key or len(births.get(key,{}))!=1:
        return result
    base = next(iter(births[key].values()))
    if any(str(base.get(k))!=str(root.get(k)) for k in ("record_id","pid","event_time_utc")):
        return result

    def end(ev):
        candidates = exits.get(guid(ev["process_guid"]),[])
        if not candidates:
            return None
        if len(candidates)!=1 or str(candidates[0]["pid"])!=str(ev["pid"]) or parse_event_time(candidates[0])<parse_event_time(ev):
            raise ValueError("Conflicting exit")
        return candidates[0]

    try:
        result["exit_record"] = (end(base) or {}).get("record_id")
    except ValueError:
        return result
    result["status"]="EMPTY"
    for other, group in births.items():
        for node in group.values():
            if other==key:
                continue
            if parent(node)==key:
                p,c = base,node
            elif parent(base)==other:
                p,c = node,base
            else:
                continue
            try:
                delta = (parse_event_time(c)-parse_event_time(p)).total_seconds()
                parent_pid = (c.get("event_data") or {}).get("ParentProcessId")
                stop = end(p)
                if (len(group)!=1 or parent(p)==guid(c["process_guid"])
                        or not 0<=delta<=120 or (stop and parse_event_time(stop)<parse_event_time(c))
                        or (parent_pid is not None and str(parent_pid)!=str(p["pid"]))):
                    raise ValueError("Inconsistent edge")
                edge = dict(record_id=str(node["record_id"]), pid=node["pid"],
                            image=ntpath.basename(node.get("image",""))[:80],
                            offset_ms=round(delta*1000,3),
                            exit_record=(end(node) or {}).get("record_id"))
            except ValueError:
                result["rejected"]+=1
                continue
            if p is base:
                result["children"].append(edge)
            else:
                result["parent"]=edge
            result["status"]="AVAILABLE"
    result["children"]=sorted(result["children"],key=lambda x:x["offset_ms"])[:16]
    return result


def local_tree(db, event):
    try:
        rid=int(event["record_id"])
        with db._conn() as conn:
            rows=conn.execute("SELECT payload FROM events WHERE record_id BETWEEN ? AND ? "
                              "AND event_id IN (1,5)",(rid-512,rid+512)).fetchall()
        return correlate(event,[json.loads(row[0]) for row in rows])
    except (AttributeError, TypeError, KeyError, ValueError, OSError, sqlite3.Error):
        return {"status":"UNAVAILABLE"}

