"""Read-only, event-bound process observations. No commands or arbitrary PID input."""
def script_timeline(event):
    """Summarize previously time-bound 4104 records; never evaluate script text."""
    tree = event.get("lineage") or {}
    closed = {str(x["record_id"]): "child" for x in tree.get("children", [])
              if x.get("exit_record") and x.get("record_id")}
    if tree.get("exit_record") and event.get("record_id"):
        closed[str(event["record_id"])] = "self"
    seen = {}
    for b in event.get("script_metadata") or []:
        rid = str(b.get("record_id", ""))
        offset = b.get("offset_ms")
        if (b.get("event_id") != 4104 or not rid.isdigit()
                or b.get("role") not in ("self","child")
                or closed.get(str(b.get("creation"))) != b["role"]
                or not isinstance(offset,(int,float)) or not 0 <= offset <= 90000):
            return {"status":"unavailable","reason":"invalid script binding"}
        if rid in seen and seen[rid] != b:
            return {"status":"unavailable","reason":"conflicting record"}
        seen[rid] = b
    if not seen or event.get("powershell_4104_status") != "AVAILABLE":
        return {"status":"unavailable","reason":"incomplete metadata"}
    offsets = [x["offset_ms"] for x in seen.values()]
    return {"status":"ok","metadata_only":True,"unique_records":len(seen),
            "lifetimes":len({x["creation"] for x in seen.values()}),
            "first_ms":min(offsets),"last_ms":max(offsets)}


def observe(name,event):
    if name=="script_timeline":
        return script_timeline(event)
    if name=="process_tree" and event.get("lineage",{}).get("status")=="AVAILABLE":
        tree=event["lineage"]
        return {"status":"ok","target":{"pid":event["pid"],"source":"sysmon_history"},
                "parent":tree["parent"],"children":tree["children"]}
    if name=="event_correlation":
        link = (event.get("lineage") or {}).get("wmi")
        details = {}
        if link and link.get("status")=="CANDIDATE_ONLY":
            nodes = (event.get("lineage") or {}).get("children", [])
            details["broker_correlation"] = {
                "client_in_tree":any(str(n.get("record_id")) == str(link.get("client_record")) for n in nodes),
                "delay_ms":link.get("offset_ms"),"candidate_only":True}
        return {**details, **({"possible_wmi_link":link} if link else {}), "events":event.get("corroborating_events",[]),"script_blocks":event.get("powershell_4104",[])}
    from agent.two_stage import checked_process
    proc,reason=checked_process(event,max_age=120)
    if proc is None: return {"status":"unavailable","reason":reason}
    try:
        if name=="process_tree":
            parent=proc.parent()
            return {"status":"ok","target":proc.as_dict(attrs=["pid","name","create_time"]),"parent":parent.as_dict(attrs=["pid","name","create_time"]) if parent else None,"children":[x.as_dict(attrs=["pid","name","create_time"]) for x in proc.children()[:16]]}
        if name=="network":
            return {"status":"ok","connections":[{"local":list(x.laddr),"remote":list(x.raddr),"status":x.status} for x in proc.net_connections(kind="inet")[:32]]}
        if name=="memory":
            mem=proc.memory_info()._asdict()
            try:
                maps=proc.memory_maps(grouped=True)
                return {"status":"ok","memory":mem,"mapped_regions":len(maps),"note":"Metadata only; not a payload or executable-page scan."}
            except Exception as e:
                return {"status":"partial","memory":mem,"reason":type(e).__name__}
        return {"status":"denied"}
    except Exception as e:
        return {"status":"unavailable","reason":type(e).__name__}
