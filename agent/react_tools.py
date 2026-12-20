"""Read-only, event-bound process observations. No commands or arbitrary PID input."""
def observe(name,event):
    if name=="process_tree" and event.get("lineage",{}).get("status")=="AVAILABLE":
        tree=event["lineage"]
        return {"status":"ok","target":{"pid":event["pid"],"source":"sysmon_history"},
                "parent":tree["parent"],"children":tree["children"]}
    if name=="event_correlation":
        return {"events":event.get("corroborating_events",[]),"script_blocks":event.get("powershell_4104",[])}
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
