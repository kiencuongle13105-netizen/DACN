"""Read-only V6 evidence. No Defender dependency, commands or persistence writes."""
import hashlib
import json
from agent.react_tools import observe
from agent.two_stage import checked_process


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def registry():
    import winreg as w
    for hive, label in ((w.HKEY_CURRENT_USER,"CU"),(w.HKEY_LOCAL_MACHINE,"LM")):
        for leaf in ("Run","RunOnce"):
            try:
                key = w.OpenKey(hive,r"Software\Microsoft\Windows\CurrentVersion"+"\\"+leaf,
                                0,w.KEY_READ)
            except FileNotFoundError:
                continue
            with key:
                for i in range(w.QueryInfoKey(key)[1]):
                    yield (label,leaf,*w.EnumValue(key,i))


def tasks():
    from win32com.client import Dispatch
    service = Dispatch("Schedule.Service")
    service.Connect()
    pending = [service.GetFolder("\\")]
    while pending:
        folder = pending.pop()
        pending.extend(list(folder.GetFolders(0)))
        for task in folder.GetTasks(1):
            yield (task.Path,task.Xml)


def wmi():
    from win32com.client import GetObject
    service = GetObject(r"winmgmts:\\.\root\subscription")
    for cls in ("__EventFilter","__FilterToConsumerBinding","__EventConsumer"):
        for obj in service.ExecQuery("SELECT * FROM "+cls):
            yield (cls,obj.GetObjectText_())


def inspect_persistence(marker, providers=None):
    if not marker:
        raise ValueError("Missing marker")
    result = {}
    if providers is None:
        providers = dict(registry=registry, tasks=tasks, wmi=wmi)
    for name, source in providers.items():
        hashes, hits = [], []
        status, error = "AVAILABLE", None
        try:
            for item in source():
                key = digest(item)
                hashes.append(key)
                if marker.lower() in str(item).lower():
                    hits.append(key)
            if not hashes:
                status = "EMPTY"
        except Exception as exc:
            status = "PARTIAL" if hashes else "UNAVAILABLE"
            error = type(exc).__name__
        result[name] = dict(status=status, count=len(hashes), fingerprint=digest(sorted(hashes)),
                            marker_hits=hits, error=error)
    return result


def investigate(event, audit):
    facts = {}
    for tool in ("process_tree","memory","network","event_correlation"):
        raw = observe(tool, event)
        state = raw.get("status","unavailable")
        if tool == "event_correlation":
            if raw.get("events") or raw.get("script_blocks"):
                state = "available"
            elif isinstance(event.get("corroborating_events"),list):
                state = "empty"
            else:
                state = "unavailable"
        if tool == "network" and state == "ok":
            if not isinstance(raw.get("connections"),list):
                state = "unavailable"
            elif not raw["connections"]:
                state = "empty"
        facts[tool] = dict(status=state.upper(), fingerprint=digest(raw),
                           reason=raw.get("reason"))
        if tool == "process_tree" and state == "ok":
            facts[tool].update(parent_present=bool(raw["parent"]),children=len(raw["children"]))
        if tool == "memory":
            facts[tool].update(rss=raw.get("memory",{}).get("rss"),regions=raw.get("mapped_regions"))
        if tool == "network" and state in ("ok","empty"):
            facts[tool]["connections"] = len(raw["connections"])
    facts["correlation_audit"] = {k:audit.get(k) for k in (
        "evidence_status","evidence_fingerprint","selected_tool","tool_result_status",
        "sysmon_corrob_count","supporting_record_ids","fast_rule_matched",
        "initial_classification","final_ai_classification","validated_classification",
        "policy_decision","executed_action")}
    return facts


def policy(event, audit, registered):
    # This decision can only veto the existing V5 owned-child guard.
    valid = (registered is True and audit.get("response_mode")=="SIMULATION_ONLY"
             and audit.get("executed_action")=="NONE" and audit.get("response_authorized") is False
             and audit.get("identity_status")=="BOUND" and audit.get("identity_conflict") is False
             and audit.get("fresh") is True and audit.get("error_status","missing") is None
             and audit.get("planner_errors")==[] and audit.get("event_id")==1
             and bool(event.get("process_guid")) and type(event.get("pid")) is int
             and bool(event.get("record_id"))
             and all(event.get(k)==audit.get(k) for k in ("pid","process_guid","record_id","image")))
    if valid and checked_process(event,max_age=120)[0] is not None:
        return "OWNED_CHILD_ONLY"
    return "REVIEW_REQUIRED"


def external_plan(source, reference):
    return dict(state="REVIEW_REQUIRED",source=source,reference=reference,
                approval_required=True,automatic=False,
                steps=["verify owner and identity","collect and hash backup",
                       "request administrator approval","review rollback and verify recurrence"])
