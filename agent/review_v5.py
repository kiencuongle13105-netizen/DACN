"""Evidence quality and analyst triage. Never authorizes an OS action."""
import ntpath
import re


def policy_probe(event):
    if event.get("event_id") != 11:
        return False
    name = ntpath.basename(str(event.get("target", "")))
    return bool(re.fullmatch(r"__PSScriptPolicyTest_[\w.-]+\.ps1", name, re.I))


def assess(context, verdict):
    events = context.get("corroborating_events", [])
    signals = [e for e in events if not policy_probe(e)]
    matched = context.get("fast_rule_matched") is True
    if verdict.get("severity") == "ERROR":
        tier = "ANALYSIS_ERROR"
    elif matched and signals:
        tier = "CORROBORATED_REVIEW"
    elif matched or signals:
        tier = "SIGNAL_REVIEW"
    elif (verdict.get("classification") == "BENIGN"
          and verdict.get("policy_status") == "NO_ALERT"
          and not verdict.get("planner_errors")):
        tier = "NO_ALERT"
    else:
        tier = "UNCONFIRMED_REVIEW"
    trace = verdict.get("react_trace") or []
    last = trace[-1] if trace else {}
    obs = last.get("observation") or {}
    tool_status = "NOT_QUERIED"
    if last:
        if obs.get("status") in ("unavailable", "denied"):
            tool_status = "UNAVAILABLE"
        elif last.get("tool") == "event_correlation":
            tool_status = ("AVAILABLE" if obs.get("events") or obs.get("script_blocks")
                           else "UNAVAILABLE" if context.get("sysmon_status") == "UNAVAILABLE"
                           else "EMPTY")
        elif obs.get("status") == "ok":
            tool_status = "EMPTY" if obs.get("connections") == [] else "AVAILABLE"
        else:
            tool_status = "UNAVAILABLE"
    status = context.get("sysmon_status", "NOT_QUERIED")
    if signals or context.get("powershell_4104"):
        status = "AVAILABLE"
    failed = verdict.get("severity") == "ERROR"
    incomplete = (tool_status == "UNAVAILABLE" or verdict.get("planner_errors")
                  or context.get("powershell_4104_status") in ("UNAVAILABLE", "INVALID_CREATION", "PARTIAL")
                  or context.get("identity_conflict")
                  or context.get("identity_status") != "BOUND"
                  or context.get("fresh") is not True or status in ("UNAVAILABLE", "NOT_QUERIED"))
    label = verdict.get("classification")
    strong = any(e["event_id"] in (8, 13) for e in signals)
    validated = "UNKNOWN"
    if failed:
        decision = "LOG_ONLY"
    elif incomplete or label not in ("MALICIOUS", "BENIGN", "SUSPICIOUS"):
        decision = "REVIEW_REQUIRED"
    elif matched and strong:
        validated, decision = "SUSPICIOUS", "SIMULATED_CONTAINMENT"
    elif matched or signals:
        validated, decision = "SUSPICIOUS", "ALERT"
    elif (tier == "NO_ALERT" and verdict.get("initial_classification") == "BENIGN"
          and context.get("command_present") and not context.get("powershell_4104")):
        validated, decision = "BENIGN", "ALLOW"
    else:
        decision = "REVIEW_REQUIRED"
    return {
        "pipeline_version": "V5",
        "review_tier": ("INCOMPLETE_REVIEW" if decision == "REVIEW_REQUIRED"
                        and tier == "NO_ALERT" else tier),
        "review_required": decision != "ALLOW",
        "policy_decision": decision,
        "validated_classification": validated,
        "evidence_status": status,
        "identity_status": context.get("identity_status", "UNKNOWN"),
        "identity_conflict": bool(context.get("identity_conflict")),
        "fresh": context.get("fresh"),
        "selected_tool": last.get("tool"),
        "tool_result_status": tool_status,
        "error_status": ("AI_ERROR" if failed else "TOOL_UNAVAILABLE" if tool_status == "UNAVAILABLE"
                         else "PLANNER_ERROR" if verdict.get("planner_errors") else None),
        "supporting_record_ids": [e["record_id"] for e in signals],
        "weak_record_ids": [e["record_id"] for e in events if policy_probe(e)],
        "response_authorized": False,
    }
