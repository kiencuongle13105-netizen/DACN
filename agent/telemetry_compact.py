"""Compact defensive telemetry for local AI inference."""

import json


def shorten(value, limit=400):

    if isinstance(value, str):

        if len(value) <= limit:
            return value

        return value[:limit // 2] + (
            " [TRUNCATED] "
        ) + value[-limit // 2:]

    return value


def compact_event(event):
    """Behavioral view for AI; original event remains unchanged."""

    fields = (
        "event_id",
        "image",
        "parent_image",
        "command_line",
        "cleaned_command",
        "is_obfuscated",
        "fast_rule_matched",
        "local_fast_rule_id",
        "fast_rule_signal"
    )

    result = {}

    for key in fields:
        if key in event and event[key] is not None:
            result[key] = shorten(event[key], 600)

    if result.get("cleaned_command") == result.get("command_line"):
        result.pop("cleaned_command", None)

    evidence = event.get("corroborating_events")

    if isinstance(evidence, list):
        result["corroborating_event_count"] = len(evidence)
        result["corroborating_events"] = [
            {
                "event_id": item.get("event_id"),
                "target": shorten(item.get("target", ""), 200),
                "correlation": item.get("correlation")
            }
            for item in evidence[:3]
            if isinstance(item, dict)
        ]
        result["corroborating_status"] = (
            "AVAILABLE" if evidence
            else "NO_RECORDED_CORROBORATION"
        )
    else:
        result["corroborating_status"] = "UNAVAILABLE"

    blocks = event.get("powershell_4104")
    if event.get("sysmon_metadata"):
        result["sysmon_metadata"] = event["sysmon_metadata"][:5]
    if event.get("script_metadata"):
        result["script_metadata"] = [
            {k:b[k] for k in ("role","creation","offset_ms")}
            for b in event["script_metadata"][:5]
        ]
        result["eid4104_status"] = event.get("powershell_4104_status","UNAVAILABLE")

    if isinstance(blocks, list):
        result["script_block_count"] = len(blocks)
    else:
        result["script_block_status"] = "UNAVAILABLE"

    return result



def compact_observation(item):

    name = item.get("tool")
    obs = item.get("observation") or {}

    if not isinstance(obs, dict):
        return item

    if name == "memory":

        mem = obs.get("memory") or {}

        summary = {
            "status": obs.get("status"),
            "rss": mem.get("rss", obs.get("rss")),
            "vms": mem.get("vms"),
            "mapped_regions": obs.get(
                "mapped_regions"
            ),
            "note": "Memory metadata only"
        }

        if obs.get("reason"):
            summary["reason"] = obs["reason"]

    elif name == "process_tree":

        summary = {
            "status": obs.get("status"),
            "target": obs.get("target"),
            "parent": obs.get("parent"),
            "children": (
                obs.get("children") or []
            )[:4]
        }

        if obs.get("reason"):
            summary["reason"] = obs["reason"]

    else:

        summary = obs

    return {
        "tool": name,
        "observation": summary
    }


def compact_data(data):

    result = dict(data)

    if isinstance(data.get("event"), dict):
        result["event"] = compact_event(
            data["event"]
        )

    if isinstance(data.get("observations"), list):
        result["observations"] = [
            compact_observation(item)
            for item in data["observations"]
        ]
        blocks = (data.get("event") or {}).get("script_metadata")
        for item in result["observations"]:
            obs = item.get("observation")
            if (blocks and item.get("tool") == "event_correlation"
                    and isinstance(obs, dict) and obs.get("script_blocks") == blocks):
                item["observation"] = dict(obs, script_blocks="See event.script_metadata")

    return result
