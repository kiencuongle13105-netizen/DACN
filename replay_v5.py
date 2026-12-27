"""Offline replay only. No command execution or live PID observations."""
import csv
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from unittest.mock import patch

from agent.autostart import load_benchmark_config, DEFAULT_CONFIG
from agent.bo_nao_ai import BoNaoAIAgent
from agent.evidence_context import build_evidence_context, prepare_for_slm
from agent.review_v5 import assess
from utils.bo_giai_ma import BoGiaiMaPowerShell

ROOT = Path(__file__).resolve().parent
RUN = ROOT / "evaluation/v4_atomic_discovery_20261213_143330"


def offline_observe(name, event):
    if name == "event_correlation":
        return {"events": event["corroborating_events"], "script_blocks": []}
    return {"status": "unavailable", "reason": "OFFLINE_REPLAY"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def replay():
    config = load_benchmark_config(DEFAULT_CONFIG)
    if config["response_mode"] != "SIMULATION_ONLY" or not config["offline"]:
        raise RuntimeError("Offline simulation required")
    ai = BoNaoAIAgent(model=config["model"], base_model=config["base_model"],
                      offline=True, timeout_sec=config["ai_timeout_sec"])
    db = sqlite3.connect((ROOT / "data/pending_events.sqlite3").as_uri()
                         + "?mode=ro&immutable=1", uri=True)
    def record(rid):
        row = db.execute("SELECT payload FROM events WHERE record_id=?", (rid,)).fetchone()
        if not row:
            raise LookupError(rid)
        return json.loads(row[0])

    rows = []
    with (RUN / "comparison.csv").open(encoding="utf-8-sig") as stream:
        cases = list(csv.DictReader(stream))
    ai.backend.load()
    for case in cases:
        cid = case["CaseId"]
        event = record(case["RecordId"])
        audit = json.loads((RUN / cid / "edr_audit.json").read_text(encoding="utf-8-sig"))
        if event["process_guid"] != audit["process_guid"] or event["pid"] != int(case["AtomicPid"]):
            raise ValueError(cid)
        related = [json.loads(r[0]) for r in db.execute(
            "SELECT payload FROM events WHERE process_guid=? AND event_id IN (8,11,13) ORDER BY record_id",
            (event["process_guid"].lower(),))]
        for variant in ("recorded", "v5"):
            context = build_evidence_context(event, rule={}, hold_status="NOT_HELD",
                                             related=related, script_blocks=[])
            if context["evidence_fingerprint"] != audit["evidence_fingerprint"]:
                raise ValueError("Evidence mismatch " + cid)
            processed = prepare_for_slm(BoGiaiMaPowerShell.tien_xu_ly_su_kien(event), context)
            if variant == "recorded":
                processed["corroborating_events"] = context["corroborating_events"]
            start = time.perf_counter()
            with patch("agent.bo_nao_ai.observe", offline_observe):
                result = ai.phan_tich_su_kien(processed)
            row = dict(case=cid, variant=variant, record=event["record_id"],
                       truth=case["GroundTruth"], original=audit["classification"],
                       initial=result["initial_classification"], final=result["classification"],
                       severity=result["severity"], tools=[t["tool"] for t in result["react_trace"]],
                       planner_errors=result["planner_errors"],
                       elapsed_ms=round(1000*(time.perf_counter()-start), 2),
                       **assess(context, result))
            rows.append(row)
            print(row, flush=True)
    db.close()
    paths = [ai.backend.path, ai.backend.lora_path, DEFAULT_CONFIG, Path(__file__),
             *sorted((ROOT / "agent").glob("*.py")), ROOT / "AI_Training_Week7/scripts/dacn_contract.py",
             ROOT / "utils/bo_giai_ma.py", RUN / "comparison.csv"]
    report = dict(source=RUN.name, mode="OFFLINE_REPLAY", rows=rows,
                  sha256={str(p.relative_to(ROOT)): digest(p) for p in paths})
    folder = ROOT / "evaluation" / f"v5_replay_{time.time_ns()}"
    folder.mkdir()
    out = folder / "report.json"
    with out.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    print(out)


if __name__ == "__main__":
    replay()
