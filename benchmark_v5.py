"""Sequential CPU-only comparison. Never execute telemetry or query a replay PID."""
import ast
import base64
import csv
import gzip
import json
import platform
import sqlite3
import statistics
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from agent.autostart import load_benchmark_config, DEFAULT_CONFIG
from agent.bo_nao_ai import BoNaoAIAgent
from agent.evidence_context import build_evidence_context, prepare_for_slm
from agent.review_v5 import assess
from agent.two_stage import fast_rule
from replay_v5 import ROOT, RUN, digest, offline_observe
from utils.bo_giai_ma import BoGiaiMaPowerShell
from v5_metrics import score


def folder(kind):
    path = ROOT / "evaluation" / ("v5_" + kind + "_" + str(time.time_ns()))
    path.mkdir()
    return path


def save(path, obj):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(obj, stream, indent=2)


def validation():
    # Decode data only. Do not import or execute the legacy benchmark.
    src = ast.parse((ROOT / "benchmark_v3_gguf.py").read_text(encoding="utf-8-sig"))
    blob = next(x.value.value for x in src.body if isinstance(x, ast.Assign)
                and getattr(x.targets[0], "id", "") == "BLOB")
    raw = gzip.decompress(base64.b64decode(blob))
    import hashlib
    manifest = json.loads((ROOT / "evaluation/v3_gguf_scale_benchmark/manifest.json").read_text())
    if hashlib.sha256(raw).hexdigest() != manifest["dataset_sha256"]:
        raise ValueError("Dataset hash mismatch")
    data = json.loads(raw)["validation"]
    for source, label, n in [("VMware","BENIGN",2), ("WinLOLBIN","BENIGN",2),
                             ("WinLOLBIN","MALICIOUS",4)]:
        subset = [r for r in data if r["source"] == source and r["label"] == label]
        for index, row in enumerate(subset[:n]):
            yield source + "-" + label + "-" + str(index), label, row["event"], []


def atomic():
    db = sqlite3.connect((ROOT / "data/pending_events.sqlite3").as_uri()
                         + "?mode=ro&immutable=1", uri=True)
    def event(rid):
        return json.loads(db.execute("SELECT payload FROM events WHERE record_id=?", (rid,)).fetchone()[0])
    with (RUN / "comparison.csv").open(encoding="utf-8-sig") as stream:
        cases = list(csv.DictReader(stream))
    for case in cases:
        cid = case["CaseId"]
        raw = event(case["RecordId"])
        audit = json.loads((RUN / cid / "edr_audit.json").read_text(encoding="utf-8-sig"))
        related = [json.loads(row[0]) for row in db.execute(
            "SELECT payload FROM events WHERE process_guid=? AND event_id IN (8,11,13)",
            (raw["process_guid"].lower(),))]
        ctx = build_evidence_context(raw, related=related, rule={}, hold_status="NOT_HELD", script_blocks=[])
        if (case["GroundTruth"] != "BENIGN_CONTROLLED_DISCOVERY"
                or ctx["evidence_fingerprint"] != audit["evidence_fingerprint"]
                or raw["pid"] != int(case["AtomicPid"])):
            raise ValueError(cid)
        yield cid, "BENIGN", raw, related
        if cid == "AT03":
            child = event(9261011)
            if child["event_data"]["ParentProcessGuid"].lower() != raw["process_guid"].lower():
                raise ValueError("child identity")
            yield "child", None, child, []
    db.close()


def summary(rows):
    def mean(key):
        return statistics.mean(r[key] for r in rows)
    return dict(raw=score(rows), validated=score(rows, "validated_classification"),
                mean_ms=mean("ms"), mean_calls=mean("calls"),
                tools=dict(Counter(r["selected_tool"] or "none" for r in rows)),
                reviews=sum(r["review_required"] for r in rows),
                simulated=sum(r["policy_decision"] == "SIMULATED_CONTAINMENT" for r in rows))


def main():
    import llama_cpp
    import psutil
    config = load_benchmark_config(DEFAULT_CONFIG)
    if not config["offline"] or config["response_mode"] != "SIMULATION_ONLY":
        raise RuntimeError("Offline simulation only")
    datasets = {"validation":list(validation()), "atomic":list(atomic())}
    out = folder("compare")
    print(out, flush=True)
    ai = BoNaoAIAgent(model=config["model"], base_model=config["base_model"], offline=True)
    files = [ai.backend.path, ai.backend.lora_path, DEFAULT_CONFIG, Path(__file__),
             ROOT / "benchmark_v3_gguf.py", ROOT / "replay_v5.py", ROOT / "v5_metrics.py",
             ROOT / "utils/bo_giai_ma.py", ROOT / "AI_Training_Week7/scripts/dacn_contract.py",
             RUN / "comparison.csv", *sorted((ROOT / "agent").glob("*.py"))]
    save(out / "manifest.json", dict(start=datetime.now(timezone.utc).isoformat(),
         python=platform.python_version(), os=platform.platform(), llama=llama_cpp.__version__,
         model=config["model"], scale=1.0, cpu_count=psutil.cpu_count(),
         ram=psutil.virtual_memory().total,
         sha256={str(p.resolve().relative_to(ROOT)):digest(p) for p in files}))
    proc = psutil.Process()
    ai.backend.load()
    report = {}
    with patch("agent.bo_nao_ai.observe", offline_observe):
        for dataset, cases in datasets.items():
            for single in (True, False):
                key = dataset + ("_single" if single else "_v5")
                rows = []
                for cid, truth, event, related in cases:
                    t = time.perf_counter()
                    cpu = time.process_time()
                    if single:
                        ai.request_count = 0
                        verdict = ai._analyze(event, single=True)
                        policy = {}
                    else:
                        rule = fast_rule(event)
                        ctx = build_evidence_context(event, rule=rule, hold_status="NOT_HELD",
                                                     related=related, script_blocks=[])
                        processed = prepare_for_slm(BoGiaiMaPowerShell.tien_xu_ly_su_kien(event), ctx)
                        verdict = ai.phan_tich_su_kien(processed)
                        policy = assess(ctx, verdict)
                        policy["rule_match"] = rule["matched"]
                    row = dict(case=cid, truth=truth, prediction=verdict["classification"],
                               initial=verdict.get("initial_classification"),
                               confirmation=verdict.get("confirmation_classification"),
                               error=verdict["severity"]=="ERROR", calls=ai.request_count,
                               ms=round(1000*(time.perf_counter()-t),3),
                               cpu_sec=round(time.process_time()-cpu,3),
                               rss_mb=round(proc.memory_info().rss/1048576,2), **policy)
                    save(out / (key + "_" + cid + ".json"), row)
                    if truth:
                        rows.append(row)
                    print(key, cid, row["prediction"], row["ms"], flush=True)
                report[key] = (dict(raw=score(rows),mean_ms=statistics.mean(r["ms"] for r in rows),
                                    mean_calls=1) if single else summary(rows))
    save(out / "summary.json", report)


if __name__ == "__main__":
    main()
