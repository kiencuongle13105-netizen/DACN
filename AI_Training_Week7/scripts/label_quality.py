"""Label provenance audit and training-quality gate for DACN-SLM."""

from __future__ import annotations

import collections
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, TextIO

AUDIT_VERSION = 1
OPTC_SOURCE = "https://github.com/AT03380/optc-labels"
OPTC_COMMIT = "64c9f9b2e1a15bf3c2789d89d93dc0724cb0d4fa"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def is_ai_generated_label(origin: Any, method: Any) -> bool:
    origin_text = str(origin or "").casefold()
    method_text = str(method or "").casefold()
    pattern = r"\b(?:ai|llm|model|machine)[\s_-]*(?:generated|inferred|predicted|suggested|labelled|labeled)\b"
    return origin_text in {"ai", "llm", "model", "ai_generated", "model_generated"} or bool(re.search(pattern, origin_text)) or bool(re.search(pattern, method_text))


def _safe_member(archive: zipfile.ZipFile, expected_name: str, maximum_size: int) -> zipfile.ZipInfo:
    members = [item for item in archive.infolist() if not item.is_dir()]
    if len(members) != 1 or members[0].filename != expected_name:
        raise ValueError(f"Unexpected ZIP member list; expected only {expected_name!r}")
    info = members[0]
    member_path = PurePosixPath(info.filename)
    if member_path.is_absolute() or "\\" in info.filename or ".." in member_path.parts:
        raise ValueError(f"Unsafe ZIP member path: {info.filename!r}")
    if info.file_size <= 0 or info.file_size > maximum_size:
        raise ValueError(f"ZIP member size is outside the allowed bound: {info.file_size:,}")
    if info.file_size / max(info.compress_size, 1) > 1000:
        raise ValueError("ZIP compression ratio exceeds the audit limit")
    return info


def _json_array_items(stream: TextIO) -> Iterator[dict[str, Any]]:
    """Read a top-level JSON array incrementally without extracting it to disk."""
    decoder = json.JSONDecoder()
    buffer = ""
    position = 0
    eof = False
    started = False
    while True:
        if position >= len(buffer) and not eof:
            buffer = stream.read(1024 * 1024)
            position = 0
            eof = not bool(buffer)
        while position < len(buffer) and buffer[position].isspace():
            position += 1
        if not started:
            if position >= len(buffer):
                if eof:
                    raise ValueError("Empty JSON array file")
                continue
            if buffer[position] != "[":
                raise ValueError("Expected a top-level JSON array")
            position += 1
            started = True
        while position < len(buffer) and (buffer[position].isspace() or buffer[position] == ","):
            position += 1
        if position < len(buffer) and buffer[position] == "]":
            if buffer[position + 1 :].strip():
                raise ValueError("Unexpected data after the top-level JSON array")
            while not eof:
                trailing = stream.read(1024 * 1024)
                if not trailing:
                    eof = True
                elif trailing.strip():
                    raise ValueError("Unexpected data after the top-level JSON array")
            return
        if position >= len(buffer):
            if eof:
                raise ValueError("Unexpected end of JSON array")
            continue
        try:
            item, end = decoder.raw_decode(buffer, position)
        except json.JSONDecodeError:
            if eof:
                raise
            tail = buffer[position:]
            chunk = stream.read(1024 * 1024)
            eof = not bool(chunk)
            buffer = tail + chunk
            position = 0
            continue
        position = end
        if isinstance(item, dict):
            yield item
        if position > 4 * 1024 * 1024:
            buffer = buffer[position:]
            position = 0


def _open_checked_zip(path: Path, expected_member: str, maximum_size: int):
    archive = zipfile.ZipFile(path)
    try:
        info = _safe_member(archive, expected_member, maximum_size)
        return archive, info
    except Exception:
        archive.close()
        raise


def _scan_optc_archives(tasks_zip: Path, malicious_zip: Path, processed_root: Path, commit: str) -> dict[str, Any]:
    task_rows = 0
    missing_label_rows = 0
    outcome_counts: collections.Counter[str] = collections.Counter()
    source_counts: collections.Counter[str] = collections.Counter()
    actor_counts: collections.Counter[str] = collections.Counter()
    granularity_counts: collections.Counter[str] = collections.Counter()
    ids_by_signatures: dict[str, set[tuple[str, ...]]] = collections.defaultdict(set)
    direct_ground_malicious_ids: set[str] = set()
    annotations: list[dict[str, Any]] = []
    source_declares_benign_complement = True

    archive, info = _open_checked_zip(tasks_zip, "tasks.json", 200_000_000)
    tasks_member_bytes = info.file_size
    try:
        with archive.open(info) as binary, io.TextIOWrapper(binary, encoding="utf-8") as text:
            for row in _json_array_items(text):
                task_rows += 1
                raw_labels = row.get("labels")
                labels = {str(value).strip().casefold() for value in raw_labels} if isinstance(raw_labels, list) else set()
                if not labels:
                    missing_label_rows += 1
                for name, values in (
                    ("outcome", {"malicious", "benign"}),
                    ("source", {"ground", "correlated", "anomaly", "invalid"}),
                    ("actor", {"red", "admin"}),
                    ("granularity", {"event", "process"}),
                ):
                    found = labels & values
                    if len(found) == 1:
                        {"outcome": outcome_counts, "source": source_counts, "actor": actor_counts, "granularity": granularity_counts}[name][next(iter(found))] += 1
                event_id = str(row.get("event_id", "")).casefold()
                granularity_values = labels & {"event", "process"}
                outcome_values = labels & {"malicious", "benign"}
                annotations.append({
                    "source_event_id": event_id or None,
                    "original_label": sorted(labels),
                    "upstream_outcome": next(iter(outcome_values)) if len(outcome_values) == 1 else None,
                    "label_source": f"{OPTC_SOURCE}/blob/{commit}/tasks/tasks.zip",
                    "label_origin": "published_research_annotation",
                    "label_granularity": next(iter(granularity_values)) if len(granularity_values) == 1 else "unknown",
                    "label_confidence": None,
                    "confidence_source": "upstream numeric confidence not provided",
                    "training_eligible": False,
                })
                if event_id:
                    ids_by_signatures[event_id].add(tuple(sorted(labels)))
                    if {"malicious", "ground", "red", "event"}.issubset(labels) and not (labels & {"invalid", "admin"}):
                        direct_ground_malicious_ids.add(event_id)
    finally:
        archive.close()

    conflicting_ids = {event_id for event_id, signatures in ids_by_signatures.items() if len(signatures) > 1}
    direct_ground_malicious_ids -= conflicting_ids
    matched_raw_ids: set[str] = set()
    duplicate_raw_matches = 0
    malformed_raw_rows = 0
    archive, info = _open_checked_zip(malicious_zip, "malicious.json", 2_000_000_000)
    malicious_member_bytes = info.file_size
    try:
        with archive.open(info) as records:
            for line in records:
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    malformed_raw_rows += 1
                    continue
                event_id = str(event.get("id", "")).casefold() if isinstance(event, dict) else ""
                if event_id in direct_ground_malicious_ids:
                    if event_id in matched_raw_ids:
                        duplicate_raw_matches += 1
                    matched_raw_ids.add(event_id)
    finally:
        archive.close()

    direct_match_count = len(matched_raw_ids)
    for annotation in annotations:
        event_id = annotation.get("source_event_id")
        labels = set(annotation["original_label"])
        if not labels:
            status, reason = "rejected_missing_label", "source task has no label"
        elif event_id in conflicting_ids:
            status, reason = "rejected_conflicting_event_id", "same event ID has conflicting source label sets"
        elif labels & {"invalid"}:
            status, reason = "rejected_invalid_correlation", "source marks this process/event correlation invalid"
        elif annotation["label_granularity"] != "event":
            status, reason = "context_only_non_event", "process-level or unspecified granularity cannot label an event-level SFT sample"
        elif {"malicious", "ground", "red", "event"}.issubset(labels) and event_id not in matched_raw_ids:
            status, reason = "rejected_unmatched_event_id", "direct event label did not exactly join to a raw event ID in the allowlisted archive"
        elif {"malicious", "ground", "red", "event"}.issubset(labels):
            status, reason = "review_required", "direct event ID matched, but no source confidence is provided; human review is required before SFT"
        else:
            status, reason = "context_only_unverified", "label is correlated/anomaly/benign-complement or lacks direct event-level ground truth"
        annotation["audit_status"] = status
        annotation["training_exclusion_reason"] = reason
    annotations_path = processed_root / "optc_label_annotations.jsonl"
    annotations_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_annotations = annotations_path.with_name(annotations_path.name + ".part")
    with temporary_annotations.open("w", encoding="utf-8", newline="\n") as handle:
        for annotation in annotations:
            handle.write(json.dumps(annotation, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    temporary_annotations.replace(annotations_path)
    return {
        "status": "audited",
        "source_id": "optc_event_labels",
        "repository": OPTC_SOURCE,
        "commit": commit,
        "research_paper": "Nikulshin & Talhi, Effective IDS under constraints of modern enterprise networks: revisiting the OpTC dataset, IEEE CIoT 2024, DOI 10.1109/CIoT63799.2024.10757066",
        "repository_disclaimer": "Authors state they are not affiliated with DARPA/OpTC and give no guarantee of label correctness.",
        "license_notes": "Repository code AGPL-3.0; authors state reproduced OpTC data and generated labels are public domain; supplementary material CC BY-SA 4.0. Preserve per-artifact terms.",
        "label_method": "Analyst-authored task annotations tied to ground-truth notes; process/event correlation and anomaly categories are also present.",
        "task_rows": task_rows,
        "unique_event_ids": len(ids_by_signatures),
        "duplicate_event_ids": task_rows - len(ids_by_signatures),
        "conflicting_event_ids": len(conflicting_ids),
        "missing_label_rows": missing_label_rows,
        "outcome_counts": dict(sorted(outcome_counts.items())),
        "source_counts": dict(sorted(source_counts.items())),
        "actor_counts": dict(sorted(actor_counts.items())),
        "granularity_counts": dict(sorted(granularity_counts.items())),
        "direct_ground_truth_red_team_event_candidates": len(direct_ground_malicious_ids),
        "exact_event_id_matches_in_malicious_archive": direct_match_count,
        "unmatched_direct_event_ids": len(direct_ground_malicious_ids) - direct_match_count,
        "duplicate_raw_matches": duplicate_raw_matches,
        "malformed_raw_rows": malformed_raw_rows,
        "upstream_numeric_confidence_available": False,
        "benign_complement_used_as_ground_truth": False,
        "event_samples_eligible_for_training": 0,
        "annotation_records_written": len(annotations),
        "annotation_status_counts": dict(collections.Counter(item["audit_status"] for item in annotations)),
        "annotation_output": "datasets/processed/optc_label_annotations.jsonl",
        "training_exclusion_reason": "The task archive has only a small direct event-level subset, and its event IDs did not match the allowlisted malicious event archive during exact join. Process-level/correlated/anomaly labels are not event truth; benign is described as a complement set; no upstream numeric confidence is supplied.",
        "archives": {
            "tasks/tasks.zip": {"bytes": tasks_zip.stat().st_size, "sha256": _sha256(tasks_zip), "member": "tasks.json", "uncompressed_bytes": tasks_member_bytes},
            "labels/malicious.zip": {"bytes": malicious_zip.stat().st_size, "sha256": _sha256(malicious_zip), "member": "malicious.json", "uncompressed_bytes": malicious_member_bytes},
        },
    }


def audit_public_label_sources(raw_root: Path, processed_root: Path, *, refresh: bool = False) -> dict[str, Any]:
    """Audit exact source archives and cache the expensive streamed event-ID join."""
    tasks_zip = raw_root / "optc_event_labels" / "tasks" / "tasks.zip"
    malicious_zip = raw_root / "optc_event_labels" / "labels" / "malicious.zip"
    cache_path = processed_root / "label_source_audit.json"
    missing = [str(path) for path in (tasks_zip, malicious_zip) if not path.is_file()]
    if missing:
        return {"status": "not_downloaded", "missing_files": missing, "event_samples_eligible_for_training": 0}
    manifest_path = raw_root / "download_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    source = next((item for item in manifest.get("sources", []) if item.get("source_id") == "optc_event_labels"), {})
    commit = str(source.get("commit") or OPTC_COMMIT)
    input_hashes = {str(path.relative_to(raw_root)): _sha256(path) for path in (tasks_zip, malicious_zip)}
    input_hashes["source_commit"] = commit
    annotations_path = processed_root / "optc_label_annotations.jsonl"
    if cache_path.is_file() and annotations_path.is_file() and not refresh:
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if cached.get("audit_version") == AUDIT_VERSION and cached.get("input_hashes") == input_hashes:
                return cached["audit"]
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            pass
    audit = _scan_optc_archives(tasks_zip, malicious_zip, processed_root, commit)
    processed_root.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps({"audit_version": AUDIT_VERSION, "input_hashes": input_hashes, "audit": audit}, indent=2, ensure_ascii=False), encoding="utf-8")
    return audit


def label_quality_gate(metrics: dict[str, Any], *, minimum_total: int = 5000) -> tuple[bool, list[str]]:
    """Conservative gate: evidence, lineage, class support and zero leakage are required."""
    reasons: list[str] = []
    accepted = metrics.get("verified_samples", metrics.get("verified_event_samples", 0))
    if accepted < minimum_total:
        reasons.append(f"verified distinct process/process-group/sample records < {minimum_total}")
    if metrics.get("ai_ground_truth_count", 0):
        reasons.append("AI/model-generated labels are present")
    if metrics.get("rejected_labels", 0):
        reasons.append("one or more sidecar labels failed validation or did not match a source record")
    if metrics.get("source_label_errors", 0):
        reasons.append("one or more published-label source records failed identity/schema checks")
    if metrics.get("parse_errors", 0):
        reasons.append("one or more selected dataset files failed parsing or normalization")
    if metrics.get("granularity_mismatch_count", metrics.get("non_event_training_labels", 0)):
        reasons.append("one or more labels do not match the actual SFT sample granularity")
    if metrics.get("low_quality_label_count", 0):
        reasons.append("one or more accepted labels lack a high-quality source/method assessment")
    if metrics.get("legitimate_admin_test_count") is not None and metrics.get("legitimate_admin_test_count", 0) < 30:
        reasons.append("test split has fewer than 30 independently grouped legitimate-administration samples")
    if any(metrics.get(key, 0) for key in ("group_overlap_count", "process_overlap_count", "fingerprint_overlap_count", "record_overlap_count")):
        reasons.append("one or more group/process/fingerprint/record leakage checks failed")
    for split in ("train", "validation", "test"):
        counts = metrics.get("split_class_counts", {}).get(split, {})
        if not counts:
            reasons.append(f"{split} split is empty")
        if metrics.get("split_group_counts", {}).get(split, 0) < 2:
            reasons.append(f"{split} split has fewer than 2 independent source/scenario groups")
    binary_minimums = {"train": 100, "validation": 10, "test": 30}
    for split, minimum in binary_minimums.items():
        counts = metrics.get("split_class_counts", {}).get(split, {})
        for label in ("BENIGN", "MALICIOUS"):
            if counts.get(label, 0) < minimum:
                reasons.append(f"{split} split has fewer than {minimum} evidence-backed {label} samples")
    return not reasons, reasons


def render_label_quality_report(summary: dict[str, Any], source_audit: dict[str, Any]) -> str:
    q = summary.get("label_quality", {})
    lines = [
        "# Dataset label quality report",
        "",
        f"Generated UTC: `{summary.get('created_utc', 'unknown')}`",
        "",
        "## Label policy",
        "",
        "Scenario/campaign labels are context only. They are never broadcast to events or processes. A process, paired-process, or sample label is accepted only for an input aggregated at the same granularity and only when the published source ties that label directly to that process/sample. Rule matches and ATT&CK mappings are indicators, not ground truth. Published sources may have null numeric confidence: source confidence remains null, while method quality is assessed separately. Human-reviewed MALICIOUS/BENIGN still require observed evidence and reviewer confidence >=0.80. AI/model-generated labels are never ground truth.",
        "",
        "## Audited public labeled sources",
        "",
        "| Source | Label granularity and method | License / provenance | Project treatment |",
        "|---|---|---|---|",
        "| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | Scenario/test-run context for selected Windows streams; no per-event verdict in selected files. | Repository reports MIT; commit and artifact hashes are in `datasets/raw/download_manifest.json`. | Telemetry candidates only; no labels inferred. |",
        "| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Scenario/catalogue and technique context; an EVTX can contain benign, malicious, and unrelated events. | Repository reports GPL-3.0; pinned commit/license copy recorded. | No labels inferred from folder, filename, catalogue, or session. |",
        "| [Splunk Attack Data](https://github.com/splunk/attack_data) | Atomic-test / detection-use case context; selected logs do not provide a complete event-level adjudication. | Repository reports Apache-2.0; selected Git LFS object hashes recorded. | Telemetry candidates only. |",
        "| [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data) | Technique taxonomy, not event labels. | MITRE ATT&CK license and commit recorded. | Validates technique IDs only. |",
        "| [OpTC research labels](https://github.com/AT03380/optc-labels) | Event and process labels; task labels include outcome/source/actor/timeline/granularity and analyst ground-truth references. | Code AGPL-3.0; repository states generated labels/reproduced data are public domain and supplements CC BY-SA 4.0; authors disclaim DARPA affiliation and correctness guarantees. | Downloaded and audited below. Only exact, direct, event-level ground-truth/red-team joins could qualify; process/correlated/anomaly labels and benign complement are not promoted to event ground truth. |",
        "| [WinLOLBIN-GT](https://zenodo.org/records/20533434) | Explicit per-row `0/1` labels and unique event IDs on Sysmon Event ID 1 process-creation records; sample CSVs are separated by benign/malicious testbed ground truth. | Zenodo record DOI 10.5281/zenodo.20533434, CC BY 4.0; only two 500-row unprocessed sample CSVs downloaded and checksum-verified; multi-GB/full feature files excluded. | Accepted at **process** granularity. Annotation/rationale/label fields are withheld from model input. Source publishes no numeric confidence; method assessment is high because row label, unique ID, sample class and documented testbed agree. |",
        "| [WASP process snapshots](https://data.mendeley.com/datasets/gj8vp49xm5/1) | 74,368 labeled snapshots in the published description (72,472 benign, 1,896 injection); paired clean/injection rows have explicit sample labels and shared pair/run/binary identities. Repeated snapshots are not independent attacks. | Mendeley Data DOI 10.17632/gj8vp49xm5.1, CC BY 4.0; checksum-verified 1 MB ZIP contains five CSV telemetry files and no executable/payloads. | Accepted at **sample snapshot** granularity: all 1,874 controlled clean and 1,896 injected rows, plus a deterministic seed-3407 sample of 1,230 benign baseline rows. Train/validation/test groups stay intact by pair, run and binary ID. |",
        "| [LLNL Wintap ACME / DMBD](https://gdo-wintap.llnl.gov/data/newdocs/DMBD/) | ACME provides manually annotated process graphs and separate scripted Sigma/MITRE/LOLbas joins (the publisher warns of false positives). DMBD labels **software samples** using consensus from about 80 AV engines; labels do not automatically label each process event. | LLNL's official data page describes Creative Commons 4.0 terms; the exact variant/artifact terms still need confirmation before redistribution. | Not downloaded: DMBD is about 39 million log rows / tens of GB, while the small sample adapter is not yet validated for safe selective download. Follow-up source for sample/process grouping and additional benign data. |",
        "| [AAU_MalData (IEEE Access 2024)](https://doi.org/10.1109/ACCESS.2024.3400167) | Sysmon logs are grouped by malware sample; `Pure` is a benign baseline and `Contagious` is malware-triggered activity. This is sample/context granularity, not a verdict for every event. | CC BY-NC-ND 4.0 stated by the paper. | Not downloaded or used for fine-tuning pending review of the NoDerivatives terms and event-level label limitations. |",
        "| [COMISET (Data in Brief, 2025)](https://doi.org/10.5281/zenodo.15375145) | Sysmon events carry rule-derived MITRE technique labels; separate real-work and malicious-test streams provide environment context, while rule matches can be false positive. | Paper/data article CC BY 4.0; published files are reported at 914 GB and 155 GB. | Not downloaded due size; technique-rule matches remain `SUSPICIOUS` candidates pending evidence review, not definitive event truth. |",
        "| [RulePilot dataset page](https://sites.google.com/view/rulepilot/dataset) | Claims event-log ground truth for 14 Atomic techniques. | Public page did not establish a clear data license or reproducible label protocol in the reviewed material. | Excluded pending licensing, provenance, and granularity verification. |",
        "",
        "## OpTC archive audit",
        "",
    ]
    if source_audit.get("status") != "audited":
        lines.append(f"Status: `{source_audit.get('status', 'unknown')}`. Missing files: `{json.dumps(source_audit.get('missing_files', []), ensure_ascii=False)}`.")
    else:
        lines += [
            f"Audited repository commit: [`{source_audit['commit'][:12]}`]({source_audit['repository']}/tree/{source_audit['commit']}). This review read the label/task JSON as inert data and did not execute archived content.",
            "",
            f"- Task annotation rows: **{source_audit['task_rows']:,}**; unique event IDs: **{source_audit['unique_event_ids']:,}**; duplicate ID rows: **{source_audit['duplicate_event_ids']:,}**; IDs with conflicting label sets: **{source_audit['conflicting_event_ids']:,}**.",
            f"- Missing-label task rows: **{source_audit['missing_label_rows']:,}**.",
            f"- Label outcomes: `{json.dumps(source_audit['outcome_counts'], sort_keys=True)}`; label sources: `{json.dumps(source_audit['source_counts'], sort_keys=True)}`; actors: `{json.dumps(source_audit['actor_counts'], sort_keys=True)}`; granularity: `{json.dumps(source_audit['granularity_counts'], sort_keys=True)}`.",
            "These are counts of upstream annotation tokens before project quality filtering, not accepted training-class counts.",
            f"- Exact `malicious + ground + red + event` task candidates: **{source_audit['direct_ground_truth_red_team_event_candidates']:,}**; exact event-ID matches in the allowlisted raw malicious archive: **{source_audit['exact_event_id_matches_in_malicious_archive']:,}**; unmatched: **{source_audit['unmatched_direct_event_ids']:,}**.",
            f"- Original label arrays, source, granularity, and null source-confidence are retained in `{source_audit.get('annotation_output', 'datasets/processed/optc_label_annotations.jsonl')}`; audit dispositions: `{json.dumps(source_audit.get('annotation_status_counts', {}), sort_keys=True)}`.",
            f"- Upstream numeric confidence: **not supplied**. Explicit `benign` outcome rows: **{source_audit['outcome_counts'].get('benign', 0):,}**, but the methodology defines benign as the complement of its malicious set, so they are not accepted as verified BENIGN ground truth here.",
            f"- OpTC samples admitted to this project's SFT splits: **{source_audit['event_samples_eligible_for_training']:,}**. Reason: {source_audit['training_exclusion_reason']}",
            "",
            f"Archive provenance: `labels/malicious.zip` {source_audit['archives']['labels/malicious.zip']['bytes']:,} bytes, SHA-256 `{source_audit['archives']['labels/malicious.zip']['sha256']}`; `tasks/tasks.zip` {source_audit['archives']['tasks/tasks.zip']['bytes']:,} bytes, SHA-256 `{source_audit['archives']['tasks/tasks.zip']['sha256']}`.",
        ]
    lines += [
        "",
        "## Current project dataset counts",
        "",
        "| Measure | Count |",
        "|---|---:|",
        f"| Normalized unlabeled event candidates plus accepted published samples | {summary.get('unique_records', 0):,} |",
        f"| Accepted SFT samples at matching event/process/sample granularity | {q.get('verified_samples', q.get('verified_event_samples', 0)):,} |",
        f"| Unlabeled / UNKNOWN candidates (not ground truth) | {q.get('unlabeled_candidates', summary.get('unlabeled_candidates', 0)):,} |",
        f"| Rejected sidecar labels | {q.get('rejected_labels', 0):,} |",
        f"| Published-source identity/schema errors | {q.get('source_label_errors', 0):,} |",
        f"| Conflicting sample fingerprints excluded | {summary.get('published_source_audit', {}).get('conflicting_label_fingerprints_excluded', 0):,} |",
        f"| Duplicate telemetry rows removed | {summary.get('duplicates', 0):,} |",
        f"| Parse/normalization failures | {summary.get('parse_errors', 0):,} |",
        f"| AI/model-origin ground-truth labels used | {q.get('ai_ground_truth_count', 0):,} |",
        "",
        f"Accepted class counts: `{json.dumps(q.get('class_counts', {}), sort_keys=True)}`.",
        f"Accepted label provenance counts: `{json.dumps(q.get('label_source_counts', {}), sort_keys=True)}`.",
        f"Accepted label granularity counts: `{json.dumps(q.get('granularity_counts', {}), sort_keys=True)}`.",
        f"Accepted by source and class: `{json.dumps(q.get('source_class_counts', {}), sort_keys=True)}`.",
        f"Accepted by source and sample granularity: `{json.dumps(q.get('source_granularity_counts', {}), sort_keys=True)}`.",
        f"Legitimate-admin process samples: **{q.get('legitimate_admin_samples', 0):,}** total; split counts `{json.dumps(q.get('split_legitimate_admin_counts', {}), sort_keys=True)}`.",
        f"Confidence provenance: source numeric confidence **{q.get('source_confidence_count', 0):,}**; null confidence retained from sources **{q.get('confidence_unknown_count', 0):,}**; human-assessed numeric confidence **{q.get('human_assessed_confidence_count', 0):,}**; method-quality ratings `{json.dumps(q.get('method_quality_counts', {}), sort_keys=True)}`.",
        f"Published dataset selection: `{json.dumps(summary.get('published_source_audit', {}), sort_keys=True)}`.",
        f"Windows-agent compatibility: `{json.dumps(summary.get('source_compatibility', {}), sort_keys=True)}`.",
        "",
        "### Leakage checks",
        "",
        f"Group/scenario overlap: **{summary.get('group_overlap_count', 0)}**; process overlap: **{summary.get('process_overlap_count', 0)}**; fingerprint overlap: **{summary.get('fingerprint_overlap_count', 0)}**; record-ID overlap: **{summary.get('record_overlap_count', 0)}**.",
        f"Split class counts: `{json.dumps(summary.get('split_class_counts', {}), sort_keys=True)}`.",
        "",
        "## Fine-tuning gate",
        "",
        f"**Passed: {str(bool(summary.get('training_quality_gate_passed', False))).upper()}**",
        "",
    ]
    for reason in summary.get("training_quality_gate_reasons", []):
        lines.append(f"- {reason}")
    if not summary.get("training_quality_gate_reasons"):
        lines.append("All configured quality thresholds passed.")
    lines += [
        "",
        "The gate requires at least 5,000 distinct, evidence-backed records whose label granularity matches the model input (event, process, process group, or sample); at least 100 MALICIOUS and 100 BENIGN samples in train, 10 per class in validation, and 30 per class in test; at least 30 independently grouped legitimate-administration samples in test; at least two independent source/scenario groups per split; all splits nonempty; high source/method quality; zero parse/source-label errors; no AI-generated ground truth, rejected labels, granularity mismatch, or group/process/fingerprint/record overlap. Published null confidence remains null and is not converted into a synthetic score. The notebook checks this gate before loading Qwen.",
        "",
        "## Manual sidecar provenance contract",
        "",
        "Each SFT label preserves the original label, label source, URL/version, granularity, origin, method, evidence, confidence basis, source confidence, and method-quality assessment. A published numeric confidence is preserved as-is; if the source supplies none, it remains null. Published labels qualify only when the row/process/sample label is directly aligned with the input's granularity, has clear source documentation and identity/group joins, and excludes AI-generated ground truth. Human sidecar MALICIOUS/BENIGN still require observed evidence and numeric reviewer confidence >=0.80. Scenario-level labels are never broadcast to lower-level records.",
        "",
        "No annotation generated by an AI/model is allowed as ground truth. Public rule matches, scenario names, MITRE tags, and absence from a malicious-only archive do not satisfy the label contract.",
        "",
    ]
    return "\n".join(lines)
