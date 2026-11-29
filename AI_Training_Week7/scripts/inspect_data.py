#!/usr/bin/env python3
"""Read-only JSON/JSONL inventory and data quality audit.

This script parses files as data only. It never evaluates fields such as
CommandLine, ScriptBlockText, Payload, or Message.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


LABEL_KEYS = {
    "label",
    "labels",
    "class",
    "classification",
    "groundtruth",
    "ground_truth",
    "targetlabel",
    "target_label",
    "malwarelabel",
    "malware_label",
    "verdict",
}
SAFE_CATEGORICAL_KEYS = {"role", "eventid", "eventtype", "channel", "tags"}


def json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def decode_bytes(raw: bytes) -> tuple[str, str]:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16"), "UTF-16 with BOM"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "UTF-8 with BOM"
    candidates = (("UTF-8", "utf-8"), ("CP1252 fallback", "cp1252"))
    for name, codec in candidates:
        try:
            return raw.decode(codec), name
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1"), "Latin-1 fallback"


@dataclass
class ParsedFile:
    path: Path
    size_bytes: int
    encoding: str
    format: str
    root: Any
    records: list[Any]
    parse_errors: list[tuple[int, str]] = field(default_factory=list)
    schema_types: dict[str, collections.Counter[str]] = field(
        default_factory=lambda: collections.defaultdict(collections.Counter)
    )
    schema_presence: dict[str, collections.Counter[str]] = field(
        default_factory=lambda: collections.defaultdict(collections.Counter)
    )
    labels: dict[str, collections.Counter[str]] = field(
        default_factory=lambda: collections.defaultdict(collections.Counter)
    )
    categories: dict[str, collections.Counter[str]] = field(
        default_factory=lambda: collections.defaultdict(collections.Counter)
    )
    record_duplicate_excess: int = 0
    record_hashes: collections.Counter[str] = field(default_factory=collections.Counter)
    user_message_hashes: collections.Counter[str] = field(default_factory=collections.Counter)
    normalized_user_message_hashes: collections.Counter[str] = field(default_factory=collections.Counter)


def parse_file(path: Path) -> ParsedFile:
    raw = path.read_bytes()
    text, encoding = decode_bytes(raw)
    errors: list[tuple[int, str]] = []
    try:
        root = json.loads(text)
        fmt = "JSON"
    except (json.JSONDecodeError, UnicodeError):
        rows: list[Any] = []
        nonblank = [(number, line) for number, line in enumerate(text.splitlines(), 1) if line.strip()]
        for number, line in nonblank:
            try:
                rows.append(json.loads(line))
            except (json.JSONDecodeError, UnicodeError) as exc:
                errors.append((number, type(exc).__name__))
        if nonblank and not errors:
            root = rows
            fmt = "JSONL"
        else:
            root = rows
            fmt = "Invalid JSON/JSONL" if errors else "Empty JSON/JSONL"

    if isinstance(root, list):
        records = root
    elif isinstance(root, dict) and isinstance(root.get("records"), list):
        records = root["records"]
    else:
        records = [root] if root is not None else []

    result = ParsedFile(path, len(raw), encoding, fmt, root, records, errors)
    for value in (root,):
        _walk_schema(value, "$", result)
        _walk_labels(value, "$", result)

    hashes = collections.Counter(_canonical_hash(record) for record in records)
    result.record_hashes = hashes
    result.record_duplicate_excess = sum(count - 1 for count in hashes.values() if count > 1)
    for record in records:
        if not isinstance(record, dict):
            continue
        messages = record.get("messages")
        if not isinstance(messages, list):
            continue
        for message in messages:
            if isinstance(message, dict) and message.get("role") == "user":
                content = message.get("content")
                if isinstance(content, str):
                    result.user_message_hashes[_sha256(content.encode("utf-8"))] += 1
                    normalized = re.sub(r"\s+", " ", content).strip().casefold()
                    result.normalized_user_message_hashes[_sha256(normalized.encode("utf-8"))] += 1
    return result


def _canonical_hash(value: Any) -> str:
    try:
        encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError):
        encoded = repr(value).encode("utf-8", errors="replace")
    return _sha256(encoded)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _walk_schema(value: Any, path: str, result: ParsedFile) -> None:
    kind = json_type(value)
    result.schema_types[path][kind] += 1
    if isinstance(value, dict):
        is_assistant_message = value.get("role") == "assistant"
        for key, child in value.items():
            child_path = f"{path}.{key}"
            result.schema_presence[child_path]["present"] += 1
            key_norm = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if key_norm in SAFE_CATEGORICAL_KEYS:
                values = child if key_norm == "tags" and isinstance(child, list) else [child]
                for category in values:
                    if not isinstance(category, (dict, list)):
                        label = str(category).replace("\r", " ").replace("\n", " ")
                        result.categories[str(key)][label[:100]] += 1
            _walk_schema(child, child_path, result)
            if key == "content" and isinstance(child, str):
                # EDR-AI targets are JSON serialized inside assistant content.
                # Parse them as inert strings so their schema and labels are counted.
                try:
                    embedded = json.loads(child)
                except (json.JSONDecodeError, TypeError):
                    continue
                if is_assistant_message:
                    _walk_schema(embedded, f"{child_path}.<parsed-json>", result)
    elif isinstance(value, list):
        for child in value:
            _walk_schema(child, f"{path}[]", result)


def _walk_labels(value: Any, path: str, result: ParsedFile) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            key_norm = re.sub(r"[^a-z0-9_]", "", str(key).lower())
            child_path = f"{path}.{key}"
            if key_norm in LABEL_KEYS:
                label_values = child if isinstance(child, list) else [child]
                for label_value in label_values:
                    if not isinstance(label_value, (dict, list)):
                        # Labels are deliberately summarized; arbitrary event text is never printed.
                        result.labels[child_path][str(label_value)] += 1
            if key == "content" and isinstance(child, str):
                if value.get("role") != "assistant":
                    continue
                try:
                    embedded = json.loads(child)
                except (json.JSONDecodeError, TypeError):
                    embedded = None
                if embedded is not None:
                    _walk_labels(embedded, f"{child_path}.<parsed-json>", result)
            else:
                _walk_labels(child, child_path, result)
    elif isinstance(value, list):
        for child in value:
            _walk_labels(child, f"{path}[]", result)


def _file_details(item: ParsedFile) -> str:
    root_kind = json_type(item.root)
    root_keys = ", ".join(f"`{key}` ({json_type(value)})" for key, value in item.root.items()) if isinstance(item.root, dict) else "—"
    parse_errors = len(item.parse_errors)
    unique_hashes = len(item.record_hashes)
    duplicate_prompts = sum(count - 1 for count in item.user_message_hashes.values() if count > 1)
    normalized_duplicate_prompts = sum(count - 1 for count in item.normalized_user_message_hashes.values() if count > 1)
    return (
        f"- Format: **{item.format}**; encoding: **{item.encoding}**; top-level: **{root_kind}**.\n"
        f"- Records: **{len(item.records):,}**; malformed lines: **{parse_errors}**; "
        f"exact duplicate records within file: **{item.record_duplicate_excess}**; "
        f"unique record hashes: **{unique_hashes:,}**; exact duplicate user prompts: **{duplicate_prompts}**; "
        f"whitespace/case-normalized duplicate prompts: **{normalized_duplicate_prompts}**.\n"
        f"- Root keys: {root_keys}.\n"
    )


def render_report(files: list[ParsedFile], input_paths: list[Path]) -> str:
    lines = [
        "# Data audit",
        "",
        "This report is generated by `scripts/inspect_data.py`. Files are parsed as JSON data only. "
        "Values in fields such as `CommandLine`, `ScriptBlockText`, and `Payload` are never executed or reproduced here.",
        "",
        "## Inventory",
        "",
        "| File | Size (bytes) | Encoding | Format | Records | Parse errors | Exact duplicate records |",
        "|---|---:|---|---|---:|---:|---:|",
    ]
    for item in files:
        lines.append(
            f"| `{item.path.name}` | {item.size_bytes:,} | {item.encoding} | {item.format} | "
            f"{len(item.records):,} | {len(item.parse_errors)} | {item.record_duplicate_excess} |"
        )
    lines.extend(["", "## Structure and schema", ""])
    for item in files:
        lines.extend([f"### `{item.path.name}`", "", _file_details(item), ""])
        lines.extend([
            "| JSON path | Observed types | Field occurrences |",
            "|---|---|---:|",
        ])
        for path, type_counts in sorted(item.schema_types.items()):
            occurrences = sum(type_counts.values())
            # Keep the full key/type inventory while avoiding any row values.
            lines.append(f"| `{path}` | {', '.join(f'{kind}: {count:,}' for kind, count in sorted(type_counts.items()))} | {occurrences:,} |")
        if item.parse_errors:
            first_errors = ", ".join(f"line {line} ({kind})" for line, kind in item.parse_errors[:20])
            lines.extend(["", f"Parse error locations (first 20): {first_errors}."])
        lines.extend(["", "#### Safe categorical summaries", ""])
        if item.categories:
            lines.extend(["| Field | Values and counts |", "|---|---|"])
            for key, counts in sorted(item.categories.items()):
                top = ", ".join(f"`{value}`: {count:,}" for value, count in counts.most_common(40))
                if len(counts) > 40:
                    top += f"; … {len(counts) - 40} more values"
                lines.append(f"| `{key}` | {top} |")
        else:
            lines.append("No safe categorical fields were found.")
        lines.extend(["", "#### Explicit label-like fields", ""])
        if not item.labels:
            lines.append("No explicit class/label field was found in parsed JSON objects or assistant JSON targets.")
        else:
            lines.extend(["| JSON path | Values and counts |", "|---|---|"])
            for path, counts in sorted(item.labels.items()):
                summarized = ", ".join(f"`{label}`: {count:,}" for label, count in sorted(counts.items()))
                lines.append(f"| `{path}` | {summarized} |")
        lines.append("")

    by_name = {item.path.name.lower(): item for item in files}
    train = by_name.get("train.json")
    test = by_name.get("test.json")
    lines.extend(["## Train/test overlap", ""])
    if train and test:
        record_overlap = len(set(train.record_hashes) & set(test.record_hashes))
        prompt_overlap = len(set(train.user_message_hashes) & set(test.user_message_hashes))
        normalized_prompt_overlap = len(set(train.normalized_user_message_hashes) & set(test.normalized_user_message_hashes))
        lines.extend([
            f"- Exact record-hash overlap: **{record_overlap}**.",
            f"- Exact user-prompt-hash overlap: **{prompt_overlap}**.",
            f"- Whitespace/case-normalized user-prompt overlap: **{normalized_prompt_overlap}**.",
        ])
    else:
        lines.append("Both `train.json` and `test.json` were not present in the inspected inputs.")
    file_hash_owners: dict[str, set[str]] = collections.defaultdict(set)
    for item in files:
        for record_hash in item.record_hashes:
            file_hash_owners[record_hash].add(item.path.name)
    cross_file_record_hashes = sum(len(owners) > 1 for owners in file_hash_owners.values())
    lines.append(f"- Exact record hashes present in more than one inspected file: **{cross_file_record_hashes}**.")

    lines.extend(["", "## Label and provenance assessment", ""])
    lines.extend([
        "- The EDR-AI files contain assistant JSON with an explicit `classification` field. The observed classes and counts are listed above.",
        "- Per-record provenance does not identify a human reviewer or an external ground-truth source. Preserve those annotations as **provided, unverified** until validated; do not treat them as confirmed ground truth by default.",
        "- The Empire JSONL files contain Windows event telemetry. Their `tags` value is dataset provenance (`mordorDataset`), not a malware verdict. A scenario name or attack-themed filename does not establish that every event is malicious.",
        "- No per-record session/scenario/group identifier is present in the EDR-AI record envelope. The manifests report a related-sample ratio, so a random validation split can still contain related examples. The preprocessing script reports this limitation and keeps the source test file intact.",
        "- No samples are assigned new labels by this audit. Events without an existing or analyst-verified label remain unverified and are written separately by preprocessing.",
        "",
        "## Limitations",
        "",
        "This audit checks parseability, schemas, explicit label fields, and exact duplicates. It does not establish semantic correctness of labels, detect all near-duplicates, or prove that two synthetically related records are independent.",
        "",
    ])
    return "\n".join(lines)


def collect_inputs(paths: Iterable[str]) -> list[Path]:
    found: list[Path] = []
    for value in paths:
        path = Path(value)
        if path.is_dir():
            found.extend(candidate for candidate in path.rglob("*") if candidate.is_file() and candidate.suffix.lower() == ".json")
        elif path.is_file() and path.suffix.lower() == ".json":
            found.append(path)
    return sorted(set(path.resolve() for path in found))


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only JSON/JSONL inventory and audit")
    parser.add_argument("inputs", nargs="*", default=["data/raw/edr-ai", "data/raw/otrf"], help="JSON files or directories")
    parser.add_argument("--output", default="reports/data_audit.md", help="Markdown report path")
    args = parser.parse_args()
    paths = collect_inputs(args.inputs)
    if not paths:
        parser.error("No .json inputs found; pass source files or directories explicitly.")
    files = [parse_file(path) for path in paths]
    report_path = Path(args.output)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(render_report(files, paths), encoding="utf-8")
    total_records = sum(len(item.records) for item in files)
    print(f"Audited {len(files)} files and {total_records:,} records. Report: {report_path}")
    for item in files:
        print(
            f"{item.path.name}: {item.format}, {item.encoding}, {len(item.records):,} records, "
            f"{len(item.parse_errors)} parse errors, {item.record_duplicate_excess} exact duplicates"
        )
    return 0 if all(not item.parse_errors for item in files) else 2


if __name__ == "__main__":
    raise SystemExit(main())
