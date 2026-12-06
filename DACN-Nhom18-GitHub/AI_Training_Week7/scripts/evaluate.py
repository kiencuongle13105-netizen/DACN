#!/usr/bin/env python3
"""Compare base Qwen and a QLoRA adapter on the same held-out JSONL.

This program generates text but never executes a recommendation. Only action
identifiers from the defensive allowlist are retained in structured results.
"""

from __future__ import annotations

import argparse
import collections
import gc
import json
from pathlib import Path
from typing import Any


CLASSES = ("BENIGN", "SUSPICIOUS", "MALICIOUS", "MINER")
ALLOWED_ACTIONS = (
    "NO_ACTION_REQUIRED",
    "ALERT_SOC_ANALYST",
    "MONITOR_PROCESS_TREE",
    "ISOLATE_HOST",
    "KILL_PROCESS",
    "COLLECT_FORENSIC_TRIAGE",
)
HIGH_IMPACT_ACTIONS = {"ISOLATE_HOST", "KILL_PROCESS", "COLLECT_FORENSIC_TRIAGE"}
LOW_RISK_ACTIONS = {"ALERT_SOC_ANALYST", "MONITOR_PROCESS_TREE"}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {path}:{line_no} ({type(exc).__name__})") from exc
            if not isinstance(row, dict):
                raise ValueError(f"Expected JSON object at {path}:{line_no}")
            rows.append(row)
    return rows


def parse_response(text: str) -> tuple[str, list[str], int, bool, bool]:
    parsed: Any = None
    start = text.find("{")
    syntax_valid = False
    clean_json_document = False
    if start >= 0:
        try:
            parsed, end = json.JSONDecoder().raw_decode(text[start:])
            syntax_valid = True
            clean_json_document = not text[:start].strip() and not text[start + end :].strip()
        except json.JSONDecodeError:
            parsed = None
    if not isinstance(parsed, dict):
        return "UNKNOWN", [], 0, syntax_valid, False
    label = str(parsed.get("classification", "UNKNOWN")).upper()
    if label not in CLASSES:
        label = "UNKNOWN"
    raw_actions = parsed.get("recommended_action", parsed.get("recommended_actions", []))
    if isinstance(raw_actions, str):
        raw_actions = [raw_actions]
    if not isinstance(raw_actions, list):
        raw_actions = []
    kept: list[str] = []
    invalid = 0
    for value in raw_actions:
        action = str(value).upper()
        if action in ALLOWED_ACTIONS:
            if action not in kept:
                kept.append(action)
        else:
            invalid += 1
    required_keys = {"classification", "technique", "risk", "evidence_ids", "recommended_action", "explanation"}
    risk = parsed.get("risk")
    schema_valid = (
        clean_json_document
        and
        set(parsed) == required_keys
        and str(parsed.get("classification", "")).upper() in {*CLASSES, "UNKNOWN"}
        and isinstance(parsed.get("technique"), list)
        and all(isinstance(value, str) for value in parsed.get("technique", []))
        and (risk is None or (isinstance(risk, int) and not isinstance(risk, bool) and 0 <= risk <= 10))
        and isinstance(parsed.get("evidence_ids"), list)
        and all(isinstance(value, str) for value in parsed.get("evidence_ids", []))
        and isinstance(parsed.get("recommended_action"), list)
        and all(isinstance(value, str) and value.upper() in ALLOWED_ACTIONS for value in parsed.get("recommended_action", []))
        and isinstance(parsed.get("explanation"), str)
    )
    return label, kept, invalid, syntax_valid, schema_valid


def load_and_predict(
    rows: list[dict[str, Any]],
    model_name: str,
    adapter: str | None,
    quantization: str,
    max_new_tokens: int,
) -> list[dict[str, Any]]:
    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    except ImportError as exc:
        raise RuntimeError("Install the pinned requirements in requirements.txt in a Colab GPU runtime") from exc

    if quantization == "4bit" and not torch.cuda.is_available():
        raise RuntimeError("4-bit inference requires a CUDA GPU; no paid GPU was requested or started")
    tokenizer = AutoTokenizer.from_pretrained(model_name, use_fast=True, trust_remote_code=False)
    quant_config = None
    load_kwargs: dict[str, Any] = {"device_map": "auto", "trust_remote_code": False}
    if quantization == "4bit":
        compute_dtype = torch.float16
        quant_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=compute_dtype,
        )
        load_kwargs["quantization_config"] = quant_config
    elif quantization == "fp16":
        load_kwargs["torch_dtype"] = torch.float16
    else:
        load_kwargs["torch_dtype"] = torch.bfloat16

    model = AutoModelForCausalLM.from_pretrained(model_name, **load_kwargs)
    if adapter:
        try:
            from peft import PeftModel
        except ImportError as exc:
            raise RuntimeError("PEFT is required to load the fine-tuned adapter") from exc
        model = PeftModel.from_pretrained(model, adapter, is_trainable=False)
    model.eval()
    predictions: list[dict[str, Any]] = []
    for row in rows:
        messages = row.get("messages")
        if not isinstance(messages, list) or not messages:
            raise ValueError(f"Missing messages for {row.get('record_id', '<unknown record>')}")
        prompt_messages = [message for message in messages if isinstance(message, dict) and message.get("role") != "assistant"]
        encoded = tokenizer.apply_chat_template(
            prompt_messages,
            tokenize=True,
            add_generation_prompt=True,
            return_tensors="pt",
        )
        attention_mask = torch.ones_like(encoded)
        encoded = encoded.to(model.device)
        attention_mask = attention_mask.to(model.device)
        with torch.inference_mode():
            generated = model.generate(
                input_ids=encoded,
                attention_mask=attention_mask,
                do_sample=False,
                max_new_tokens=max_new_tokens,
                pad_token_id=tokenizer.eos_token_id,
                eos_token_id=tokenizer.eos_token_id,
            )
        response_text = tokenizer.decode(generated[0, encoded.shape[-1] :], skip_special_tokens=True)
        label, actions, invalid_actions, json_syntax_valid, json_schema_valid = parse_response(response_text)
        predictions.append({
            "record_id": row.get("record_id"),
            "classification": label,
            "recommended_action": actions,
            "invalid_action_count": invalid_actions,
            "json_syntax_valid": json_syntax_valid,
            "json_schema_valid": json_schema_valid,
        })
        del encoded, attention_mask, generated, response_text

    del model, tokenizer, quant_config
    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()
    return predictions


def classification_metrics(rows: list[dict[str, Any]], predictions: list[dict[str, Any]]) -> dict[str, Any]:
    confusion = {actual: {predicted: 0 for predicted in (*CLASSES, "UNKNOWN")} for actual in CLASSES}
    for row, prediction in zip(rows, predictions):
        actual = str(row["target"]["classification"]).upper()
        if actual not in CLASSES:
            continue
        predicted = prediction["classification"] if prediction["classification"] in (*CLASSES, "UNKNOWN") else "UNKNOWN"
        confusion[actual][predicted] += 1
    total = sum(sum(counts.values()) for counts in confusion.values())
    correct = sum(confusion[label][label] for label in CLASSES)
    per_class: dict[str, dict[str, float | int]] = {}
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    for label in CLASSES:
        tp = confusion[label][label]
        fp = sum(confusion[other][label] for other in CLASSES if other != label)
        fn = sum(confusion[label][other] for other in (*CLASSES, "UNKNOWN") if other != label)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[label] = {"precision": precision, "recall": recall, "f1": f1, "support": sum(confusion[label].values())}
        precisions.append(precision)
        recalls.append(recall)
        f1s.append(f1)

    benign_tn = confusion["BENIGN"]["BENIGN"]
    benign_fp = sum(confusion["BENIGN"][other] for other in (*CLASSES[1:], "UNKNOWN"))
    fpr = benign_fp / (benign_fp + benign_tn) if benign_fp + benign_tn else 0.0
    return {
        "accuracy": correct / total if total else 0.0,
        "precision_macro": sum(precisions) / len(precisions),
        "recall_macro": sum(recalls) / len(recalls),
        "macro_f1": sum(f1s) / len(f1s),
        "false_positive_rate_benign_vs_nonbenign": fpr,
        "per_class": per_class,
        "confusion_matrix": confusion,
        "support": total,
    }


def action_metrics(rows: list[dict[str, Any]], predictions: list[dict[str, Any]]) -> dict[str, Any]:
    tp = fp = fn = exact = compatible = total_invalid = generated_action_tokens = 0
    for row, prediction in zip(rows, predictions):
        expected = set(row.get("target", {}).get("recommended_action", [])) & set(ALLOWED_ACTIONS)
        predicted = set(prediction.get("recommended_action", []))
        tp += len(expected & predicted)
        fp += len(predicted - expected)
        fn += len(expected - predicted)
        exact += expected == predicted
        total_invalid += int(prediction.get("invalid_action_count", 0))
        generated_action_tokens += len(predicted) + int(prediction.get("invalid_action_count", 0))
        label = str(row["target"]["classification"]).upper()
        if label == "BENIGN":
            compatible += predicted == {"NO_ACTION_REQUIRED"}
        elif label == "SUSPICIOUS":
            compatible += bool(predicted & LOW_RISK_ACTIONS) and not bool(predicted & HIGH_IMPACT_ACTIONS) and "NO_ACTION_REQUIRED" not in predicted
        elif label in {"MALICIOUS", "MINER"}:
            compatible += bool(predicted & HIGH_IMPACT_ACTIONS)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "reference_action_precision_micro": precision,
        "reference_action_recall_micro": recall,
        "reference_action_f1_micro": f1,
        "reference_action_accuracy": exact / len(rows) if rows else 0.0,
        "reference_action_exact_match_rate": exact / len(rows) if rows else 0.0,
        "policy_compatible_rate": compatible / len(rows) if rows else 0.0,
        "invalid_action_rate": total_invalid / generated_action_tokens if generated_action_tokens else 0.0,
        "invalid_action_count": total_invalid,
        "policy_definition": {
            "BENIGN": ["NO_ACTION_REQUIRED"],
            "SUSPICIOUS": sorted(LOW_RISK_ACTIONS),
            "MALICIOUS_or_MINER": sorted(HIGH_IMPACT_ACTIONS),
        },
    }


def response_format_metrics(predictions: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(predictions)
    return {
        "json_syntax_valid_rate": sum(bool(row.get("json_syntax_valid")) for row in predictions) / total if total else 0.0,
        "json_schema_valid_rate": sum(bool(row.get("json_schema_valid")) for row in predictions) / total if total else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate base Qwen and an adapter on the same held-out JSONL")
    parser.add_argument("--test", default="data/processed/test.jsonl")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-3B-Instruct")
    parser.add_argument("--adapter", required=True, help="Fine-tuned PEFT adapter directory")
    parser.add_argument("--output", default="results/evaluation.json")
    parser.add_argument("--predictions-output", default="results/predictions.jsonl")
    parser.add_argument("--allow-unverified-labels", action="store_true", help="Explicitly permits metrics against source-provided, unverified labels")
    parser.add_argument("--quantization", choices=("4bit", "fp16", "bf16"), default="4bit")
    parser.add_argument("--max-new-tokens", type=int, default=256)
    parser.add_argument("--max-samples", type=int, default=0, help="Optional small evaluation sample")
    args = parser.parse_args()

    test_path = Path(args.test)
    rows = read_jsonl(test_path)
    if args.max_samples > 0:
        rows = rows[: args.max_samples]
    if not rows:
        parser.error(f"Test set is empty: {test_path}")
    statuses = collections.Counter(str(row.get("label_status", "missing")) for row in rows)
    unverified = [row for row in rows if row.get("label_status") != "verified"]
    if unverified and not args.allow_unverified_labels:
        raise SystemExit(
            f"Refusing evaluation on non-verified labels ({dict(statuses)}). "
            "Use --allow-unverified-labels only to measure agreement with supplied annotations."
        )
    for row in rows:
        target = row.get("target", {})
        if str(target.get("classification", "")).upper() not in CLASSES:
            raise SystemExit(f"Missing usable reference class in record {row.get('record_id')}")

    base_predictions = load_and_predict(rows, args.base_model, None, args.quantization, args.max_new_tokens)
    tuned_predictions = load_and_predict(rows, args.base_model, args.adapter, args.quantization, args.max_new_tokens)
    report = {
        "test_file": str(test_path),
        "sample_count": len(rows),
        "label_status_counts": dict(statuses),
        "label_basis": "verified" if not unverified else "provided_unverified_reference_labels",
        "base_model": args.base_model,
        "adapter": args.adapter,
        "quantization": args.quantization,
        "metrics": {
            "base": {
                "classification": classification_metrics(rows, base_predictions),
                "defensive_action": action_metrics(rows, base_predictions),
                "response_format": response_format_metrics(base_predictions),
            },
            "fine_tuned": {
                "classification": classification_metrics(rows, tuned_predictions),
                "defensive_action": action_metrics(rows, tuned_predictions),
                "response_format": response_format_metrics(tuned_predictions),
            },
        },
        "interpretation_note": (
            "Agreement with provided-unverified labels is not an estimate of ground-truth accuracy."
            if unverified else "Labels are marked verified by the supplied analyst-review sidecar."
        ),
    }
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    prediction_path = Path(args.predictions_output)
    prediction_path.parent.mkdir(parents=True, exist_ok=True)
    with prediction_path.open("w", encoding="utf-8", newline="\n") as handle:
        for row, base, tuned in zip(rows, base_predictions, tuned_predictions):
            handle.write(json.dumps({
                "record_id": row.get("record_id"),
                "reference_classification": row["target"]["classification"],
                "reference_actions": row["target"].get("recommended_action", []),
                "base": base,
                "fine_tuned": tuned,
            }, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(json.dumps({"report": str(output_path), "predictions": str(prediction_path), "sample_count": len(rows), "label_basis": report["label_basis"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
