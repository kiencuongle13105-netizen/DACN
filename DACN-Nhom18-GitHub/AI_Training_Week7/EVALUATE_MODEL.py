#!/usr/bin/env python3
"""Compare the original Qwen model and a LoRA adapter on identical verified test rows."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "scripts"))
from dacn_contract import CLASSIFICATIONS, RECOMMENDED_ACTIONS, SEVERITIES, SYSTEM_PROMPT  # noqa: E402


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8-sig") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            label = row.get("label") or {}
            if label.get("label_status") != "verified":
                raise ValueError(f"Test row {line_number} is not analyst-verified; evaluation refuses unverified labels.")
            messages = row.get("messages") or []
            if len(messages) < 3 or messages[1].get("role") != "user":
                raise ValueError(f"Test row {line_number} does not follow the DACN messages schema.")
            if label.get("classification") not in CLASSIFICATIONS:
                raise ValueError(f"Test row {line_number} has an invalid class label.")
            rows.append(row)
    if not rows:
        raise ValueError(f"No verified test rows found in {path}")
    return rows


def extract_json(text: str) -> tuple[dict[str, Any] | None, bool, bool]:
    decoder = json.JSONDecoder()
    parsed: dict[str, Any] | None = None
    syntax_valid = False
    for index, character in enumerate(text):
        if character != "{":
            continue
        try:
            value, _ = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            parsed = value
            syntax_valid = True
            break
    required = {"classification", "severity", "confidence", "evidence", "reason", "mitre_attack", "recommended_action"}
    schema_valid = bool(
        parsed
        and set(parsed) >= required
        and parsed.get("classification") in CLASSIFICATIONS
        and parsed.get("severity") in SEVERITIES
        and (parsed.get("confidence") is None or (
            isinstance(parsed.get("confidence"), (int, float))
            and not isinstance(parsed.get("confidence"), bool)
            and 0 <= parsed.get("confidence", -1) <= 1
        ))
        and isinstance(parsed.get("evidence"), list)
        and isinstance(parsed.get("reason"), str)
        and isinstance(parsed.get("mitre_attack"), list)
        and isinstance(parsed.get("recommended_action"), list)
        and all(action in RECOMMENDED_ACTIONS for action in parsed.get("recommended_action", []))
    )
    return parsed, syntax_valid, schema_valid


def compute_metrics(rows: list[dict[str, Any]], predictions: list[dict[str, Any]], latencies: list[float], memory: dict[str, Any]) -> dict[str, Any]:
    labels = [str(row["label"]["classification"]) for row in rows]
    predicted = [str(item.get("parsed", {}).get("classification", "UNKNOWN")) for item in predictions]
    classes = ["BENIGN", "MALICIOUS", "SUSPICIOUS", "UNKNOWN"]
    matrix = {actual: {guess: 0 for guess in classes} for actual in classes}
    for actual, guess in zip(labels, predicted):
        matrix[actual][guess if guess in classes else "UNKNOWN"] += 1
    correct = sum(matrix[label][label] for label in classes)
    accuracy = correct / len(labels)
    per_class: dict[str, dict[str, float | int]] = {}
    for label in classes:
        tp = matrix[label][label]
        fp = sum(matrix[actual][label] for actual in classes if actual != label)
        fn = sum(matrix[label][guess] for guess in classes if guess != label)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[label] = {"precision": precision, "recall": recall, "f1": f1, "support": sum(matrix[label].values())}
    macro_precision = statistics.mean(item["precision"] for item in per_class.values())
    macro_recall = statistics.mean(item["recall"] for item in per_class.values())
    macro_f1 = statistics.mean(item["f1"] for item in per_class.values())
    # Strict binary rates use reviewed BENIGN/MALICIOUS truth rows. A non-BENIGN
    # prediction on BENIGN is a false positive; a non-MALICIOUS prediction on
    # MALICIOUS is a false negative. True SUSPICIOUS/UNKNOWN rows stay out of this binary subset.
    binary_rows = [(actual, guess) for actual, guess in zip(labels, predicted) if actual in {"BENIGN", "MALICIOUS"}]
    tp = sum(actual == "MALICIOUS" and guess == "MALICIOUS" for actual, guess in binary_rows)
    fp = sum(actual == "BENIGN" and guess != "BENIGN" for actual, guess in binary_rows)
    tn = sum(actual == "BENIGN" and guess == "BENIGN" for actual, guess in binary_rows)
    fn = sum(actual == "MALICIOUS" and guess != "MALICIOUS" for actual, guess in binary_rows)
    syntactic_json = [bool(item.get("json_syntax_valid")) for item in predictions]
    schema_json = [bool(item.get("json_schema_valid")) for item in predictions]
    admin_indices = [index for index, row in enumerate(rows) if str((row.get("label") or {}).get("behavior_type", "")).casefold() in {"legitimate_admin", "admin_legitimate", "legitimate_administration"}]
    valid_latencies = sorted(value for value in latencies if math.isfinite(value))
    def percentile(values: list[float], quantile: float) -> float | None:
        if not values:
            return None
        return values[min(len(values) - 1, max(0, math.ceil(quantile * len(values)) - 1))]
    return {
        "sample_count": len(rows),
        "accuracy": accuracy,
        "precision_macro": macro_precision,
        "recall_macro": macro_recall,
        "f1_macro": macro_f1,
        "per_class": per_class,
        "confusion_matrix": matrix,
        "binary_malicious_vs_benign": {
            "positive_class": "MALICIOUS",
            "negative_class": "BENIGN",
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
            "false_negative_rate": fn / (fn + tp) if fn + tp else None,
            "scored_rows": len(binary_rows),
            "excluded_suspicious_or_unknown_rows": len(rows) - len(binary_rows),
        },
        "json_valid_rate": sum(syntactic_json) / len(rows),
        "json_schema_valid_rate": sum(schema_json) / len(rows),
        "latency_seconds": {"p50": percentile(valid_latencies, 0.50), "p95": percentile(valid_latencies, 0.95), "count": len(valid_latencies)},
        "memory": memory,
        "legitimate_admin": {
            "sample_count": len(admin_indices),
            "accuracy": (sum(predicted[index] == labels[index] for index in admin_indices) / len(admin_indices)) if admin_indices else None,
            "note": "Computed only on independent test rows tagged as legitimate_admin by source-backed metadata; current coverage is limited to the selected WinLOLBIN-GT benign subset.",
        },
    }


def memory_usage(torch: Any) -> dict[str, Any]:
    result: dict[str, Any] = {}
    try:
        import psutil
        result["ram_rss_bytes"] = psutil.Process().memory_info().rss
    except Exception:
        result["ram_rss_bytes"] = None
    if torch.cuda.is_available():
        result["vram_allocated_bytes"] = torch.cuda.max_memory_allocated()
        result["vram_reserved_bytes"] = torch.cuda.max_memory_reserved()
    else:
        result["vram_allocated_bytes"] = 0
        result["vram_reserved_bytes"] = 0
    return result


def generate_one(model: Any, tokenizer: Any, torch: Any, user_text: str, max_new_tokens: int) -> tuple[str, float]:
    started = time.perf_counter()
    encoded = tokenizer.apply_chat_template(
        [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_text}],
        tokenize=True,
        add_generation_prompt=True,
        return_dict=True,
        return_tensors="pt",
    )
    device = model.get_input_embeddings().weight.device
    encoded = {key: value.to(device) for key, value in encoded.items()}
    with torch.inference_mode():
        output = model.generate(
            **encoded,
            max_new_tokens=max_new_tokens,
            do_sample=False,
            use_cache=True,
            pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
            eos_token_id=tokenizer.eos_token_id,
        )
    elapsed = time.perf_counter() - started
    decoded = tokenizer.decode(output[0, encoded["input_ids"].shape[1] :], skip_special_tokens=True)
    return decoded, elapsed


def evaluate_model(name: str, model: Any, tokenizer: Any, torch: Any, rows: list[dict[str, Any]], max_new_tokens: int) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    predictions: list[dict[str, Any]] = []
    latencies: list[float] = []
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()
    for index, row in enumerate(rows, start=1):
        raw_text, elapsed = generate_one(model, tokenizer, torch, row["messages"][1]["content"], max_new_tokens)
        parsed, syntax_valid, schema_valid = extract_json(raw_text)
        predictions.append({
            "record_id": row.get("record_id"),
            "expected": row["label"]["classification"],
            "parsed": parsed,
            "raw_output": raw_text,
            "json_syntax_valid": syntax_valid,
            "json_schema_valid": schema_valid,
        })
        latencies.append(elapsed)
        if index % 25 == 0 or index == len(rows):
            print(f"{name}: {index}/{len(rows)}")
    return compute_metrics(rows, predictions, latencies, memory_usage(torch)), predictions


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", type=Path, default=ROOT / "datasets" / "splits" / "test.jsonl")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "evaluation.json")
    parser.add_argument("--predictions-output", type=Path, default=ROOT / "reports" / "evaluation_predictions.jsonl")
    parser.add_argument("--max-new-tokens", type=int, default=256)
    parser.add_argument("--quantization", choices=("auto", "4bit", "none"), default="auto")
    parser.add_argument("--limit", type=int, default=0, help="Optional diagnostic cap; do not use a capped report as full-test metrics.")
    args = parser.parse_args()
    rows = read_jsonl(args.test)
    if args.limit:
        rows = rows[: args.limit]
    if not args.adapter.is_dir():
        raise FileNotFoundError(f"LoRA adapter directory not found: {args.adapter}")
    try:
        import torch
        from peft import PeftModel
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    except ImportError as error:
        raise RuntimeError("Model evaluation dependencies are missing. Install the pinned training requirements in Colab or this environment.") from error

    use_4bit = args.quantization == "4bit" or (args.quantization == "auto" and torch.cuda.is_available())
    if use_4bit and not torch.cuda.is_available():
        raise RuntimeError("4-bit bitsandbytes evaluation requires a CUDA runtime; use --quantization none on CPU.")
    torch_dtype = torch.bfloat16 if torch.cuda.is_available() and torch.cuda.is_bf16_supported() else (torch.float16 if torch.cuda.is_available() else torch.float32)
    quant_config = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch_dtype) if use_4bit else None
    tokenizer = AutoTokenizer.from_pretrained(args.base_model, trust_remote_code=False)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    model_args = {"device_map": "auto", "dtype": torch_dtype, "trust_remote_code": False, "low_cpu_mem_usage": True}
    if quant_config is not None:
        model_args["quantization_config"] = quant_config
    base_model = AutoModelForCausalLM.from_pretrained(args.base_model, **model_args)
    base_model.eval()
    print("Evaluating base model")
    base_metrics, base_predictions = evaluate_model("base", base_model, tokenizer, torch, rows, args.max_new_tokens)
    print("Evaluating LoRA adapter")
    tuned_model = PeftModel.from_pretrained(base_model, str(args.adapter), is_trainable=False)
    tuned_model.eval()
    tuned_metrics, tuned_predictions = evaluate_model("fine_tuned", tuned_model, tokenizer, torch, rows, args.max_new_tokens)

    result = {
        "schema_version": 1,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "base_model": args.base_model,
        "adapter": str(args.adapter),
        "test_file": str(args.test),
        "test_rows": len(rows),
        "quantization": "4bit-NF4" if use_4bit else "none",
        "binary_metric_definition": "Use only verified BENIGN/MALICIOUS truth rows. A BENIGN truth predicted as anything other than BENIGN is FP; MALICIOUS truth predicted as anything other than MALICIOUS is FN. SUSPICIOUS/UNKNOWN truth rows are excluded from binary rates but remain in multi-class metrics.",
        "models": {"base": base_metrics, "fine_tuned": tuned_metrics},
        "delta_fine_tuned_minus_base": {
            key: tuned_metrics[key] - base_metrics[key]
            for key in ("accuracy", "precision_macro", "recall_macro", "f1_macro", "json_valid_rate", "json_schema_valid_rate")
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    args.predictions_output.parent.mkdir(parents=True, exist_ok=True)
    with args.predictions_output.open("w", encoding="utf-8", newline="\n") as handle:
        for index, row in enumerate(rows):
            handle.write(json.dumps({"model": "base", **base_predictions[index]}, ensure_ascii=False) + "\n")
            handle.write(json.dumps({"model": "fine_tuned", **tuned_predictions[index]}, ensure_ascii=False) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
