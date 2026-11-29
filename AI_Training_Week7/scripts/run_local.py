#!/usr/bin/env python3
"""Run a local DACN GGUF model with llama-cpp-python; no API or network calls."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from dacn_contract import (  # noqa: E402
    CLASSIFICATIONS,
    RECOMMENDED_ACTIONS,
    SEVERITIES,
    SYSTEM_PROMPT,
    USER_PREFIX,
    redact_value,
    redact_text,
)


def parse_model_json(text: str) -> dict[str, Any]:
    decoder = json.JSONDecoder()
    value: Any = None
    for index, char in enumerate(text):
        if char == "{":
            try:
                value, _ = decoder.raw_decode(text[index:])
                break
            except json.JSONDecodeError:
                continue
    required = {"classification", "severity", "confidence", "evidence", "reason", "mitre_attack", "recommended_action"}
    if not isinstance(value, dict) or not required.issubset(value):
        raise ValueError("Model response is not a JSON object with the required DACN fields")
    if value["classification"] not in CLASSIFICATIONS or value["severity"] not in SEVERITIES:
        raise ValueError("Model returned an unsupported classification or severity")
    confidence = value["confidence"]
    if confidence is not None and (not isinstance(confidence, (int, float)) or isinstance(confidence, bool) or not 0 <= confidence <= 1):
        raise ValueError("Model returned invalid confidence")
    if not isinstance(value["evidence"], list) or not isinstance(value["reason"], str) or not isinstance(value["mitre_attack"], list):
        raise ValueError("Model returned invalid evidence, reason, or MITRE format")
    if not isinstance(value["recommended_action"], list) or not all(action in RECOMMENDED_ACTIONS for action in value["recommended_action"]):
        raise ValueError("Model returned an action outside the policy allowlist")
    return {key: value[key] for key in ("classification", "severity", "confidence", "evidence", "reason", "mitre_attack", "recommended_action")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=ROOT / "models" / "DACN-SLM-1.5B-v1-Q4_K_M.gguf")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--telemetry", type=Path, help="A JSON file containing one telemetry object. Its values are treated as untrusted data.")
    source.add_argument("--text", help="A short telemetry excerpt; it is never executed.")
    parser.add_argument("--context", type=int, default=1024)
    parser.add_argument("--gpu-layers", type=int, default=0, help="Default 0 keeps inference on CPU for broad offline compatibility.")
    parser.add_argument("--threads", type=int, default=4)
    args = parser.parse_args()
    model_path = args.model.expanduser().resolve()
    if not model_path.is_file():
        raise FileNotFoundError(f"Local GGUF model not found: {model_path}")
    if args.telemetry:
        telemetry_path = args.telemetry.expanduser().resolve()
        if not telemetry_path.is_file():
            raise FileNotFoundError(telemetry_path)
        telemetry: Any = redact_value(json.loads(telemetry_path.read_text(encoding="utf-8-sig")))
        user_content = USER_PREFIX + json.dumps(telemetry, ensure_ascii=False, indent=2)[:6000] + "\n</telemetry>"
    else:
        user_content = USER_PREFIX + json.dumps({"message": redact_text(args.text, limit=4000)}, ensure_ascii=False) + "\n</telemetry>"
    try:
        from llama_cpp import Llama
    except ImportError as error:
        raise RuntimeError("Install llama-cpp-python from requirements.txt to run a local GGUF model.") from error
    model = Llama(model_path=str(model_path), n_ctx=args.context, n_gpu_layers=args.gpu_layers, n_threads=args.threads, verbose=False)
    output = model.create_chat_completion(
        messages=[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_content}],
        temperature=0.0,
        max_tokens=256,
        response_format={"type": "json_object"},
    )
    text = output["choices"][0]["message"]["content"]
    result = parse_model_json(text)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
