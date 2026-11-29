#!/usr/bin/env python3
"""Convert a merged Hugging Face model to a verified Q4_K_M GGUF with llama.cpp."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parent


def locate_quantizer(llama_cpp: Path) -> Path:
    names = ("llama-quantize.exe", "llama-quantize")
    candidates = [llama_cpp / "build" / "bin" / name for name in names]
    candidates += [llama_cpp / "build" / "bin" / "Release" / name for name in names]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("llama-quantize was not found. Build llama.cpp first: cmake -B build -S .; cmake --build build --config Release --target llama-quantize")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run_checked(command: Sequence[str], cwd: Path, dry_run: bool) -> None:
    print("RUN:", subprocess.list2cmdline(list(command)))
    if not dry_run:
        subprocess.run(list(command), cwd=str(cwd), check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", type=Path, required=True, help="Merged Hugging Face model directory, not the unmerged adapter.")
    parser.add_argument("--llama-cpp-dir", type=Path, required=True, help="Existing llama.cpp checkout/build.")
    parser.add_argument("--output", type=Path, default=ROOT / "models" / "DACN-SLM-1.5B-v1-Q4_K_M.gguf")
    parser.add_argument("--keep-f16", action="store_true", help="Keep the intermediate F16 GGUF beside the final model.")
    parser.add_argument("--dry-run", action="store_true", help="Print the fixed conversion steps without executing them.")
    args = parser.parse_args()
    model_dir = args.model_dir.resolve()
    llama_cpp = args.llama_cpp_dir.resolve()
    if not (model_dir / "config.json").is_file():
        raise FileNotFoundError(f"Merged HF model config not found under {model_dir}")
    converter = llama_cpp / "convert_hf_to_gguf.py"
    if not converter.is_file():
        raise FileNotFoundError(f"Official llama.cpp converter not found: {converter}")
    quantizer = locate_quantizer(llama_cpp)
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    intermediate = output.with_name(output.stem + ".f16.gguf")
    run_checked([sys.executable, str(converter), str(model_dir), "--outfile", str(intermediate), "--outtype", "f16"], llama_cpp, args.dry_run)
    run_checked([str(quantizer), str(intermediate), str(output), "Q4_K_M"], llama_cpp, args.dry_run)
    if args.dry_run:
        print(f"Expected output: {output}")
        return 0
    with output.open("rb") as handle:
        magic = handle.read(4)
    if magic != b"GGUF":
        output.unlink(missing_ok=True)
        raise ValueError(f"Export did not produce a GGUF file (magic={magic!r})")
    metadata = {
        "model_name": "DACN-SLM-1.5B-v1",
        "source_model": "Qwen/Qwen2.5-1.5B-Instruct",
        "quantization": "Q4_K_M",
        "format": "GGUF",
        "gguf_path": str(output),
        "bytes": output.stat().st_size,
        "sha256": sha256(output),
        "exported_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "llama_cpp_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=llama_cpp, text=True).strip(),
        "llama_cpp_quantizer": str(quantizer),
    }
    metadata_path = output.with_suffix(output.suffix + ".metadata.json")
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    if not args.keep_f16:
        intermediate.unlink(missing_ok=True)
    print(json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
