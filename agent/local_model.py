"""Embedded Q4 model with mandatory trained LoRA adapter."""

import json
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_MODEL = (
    "AI_Training_Week7/models/"
    "qwen2.5-1.5b-instruct-q4_k_m.gguf"
)

DEFAULT_LORA = (
    "AI_Training_Week7/models/"
    "DACN-LoRA-V3-F16.gguf"
)


class LocalModel:

    def __init__(self, base=DEFAULT_MODEL, offline=True, *, batch=128, prefill_threads=3):

        self.path = (ROOT / base).resolve()
        self.lora_path = (ROOT / DEFAULT_LORA).resolve()

        self.device = "cpu (Q4 + trained LoRA V3 1.0)"

        self.lock = threading.RLock()
        self.model = None
        self.batch = batch
        self.prefill_threads = prefill_threads
        self.load_count = 0
        self.last_load_ms = None
        self.last_usage = {}

    def close(self):
        """Release the native context and adapter once, outside any inference."""
        with self.lock:
            model, self.model = self.model, None
            if model is not None:
                model.close()

    def __enter__(self):
        self.load()
        return self

    def __exit__(self, *args):
        self.close()

    def load(self):

        with self.lock:

            if self.model is not None:
                return

            for path in (self.path, self.lora_path):

                if not path.is_file():
                    raise FileNotFoundError(str(path))

                with path.open("rb") as f:
                    if f.read(4) != b"GGUF":
                        raise ValueError(f"Invalid GGUF: {path}")

            from llama_cpp import Llama

            started = time.perf_counter()
            self.model = Llama(
                model_path=str(self.path),
                lora_path=str(self.lora_path),
                lora_scale=1.0,
                n_ctx=2048,
                n_batch=self.batch,
                n_ubatch=self.batch,
                n_threads=2,
                n_threads_batch=self.prefill_threads,
                n_gpu_layers=0,
                use_mmap=True,
                use_mlock=False,
                verbose=False,
                chat_format="chatml"
            )
            self.load_count += 1
            self.last_load_ms = round(1000*(time.perf_counter()-started), 3)

    def generate(self, messages, deadline, schema=None):

        with self.lock:

            if time.monotonic() >= deadline:
                raise TimeoutError("Investigation budget")

            self.load()

            if time.monotonic() >= deadline:
                raise TimeoutError("Model loading exceeded budget")


            options = {"response_format": {"type": "json_object"}}
            if schema is not None:
                from llama_cpp import LlamaGrammar
                options = {"grammar": LlamaGrammar.from_json_schema(json.dumps(schema))}
            self.last_usage = {}
            result = self.model.create_chat_completion(
                messages=messages,
                temperature=0,
                max_tokens=(
                    48 if schema is not None or any(
                        msg.get("role") == "system"
                        and "investigation planner" in
                        msg.get("content", "").lower()
                        for msg in messages
                    ) else 256
                ),
                **options
            )

            if time.monotonic() >= deadline:
                raise TimeoutError("Investigation budget")

            self.last_usage = dict(result.get("usage") or {})
            content = result["choices"][0]["message"]["content"]

            if not isinstance(content, str):
                raise ValueError("Missing text completion")

            parsed = json.loads(content)

            if not isinstance(parsed, dict):
                raise ValueError("JSON object required")

            return content
