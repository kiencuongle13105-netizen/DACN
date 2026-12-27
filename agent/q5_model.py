"""Pinned merged CPU backend. Only the paired control uses an adapter."""
import hashlib
import json
import os
import time
from pathlib import Path
from agent.local_model import LocalModel, ROOT, DEFAULT_MODEL, DEFAULT_LORA

NAME = "DACN-SLM-V41-MERGED-Q5_K_M"
FILE = NAME + ".gguf"
SHA = "a04a1ae363e216b390b16c2f0cff0dd0cb1fecb1dc47be96773bc9738422227f"
_THREADS = max(2, min(4, os.cpu_count() or 2))
PARAMS = dict(n_ctx=1024, n_batch=256, n_threads=_THREADS, n_threads_batch=_THREADS,
              seed=42, n_gpu_layers=0, use_mmap=True, use_mlock=False, flash_attn=True, verbose=False)
DECODE = dict(max_tokens=32, temperature=0.0, repeat_penalty=1.0, seed=42)

def checksum(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def chatml(messages):
    parts = []
    for m in messages:
        if m['role'] not in ('system', 'user') or not isinstance(m['content'], str):
            raise ValueError("Unexpected ChatML message")
        if any(t in m['content'] for t in ('<|im_start|>', '<|im_end|>', '<|endoftext|>')):
            raise ValueError("Embedded chat delimiter")
        parts.append("<|im_start|>" + m['role'] + "\n" + m['content'] + "<|im_end|>\n")
    return "".join(parts) + "<|im_start|>assistant\n"

class MergedQ5(LocalModel):
    def __init__(self, base=FILE, offline=True):
        if base != FILE or offline is not True:
            raise ValueError("Expected pinned offline Q5")
        super().__init__(base, offline)
        self.lora_path = None
        self.device = "cpu (V4.1 merged Q5_K_M)"
        self.batch = PARAMS['n_batch']
        self.prefill_threads = PARAMS['n_threads_batch']
        self._grammar_cache = {}

    def _get_grammar(self, schema):
        if not schema or 'tool' not in schema.get('properties', {}):
            return None
        key = json.dumps(schema, sort_keys=True)
        grammar = self._grammar_cache.get(key)
        if grammar is None:
            from llama_cpp import LlamaGrammar
            grammar = LlamaGrammar.from_json_schema(key, verbose=False)
            self._grammar_cache[key] = grammar
        return grammar

    def _weights(self):
        if self.path.stat().st_size != 1125050016 or checksum(self.path) != SHA:
            raise ValueError("Invalid merged Q5 weights")
        return {}

    def load(self):
        with self.lock:
            if self.model is not None:
                return
            from llama_cpp import Llama
            started = time.perf_counter()
            options = self._weights()
            model = Llama(model_path=str(self.path), **PARAMS, **options)
            if model.token_eos() != 151645:
                model.close()
                raise ValueError("Unexpected ChatML EOS")
            self.model = model
            self.load_count += 1
            self.last_load_ms = round(1000*(time.perf_counter()-started),3)

    def tokens(self, messages):
        return self.model.tokenize(chatml(messages).encode(), add_bos=False, special=True)

    def complete(self, ids, grammar=None):
        if len(ids) + DECODE['max_tokens'] > PARAMS['n_ctx']:
            raise ValueError("Context budget exceeded")
        result = self.model.create_completion(prompt=ids, grammar=grammar, **DECODE)
        self.last_usage = dict(result.get("usage") or {})
        return result["choices"][0]["text"]

    def generate(self, messages, deadline, schema=None):
        with self.lock:
            self.load()
            grammar = self._get_grammar(schema)
            if time.monotonic() >= deadline:
                raise TimeoutError("Investigation budget")
            raw = self.complete(self.tokens(messages), grammar)
            if time.monotonic() >= deadline:
                raise TimeoutError("Investigation budget")
            if not isinstance(json.loads(raw), dict):
                raise ValueError("JSON object required")
            return raw
