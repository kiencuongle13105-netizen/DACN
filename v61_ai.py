"""Explicit research adapters. The V5/V6 agent remains pinned to V3."""
from contextlib import contextmanager
from pathlib import Path
import hashlib
from agent.bo_nao_ai import BoNaoAIAgent
from agent.local_model import LocalModel
from agent.autostart import DEFAULT_CONFIG,load_benchmark_config

BASE = "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
HASH = {"V3":"8945aa4ab077ea64fbcf31ca9da1430d71074585ba63af25a8920a901b327aca",
        "V4.1":"c4c0df5e833ff7843e3896d247990a2bff810626bbe8d1cac1aae139fb20ffe0"}
VERSION = {"V3":BoNaoAIAgent.audit_version,"V4.1":"V61_BOUNDED_REACT_V41_SCALE_100"}


def file_hash(p):
    with Path(p).open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def verified(variant):
    if variant not in HASH:
        raise ValueError("Unknown variant")
    backend = LocalModel()
    if variant=="V4.1":
        backend.lora_path = backend.path.with_name("DACN-LoRA-V4-F16.gguf")
        backend.device = "cpu (Q4 + LoRA V4.1 1.0)"
    if file_hash(backend.path)!=BASE or file_hash(backend.lora_path)!=HASH[variant]:
        raise ValueError("Unexpected weights")
    return backend


@contextmanager
def session(variant):
    cfg = load_benchmark_config(DEFAULT_CONFIG)
    if cfg["response_mode"]!="SIMULATION_ONLY" or not cfg["offline"]:
        raise ValueError("Only offline simulation")
    with verified(variant) as backend:
        ai = BoNaoAIAgent(backend=backend,timeout_sec=cfg["ai_timeout_sec"])
        ai.audit_version = VERSION[variant]
        if variant=="V4.1":
            ai.model = "DACN-SLM-1.5B-v4.1"
        yield cfg,ai
