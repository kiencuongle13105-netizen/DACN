# DACN-SLM-1.5B-v1 training report

## Status

The dataset quality gate **passed**, so the Colab notebook is allowed to train. Fine-tuning has **not** started: this Windows workspace is not connected to a Google Colab T4 kernel or Google Drive. No model weights, adapter, checkpoint, GGUF file, or measured evaluation results have been produced.

## Intended run configuration

| Setting | Value |
|---|---|
| Base | `Qwen/Qwen2.5-1.5B-Instruct` |
| Method | Supervised fine-tuning with NF4 4-bit QLoRA |
| Target name | `DACN-SLM-1.5B-v1` |
| LoRA rank / alpha | 16 / 16 |
| Context | 1,024 tokens; notebook reduces to 768 when free VRAM is low |
| Epochs | 2 |
| Per-device batch | 2; notebook falls back to 1 |
| Gradient accumulation | 4; notebook falls back to 8 |
| Learning rate | `2e-4` |
| Random seed | 3407 |
| Target deployment format | GGUF Q4_K_M with `llama-cpp-python` |

## Dataset gate and splits

- Quality gate: **passed** with 7,182 distinct source-labeled samples at matching granularity.
- Split counts: train 5,744; validation 719; independent test 719 (80/10/10).
- Train labels: 3,828 BENIGN / 1,916 MALICIOUS.
- Validation labels: 479 BENIGN / 240 MALICIOUS.
- Test labels: 479 BENIGN / 240 MALICIOUS, including 44 WinLOLBIN-GT legitimate-administration examples.
- Granularity: 1,000 process records, 1,182 process-group aggregates, 5,000 sample snapshots.
- Source counts: WinLOLBIN-GT 500 BENIGN / 500 MALICIOUS; WASP 4,286 BENIGN / 1,896 MALICIOUS.
- Confidence: all 7,182 source confidence values remain null; no numeric confidence was invented. The separate label-method assessment is `high` for all accepted labels.
- Leakage: group, process/binary identity, telemetry fingerprint, and record-ID overlap are each zero.
- Other quality results: 1,193,508 unlabeled candidates remain out of SFT; 11,187 duplicates removed; 0 parser errors; 0 rejected labels; 0 AI-generated ground-truth labels; 0 granularity mismatches.
- OpTC is retained for provenance review but contributes 0 SFT labels because its direct event IDs did not join to the downloaded raw archive. Scenario, process-correlation, anomaly, and benign-complement labels were not promoted to event ground truth.

WASP contains repeated runtime snapshots. The pipeline retains sample-level rows while keeping run/pair/binary identities together in splits. It also aggregates 1,182 baseline process groups from runs whose snapshots were not separately selected as sample-level examples. WASP's executable-memory, thread-context, and ETW/kernel-audit metrics require an extended Windows sensor; stock Sysmon alone does not emit all of those fields.

## Run environment

- Workspace Python: 3.13.15 on Windows; `python-evtx==0.8.1` was installed to parse the selected EVTX files.
- Local GPU: NVIDIA GeForce RTX 3050 Laptop GPU with 4 GiB VRAM; the Colab T4 runtime is not connected.
- PyTorch, Transformers, PEFT, bitsandbytes, and `llama-cpp-python` are not installed in this local interpreter.
- Colab notebook pins: `transformers==5.24.1`, `peft==0.22.0`, `accelerate==1.16.0`, `bitsandbytes==0.50.2`, `safetensors==0.8.0`, and `python-evtx==0.8.1`. It removes unused `datasets` and `torchtune` (the latter requires datasets), requires `huggingface-hub>=2.4,<3`, aligns `gcsfs`/`fsspec` through pip, retains Colab's CUDA-enabled PyTorch, and requires a clean `pip check` before training.
- To begin training, open [DACN_SLM_1_5B_Training.ipynb](../notebooks/DACN_SLM_1_5B_Training.ipynb) in VS Code, connect its kernel to a Google Colab T4 runtime, mount Google Drive when prompted, and run from the first cell. The notebook rechecks the saved quality gate before Qwen is loaded.

## Evaluation results

All model metrics below are **not measured**. They must be populated from `EVALUATE_MODEL.py` after a real QLoRA run, using the same independent test split for base Qwen and the fine-tuned adapter.

| Metric | Base Qwen | Fine-tuned DACN SLM |
|---|---:|---:|
| Accuracy | Not measured | Not measured |
| Macro precision / recall / F1 | Not measured | Not measured |
| TP / FP / TN / FN (MALICIOUS vs BENIGN) | Not measured | Not measured |
| False positive / false negative rate | Not measured | Not measured |
| Confusion matrix | Not measured | Not measured |
| Latency P50 / P95 | Not measured | Not measured |
| Valid JSON / schema rate | Not measured | Not measured |
| RAM / VRAM | Not measured | Not measured |
| Legitimate-administration accuracy (44 test examples) | Not measured | Not measured |

The strict binary rates use only BENIGN and MALICIOUS truth rows. A BENIGN row predicted as anything other than BENIGN is counted as FP; a MALICIOUS row predicted as anything other than MALICIOUS is counted as FN. SUSPICIOUS/UNKNOWN remain in the multi-class confusion matrix and are excluded from strict binary rates.

## Artifacts

Expected after a successful Colab run: resumable checkpoints in `checkpoints/DACN-SLM-1.5B-v1/`, adapter in `models/DACN-SLM-1.5B-v1-adapter/`, evaluation JSON and predictions under `reports/`, merged model in `models/`, and `models/DACN-SLM-1.5B-v1-Q4_K_M.gguf`. None exist yet; no training or export is claimed complete.
