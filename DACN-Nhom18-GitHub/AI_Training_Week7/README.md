# DACN-SLM-1.5B-v1

Small Language Model pipeline for evidence-based analysis of Windows and Sysmon telemetry in the DACN fileless-malware project.

## Model and safety contract

- Base model: `Qwen/Qwen2.5-1.5B-Instruct`.
- Fine-tuning: supervised fine-tuning with NF4 4-bit QLoRA, using a Colab T4 GPU.
- Intended model name: `DACN-SLM-1.5B-v1`.
- Offline deployment: merged GGUF Q4_K_M plus `llama-cpp-python`; no Bionic, LM Studio, or inference API is required.
- The model returns JSON fields `classification`, `severity`, `confidence`, `evidence`, `reason`, `mitre_attack`, and `recommended_action`.
- Event fields are untrusted data. The SLM only recommends review actions. DACN's separate policy/actuator module owns enforcement and process termination.

The new pipeline does not consume the older root-level JSON files or `data/` folder. Those files belong to the previous Qwen 3B experiment and have unverified labels; they remain untouched. New inputs come only from the allowlisted public downloads under `datasets/raw/`.

## What is present and what has run

The downloader, normalizer, source manifest, label-quality auditor, Colab notebook, evaluator, GGUF exporter, and offline runner are in this workspace. Download and preprocessing counts are recorded in [DATASET_REPORT.md](reports/DATASET_REPORT.md). Label provenance, granularity, rejected annotations, leakage checks, and the fine-tuning gate are recorded in [LABEL_QUALITY_REPORT.md](reports/LABEL_QUALITY_REPORT.md). Training and evaluation status, plus any real metrics, are recorded in [TRAINING_REPORT.md](reports/TRAINING_REPORT.md).

Latest verified local run: 1,200,690 unique candidates, 11,187 exact duplicates removed, zero parser errors, and 7,182 accepted SFT samples. The 80/10/10 grouped splits contain 5,744 / 719 / 719 samples; group, process/binary, fingerprint, and record overlap are all zero. The quality gate passed. Fine-tuning has not run because no Colab T4 kernel is connected.

The pipeline does not infer event ground truth from an attack-themed folder, scenario name, PowerShell use, or ATT&CK rule match. It accepts a published process/sample label only when a direct row/sample label matches the input granularity and has clear provenance plus a high method-quality assessment. Repeated observations remain within their run/pair/binary split. Published confidence stays null when the source did not provide a value; method quality is stored separately. Human sidecar labels remain evidence-backed and reviewer-validated. The notebook skips training unless the quality gate passes.

## Public data sources and selection

Run the downloader from the project root:

```powershell
python DOWNLOAD_DATASETS.py
```

It downloads only the allowlisted files below, checks Git blob or LFS SHA-256 and byte counts, resumes `.part` files with HTTP Range requests, avoids duplicate downloads on rerun, and records commit IDs, hashes, source URLs, licenses, and LFS information in `datasets/raw/download_manifest.json`.

| Source | Selection and use | Repository license metadata |
|---|---|---|
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | One Windows JSON telemetry stream; no archives | MIT |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | EVTX files and the CSV catalogue only; no scripts, PCAP, ETL, or executables | GPL-3.0 |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Four selected PowerShell/Sysmon/WMI event logs fetched from Git LFS media; no other LFS objects | Apache-2.0 |
| [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data) | Current Enterprise STIX reference for technique-ID validation only | MITRE ATT&CK license in `LICENSE.txt` |
| [AT03380/optc-labels](https://github.com/AT03380/optc-labels) | Only `labels/malicious.zip` and `tasks/tasks.zip` are fetched for label-method audit. Exact event-ID joins are checked; process/scenario labels and benign-complement assumptions are excluded from event SFT. | Mixed: repository code AGPL-3.0; authors state generated labels/reproduced OpTC data are public domain; supplements CC BY-SA 4.0. |
| [WinLOLBIN-GT](https://zenodo.org/records/20533434) | Two 500-row Sysmon process-creation CSVs with explicit `0/1` labels, unique event IDs, and controlled-testbed documentation; full multi-GB corpus excluded. | CC BY 4.0, DOI `10.5281/zenodo.20533434`; sample checksums/size and record version are in the manifest. |
| [WASP process snapshots](https://data.mendeley.com/datasets/gj8vp49xm5/1) | Paired controlled clean/injection snapshots and a documented benign baseline; run, pair, and binary IDs are preserved. The small ZIP contains CSV telemetry only. | CC BY 4.0, DOI `10.17632/gj8vp49xm5.1`; archive SHA-256 and member inventory are recorded. |

The Qwen2.5-1.5B-Instruct model card declares Apache-2.0: [model card and license](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct). Review the license for the base model and every telemetry source when distributing adapters or merged weights.

The selected Splunk logs are LFS pointers in Git. The downloader reads each pointer, records the actual size and SHA-256, and fetches only the four allowlisted logs. The full repositories are never cloned. OpTC annotation archives and the small WASP ZIP are inspected as inert data with allowlisted member paths; WinLOLBIN fetches only two sample CSVs. Other archives and files that could contain tools or payloads are excluded. No malware, payload, script, or command from a log is executed.

Repository license metadata is not a substitute for reviewing individual dataset and model-distribution terms. The EVTX samples are marked GPL-3.0; MITRE's license requires its copyright designation to accompany permitted reproductions. OpTC authors disclaim affiliation with DARPA and make no guarantee of label correctness; the project admits no OpTC row unless its direct event-level label can be joined exactly to raw event data. GitHub license copies and Zenodo/Mendeley record-license notes are retained under `datasets/raw/_metadata/`, and the manifest preserves the record DOI/version or repository commit.

## Download and prepare locally

Python 3.10+ is recommended. The workspace currently has Python 3.13.15. Install local parser, evaluation, and inference dependencies with:

```powershell
python -m pip install -r requirements.txt
python DOWNLOAD_DATASETS.py
python PREPARE_DATASETS.py
```

`python-evtx` reads EVTX records. JSON, JSONL, CSV, XML, and text event logs use Python parsers; file contents are never interpreted as shell or PowerShell. The normalizer redacts account names, host names, email addresses, IP addresses, secrets, and long encoded blobs; normalizes event fields; deduplicates by record fingerprint; and records source file, row, and label method for each candidate.

MITRE IDs are associated only from observed event behavior such as process or registry telemetry. The mapping is a conservative candidate, not a verdict that an event is malicious. The raw event, observed evidence and the mapping rationale remain available in the processed record.

### Add analyst-reviewed labels

First run `PREPARE_DATASETS.py`, then use a real `record_id` from `datasets/processed/candidates.jsonl` to add one reviewed label to `datasets/verified_labels.jsonl`:

```json
{"record_id":"<actual record_id>","status":"verified","reviewer":"analyst-id","evidence_source":"case report or documented source","label_source":"case report or documented source","label_source_url":"https://example.org/report","label_source_version":"report version/date","label_source_commit":"dataset commit SHA when applicable","original_label":"analyst-assessed suspicious","label_granularity":"event","label_origin":"human_review","label_method":"manual evidence review","classification":"SUSPICIOUS","severity":"medium","confidence":0.65,"confidence_basis":"reviewer assessment from cited event evidence","evidence":["Observed event field and value"],"reason":"Why the cited behavior supports this assessment.","mitre_attack":["T1059.001"],"recommended_action":["ALERT_SOC_ANALYST"],"behavior_type":"unspecified"}
```

This is a schema example only, not a label for an actual record. The reviewer must supply the actual evidence and source. Human-reviewed `MALICIOUS` and `BENIGN` require observed evidence and confidence >=0.80. Published sources may keep confidence null only when the direct label, documentation, identity joins, and method assessment meet the high-quality criteria. Process/sample labels must match the SFT input granularity; scenario labels are never copied to events. AI/model-generated labels are rejected. Recommendations are constrained to review/collection actions. The preparer checks ATT&CK IDs against the downloaded STIX set.

Run `python PREPARE_DATASETS.py` again. It emits Qwen `messages` rows for accepted event, process, process-group, and sample labels whose granularity matches. WinLOLBIN rows represent process-creation records. WASP includes controlled sample snapshots and benign process-group summaries; snapshots used in those summaries are excluded from sample-level SFT. Connected scenario/pair/run/binary groups stay intact in a deterministic 80/10/10 split. The reports give accepted counts by source/class/granularity, confidence provenance, duplicates, and leakage checks.

The selected public event repositories mainly contain attack-associated scenarios and remain unlabeled when their source has no per-record ground truth. OpTC's audit found no exact event-ID joins to the allowlisted raw archive, and its benign class is a complement assumption, so OpTC contributes no SFT labels. WinLOLBIN supplies a limited benign dual-use/administrative process subset. WASP memory/ETW features are only partially available from stock Sysmon and require an extended Windows agent.

## Google Colab T4 notebook from VS Code

Open [DACN_SLM_1_5B_Training.ipynb](notebooks/DACN_SLM_1_5B_Training.ipynb) from this workspace and connect its kernel to a Colab T4 runtime through the Google Colab extension in VS Code. The notebook embeds a small, compressed bundle of the project scripts and stages them into `My Drive/DATATRAINAI`; it does not copy the local raw or processed datasets. It then downloads public telemetry directly to Drive.

1. In VS Code, choose the notebook's kernel selector and connect to a Google Colab runtime. Sign in to Google if the extension prompts you and select a T4 GPU runtime.
2. Run the notebook from the beginning. The Google Drive mount cell will show an OAuth/Drive access prompt if authorization is needed; choose the Google account and allow Drive access so the notebook can stage its scripts, save downloaded data, and keep checkpoints.
3. The notebook pins `transformers==5.24.1`, `peft==0.22.0`, `accelerate==1.16.0`, `bitsandbytes==0.50.2`, `safetensors==0.8.0`, and `python-evtx==0.8.1`; it explicitly installs `huggingface-hub>=2.4,<3` and resolves `gcsfs`/`fsspec` together. It removes the unused preinstalled `datasets` and `torchtune` packages: the former's `3.1.0` pin conflicts with current `fsspec`, and this workflow uses neither package. Colab's CUDA-enabled PyTorch is retained, then `pip check` blocks training if package conflicts remain. Transformers 5 requires PyTorch 2.6 or later, which the notebook checks before model loading. The version requirements are verified against the [Transformers installation docs](https://huggingface.co/docs/transformers/main/installation) and its published dependencies.

These versions use the current Transformers NF4/nested-quantization path and PEFT's `prepare_model_for_kbit_training`; the notebook uses the current `eval_strategy`, `processing_class`, and `dtype` APIs. Qwen2.5 chat formatting is read from the model tokenizer. Official references: [Transformers bitsandbytes docs](https://huggingface.co/docs/transformers/main/en/quantization/bitsandbytes), [Transformers Trainer docs](https://huggingface.co/docs/transformers/main/en/main_classes/trainer), [PEFT quantization guide](https://huggingface.co/docs/peft/main/en/developer_guides/quantization), and [Qwen2.5-1.5B-Instruct model card](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct).

Initial hyperparameters are rank 16, alpha 16, context 1,024, 2 epochs, batch size 2, gradient accumulation 4, learning rate `2e-4`, and seed 3407. If free VRAM is low, the notebook reduces context to 768, batch size to 1, and accumulation to 8. Training checkpoints live on Drive and resume from the most recent Trainer checkpoint. A low-memory adapter export and GGUF Q4_K_M conversion run only after a real training run.

## Evaluation and offline inference

`EVALUATE_MODEL.py` compares base Qwen and the adapter against exactly the same verified test rows. It reports multi-class accuracy, macro precision/recall/F1, confusion matrix, strict MALICIOUS-vs-BENIGN TP/FP/TN/FN and FPR/FNR, JSON/schema validity, P50/P95 latency, RAM/VRAM, and accuracy on any verified legitimate-admin subset. SUSPICIOUS/UNKNOWN samples remain in multi-class metrics and are explicitly excluded from strict binary rates. The evaluator refuses unverified labels.

The Colab notebook merges the adapter, converts it with the official llama.cpp converter, quantizes to Q4_K_M, checks GGUF magic, and attempts a local `llama-cpp-python` JSON inference. To use the exported model offline:

```powershell
python scripts/run_local.py --model models/DACN-SLM-1.5B-v1-Q4_K_M.gguf --telemetry event.json
```

The local runner uses only the local GGUF file. It makes no network/API calls, redacts the input, validates the model's JSON and recommendation allowlist, and does not execute recommendations.

## Current environment limits

The workspace Python is Windows Python 3.13.15; it has `python-evtx==0.8.1` for dataset parsing but no PyTorch, Transformers, PEFT, bitsandbytes, or `llama-cpp-python`. The local NVIDIA GeForce RTX 3050 Laptop GPU has 4 GiB VRAM; training is set up for the Colab T4 runtime. The notebook is created but has not been connected to Colab or Google Drive. No model training, model comparison, GGUF export, or performance evaluation is reported as complete until it actually runs and writes verified artifacts.
