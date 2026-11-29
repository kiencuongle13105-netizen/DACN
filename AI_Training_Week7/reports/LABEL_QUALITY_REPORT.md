# Dataset label quality report

Generated UTC: `2026-11-28T09:33:14Z`

## Label policy

Scenario/campaign labels are context only. They are never broadcast to events or processes. A process, paired-process, or sample label is accepted only for an input aggregated at the same granularity and only when the published source ties that label directly to that process/sample. Rule matches and ATT&CK mappings are indicators, not ground truth. Published sources may have null numeric confidence: source confidence remains null, while method quality is assessed separately. Human-reviewed MALICIOUS/BENIGN still require observed evidence and reviewer confidence >=0.80. AI/model-generated labels are never ground truth.

## Audited public labeled sources

| Source | Label granularity and method | License / provenance | Project treatment |
|---|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | Scenario/test-run context for selected Windows streams; no per-event verdict in selected files. | Repository reports MIT; commit and artifact hashes are in `datasets/raw/download_manifest.json`. | Telemetry candidates only; no labels inferred. |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Scenario/catalogue and technique context; an EVTX can contain benign, malicious, and unrelated events. | Repository reports GPL-3.0; pinned commit/license copy recorded. | No labels inferred from folder, filename, catalogue, or session. |
| [Splunk Attack Data](https://github.com/splunk/attack_data) | Atomic-test / detection-use case context; selected logs do not provide a complete event-level adjudication. | Repository reports Apache-2.0; selected Git LFS object hashes recorded. | Telemetry candidates only. |
| [MITRE ATT&CK STIX](https://github.com/mitre-attack/attack-stix-data) | Technique taxonomy, not event labels. | MITRE ATT&CK license and commit recorded. | Validates technique IDs only. |
| [OpTC research labels](https://github.com/AT03380/optc-labels) | Event and process labels; task labels include outcome/source/actor/timeline/granularity and analyst ground-truth references. | Code AGPL-3.0; repository states generated labels/reproduced data are public domain and supplements CC BY-SA 4.0; authors disclaim DARPA affiliation and correctness guarantees. | Downloaded and audited below. Only exact, direct, event-level ground-truth/red-team joins could qualify; process/correlated/anomaly labels and benign complement are not promoted to event ground truth. |
| [WinLOLBIN-GT](https://zenodo.org/records/20533434) | Explicit per-row `0/1` labels and unique event IDs on Sysmon Event ID 1 process-creation records; sample CSVs are separated by benign/malicious testbed ground truth. | Zenodo record DOI 10.5281/zenodo.20533434, CC BY 4.0; only two 500-row unprocessed sample CSVs downloaded and checksum-verified; multi-GB/full feature files excluded. | Accepted at **process** granularity. Annotation/rationale/label fields are withheld from model input. Source publishes no numeric confidence; method assessment is high because row label, unique ID, sample class and documented testbed agree. |
| [WASP process snapshots](https://data.mendeley.com/datasets/gj8vp49xm5/1) | 74,368 labeled snapshots in the published description (72,472 benign, 1,896 injection); paired clean/injection rows have explicit sample labels and shared pair/run/binary identities. Repeated snapshots are not independent attacks. | Mendeley Data DOI 10.17632/gj8vp49xm5.1, CC BY 4.0; checksum-verified 1 MB ZIP contains five CSV telemetry files and no executable/payloads. | Accepted at **sample snapshot** granularity: all 1,874 controlled clean and 1,896 injected rows, plus a deterministic seed-3407 sample of 1,230 benign baseline rows. Train/validation/test groups stay intact by pair, run and binary ID. |
| [LLNL Wintap ACME / DMBD](https://gdo-wintap.llnl.gov/data/newdocs/DMBD/) | ACME provides manually annotated process graphs and separate scripted Sigma/MITRE/LOLbas joins (the publisher warns of false positives). DMBD labels **software samples** using consensus from about 80 AV engines; labels do not automatically label each process event. | LLNL's official data page describes Creative Commons 4.0 terms; the exact variant/artifact terms still need confirmation before redistribution. | Not downloaded: DMBD is about 39 million log rows / tens of GB, while the small sample adapter is not yet validated for safe selective download. Follow-up source for sample/process grouping and additional benign data. |
| [AAU_MalData (IEEE Access 2024)](https://doi.org/10.1109/ACCESS.2024.3400167) | Sysmon logs are grouped by malware sample; `Pure` is a benign baseline and `Contagious` is malware-triggered activity. This is sample/context granularity, not a verdict for every event. | CC BY-NC-ND 4.0 stated by the paper. | Not downloaded or used for fine-tuning pending review of the NoDerivatives terms and event-level label limitations. |
| [COMISET (Data in Brief, 2025)](https://doi.org/10.5281/zenodo.15375145) | Sysmon events carry rule-derived MITRE technique labels; separate real-work and malicious-test streams provide environment context, while rule matches can be false positive. | Paper/data article CC BY 4.0; published files are reported at 914 GB and 155 GB. | Not downloaded due size; technique-rule matches remain `SUSPICIOUS` candidates pending evidence review, not definitive event truth. |
| [RulePilot dataset page](https://sites.google.com/view/rulepilot/dataset) | Claims event-log ground truth for 14 Atomic techniques. | Public page did not establish a clear data license or reproducible label protocol in the reviewed material. | Excluded pending licensing, provenance, and granularity verification. |

## OpTC archive audit

Audited repository commit: [`64c9f9b2e1a1`](https://github.com/AT03380/optc-labels/tree/64c9f9b2e1a15bf3c2789d89d93dc0724cb0d4fa). This review read the label/task JSON as inert data and did not execute archived content.

- Task annotation rows: **931**; unique event IDs: **851**; duplicate ID rows: **80**; IDs with conflicting label sets: **38**.
- Missing-label task rows: **22**.
- Label outcomes: `{"benign": 55, "malicious": 854}`; label sources: `{"anomaly": 133, "correlated": 641, "ground": 118, "invalid": 17}`; actors: `{"admin": 49, "red": 858}`; granularity: `{"event": 24, "process": 884}`.
These are counts of upstream annotation tokens before project quality filtering, not accepted training-class counts.
- Exact `malicious + ground + red + event` task candidates: **13**; exact event-ID matches in the allowlisted raw malicious archive: **0**; unmatched: **13**.
- Original label arrays, source, granularity, and null source-confidence are retained in `datasets/processed/optc_label_annotations.jsonl`; audit dispositions: `{"context_only_non_event": 776, "context_only_unverified": 11, "rejected_conflicting_event_id": 92, "rejected_invalid_correlation": 17, "rejected_missing_label": 22, "rejected_unmatched_event_id": 13}`.
- Upstream numeric confidence: **not supplied**. Explicit `benign` outcome rows: **55**, but the methodology defines benign as the complement of its malicious set, so they are not accepted as verified BENIGN ground truth here.
- OpTC samples admitted to this project's SFT splits: **0**. Reason: The task archive has only a small direct event-level subset, and its event IDs did not match the allowlisted malicious event archive during exact join. Process-level/correlated/anomaly labels are not event truth; benign is described as a complement set; no upstream numeric confidence is supplied.

Archive provenance: `labels/malicious.zip` 52,964,839 bytes, SHA-256 `9feb73e29c07fd41bbe5670c111bd396bc101991beb39ca3721ddf6565650c2a`; `tasks/tasks.zip` 12,293,620 bytes, SHA-256 `b8ddd6d2d82ebbdc637f158cb7e7537c808ddd6968079653405844e1efc83c77`.

## Current project dataset counts

| Measure | Count |
|---|---:|
| Normalized unlabeled event candidates plus accepted published samples | 1,200,690 |
| Accepted SFT samples at matching event/process/sample granularity | 7,182 |
| Unlabeled / UNKNOWN candidates (not ground truth) | 1,193,508 |
| Rejected sidecar labels | 0 |
| Published-source identity/schema errors | 0 |
| Conflicting sample fingerprints excluded | 0 |
| Duplicate telemetry rows removed | 11,187 |
| Parse/normalization failures | 0 |
| AI/model-origin ground-truth labels used | 0 |

Accepted class counts: `{"BENIGN": 4786, "MALICIOUS": 2396}`.
Accepted label provenance counts: `{"WASP: Adversarial Process-Injection Snapshots from Trusted Windows Binaries (Mendeley Data DOI 10.17632/gj8vp49xm5.1)": 6182, "WinLOLBIN-GT (Zenodo 10.5281/zenodo.20533434)": 1000}`.
Accepted label granularity counts: `{"process": 1000, "process_group": 1182, "sample": 5000}`.
Accepted by source and class: `{"wasp_process_snapshots": {"BENIGN": 4286, "MALICIOUS": 1896}, "winlolbin_gt": {"BENIGN": 500, "MALICIOUS": 500}}`.
Accepted by source and sample granularity: `{"wasp_process_snapshots": {"process_group": 1182, "sample": 5000}, "winlolbin_gt": {"process": 1000}}`.
Legitimate-admin process samples: **469** total; split counts `{"test": 44, "train": 384, "validation": 41}`.
Confidence provenance: source numeric confidence **0**; null confidence retained from sources **7,182**; human-assessed numeric confidence **0**; method-quality ratings `{"high": 7182}`.
Published dataset selection: `{"accepted_published_samples": 7182, "conflicting_label_fingerprints_excluded": 0, "duplicate_sample_rows_removed": 0, "wasp_process_snapshots": {"archive": "datasets/raw/wasp_process_snapshots/WASP_dataset.zip", "archive_bytes": 1033462, "archive_sha256": "c8375cbad73e499d47099079699fb76a853f9f63f56ccf789d7a0c9f8c7a9bbb", "baseline_candidates": 70598, "granularity": "sample snapshot; repeated snapshots are grouped by run/pair/binary for splitting", "member_rows": {"WASP Adversarial Process-Injection Snapshots from/controlled_paired_dataset/controlled_clean_snapshots.csv": 1874, "WASP Adversarial Process-Injection Snapshots from/controlled_paired_dataset/injection_labelled_snapshots.csv": 1896, "WASP Adversarial Process-Injection Snapshots from/longitudinal_benign_dataset/win11_x64.csv": 22347, "WASP Adversarial Process-Injection Snapshots from/longitudinal_benign_dataset/win2016_dc.csv": 25501, "WASP Adversarial Process-Injection Snapshots from/longitudinal_benign_dataset/windows10.csv": 22750}, "selected_baseline_process_groups": 1182, "selected_baseline_snapshots": 1230, "selected_rows_by_class": {"BENIGN": 4286, "MALICIOUS": 1896}, "selected_rows_by_granularity": {"process_group": 1182, "sample": 5000}, "skipped_invalid_identity_rows": 0, "source_confidence_available": false, "source_total_snapshots": 74368, "telemetry_compatibility": "Partial: process resource fields are available to a Windows agent; executable-memory, thread-context, and ETW/kernel-audit fields require an extended sensor and are not all emitted by stock Sysmon."}, "winlolbin_gt": {"granularity": "process", "label_counts": {"0": 500, "1": 500}, "rows": 1000, "source_confidence_available": false, "unique_event_ids": 1000}}`.
Windows-agent compatibility: `{"wasp_process_snapshots": "Partial: process resource fields are available to a Windows agent; executable-memory, thread-context, and ETW/kernel-audit fields require an extended sensor and are not all emitted by stock Sysmon.", "winlolbin_gt": "High compatibility: Sysmon Event ID 1 process fields are collectable by a standard Windows Sysmon/endpoint agent."}`.

### Leakage checks

Group/scenario overlap: **0**; process overlap: **0**; fingerprint overlap: **0**; record-ID overlap: **0**.
Split class counts: `{"test": {"BENIGN": 479, "MALICIOUS": 240}, "train": {"BENIGN": 3828, "MALICIOUS": 1916}, "validation": {"BENIGN": 479, "MALICIOUS": 240}}`.

## Fine-tuning gate

**Passed: TRUE**

All configured quality thresholds passed.

The gate requires at least 5,000 distinct, evidence-backed records whose label granularity matches the model input (event, process, process group, or sample); at least 100 MALICIOUS and 100 BENIGN samples in train, 10 per class in validation, and 30 per class in test; at least 30 independently grouped legitimate-administration samples in test; at least two independent source/scenario groups per split; all splits nonempty; high source/method quality; zero parse/source-label errors; no AI-generated ground truth, rejected labels, granularity mismatch, or group/process/fingerprint/record overlap. Published null confidence remains null and is not converted into a synthetic score. The notebook checks this gate before loading Qwen.

## Manual sidecar provenance contract

Each SFT label preserves the original label, label source, URL/version, granularity, origin, method, evidence, confidence basis, source confidence, and method-quality assessment. A published numeric confidence is preserved as-is; if the source supplies none, it remains null. Published labels qualify only when the row/process/sample label is directly aligned with the input's granularity, has clear source documentation and identity/group joins, and excludes AI-generated ground truth. Human sidecar MALICIOUS/BENIGN still require observed evidence and numeric reviewer confidence >=0.80. Scenario-level labels are never broadcast to lower-level records.

No annotation generated by an AI/model is allowed as ground truth. Public rule matches, scenario names, MITRE tags, and absence from a malicious-only archive do not satisfy the label contract.
