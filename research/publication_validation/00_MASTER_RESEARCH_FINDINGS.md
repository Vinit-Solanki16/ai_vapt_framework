# AI-VAPT Version 1 publication-validation findings

Generated UTC: 2026-12-12T11:17:43+00:00.

Repository commit: `2c7523960aa8fc6c42428f181928e42b89104011`; branch: `research/v1.7.1-validation`. All live inference trials are explicitly classified as not run in this artifact.

## Executive result

The deterministic campaign completed with 48 independently labelled cases, 1323 GAP-1 sensitivity rows, 12 GAP-2 bound rows, and 4 research-adapter configurations. The corrected scoring implementation matched the reference formula on all valid grid points (0 mismatches; maximum absolute error 0.0). GAP-2 synthetic executions produced 0 bound violations.

## Supported conclusions

- GAP-1 is a bounded heuristic priority score, not a calibrated probability or demonstrated vulnerability detector.
- For a fixed candidate set and fixed per-candidate threshold `k`, the deterministic engine stayed within `k x |C|` recorded candidate attempts. This is not a wall-clock or global LLM-request bound.
- Evidence integrity distinguishes intact, modified, missing, and legacy-synthetic artifacts in benign fixtures.
- The corrected provenance path reports heuristic scoring when the assessor has not actually invoked a model.
- The controlled A/B/C/D comparison is a deterministic adapter study, not a live ablation and not evidence of web-vulnerability detection superiority.

## Unsupported conclusions

No claim of higher live detection accuracy, model superiority, statistical significance, free-tier scalability, or general web coverage is supported. The historical live pilot remains incomplete and is retained separately.

## Research quality assessment

| Area | Judgment | Evidence |
|---|---|---|
| Mathematical formulation | Strong for bounded deterministic properties; heuristic weights remain empirical | sensitivity CSV, boundary table, proofs |
| Literature positioning | Substantially improved; novelty must remain narrow | literature matrix and BibTeX |
| Novelty | Implementation-level contribution is supportable; first-ever claims are not | claim matrix and source inventory |
| Experimental validation | Deterministic correctness is strong; live integration is incomplete | test results and historical ledger |
| Comparative analysis | Limited to benign adapter/source comparison | comparative CSV and upstream report |
| Statistical analysis | Descriptive and paired where applicable; no significance claims | reproducible metrics |
| Reproducibility | Deterministic artifact is reproducible without keys | manifest and scripts |

## Remaining publication gate

An independent reviewer should adjudicate the provisional labels and, if a live claim is needed, execute a new preregistered bounded trial with verified free quota and the same model/provider across all treatments.
