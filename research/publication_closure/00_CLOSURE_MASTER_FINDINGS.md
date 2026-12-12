# AI-VAPT V1 targeted research closure

## Closure decision

The three reported discrepancies are resolved at the production-interface level without rewriting the original evidence. The original 45/48 audit remains preserved. A separate corrected evaluation produces 47/48 exact label matches and 48/48 semantic matches after making metadata-boundary and lifecycle-layer semantics explicit.

The genuinely distinct closure dataset contains 24 benign synthetic cases and records 24/24 agreement. All labels remain provisional. No provider request or public-target test was performed.

## What is supported

- Request-only evidence now verifies as `intact` under the same primary-content precedence used during recording.
- Evidence envelope tampering is distinguished from semantic metadata-sidecar tampering: the former is `modified`; the latter is `metadata_modified` with `evidence_artifact_intact=true` and `evidence_intact=false`.
- `DecisionEngine` and `GapRun` reject terminal or post-threshold events without incrementing attempts; persisted thresholds survive reload and malformed thresholds fail closed to the default.
- S-07 is documented as two layers: the scope predicate returns `out_of_scope`, while production initialization records lifecycle state `BLOCKED`.
- The closure process uses production interfaces for evidence, scoring, reconciliation, scope, state, persistence, and cancellation.

## What remains unsupported

The closure does not establish live vulnerability-detection accuracy, provider/model efficacy, superiority, statistical significance, generalization, or legal/academic novelty. The provider workbook was not opened and credentials were not accessed, printed, exported, modified, or uploaded because account-level quota could not be independently verified without credential use and no paid inference was authorized.

## Evidence locations

The before/after rows are in `raw_results/discrepancy_before_after.json` and `tables/corrected_original_audit.csv`. The distinct dataset and results are under `datasets/` and `tables/distinct_held_out_results.csv`. Source changes, tests, reproduction instructions, and the SHA-256 manifest are included in this directory and in the consolidated archive.
