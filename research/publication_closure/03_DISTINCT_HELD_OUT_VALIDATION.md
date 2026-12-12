# Distinct held-out validation

The closure set has 24 cases: 6 evidence, 8 state, 6 scoring, and 4 report-scope. It reuses no original case ID and introduces new input/scenario axes documented in `CLOSURE_DATASET_METHODOLOGY.md`. Expected outcomes were frozen in the JSONL before the evaluator ran; all rows remain provisional.

Agreement is 24/24 with zero disagreements, including 1.0 accuracy in every family. This is process-fixture agreement only, not live application detection accuracy or a random benchmark estimate.

The evaluator uses production evidence, DecisionEngine, GapRun, scoring, redaction, reconciliation, persistence, scope, and cancellation interfaces. It does not alter labels or tune implementation based on observed output.
