# V1 closure dataset methodology

The closure dataset contains 24 new benign synthetic process scenarios: 6 evidence, 8 state, 6 scoring, and 4 report-scope cases. No case identifier, exact input tuple, or exact scenario text was copied from the original 48-case dataset or the prior 20-case held-out set.

The scenarios deliberately cover new axes: request/response precedence, sidecar absence and schema drift, canonical-envelope tampering, excess post-threshold events, terminal-state rejection, persisted-threshold corruption, host-versus-port scope semantics, multiple distinct pivots, alias inputs, negative finite scores, rounding boundaries, and blocked-run reconciliation.

Expected labels and independent justifications were frozen in `datasets/distinct_held_out_validation_cases.jsonl` before the evaluation script was run. All labels are provisional. The evaluator calls production interfaces and does not modify source or labels in response to outcomes. The overlap comparison is recorded in `raw_results/overlap_assessment.json`; the original 45/48 result remains preserved in the prior artifacts and is not overwritten.
