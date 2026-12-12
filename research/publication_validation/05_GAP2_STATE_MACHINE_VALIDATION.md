# GAP-2 state-machine validation

The deterministic engine was exercised for candidate counts 1, 2, 4, and 6 with thresholds 1, 2, and 3. Rows: 12; bound violations: 0. The conditional bound held for all rows.

A separate fixture demonstrated a decision-only redirect with zero executed pivots, followed by one alternative execution producing exactly one pivot. Preparatory probes and duplicate later observations are retained as evidence but do not create additional pivots.

The result is about candidate-attempt accounting only. It is not a bound on global inference requests, runtime, or tool-internal retries.
