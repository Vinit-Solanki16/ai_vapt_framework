# Statistical and comparative analysis

The deterministic 1,323-row and 12-row grids are exhaustive; no confidence interval or p-value is appropriate for those populations. Closure fixture agreement is reported as counts, not as operational accuracy.

Observed descriptive agreement:

- Corrected original audit: 47/48 exact labels; 48/48 when `metadata_modified` is treated as the declared modified-sidecar semantic.
- Distinct closure set: 24/24, with 1.0 per family.
- If, only as a conditional descriptive summary, fixture rows were treated as iid binomial observations, Wilson 95% intervals are approximately [0.891, 0.996] for 47/48, [0.926, 1.000] for 48/48, and [0.853, 1.000] for 24/24. These intervals do not support generalization because the rows are synthetic, selected fixtures with provisional labels.

The A/B/C/D adapter remains unchanged: B-A is 0 attempts/0 successes/0 pivots; C-A is +2 attempts/+1 success/+1 pivot; D-C is 0/0/0. These are paired deterministic differences, not live ablation effects or superiority evidence.
