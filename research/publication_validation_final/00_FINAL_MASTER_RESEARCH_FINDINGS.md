# AI-VAPT V1 final independent research findings

## Decision

The final evidence package is reproducible for the deterministic research claims, but it does not support a live web vulnerability-detection superiority claim. The original artifact is preserved as a read-only reference. All final conclusions are scoped to deterministic process behavior, frozen fixtures, and the explicitly recorded environment.

## Verified results

- GAP-1 exhaustive reproduction: 1323/1323 exact rows; MAE, median absolute error, population standard deviation, and maximum absolute error are all zero.
- GAP-2 state reproduction: 12/12 rows satisfy the attempt bound; bound violations are 0; mean attempts are 6.5.
- Original 48-case independent audit: 45/48 labels agree. Disagreements are E-05, E-08, and S-07 and are retained for human adjudication.
- Held-out benign synthetic process audit: 20/20 labels agree, with labels frozen before evaluation. This is not a live detection benchmark.
- Research gates: 22 passed, 0 failed. Current full regression: 3014 passed, 4 skipped, 3 xfailed, 108 warnings, exit code 0.
- Detached reproduction: 45 core artifact files exact and 7 metadata/timing-dependent files changed.

## Claims that remain unverified

Provider/model efficacy, live target vulnerability detection, superiority over a baseline, and model-derived scoring were not established. The provider campaign generated zero requests because legitimate free quota/availability was not independently verified and paid inference was not authorized.

## Required publication posture

Present the work as a deterministic correctness and evidence-assurance study with an adapter-only comparative check. Mark live efficacy, generalization, statistical significance, and novelty as open or provisional until the limitations and human-review items in this package are resolved.
