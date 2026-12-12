# Limitations and threats to validity

- Synthetic labels are provisional and do not measure real vulnerability-detection accuracy.
- The score weights are design choices, not learned or externally calibrated.
- The conditional attempt bound assumes a fixed candidate set and does not bound model requests or wall-clock time.
- The A/B/C/D adapter is not a live runtime ablation.
- Historical live evidence used a model/provider configuration that is not repeated here; its single completed run was incomplete in coverage.
- No statistically independent repeated trials support significance claims.
- External literature settings, tools, targets, and hardware are heterogeneous and cannot be treated as matched baselines.
- Provider catalogs and free quotas change over time; the provider section is a dated feasibility record, not a permanent guarantee.
