# GAP-1 Mathematical Methodology

**Source:** `strix/core/triage/scoring.py` (`calculate_composite_score`, `rank_action_candidates`), `strix/core/triage/exploit_assessor.py` (`UsabilityRank`, `ExploitAssessment`).

## Formula
$$\text{effective\_prob} = \min\big(1.0,\ \max(0.05,\ \text{base\_prob} \times \text{exposure})\big)$$
$$\text{FinalScore} = \text{round}\big(\text{effective\_prob} \times (0.5 + 0.5 \times w_{\text{quality}}),\ 4\big)$$

Where `quality_weight` ($w_{\text{quality}}$) maps `UsabilityRank`:
- `HIGH` = `1.0`
- `MEDIUM` = `0.6`
- `LOW` = `0.3`

## Observed Implementation Detail / Limitation
`calculate_composite_score` uses Python `or` (`candidate.get("probability") or candidate.get("base_prob") or (raw_cvss / 10.0)`), so an explicit `0.0` is treated as falsy and falls back to `cvss / 10.0` or `0.7`, and `effective_prob` is clamped at a floor of `0.05`.
