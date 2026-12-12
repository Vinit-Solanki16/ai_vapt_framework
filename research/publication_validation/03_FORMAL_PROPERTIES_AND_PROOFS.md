# Formal properties and proof sketches

Assume finite real inputs `b,e`, fixed `w ∈ [0,1]`, and `u = clamp(b e, 0.05, 1)`.

1. **Boundedness.** By definition of `clamp`, `0.05 ≤ u ≤ 1`; because `0.5 ≤ 0.5+0.5w ≤ 1`, `0.025 ≤ S ≤ 1` before rounding. For the implemented quality weights, the lower attainable score is `0.0325` for LOW after the lower `u` clamp, while the implementation's direct score remains a finite four-decimal value.
2. **Monotonicity.** Holding `e,w` fixed and in a non-saturated region, increasing `b` cannot decrease `u` or `S`; the same holds for increasing `e` when `b ≥ 0`. Saturation creates plateaus.
3. **Determinism.** The function has no clock, random, network, or mutable global input; equal candidate/assessment values yield equal scores.
4. **Rounding.** Rounding occurs only after the product and quality adjustment, so comparisons within less than half a unit in the fourth decimal may tie.
5. **GAP-2 conditional bound.** If `C` is a fixed finite candidate set, each candidate is attempted at most `k` times, attempts are counted only for executed candidate probes, and candidates are not added during the run, then `T = Σ a_i ≤ k|C|`. This does not bound retries inside a tool, provider requests, child agents, or elapsed time.
6. **State transitions.** A redirect decision has `pivot_executed=False`; an execution-backed pivot requires a non-empty invocation identifier and a distinct alternative. Unlinked self-claims do not contribute to the pivot count.

Counterexample to an overstrong claim: dynamic candidate discovery, provider retries, or a child-agent loop can make global model requests exceed `k|C|` even when candidate attempts satisfy the conditional bound.
