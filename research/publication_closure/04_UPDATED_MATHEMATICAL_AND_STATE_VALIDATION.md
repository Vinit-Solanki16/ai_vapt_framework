# Updated mathematical and state validation

## GAP-1

The prior exhaustive 1,323-row formula reproduction remains unchanged: 1,323 exact matches, zero absolute error, and no inferential claim. Closure scoring cases add six new production-interface inputs covering aliases, fractional exposure, negative finite values, rounding, and LOW-weight saturation; all six match their frozen expected values.

## GAP-2 enforcement

The prior 12-row conditional bound remains unchanged with zero violations. Closure tests now submit events beyond the permitted threshold and after terminal success/block states. These events are rejected, recorded as audit events, and do not increment attempts. This validates enforcement rather than merely enumerating exactly `k` accepted outcomes.

Additional closure checks cover two distinct executed pivots, malformed persisted thresholds, threshold persistence, repeated preparatory probes, accounting invariants, invalid outcomes, scope/lifecycle state, and process-group cancellation. The tests call production interfaces; no offensive action or target interaction is introduced.
