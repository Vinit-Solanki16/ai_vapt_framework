# Mathematical formulation

The current GAP-1 implementation computes

`u = min(1, max(0.05, b x e))`

`S = round(u x (0.5 + 0.5w), 4)`

where `b` is the candidate base probability input, `e` is exposure, and `w ∈ {1.0, 0.6, 0.3}` for HIGH, MEDIUM, and LOW usability. The implementation now distinguishes missing values from explicit zero and rejects non-finite numbers. Missing probability derives from CVSS or the documented default path; missing exposure defaults to one.

Valid-range analysis used `b,e ∈ [0,1]`. Inputs outside the range are clamped only after multiplication; this is a compatibility behavior and not a claim that such inputs are semantically valid.

The complete grid contains 1323 rows. Mismatches against the reference implementation are 0; see `datasets/gap1_sensitivity.csv`.

The score is a priority heuristic. It is not a probability calibration, CVSS replacement, exploitability estimate validated against external labels, or model confidence.
