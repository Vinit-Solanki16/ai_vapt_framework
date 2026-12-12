# GAP-1 sensitivity analysis

The analysis swept 21 probability values, 21 exposure values, and all three usability weights, for 1323 rows. The observed implementation agreed with the reference formula on every valid finite grid row. Boundary outcomes are in `tables/gap1_boundary_conditions.csv`.

The historical truthfulness defect was reproduced before correction: an explicit probability of `0` was treated as missing and became the default CVSS-derived value. The correction is covered by a behavioral gate and preserves omitted-field defaults.

No independent vulnerability labels were inferred from the score. The ranking fixture uses manually specified reference ordering and reports agreement separately.
