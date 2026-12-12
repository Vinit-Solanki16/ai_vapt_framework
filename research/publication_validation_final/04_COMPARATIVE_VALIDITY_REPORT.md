# Comparative validity report

The A/B/C/D comparison is a deterministic adapter check over identical benign candidate records. It uses production GAP-1 ranking and a bounded synthetic GAP-2 outcome sequence, not a live Strix engagement or a matched provider-backed ablation.

| configuration | GAP-1 | GAP-2 | attempts | successful candidates | pivot decisions | bound |
|---|---:|---:|---:|---:|---:|---:|
| A | off | off | 3 | 1 | 0 | 3 |
| B | on | off | 3 | 1 | 0 | 3 |
| C | off | on | 5 | 2 | 1 | 6 |
| D | on | on | 5 | 2 | 1 | 6 |

The table demonstrates treatment wiring and the nested dependency shape in the adapter. It cannot support a claim that D is better, nor that either mechanism improves live detection, because there is one deterministic adapter execution per condition, no live target outcome, and no independent repeated samples.
