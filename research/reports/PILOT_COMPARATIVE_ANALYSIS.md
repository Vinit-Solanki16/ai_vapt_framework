# Pilot Comparative Analysis

## Execution Summary
- **Completed:** `pilot-D-3` (Configuration D: GAP-1 ON, GAP-2 ON) — `22` LLM requests (`10` Root Agent, `6` Recon & Mapping Agent, `6` SQLi Validator), `1,244,107` input tokens (`704,114` cached), `5,786` output tokens, `0` confirmed vulnerabilities, `0.00` USD cost.
- **Timed Out:** `pilot-A` (Configuration A: GAP-1 OFF, GAP-2 OFF) — exceeded 1200s wall-clock budget (cancelled after ~35m).
- **Not Run:** `pilot-B`, `pilot-C`, `pilot-U`.

## Why `pilot-D-3` Reported 0 Confirmed Vulnerabilities
With `--scan-mode quick --max-turns 10`, the Root Agent spent its 10 turns on reconnaissance (`Recon & Mapping Agent`, 6 requests) and a single validation sub-task (`SQLi Validator (POST /api/search q)`, 6 requests). Only 1 surface was reviewed (`coverage.json`), which is insufficient to cover the 7 Juice Shop ground-truth conditions.
