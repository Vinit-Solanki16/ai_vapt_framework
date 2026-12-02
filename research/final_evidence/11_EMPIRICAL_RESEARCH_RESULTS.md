# Empirical Research Results

- **`pilot-D-3` (Config D: GAP-1 ON, GAP-2 ON, `openai/kaggle-model`, `--scan-mode quick --max-turns 10`):**
  - **Status:** `COMPLETED` (exit code `0`).
  - **Coverage:** 1 surface reviewed, 0 confirmed vulnerabilities.
  - **LLM Telemetry:** `22` requests (`Root Agent`: 10, `Recon & Mapping Agent`: 6, `SQLi Validator`: 6), `1,244,107` input tokens (`704,114` cached), `5,786` output tokens, `1,249,893` total tokens, `0.00` USD cost.
  - **Disposition:** Retained as historical feasibility evidence (executed prior to `175121e` ablation gating).
- **`pilot-A` (Config A):** `TIMED_OUT` after ~35m (`stream_first_event_timeout` 120s at Turn 9, `41` requests, `1,857,046` input / `4,203` output tokens). Invalid as a comparative ablation because `runner.py` did not yet gate `GapRun` on `gap1_enabled()`/`gap2_enabled()`.
- **`pilot-B`, `pilot-C`, `pilot-U`:** `NOT_RUN`. Precision, recall, F1, and statistical significance are `NA`.
