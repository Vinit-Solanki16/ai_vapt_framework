# Complete Testing and Validation Results

- **Linter (`uv run ruff check strix/`):** `All checks passed!` (exit code `0`).
- **Research Correctness Suite (`uv run pytest research/tests/test_phase_b_gates.py -v`):** **14 passed, 0 failed** in `1.24s` (exit code `0`).
  - Covers `B01–B12` + `test_harness_wall_clock_deadline_enforcement` + `test_ablation_flags_control_gap_bridge`.
- **Clean Full Application Regression Suite (`uv run pytest -q --tb=short` on `175121e` / `8c1d72d`):** **3,017 passed, 1 skipped, 3 xfailed, 108 warnings** in `364.93s` (`0:06:04`, exit code `0`).
- **Historical `release/v1.7.1` (`6c677a8`) Baseline:** `3,014 passed, 4 skipped, 3 xfailed` in `406.31s` (exit code `0`).
