# Complete Testing and Validation Results

- **Linter (`uv run ruff check strix/`):** `All checks passed!` (exit code `0`, verified on `175121e`).
- **Research Correctness Suite (`uv run pytest research/tests/test_phase_b_gates.py -v`):** **14 passed, 0 failed** in `1.24s` (exit code `0`, verified on `175121e`).
  - Covers `B01–B12` + `test_harness_wall_clock_deadline_enforcement` + `test_ablation_flags_control_gap_bridge`.
- **Full Application Regression Suite (`uv run pytest -q --tb=short`):**
  - Historical `release/v1.7.1` (`6c677a8`): `3,014 passed, 4 skipped, 3 xfailed` (`406.31s`, exit code `0`).
  - Post-fix `175121e`: Running (`task-279`) — exact counts recorded in `22_TEST_RESULTS.json` once completed.
