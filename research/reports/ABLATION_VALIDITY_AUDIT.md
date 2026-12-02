# Ablation Validity Audit (Phase 1)

## Finding: Research-Critical Ablation Defect in `strix/core/runner.py`

- **Observed:** `STRIX_GAP1_ENABLED` and `STRIX_GAP2_ENABLED` are defined in `strix/core/gap_bridge.py` (`is_gap1_enabled()`, `is_gap2_enabled()`).
- **Root Cause:** `strix/core/runner.py:955` calls `gap_run = GapRun.load(scan_id, state_dir)` unconditionally without checking `is_gap1_enabled()` or `is_gap2_enabled()`.
- **Impact on `pilot-A`:** `pilot-A` was launched with `STRIX_GAP1_ENABLED=0 STRIX_GAP2_ENABLED=0`, but `runner.py` still loaded and executed `GapRun`. Therefore, `pilot-A` cannot be claimed as a valid GAP-OFF ablation.
- **Remediation:** Preserve `release/v1.7.1` untouched; gate `GapRun` / GAP-1 / GAP-2 hooks in `runner.py` on `is_gap1_enabled()` / `is_gap2_enabled()` (defaulting to `True` when unset) or isolate in a dedicated research adapter before running the revised pilot.
