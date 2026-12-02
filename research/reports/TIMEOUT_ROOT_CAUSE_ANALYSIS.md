# Timeout Root-Cause Analysis (Phase 2)

## Observed Failure (`pilot-A`)
- **Planned Budget:** 1200s (20 minutes) wall-clock limit.
- **Actual Duration:** ~35 minutes (cancelled manually).
- **Evidence (`strix_runs/pilot-A/strix.log` & `run.json`):**
  - `pilot-A` completed 8+ turns (`41` LLM requests, `1,857,046` input tokens, `4,203` output tokens).
  - On Turn 9, `Calling LLM` with `req_bytes=250226` hit `stream_first_event_timeout (120s); abandoning the turn` repeatedly (`attempt 0`, `attempt 1/5`, `attempt 2/5`).
  - Each retry waited 120s + exponential backoff, and the research harness lacked a `subprocess` wall-clock deadline (`timeout=1200`) to terminate the process group cleanly.
- **Remediation:** Added explicit `timeout` + `os.killpg` process-group cleanup to `research/harness/run_research.py` and deterministic deadline enforcement tests in `research/tests/test_phase_b_gates.py`.
