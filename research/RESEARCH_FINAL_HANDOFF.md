# AI-VAPT Research Final Handoff Report

**Student:** Vinit Solanki | **Enrollment:** 250103001017 | **Programme:** M.Tech Cyber Security, NFSU Gandhinagar  
**Research Guide:** Dr. Neha Gahlan, Assistant Professor  
**Protocol:** `docs/AI_VAPT_RESEARCH_VALIDATION_RUNBOOK.md` (v1.0)  
**Engineering Status:** `VERIFIED` | **Evidence Package:** `COMPLETE` | **Research Evaluation:** `EMPIRICAL_EVIDENCE_INCOMPLETE`

---

## 1. Provenance & Environment
- **Branch:** `research/v1.7.1-validation` (remediated code `175121e`, base release `6c677a8368ac518360980c91f5d0da7a3eb556e6`)
- **Upstream Strix Fork:** `3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3`
- **Docker Digests:** `bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4`, `ghcr.io/usestrix/strix-sandbox@sha256:f6906c3114e504fd1a218fcf028d7a0e46851118403a438b63956de6ea7c4331`

## 2. Correctness Gates & Clean Regression Suite
- **Clean Full Regression Suite (`uv run pytest -q --tb=short`):** **3,017 passed, 1 skipped, 3 xfailed, 108 warnings** in `364.93s` (exit code `0`).
- **Linter (`uv run ruff check strix/`):** `All checks passed!` (exit code `0`).
- **Research Correctness Gates (`uv run pytest research/tests/test_phase_b_gates.py -v`):** **14 passed, 0 failed** in `1.24s` (exit code `0`).

## 3. Pilot Execution Ledger (`research/results/experiment_execution_ledger.csv`)
- **`pilot-D-3` (Config D):** `COMPLETED` — `22` requests, `1,244,107` input (`704,114` cached), `5,786` output, `0` findings, `\$0.00` USD (historical feasibility evidence).
- **`pilot-A` (Config A):** `TIMED_OUT` — exceeded `1200s` wall-clock budget (~35m, `stream_first_event_timeout` 120s at Turn 9; invalid comparative ablation).
- **`pilot-B`, `pilot-C`, `pilot-U`:** `NOT_RUN`.
