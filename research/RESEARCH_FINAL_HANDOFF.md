# AI-VAPT Research Final Handoff Report

**Student:** Vinit Solanki | **Enrollment:** 250103001017 | **Programme:** M.Tech Cyber Security, NFSU Gandhinagar  
**Research Guide:** Dr. Neha Gahlan, Assistant Professor  
**Protocol:** `docs/AI_VAPT_RESEARCH_VALIDATION_RUNBOOK.md` (v1.0)  
**Final Status:** `PARTIAL_EVALUATION_COMPLETE` (1 of 5 live pilot runs completed; `pilot-A` timed out; `B, C, U` not run)

---

## 1. Provenance & Environment
- **Branch:** `research/v1.7.1-validation` (`6c677a8368ac518360980c91f5d0da7a3eb556e6`)
- **Upstream Strix Fork:** `3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3`
- **Docker Digests:** `bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4`, `ghcr.io/usestrix/strix-sandbox@sha256:f6906c3114e504fd1a218fcf028d7a0e46851118403a438b63956de6ea7c4331`

## 2. Correctness Gates & Test Suite
- **Full Suite:** `3,014 passed, 4 skipped, 3 xfailed` (`406.31s`)
- **Linter (`ruff check .`):** `All checks passed!`
- **Phase B Gates (`B01–B12`):** `12 passed, 0 failed` (`1.42s`)

## 3. Pilot Execution Ledger (`research/results/experiment_execution_ledger.csv`)
- **`pilot-D-3` (Config D):** `COMPLETED` — `22` requests, `1,244,107` input (`704,114` cached), `5,786` output, `0` findings, `0.00` USD.
- **`pilot-A` (Config A):** `TIMED_OUT` — exceeded `1200s` wall-clock budget (cancelled after ~35m).
- **`pilot-B`, `pilot-C`, `pilot-U`:** `NOT_RUN`.
