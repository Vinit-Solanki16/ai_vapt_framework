# M.Tech Major Project Report: AI-VAPT

**Title:** AI-VAPT: Autonomous AI-Powered Vulnerability Assessment and Penetration Testing Framework  
**Student:** Vinit Solanki | **Enrollment:** 250103001017  
**Programme:** M.Tech Cyber Security, NFSU Gandhinagar  
**Guide:** Dr. Neha Gahlan, Assistant Professor  
**Status:** Provisional Draft (pending official NFSU formatting template & mentor review)

## Chapters Summary
1. **Introduction & Problem Statement:** Autonomous VAPT under bounded token/time budgets.
2. **Literature Review:** PentestGPT (USENIX Security 2024), Strix (`3fc1ab0f`), OWASP Juice Shop.
3. **System Architecture:** `strix/core/` (GAP-1 triage, GAP-2 `DecisionEngine`, `GapRun`), `strix/report/` (evidence hashing, reconciliation), `strix/runtime/` (Docker sandbox).
4. **Implementation & Kaggle GGUF Inference:** `openai/kaggle-model` (`131072` context) via Cloudflare tunnel.
5. **Testing & Research Validation:** `3,014` passed unit/integration tests; `14/14` deterministic research gates (`B01–B12`, deadline enforcement, ablation flags).
6. **Empirical Pilot & Limitations:** `pilot-D-3` completed (`22` requests, `1,249,893` tokens, `0` findings); `pilot-A` timed out (`stream_first_event_timeout` at Turn 9); `B, C, U` pending post-remediation execution.
