# Upstream Baseline Verification (Phase 5)

- **Upstream Fork Merge Commit:** `3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3`
- **Upstream Parent SHA:** `64456d46dfc552ebb4194b90b68c03ed42319de9`
- **Initial Commit SHA:** `74327a3571223c4f26c5ac31f2365a941a4dadd5`
- **Fairness & Compatibility Note:** The upstream Strix parent predates AI-VAPT's `cloud_hosted` profile and `kaggle-model` context-window scaling (`131072`). Running `U` requires an isolated git worktree at `64456d46dfc552ebb4194b90b68c03ed42319de9` with explicit `STRIX_LLM` / `OPENAI_BASE_URL` env vars, and any context-window differences must be documented as an unavoidable baseline difference.
