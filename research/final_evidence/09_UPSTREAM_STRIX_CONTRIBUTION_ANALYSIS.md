# Upstream Strix Contribution Analysis

- **Pinned Fork Merge:** `3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3` (Upstream parent `64456d46dfc552ebb4194b90b68c03ed42319de9`, initial `74327a3571223c4f26c5ac31f2365a941a4dadd5`).
- **Inherited Upstream Strix:** `strix/tools/` (proxy, browser, terminal, scanners), base `strix/agents/` graph, `strix/runtime/` Docker sandbox.
- **AI-VAPT Original Modules:** `strix/core/triage/` (GAP-1), `strix/core/decision_engine/` (GAP-2), `strix/core/gap_run.py`, `strix/core/gap_bridge.py`, `strix/report/evidence.py`, `strix/report/reconciliation.py`, `strix/llm/cloud_provider.py`, `strix/llm/context_budget.py`, `strix/core/safety/scope_validator.py`.
- **Research Additions (post-`6c677a8`):** `strix/core/runner.py` ablation gating (`gap1_enabled()`, `gap2_enabled()`), `research/` harness, `B01–B12` tests, and `final_evidence/` bundle.
