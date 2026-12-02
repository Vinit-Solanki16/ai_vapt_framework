# Complete System Architecture

## Layer Stack
1. **Interface Layer (`strix/interface/`):**
   - CLI (`cli.py`, `cli_args.py`, `main.py`, `platform_cli.py`, `web_cli.py`)
   - FastAPI Web Backend (`strix/interface/api.py`) serving `/` (Web UI), `/health`, `/system/health`, `/system/readiness`, `/providers/cloud_hosted/*`, `/runs`, `/runs/{run_id}/stream`, `/runs/{run_id}/report`, `/engagements`, `/engagements/authorize_target`.
2. **Core Orchestration & Decision Layer (`strix/core/`):**
   - `runner.py` (lifecycle orchestration, `GapRun` loading gated by `gap1_enabled()` / `gap2_enabled()`), `gap_run.py`, `gap_bridge.py`, `agents.py`, `execution.py`, `scheduler.py`, `sessions.py`.
   - `triage/`: `scoring.py` (`calculate_composite_score`, `rank_action_candidates`), `exploit_assessor.py` (`UsabilityRank`, `ExploitAssessment`, `run_gap1_triage`), `owasp_mapping.py`.
   - `decision_engine/`: `engine.py` (`DecisionEngine`), `schemas.py` (`CandidateState`, `VerificationState`, `Outcome`, `PivotAction`, `PivotEvent`, `ActionCandidate`), `trace.py`.
3. **LLM & Context Layer (`strix/llm/`):**
   - `cloud_provider.py` (`discover_cloud_models`, `test_cloud_connection`, `verify_cloud_structured_tools`, `warmup_cloud_model`), `context_budget.py` (`context_window`, `count_tokens`, `resolve_and_record_model_context`), `compaction.py`, `router.py`, `request_log.py`.
4. **Safety, Scanner & Runtime Layer (`strix/core/safety/`, `strix/core/scanner/`, `strix/runtime/`, `strix/tools/`):**
   - `scope_validator.py`, `http_transport.py`, `engagements.py`, Docker sandbox (`ghcr.io/usestrix/strix-sandbox:1.3.0`).
5. **Evidence & Reporting Layer (`strix/report/`):**
   - `evidence.py` (`record_authentic_evidence`, `verify_evidence_integrity`, `redact_jwt_tokens`, `is_legacy_synthetic_hash`), `reconciliation.py` (`reconcile_all`, `validate_report_consistency`), `builder.py`, `sarif.py`.
