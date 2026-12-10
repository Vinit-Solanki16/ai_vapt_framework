# Changelog — AI-VAPT Platform

All notable changes to the AI-VAPT (Autonomous AI Vulnerability Assessment & Penetration Testing) platform are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.0.0] — 2026-12-10

### Added & Hardened — AI-VAPT 3.0.0 Final Release
- **Genuine Google Antigravity Integration & OS/Env Isolation (`server/engines/antigravityClient.ts`, `src/components/AiAndReadinessView.tsx`, `server.ts`):**
  - Implemented official `agy` CLI execution (`agy -p ... --output-format stream-json --model ... --effort low|medium|high|xhigh`) with nested `step_update` and terminal `result` NDJSON parsing, Gemini 4 Hydrogen default with `low` reasoning and auto-escalation, and live account/model verification.
  - Completed frontend Google sign-in UX supporting both local browsers and remote GitHub Codespaces (immediate & delayed authorization URL capture, open/copy link, live polling, cancel sign-in, auto-verification on completion, and honest logout re-probing).
  - Enforced strict minimal environment allowlisting (`buildAgyChildEnv`) so unrelated API keys/secrets are never passed to `agy`, spawned every `agy` subprocess inside an ephemeral `0o700` temp directory cleaned up on exit, and added confirmed POSIX process-group termination.
- **Deeply Application-Aware AI-VAPT Assistant with Durable WAL Crash Recovery (`server/engines/assistantEngine.ts`, `src/components/AssistantView.tsx`, `server.ts`):**
  - Delivered multi-step read-only workspace/runtime tools, SSE streaming with cancellation, approval-gated application operations, SHA-256 stale-conflict protection, protected security/research file confirmation, and a durable write-ahead transaction journal (`.ai_vapt_state/assistant_tx_journal.json`) with automatic startup recovery (`recoverIncompleteAssistantTransactionsOnStartup`).
- **Comprehensive AI & ML Security Assessment & Unified Active-Job Lifecycle (`server/engines/aiSecurityAnalyzer.ts`, `server/engines/externalToolRunner.ts`, `server/store.ts`, `server/orchestrator.ts`, `server.ts`):**
  - Implemented 12 controlled behavioral probe categories, isolated Target vs. Evaluator AI credentials, 16 defensive report importers (including `modelscan`, `garak`, `pyrit`, `promptfoo`), and canonical `realpathSync` symlink & sensitive-file confinement for `modelscan`.
  - Unified AI Security evaluations into `state.runs` and `activeJobs` from initiation through finalization with mid-run authorization re-verification and awaited local worker settlement on cancellation, revocation, expiry, or restrictive scope updates.
- **Reproducible Deployment Lockfiles (`uv.lock`, `requirements.lock`):**
  - Generated a genuine complete `uv.lock` via `uv lock` (verified with `uv lock --check`) alongside the 95-package pinned `requirements.lock`.
- **Fail-Closed Engagement Synchronization Before Dispatch & Resume (`server/orchestrator.ts`, `server/engines/strixBridge.ts`):**
  - Blocked `startAssessmentAsync` (`status: "blocked"`, `terminationReason: "engagement_sync_failed"`) and `resumeAssessmentRun` whenever engagement synchronization to the local Python Strix Gateway fails, ensuring no execution or resume request is ever dispatched to an unsynchronized gateway.
- **Removed Post-Rejection Auto-Authorization in Python Gateway (`strix/interface/api.py`, `strix/core/safety/scope_validator.py`):**
  - Removed automatic `authorize_host_scope()` creation after initial scope rejection in `POST /runs`; `create_run` now fails closed immediately with HTTP 403, validates all `additional_authorized_hosts` against the active engagement, and re-validates target and additional hosts on `POST /runs/{run_id}/resume`.
- **Verified Worker Termination on Cancellation & Revocation (`strix/interface/api.py`, `server/orchestrator.ts`, `server.ts`):**
  - Added `_terminate_run_process()` in Python verifying `proc.poll() is not None` after SIGTERM/SIGKILL and returning HTTP 500 when termination fails; updated Node `cancelAssessmentRun`, `cancelRunsForEngagement`, abort handlers, and engagement deletion (`DELETE /api/v2/engagements/:id`) so failed remote worker termination never reports `"cancelled"` and refuses unsafe deletion (HTTP 502).
- **Complete Restrictive Policy Change Detection (`server/engines/bugBountyLifecycle.ts`, `strix/interface/api.py`):**
  - Expanded both Node `applyEngagementScopeUpdate` and Python `_detect_python_scope_reduction` to detect every restrictive policy change (status leaving `approved`, removed assets/domains/ports, added exclusions/restrictions, narrowed `validFrom`/`validUntil`, tightened `automationPolicy` or `engagementMode`, lowered `maxRequestsPerSecond`, enabled `requireHumanDisclosureApproval`) and trigger active run cancellation.
- **Unified Fail-Closed Node & Python Authorization Validity Parity (`strix/core/safety/scope_validator.py`, `server/engines/confidentiality.ts`):**
  - Aligned Node and Python to require `status === "approved"`, `ownerApproval !== false`, non-empty `authorizationRef`, non-empty in-scope assets, mandatory valid non-inverted ISO `validFrom`/`validUntil` within current UTC time, fail-closed explicit empty `allowedPorts: []`, explicit unknown `engagement_id` rejection with zero fallback, and `automationPolicy === "prohibited"` rejection for automated scans.
- **Documented Authorization Parity for Stage 2 Inventory Asset Approval (`server/engines/bugBountyLifecycle.ts`, `server.ts`, `src/components/BugBountyView.tsx`):**
  - Required a documented `authorizationNote` (>= 6 chars) whenever approving a discovered inventory asset into `inScopeAssets`, logged the approval in `scopeHistory`, and triggered active run cancellation when an asset is excluded.
- **Deployment Script Fail-Loud Hardening (`setup.sh`, `ai-vapt.sh`, `Dockerfile`, `Dockerfile.console`, `Dockerfile.gateway`, `docker-compose.yml`, `.devcontainer/devcontainer.json`):**
  - Removed silent dependency-install fallbacks in `setup.sh` and updated `ai-vapt.sh` to abort startup when `.venv` exists and the Local Python Strix Gateway crashes or fails its `/health` check (unless `--console-only` is passed).

---

## [2.8.0] — 2026-12-08

### Added & Fixed — Complete Editable Scope Management, Live Sandbox Tool Probing & Connected 8-Stage Workspace
- **Complete Editable Scope & Engagement Management (`src/components/ScopeManagerPanel.tsx`, `server/engines/bugBountyLifecycle.ts`, `server/engines/confidentiality.ts`, `server.ts`, `strix/core/safety/scope_validator.py`, `strix/interface/api.py`):**
  - Added full CRUD, interactive asset/exclusion/port/domain/validity-date editing, duplicate, JSON import (as draft) & export, search/filter, effective scope & policy preview, and auditable `scopeHistory` modification logs across Node and Python.
  - Enforced fail-closed validity windows (rejecting missing, malformed, inverted, future, or expired dates and `archived` status), permitted port enforcement across local and external targets, documented `authorizationNote` checks for scope expansions/exclusion removals, blocking Stage 2 asset approvals from overriding active exclusions, and immediate revocation with active run cancellation (`cancelRunsForEngagement`).
- **Authoritative Strix Agent Hierarchy & System Metrics (`strix/interface/schemas.py`, `strix/interface/api.py`, `server/engines/strixBridge.ts`, `src/components/LiveOperationsView.tsx`):**
  - Added stdlib-based `extract_authoritative_agent_hierarchy()` and `collect_runtime_system_metrics()` to Python `RunStatus` without fabricating subagent trees, and surfaced `agentHierarchySource` and Python/host `systemMetrics` in Live Operations.
- **Security Tool Manager Sandbox Probing & Engagement-Aware Policy (`server/engines/toolManager.ts`, `src/components/ToolManagerView.tsx`):**
  - Replaced hardcoded `sandboxLiveVerified = false` with genuine batched isolated Docker sandbox probing (`--network=none --read-only --memory=256m --cpus=1`) reporting honest `sandboxProbeStatus`, strictly separated functional synthetic-fixture checks (`verified_in_lab`) from version-only checks (`version_detected`), and added engagement-aware policy evaluation (`GET /api/v2/tools?engagementId=...`).
- **Connected 8-Stage Bug Bounty Workspace (`src/components/BugBountyView.tsx`, `src/components/AssessmentStudioView.tsx`, `src/App.tsx`):**
  - Wired Stages 1–8 directly to live runs bound to the active engagement (Stage 4 live GAP-1 prioritized queue, Stage 5 linked runs & quick launch, Stage 6 SHA-256 evidence verification, Stage 7 scoped disclosure human-review queue, Stage 8 triage/retest) and labeled `statusSource` so manual stage updates are never confused with automated execution.

---

## [2.7.0] — 2026-12-07

### Added & Fixed — Local Strix Parity, Security Tool Manager & 8-Stage Bug Bounty Workspace
- **P0 Local Strix Regression & Deployment Hardening (`tests/test_ai_vapt_core_regressions.py`, `Dockerfile.gateway`, `Dockerfile.console`, `Dockerfile`, `.devcontainer/devcontainer.json`, `setup.sh`, `ai-vapt.sh`):**
  - Fixed GAP-2 regression test signatures to match exact `DecisionEngine` method contracts (`record_alternative_dispatched`, `record_alternative_tool_started`, `record_alternative_tool_completed`) without altering validated GAP-1/GAP-2 algorithms; added stdlib AST contract and twin-Dockerfile sync assertions.
  - Added `docker.io` CLI to `Dockerfile.gateway` so sandbox Docker availability checks succeed when `/var/run/docker.sock` is mounted; copied `containers/Dockerfile.sandbox` into `Dockerfile.console` / `Dockerfile`; enforced explicit `"visibility": "private"` on forwarded Codespaces ports (`3000`, `3001`, `8000`, `8080`).
- **Unified Multi-Runtime Security Tool Manager & 12 Defensive Report Importers (`server/engines/toolManager.ts`, `server/engines/reportImporters.ts`, `src/components/ToolManagerView.tsx`):**
  - Added 19-tool multi-runtime inventory probing Application Host CLIs (distinguishing Go ProjectDiscovery `httpx` vs Python `httpx`), inspecting `containers/Dockerfile.sandbox`, separating availability from permission, supporting offline synthetic lab-fixture self-verification (`readelf`, `strings`), and enforcing a fail-closed lab-only execution guard.
  - Added XXE-safe, secret-redacting, SHA-256-digesting report importers for Nuclei JSON/JSONL, OWASP ZAP JSON/XML, Subfinder JSON/TXT, ffuf JSON, Nmap XML, sqlmap defensive summaries, Ghidra headless JSON/SARIF, httpx JSONL, Katana JSONL, Burp XML, and Caido/HAR. Imported findings start `unverified` and discovered assets start `unapproved`.
- **Complete 8-Stage Authorized Bug Bounty Lifecycle (`server/engines/bugBountyLifecycle.ts`, `server/store.ts`, `server.ts`, `src/components/BugBountyView.tsx`):**
  - Implemented persistent 8-stage lifecycle tracking (`scope_and_rules`, `asset_inventory`, `application_mapping`, `prioritization`, `security_assessment`, `evidence_validation`, `reporting`, `triage_and_retest`), engagement modes (`manual` | `artifact_only` | `controlled_local_lab`), fail-closed policy enforcement on edits/transitions/resume, Stage 2 explicit asset approval queue, Stage 3 OpenAPI/GraphQL/route mapping with explicit coverage unknowns, and Stage 8 triage/retest tracking.
- **Research Visualization Parity (`src/components/Gap2DecisionDag.tsx`, `src/components/LiveOperationsView.tsx`, `server/engines/strixBridge.ts`):**
  - Removed the 24-node truncation in `Gap2DecisionDag` in favor of full pagination (`PAGE_SIZE = 24`), separated genuine causal GAP-2 pivot edges from optional non-causal rank-order links (`Show Rank Order`), exposed `GAP-1-validated` vs `GAP-1-v2-generalized` provenance, and added the authoritative Agent Hierarchy panel backed strictly by Strix gateway records.

---

## [2.6.0] — 2026-12-07

### Added & Fixed — Core Integration, Research Visualization & Deployment Perfection
- **Full v1.7.1 Strix Bridge & Exact Resume Contract (`server/engines/strixBridge.ts`, `server/orchestrator.ts`, `server.ts`, `src/lib/api.ts`):**
  - Mapped all rich v1.7.1 Python `RunStatus` and `CandidateSchema` fields without fabricating unmeasured values (`progressMeasured`, 9-state `verificationStates`, `openPorts`, `scanMatrix`, `spiderStats`, `liveComponents`, `processExitCode`, `exitCodeInterpretation`, `activeDurationSeconds`, `wallClockDurationSeconds`, candidate `exploitViable`, `reasoning`, `cweId`, `owaspCategory`, `toolSelected`, `toolInvocationId`, `httpStatus`, `verificationState`, `stateTransitionReason`, `agentAssignment`).
  - Aligned `buildStrixResumePayload()` with Python `ResumeRunRequest` (`provider`, `model`, `api_key`, `api_base`, `max_turns`, `additional_authorized_hosts`) and wired actionable provider/model/turns override controls into Live Operations.
- **Interactive GAP-2 Decision-Pivoting Graph & Live Operations Parity (`src/components/Gap2DecisionDag.tsx`, `src/components/LiveOperationsView.tsx`):**
  - Added interactive SVG DAG for GAP-2 decision-pivoting telemetry with `All Surface` / `Found Only` / `Pivots` filters, zoom/expand controls, dashed amber pivot redirection edges, and clickable **Node Detail Inspector Drawer** displaying score, usability rank, exploit viability, probe audit fields, reasoning, and linked GAP-2 trace events.
  - Added Run Facts strip (Started UTC, live `HH:MM:SS` elapsed clock, Active Agent/Task, Execution Proof/Exit), 9-state Findings by Verification State breakdown, actionable Resume card, conditional authoritative Recon panels (Scan Matrix + Spider stats, Open Ports, Live SCA Inventory), and filtered Event Log.
- **Non-Blocking Async Execution & Store Performance (`server/engines/externalToolRunner.ts`, `server/engines/readiness.ts`, `server/store.ts`, `server/orchestrator.ts`):**
  - Converted external security CLI execution (`readelf`, `strings`, `semgrep`, `trivy`, `bandit`, `gitleaks`) from blocking `execFileSync` to async `execFile` with `AbortSignal` cancellation, bounded concurrency (`2`), 15s detection TTL cache, and live per-tool SSE updates.
  - Converted host/Docker readiness probes to concurrent async `execFile` with 5s TTL cache (`?refresh=1` bypass) and added coalesced async state saving (`scheduleSaveState`) plus bounded trace/event retention.
- **Multi-Provider Model Discovery & Tool-Calling Verification (`server/engines/aiProviderClient.ts`, `server.ts`, `src/components/AiAndReadinessView.tsx`):**
  - Added live `POST /api/v2/ai/providers/:id/models` discovery (Ollama `/api/tags`, OpenRouter/OpenAI/Anthropic/Gemini `/models` with free-tier filtering) and `POST /api/v2/ai/providers/:id/verify-tools` structured function-calling verification probe.
- **Deployment & Regression Test Fixes (`Dockerfile.gateway`, `docker-compose.yml`, `docker-compose.dind.yml`, `tests/test_ai_vapt_core_regressions.py`, `setup.sh`, `ai-vapt.sh`):**
  - Fixed missing `COPY scripts/tui_sidecar_hook.py ./scripts/tui_sidecar_hook.py` in `Dockerfile.gateway` required by Hatchling wheel builds.
  - Added console `healthcheck`, `DOCKER_HOST` passthrough, Codespaces-safe `mem_limit` caps in `docker-compose.yml`, optional `docker-compose.dind.yml` override, and updated Python regression tests to match exact GAP-2 enums (`Outcome.FAIL_TIMEOUT`, `Outcome.FAIL_BLOCKED`, `PivotActionType.REDIRECT`) and pivot verification invariants.

---

## [2.3.0] — 2026-12-06

### Fixed & Hardened — Core Defensive Security Depth, Local-First Usability & Deployment Validation
- **Trusted Local Single-User Default with Optional Settings Authentication (`server/engines/auth.ts`, `server.ts`, `AiAndReadinessView.tsx`, `docker-compose.yml`, `.env.example`, `ai-vapt.sh`):**
  - Application login is disabled by default for trusted local single-user operation (`AI_VAPT_HOST=127.0.0.1`, `AI_VAPT_REQUIRE_AUTH=0`) with one-click optional passcode authentication in Settings (**AI & Readiness**), while automatically enforcing authentication on bare non-loopback network binds (`0.0.0.0`) and preserving internal Console ↔ Python Strix IPC authentication (`internal_bridge.token`), target authorization, and scope enforcement at all times.
  - Wired `app.listen(PORT, resolveConfiguredBindHost())` so `AI_VAPT_HOST` / `HOST` is honored consistently across local, Docker, and Codespaces environments.
- **Deepened Multi-Domain Defensive Assessment Engines & Cross-Domain Correlation (`server/engines/sourceAnalyzer.ts`, `binaryAnalyzer.ts`, `mobileAnalyzer.ts`, `apiAndDevSecOpsAnalyzer.ts`, `containerAndCloudAnalyzer.ts`, `correlationEngine.ts`):**
  - Expanded SAST to 23+ multi-language defensive rules (SSRF, XXE, SSTI, NoSQLi, prototype pollution, open redirect, mass assignment, weak PRNG, cookie flags, timing-unsafe comparison, C/C++ memory sinks, log injection), added Shannon-entropy generic secret detection + Stripe/Slack/SendGrid/JWT secret signatures, and expanded offline SCA/SBOM support (`package-lock.json`, `pyproject.toml`, `Gemfile.lock` + 23 offline CVEs).
  - Deepened Binary/Firmware (ELF `RPATH`/`FORTIFY_SOURCE`, PE Control Flow Guard & HighEntropyVA, Mach-O `LC_CODE_SIGNATURE`/`MH_ALLOW_STACK_EXECUTION`, firmware embedded ELF carving & cleartext/telnet checks) and Mobile (compiled binary Android AXML UTF-16LE string-pool extraction, Apple `bplist00` parsing, `network_security_config` user CA trust, APK signing presence, SSL error `proceed()` bypass, and embedded native `.so` ELF hardening delegation).
  - Deepened API Security (OpenAPI BOLA/IDOR candidate object-ID routes, mass-assignment permissive schemas, Swagger 2.0 cleartext HTTP), DevSecOps (GitLab CI DinD TLS & `allow_failure: true` on security scans, GitHub Actions `self-hosted` PR runners), and Container/Cloud IaC (multi-stage Dockerfile `USER` accuracy, `chmod 777`/SUID, exposed Compose DB ports, GCP/Azure public storage, K8s wildcard RBAC & `readOnlyRootFilesystem`).
  - Added deterministic cross-domain vulnerability deduplication and correlation (`server/engines/correlationEngine.ts`), surfaced in Findings Workbench and Markdown reports.
- **Node ↔ Python Engagement Synchronization & Scope Parity (`strix/core/safety/scope_validator.py`, `strix/interface/api.py`, `server/engines/strixBridge.ts`, `server/orchestrator.ts`, `server.ts`):**
  - Added port `3001` (OWASP Juice Shop non-conflicting lab port) to `scope_validator.py` built-in `default-local` and default `allowed_ports`.
  - Enforced fail-closed exclusion checks (`excluded_hosts` / `out_of_scope_exclusions`) and engagement approval/revocation checks in `scope_validator.py` for both local and external targets.
  - Synchronized Node engagements to the Python Strix Gateway (`POST /engagements` upsert) on creation, update, and before every bridged run launch.
- **Authoritative Python Gateway Readiness Alignment (`server/engines/readiness.ts`):**
  - When the local Python Strix Gateway responds with `/system/readiness`, Node honors Python's authoritative `autonomous_ready`, `lightweight_ready`, Docker daemon connectivity (`daemon_connected`), and sandbox image availability (`image_available`) instead of overriding them with local host probes.
- **Eliminated Fabricated Telemetry Defaults & Completed Python AI Accounting (`server/engines/strixBridge.ts`, `evidenceAndGap.ts`, `reportingEngine.ts`, `orchestrator.ts`, `LiveOperationsView.tsx`, `FindingsWorkbenchView.tsx`, `strix/interface/schemas.py`):**
  - Removed fallback default CVSS (`5.0`/`6.5`), confidence (`85`/`65`/`92`), and fabricated timestamps (`new Date().toISOString()`) when Python Strix does not report them; UI and exports render `Unmeasured` / `—`.
  - Added `llm_usage` to Python `RunStatus`, accumulated measured Python token/cost deltas into `state.aiProviders`, marked unmeasured backend usage honestly (`usageMeasured: false` → `"Unmeasured"`), and enforced monthly USD budget caps before launching bridged Strix runs.
- **Honest Defensive Agent Role Execution Bindings (`server/store.ts`, `server/orchestrator.ts`, `AiAndReadinessView.tsx`):**
  - Labeled every configurable defensive role explicitly with its real execution binding (`strix_dispatch_config`, `strix_prompt_directive`, `deterministic_pipeline_stage`, `post_scan_ai_stage`, `disclosure_prompt_framing`) and `executesIndependentWorker: false`, and wired `evidence_verifier` cleanly into Stage 3 verification.
- **Original Evidence Integrity Preservation (`server/engines/evidenceAndGap.ts`, `strixBridge.ts`, `reportingEngine.ts`, `FindingsWorkbenchView.tsx`):**
  - Preserved original engine `evidence_hash` and `evidence_hash_type` alongside local SHA-256 evidence envelope digests across runtime verification (`/verify`), Findings Workbench inspector, SARIF 2.1.0, CSV, Markdown, HTML, and Responsible Disclosure drafts.
- **Interrupted Execution Recovery & Resume Lifecycle Control (`server/store.ts`, `server/orchestrator.ts`, `server/engines/strixBridge.ts`, `server.ts`, `LiveOperationsView.tsx`):**
  - Added startup recovery (`recoverInterruptedRunsOnStartup()`) that inspects in-flight runs across restarts, reattaches polling to still-active Python Strix runs, harvests completed results, or marks orphaned runs cleanly interrupted.
  - Wired `POST /api/v2/runs/:id/resume` and Live Operations **Resume Run** button for resumable bridged Strix runs (`POST /runs/{id}/resume`).
- **Deployment Packaging, Lockfile & Clean Release Audit (`Dockerfile`, `Dockerfile.gateway`, `.devcontainer/`, `setup.sh`, `package-lock.json`, `scripts/build_and_verify_release.py`):**
  - Generated real `package-lock.json` via `npm install --package-lock-only`, added Yarn GPG cleanup and base prerequisite checks to `setup.sh`, verified Node 22 native TypeScript server execution in `Dockerfile`, added `.aistudio/`/`*.enc.json`/`*.token` exclusions to `.gitignore`/`.dockerignore`, and added a programmatic clean release ZIP builder and auditor (`scripts/build_and_verify_release.py`).

---

## [2.2.0] — 2026-12-05

### Added & Fixed — Local-First Integration & Reliability Fix
- **Zero-Subscription Local-First IPC (`server/engines/internalAuth.ts`, `strix/interface/auth.py`):** Automatically provisions a `0600` local shared internal token (`.ai_vapt_state/internal_bridge.token`) so the Operations Console and local Python Strix Gateway authenticate seamlessly with timing-safe verification—no commercial Strix subscription or manual Strix API key required.
- **Exact Python Strix Gateway API Contract Alignment (`server/engines/strixBridge.ts`, `server/orchestrator.ts`):**
  - Replaced incompatible payload keys with exact `strix/interface/schemas.py` `RunRequest` fields (`mode: "autonomous" | "lightweight"`, `target_url`, `target_scope_acknowledged`, `max_attempts`, `engagement_id`, `additional_authorized_hosts`, `max_turns`, `instruction`, and active/role AI provider configuration) so runs never silently default to `"simulation"`.
  - Mapped all 16 Python `RunStatus` literals (`completed_with_findings`, `blocked`, `provider_blocked`, `aborted`, `failed_infrastructure`, `failed_agent`, `interrupted`, `partial`, `paused_provider_limit`, `paused_execution_limit`, `cancelled`, `stopped`, `queued`, `running`) and removed hardcoded fallback progress percentages.
  - Added resilient 3-retry polling, authoritative GAP-1 candidate states/attempts, deduplicated genuine GAP-2 verified pivots (`pivot_executed === true`), active agent/turn/tool execution telemetry, evidence-preserving cancellation harvest, and live `POST /settings/llm` synchronization when saving providers or coordinator settings.
- **Configurable Defensive Agent Roles (`server/store.ts`, `server.ts`, `AiAndReadinessView.tsx`):** Added 5 persistent defensive roles (`Assessment Coordinator`, `Defensive Security Reviewer`, `Evidence & Integrity Verifier`, `Remediation Architect`, `Reporting & Disclosure Drafter`) with provider assignment, optional model override, reasoning effort, token/turn bounds, and locked inheritance of engagement scope, confidentiality redaction, budget caps, and human disclosure approval.
- **Auto-Managed Local AES-256-GCM Credential Vault (`server/engines/credentialVault.ts`):** Supports `AI_VAPT_VAULT_SECRET`, automatic `0600` local `.ai_vapt_state/.vault.key` for opt-in encrypted persistence, or RAM-only mode.
- **Live Findings & Evidence Preservation (`LiveOperationsView.tsx`, `FindingsWorkbenchView.tsx`, `reportingEngine.ts`):** Preserves `reproducibleRequest`, `parameter`, `demonstratedImpact`, `executionKind`, and `dynamicVerificationStatus` across Live Operations preview, Findings Workbench inspector, SARIF 2.1.0, Markdown, HTML, CSV, and Responsible Disclosure drafts.
- **Deployment, Codespaces & Port Conflict Fixes:**
  - Moved OWASP Juice Shop default port from `3000` to `3001` (`juice-shop.sh`, `strix/interface/api.py` `default-local` `allowed_ports`, `docker-compose.yml`, `.devcontainer/devcontainer.json`) to eliminate collision with the Operations Console on port `3000`.
  - Fixed `.devcontainer/devcontainer.json` Docker-in-Docker feature tag (`docker-in-docker:2`), preserved Yarn GPG fix + Node 22 + `uv` in `.devcontainer/Dockerfile`, added `Dockerfile.gateway` and `.dockerignore`, upgraded `docker-compose.yml` to a 2-service local stack (`ai-vapt-console` + `strix-gateway` + optional `lab` profile), and unified `setup.sh` / `ai-vapt.sh` / `start.sh` / `stop.sh`.

---

## [2.1.0] — 2026-12-05

### Added — Integration, Live Execution & Production Readiness
- **Live Assessment Operations Center (`LiveOperationsView.tsx`):** Added real-time backend telemetry streaming (`GET /api/v2/runs/:id/stream` via authenticated SSE), browser-refresh reconnect (`?tab=live&run=<id>`), live elapsed timer, worker activity table, tool execution summaries, GAP-1 prioritized candidate queue with algorithm provenance (`GAP-1-validated` vs `GAP-1-v2-generalized`), GAP-2 bounded state machine events (`PIVOT_VERIFIED` counted strictly after verified fallback tool execution), host/process resource usage, AI token/USD accounting, and active **Stop Run** / **Delete Record** controls.
- **Python Strix Gateway Bridge (`server/engines/strixBridge.ts`):** Connected the React Operations Console directly to the preserved Python Strix Gateway (`strix/interface/api.py`) for authorized dynamic Web VAPT (`strix_dynamic` and `strix_lightweight`), with live polling and stop propagation.
- **Honest Web VAPT Preflight & Deep Runtime Readiness (`server/engines/readiness.ts`):** Verified actual Docker daemon connectivity (`docker info`), Strix sandbox image presence (`docker image inspect`), Python `>=3.12`, and live Strix Gateway reachability. Dynamic Web VAPT blocks honestly when external infrastructure is absent, and static reviews are explicitly tagged `static_review_only`.
- **Operator Auth, RBAC & Encrypted Credential Vault (`server/engines/auth.ts`, `credentialVault.ts`):** Added server-side `admin`/`operator`/`viewer` RBAC middleware, `scrypt` passcode hashing, first-run inline admin bootstrap, in-memory Bearer sessions, cross-origin mutation protection, and optional AES-256-GCM server-side provider credential vault (`AI_VAPT_VAULT_SECRET`).
- **6-Provider AI Client & SSRF Hardening (`server/engines/aiProviderClient.ts`, `confidentiality.ts`):** Added real Anthropic `/messages` and OpenAI-compatible adapters across OpenRouter, OpenAI, Anthropic, Gemini, Ollama, and Custom Cloud-Hosted providers with **Test Connectivity** and **Verify Live Inference** probes, fail-closed SSRF base URL validation, monthly USD budget enforcement, token/spend tracking, and `localOnlyForSensitiveArtifacts`.
- **Clean Workspace History Separation:** Removed auto-seeded `run-baseline-lab-01` demo findings on clean workspaces and added explicit **All / Assessments / Lab Fixtures** filters across Overview and Findings Workbench.
- **Unified Launchers, Codespaces & Root Docker Packaging:** Unified `./ai-vapt.sh`, `./start.sh`, `./stop.sh`, and `./setup.sh` to manage both the AI-VAPT 2.1 Console (port 3000) and Python Strix Gateway (port 8000); added Node.js 22 LTS to `.devcontainer/Dockerfile` (preserving Yarn GPG fix); updated `.devcontainer/devcontainer.json` ports (`3000`, `8000`, `8080`) and resilient `postCreateCommand`; added root `Dockerfile` and `docker-compose.yml` while keeping `containers/Dockerfile` intact.

---

## [2.0.0] — 2026-12-04

### Added — Unified Multi-Domain AppSec Platform
- **10-Domain Assessment Architecture:** Expanded AI-VAPT into a unified security assessment platform spanning Web Application VAPT, API Security (OpenAPI 3.x / Swagger 2.0 & GraphQL SDL), Bug Bounty Workspace, Source-Code Security (SAST, secret detection, SCA, CycloneDX 1.5 SBOM), Desktop Software static hardening, Mobile Application static analysis (Android APK / `AndroidManifest.xml` & iOS IPA / `Info.plist`), Binary & Firmware static inspection (ELF, PE/PE32+, Mach-O, SquashFS/U-Boot), Container & Supply-Chain auditing (Dockerfile & `docker-compose`), Cloud & IaC read-only auditing (Terraform, Kubernetes, AWS IAM), and DevSecOps CI/CD workflow linting.
- **Redesigned Modern Operations Console:** Built a React 19 + TypeScript + Tailwind CSS v4 frontend served on port 3000 with 6 focused modules (Overview, Assessment Studio, Findings Workbench, Bug Bounty Workspace, Reports & Diff, AI & Readiness), Light/Dark mode, Recharts severity analytics, SHA-256 evidence verification, and responsive mobile drawer layout.
- **Bug Bounty Governance & Responsible Disclosure:** Added structured program engagement management (HackerOne, Bugcrowd, Intigriti, YesWeHack, Independent VDP), fail-closed SSRF/metadata/scope/exclusion validation, rate-limit and automation-policy enforcement, finding deduplication, and human-review-gated disclosure drafting.
- **Confidentiality Controls & Redaction:** Implemented pre-egress secret, PII, and internal IP redaction before optional remote AI triage, alongside runtime-only in-memory API key storage (`0600` local state files store no secrets).
- **Multi-Format Reporting & Run Diffing:** Added SARIF 2.1.0, CycloneDX 1.5 SBOM, HTML, Markdown, CSV, JSON exports, and fingerprint-based historical run comparison.
- **Python 3.12 Parity & Documentation:** Added `strix/core/appsec/unified_scanner.py` with unit tests (`tests/test_ai_vapt_2_appsec.py`), plus `docs/AI_VAPT_2_ARCHITECTURE.md`, `docs/AI_VAPT_2_CAPABILITY_MATRIX.md`, and `docs/AI_VAPT_2_USER_GUIDE.md`.

### Preserved
- Preserved all existing `strix/` Python autonomous pentesting modules, GAP-1 (`GAP-1-validated`) and GAP-2 engines, `.devcontainer/Dockerfile` and `.devcontainer/devcontainer.json` Codespaces Docker-in-Docker setup, and `./ai-vapt.sh`.

---

## [1.7.1] — 2026-12-02

### Added & Improved
- **External Target Scope Management:** Added frontend and backend support for configuring authorized external hosts/subdomains, plus live HTTP status reachability preflight probes (`scope_validator.py`) and stack-aware candidate generation (`exploit_assessor.py`).
- **Dynamic Context Window & Wall-Clock Scaling:** Replaced static compaction thresholds with dynamic model context-window scaling and scaled autonomous wall-clock limits (up to 6 hours for 500-turn deep assessments) to prevent premature timeouts on remote cloud-hosted LLMs.
- **GitHub Codespaces Docker-in-Docker:** Added `ghcr.io/devcontainers/features/docker-in-docker:4` and `uv sync --frozen` to `.devcontainer/devcontainer.json` for out-of-the-box autonomous Docker execution in Codespaces.
- **Automated Fresh-System Provisioning (`setup.sh`):** Automatically checks and installs missing `uv`, Python 3.12+, and Docker Engine (on Linux with `sudo`/root) and starts the Docker daemon before pulling `ghcr.io/usestrix/strix-sandbox:1.3.0`.
- **Report Mitigation Filtering (`strix/report/builder.py`):** Improved fallback mitigation selection when target endpoints are unreachable.

### Verified
- **Full Test Suite (`pytest`):** `3,014 passed, 4 skipped, 3 xfailed`.
- **Linter (`ruff check .`):** `All checks passed!`.

---

## [1.7.0-rc1] — 2026-11-16

### Release Overview
**AI-VAPT 1.7.0 Release Candidate 1 (RC1)** marks the completion of the full autonomous security testing platform. AI-VAPT combines the Strix multi-agent penetration testing engine with Guided Attack Planning (GAP-1) for exploit candidate prioritization and Bounded Dynamic Pivoting (GAP-2) for adaptive execution.

### Added
- **Autonomous Multi-Agent Runner Integration:** Full integration with Strix multi-agent execution loop (`strix.core.runner`) operating within containerized Docker sandboxes (`ghcr.io/usestrix/strix-sandbox:1.3.0`).
- **GAP-1 Exploit Triage Engine:** Real-time attack surface profiling, stack discovery (`GENERIC_WEB`, `PHP_NGINX`), and exploit viability scoring to prioritize vulnerability candidates before agent dispatch.
- **GAP-2 Adaptive Execution & Bounded State Machine:** Failure tracking ($k \le 2$), candidate state transitions, probe outcome recording, and dynamic guidance towards uninvestigated candidates.
- **Completion Guard (`finish_scan`):** Strict completion gate that forbids premature scan termination while uninvestigated GAP-1 candidates remain in the queue.
- **Multi-Provider LLM Architecture:** Unified routing and in-memory credential storage across 6 provider categories:
  - Cloud Hosted / Custom (OpenAI-compatible endpoints: vLLM, llama.cpp, Kaggle/Cloudflare Quick Tunnels). **Live-Tested** in Phase D (`run-9542b3d7`).
  - OpenRouter (Multi-model hub: NVIDIA Nemotron 3.5 Super VL, DeepSeek R1, Llama 3.3 70B). **Live Preflight Validated**.
  - Google Gemini (Gemini 2.0 Flash, Gemini 1.5 Pro). **Unit & Contract Tested**.
  - Anthropic Claude (Claude 3.5 Sonnet, Claude 3.7 Sonnet). **Unit & Contract Tested**.
  - OpenAI (GPT-4o, GPT-4o-mini). **Unit & Contract Tested**.
  - Local Ollama (Qwen 2.5 Coder, Llama 3.1). **Local Mock & Connectivity Tested**.
- **In-Memory Credential Security (`strix/core/runtime_credentials.py`):** Ephemeral runtime credential storage that never writes API keys to disk and masks secrets in UI, API responses, and logs.
- **Multi-Format Reporting:** Comprehensive executive HTML reports with SHA-256 evidence hashes, PDF summaries, SARIF v2.1.0 compliant records, and machine-readable JSON.
- **Single-Page Operations Console:** Lightweight vanilla JS/HTML/CSS dashboard with live DAG visualization, real-time SSE progress, provider management, and historical run inspection.
- **State Hydration and Scan Resumption:** Robust state recovery via SQLite `agents.db` and coordinator snapshots, allowing interrupted or paused scans to resume without losing evidence.

### Fixed & Remediated
- **DEF-01:** Corrected false security assurance in scan category reporting by distinguishing unexamined categories from tested-clean categories.
- **DEF-02:** Corrected GAP-2 pivot accounting in HTML reports to accurately distinguish executed pivots from attempted probes.
- **DEF-03:** Added explicit multi-host and subdomain target scope enforcement to prevent out-of-scope requests.
- **DEF-04:** Eliminated synthetic request/response fallbacks in reports, enforcing cryptographic SHA-256 verification of genuine HTTP bytes.
- **DEF-05:** Restored strict Mypy type-checking across all 178 source files without module-level exclusions.
- **Timer Recovery:** Fixed elapsed timer behavior so duration freezes accurately upon pause or completion without runaway client-side timers.

### Verified in Live Assessment
- **Authoritative Phase D Assessment (`run-9542b3d7`):** Completed a fresh autonomous assessment against local OWASP Juice Shop v17.1.1 using Cloud Hosted Qwen3-Coder (`kaggle-model-deep`):
  - 100% GAP-1 queue completion (6 of 6 candidates investigated).
  - 5 validated security conditions (robots.txt disclosure, /ftp directory exposure, permissive wildcard CORS, missing security headers, missing CSP).
  - 1 confirmed negative condition (client-side DOM sink absence).
  - 0 uninvestigated candidates remaining (`not_tested: 0`).
  - Active duration of 1,100.5 seconds over 41 turns across 2 execution segments (Segment 1: 25 turns under initial turn budget; Segment 2: 16 turns under 45-turn resume limit; engine supports configurable limits up to 500 turns).
- **Test Suite Verification:**
  - Platform-wide Test Suite: 2,880 passed, 1 skipped, 3 xfailed across 2,884 collected tests.
  - Phase C Targeted Regression Suite: 221 passed, 1 skipped across all phase and defect remediation tests.
  - Core Phase & Provider Sub-Suite: 177 passed, 1 skipped across core phase contract tests.

### Known Limitations & Operational Qualifications
- **GAP-2 Alternative-Probe Fallback Pivoting:** Fallback alternative-probe pivoting was not triggered in the Phase D Juice Shop assessment because all targeted endpoints responded deterministically without network faults. Fallback pivoting remains verified under the lightweight scanner engine (`run-767ba9da`).
- **Configuration vs. Exploitation:** Validated Phase D findings represent configuration observations (wildcard CORS without credentials, missing security headers, directory indexing) and must not be presented as weaponized RCE exploits.
- **Ephemeral Remote Tunnels:** Cloudflare Quick Tunnel URLs (`[temporary Cloudflare tunnel endpoint]`) used for Cloud Hosted inference are ephemeral and require an active tunnel session.
- **Static Analysis Baseline:** Bandit reports 73 medium-severity findings (71 B310 URL audit warnings inherent to automated pentest tools, 2 B104 interface bindings) and 150 low-severity findings. Zero high-severity findings exist.
