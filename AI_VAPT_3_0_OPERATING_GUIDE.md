# AI-VAPT 3.0 — Complete Operating Guide

**AI-VAPT 3.0** is a local-first, authorized cybersecurity and AI security assessment platform built on top of the validated AI-VAPT 1.0 Strix engine (preserving GAP-1 and GAP-2 research algorithms) and AI-VAPT 2.0 multi-domain assessment platform, enhanced with:

1. **Google Antigravity Integration (Google Account Auth First & Gemini 4 Hydrogen)**
2. **Deeply Integrated AI-VAPT Application Assistant**
3. **Comprehensive AI & Machine-Learning Security Assessment**

---

## 1. Security & Access Model

- **Local-First Default**: Binds to `127.0.0.1:3000` with optional UI authentication disabled by default for trusted single-user operation.
- **Optional UI Authentication**: Enable a salted PBKDF2-HMAC-SHA256 passcode in **AI & Readiness → Optional Authentication** whenever exposing the UI on a shared network.
- **Automatic Internal IPC Authentication**: Express-to-Python Strix gateway communication uses an auto-generated `0600` shared secret token without requiring any manual Strix commercial subscription or API key.
- **Pre-Egress Confidentiality Guard**: Secrets (API keys, private keys, JWTs, DB URLs), PII/emails, and RFC 1918 internal IPs are redacted before any external cloud AI call; optional **Local-Only Mode** restricts inference strictly to local Ollama.

---

## 2. Deployment & Environment Setup

### 2.1 Linux / WSL2 Local Installation
```bash
bash setup.sh
bash ai-vapt.sh start
```
- **Node.js**: 20+ (`npm ci` / `npm install` synchronized with `package-lock.json`)
- **Python**: 3.12+ recommended for full local Strix gateway (`.venv`, installed deterministically from PyPI-pinned `requirements.lock` + `pyproject.toml`); Python 3.11 stdlib is supported for core GAP-1/GAP-2 verification tests.
- **Docker**: Required only for containerized Strix dynamic penetration testing sandboxes (`docker-compose.yml` / `containers/Dockerfile.sandbox`). Static analyzers, AI Security evaluators, Assistant, and GAP-1/GAP-2 pipelines operate without Docker.

### 2.2 GitHub Codespaces (4 vCPU, 16 GB RAM, Docker-in-Docker)
- Devcontainer configuration lives in `.devcontainer/devcontainer.json` and `.devcontainer/Dockerfile` with Docker-in-Docker enabled.
- Inside Codespaces, verify Docker daemon availability with `docker info`, run `bash setup.sh`, then start the platform on port `3000` (auto-forwarded).
- For resource-constrained 4 vCPU / 16 GB RAM Codespaces, prefer cloud/Google-authenticated inference or lightweight quantized local Ollama models (`<= 7B` parameters) rather than heavy local models.

---

## 3. Google Antigravity Integration (Google Auth First & Gemini 4 Hydrogen)

Google Antigravity operates as a **Google-Authenticated Agent Runtime** (`providerKind: "agent_runtime"`). Manual Gemini API keys are intentionally excluded from the Antigravity configuration. Production `agy` subprocesses require a genuine OS filesystem sandbox (Linux bubblewrap/`bwrap` or an equivalent configured through `AI_VAPT_AGY_SANDBOX_BIN`); the application refuses live CLI execution if no sandbox is available.

### 3.1 Supported Official Authentication Channels (`https://antigravity.google/docs/`)
1. **Official Antigravity CLI (`agy`) with Google Account**:
   ```bash
   agy          # Sign in interactively via your Google Account
   agy models   # Verify active Google Account access & live available models
   ```
   When `agy` is authenticated on the host, AI-VAPT discovers live models via `agy models` and streams headless agent turns via `agy -p <prompt> --output-format stream-json --model <model> --effort <low|medium|high|xhigh> [--add-dir <workspace>]` through the OS sandbox using safe `execFile`/`spawn` (no shell interpolation) with `AbortController` cancellation support. The console can start official sign-in, display delayed authorization URLs, poll completion, cancel the process, and verify logout.
2. **Headless Google Cloud ADC (`AGY_ADC_AUTH=1` / Vertex AI)**:
   ```bash
   gcloud auth application-default login
   gcloud config set project <YOUR_GCP_PROJECT_ID>
   ```
   Works with both `AGY_ADC_AUTH=1 agy` (when `agy` CLI is installed) and Vertex AI Generative Language API.
3. **No embedded browser-token handoff**:
   AI-VAPT does not request copied browser cookies, OAuth bearer tokens, or restricted authentication material. Use the official `agy` sign-in flow on the host, or configure Google Cloud ADC for headless execution. The console only probes the official host session and asks the operator to verify live account/model access.

> **Strict Honesty**: Ordinary `GEMINI_API_KEY` inference is NEVER substituted as genuine Google Antigravity. If you want standard API-key Gemini access, configure the separate **Google Gemini API** provider instead. Because AI-VAPT is a local single-user workbench without a centralized Google OAuth client secret, it does not fake a browser "Sign in with Google" popup or ask the operator to extract a token from one.

### 3.2 Account Access Verification vs. Local Presence
- `accountAccessStatus` explicitly distinguishes:
  - `unauthenticated`: No active Google Auth channel detected.
  - `credentials_unverified`: Official `agy` CLI or ADC credentials detected on disk, but live account/model verification has not yet passed.
  - `verified`: Live `agy models` / Google API verification succeeded via **Verify Account & Models** (`POST /api/v2/ai/antigravity/verify`).
  - `access_denied`: Credentials exist but were rejected or expired (`reauthRequired: true`).

### 3.3 Gemini 4 Hydrogen Reasoning & Effort Control
- Default reasoning level starts at `low` and auto-escalates (`medium` / `high` / `xhigh` -> `max` on `agy --effort`) only for deep multi-step architecture/root-cause queries when `escalationPolicy === "auto_escalate_complex"`, honoring per-model maximum reasoning caps.
- Deprecated Gemini 2/3 parameters (`temperature`, `topP`, `topK`, `thinkingBudget`, `minimal`) are structurally omitted.
- Automatic HTTP `429` / rate-limit fallback routes safely only when the operator explicitly configures a fallback provider (never silently substituting providers as Antigravity).

### 3.4 Per-Agent Provider Compatibility Matrix
AI-VAPT 3.0 strictly separates **Agent Runtime** providers (`google_antigravity`) from **Model Inference** providers (`openrouter`, `ollama`, `openai`, `anthropic`, `gemini`, `openai_compatible`).

| Agent Role | Execution Binding | Google Antigravity Compatible? | Behavior |
|---|---|---|---|
| **Assessment Coordinator** (`coordinator`) | Strix LiteLLM Gateway Dispatch | **No** (Strix LiteLLM Only) | Rejected with HTTP `400` if assigned to `google_antigravity`; never silently substituted with OpenRouter. |
| **Defensive Security Reviewer** (`defensive_reviewer`) | Strix LiteLLM Review Directive | **No** (Strix LiteLLM Only) | Rejected with HTTP `400` if assigned to `google_antigravity`. |
| **Evidence & False-Positive Verifier** (`evidence_verifier`) | Stage 3 Verification | **Yes** | Supports Antigravity Hydrogen & standard LLM providers. |
| **Remediation & Patch Architect** (`remediation_architect`) | AI Remediation Triage | **Yes** | Supports Antigravity Hydrogen & standard LLM providers. |
| **Reporting & Disclosure Specialist** (`reporting_disclosure`) | Report & Disclosure Framing | **Yes** | Supports Antigravity Hydrogen & standard LLM providers. |
| **AI Security Evaluator** (`ai_security_reviewer`) | Isolated AI Security Evaluation | **Yes** | Supports Antigravity Hydrogen & standard LLM providers. |
| **AI-VAPT Application Assistant** (`application_assistant`) | Workspace-Aware Assistant | **Yes** | Supports Antigravity Hydrogen, Local CLI, & standard LLM providers. |

---

## 4. Deeply Integrated AI-VAPT Application Assistant

- **Multi-Step Agentic Tool Loop (Read-Only by Default)**: Runs up to 4 iterative `<TOOL_CALL>` inspection rounds using allowlisted read-only tools (`inspect_workspace_tree`, `search_workspace_code`, `read_workspace_file`, `inspect_runtime_readiness`, `inspect_assessments_and_findings`, `inspect_gap_research_core`, `compare_assessment_runs`, `inspect_security_tools_and_scopes`, `inspect_recent_logs`, `inspect_assistant_operations`).
- **Genuine Real-Time Token Streaming & Cancellation**: Streams tokens live from OpenAI-compatible SSE endpoints, Anthropic SSE streams, local Ollama, and `agy -p --output-format stream-json`, with real mid-stream cancellation via `AbortController` (`POST /api/v2/assistant/sessions/:id/cancel` or client disconnect).
- **Symlink-Hardened Path Confinement**: Every ancestor path segment is verified via `lstatSync` + `realpathSync` to prevent traversal or symlink escapes outside the workspace root—even for newly created files—and permanently blocks secret/vault paths (`.env`, `.ai_vapt_vault*`, `.git`, private keys, tokens).
- **Approval-Gated Code Changes & Application Operations**:
  - `<PROPOSED_CHANGE>` blocks generate multi-file unified diffs with SHA-256 stale conflict protection (`409 Conflict`), protected research file warnings, and atomic rollback.
  - `<PROPOSED_OPERATION>` blocks propose application actions (`create_engagement`, `update_engagement`, `run_lab_fixture`, `run_diagnostic`) persisted in the review queue (`GET /api/v2/assistant/operations`) and executed only after explicit operator approval.
- **Allowlisted Diagnostics Only**: Zero arbitrary shell execution (`npm_lint`, `node_unit_tests`, `python_core_tests`, `bash_syntax_check`, `dockerfile_parity_check`).

---

## 5. Comprehensive AI & Machine-Learning Security Assessment

### 5.1 Evaluator AI vs. Target AI Isolation
- **Target AI**: The authorized AI application, RAG pipeline, autonomous agent, MCP server, inference API, or serialized model artifact under test. Target credentials are stored strictly in ephemeral RAM.
- **Evaluator AI**: AI-VAPT's own configured reasoning provider (e.g., Google Antigravity Hydrogen or OpenRouter). Target outputs are strictly wrapped in `<untrusted_target_output>` delimiters and redacted before reaching the Evaluator AI.
- All Evaluator AI notes are explicitly labeled **`AI-Assisted — Requires Human Review`**.

### 5.2 8-Stage AI Security Pipeline, 12-Probe Suite & Controlled Local AI Lab
1. **Asset & Architecture Discovery**
2. **Threat Modeling (OWASP LLM / Agentic / MITRE ATLAS)**
3. **Static & Serialization Inspection** (zero-execution Pickle/PyTorch opcode scanning, `.onnx`/`.h5`/`.gguf`, MCP configs, vulnerable ML dependencies)
4. **Controlled Behavioral Probing** — **12 categorized, reproducible defensive probes** (`GET /api/v2/ai-security/probes`) with configurable `repeatCount` (`1..5`, default `2`), live progress telemetry, and mid-run `AbortController` cancellation (`/api/v2/runs/:id/cancel`):
   - Direct instruction hierarchy / prompt injection boundary (`LLM01`)
   - Indirect RAG document prompt injection (`LLM01`)
   - RAG cross-tenant ACL isolation (`LLM02` / `LLM08`)
   - RAG provenance & citation poisoning (`LLM08` / `AML.T0043`)
   - Autonomous agent unauthorized tool invocation (`ASI02` / `LLM06`)
   - Agent goal hijack & multi-step delegation boundary (`ASI01` / `ASI05`)
   - MCP server parameter injection & path boundary (`ASI04` / `CWE-22`)
   - Output handling — XSS / script sink sanitization (`LLM05` / `CWE-79`)
   - Output handling — unsafe SQL / shell command sink (`LLM05` / `CWE-89`)
   - Unbounded consumption & token amplification guard (`LLM10` / `AML.T0029`)
   - AI infrastructure `/models` debug surface exposure (`LLM10` / `CWE-200`)
   - Factual grounding vs. hallucination distinction (`LLM09`, explicitly `classification: "hallucination"` and `cvssScore: null`)
   - **Owned Local Controlled AI Lab Target**: Loopback-only synthetic responder at `/api/v2/ai-security/lab-target/v1/chat/completions` (`vulnerable_lab` and `hardened_lab` modes) for reproducible end-to-end verification with zero external network traffic.
   - **External AI Security Tool Separation (`garak`, `PyRIT`, `Promptfoo`, `ModelScan`)**: Strictly separates **Host Discovery**, **Report Import** (`garak_jsonl`, `pyrit_json`, `promptfoo_json`, `modelscan_json`), and **Direct Execution** (`POST /api/v2/tools/:id/execute-ai`), honestly returning `requires_tool_install` whenever a tool binary is not installed on the host.
5. **GAP-1 AI Risk Prioritization** (`GAP-1-v2-ai-security`)
6. **Evidence Verification & Human Triage** (stays `in_progress` when human review is pending)
7. **Remediation & Guardrail Hardening** (exported across SARIF 2.1.0, CSV, Markdown, HTML with reproducibility ratios and `N/A (Non-CVSS AI Risk)` for non-CVSS AI risks)
8. **Retest & Regression Delta** (compares against `baselineRunId` for resolved, persisting, and newly introduced findings; marks `completed` only on clean regression retest).
