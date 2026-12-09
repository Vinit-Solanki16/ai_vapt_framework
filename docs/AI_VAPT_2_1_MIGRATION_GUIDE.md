# AI-VAPT 2.1 — Architecture, Migration & Operations Guide

## 1. What Changed Between AI-VAPT 2.0 and AI-VAPT 2.1

AI-VAPT 2.1 eliminates the architectural disconnect between the React/Node.js multi-domain operations console and the preserved Python Strix autonomous engine while hardening authentication, AI provider routing, telemetry honesty, and deployment packaging.

### Key Architectural Upgrades
1. **Unified Dual-Service Lifecycle (`./ai-vapt.sh`, `./start.sh`, `./stop.sh`, `./setup.sh`)**:
   - Port `3000`: **AI-VAPT 2.1 Unified Operations Console** (Node.js/Express + React 19 + SSE telemetry + 10-domain static engines + Strix Gateway HTTP bridge).
   - Port `8000`: **Original Python Strix Gateway** (`uvicorn strix.interface.api:app`), started automatically whenever a Python 3.12+ `.venv` is available.
2. **Live Assessment Operations Center (`LiveOperationsView.tsx` + `GET /api/v2/runs/:id/stream`)**:
   - Async assessment execution (`POST /api/v2/assessments/start`) streams real backend stage updates, worker states, tool execution summaries, GAP-1 ranked candidates, GAP-2 transitions, host/process resource snapshots, and AI token/USD usage over authenticated SSE (`fetch` ReadableStream — never leaking tokens in URL query parameters).
   - Active tab and run ID synchronize with `?tab=live&run=<id>` so browser refreshes reconnect directly to authoritative backend state.
   - Real execution controls allow cancelling running assessments (`POST /api/v2/runs/:id/cancel`) and deleting completed historical records (`DELETE /api/v2/runs/:id`).
3. **Honest Web VAPT Execution & Deep Readiness Checks**:
   - `inspectDeepRuntimeReadiness()` probes actual Docker daemon connectivity (`docker info`), Strix sandbox image presence (`docker image inspect`), Python `>=3.12` compatibility, and live Python Strix Gateway reachability.
   - Dynamic Web VAPT (`strix_dynamic` / `strix_lightweight`) is strictly gated on those runtime requirements and blocks honestly with actionable instructions if unavailable. Static web reviews are explicitly tagged `static_review_only` and never presented as dynamic penetration testing.
4. **Clean Workspace History (No Auto-Seeded Demo Data)**:
   - Schema v21 removes the previously auto-seeded `run-baseline-lab-01` demo record on clean workspaces. Controlled laboratory fixtures remain available on demand and are explicitly tagged `isLabFixture: true` with dedicated **All / Assessments / Lab Fixtures** filters in Overview and Findings Workbench.
5. **Security & AI Provider Hardening**:
   - **Operator Access & RBAC (`server/engines/auth.ts`)**: Role-based middleware (`admin`, `operator`, `viewer`), `scrypt` passcode hashing, first-run inline admin claim, in-memory Bearer sessions, and cross-origin mutation protection.
   - **SSRF Provider Endpoint Guard (`validateProviderBaseUrl`)**: Fail-closed rejection of cloud metadata IPs, private RFC1918/loopback targets for external cloud providers, embedded credentials, and non-HTTPS cloud URLs.
   - **6 Real Provider Adapters (`server/engines/aiProviderClient.ts`)**: Native Anthropic `/messages` (`x-api-key` + `anthropic-version`) and OpenAI-compatible adapters (OpenRouter, OpenAI, Gemini, Ollama, Custom Cloud-Hosted) with **Connectivity (`/models`)** and **Live Inference** verification, monthly USD budget enforcement, and `localOnlyForSensitiveArtifacts`.
   - **Optional AES-256-GCM Credential Vault (`server/engines/credentialVault.ts`)**: Keeps session API keys strictly in RAM by default; encrypted disk persistence (`0600`) is opt-in only when `AI_VAPT_VAULT_SECRET` (`>=16` chars) is set on the server.

## 2. Deployment & Lockfile Notes

- **GitHub Codespaces (4 vCPU / 16 GB RAM)**: `.devcontainer/Dockerfile` preserves the Yarn GPG repository fix and adds Node.js 22 LTS alongside Python 3.12. `.devcontainer/devcontainer.json` forwards ports `3000`, `8000`, and `8080`, and safely runs `uv sync --frozen` only when `uv.lock` is present (falling back to `uv sync --link-mode=copy`) followed by `npm install && npm run build`.
- **Generating `uv.lock` on a Python 3.12+ host**: If you want locked Python builds in CI/Codespaces, run `uv lock` on a host with Python 3.12+ and commit the generated `uv.lock`. AI-VAPT 2.1 intentionally does not ship a fabricated or synthetic lockfile.
- **Docker / Compose**: `Dockerfile`/`Dockerfile.console` and `Dockerfile.gateway` build the AI-VAPT console and local Strix Gateway on port `3000` and `8000`; `containers/Dockerfile` remains the isolated Strix pentest sandbox image.
- **Concurrency Cap**: `AI_VAPT_MAX_CONCURRENT_RUNS` defaults to `2` to prevent CPU/RAM exhaustion in 4 vCPU / 16 GB Codespaces and WSL2 environments.
