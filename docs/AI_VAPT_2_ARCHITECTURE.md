# AI-VAPT 2.0 — System Architecture & Design Documentation

## 1. Overview

AI-VAPT 2.0 expands the original web-focused AI-VAPT (`strix-agent`) platform into a unified multi-domain Application Security Assessment Platform while preserving 100% of the validated Python core, GAP-1 triage scoring, GAP-2 bounded pivoting, Docker sandbox isolation, and GitHub Codespaces compatibility (`.devcontainer/Dockerfile`).

## 2. Dual-Runtime Architecture

AI-VAPT 2.0 uses a clean, resource-efficient architecture optimized for 4 vCPU / 16 GB RAM environments (GitHub Codespaces, Linux, and Windows WSL2):

1. **Modern Operations Console & Multi-Domain API (`src/` + `server.ts` + `server/engines/`)**
   - **Frontend**: React 19, TypeScript, Tailwind CSS v4 (with Light/Dark mode via `@custom-variant dark`), Lucide icons, and Recharts.
   - **Backend Gateway (`server.ts`, port 3000)**: Express + TypeScript REST API (`/api/v2/*`) executing deterministic static security analyzers, binary/firmware header parsers, mobile manifest analyzers, container/IaC auditors, CycloneDX 1.5 SBOM generation, SARIF 2.1.0 export, fail-closed engagement scope checks, confidentiality redaction, and optional AI remediation triage.
2. **Preserved Python Autonomous Core (`strix/`)**
   - Retains the original Strix multi-agent execution engine, GAP-1 (`strix/core/triage/scoring.py`), GAP-2 (`strix/core/decision_engine/engine.py`), fail-closed scope guard (`strix/core/safety/scope_validator.py`), Docker sandbox (`strix/runtime/`), FastAPI gateway (`strix/interface/api.py`), and all existing pytest suites.
   - Adds native Python 3.12 parity static AppSec engines in `strix/core/appsec/unified_scanner.py` with unit tests in `tests/test_ai_vapt_2_appsec.py`.

## 3. Research Algorithms Separation (GAP-1 & GAP-2)

- **Validated Research Implementations (Preserved)**:
  - `GAP-1-validated`: `FinalScore = effective_prob * (0.5 + 0.5 * quality_weight)` where `quality_weight` is `1.0` (HIGH), `0.6` (MEDIUM), or `0.3` (LOW). Applied to Web VAPT and API Security candidates.
  - `GAP-2`: Bounded failure pivot state machine enforcing retry threshold `k` (default `k=2`, configurable `1..3`) before deterministically pivoting to the next in-scope stage.
- **Generalized v2 Extension (Clearly Tagged)**:
  - `GAP-1-v2-generalized`: Extends priority scoring across Source-Code, Desktop, Mobile, Binary/Firmware, Container, Cloud/IaC, and DevSecOps domains incorporating static confidence and verification status (`confirmed`, `potential`, `unverified`, `informational`). Every finding explicitly displays which algorithm computed its score.

## 4. Security, Authorization & Confidentiality Controls

- **Fail-Closed Scope & SSRF Gatekeeper (`server/engines/confidentiality.ts` & `strix/core/safety/scope_validator.py`)**:
  - Blocks cloud metadata and link-local hosts (`169.254.169.254`, `metadata.google.internal`, `fe80::`) unconditionally.
  - Evaluates explicit program exclusions BEFORE in-scope allowlists so exclusions always take precedence.
  - Enforces bug bounty automation restrictions (`prohibited`, `rate_limited_only`, `permitted_within_scope`).
- **Safe Artifact Handling**:
  - Uploaded archives enforce Zip-Slip path traversal rejection (`..`, absolute paths) and a 25 MiB expanded archive cap (Zip-Bomb protection).
  - Uploaded binaries (`.exe`, `.dll`, `.elf`, `.bin`, Mach-O) are parsed strictly as raw bytes and never executed.
- **Pre-Egress Confidentiality Redaction**:
  - Masks AWS keys, GitHub tokens, PEM private keys, API keys, JWTs, DB connection passwords, emails, and RFC 1918 internal IPs prior to transmitting finding excerpts to external AI providers.
- **Human-in-the-Loop Disclosure Gate**:
  - Third-party bug bounty disclosure drafts cannot be marked submitted until explicitly approved by a named human reviewer.
