# AI-VAPT 2.0 — Installation, Deployment & User Guide

## 1. Quickstart (Node.js Operations Platform — Works Anywhere)

Prerequisites: Node.js 20+ (22 recommended).

```bash
cp .env.example .env
npm install
npm run build
npm run dev       # Development server on http://127.0.0.1:3000
# or production:
npm start
```

Run automated Node.js engine & security-boundary tests:

```bash
npm test
```

## 2. Full Python Strix + Docker Sandbox Setup (GitHub Codespaces / Linux / WSL2)

The existing GitHub Codespaces configuration (`.devcontainer/Dockerfile` and `.devcontainer/devcontainer.json`) preserves the Yarn GPG repository fix and Docker-in-Docker feature for 4 vCPU / 16 GB RAM environments.

```bash
# Install Python 3.12+ environment & pull sandbox image
./ai-vapt.sh setup

# Optional: start local OWASP Juice Shop lab target
./juice-shop.sh start

# Start Python FastAPI Gateway (port 8000)
./ai-vapt.sh start

# Start AI-VAPT 2.0 Unified Web Console (port 3000)
npm install && npm run dev
```

Run the Python parity and regression test suite:

```bash
uv run pytest tests/test_ai_vapt_2_appsec.py
```

## 3. Using Every Assessment Category in the GUI

1. **Overview**: Review aggregate Critical/High counts, SHA-256 verified findings, approved engagements, SBOM component totals, and launch any of the 10 assessment categories.
2. **Assessments**: Pick a domain tab (`Source Code`, `Web VAPT`, `API Security`, `Bug Bounty`, `Desktop`, `Mobile App`, `Binary / Firmware`, `Container / SBOM`, `Cloud & IaC`, `DevSecOps`), select an approved engagement profile, upload artifacts (or paste inline manifests / click **Run Controlled Lab Fixture**), configure GAP-2 pivot threshold `k`, and run.
3. **Findings**: Filter findings by run, severity, or verification state; verify SHA-256 evidence digests on demand; record human review sign-off; update remediation status (`open`, `in_progress`, `fixed`, `verified`, `accepted_risk`, `false_positive`); or draft a responsible disclosure report.
4. **Engagements & Bug Bounty**: Register HackerOne, Bugcrowd, Intigriti, YesWeHack, or VDP programs with explicit in-scope assets, out-of-scope exclusions, automation restrictions, and rate limits. Use the **Fail-Closed Scope & SSRF Preflight Check** to verify target authorization and approve queued disclosure drafts.
5. **Reports & SBOM**: Preview and download HTML, Markdown, SARIF 2.1.0, CycloneDX 1.5 SBOM, CSV, or raw JSON exports, and compare any two historical runs by finding fingerprint.
6. **AI & Readiness**: Configure OpenRouter, OpenAI, Anthropic, Google Gemini, Local Ollama, or Custom Cloud-Hosted OpenAI-compatible endpoints (API keys stay in server memory or `.env` and are never written to client files), test pre-egress confidentiality redaction, and inspect real-time host tool readiness.
