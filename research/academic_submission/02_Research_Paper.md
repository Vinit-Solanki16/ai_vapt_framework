# AI-VAPT: An Evidence-Aware Framework for Resource-Constrained Autonomous Security Assessment Using Guided Prioritization and Bounded Adaptive Decision-Making

**Author:** Vinit Solanki (Enrollment: 250103001017), M.Tech Cyber Security, School of Cyber Security and Digital Forensics, National Forensic Sciences University (NFSU), Gandhinagar  
**Research Guide:** Dr. Neha Gahlan, Assistant Professor  
**Repository:** `https://github.com/Vinit-Solanki16/ai_vapt_framework` (`research/v1.7.1-validation`, base `6c677a8368ac518360980c91f5d0da7a3eb556e6`)

## Abstract
Autonomous AI-driven penetration testing frameworks often suffer from unbounded retry loops, uncalibrated candidate prioritization, and unverified vulnerability claims under resource-constrained local or cloud-hosted LLM deployments. This paper presents **AI-VAPT**, an evidence-aware autonomous security assessment framework built atop upstream Strix (`3fc1ab0f`), introducing: (1) **GAP-1** composite priority scoring (`FinalScore = effective_prob * (0.5 + 0.5 * quality_weight)`), (2) **GAP-2** bounded adaptive decision-making with scope enforcement and non-inflating pivot accounting, and (3) **Evidence-Aware Reporting** with SHA-256 artifact integrity, JWT redaction, and ledger reconciliation. Deterministic verification confirms all 12 correctness gates (`B01–B12`) and harness deadline enforcement (`14/14` passing). A bounded exploratory live pilot against isolated OWASP Juice Shop (`bkimminich/juice-shop@sha256:42843723...`) using a Kaggle-hosted GGUF model (`openai/kaggle-model`, 131K context) completed Configuration D (`pilot-D-3`: 22 LLM requests, 1,249,893 cumulative tokens, \$0.00 cost) while exposing a stream-timeout failure mode in `pilot-A` and an ablation-gating defect in `runner.py` (now remediated). Full 5-configuration comparative ablation remains future work.

## 1. Introduction & Research Questions
- **RQ1:** Does GAP-1 explicit candidate ordering change verified finding yield or investigation coverage at a fixed budget?
- **RQ2:** Does GAP-2 bounded adaptation change completion, repeated attempts, and valid alternative execution?
- **RQ3:** Does evidence-aware reporting reliably separate supported vulnerabilities, posture observations, unsupported claims, and untested cases?
- **RQ4:** What latency, token, and reliability trade-offs arise in a Kaggle-hosted GGUF inference deployment?

## 2. Verified References
1. G. Deng et al., "PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing," *USENIX Security Symposium*, 2024.
2. Usestrix, "Strix: Open-Source Autonomous AI Pentesting Tool," GitHub repository, pinned baseline `3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3`.
3. B. Kimminich, "OWASP Juice Shop," Docker image `bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4`.

*Note: AI-assistance disclosure and mentor review pending Dr. Neha Gahlan's approval.*
