# Evidence and Reporting Architecture

- **Evidence Integrity (`strix/report/evidence.py`):**
  - `record_authentic_evidence(run_dir, finding)` hashes authentic HTTP request/response evidence.
  - `verify_evidence_integrity(run_dir, finding)` verifies stored digests against artifact contents.
  - `is_legacy_synthetic_hash(finding_id, title, hash_val)` detects synthetic `sha256(id:title)` digests.
  - `redact_jwt_tokens(text)` strips bearer JWTs before persistence.
- **Reconciliation (`strix/report/reconciliation.py`):**
  - `reconcile_assessment_completeness(run_data)` and `validate_report_consistency(run_data)` ensure untested categories are not promoted to clean/confirmed.
- **Output Formats:** `penetration_test_report.md`, `findings.sarif`, `run.json`, `coverage.json`, `vulnerabilities.json`.
