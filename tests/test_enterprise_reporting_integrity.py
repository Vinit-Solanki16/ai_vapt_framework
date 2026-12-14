"""Regression tests for enterprise reporting integrity, redaction, coverage, and PDF generation."""

from __future__ import annotations

import csv
import io
import json
from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient
from pypdf import PdfReader

from strix.interface.api import _RUNS, app
from strix.interface.viewer.report_pdf import generate_report_pdf
from strix.report.builder import render_html_report
from strix.report.evidence import sanitize_finding_for_export, sanitize_sensitive_report_text
from strix.report.reconciliation import reconcile_all
from strix.report.sarif import build_sarif_report
from strix.report.verification import evaluate_finding_verification


def _build_fixture_run(
    *,
    status: str = "completed",
    with_findings: bool = True,
    long_evidence: bool = False,
    resumed: bool = False,
    pivots: int = 0,
) -> dict:
    findings = []
    if with_findings:
        long_blob = ("\n".join(f"HTTP_TRACE_LINE_{i:03d}: normal html body" for i in range(130))) if long_evidence else ""
        findings = [
            {
                "id": "vuln-0001",
                "title": "SQL Injection Authentication Bypass (/rest/user/login)",
                "severity": "HIGH",
                "cvss_score": 7.2,
                "cwe_id": "CWE-89",
                "owasp_category": "A03:2021-Injection",
                "location": "/user/login",
                "target": "https://www.hackthissite.org/",
                "verification_state": "verified",
                "verified": True,
                "evidence_hash": "09d2c4670a015c058708917367b27f253744de31f1a5ff70b824e50598c04800",
                "reproducible_request": (
                    "POST /user/login HTTP/1.1\n"
                    "Authorization: Bearer super_secret_token_123456\n"
                    "Cookie: PHPSESSID=abc12345secret\n\n"
                    '{"email": "\' OR 1=1 --", "password": "x"}'
                ),
                "reproducible_response": (
                    "HTTP/1.1 200 OK\n"
                    "Set-Cookie: PHPSESSID=xyz98765session\n"
                    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN">\n'
                    "<html><title>Hack This Site</title></html>\n"
                    + long_blob
                ),
                "remediation_summary": "Use parameterized queries.",
            },
            {
                "id": "vuln-0002",
                "title": "Confirmed Reflected XSS via Alert Dialog",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "cwe_id": "CWE-79",
                "owasp_category": "A03:2021-Injection",
                "location": "/search",
                "target": "https://www.hackthissite.org/",
                "verification_state": "verified",
                "verified": True,
                "evidence_hash": "a" * 64,
                "reproducible_request": "GET /search?q=<script>alert(1)</script> HTTP/1.1",
                "reproducible_response": "Playwright alert intercepted: dialog text: 1",
                "remediation_summary": "Contextually encode user output.",
            },
        ]

    scan_matrix = [
        {"category_key": "version_sca", "category_name": "Version-based vulnerability detection", "configured_checks": 12, "executed_checks": 2, "status": "PARTIALLY TESTED"},
        {"category_key": "configuration", "category_name": "Common configuration issues", "configured_checks": 22, "executed_checks": 1, "status": "VULNERABILITIES_IDENTIFIED"},
        {"category_key": "xss", "category_name": "XSS testing using real browsers", "configured_checks": 8, "executed_checks": 1, "status": "VULNERABILITIES_IDENTIFIED"},
        {"category_key": "sqli", "category_name": "SQL Injection", "configured_checks": 14, "executed_checks": 1, "status": "VULNERABILITIES_IDENTIFIED"},
        {"category_key": "ssrf", "category_name": "Server-Side Request Forgery (SSRF)", "configured_checks": 8, "executed_checks": 0, "status": "NOT TESTED"},
        {"category_key": "ssti", "category_name": "Server-Side Template Injection", "configured_checks": 8, "executed_checks": 0, "status": "NOT TESTED"},
        {"category_key": "prototype_pollution", "category_name": "Client-Side Prototype Pollution", "configured_checks": 6, "executed_checks": 0, "status": "NOT TESTED"},
        {"category_key": "code_injection", "category_name": "Python, Javascript, PHP Code Injection", "configured_checks": 10, "executed_checks": 0, "status": "NOT TESTED"},
    ]

    return {
        "run_id": "run-test-fixture",
        "run_name": "run-test-fixture",
        "status": status,
        "mode": "autonomous",
        "scan_mode": "quick",
        "tech_stack": "php_apache",
        "target_url": "https://www.hackthissite.org/",
        "created_at": "2026-12-14T03:24:41+00:00",
        "end_time": "2026-12-14T04:10:37+00:00",
        "duration_seconds": 995.0,
        "is_resumed": resumed,
        "execution_segments": [{"duration_seconds": 956.047}, {"duration_seconds": 38.953}] if resumed else [],
        "findings": findings,
        "components": [
            {"library": "jquery", "version": "1.8.1", "source_file": "https://data.htscdn.org/js/jquery-1.8.1.min.js", "cves": ["CVE-2020-11022"], "cvss": 6.1},
            {"library": "express", "version": "4.19.2", "source_file": "HTTP Backend Infrastructure (Node.js/Express)", "cves": [], "cvss": 0.0},
        ],
        "scan_matrix": scan_matrix,
        "candidates": [
            {"id": "c1", "state": "VALIDATED_OBSERVATION", "attempts": 1, "tool_selected": "exec_command", "tool_invocation_id": "call-1"},
            {"id": "c2", "state": "ABANDONED", "attempts": 1, "tool_selected": "exec_command", "tool_invocation_id": "call-1"},
        ],
        "pivots": pivots,
        "gap2_pivots": pivots,
        "pivot_events": (
            [{"type": "GAP2_PIVOT", "pivot_executed": True, "from_candidate": "c2", "next_candidate": "c3", "reason": "403 bypass"}]
            if pivots > 0
            else []
        ),
        "api_requests_summary": {
            "total_attempts": 66,
            "successful": 60,
            "failed": 6,
            "retried": 0,
            "input_tokens": 2151838,
            "output_tokens": 56828,
            "cached_tokens": 1687367,
        },
        "fallback_stats": {
            "primary_model": "openrouter/nvidia/nemotron-3.5-super-vl:free",
            "active_model": "gemini/gemini-flash-latest",
            "buckets": [{"provider": "openrouter", "daily_exhausted": True}],
        },
        "provider_switches": [{"from": "openrouter", "to": "google"}],
    }


def test_sqli_generic_html_demoted_from_verified() -> None:
    run = _build_fixture_run()
    reconciled = reconcile_all(run)
    sqli = reconciled["findings"][0]
    xss = reconciled["findings"][1]

    assert sqli["verification_state"] == "unconfirmed"
    assert sqli["verified"] is False
    assert xss["verification_state"] == "verified"
    assert xss["verified"] is True
    assert reconciled["findings_verified"] == 1
    assert reconciled["findings_unconfirmed"] == 1


def test_sqli_with_real_sql_error_remains_verified() -> None:
    v_state, _, is_v = evaluate_finding_verification(
        {
            "title": "SQL Injection",
            "cwe_id": "CWE-89",
            "reproducible_response": "You have an error in your SQL syntax; check the manual",
        }
    )
    assert is_v is True
    assert v_state == "verified"


def test_unsupported_express_component_pruned_on_php_apache() -> None:
    reconciled = reconcile_all(_build_fixture_run())
    libs = [c["library"] for c in reconciled["components"]]
    assert "jquery" in libs
    assert "express" not in libs


def test_sensitive_data_redaction_and_dual_hashes() -> None:
    raw_text = (
        "Authorization: Bearer my_live_token_999\n"
        "Set-Cookie: PHPSESSID=secretcookievalue\n"
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSignaturePartHere"
    )
    redacted = sanitize_sensitive_report_text(raw_text)
    assert "my_live_token_999" not in redacted
    assert "secretcookievalue" not in redacted
    assert "secretSignaturePartHere" not in redacted
    assert "[REDACTED_TOKEN]" in redacted
    assert "[REDACTED_COOKIE]" in redacted

    run = reconcile_all(_build_fixture_run())
    sanitized = sanitize_finding_for_export(run["findings"][0])
    assert sanitized["original_evidence_hash"] == "09d2c4670a015c058708917367b27f253744de31f1a5ff70b824e50598c04800"
    assert sanitized["sanitized_export_hash"] != sanitized["original_evidence_hash"]


def test_coverage_matrix_quick_scan_skip_reasons_and_totals() -> None:
    reconciled = reconcile_all(_build_fixture_run())
    cov = reconciled["coverage_summary"]
    assert cov["configured_routines"] == 88
    assert cov["categories_total"] == 8
    assert cov["categories_not_tested"] == 4
    not_tested = [m for m in reconciled["scan_matrix"] if m["status"] == "NOT TESTED"]
    assert len(not_tested) == 4
    assert all("Quick Scan" in m["skip_reason"] for m in not_tested)


def test_all_six_export_formats_consistent_via_api(tmp_path: Path, monkeypatch) -> None:
    run = _build_fixture_run(resumed=True)
    run_id = "run-api-parity"
    run["run_id"] = run_id
    run["run_name"] = run_id
    run_dir = tmp_path / run_id
    run_dir.mkdir(parents=True)
    # Write a stale RUNNING markdown & stale CSV on disk to prove API ignores stale disk artifacts
    (run_dir / "penetration_test_report.md").write_text(
        "# Old\n- **Status:** RUNNING\n## 2. Confirmed Vulnerability Findings\n",
        encoding="utf-8",
    )
    (run_dir / "vulnerabilities.csv").write_text("id,title\nvuln-0001,old\n", encoding="utf-8")

    monkeypatch.setattr("strix.interface.api.runs_base_dir", lambda: tmp_path)
    _RUNS[run_id] = run
    try:
        client = TestClient(app)

        md_resp = client.get(f"/runs/{run_id}/report?format=md")
        assert md_resp.status_code == 200
        assert "Status:** COMPLETED" in md_resp.text
        assert "Status:** RUNNING" not in md_resp.text
        assert "my_live_token_999" not in md_resp.text

        csv_resp = client.get(f"/runs/{run_id}/report?format=csv")
        assert csv_resp.status_code == 200
        rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
        assert len(rows) == 2
        assert rows[0]["verification_state"] == "unconfirmed"
        assert rows[0]["verified"] == "False"
        assert rows[0]["original_evidence_hash"]
        assert rows[0]["sanitized_export_hash"]

        sarif_resp = client.get(f"/runs/{run_id}/report?format=sarif")
        assert sarif_resp.status_code == 200
        sarif_data = json.loads(sarif_resp.text)
        res0_strix = sarif_data["runs"][0]["results"][0]["properties"]["strix"]
        assert res0_strix["verification_state"] == "unconfirmed"
        assert res0_strix["verified"] is False

        json_resp = client.get(f"/runs/{run_id}/report?format=json")
        assert json_resp.status_code == 200
        json_data = json.loads(json_resp.text)
        assert json_data["findings_verified"] == 1
        assert json_data["active_duration_seconds"] == 995.0
        assert json_data["wall_clock_duration_seconds"] > 2700.0

        html_resp = client.get(f"/runs/{run_id}/report?format=html")
        assert html_resp.status_code == 200
        assert "my_live_token_999" not in html_resp.text

        pdf_resp = client.get(f"/runs/{run_id}/report?format=pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.content.startswith(b"%PDF-")
        reader = PdfReader(BytesIO(pdf_resp.content))
        assert len(reader.pages) >= 4
        pdf_text = "\n".join(p.extract_text() or "" for p in reader.pages)
        assert "my_live_token_999" not in pdf_text
        assert "secretcookievalue" not in pdf_text
        assert "AI-VAPT 1.0" in pdf_text
    finally:
        _RUNS.pop(run_id, None)


def test_pdf_edge_cases_zero_long_incomplete_resumed_pivots(tmp_path: Path) -> None:
    cases = [
        ("zero_findings", _build_fixture_run(with_findings=False)),
        ("long_evidence", _build_fixture_run(long_evidence=True)),
        ("incomplete_paused", _build_fixture_run(status="paused_execution_limit")),
        ("resumed_with_pivots", _build_fixture_run(resumed=True, pivots=1)),
    ]
    for name, data in cases:
        d = tmp_path / name
        d.mkdir(parents=True)
        pdf_bytes = generate_report_pdf(d, run_data=data)
        assert pdf_bytes.startswith(b"%PDF-")
        reader = PdfReader(BytesIO(pdf_bytes))
        assert len(reader.pages) >= 3
        assert len("".join(p.extract_text() or "" for p in reader.pages)) > 200
        assert render_html_report(data)
        assert build_sarif_report(data["findings"])["version"] == "2.1.0"


def test_real_run_54d48a13_reconciliation_if_present() -> None:
    run_path = Path("strix_runs/run-54d48a13/run.json")
    if not run_path.is_file():
        return
    raw = json.loads(run_path.read_text(encoding="utf-8"))
    rec = reconcile_all(raw, run_dir=run_path.parent)
    assert rec["findings"][0]["verification_state"] == "unconfirmed"
    assert rec["findings"][0]["verified"] is False
    assert rec["findings_verified"] == 0
    assert "express" not in [c.get("library") for c in rec.get("components", [])]
    assert rec["coverage_summary"]["configured_routines"] == 88
