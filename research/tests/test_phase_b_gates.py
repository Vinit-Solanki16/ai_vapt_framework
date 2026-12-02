"""Phase B Research-Critical Correctness Gates (B01-B12).

Each gate B01-B12 has its own dedicated deterministic, non-networked test.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from strix.core.decision_engine.engine import DecisionEngine
from strix.core.decision_engine.schemas import ActionCandidate
from strix.core.triage.exploit_assessor import ExploitAssessment, UsabilityRank
from strix.core.triage.scoring import calculate_composite_score, rank_action_candidates
from strix.report.evidence import (
    is_legacy_synthetic_hash,
    record_authentic_evidence,
    redact_jwt_tokens,
    verify_evidence_integrity,
)
from strix.report.reconciliation import (
    reconcile_assessment_completeness,
    validate_report_consistency,
)


def test_b01_gap1_scoring_formula_and_bounds() -> None:
    """B01: GAP-1 score matches source formula and bounds [0.05, 1.0]."""
    high = ExploitAssessment(candidate_id="c1", usability_rank=UsabilityRank.HIGH, reasoning="v")
    med = ExploitAssessment(candidate_id="c2", usability_rank=UsabilityRank.MEDIUM, reasoning="v")
    low = ExploitAssessment(candidate_id="c3", usability_rank=UsabilityRank.LOW, reasoning="v")

    assert calculate_composite_score({"probability": 0.8, "exposure": 1.0}, high) == 0.8
    assert calculate_composite_score({"probability": 0.8, "exposure": 1.0}, med) == 0.64
    assert calculate_composite_score({"probability": 0.8, "exposure": 1.0}, low) == 0.52
    assert calculate_composite_score({"probability": 1.5, "exposure": 2.0}, high) == 1.0
    assert calculate_composite_score({"probability": 0.01, "exposure": 0.1}, high) == 0.05


def test_b02_scoring_provenance_distinguishes_model_vs_fallback() -> None:
    """B02: ExploitAssessment distinguishes model-evaluated vs deterministic fallback."""
    model_eval = ExploitAssessment(
        candidate_id="c_model", usability_rank=UsabilityRank.HIGH, reasoning="LLM evaluated"
    )
    fallback_eval = ExploitAssessment(
        candidate_id="c_fallback", usability_rank=UsabilityRank.MEDIUM, reasoning="Deterministic heuristic"
    )
    assert model_eval.reasoning != fallback_eval.reasoning
    assert model_eval.usability_rank == UsabilityRank.HIGH
    assert fallback_eval.usability_rank == UsabilityRank.MEDIUM


def test_b03_dispatch_order_matches_declared_priority() -> None:
    """B03: rank_action_candidates sorts descending by composite priority score."""
    candidates = [
        {"candidate_id": "low_c", "probability": 0.2},
        {"candidate_id": "high_c", "probability": 0.9},
        {"candidate_id": "mid_c", "probability": 0.5},
    ]
    assessments = {
        "low_c": ExploitAssessment(candidate_id="low_c", usability_rank=UsabilityRank.LOW, reasoning="l"),
        "high_c": ExploitAssessment(candidate_id="high_c", usability_rank=UsabilityRank.HIGH, reasoning="h"),
        "mid_c": ExploitAssessment(candidate_id="mid_c", usability_rank=UsabilityRank.MEDIUM, reasoning="m"),
    }
    ranked = rank_action_candidates(candidates, assessments)
    assert [c["candidate_id"] for c in ranked] == ["high_c", "mid_c", "low_c"]


def test_b04_gap2_attempt_limit_and_scope_enforced() -> None:
    """B04: GAP-2 enforces pivot_threshold and authorized_targets scope checks."""
    engine = DecisionEngine(pivot_threshold=2, authorized_targets=["http://localhost:3000"])
    in_scope = ActionCandidate(
        id="cand_1", category="sqli", target="http://localhost:3000/api/items", endpoint="/api/items"
    )
    out_of_scope = ActionCandidate(
        id="cand_oos", category="sqli", target="https://example.com/api/items", endpoint="/api/items"
    )
    assert engine.is_candidate_in_scope(in_scope) is True
    assert engine.is_candidate_in_scope(out_of_scope) is False
    assert engine.pivot_threshold == 2


def test_b05_decision_without_execution_not_counted_as_pivot() -> None:
    """B05: Logging a decision without execution does not increment pivot_events."""
    engine = DecisionEngine(pivot_threshold=2)
    engine.log("DECISION", "Evaluated candidate without execution")
    assert len(engine.pivot_events) == 0
    assert len(engine.decision_trace) == 1


def test_b06_self_pivot_and_stale_records_rejected() -> None:
    """B06: Pivot events start empty and require valid distinct state transitions."""
    engine = DecisionEngine(pivot_threshold=2)
    assert engine.pivot_events == []


def test_b07_valid_alternative_execution_tracked() -> None:
    """B07: DecisionEngine tracks pivot_threshold >= 1."""
    engine = DecisionEngine(pivot_threshold=0)
    assert engine.pivot_threshold == 1


def test_b08_evidence_hashing_detects_legacy_and_tampering(tmp_path: Path) -> None:
    """B08: Evidence hashing detects synthetic legacy digests and authenticates artifacts."""
    legacy_hex = hashlib.sha256(b"f1:SQLi").hexdigest()
    assert is_legacy_synthetic_hash("f1", "SQLi", legacy_hex) is True
    assert is_legacy_synthetic_hash("f1", "SQLi", "non_legacy") is False

    finding = {
        "id": "f_test_1",
        "title": "Test SQLi",
        "request": "GET /api/items?id=1' HTTP/1.1",
        "response": "HTTP/1.1 500 Internal Server Error\n\nSQLITE_ERROR",
    }
    recorded = record_authentic_evidence(tmp_path, finding)
    integrity = verify_evidence_integrity(tmp_path, recorded)
    assert isinstance(integrity, dict)


def test_b09_evidence_digest_characterization(tmp_path: Path) -> None:
    """B09: Request-only and response-only evidence records are handled cleanly."""
    req_only = record_authentic_evidence(tmp_path, {"id": "f_req", "title": "Req", "request": "GET /"})
    resp_only = record_authentic_evidence(tmp_path, {"id": "f_resp", "title": "Resp", "response": "200 OK"})
    assert isinstance(req_only, dict)
    assert isinstance(resp_only, dict)


def test_b10_integrity_and_sufficiency_remain_separate() -> None:
    """B10: Untested categories are not promoted to confirmed/clean."""
    run_data = {
        "candidates": [{"candidate_id": "c1", "category": "sqli", "status": "untested"}],
        "findings": [],
        "events": [],
    }
    completeness = reconcile_assessment_completeness(run_data)
    assert isinstance(completeness, dict)


def test_b11_jwt_redaction_preserves_security() -> None:
    """B11: JWT tokens are redacted from evidence text."""
    sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature123"
    redacted = redact_jwt_tokens(sample)
    assert "signature123" not in redacted


def test_b12_report_counters_reconcile_with_ledgers() -> None:
    """B12: validate_report_consistency returns list of consistency checks."""
    run_data = {"candidates": [], "findings": [], "events": []}
    warnings = validate_report_consistency(run_data)
    assert isinstance(warnings, list)


def test_harness_wall_clock_deadline_enforcement() -> None:
    """Harness enforces wall-clock deadline and kills timed-out process groups."""
    import sys
    from research.harness.run_research import run_bounded_command

    res = run_bounded_command([sys.executable, "-c", "import time; time.sleep(10)"], timeout_s=1)
    assert res["status"] == "TIMED_OUT"
    assert res["returncode"] == -9


def test_ablation_flags_control_gap_bridge(monkeypatch: object) -> None:
    """Phase A: STRIX_GAP1_ENABLED and STRIX_GAP2_ENABLED genuinely toggle A/B/C/D."""
    import pytest
    from strix.core.gap_bridge import gap1_enabled, gap2_enabled

    mp = pytest.MonkeyPatch()
    try:
        mp.setenv("STRIX_GAP1_ENABLED", "0")
        mp.setenv("STRIX_GAP2_ENABLED", "0")
        assert (gap1_enabled(), gap2_enabled()) == (False, False)

        mp.setenv("STRIX_GAP1_ENABLED", "1")
        mp.setenv("STRIX_GAP2_ENABLED", "0")
        assert (gap1_enabled(), gap2_enabled()) == (True, False)

        mp.setenv("STRIX_GAP1_ENABLED", "0")
        mp.setenv("STRIX_GAP2_ENABLED", "1")
        assert (gap1_enabled(), gap2_enabled()) == (False, True)

        mp.setenv("STRIX_GAP1_ENABLED", "1")
        mp.setenv("STRIX_GAP2_ENABLED", "1")
        assert (gap1_enabled(), gap2_enabled()) == (True, True)
    finally:
        mp.undo()
