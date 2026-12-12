# ruff: noqa: INP001
"""Independent deterministic correctness gates for the publication artifact.

These tests assert observable behavior and failure modes.  They intentionally
do not contact a provider, a public target, or a Docker-hosted application.
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from strix.core.decision_engine.engine import DecisionEngine
from strix.core.decision_engine.schemas import ActionCandidate, Outcome
from strix.core.gap_run import GapRun, GapRunError
from strix.core.triage.exploit_assessor import (
    ExploitAssessment,
    UsabilityRank,
    assess_exploit_quality,
)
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


def _assessment(rank: UsabilityRank) -> ExploitAssessment:
    return ExploitAssessment(candidate_id=f"c-{rank.value.lower()}", usability_rank=rank)


def test_b01_gap1_scoring_formula_and_bounds() -> None:
    """Formula values and saturation boundaries match the production rule."""
    assert (
        calculate_composite_score(
            {"probability": 0.8, "exposure": 1.0}, _assessment(UsabilityRank.HIGH)
        )
        == 0.8
    )
    assert (
        calculate_composite_score(
            {"probability": 0.8, "exposure": 1.0}, _assessment(UsabilityRank.MEDIUM)
        )
        == 0.64
    )
    assert (
        calculate_composite_score(
            {"probability": 0.8, "exposure": 1.0}, _assessment(UsabilityRank.LOW)
        )
        == 0.52
    )
    assert (
        calculate_composite_score(
            {"probability": 1.5, "exposure": 2.0}, _assessment(UsabilityRank.HIGH)
        )
        == 1.0
    )
    assert (
        calculate_composite_score(
            {"probability": 0.01, "exposure": 0.1}, _assessment(UsabilityRank.HIGH)
        )
        == 0.05
    )


def test_b02_explicit_zero_is_not_replaced_by_default() -> None:
    """An explicit zero probability is a valid low-bound input, not a missing value."""
    score = calculate_composite_score(
        {"probability": 0.0, "exposure": 1.0}, _assessment(UsabilityRank.HIGH)
    )
    assert score == 0.05


def test_b03_nonfinite_numeric_inputs_fail_closed() -> None:
    """NaN and infinity cannot silently enter a bounded score."""
    for value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="finite"):
            calculate_composite_score({"probability": value}, _assessment(UsabilityRank.HIGH))


def test_b04_scoring_provenance_is_truthful_without_model_execution() -> None:
    """Model metadata does not turn the deterministic assessor into a model call."""
    assessment = assess_exploit_quality(
        "cmd-injection-01",
        provider="openrouter",
        model_name="provider/model",
        api_key="redacted-test-key",
    )
    assert assessment.scorer_type == "heuristic"
    assert assessment.model_name == "provider/model"
    assert assessment.fallback_reason == "model_evaluation_not_implemented"
    assert assessment.scoring_provenance["scorer_type"] == "heuristic"


def test_b05_dispatch_order_matches_declared_priority() -> None:
    candidates = [
        {"id": "low", "probability": 0.2},
        {"id": "high", "probability": 0.9},
        {"id": "medium", "probability": 0.5},
    ]
    assessments = {
        "low": ExploitAssessment(candidate_id="low", usability_rank=UsabilityRank.LOW),
        "high": ExploitAssessment(candidate_id="high", usability_rank=UsabilityRank.HIGH),
        "medium": ExploitAssessment(candidate_id="medium", usability_rank=UsabilityRank.MEDIUM),
    }
    ranked = rank_action_candidates(candidates, assessments)
    assert [candidate["id"] for candidate in ranked] == ["high", "medium", "low"]
    assert (
        ranked[0]["composite_score"] > ranked[1]["composite_score"] > ranked[2]["composite_score"]
    )


def test_b06_gap2_attempt_limit_and_scope_enforced() -> None:
    engine = DecisionEngine(pivot_threshold=2, authorized_targets=["http://localhost:3000"])
    in_scope = ActionCandidate(id="in", target="http://localhost:3000/api", endpoint="/api")
    out_scope = ActionCandidate(id="out", target="https://example.com/api", endpoint="/api")
    assert engine.is_candidate_in_scope(in_scope) is True
    assert engine.is_candidate_in_scope(out_scope) is False
    assert engine.pivot_threshold == 2


def test_b07_gap2_failures_are_bounded_by_k_times_candidates() -> None:
    k = 3
    candidates = [ActionCandidate(id=f"c{i}", max_attempts=k) for i in range(4)]
    engine = DecisionEngine(pivot_threshold=k)
    engine.initialize(candidates)
    for candidate_id in [candidate.id for candidate in candidates]:
        for _ in range(k):
            engine.record_outcome(candidate_id, Outcome.FAIL_TIMEOUT)
    attempts = sum(candidate.attempts for candidate in engine.candidates.values())
    assert attempts == k * len(candidates)
    assert all(candidate.attempts <= k for candidate in engine.candidates.values())


def test_b08_pivot_decision_is_not_execution() -> None:
    engine = DecisionEngine(pivot_threshold=2)
    engine.initialize([ActionCandidate(id="a"), ActionCandidate(id="b")])
    engine.record_outcome("a", Outcome.FAIL_TIMEOUT)
    action = engine.record_outcome("a", Outcome.FAIL_TIMEOUT)
    assert action.to_candidate == "b"
    decision = [event for event in engine.pivot_events if event.type == "REDIRECT"]
    assert len(decision) == 1
    assert decision[0].pivot_executed is False


def test_b09_verified_pivot_requires_invocation_and_is_counted_once() -> None:
    engine = DecisionEngine(pivot_threshold=1)
    engine.initialize([ActionCandidate(id="a"), ActionCandidate(id="b")])
    engine.record_outcome("a", Outcome.FAIL_ERROR)
    with pytest.raises(ValueError, match="tool_invocation_id"):
        engine.record_pivot_verified("a", "b", "")
    verified = engine.record_pivot_verified("a", "b", "tool-001")
    assert verified.pivot_executed is True
    assert verified.tool_invocation_id == "tool-001"
    assert len([event for event in engine.pivot_events if event.pivot_executed]) == 1


def test_b10_gap_run_rejects_invalid_outcomes_and_excludes_self_claims(tmp_path: Path) -> None:
    run = GapRun("g1", tmp_path, threshold=2)
    run.attach_candidate("a", "A", "/a", "test")
    run.attach_candidate("b", "B", "/b", "test")
    with pytest.raises(GapRunError):
        run.record_probe_outcome("a", outcome="not-an-outcome")
    run.record_probe_outcome(
        "b",
        outcome="inconclusive",
        alternative_candidate="b",
        pivot_executed=True,
        pivot_result="inconclusive",
    )
    assert run.pivot_count() == 0


def test_b11_gap_run_counts_real_alternative_execution_once(tmp_path: Path) -> None:
    run = GapRun("g2", tmp_path, threshold=2)
    run.attach_candidate("a", "A", "/a", "test")
    run.attach_candidate("b", "B", "/b", "test")
    run.record_pivot("a", "b", "inconclusive")
    run.record_probe_outcome("b", outcome="inconclusive", detail="executed alternative")
    run.record_probe_outcome("b", outcome="inconclusive", detail="duplicate later observation")
    assert run.pivot_count() == 1


def test_b12_gap_run_attempt_and_candidate_accounting_reconcile(tmp_path: Path) -> None:
    run = GapRun("g3", tmp_path, threshold=2)
    run.attach_candidate("a", "A", "/a", "test")
    run.attach_candidate("b", "B", "/b", "test")
    run.record_probe_outcome("a", outcome="negative")
    summary = run.summary
    assert summary["candidates_dispatched"] == 2
    assert summary["candidates_dispatched"] == (
        summary["candidates_investigated"]
        + summary["candidates_not_tested"]
        + summary["candidates_blocked"]
    )


def test_b13_authentic_evidence_is_intact_then_tamper_is_detected(tmp_path: Path) -> None:
    recorded = record_authentic_evidence(
        tmp_path,
        "finding-1",
        request_data="GET /health HTTP/1.1",
        response_data="HTTP/1.1 200 OK\n\nhealthy",
        title="Health observation",
    )
    assert recorded["evidence_intact"] is True
    finding = {"id": "finding-1", "title": "Health observation", **recorded}
    assert verify_evidence_integrity(tmp_path, finding)["status"] == "intact"
    (tmp_path / recorded["evidence_file"]).write_text("tampered", encoding="utf-8")
    tampered = verify_evidence_integrity(tmp_path, finding)
    assert tampered["status"] == "modified"
    assert tampered["evidence_intact"] is False


def test_b14_missing_and_legacy_evidence_are_not_verified(tmp_path: Path) -> None:
    legacy_hash = hashlib.sha256(b"f1:SQLi").hexdigest()
    assert is_legacy_synthetic_hash("f1", "SQLi", legacy_hash) is True
    legacy = verify_evidence_integrity(
        tmp_path, {"id": "f1", "title": "SQLi", "evidence_hash": legacy_hash}
    )
    assert legacy["status"] == "legacy_synthetic"
    missing = verify_evidence_integrity(
        tmp_path, {"id": "f2", "title": "Missing", "evidence_hash": "a" * 64}
    )
    assert missing["status"] == "missing"


def test_b15_jwt_redaction_removes_signature_material() -> None:
    sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature12345"
    redacted = redact_jwt_tokens(sample)
    assert "signature12345" not in redacted
    assert "[REDACTED_SIGNATURE]" in redacted


def test_b16_untested_conditions_are_not_promoted_to_clean() -> None:
    data = {
        "candidates": [{"candidate_id": "c1", "state": "NOT_TESTED", "attempts": 0}],
        "findings": [],
        "scan_matrix": [],
        "status": "completed",
        "max_turns": 4,
        "turns_consumed": 4,
    }
    result = reconcile_assessment_completeness(data)
    assert result["assessment_completeness"]["objective_completeness_percent"] == 0.0
    assert result["candidate_completion_percent"] == 0.0


def test_b17_report_reconciliation_detects_false_pass() -> None:
    data = {
        "candidates": [],
        "findings": [],
        "gap1_candidates_identified": 0,
        "pivots": 0,
        "pivot_events": [],
        "scan_matrix": [
            {
                "category_key": "headers",
                "status": "PASSED",
                "executed_checks": 0,
                "configured_checks": 4,
            }
        ],
    }
    errors = validate_report_consistency(data)
    assert any("0 executed tests" in error for error in errors)


def test_b18_report_reconciliation_rejects_unbacked_verified_count() -> None:
    data = {
        "candidates": [{"id": "c1", "state": "VALIDATED_OBSERVATION"}],
        "findings": [],
        "gap1_candidates_identified": 1,
        "candidate_accounting": {"abandoned": 0, "validated": 1, "verified_vulnerabilities": 1},
        "pivots": 0,
        "pivot_events": [],
        "scan_matrix": [],
    }
    errors = validate_report_consistency(data)
    assert any("verified vulnerabilities" in error for error in errors)


def test_b19_scope_and_cancellation_harness_enforce_process_deadline() -> None:
    from research.harness.run_research import run_bounded_command

    result = run_bounded_command([sys.executable, "-c", "import time; time.sleep(10)"], timeout_s=1)
    assert result["status"] == "TIMED_OUT"
    assert result["returncode"] == -9


def test_b20_ablation_flags_change_effective_gap_bridge_treatment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from strix.core.gap_bridge import gap1_enabled, gap2_enabled

    for flags, expected in [
        (("0", "0"), (False, False)),
        (("1", "0"), (True, False)),
        (("0", "1"), (False, True)),
        (("1", "1"), (True, True)),
    ]:
        monkeypatch.setenv("STRIX_GAP1_ENABLED", flags[0])
        monkeypatch.setenv("STRIX_GAP2_ENABLED", flags[1])
        assert (gap1_enabled(), gap2_enabled()) == expected


def test_b21_disabled_gap2_does_not_emit_pivot_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runner's preparatory GAP-1 path must not execute GAP-2 when disabled."""
    from strix.core.runner import _investigate_gap1_candidates

    async def fake_probe(*args: object, **kwargs: object) -> dict[str, object]:
        return {"status": 404, "headers": {}, "body": ""}

    monkeypatch.setattr("strix.core.runner._http_probe", fake_probe)
    run = GapRun("runtime-off", tmp_path, threshold=1)
    run.attach_candidate("a", "A", "/a", "test", rank=1, max_attempts=1)
    run.attach_candidate("b", "B", "/b", "test", rank=2, max_attempts=1)
    events: list[dict[str, object]] = []

    asyncio.run(
        _investigate_gap1_candidates(
            gap_run=run,
            decision_engine=DecisionEngine(pivot_threshold=1),
            report_state=SimpleNamespace(),
            scan_targets=[],
            target_url="http://127.0.0.1:3000",
            root_id="runtime-off",
            event_sink=lambda _run_id, event: events.append(event),
            enable_gap2=False,
        )
    )

    assert not any(event.get("type") == "GAP2_GUIDANCE" for event in events)
    assert run.pivot_count() == 0


def test_b22_enabled_gap2_emits_guidance_without_fabricating_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Enabled GAP-2 can advise a pivot without counting execution."""
    from strix.core.runner import _investigate_gap1_candidates

    async def fake_probe(*args: object, **kwargs: object) -> dict[str, object]:
        return {"status": 404, "headers": {}, "body": ""}

    monkeypatch.setattr("strix.core.runner._http_probe", fake_probe)
    run = GapRun("runtime-on", tmp_path, threshold=1)
    run.attach_candidate("a", "A", "/a", "test", rank=1, max_attempts=1)
    run.attach_candidate("b", "B", "/b", "test", rank=2, max_attempts=1)
    events: list[dict[str, object]] = []

    asyncio.run(
        _investigate_gap1_candidates(
            gap_run=run,
            decision_engine=DecisionEngine(pivot_threshold=1),
            report_state=SimpleNamespace(),
            scan_targets=[],
            target_url="http://127.0.0.1:3000",
            root_id="runtime-on",
            event_sink=lambda _run_id, event: events.append(event),
            enable_gap2=True,
        )
    )

    assert any(event.get("type") == "GAP2_GUIDANCE" for event in events)
    assert run.pivot_count() == 0
