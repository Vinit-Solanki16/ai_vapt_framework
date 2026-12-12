# ruff: noqa: INP001
"""Targeted V1 closure checks for corrected contracts and enforcement."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

from strix.core.decision_engine.engine import DecisionEngine
from strix.core.decision_engine.schemas import ActionCandidate, CandidateState, Outcome
from strix.core.gap_run import GapRun
from strix.report.evidence import record_authentic_evidence, verify_evidence_integrity


def test_request_only_evidence_uses_the_same_hash_contract_for_verify(tmp_path: Path) -> None:
    request = "GET /health HTTP/1.1\r\nHost: localhost\r\n"
    recorded = record_authentic_evidence(tmp_path, "request-only", request_data=request)
    result = verify_evidence_integrity(tmp_path, {"id": "request-only", **recorded})
    assert result["status"] == "intact"
    assert result["evidence_intact"] is True
    assert recorded["evidence_hash"] == hashlib.sha256(request.encode()).hexdigest()


def test_metadata_sidecar_is_a_separate_verified_integrity_boundary(tmp_path: Path) -> None:
    recorded = record_authentic_evidence(
        tmp_path,
        "metadata-boundary",
        response_data="HTTP/1.1 200 OK\n\nhealthy",
        title="Health",
    )
    finding = {"id": "metadata-boundary", "title": "Health", **recorded}
    assert verify_evidence_integrity(tmp_path, finding)["status"] == "intact"
    meta_path = tmp_path / "evidence/metadata-boundary_meta.json"
    meta_path.write_text(
        meta_path.read_text(encoding="utf-8").replace('"title": "Health"', '"title": "Changed"'),
        encoding="utf-8",
    )
    result = verify_evidence_integrity(tmp_path, finding)
    assert result["status"] == "metadata_modified"
    assert result["evidence_artifact_intact"] is True
    assert result["evidence_intact"] is False


def test_decision_engine_rejects_excess_outcomes_without_incrementing_attempts() -> None:
    engine = DecisionEngine(pivot_threshold=2)
    engine.initialize([ActionCandidate(id="candidate")])
    engine.record_outcome("candidate", Outcome.FAIL_TIMEOUT)
    engine.record_outcome("candidate", Outcome.FAIL_TIMEOUT)
    rejected = engine.record_outcome("candidate", Outcome.FAIL_TIMEOUT)
    assert engine.candidates["candidate"].attempts == 2
    assert rejected.action.value == "COMPLETE"
    assert rejected.attempt == 2
    assert any(event.event == "GAP2_ATTEMPT_REJECTED" for event in engine.pivot_events)


def test_gap_run_rejects_excess_probe_without_incrementing_attempts(tmp_path: Path) -> None:
    run = GapRun("excess", tmp_path, threshold=2)
    run.attach_candidate("candidate", "Candidate", "/health", "test", max_attempts=2)
    run.record_probe_outcome("candidate", outcome="negative")
    run.record_probe_outcome("candidate", outcome="negative")
    rejected = run.record_probe_outcome("candidate", outcome="negative")
    assert run.candidates["candidate"].attempts == 2
    assert rejected["rejected"] is True
    assert rejected["accepted"] is False
    assert run.summary["invariant_holds"] is True


def test_gap_run_persists_threshold_and_accounting_state(tmp_path: Path) -> None:
    run = GapRun("persist-closure", tmp_path, threshold=3)
    run.attach_candidate("a", "A", "/a", "test", max_attempts=3)
    run.attach_candidate("b", "B", "/b", "test", max_attempts=3)
    run.record_probe_outcome("a", outcome="blocked", detail="policy")
    run.save()
    loaded = GapRun.load("persist-closure", tmp_path)
    assert loaded.threshold == 3
    assert loaded.candidates["a"].status == "blocked"
    summary = loaded.summary
    assert summary["candidates_dispatched"] == (
        summary["candidates_investigated"]
        + summary["candidates_not_tested"]
        + summary["candidates_blocked"]
    )


def test_scope_predicate_and_lifecycle_state_have_distinct_semantics() -> None:
    engine = DecisionEngine(
        pivot_threshold=1,
        authorized_targets=["http://127.0.0.1:3000"],
    )
    candidate = ActionCandidate(id="out", target="https://example.invalid/api", endpoint="/api")
    assert engine.is_candidate_in_scope(candidate) is False
    engine.initialize([candidate])
    assert engine.candidates["out"].state == CandidateState.BLOCKED


def test_bounded_command_cancellation_is_recorded() -> None:
    from research.harness.run_research import run_bounded_command

    result = run_bounded_command(
        [sys.executable, "-c", "import time; time.sleep(2)"], timeout_s=0.1
    )
    assert result["status"] == "TIMED_OUT"
    assert result["returncode"] == -9


@pytest.mark.parametrize("bad_outcome", ["invalid", ""])
def test_gap_run_rejects_unenumerated_probe_outcomes(tmp_path: Path, bad_outcome: str) -> None:
    run = GapRun("invalid-closure", tmp_path)
    run.attach_candidate("candidate", "Candidate", "/health", "test")
    with pytest.raises(ValueError):
        run.record_probe_outcome("candidate", outcome=bad_outcome)
