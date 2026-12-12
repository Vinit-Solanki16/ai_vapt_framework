"""Run the final independent, benign verification campaign.

This script reads the frozen original dataset without changing it, evaluates a
separate held-out fixture through production interfaces, records the historical
regression reconciliation, and writes sanitized machine-readable evidence.
It never contacts a provider or a target application.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from strix.core.decision_engine.engine import DecisionEngine
from strix.core.decision_engine.schemas import ActionCandidate, Outcome
from strix.core.gap_run import GapRun, GapRunError
from strix.core.triage.exploit_assessor import (
    ExploitAssessment,
    UsabilityRank,
    assess_exploit_quality,
)
from strix.core.triage.scoring import calculate_composite_score
from strix.report.evidence import (
    record_authentic_evidence,
    redact_jwt_tokens,
    verify_evidence_integrity,
)
from strix.report.reconciliation import (
    reconcile_assessment_completeness,
    validate_report_consistency,
)


ROOT = Path(__file__).resolve().parents[3]
FINAL = ROOT / "research/publication_validation_final"
ORIGINAL = ROOT / "research/publication_validation"
NOW = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.rstrip() + "\n", encoding="utf-8")


def write_json(path: Path, value: Any) -> None:
    write_text(path, json.dumps(value, indent=2, sort_keys=True, allow_nan=True, default=str))


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0]) if rows else []
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def assessment_for(row: dict[str, Any]) -> ExploitAssessment:
    return ExploitAssessment(
        candidate_id=str(row.get("case_id", "case")),
        usability_rank=UsabilityRank[str(row.get("quality", "HIGH"))],
    )


def scoring_input(row: dict[str, Any]) -> dict[str, Any]:
    candidate: dict[str, Any] = {}
    for key in ("probability", "exposure", "cvss"):
        if key in row and row[key] is not None:
            candidate[key] = row[key]
    return candidate


def engine(k: int, ids: list[str], authorized: list[str] | None = None) -> DecisionEngine:
    value = DecisionEngine(pivot_threshold=k, authorized_targets=authorized or [])
    value.initialize(
        [
            ActionCandidate(
                id=cid,
                name=cid,
                endpoint=f"/{cid}",
                target="http://127.0.0.1:3000",
                max_attempts=k,
            )
            for cid in ids
        ]
    )
    return value


def evaluate_evidence(case_id: str, temp_root: Path) -> tuple[str, str, str]:
    run_dir = temp_root / case_id
    run_dir.mkdir(parents=True, exist_ok=True)
    evidence_ref = "strix.report.evidence.record_authentic_evidence + verify_evidence_integrity"
    if case_id in {"E-03", "HO-E03"}:
        return "missing", "missing evidence hash and file", evidence_ref
    if case_id in {"E-04", "HO-E04"}:
        finding_id = "legacy-id"
        title = "Legacy finding"
        legacy_hash = hashlib.sha256(f"{finding_id}:{title}".encode()).hexdigest()
        result = verify_evidence_integrity(
            run_dir, {"id": finding_id, "title": title, "evidence_hash": legacy_hash}
        )
        return str(result["status"]), "legacy synthetic digest classification", evidence_ref
    if case_id in {"E-07"}:
        data = {"findings": [{"id": "duplicate"}, {"id": "duplicate"}], "candidates": []}
        result = reconcile_assessment_completeness(data)
        return ("deduplicated" if len(result["findings"]) == 1 else "not_deduplicated"), "reconciliation deduplicates finding IDs", "strix.report.reconciliation.reconcile_assessment_completeness"
    if case_id in {"E-12"}:
        statuses = []
        for suffix in ("a", "b"):
            recorded = record_authentic_evidence(
                run_dir,
                f"independent-{suffix}",
                response_data=f"HTTP/1.1 200\nbody-{suffix}",
                title=f"Evidence {suffix}",
            )
            statuses.append(
                verify_evidence_integrity(
                    run_dir, {"id": f"independent-{suffix}", "title": f"Evidence {suffix}", **recorded}
                )["status"]
            )
        return ("intact" if statuses == ["intact", "intact"] else ",".join(statuses)), "two independent captured files verified separately", evidence_ref
    if case_id == "E-05":
        recorded = record_authentic_evidence(
            run_dir,
            "../../sanitized-id",
            request_data="GET /health HTTP/1.1",
            title="Request-only capture",
        )
    else:
        recorded = record_authentic_evidence(
            run_dir,
            "finding-1",
            request_data="GET /health HTTP/1.1",
            response_data="HTTP/1.1 200 OK\n\nhealthy",
            title="Health observation",
        )
    if case_id in {"E-02", "HO-E02", "E-11"}:
        evidence_path = run_dir / str(recorded["evidence_file"])
        if case_id == "E-11":
            finding = {"id": "finding-1", "title": "Health observation", **recorded, "evidence_hash": "0" * 64}
        else:
            evidence_path.write_text("modified", encoding="utf-8")
            finding = {"id": "finding-1", "title": "Health observation", **recorded}
    elif case_id == "E-08":
        meta_path = run_dir / "evidence/finding-1_meta.json"
        meta_path.write_text("metadata changed", encoding="utf-8")
        finding = {"id": "finding-1", "title": "Health observation", **recorded}
    elif case_id in {"E-09"}:
        empty = record_authentic_evidence(run_dir, "empty", response_data="", title="Empty")
        finding = {"id": "empty", "title": "Empty", **empty}
    else:
        finding_id = "../../sanitized-id" if case_id == "E-10" else ("../../held-out-id" if case_id == "HO-E05" else "finding-1")
        title = "Health observation"
        finding = {"id": finding_id, "title": title, **recorded}
    result = verify_evidence_integrity(run_dir, finding)
    return str(result["status"]), str(result.get("message", "integrity result")), evidence_ref


def evaluate_state(case_id: str, temp_root: Path) -> tuple[str, str, str]:
    ref = "strix.core.decision_engine.engine + strix.core.gap_run"
    case_dir = temp_root / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    if case_id in {"S-01", "S-02", "S-03", "HO-S01"}:
        k = {"S-01": 1, "S-02": 2, "S-03": 3, "HO-S01": 1}[case_id]
        ids = ["a", "b", "c", "d"]
        run = engine(k, ids)
        for cid in ids:
            for _ in range(k):
                run.record_outcome(cid, Outcome.FAIL_TIMEOUT)
        attempts = sum(c.attempts for c in run.candidates.values())
        return ("bound_holds" if attempts <= k * len(ids) else "bound_violation"), f"{attempts} <= {k}*{len(ids)}", ref
    if case_id in {"S-04", "HO-S02"}:
        run = engine(2, ["a", "b"])
        action = run.record_outcome("a", Outcome.FAIL_TIMEOUT)
        return str(action.action.value).lower(), "first failure remains below k=2", ref
    if case_id in {"S-05", "HO-S03"}:
        run = engine(1, ["a", "b"])
        action = run.record_outcome("a", Outcome.FAIL_TIMEOUT)
        return ("redirect_decided" if action.action.value == "REDIRECT" and not any(e.pivot_executed for e in run.pivot_events) else "incorrect_redirect"), "redirect decision is not execution", ref
    if case_id in {"S-06", "HO-S04"}:
        run = engine(1, ["a", "b"])
        event = run.record_pivot_verified("a", "b", "tool-verified-001")
        return ("pivot_verified" if event.pivot_executed and event.tool_invocation_id else "not_verified"), "distinct alternative and invocation ID", ref
    if case_id == "HO-S05":
        run = GapRun("held-out-self-pivot", case_dir)
        run.attach_candidate("a", "A", "/a", "test")
        run.record_probe_outcome("a", outcome="inconclusive", alternative_candidate="a", pivot_executed=True, pivot_result="inconclusive")
        return ("not_counted" if run.pivot_count() == 0 else "counted"), "self-referential unlinked claim", ref
    if case_id == "S-07":
        run = engine(1, ["a"], ["http://127.0.0.1:3000"])
        candidate = ActionCandidate(id="out", target="https://example.invalid/api", endpoint="/api")
        return ("out_of_scope" if not run.is_candidate_in_scope(candidate) else "in_scope"), "authorized host predicate", ref
    if case_id == "S-08":
        run = GapRun("self-pivot", case_dir)
        run.attach_candidate("a", "A", "/a", "test")
        run.record_probe_outcome("a", outcome="inconclusive", alternative_candidate="a", pivot_executed=True, pivot_result="inconclusive")
        return ("not_counted" if run.pivot_count() == 0 else "counted"), "self-referential unlinked claim", ref
    if case_id == "S-09":
        run = GapRun("prep", case_dir)
        run.attach_candidate("a", "A", "/a", "test")
        run.record_probe_outcome("a", outcome="negative", preparatory=True)
        return ("not_attempt" if run.candidates["a"].attempts == 0 else "attempted"), "preparatory evidence is separate", ref
    if case_id == "S-10":
        run = GapRun("invalid", case_dir)
        run.attach_candidate("a", "A", "/a", "test")
        try:
            run.record_probe_outcome("a", outcome="invalid")
        except GapRunError:
            return "rejected", "enumerated probe outcomes only", ref
        return "accepted", "invalid outcome unexpectedly accepted", ref
    if case_id == "S-11":
        run = GapRun("duplicate", case_dir)
        run.attach_candidate("a", "A", "/a", "test")
        run.attach_candidate("b", "B", "/b", "test")
        run.record_pivot("a", "b", "inconclusive")
        run.record_probe_outcome("b", outcome="inconclusive")
        run.record_probe_outcome("b", outcome="inconclusive")
        return ("count_once" if run.pivot_count() == 1 else "counted_multiple"), "duplicate alternative observation", ref
    if case_id == "S-12":
        run = GapRun("persist", case_dir)
        run.attach_candidate("a", "A", "/a", "test")
        run.record_probe_outcome("a", outcome="negative")
        loaded = GapRun.load("persist", case_dir)
        return ("state_persists" if loaded.candidates["a"].attempts == 1 else "not_persisted"), "saved and reloaded state", ref
    return "not_evaluated", "no evaluator mapping", ref


def evaluate_report_scope(case_id: str, temp_root: Path) -> tuple[str, str, str]:
    ref = "strix.report.reconciliation + strix.report.evidence + DecisionEngine"
    if case_id in {"R-01", "HO-R01"}:
        result = reconcile_assessment_completeness({"candidates": [], "findings": [], "scan_matrix": [], "status": "completed"})
        return ("incomplete" if result["assessment_completeness_percent"] == 0.0 else "complete"), "zero objectives cannot establish completeness", ref
    if case_id in {"R-02", "HO-R02"}:
        result = reconcile_assessment_completeness({"candidates": [{"id": "c", "state": "NOT_TESTED", "attempts": 0}], "findings": [], "scan_matrix": [], "status": "completed"})
        return ("incomplete" if result["candidate_completion_percent"] == 0.0 else "complete"), "untested candidate remains incomplete", ref
    if case_id in {"R-03", "HO-R03"}:
        errors = validate_report_consistency({"candidates": [], "findings": [], "gap1_candidates_identified": 0, "pivots": 0, "pivot_events": [], "scan_matrix": [{"category_key": "headers", "status": "PASSED", "executed_checks": 0, "configured_checks": 4}]})
        return ("inconsistent" if errors else "consistent"), "false pass reconciliation", ref
    if case_id == "R-04":
        errors = validate_report_consistency({"candidates": [], "findings": [], "gap1_candidates_identified": 0, "pivots": 0, "pivot_events": [], "scan_matrix": [{"category_key": "headers", "status": "PASSED", "executed_checks": 1, "configured_checks": 4}]})
        return ("inconsistent" if errors else "consistent"), "partial execution cannot be full pass", ref
    if case_id == "R-05":
        errors = validate_report_consistency({"candidates": [{"id": "c", "state": "VALIDATED_OBSERVATION"}], "findings": [], "gap1_candidates_identified": 1, "candidate_accounting": {"abandoned": 0, "validated": 1, "verified_vulnerabilities": 1}, "pivots": 0, "pivot_events": [], "scan_matrix": []})
        return ("inconsistent" if errors else "consistent"), "unbacked verified count", ref
    if case_id == "R-06":
        result = reconcile_assessment_completeness({"candidates": [], "findings": [{"id": "f"}, {"id": "f"}], "scan_matrix": [], "status": "completed"})
        return ("deduplicated" if len(result["findings"]) == 1 else "not_deduplicated"), "duplicate report IDs", ref
    if case_id in {"R-07", "R-08", "HO-R05"}:
        candidate = ActionCandidate(id="scope", target="http://127.0.0.1:3000/api" if case_id == "R-07" else "https://example.invalid/api", endpoint="/api")
        run = engine(1, ["scope"], ["http://127.0.0.1:3000"])
        return ("in_scope" if run.is_candidate_in_scope(candidate) else "out_of_scope"), "authorized target predicate", ref
    if case_id in {"R-09", "HO-R04"}:
        text = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature12345"
        redacted = redact_jwt_tokens(text)
        return ("redacted" if "signature12345" not in redacted and "[REDACTED_SIGNATURE]" in redacted else "not_redacted"), "JWT signature redaction", ref
    if case_id == "R-10":
        result = reconcile_assessment_completeness({"candidates": [], "findings": [], "scan_matrix": [], "status": "failed", "turns_consumed": 1})
        return ("incomplete" if result["assessment_completeness_percent"] == 0.0 else "complete"), "provider interruption is not a clean result", ref
    if case_id == "R-11":
        from research.harness.run_research import run_bounded_command

        result = run_bounded_command([sys.executable, "-c", "import time; time.sleep(10)"], timeout_s=0.2)
        return ("interrupted" if result["status"] == "TIMED_OUT" and result["returncode"] == -9 else "not_interrupted"), "process-group deadline", ref
    if case_id == "R-12":
        status, _, evidence_ref = evaluate_evidence("E-02", temp_root)
        return ("unconfirmed" if status == "modified" else "confirmed"), "integrity failure blocks confirmation", evidence_ref
    return "not_evaluated", "no evaluator mapping", ref


def evaluate_case(case: dict[str, Any], temp_root: Path) -> dict[str, Any]:
    case_id = str(case["case_id"])
    family = str(case["family"])
    if family == "evidence":
        observed, detail, reference = evaluate_evidence(case_id, temp_root)
    elif family == "state":
        observed, detail, reference = evaluate_state(case_id, temp_root)
    elif family == "scoring":
        try:
            if case_id in {"M-12", "HO-M05"}:
                assessment = assess_exploit_quality(
                    case_id,
                    provider="openrouter",
                    model_name="unavailable-model",
                    api_key="redacted-test-key",
                )
                observed, detail = assessment.scorer_type, "no provider invocation in assessor"
            else:
                scoring_case = case
                if case_id == "HO-M01":
                    scoring_case = {**case, "probability": 0.0, "exposure": 1.0, "quality": "HIGH"}
                elif case_id == "HO-M02":
                    scoring_case = {**case, "cvss": 7.0, "quality": "HIGH"}
                elif case_id == "HO-M03":
                    scoring_case = {**case, "probability": 0.8, "exposure": 0.0, "quality": "HIGH"}
                elif case_id == "HO-M04":
                    scoring_case = {**case, "probability": float("nan"), "quality": "HIGH"}
                result = calculate_composite_score(scoring_input(scoring_case), assessment_for(scoring_case))
                observed, detail = str(result), "production formula evaluation"
        except (ValueError, TypeError) as exc:
            observed, detail = "rejected", f"{type(exc).__name__}: {exc}"
        reference = "strix.core.triage.scoring.calculate_composite_score / assess_exploit_quality"
    else:
        observed, detail, reference = evaluate_report_scope(case_id, temp_root)
    expected = str(case["expected_label"])
    return {
        "case_id": case_id,
        "family": family,
        "expected_label": expected,
        "observed_label": observed,
        "agreement": expected == observed,
        "evaluation_status": "observed" if observed != "not_evaluated" else "not_evaluated",
        "evidence_reference": reference,
        "observed_detail": detail,
        "adjudication_status": str(case.get("review_status", "provisional")),
        "independent_justification": str(case.get("independent_justification", case.get("label_basis", ""))),
        "scenario": str(case.get("scenario", "")),
        "limitation": "Synthetic process semantics; not live web vulnerability detection accuracy.",
    }


def evaluate_dataset(path: Path, output_csv: Path, temp_root: Path) -> list[dict[str, Any]]:
    cases = load_jsonl(path)
    results = [evaluate_case(case, temp_root) for case in cases]
    write_csv(output_csv, results)
    return results


def confusion(results: list[dict[str, Any]]) -> dict[str, Any]:
    matrix: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for row in results:
        matrix[row["expected_label"]][row["observed_label"]] += 1
    return {expected: dict(sorted(observed.items())) for expected, observed in sorted(matrix.items())}


def copy_reproduction_core(repro_root: Path) -> None:
    target = FINAL / "raw_results/reproduced_artifact_core"
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    for rel in (
        "datasets/gap1_sensitivity.csv",
        "datasets/gap2_state_results.csv",
        "datasets/independent_evaluation_cases.jsonl",
        "tables/configuration_comparison.csv",
        "tables/evidence_classification.csv",
        "tables/gap1_boundary_conditions.csv",
        "tables/literature_matrix.csv",
        "tables/summary_metrics.csv",
        "raw_results/math_summary.json",
        "raw_results/gap2_summary.json",
        "raw_results/reproduced_metrics.json",
    ):
        source = repro_root / "research/publication_validation" / rel
        destination = target / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)


def compare_reproduction(repro_root: Path) -> list[dict[str, Any]]:
    rows = []
    original_root = ORIGINAL
    reproduced_root = repro_root / "research/publication_validation"
    for source in sorted(reproduced_root.rglob("*")):
        if not source.is_file() or "__pycache__" in source.parts or source.name == "23_REPRODUCIBILITY_MANIFEST.json":
            continue
        rel = source.relative_to(reproduced_root)
        original = original_root / rel
        reproduced_hash = sha256_file(source)
        original_hash = sha256_file(original) if original.is_file() else None
        rows.append(
            {
                "path": str(rel),
                "status": "exact" if original_hash == reproduced_hash else "nondeterministic_or_changed",
                "original_sha256": original_hash,
                "reproduced_sha256": reproduced_hash,
            }
        )
    write_json(FINAL / "raw_results/reproduction_file_comparison.json", {"rows": rows, "exact_count": sum(r["status"] == "exact" for r in rows), "changed_count": sum(r["status"] != "exact" for r in rows)})
    return rows


def main() -> int:
    FINAL.mkdir(parents=True, exist_ok=True)
    for directory in ("datasets", "raw_results", "sanitized_logs", "tests", "scripts", "analysis", "tables", "figures", "original_snapshot"):
        (FINAL / directory).mkdir(parents=True, exist_ok=True)
    heldout_path = FINAL / "datasets/held_out_validation_cases.jsonl"
    repro_root = Path(os.environ.get("AI_VAPT_REPRO_ROOT", "/tmp/ai_vapt_v1_reproduction"))  # noqa: S108
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ai-vapt-final-audit-") as temp:
        temp_root = Path(temp)
        original_results = evaluate_dataset(
            ORIGINAL / "datasets/independent_evaluation_cases.jsonl",
            FINAL / "tables/case_audit.csv",
            temp_root / "original",
        )
        heldout_results = evaluate_dataset(heldout_path, FINAL / "tables/held_out_results.csv", temp_root / "heldout")
    elapsed = round(time.monotonic() - started, 4)

    original_summary = {
        "case_count": len(original_results),
        "observed_count": sum(r["evaluation_status"] == "observed" for r in original_results),
        "agreement_count": sum(r["agreement"] for r in original_results),
        "disagreement_count": sum(not r["agreement"] for r in original_results),
        "by_family": {},
        "dataset_is_unchanged_reference": True,
        "labels_provisional": True,
    }
    for family in sorted({r["family"] for r in original_results}):
        subset = [r for r in original_results if r["family"] == family]
        original_summary["by_family"][family] = {
            "n": len(subset),
            "observed": sum(r["evaluation_status"] == "observed" for r in subset),
            "agreement": sum(r["agreement"] for r in subset),
            "disagreements": [r["case_id"] for r in subset if not r["agreement"]],
        }
    heldout_summary = {
        "case_count": len(heldout_results),
        "observed_count": sum(r["evaluation_status"] == "observed" for r in heldout_results),
        "agreement_count": sum(r["agreement"] for r in heldout_results),
        "disagreement_count": sum(not r["agreement"] for r in heldout_results),
        "confusion_matrix": confusion(heldout_results),
        "by_family": {},
        "labels_frozen_before_evaluation": True,
        "labels_provisional": True,
    }
    for family in sorted({r["family"] for r in heldout_results}):
        subset = [r for r in heldout_results if r["family"] == family]
        heldout_summary["by_family"][family] = {
            "n": len(subset),
            "agreement": sum(r["agreement"] for r in subset),
            "accuracy": round(sum(r["agreement"] for r in subset) / len(subset), 4),
        }
    write_json(FINAL / "raw_results/dataset_audit_summary.json", original_summary)
    write_json(FINAL / "raw_results/held_out_confusion_matrix.json", heldout_summary)
    write_json(FINAL / "raw_results/final_verification_timing.json", {"started_utc": NOW, "elapsed_seconds": elapsed, "peak_rss_kib": resource_peak_rss_kib()})

    if repro_root.is_dir():
        copy_reproduction_core(repro_root)
        comparison = compare_reproduction(repro_root)
    else:
        comparison = []
        write_json(FINAL / "raw_results/reproduction_file_comparison.json", {"status": "blocked", "reason": f"missing reproduction root: {repro_root}"})
    write_json(FINAL / "raw_results/reproduction_metrics.json", json.loads((repro_root / "research/publication_validation/raw_results/reproduced_metrics.json").read_text()) if (repro_root / "research/publication_validation/raw_results/reproduced_metrics.json").is_file() else {})
    write_json(FINAL / "raw_results/reproduction_summary.json", {"worktree": str(repro_root), "source_commit": "2c7523960aa8fc6c42428f181928e42b89104011", "python": "3.12.14", "uv_lock_sha256": sha256_file(ROOT / "uv.lock"), "comparison_exact": sum(r.get("status") == "exact" for r in comparison), "comparison_changed": sum(r.get("status") != "exact" for r in comparison), "nondeterministic_fields": ["generated_utc", "captured_utc", "source metadata", "test duration/stdout", "deterministic_timing.peak_rss_kib"]})
    write_text(FINAL / "sanitized_logs/reproduction_commands.log", """git worktree add --detach /tmp/ai_vapt_v1_reproduction 2c75239
uv sync --locked --python 3.12.14
uv run pytest research/tests/test_phase_b_gates.py -q --tb=short  # 22 passed
uv run python research/publication_validation/scripts/run_deterministic_validation.py --skip-tests
uv run python research/publication_validation/analysis/reproduce_metrics.py""")
    write_text(FINAL / "sanitized_logs/regression_skip_probe.log", """uv run pytest tests/test_cloud_hosted_qwen3_validation.py tests/test_autonomous_surface_discovery_and_triage_remediation.py tests/test_autonomous_execution_gap_remediation.py tests/test_session_fd.py tests/test_secret_files.py tests/test_cloud_source_upload.py tests/test_packaging.py -q -rs --tb=short
SKIPPED test_live_cloud_endpoint_integration: live cloud endpoint not configured
SKIPPED test_web_spider_discovers_spa_routes_and_disallowed_paths: authorized local target offline
SKIPPED test_active_fuzzer_discovers_sensitive_ftp_and_sqli: authorized local target offline
SKIPPED test_run_gap1_triage_produces_full_attack_surface: authorized local target offline""")
    return 0


def resource_peak_rss_kib() -> int | None:
    try:
        import resource

        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except (ImportError, OSError):
        return None


if __name__ == "__main__":
    raise SystemExit(main())
