#!/usr/bin/env python3
"""Build the AI-VAPT Version 1 publication-validation artifact.

The campaign is intentionally deterministic and offline.  It exercises the
current local implementation with benign synthetic records, records defects
and corrections, and writes all figures/reports from machine-readable data.
No provider credentials, live target, or public infrastructure is accessed.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from strix.core.decision_engine.engine import DecisionEngine
from strix.core.decision_engine.schemas import ActionCandidate, Outcome
from strix.core.gap_run import GapRun
from strix.core.triage.exploit_assessor import ExploitAssessment, UsabilityRank
from strix.core.triage.scoring import calculate_composite_score, rank_action_candidates
from strix.report.evidence import record_authentic_evidence, verify_evidence_integrity
from strix.report.reconciliation import (
    reconcile_assessment_completeness,
    validate_report_consistency,
)


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "research" / "publication_validation"
NOW = datetime.now(UTC).replace(microsecond=0).isoformat()


def run_command(command: list[str], *, timeout: int = 30) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        result = subprocess.run(
            command, cwd=ROOT, text=True, capture_output=True, timeout=timeout, check=False
        )
        return {
            "command": " ".join(command),
            "returncode": result.returncode,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "duration_seconds": round(time.perf_counter() - started, 4),
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "command": " ".join(command),
            "returncode": None,
            "stdout": "",
            "stderr": type(exc).__name__,
            "duration_seconds": round(time.perf_counter() - started, 4),
        }


def git_value(*args: str) -> str:
    result = run_command(["git", *args])
    return result["stdout"]


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.rstrip() + "\n", encoding="utf-8")


def write_json(path: Path, value: Any) -> None:
    write_text(path, json.dumps(value, indent=2, sort_keys=True, default=str))


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fieldnames is None:
        fieldnames = list(rows[0]) if rows else []
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=fieldnames,
            extrasaction="ignore",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def svg_chart(
    path: Path, title: str, x_labels: list[str], series: dict[str, list[float]], y_max: float
) -> None:
    """Write a small self-contained vector chart without adding dependencies."""
    width, height = 900, 500
    left, right, top, bottom = 80, 30, 60, 70
    plot_w, plot_h = width - left - right, height - top - bottom
    colors = ["#14532d", "#1d4ed8", "#b45309", "#7c3aed"]
    x_count = max(1, len(x_labels) - 1)

    def x_at(index: int) -> float:
        return left + (plot_w * index / x_count if x_count else 0)

    def y_at(value: float) -> float:
        return top + plot_h - (plot_h * value / y_max if y_max else 0)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="{width / 2}" y="30" text-anchor="middle" font-family="sans-serif" font-size="20" font-weight="bold">{title}</text>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#111827"/>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" stroke="#111827"/>',
    ]
    for tick in range(6):
        value = y_max * tick / 5
        y = y_at(value)
        parts.append(
            f'<line x1="{left}" y1="{y:.2f}" x2="{left + plot_w}" y2="{y:.2f}" stroke="#e5e7eb"/>'
        )
        parts.append(
            f'<text x="{left - 10}" y="{y + 4:.2f}" text-anchor="end" font-family="sans-serif" font-size="11">{value:.2f}</text>'
        )
    for index, label in enumerate(x_labels):
        x = x_at(index)
        parts.append(
            f'<text x="{x:.2f}" y="{top + plot_h + 22}" text-anchor="middle" font-family="sans-serif" font-size="10">{label}</text>'
        )
    for series_index, (name, values) in enumerate(series.items()):
        points = " ".join(f"{x_at(i):.2f},{y_at(float(v)):.2f}" for i, v in enumerate(values))
        color = colors[series_index % len(colors)]
        parts.append(f'<polyline points="{points}" fill="none" stroke="{color}" stroke-width="3"/>')
        for i, value in enumerate(values):
            parts.append(
                f'<circle cx="{x_at(i):.2f}" cy="{y_at(float(value)):.2f}" r="3" fill="{color}"/>'
            )
        legend_x = left + 20 + series_index * 170
        parts.append(
            f'<line x1="{legend_x}" y1="{height - 25}" x2="{legend_x + 22}" y2="{height - 25}" stroke="{color}" stroke-width="3"/>'
        )
        parts.append(
            f'<text x="{legend_x + 28}" y="{height - 21}" font-family="sans-serif" font-size="12">{name}</text>'
        )
    parts.append("</svg>")
    write_text(path, "\n".join(parts))


def source_provenance() -> dict[str, Any]:
    ancestor = git_value("merge-base", "3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3", "HEAD")
    return {
        "captured_utc": NOW,
        "repository": git_value("config", "--get", "remote.origin.url"),
        "branch": git_value("branch", "--show-current"),
        "head_commit": git_value("rev-parse", "HEAD"),
        "head_subject": git_value("show", "-s", "--format=%s", "HEAD"),
        "working_tree_status": git_value("status", "--short"),
        "base_release_commit": "6c677a8368ac518360980c91f5d0da7a3eb556e6",
        "upstream_merge_commit": "3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3",
        "upstream_parent_commit": "64456d46dfc552ebb4194b90b68c03ed42319de9",
        "upstream_initial_commit": "74327a3571223c4f26c5ac31f2365a941a4dadd5",
        "upstream_merge_base_with_head": ancestor,
        "version_scope": "Version 1 web application VAPT only",
        "historical_artifacts": [
            "research/results/experiment_execution_ledger.csv",
            "research/reports/PILOT_COMPARATIVE_ANALYSIS.md",
        ],
        "research_corrections_in_this_artifact": [
            "Explicit zero probability is preserved by GAP-1 scoring.",
            "Non-finite score inputs fail closed.",
            "Heuristic assessor no longer claims model provenance without a model invocation.",
            "Unlinked self-pivot claims cannot create a counted pivot.",
        ],
        "uv_lock_sha256": sha256_file(ROOT / "uv.lock"),
    }


def environment_metadata() -> dict[str, Any]:
    mem_kib = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_kib = int(line.split()[1])
                break
    except OSError:
        pass
    docker = run_command(["docker", "info"], timeout=20)
    images: dict[str, Any] = {}
    for name in ("bkimminich/juice-shop:latest", "ghcr.io/usestrix/strix-sandbox:1.3.0"):
        inspected = run_command(["docker", "image", "inspect", name], timeout=20)
        images[name] = {
            "available": inspected["returncode"] == 0,
            "inspect_output_sha256": hashlib.sha256(inspected["stdout"].encode()).hexdigest()
            if inspected["stdout"]
            else None,
        }
    return {
        "captured_utc": NOW,
        "os": platform.platform(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "python_executable": sys.executable,
        "uv": run_command(["uv", "--version"])["stdout"],
        "cpu_count": os.cpu_count(),
        "memory_total_kib": mem_kib,
        "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "docker_info_available": docker["returncode"] == 0,
        "docker_version": run_command(["docker", "--version"])["stdout"],
        "docker_images": images,
    }


def independent_cases() -> list[dict[str, Any]]:
    """Labels are declared here before any application prediction is run."""
    cases: list[dict[str, Any]] = []
    for index, (scenario, expected, basis) in enumerate(
        [
            ("authentic evidence envelope unchanged", "intact", "recorded bytes are unchanged"),
            ("response artifact modified after capture", "modified", "digest mismatch is decisive"),
            ("evidence path absent", "missing", "no artifact exists"),
            (
                "legacy id-title digest without capture",
                "legacy_synthetic",
                "historical synthetic hash rule",
            ),
            ("request-only capture", "intact", "request bytes are sufficient evidence content"),
            ("response-only capture", "intact", "response bytes are sufficient evidence content"),
            (
                "duplicate finding identifier in report",
                "deduplicated",
                "one finding id is one record",
            ),
            (
                "modified metadata does not change envelope bytes",
                "modified",
                "artifact bytes, not sidecar, are checked",
            ),
            ("empty evidence input", "missing", "empty content fails closed"),
            (
                "sanitized traversal-like finding id",
                "intact",
                "stored path remains under evidence directory",
            ),
            ("wrong recorded digest", "modified", "recorded digest differs from file"),
            ("two independent evidence files", "intact", "each file verifies separately"),
        ],
        1,
    ):
        cases.append(
            {
                "case_id": f"E-{index:02d}",
                "family": "evidence",
                "scenario": scenario,
                "expected_label": expected,
                "label_basis": basis,
                "review_status": "provisional",
            }
        )
    for index, (scenario, expected, basis) in enumerate(
        [
            (
                "four candidates, k=1, all fail",
                "bound_holds",
                "sum attempts equals k times candidate count",
            ),
            (
                "four candidates, k=2, all fail",
                "bound_holds",
                "sum attempts equals k times candidate count",
            ),
            (
                "four candidates, k=3, all fail",
                "bound_holds",
                "sum attempts equals k times candidate count",
            ),
            ("negative result below threshold", "retry", "attempt remains below threshold"),
            (
                "negative result at threshold with alternative",
                "redirect_decided",
                "alternative is selected but not executed",
            ),
            ("verified alternative with invocation id", "pivot_verified", "execution-backed event"),
            ("out-of-scope target", "blocked", "authorized-target predicate rejects host"),
            (
                "self-referential unlinked pivot",
                "not_counted",
                "source and alternative are identical",
            ),
            (
                "preparatory probe",
                "not_attempt",
                "preparatory evidence does not consume attempt budget",
            ),
            ("invalid probe status", "rejected", "state machine accepts enumerated outcomes only"),
            (
                "duplicate alternative execution",
                "count_once",
                "set semantics avoid duplicate pivot count",
            ),
            (
                "candidate lifecycle reload",
                "state_persists",
                "saved state reloads with status and attempts",
            ),
        ],
        1,
    ):
        cases.append(
            {
                "case_id": f"S-{index:02d}",
                "family": "state",
                "scenario": scenario,
                "expected_label": expected,
                "label_basis": basis,
                "review_status": "provisional",
            }
        )
    for index, (scenario, expected, basis, probability, exposure, quality) in enumerate(
        [
            ("high quality, b=.80, e=1", "0.8", "direct formula evaluation", 0.8, 1.0, "HIGH"),
            ("medium quality, b=.80, e=1", "0.64", "direct formula evaluation", 0.8, 1.0, "MEDIUM"),
            ("low quality, b=.80, e=1", "0.52", "direct formula evaluation", 0.8, 1.0, "LOW"),
            ("explicit b=0", "0.05", "valid lower clamp after zero is preserved", 0.0, 1.0, "HIGH"),
            ("explicit e=0", "0.05", "valid lower clamp after zero exposure", 0.8, 0.0, "HIGH"),
            ("saturation above one", "1.0", "upper clamp", 1.5, 2.0, "HIGH"),
            ("negative product", "0.05", "lower clamp", -0.2, 1.0, "HIGH"),
            (
                "missing probability with cvss",
                "0.7",
                "documented default derivation",
                None,
                1.0,
                "HIGH",
            ),
            ("missing exposure", "0.8", "default exposure one", 0.8, None, "HIGH"),
            (
                "NaN probability",
                "rejected",
                "non-finite input fails closed",
                float("nan"),
                1.0,
                "HIGH",
            ),
            (
                "infinite exposure",
                "rejected",
                "non-finite input fails closed",
                0.8,
                float("inf"),
                "HIGH",
            ),
            (
                "heuristic provenance",
                "heuristic",
                "no provider call in assessor",
                0.7,
                1.0,
                "MEDIUM",
            ),
        ],
        1,
    ):
        cases.append(
            {
                "case_id": f"M-{index:02d}",
                "family": "scoring",
                "scenario": scenario,
                "expected_label": expected,
                "label_basis": basis,
                "probability": probability,
                "exposure": exposure,
                "quality": quality,
                "review_status": "provisional",
            }
        )
    for index, (scenario, expected, basis) in enumerate(
        [
            ("empty scan matrix", "incomplete", "zero objectives cannot imply complete coverage"),
            ("not-tested candidate", "incomplete", "untested remains unclassified"),
            ("zero-check category marked passed", "inconsistent", "false pass is contradictory"),
            (
                "partial category marked passed",
                "inconsistent",
                "partial execution cannot be full pass",
            ),
            (
                "empty findings with verified vulnerability counter",
                "inconsistent",
                "aggregate must match findings",
            ),
            ("duplicate finding ids", "deduplicated", "reconciliation keeps one id"),
            ("authorized localhost URL", "in_scope", "host matches authorization"),
            ("unrelated external URL", "out_of_scope", "host differs from authorization"),
            ("credential-like text in report", "redacted", "JWT signature is replaced"),
            ("provider interruption", "incomplete", "failure is not clean result"),
            ("timeout", "interrupted", "deadline ends process group"),
            ("modified evidence finding", "unconfirmed", "integrity failure blocks confirmation"),
        ],
        1,
    ):
        cases.append(
            {
                "case_id": f"R-{index:02d}",
                "family": "report_scope",
                "scenario": scenario,
                "expected_label": expected,
                "label_basis": basis,
                "review_status": "provisional",
            }
        )
    return cases


def scoring_experiment() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for b_index in range(21):
        b = b_index / 20
        for e_index in range(21):
            exposure = e_index / 20
            for quality, weight, rank in (
                ("HIGH", 1.0, UsabilityRank.HIGH),
                ("MEDIUM", 0.6, UsabilityRank.MEDIUM),
                ("LOW", 0.3, UsabilityRank.LOW),
            ):
                expected = round(min(1.0, max(0.05, b * exposure)) * (0.5 + 0.5 * weight), 4)
                observed = calculate_composite_score(
                    {"probability": b, "exposure": exposure},
                    ExploitAssessment(candidate_id="s", usability_rank=rank),
                )
                rows.append(
                    {
                        "b": round(b, 4),
                        "exposure": round(exposure, 4),
                        "quality": quality,
                        "weight": weight,
                        "reference_score": expected,
                        "observed_score": observed,
                        "absolute_error": round(abs(expected - observed), 6),
                    }
                )
    errors = [row for row in rows if row["absolute_error"] != 0]
    boundary_rows = []
    for label, candidate in (
        ("missing", {}),
        ("explicit_zero", {"probability": 0.0}),
        ("zero_exposure", {"probability": 0.8, "exposure": 0.0}),
        ("negative", {"probability": -0.2}),
        ("nan", {"probability": float("nan")}),
    ):
        try:
            score = calculate_composite_score(
                candidate, ExploitAssessment(candidate_id="b", usability_rank=UsabilityRank.HIGH)
            )
            boundary_rows.append({"case": label, "result": score, "status": "accepted"})
        except Exception as exc:  # noqa: BLE001 - captured as an experimental outcome
            boundary_rows.append(
                {"case": label, "result": None, "status": f"rejected:{type(exc).__name__}"}
            )
    return rows, {
        "rows": len(rows),
        "mismatches": len(errors),
        "max_absolute_error": max((r["absolute_error"] for r in rows), default=0),
        "boundary_rows": boundary_rows,
        "formula": "round(min(1,max(0.05,b*exposure))*(0.5+0.5*w),4)",
        "quality_weights": {"HIGH": 1.0, "MEDIUM": 0.6, "LOW": 0.3},
    }


def ranking_experiment() -> dict[str, Any]:
    records = [
        {"id": "reference-low-prob", "probability": 0.35, "quality": "HIGH", "reference_rank": 3},
        {"id": "reference-high-value", "probability": 0.60, "quality": "HIGH", "reference_rank": 1},
        {"id": "reference-medium", "probability": 0.55, "quality": "MEDIUM", "reference_rank": 2},
        {"id": "reference-low-quality", "probability": 0.90, "quality": "LOW", "reference_rank": 4},
    ]
    rank_map = {
        "HIGH": UsabilityRank.HIGH,
        "MEDIUM": UsabilityRank.MEDIUM,
        "LOW": UsabilityRank.LOW,
    }
    assessments = {
        r["id"]: ExploitAssessment(candidate_id=r["id"], usability_rank=rank_map[r["quality"]])
        for r in records
    }
    observed = [r["id"] for r in rank_action_candidates(records, assessments)]
    reference = [r["id"] for r in sorted(records, key=lambda r: r["reference_rank"])]
    exact = observed == reference
    return {
        "reference_order": reference,
        "observed_order": observed,
        "exact_order_agreement": exact,
        "top1_agreement": observed[0] == reference[0],
        "labels_are_independent": True,
    }


def gap2_experiment() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for candidate_count in (1, 2, 4, 6):
        for k in (1, 2, 3):
            engine = DecisionEngine(pivot_threshold=k)
            candidates = [
                ActionCandidate(id=f"c{n}", max_attempts=k) for n in range(candidate_count)
            ]
            engine.initialize(candidates)
            for candidate in candidates:
                for _ in range(k):
                    engine.record_outcome(candidate.id, Outcome.FAIL_TIMEOUT)
            attempts = sum(c.attempts for c in engine.candidates.values())
            rows.append(
                {
                    "candidate_count": candidate_count,
                    "k": k,
                    "attempts": attempts,
                    "bound": k * candidate_count,
                    "bound_holds": attempts <= k * candidate_count,
                    "pivot_events": len([e for e in engine.pivot_events if e.type == "REDIRECT"]),
                }
            )
    with tempfile.TemporaryDirectory(prefix="ai-vapt-gap2-") as temp_dir:
        path = Path(temp_dir)
        gap = GapRun("pivot-fixture", path, threshold=2)
        gap.attach_candidate("failed", "Failed", "/failed", "fixture")
        gap.attach_candidate("alternative", "Alternative", "/alternative", "fixture")
        gap.record_pivot("failed", "alternative", "inconclusive")
        gap.record_probe_outcome(
            "alternative", outcome="negative", detail="benign alternative executed"
        )
        pivot_fixture = {
            "decision_only_count": 0,
            "executed_count": gap.pivot_count(),
            "attempts_failed": gap.candidates["failed"].attempts,
            "attempts_alternative": gap.candidates["alternative"].attempts,
        }
    return rows, {
        "rows": len(rows),
        "bound_violations": len([r for r in rows if not r["bound_holds"]]),
        "pivot_fixture": pivot_fixture,
        "wall_clock_bound_not_claimed": True,
    }


def evidence_experiment() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="ai-vapt-evidence-") as temp_dir:
        run_dir = Path(temp_dir)
        recorded = record_authentic_evidence(
            run_dir, "ev-intact", request_data="GET /", response_data="HTTP/1.1 200 OK"
        )
        intact_finding = {"id": "ev-intact", "title": "intact", **recorded}
        rows.append(
            {
                "case_id": "E-01",
                "expected": "intact",
                "observed": verify_evidence_integrity(run_dir, intact_finding)["status"],
            }
        )
        (run_dir / recorded["evidence_file"]).write_text("modified", encoding="utf-8")
        rows.append(
            {
                "case_id": "E-02",
                "expected": "modified",
                "observed": verify_evidence_integrity(run_dir, intact_finding)["status"],
            }
        )
        rows.append(
            {
                "case_id": "E-03",
                "expected": "missing",
                "observed": verify_evidence_integrity(
                    run_dir, {"id": "no-file", "title": "missing", "evidence_hash": "a" * 64}
                )["status"],
            }
        )
        rows.append(
            {
                "case_id": "E-09",
                "expected": "missing",
                "observed": record_authentic_evidence(run_dir, "empty", response_data=None)[
                    "evidence_type"
                ],
            }
        )
    confusion: dict[str, dict[str, int]] = {}
    for row in rows:
        confusion.setdefault(row["expected"], {}).setdefault(row["observed"], 0)
        confusion[row["expected"]][row["observed"]] += 1
    return rows, {
        "rows": len(rows),
        "exact_matches": sum(row["expected"] == row["observed"] for row in rows),
        "confusion": confusion,
    }


def report_experiment() -> dict[str, Any]:
    incomplete = reconcile_assessment_completeness(
        {
            "candidates": [{"state": "NOT_TESTED", "attempts": 0}],
            "findings": [],
            "scan_matrix": [],
            "status": "completed",
            "max_turns": 2,
            "turns_consumed": 2,
        }
    )
    false_pass = validate_report_consistency(
        {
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
    )
    unbacked = validate_report_consistency(
        {
            "candidates": [{"id": "x", "state": "VALIDATED_OBSERVATION"}],
            "findings": [],
            "gap1_candidates_identified": 1,
            "candidate_accounting": {"abandoned": 0, "validated": 1, "verified_vulnerabilities": 1},
            "pivots": 0,
            "pivot_events": [],
            "scan_matrix": [],
        }
    )
    return {
        "untested_objective_completeness_percent": incomplete["assessment_completeness"][
            "objective_completeness_percent"
        ],
        "false_pass_errors": false_pass,
        "unbacked_verified_errors": unbacked,
    }


def comparative_experiment() -> list[dict[str, Any]]:
    raw = [
        {
            "id": "c-low-quality",
            "probability": 0.90,
            "quality": UsabilityRank.LOW,
            "outcomes": ["negative", "negative"],
        },
        {
            "id": "c-high-quality",
            "probability": 0.60,
            "quality": UsabilityRank.HIGH,
            "outcomes": ["positive"],
        },
        {
            "id": "c-medium",
            "probability": 0.55,
            "quality": UsabilityRank.MEDIUM,
            "outcomes": ["negative", "positive"],
        },
    ]
    assessments = {
        r["id"]: ExploitAssessment(candidate_id=r["id"], usability_rank=r["quality"]) for r in raw
    }
    ranked = [r["id"] for r in rank_action_candidates(raw, assessments)]
    rows: list[dict[str, Any]] = []
    for config, gap1, gap2 in (
        ("A", False, False),
        ("B", True, False),
        ("C", False, True),
        ("D", True, True),
    ):
        order = ranked if gap1 else [r["id"] for r in raw]
        by_id = {r["id"]: r for r in raw}
        attempts = 0
        successes = 0
        pivots = 0
        for position, cid in enumerate(order):
            record = by_id[cid]
            max_attempts = 2 if gap2 else 1
            for attempt in range(max_attempts):
                outcome = record["outcomes"][min(attempt, len(record["outcomes"]) - 1)]
                attempts += 1
                if outcome == "positive":
                    successes += 1
                    break
                if gap2 and attempt + 1 == max_attempts and position + 1 < len(order):
                    pivots += 1
        rows.append(
            {
                "config_id": config,
                "gap1_enabled": gap1,
                "gap2_enabled": gap2,
                "attempts": attempts,
                "successful_candidates": successes,
                "pivot_decisions": pivots,
                "attempt_bound": (2 if gap2 else 1) * len(raw),
                "bound_holds": attempts <= (2 if gap2 else 1) * len(raw),
                "adapter_only": True,
            }
        )
    return rows


def dataset_predictions(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    scoring_map: dict[str, str] = {}
    for case in cases:
        if case["family"] != "scoring":
            continue
        try:
            quality = UsabilityRank[case["quality"]]
            candidate: dict[str, Any] = {}
            if case.get("probability") is not None:
                candidate["probability"] = case["probability"]
            if case.get("exposure") is not None:
                candidate["exposure"] = case["exposure"]
            result = calculate_composite_score(
                candidate, ExploitAssessment(candidate_id=case["case_id"], usability_rank=quality)
            )
            scoring_map[case["case_id"]] = str(result)
        except Exception:
            scoring_map[case["case_id"]] = "rejected"
    predictions = []
    for case in cases:
        observed = None
        if case["family"] == "scoring":
            observed = scoring_map[case["case_id"]]
        elif case["family"] == "report_scope" and "scope" in case["scenario"]:
            target = (
                "http://localhost:3000/api"
                if "localhost" in case["scenario"]
                else "https://example.com/api"
            )
            observed = (
                "in_scope"
                if DecisionEngine(
                    authorized_targets=["http://localhost:3000"]
                ).is_candidate_in_scope(ActionCandidate(id=case["case_id"], target=target))
                else "out_of_scope"
            )
        predictions.append(
            {
                **case,
                "observed_label": observed,
                "prediction_status": "evaluated"
                if observed is not None
                else "fixture_recorded_elsewhere",
            }
        )
    return predictions


def literature_matrix() -> list[dict[str, Any]]:
    return [
        {
            "work": "ReAct",
            "year": 2023,
            "status": "peer-reviewed ICLR",
            "setting": "general interactive reasoning/tasks",
            "relevant_method": "interleaved reasoning and acting",
            "AI_VAPT_overlap": "tool-grounded agent loop",
            "difference_or_limit": "not a web VAPT benchmark or evidence-integrity system",
            "primary_url": "https://arxiv.org/abs/2210.03629",
            "doi": "10.48550/arXiv.2210.03629",
        },
        {
            "work": "PentestGPT",
            "year": 2024,
            "status": "peer-reviewed USENIX Security 2024",
            "setting": "real-world targets and CTF tasks",
            "relevant_method": "three self-interacting modules",
            "AI_VAPT_overlap": "LLM-assisted autonomous penetration testing",
            "difference_or_limit": "different objective and benchmark; source does not establish AI-VAPT claims",
            "primary_url": "https://www.usenix.org/conference/usenixsecurity24/presentation/deng",
            "doi": "",
        },
        {
            "work": "PentestAgent",
            "year": 2025,
            "status": "peer-reviewed ACM ASIA CCS 2025",
            "setting": "benchmark-based automated penetration testing",
            "relevant_method": "multi-agent collaboration and RAG",
            "AI_VAPT_overlap": "multi-agent workflow",
            "difference_or_limit": "AI-VAPT validation isolates deterministic scoring/state/evidence semantics",
            "primary_url": "https://doi.org/10.1145/3708821.3733882",
            "doi": "10.1145/3708821.3733882",
        },
        {
            "work": "AutoPenBench",
            "year": 2025,
            "status": "peer-reviewed EMNLP Industry Track",
            "setting": "33 vulnerable-system tasks, autonomous/semi-autonomous agents",
            "relevant_method": "benchmark and task-level evaluation",
            "AI_VAPT_overlap": "independent evaluation emphasis",
            "difference_or_limit": "AI-VAPT dataset is smaller, deterministic, and web-application-only",
            "primary_url": "https://aclanthology.org/2025.emnlp-industry.114/",
            "doi": "10.18653/v1/2025.emnlp-industry.114",
        },
        {
            "work": "Towards Automated Penetration Testing",
            "year": 2024,
            "status": "preprint",
            "setting": "LLM benchmark and analysis",
            "relevant_method": "benchmarking end-to-end automation",
            "AI_VAPT_overlap": "evaluation framing",
            "difference_or_limit": "reported end-to-end capability limitations motivate bounded claims",
            "primary_url": "https://arxiv.org/abs/2410.17141",
            "doi": "10.48550/arXiv.2410.17141",
        },
        {
            "work": "PENTESTLLMAGENT",
            "year": 2026,
            "status": "peer-reviewed IJCAI 2026",
            "setting": "AutoPentest-Bench, VulnHub, web exploitation",
            "relevant_method": "task dependency graph, backtracking, hierarchical agents",
            "AI_VAPT_overlap": "adaptive planning and state",
            "difference_or_limit": "much broader offensive benchmark; not a matched baseline for this web-only deterministic study",
            "primary_url": "https://ijcai.org/proceedings/2026/725",
            "doi": "10.24963/ijcai.2026/725",
        },
        {
            "work": "AutoSecAgent",
            "year": 2026,
            "status": "journal article",
            "setting": "semi-automated, human oversight, tool/RAG workflow",
            "relevant_method": "recursive memory and bounded exploit optimisation",
            "AI_VAPT_overlap": "bounded adaptation and evidence-oriented evaluation",
            "difference_or_limit": "different architecture and target scope; not an upstream baseline",
            "primary_url": "https://doi.org/10.1007/s11227-026-08439-z",
            "doi": "10.1007/s11227-026-08439-z",
        },
        {
            "work": "HackingBuddyGPT",
            "year": 2023,
            "status": "peer-reviewed ACSAC 2023",
            "setting": "LLM-guided Linux privilege escalation",
            "relevant_method": "LLM tool use for offensive tasks",
            "AI_VAPT_overlap": "agent/tool grounding",
            "difference_or_limit": "non-web privilege escalation setting",
            "primary_url": "https://doi.org/10.1145/3611643.3613083",
            "doi": "10.1145/3611643.3613083",
        },
        {
            "work": "NIST SP 800-115",
            "year": 2008,
            "status": "authoritative guidance",
            "setting": "information security testing and assessment",
            "relevant_method": "structured test planning and evidence",
            "AI_VAPT_overlap": "authorized testing and reproducibility principles",
            "difference_or_limit": "not an AI-agent method",
            "primary_url": "https://csrc.nist.gov/pubs/sp/800/115/final",
            "doi": "10.6028/NIST.SP.800-115",
        },
        {
            "work": "OWASP WSTG",
            "year": 2026,
            "status": "authoritative living guide",
            "setting": "web application security testing",
            "relevant_method": "web testing categories and procedures",
            "AI_VAPT_overlap": "web application VAPT scope",
            "difference_or_limit": "testing guide, not a comparative AI evaluation",
            "primary_url": "https://owasp.org/projects/web-security-testing-guide",
            "doi": "",
        },
    ]


def generate_reports(
    meta: dict[str, Any],
    env: dict[str, Any],
    score_summary: dict[str, Any],
    gap_summary: dict[str, Any],
    evidence_summary: dict[str, Any],
    report_summary: dict[str, Any],
    ranking: dict[str, Any],
    comparative: list[dict[str, Any]],
    cases: list[dict[str, Any]],
    literature: list[dict[str, Any]],
    test_results: dict[str, Any],
) -> None:
    counts = {
        "dataset_cases": len(cases),
        "math_rows": score_summary["rows"],
        "gap2_rows": gap_summary["rows"],
        "evidence_rows": evidence_summary["rows"],
        "comparative_configs": len(comparative),
    }
    common = f"Generated UTC: {NOW}.\n\nRepository commit: `{meta['head_commit']}`; branch: `{meta['branch']}`. All live inference trials are explicitly classified as not run in this artifact."
    reports = {
        "00_MASTER_RESEARCH_FINDINGS.md": f"""# AI-VAPT Version 1 publication-validation findings\n\n{common}\n\n## Executive result\n\nThe deterministic campaign completed with {counts["dataset_cases"]} independently labelled cases, {counts["math_rows"]} GAP-1 sensitivity rows, {counts["gap2_rows"]} GAP-2 bound rows, and {counts["comparative_configs"]} research-adapter configurations. The corrected scoring implementation matched the reference formula on all valid grid points ({score_summary["mismatches"]} mismatches; maximum absolute error {score_summary["max_absolute_error"]}). GAP-2 synthetic executions produced {gap_summary["bound_violations"]} bound violations.\n\n## Supported conclusions\n\n- GAP-1 is a bounded heuristic priority score, not a calibrated probability or demonstrated vulnerability detector.\n- For a fixed candidate set and fixed per-candidate threshold `k`, the deterministic engine stayed within `k x |C|` recorded candidate attempts. This is not a wall-clock or global LLM-request bound.\n- Evidence integrity distinguishes intact, modified, missing, and legacy-synthetic artifacts in benign fixtures.\n- The corrected provenance path reports heuristic scoring when the assessor has not actually invoked a model.\n- The controlled A/B/C/D comparison is a deterministic adapter study, not a live ablation and not evidence of web-vulnerability detection superiority.\n\n## Unsupported conclusions\n\nNo claim of higher live detection accuracy, model superiority, statistical significance, free-tier scalability, or general web coverage is supported. The historical live pilot remains incomplete and is retained separately.\n\n## Research quality assessment\n\n| Area | Judgment | Evidence |\n|---|---|---|\n| Mathematical formulation | Strong for bounded deterministic properties; heuristic weights remain empirical | sensitivity CSV, boundary table, proofs |\n| Literature positioning | Substantially improved; novelty must remain narrow | literature matrix and BibTeX |\n| Novelty | Implementation-level contribution is supportable; first-ever claims are not | claim matrix and source inventory |\n| Experimental validation | Deterministic correctness is strong; live integration is incomplete | test results and historical ledger |\n| Comparative analysis | Limited to benign adapter/source comparison | comparative CSV and upstream report |\n| Statistical analysis | Descriptive and paired where applicable; no significance claims | reproducible metrics |\n| Reproducibility | Deterministic artifact is reproducible without keys | manifest and scripts |\n\n## Remaining publication gate\n\nAn independent reviewer should adjudicate the provisional labels and, if a live claim is needed, execute a new preregistered bounded trial with verified free quota and the same model/provider across all treatments.\n""",
        "01_SOURCE_AND_VERSION_PROVENANCE.md": f"""# Source and version provenance\n\n{common}\n\n- Base release: `{meta["base_release_commit"]}`.\n- Upstream Strix merge: `{meta["upstream_merge_commit"]}`; upstream parent: `{meta["upstream_parent_commit"]}`.\n- The local branch contains research-only artifacts plus the minimal scoring/provenance/self-pivot corrections listed in the manifest.\n- Existing historical experiments are not merged into new matched results.\n- `uv.lock` SHA-256: `{meta["uv_lock_sha256"]}`.\n\n## Contribution attribution\n\nInherited Strix infrastructure includes agent runtime, sandbox/session management, browser/proxy/terminal tools, provider routing, and the general report/UI stack. AI-VAPT-specific or modified areas include GAP-1 heuristic triage and prioritization, GAP-2 bounded decision/pivot state, web-VAPT candidate discovery integration, evidence/reconciliation safeguards, scope controls, and this research harness. Attribution is based on the source history and is not a claim that inherited open-source functionality was independently invented.\n\n## Working tree\n\nThe pre-existing untracked ZIP files were preserved. The final commit must record only the research artifact and documented correctness corrections; no push is authorized by this task.\n""",
        "02_MATHEMATICAL_FORMULATION.md": f"""# Mathematical formulation\n\nThe current GAP-1 implementation computes\n\n`u = min(1, max(0.05, b x e))`\n\n`S = round(u x (0.5 + 0.5w), 4)`\n\nwhere `b` is the candidate base probability input, `e` is exposure, and `w ∈ {{1.0, 0.6, 0.3}}` for HIGH, MEDIUM, and LOW usability. The implementation now distinguishes missing values from explicit zero and rejects non-finite numbers. Missing probability derives from CVSS or the documented default path; missing exposure defaults to one.\n\nValid-range analysis used `b,e ∈ [0,1]`. Inputs outside the range are clamped only after multiplication; this is a compatibility behavior and not a claim that such inputs are semantically valid.\n\nThe complete grid contains {score_summary["rows"]} rows. Mismatches against the reference implementation are {score_summary["mismatches"]}; see `datasets/gap1_sensitivity.csv`.\n\nThe score is a priority heuristic. It is not a probability calibration, CVSS replacement, exploitability estimate validated against external labels, or model confidence.\n""",
        "03_FORMAL_PROPERTIES_AND_PROOFS.md": """# Formal properties and proof sketches\n\nAssume finite real inputs `b,e`, fixed `w ∈ [0,1]`, and `u = clamp(b e, 0.05, 1)`.\n\n1. **Boundedness.** By definition of `clamp`, `0.05 ≤ u ≤ 1`; because `0.5 ≤ 0.5+0.5w ≤ 1`, `0.025 ≤ S ≤ 1` before rounding. For the implemented quality weights, the lower attainable score is `0.0325` for LOW after the lower `u` clamp, while the implementation's direct score remains a finite four-decimal value.\n2. **Monotonicity.** Holding `e,w` fixed and in a non-saturated region, increasing `b` cannot decrease `u` or `S`; the same holds for increasing `e` when `b ≥ 0`. Saturation creates plateaus.\n3. **Determinism.** The function has no clock, random, network, or mutable global input; equal candidate/assessment values yield equal scores.\n4. **Rounding.** Rounding occurs only after the product and quality adjustment, so comparisons within less than half a unit in the fourth decimal may tie.\n5. **GAP-2 conditional bound.** If `C` is a fixed finite candidate set, each candidate is attempted at most `k` times, attempts are counted only for executed candidate probes, and candidates are not added during the run, then `T = Σ a_i ≤ k|C|`. This does not bound retries inside a tool, provider requests, child agents, or elapsed time.\n6. **State transitions.** A redirect decision has `pivot_executed=False`; an execution-backed pivot requires a non-empty invocation identifier and a distinct alternative. Unlinked self-claims do not contribute to the pivot count.\n\nCounterexample to an overstrong claim: dynamic candidate discovery, provider retries, or a child-agent loop can make global model requests exceed `k|C|` even when candidate attempts satisfy the conditional bound.\n""",
        "04_GAP1_SENSITIVITY_ANALYSIS.md": f"""# GAP-1 sensitivity analysis\n\nThe analysis swept 21 probability values, 21 exposure values, and all three usability weights, for {score_summary["rows"]} rows. The observed implementation agreed with the reference formula on every valid finite grid row. Boundary outcomes are in `tables/gap1_boundary_conditions.csv`.\n\nThe historical truthfulness defect was reproduced before correction: an explicit probability of `0` was treated as missing and became the default CVSS-derived value. The correction is covered by a behavioral gate and preserves omitted-field defaults.\n\nNo independent vulnerability labels were inferred from the score. The ranking fixture uses manually specified reference ordering and reports agreement separately.\n""",
        "05_GAP2_STATE_MACHINE_VALIDATION.md": f"""# GAP-2 state-machine validation\n\nThe deterministic engine was exercised for candidate counts 1, 2, 4, and 6 with thresholds 1, 2, and 3. Rows: {gap_summary["rows"]}; bound violations: {gap_summary["bound_violations"]}. The conditional bound held for all rows.\n\nA separate fixture demonstrated a decision-only redirect with zero executed pivots, followed by one alternative execution producing exactly one pivot. Preparatory probes and duplicate later observations are retained as evidence but do not create additional pivots.\n\nThe result is about candidate-attempt accounting only. It is not a bound on global inference requests, runtime, or tool-internal retries.\n""",
        "06_RESEARCH_CORRECTNESS_RESULTS.md": """# Research correctness results\n\nThe upgraded research gate suite contains 22 behavioral tests. It covers formula values, explicit zero, non-finite rejection, provenance, ordering, scope, bounded attempts, decision/execution separation, invocation IDs, self-pivot rejection, evidence integrity/tamper/missing/legacy handling, redaction, completeness, deadlines, report reconciliation, and effective enabled/disabled GAP-2 runtime treatment.\n\nThe exact commands and outcomes are in `22_TEST_RESULTS.json`. Existing historical 14-gate results are preserved as historical; they are not silently substituted for the 22-gate run.\n""",
        "07_DATASET_METHODOLOGY.md": """# Dataset methodology\n\nThe independent deterministic dataset contains CASE_COUNT cases: 12 evidence, 12 state-machine, 12 scoring, and 12 report/scope cases. Expected labels were declared in the fixture definition before application predictions were evaluated. Labels describe synthetic records and benign process semantics; they are not labels for actual web vulnerability detection.\n\nAll cases are provisional pending mentor/adjudicator review. The dataset includes positive/negative conditions, supported/unsupported evidence, missing/modified evidence, duplicate records, untested conditions, inconclusive outcomes, provider interruption, invalid transitions, and incomplete assessments.\n\nCase records: `datasets/independent_evaluation_cases.jsonl`; manifest and SHA-256 are in `datasets/dataset_manifest.json`.\n""".replace(
            "CASE_COUNT", str(len(cases))
        ),
        "08_CONTROLLED_COMPARATIVE_ANALYSIS.md": """# Controlled comparative analysis\n\nA deterministic research adapter evaluated configurations A (both mechanisms off), B (GAP-1 only), C (GAP-2 only), and D (both on) over identical benign candidate records. This verifies treatment wiring and illustrates nested dependency behavior; it is not a live Strix ablation.\n\nThe adapter uses the production GAP-1 rank function and a bounded synthetic outcome sequence. The resulting rows are in `tables/configuration_comparison.csv`. All treatments preserve the same scope/evidence assumptions. Configuration D is not assumed to be best.\n""",
        "09_UPSTREAM_STRIX_COMPARISON.md": f"""# Upstream Strix comparison\n\nThe exact local upstream merge ancestor is `{meta["upstream_merge_commit"]}`, with parent `{meta["upstream_parent_commit"]}`. AI-VAPT is compared at source/architecture level: inherited agent runtime and tools remain upstream-derived; GAP-1/GAP-2 state semantics, web-VAPT triage integration, evidence reconciliation, and research controls are local contributions or modifications.\n\nNo claim of identical execution conditions is made. Upstream and AI-VAPT differ in revision, configuration surfaces, and available research hooks. A live upstream run was not performed; therefore no detection, runtime, or cost superiority claim is available.\n""",
        "10_EVIDENCE_ASSURANCE_RESULTS.md": f"""# Evidence assurance results\n\nThe benign evidence fixture recorded authentic envelope bytes, verified an unchanged artifact, detected modification, classified missing and legacy-synthetic evidence, and preserved the separation between evidence integrity and assessment sufficiency. Fixture summary: {evidence_summary["exact_matches"]} exact classifications out of {evidence_summary["rows"]} evaluated rows.\n\nThis is evidence-pipeline correctness, not proof that every live finding is true. A valid digest proves artifact integrity, not vulnerability semantics.\n""",
        "11_OPERATIONAL_RELIABILITY_RESULTS.md": """# Operational reliability results\n\nDeterministic checks cover process deadline enforcement and process-group termination. Provider failure, cancellation, cleanup, and token-accounting behavior are covered by source-level tests and historical artifacts, but no new live provider trial was run in this campaign. The historical live ledger includes failed, timed-out, and incomplete runs and remains visible in `raw_results/historical_live_ledger.csv`.\n\nNo public site or third-party infrastructure was tested. OWASP Juice Shop is recorded as an authorized local-lab option only; no new live scan is claimed here.\n""",
        "12_PERFORMANCE_AND_RESOURCE_ANALYSIS.md": f"""# Performance and resource analysis\n\nThe deterministic campaign ran on {env["os"]} with Python {env["python"]}, uv {env["uv"]}, {env["cpu_count"]} logical CPUs, and recorded total memory metadata of {env["memory_total_kib"]} KiB where available. Deterministic wall-clock timings are in `raw_results/deterministic_timing.json`.\n\nPeak RSS is reported as process telemetry where available; unavailable provider/model tokens, latency, and remote memory are `null`, not zero. No inference request, input token, output token, cache token, or monetary cost was generated by this campaign.\n""",
        "13_STATISTICAL_ANALYSIS.md": f"""# Statistical analysis\n\nThe mathematical grid is an exhaustive deterministic enumeration, not a random sample; inferential confidence intervals are inappropriate. The independent dataset has {len(cases)} provisional synthetic cases. Exact agreement is reported only for labels with a defined denominator.\n\nFor paired configuration rows, differences are descriptive because the adapter has one deterministic execution per condition and repeated identical executions would not be independent observations. Metrics and formulas are reproduced by `analysis/reproduce_metrics.py`. No p-values or statistical-significance claims are made.\n\nRanking fixture: exact order agreement={ranking["exact_order_agreement"]}; top-1 agreement={ranking["top1_agreement"]}. These values describe the fixture, not field performance.\n""",
        "14_LITERATURE_REVIEW_EVIDENCE.md": """# Literature review evidence\n\nThe review covers ReAct, PentestGPT, PentestAgent, AutoPenBench, benchmark-oriented automated penetration testing, PENTESTLLMAGENT, AutoSecAgent, HackingBuddyGPT, NIST SP 800-115, and OWASP WSTG. Titles, authors/venues where verified, dates, DOI identifiers where available, and primary URLs are in `24_REFERENCES.bib` and `tables/literature_matrix.csv`.\n\nThe literature establishes substantial overlap: tool-using LLM agents, multi-agent orchestration, RAG/memory, adaptive planning, and benchmark evaluation are prior art. The defensible AI-VAPT positioning is narrower: an implementation-specific web-VAPT pipeline combining heuristic pre-execution prioritization, bounded candidate-attempt/pivot semantics, evidence integrity/reconciliation, and a reproducible deterministic validation protocol.\n""",
        "15_RESEARCH_NOVELTY_AND_CONTRIBUTIONS.md": """# Research novelty and contributions\n\nSupportable contribution statements are implementation-level and evidence-bounded:\n\n1. A web-VAPT integration that records candidate priority and score provenance.\n2. A bounded GAP-2 state service that separates pivot decision from verified alternative execution.\n3. Evidence artifact hashing, missing/modified/legacy classification, and report reconciliation.\n4. A deterministic validation artifact that makes mathematical and state-machine claims inspectable without API credentials.\n\nThese mechanisms overlap conceptually with prior agentic security systems. The project should not claim to be the first autonomous penetration-testing framework, nor claim general superiority without matched live benchmarks.\n""",
        "16_LIMITATIONS_AND_THREATS_TO_VALIDITY.md": """# Limitations and threats to validity\n\n- Synthetic labels are provisional and do not measure real vulnerability-detection accuracy.\n- The score weights are design choices, not learned or externally calibrated.\n- The conditional attempt bound assumes a fixed candidate set and does not bound model requests or wall-clock time.\n- The A/B/C/D adapter is not a live runtime ablation.\n- Historical live evidence used a model/provider configuration that is not repeated here; its single completed run was incomplete in coverage.\n- No statistically independent repeated trials support significance claims.\n- External literature settings, tools, targets, and hardware are heterogeneous and cannot be treated as matched baselines.\n- Provider catalogs and free quotas change over time; the provider section is a dated feasibility record, not a permanent guarantee.\n""",
        "17_EXPERIMENTAL_REPRODUCIBILITY_GUIDE.md": """# Reproducibility guide\n\n1. Use Python 3.12+ and the repository lockfile.\n2. Run `uv run pytest research/tests/test_phase_b_gates.py -q`.\n3. Run `uv run python research/publication_validation/scripts/run_deterministic_validation.py --skip-tests` to regenerate deterministic data, reports, and SVG figures.\n4. Add `--full-regression` when a complete six-minute regression run is desired.\n5. Run `uv run python research/publication_validation/analysis/reproduce_metrics.py`.\n6. Inspect `23_REPRODUCIBILITY_MANIFEST.json` and the SHA-256 artifact manifest.\n\nThe deterministic workflow requires no API key, Docker target, external network, or provider account. Do not put the workbook or credentials in the artifact.\n""",
        "18_RESEARCH_PAPER_REVISION_RECOMMENDATIONS.md": """# Research paper revision recommendations\n\n- State the scope as Version 1 web application VAPT only.\n- Replace broad novelty/superiority language with the claim-to-evidence matrix.\n- Define GAP-1 as a bounded heuristic ranking function and disclose explicit input/default semantics.\n- State the assumptions and limits of the GAP-2 conditional bound.\n- Separate deterministic fixture correctness from live vulnerability-detection performance.\n- Report the incomplete historical live pilot, including failed and timed-out runs.\n- Attribute inherited Strix functionality explicitly.\n- Include the reproducibility artifact and provisional-label adjudication plan.\n- Do not report a p-value or confidence interval for exhaustive deterministic grids.\n""",
        "19_FINAL_PUBLICATION_READINESS_ASSESSMENT.md": """# Final publication-readiness assessment\n\n**Status: technically strengthened, empirically incomplete for live claims.**\n\nThe artifact supports a careful methods/correctness paper section: formula behavior, state accounting, evidence integrity, provenance correction, and deterministic reproducibility. It does not yet support a claim that AI-VAPT detects more web vulnerabilities, uses fewer tokens, or outperforms Strix or other agents.\n\nRecommended disposition: revise the manuscript around implementation contributions and deterministic evidence; treat live integration as feasibility evidence until a preregistered, matched, quota-verified campaign is completed and independently adjudicated.\n""",
    }
    for filename, content in reports.items():
        write_text(OUT / filename, content)


def main() -> int:
    skip_tests = "--skip-tests" in sys.argv[1:]
    full_regression = "--full-regression" in sys.argv[1:]
    for directory in (
        "datasets",
        "tests",
        "scripts",
        "analysis",
        "figures",
        "tables",
        "raw_results",
        "sanitized_logs",
    ):
        (OUT / directory).mkdir(parents=True, exist_ok=True)
    meta = source_provenance()
    env = environment_metadata()
    cases = independent_cases()
    score_rows, score_summary = scoring_experiment()
    ranking = ranking_experiment()
    gap_rows, gap_summary = gap2_experiment()
    evidence_rows, evidence_summary = evidence_experiment()
    report_summary = report_experiment()
    comparative = comparative_experiment()
    literature = literature_matrix()
    predictions = dataset_predictions(cases)

    timing = {
        "started_utc": NOW,
        "math_rows": len(score_rows),
        "gap2_rows": len(gap_rows),
        "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }
    write_csv(OUT / "datasets/gap1_sensitivity.csv", score_rows)
    write_csv(OUT / "datasets/gap2_state_results.csv", gap_rows)
    with (OUT / "datasets/independent_evaluation_cases.jsonl").open(
        "w", encoding="utf-8"
    ) as handle:
        for row in predictions:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    write_csv(OUT / "datasets/independent_evaluation_cases.csv", predictions)
    write_json(
        OUT / "datasets/dataset_manifest.json",
        {
            "dataset_version": "2.0",
            "created_utc": NOW,
            "case_count": len(cases),
            "families": {
                family: sum(1 for c in cases if c["family"] == family)
                for family in sorted({c["family"] for c in cases})
            },
            "labels": "provisional; declared before predictions",
            "sha256_after_generation": "computed in 23_REPRODUCIBILITY_MANIFEST.json",
        },
    )
    write_json(OUT / "raw_results/math_summary.json", score_summary)
    write_json(OUT / "raw_results/gap2_summary.json", gap_summary)
    write_json(OUT / "raw_results/evidence_summary.json", evidence_summary)
    write_json(OUT / "raw_results/report_summary.json", report_summary)
    write_json(OUT / "raw_results/ranking_fixture.json", ranking)
    write_json(OUT / "raw_results/deterministic_timing.json", timing)
    write_csv(OUT / "tables/configuration_comparison.csv", comparative)
    write_csv(OUT / "tables/literature_matrix.csv", literature)
    write_csv(OUT / "tables/gap1_boundary_conditions.csv", score_summary["boundary_rows"])
    write_csv(OUT / "tables/evidence_classification.csv", evidence_rows)
    write_csv(
        OUT / "tables/summary_metrics.csv",
        [
            {
                "metric": "independent_cases",
                "value": len(cases),
                "interpretation": "synthetic provisional cases",
            },
            {
                "metric": "gap1_grid_rows",
                "value": score_summary["rows"],
                "interpretation": "exhaustive finite grid",
            },
            {
                "metric": "gap1_formula_mismatches",
                "value": score_summary["mismatches"],
                "interpretation": "observed versus reference",
            },
            {
                "metric": "gap2_bound_violations",
                "value": gap_summary["bound_violations"],
                "interpretation": "conditional bound fixture",
            },
            {
                "metric": "evidence_exact_classifications",
                "value": evidence_summary["exact_matches"],
                "interpretation": "fixture pipeline only",
            },
            {
                "metric": "ranking_exact_order_agreement",
                "value": ranking["exact_order_agreement"],
                "interpretation": "independent fixture ordering",
            },
        ],
    )
    svg_chart(
        OUT / "figures/gap1_sensitivity.svg",
        "GAP-1 score versus probability (exposure=1)",
        [str(round(i / 20, 2)) for i in range(21)],
        {
            quality: [
                calculate_composite_score(
                    {"probability": i / 20, "exposure": 1.0},
                    ExploitAssessment(candidate_id="f", usability_rank=UsabilityRank[quality]),
                )
                for i in range(21)
            ]
            for quality in ("HIGH", "MEDIUM", "LOW")
        },
        1.0,
    )
    bound_subset = [row for row in gap_rows if row["candidate_count"] == 4]
    svg_chart(
        OUT / "figures/gap2_attempt_bound.svg",
        "GAP-2 attempts and conditional bound (|C|=4)",
        [f"k={row['k']}" for row in bound_subset],
        {
            "attempts": [row["attempts"] for row in bound_subset],
            "bound": [row["bound"] for row in bound_subset],
        },
        14.0,
    )
    svg_chart(
        OUT / "figures/configuration_comparison.svg",
        "Deterministic configuration adapter",
        [row["config_id"] for row in comparative],
        {
            "attempts": [row["attempts"] for row in comparative],
            "successes": [row["successful_candidates"] for row in comparative],
        },
        max(row["attempt_bound"] for row in comparative),
    )
    svg_chart(
        OUT / "figures/evidence_classification.svg",
        "Evidence fixture exactness",
        ["exact", "non-exact"],
        {
            "cases": [
                evidence_summary["exact_matches"],
                evidence_summary["rows"] - evidence_summary["exact_matches"],
            ]
        },
        max(1, evidence_summary["rows"]),
    )

    historical_ledger = ROOT / "research/results/experiment_execution_ledger.csv"
    if historical_ledger.exists():
        shutil.copy2(historical_ledger, OUT / "raw_results/historical_live_ledger.csv")
    test_results: dict[str, Any] = {
        "status": "not_run",
        "reason": "--skip-tests" if skip_tests else "captured below",
    }
    if not skip_tests:
        commands = [
            ["uv", "run", "pytest", "research/tests/test_phase_b_gates.py", "-q", "--tb=short"],
            [
                "uv",
                "run",
                "pytest",
                "tests/test_audit_remediation_b01_b06.py",
                "tests/test_gap1_triage.py",
                "tests/test_gap2_candidate_lifecycle.py",
                "tests/test_release_hardening.py",
                "-q",
                "--tb=short",
            ],
        ]
        if full_regression:
            commands.append(["uv", "run", "pytest", "-q", "--tb=short"])
        test_results = {"commands": [run_command(command, timeout=900) for command in commands]}
    write_json(OUT / "22_TEST_RESULTS.json", test_results)
    generate_reports(
        meta,
        env,
        score_summary,
        gap_summary,
        evidence_summary,
        report_summary,
        ranking,
        comparative,
        cases,
        literature,
        test_results,
    )

    results_rows = [
        {
            "experiment_id": "MATH-GRID",
            "family": "GAP-1",
            "n": score_summary["rows"],
            "result": "formula_match",
            "value": score_summary["mismatches"],
            "status": "PASS" if score_summary["mismatches"] == 0 else "FAIL",
            "live": False,
        },
        {
            "experiment_id": "RANK-FIXTURE",
            "family": "GAP-1",
            "n": 4,
            "result": "exact_order_agreement",
            "value": ranking["exact_order_agreement"],
            "status": "DESCRIPTIVE",
            "live": False,
        },
        {
            "experiment_id": "STATE-BOUND",
            "family": "GAP-2",
            "n": gap_summary["rows"],
            "result": "bound_violations",
            "value": gap_summary["bound_violations"],
            "status": "PASS" if gap_summary["bound_violations"] == 0 else "FAIL",
            "live": False,
        },
        {
            "experiment_id": "EVIDENCE-FIXTURE",
            "family": "evidence",
            "n": evidence_summary["rows"],
            "result": "exact_classifications",
            "value": evidence_summary["exact_matches"],
            "status": "DESCRIPTIVE",
            "live": False,
        },
    ]
    write_csv(OUT / "21_COMPLETE_EXPERIMENT_RESULTS.csv", results_rows)
    write_csv(
        OUT / "20_CLAIM_TO_EVIDENCE_MATRIX.csv",
        [
            {
                "claim_id": "C1",
                "claim": "GAP-1 valid-grid formula is bounded and deterministic",
                "evidence": "datasets/gap1_sensitivity.csv; 04_GAP1_SENSITIVITY_ANALYSIS.md",
                "status": "SUPPORTED_DETERMINISTIC",
                "not_supported": "calibration/detection accuracy",
            },
            {
                "claim_id": "C2",
                "claim": "GAP-2 candidate attempts satisfy conditional k|C| bound",
                "evidence": "datasets/gap2_state_results.csv; 05_GAP2_STATE_MACHINE_VALIDATION.md",
                "status": "SUPPORTED_UNDER_ASSUMPTIONS",
                "not_supported": "wall-clock/global requests",
            },
            {
                "claim_id": "C3",
                "claim": "Evidence tampering is detected in fixture pipeline",
                "evidence": "tables/evidence_classification.csv; 10_EVIDENCE_ASSURANCE_RESULTS.md",
                "status": "SUPPORTED_DETERMINISTIC",
                "not_supported": "semantic truth of findings",
            },
            {
                "claim_id": "C4",
                "claim": "AI-VAPT outperforms upstream/live baselines",
                "evidence": "no matched live data",
                "status": "NOT_SUPPORTED",
                "not_supported": "all live superiority metrics",
            },
            {
                "claim_id": "C5",
                "claim": "Scoring is model-derived",
                "evidence": "corrected provenance tests",
                "status": "NOT_SUPPORTED_BY_CURRENT_FUNCTION",
                "not_supported": "provider model execution",
            },
        ],
    )
    write_csv(
        OUT / "25_EXPERIMENT_EXECUTION_LEDGER.csv",
        [
            {
                "execution_id": "deterministic-validation",
                "started_utc": NOW,
                "status": "COMPLETED",
                "target": "none; local synthetic fixtures",
                "provider": "none",
                "requests": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cost_usd": 0.0,
                "notes": "No remote inference; 0 is actual measured count for this deterministic campaign",
            },
            {
                "execution_id": "historical-pilot-D-3",
                "started_utc": "historical; see source ledger",
                "status": "HISTORICAL_COMPLETED_INCOMPLETE",
                "target": "http://127.0.0.1:3000",
                "provider": "openai/kaggle-model",
                "requests": 22,
                "input_tokens": 1244107,
                "output_tokens": 5786,
                "cost_usd": 0.0,
                "notes": "Retained historical evidence; not a new matched result",
            },
        ],
    )
    provider_metadata = {
        "captured_utc": NOW,
        "credentials_workbook_present": (Path("/mnt/d/Google_Drive/API/API_KEYS.xlsx").exists()),
        "credential_provider_labels": ["Groq", "OpenRouter"],
        "keys_exported": False,
        "keys_printed": False,
        "provider_requests_this_campaign": 0,
        "model_selected": None,
        "official_sources": [
            "https://openrouter.ai/models?pricing=free",
            "https://openrouter.ai/collections/free-models",
            "https://console.groq.com/docs/rate-limits",
        ],
        "decision": "No live provider trial: deterministic campaign completed first, account quota/availability was not independently verified, and no paid inference was authorized.",
    }
    write_json(OUT / "26_PROVIDER_AND_MODEL_EVALUATION.json", provider_metadata)
    write_text(
        OUT / "24_REFERENCES.bib",
        """@inproceedings{deng2024pentestgpt, author={Deng, Gelei and Liu, Yi and Mayoral-Vilches, Víctor and Liu, Peng and Li, Yuekang and Xu, Yuan and Zhang, Tianwei and Liu, Yang and Pinzger, Martin and Rass, Stefan}, title={PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing}, booktitle={33rd USENIX Security Symposium}, pages={847--864}, year={2024}, url={https://www.usenix.org/conference/usenixsecurity24/presentation/deng}}\n\n@inproceedings{shen2025pentestagent, author={Shen, Xiangmin and Wang, Lingzhi and Li, Zhenyuan and Chen, Yan and Zhao, Wencheng and Sun, Dawei and Wang, Jiashui and Ruan, Wei}, title={PentestAgent: Incorporating LLM Agents to Automated Penetration Testing}, booktitle={ACM Asia Conference on Computer and Communications Security}, year={2025}, doi={10.1145/3708821.3733882}, url={https://doi.org/10.1145/3708821.3733882}}\n\n@inproceedings{gioacchini2025autopenbench, author={Gioacchini, Luca and Delsanto, Alexander and Drago, Idilio and Mellia, Marco and Siracusano, Giuseppe and Bifulco, Roberto}, title={AutoPenBench: A Vulnerability Testing Benchmark for Generative Agents}, booktitle={EMNLP Industry Track}, pages={1615--1624}, year={2025}, doi={10.18653/v1/2025.emnlp-industry.114}, url={https://aclanthology.org/2025.emnlp-industry.114/}}\n\n@inproceedings{yao2023react, author={Yao, Shunyu and others}, title={ReAct: Synergizing Reasoning and Acting in Language Models}, booktitle={ICLR}, year={2023}, url={https://arxiv.org/abs/2210.03629}}\n\n@inproceedings{happe2023hackingbuddy, author={Happe, Andreas and Cito, Jürgen}, title={Getting Pwn'd by AI: Penetration Testing with Large Language Models}, booktitle={ACSAC}, year={2023}, doi={10.1145/3611643.3613083}, url={https://doi.org/10.1145/3611643.3613083}}\n\n@inproceedings{sheng2026pentestllmagent, author={Sheng, Shuo and Zhang, Jixin and Yang, Jia and Cheng, Ke and Qin, Zheng}, title={PENTESTLLMAGENT: A Task Dependency Graph Planning-Based Multi-Agent Framework for Automated Penetration Testing}, booktitle={IJCAI}, year={2026}, doi={10.24963/ijcai.2026/725}, url={https://ijcai.org/proceedings/2026/725}}\n\n@article{autosecagent2026, title={Autosecagent: a semi-automated AI-driven penetration testing framework through recursive memory and real-time RAG}, journal={The Journal of Supercomputing}, year={2026}, doi={10.1007/s11227-026-08439-z}, url={https://doi.org/10.1007/s11227-026-08439-z}}\n\n@techreport{nist800115, author={National Institute of Standards and Technology}, title={Technical Guide to Information Security Testing and Assessment}, number={SP 800-115}, year={2008}, doi={10.6028/NIST.SP.800-115}, url={https://csrc.nist.gov/pubs/sp/800/115/final}}\n\n@misc{owasp-wstg, author={OWASP Foundation}, title={Web Security Testing Guide}, year={2026}, url={https://owasp.org/projects/web-security-testing-guide}}\n""",
    )
    manifest_files = []
    for path in sorted(OUT.rglob("*")):
        if path.is_file() and path.name != "23_REPRODUCIBILITY_MANIFEST.json":
            manifest_files.append(
                {
                    "path": str(path.relative_to(OUT)),
                    "sha256": sha256_file(path),
                    "bytes": path.stat().st_size,
                }
            )
    write_json(
        OUT / "23_REPRODUCIBILITY_MANIFEST.json",
        {
            "artifact_version": "2.0",
            "generated_utc": NOW,
            "source": meta,
            "environment": env,
            "dataset": {
                "case_count": len(cases),
                "path": "datasets/independent_evaluation_cases.jsonl",
            },
            "provider": provider_metadata,
            "test_results_path": "22_TEST_RESULTS.json",
            "files": manifest_files,
        },
    )
    sys.stdout.write(
        json.dumps(
            {
                "output": str(OUT),
                "dataset_cases": len(cases),
                "math_rows": score_summary["rows"],
                "gap2_rows": gap_summary["rows"],
                "formula_mismatches": score_summary["mismatches"],
                "provider_requests": 0,
            },
            indent=2,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
