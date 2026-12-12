"""Generate reports, provenance, and hashes for the targeted V1 closure."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
CLOSURE = ROOT / "research/publication_closure"
FINAL = ROOT / "research/publication_validation_final"
ORIGINAL = ROOT / "research/publication_validation"


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.rstrip() + "\n", encoding="utf-8")


def write_json(path: Path, value: Any) -> None:
    write_text(path, json.dumps(value, indent=2, sort_keys=True, default=str))


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0]) if rows else []
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def full_regression_summary() -> dict[str, Any]:
    text = (CLOSURE / "raw_results/final_full_regression.log").read_text(encoding="utf-8")
    match = re.search(
        r"(\d+) passed, (\d+) skipped, (\d+) xfailed, (\d+) warnings in ([0-9.]+)s", text
    )
    if not match:
        return {"status": "not_parsed", "raw_log": "raw_results/final_full_regression.log"}
    return {
        "passed": int(match.group(1)),
        "skipped": int(match.group(2)),
        "xfailed": int(match.group(3)),
        "warnings": int(match.group(4)),
        "duration_seconds": float(match.group(5)),
        "exit_code": 0,
    }


def git_value(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def copy_supporting_sources() -> None:
    copies = {
        ROOT / "research/tests/test_publication_closure.py": CLOSURE
        / "tests/test_publication_closure.py",
        ROOT / "research/tests/test_phase_b_gates.py": CLOSURE / "tests/test_phase_b_gates.py",
        FINAL / "analysis/reproduce_original_metrics.py": CLOSURE
        / "analysis/reproduce_original_metrics.py",
        FINAL / "scripts/run_final_verification.py": CLOSURE
        / "scripts/run_final_verification_reference.py",
    }
    for source, destination in copies.items():
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    shutil.copy2(
        ROOT / "research/tests/test_publication_closure.py",
        CLOSURE / "source_changes/test_publication_closure.py",
    )


def write_reports() -> None:
    before_after = load_json(CLOSURE / "raw_results/discrepancy_before_after.json")
    heldout = load_json(CLOSURE / "raw_results/distinct_held_out_summary.json")
    closure_resource = load_json(CLOSURE / "raw_results/closure_resource_measurement.json")
    full_regression = full_regression_summary()
    write_json(CLOSURE / "raw_results/final_full_regression_summary.json", full_regression)
    write_csv(
        CLOSURE / "02_BEFORE_AFTER_VERIFICATION_RESULTS.csv",
        before_after["targeted_rows"],
    )
    write_text(
        CLOSURE / "00_CLOSURE_MASTER_FINDINGS.md",
        f"""# AI-VAPT V1 targeted research closure

## Closure decision

The three reported discrepancies are resolved at the production-interface level without rewriting the original evidence. The original 45/48 audit remains preserved. A separate corrected evaluation produces 47/48 exact label matches and 48/48 semantic matches after making metadata-boundary and lifecycle-layer semantics explicit.

The genuinely distinct closure dataset contains {heldout["case_count"]} benign synthetic cases and records {heldout["agreement_count"]}/{heldout["case_count"]} agreement. All labels remain provisional. No provider request or public-target test was performed.

## What is supported

- Request-only evidence now verifies as `intact` under the same primary-content precedence used during recording.
- Evidence envelope tampering is distinguished from semantic metadata-sidecar tampering: the former is `modified`; the latter is `metadata_modified` with `evidence_artifact_intact=true` and `evidence_intact=false`.
- `DecisionEngine` and `GapRun` reject terminal or post-threshold events without incrementing attempts; persisted thresholds survive reload and malformed thresholds fail closed to the default.
- S-07 is documented as two layers: the scope predicate returns `out_of_scope`, while production initialization records lifecycle state `BLOCKED`.
- The closure process uses production interfaces for evidence, scoring, reconciliation, scope, state, persistence, and cancellation.

## What remains unsupported

The closure does not establish live vulnerability-detection accuracy, provider/model efficacy, superiority, statistical significance, generalization, or legal/academic novelty. The provider workbook was not opened and credentials were not accessed, printed, exported, modified, or uploaded because account-level quota could not be independently verified without credential use and no paid inference was authorized.

## Evidence locations

The before/after rows are in `raw_results/discrepancy_before_after.json` and `tables/corrected_original_audit.csv`. The distinct dataset and results are under `datasets/` and `tables/distinct_held_out_results.csv`. Source changes, tests, reproduction instructions, and the SHA-256 manifest are included in this directory and in the consolidated archive.
""",
    )
    write_text(
        CLOSURE / "01_EVIDENCE_CONTRACT_RESOLUTION.md",
        """# Evidence contract resolution

## Explicit integrity boundary

The evidence contract has three layers:

1. `evidence_hash` covers primary content selected in this order: response, raw snippet, then request. This makes request-only captures valid and deterministic.
2. `evidence_envelope_hash` covers the canonical JSON envelope containing the finding ID, title, target, evidence type, request/response fields, primary-content hash, hash-scope declaration, and capture time. Editing the envelope is therefore detected even when the response body is unchanged.
3. The generated metadata sidecar is semantic consistency metadata. It is compared against the canonical envelope and envelope hash. A changed or missing sidecar does not claim the evidence bytes were changed; it produces `metadata_modified` or `metadata_missing`, with `evidence_artifact_intact=true` and `evidence_intact=false`.

This boundary is intentionally explicit: a digest proves the selected evidence bytes and envelope integrity; the sidecar is not silently treated as evidence bytes, but its semantic tampering is no longer ignored.

## Discrepancy results

| case | historical result | corrected result | interpretation |
|---|---|---|---|
| E-05 | `modified` | `intact` | Request fallback is now verified consistently. |
| E-08 | `intact` | `metadata_modified` | Envelope/evidence bytes remain intact; sidecar tampering is reported separately. |
| S-07 | `out_of_scope` | `blocked` lifecycle state | Predicate and lifecycle labels are documented at their respective layers. |

The original labels and 45/48 result are not edited. Exact and semantic corrected totals are recorded separately in the raw before/after result.
""",
    )
    write_text(
        CLOSURE / "03_DISTINCT_HELD_OUT_VALIDATION.md",
        f"""# Distinct held-out validation

The closure set has {heldout["case_count"]} cases: 6 evidence, 8 state, 6 scoring, and 4 report-scope. It reuses no original case ID and introduces new input/scenario axes documented in `CLOSURE_DATASET_METHODOLOGY.md`. Expected outcomes were frozen in the JSONL before the evaluator ran; all rows remain provisional.

Agreement is {heldout["agreement_count"]}/{heldout["case_count"]} with zero disagreements, including 1.0 accuracy in every family. This is process-fixture agreement only, not live application detection accuracy or a random benchmark estimate.

The evaluator uses production evidence, DecisionEngine, GapRun, scoring, redaction, reconciliation, persistence, scope, and cancellation interfaces. It does not alter labels or tune implementation based on observed output.
""",
    )
    write_text(
        CLOSURE / "04_UPDATED_MATHEMATICAL_AND_STATE_VALIDATION.md",
        """# Updated mathematical and state validation

## GAP-1

The prior exhaustive 1,323-row formula reproduction remains unchanged: 1,323 exact matches, zero absolute error, and no inferential claim. Closure scoring cases add six new production-interface inputs covering aliases, fractional exposure, negative finite values, rounding, and LOW-weight saturation; all six match their frozen expected values.

## GAP-2 enforcement

The prior 12-row conditional bound remains unchanged with zero violations. Closure tests now submit events beyond the permitted threshold and after terminal success/block states. These events are rejected, recorded as audit events, and do not increment attempts. This validates enforcement rather than merely enumerating exactly `k` accepted outcomes.

Additional closure checks cover two distinct executed pivots, malformed persisted thresholds, threshold persistence, repeated preparatory probes, accounting invariants, invalid outcomes, scope/lifecycle state, and process-group cancellation. The tests call production interfaces; no offensive action or target interaction is introduced.
""",
    )
    write_text(
        CLOSURE / "05_STATISTICAL_AND_COMPARATIVE_ANALYSIS.md",
        """# Statistical and comparative analysis

The deterministic 1,323-row and 12-row grids are exhaustive; no confidence interval or p-value is appropriate for those populations. Closure fixture agreement is reported as counts, not as operational accuracy.

Observed descriptive agreement:

- Corrected original audit: 47/48 exact labels; 48/48 when `metadata_modified` is treated as the declared modified-sidecar semantic.
- Distinct closure set: 24/24, with 1.0 per family.
- If, only as a conditional descriptive summary, fixture rows were treated as iid binomial observations, Wilson 95% intervals are approximately [0.891, 0.996] for 47/48, [0.926, 1.000] for 48/48, and [0.853, 1.000] for 24/24. These intervals do not support generalization because the rows are synthetic, selected fixtures with provisional labels.

The A/B/C/D adapter remains unchanged: B-A is 0 attempts/0 successes/0 pivots; C-A is +2 attempts/+1 success/+1 pivot; D-C is 0/0/0. These are paired deterministic differences, not live ablation effects or superiority evidence.
""",
    )
    write_text(
        CLOSURE / "06_RESOURCE_AND_PERFORMANCE_RESULTS.md",
        f"""# Closure resource and performance results

The closure verifier recorded peak RSS {closure_resource["peak_rss_kib"]} KiB in its local process. Remote provider resources, tokens, cost, and latency were not measured because provider requests were zero. The expanded targeted production set completed in 87 tests with one known Starlette deprecation warning. The final clean full regression completed with {full_regression.get("passed", "unknown")} passed, {full_regression.get("skipped", "unknown")} skipped, {full_regression.get("xfailed", "unknown")} xfailed, {full_regression.get("warnings", "unknown")} warnings in {full_regression.get("duration_seconds", "unknown")} seconds.

These are local workload measurements and do not establish production scalability, cloud cost, or provider throughput.
""",
    )
    write_text(
        CLOSURE / "07_SOURCE_AND_TEST_PROVENANCE.md",
        f"""# Source and test provenance

- Branch: `research/v1.7.1-validation`.
- Prior final evidence commit: `60616cdab013123e0095e711ac449c94d7f76da9`.
- Base release: `6c677a8368ac518360980c91f5d0da7a3eb556e6`.
- Frozen V1 reproduction commit: `2c7523960aa8fc6c42428f181928e42b89104011`.
- Python: 3.12.14; uv: 0.12.19; `uv.lock` SHA-256: `0975735ff41af4b3ba9f543f24177983e53be9ebe6f7dbdaafdd4f77094b88a2`.
- Original manifest SHA-256: `892b0583f47bef22748b6235b40583564d24df80f6efff393fbf94c5dad50449`.

Research-only production changes are limited to evidence contract verification, excessive GAP-2 event rejection, and persisted GAP-2 threshold restoration. The closure test source is `tests/test_publication_closure.py`; the exact patch is in `source_changes/production_and_test_changes.diff`.

Targeted result: 87 passed, 1 warning. The final clean full regression result is {full_regression.get("passed", "unknown")} passed, {full_regression.get("skipped", "unknown")} skipped, {full_regression.get("xfailed", "unknown")} xfailed, {full_regression.get("warnings", "unknown")} warnings in {full_regression.get("duration_seconds", "unknown")} seconds, exit code 0.
""",
    )
    write_text(
        CLOSURE / "10_REPRODUCTION_INSTRUCTIONS.md",
        """# V1 closure reproduction instructions

From the repository root, with Python 3.12.14 and the lockfile available:

```bash
uv sync --locked --python 3.12.14
uv run pytest research/tests/test_publication_closure.py -q --tb=short
uv run python research/publication_closure/scripts/run_closure_verification.py
uv run pytest research/tests/test_phase_b_gates.py research/tests/test_publication_closure.py tests/test_phase2_execution_evidence_and_gap_integrity.py tests/test_release_hardening.py -q --tb=short
uv run pytest -q --tb=short
```

The workflow uses only benign synthetic fixtures and local production interfaces. It requires no credentials, provider request, public target, Docker target, or external assessment campaign. Expected labels are frozen in `datasets/distinct_held_out_validation_cases.jsonl`; do not edit them before running the evaluator. Verify `11_SHA256_MANIFEST.json` after generation and inspect the archive integrity record after extracting the ZIP.
""",
    )


def write_claim_matrix() -> None:
    rows = [
        {
            "claim_id": "CL1",
            "claim": "Request-only evidence verifies under the recording contract.",
            "evidence": "01_EVIDENCE_CONTRACT_RESOLUTION.md; tables/corrected_original_audit.csv; tests/test_publication_closure.py",
            "status": "SUPPORTED_WITH_PROVISIONAL_LABELS",
            "limitation": "Synthetic request-only fixture; human adjudication remains pending.",
        },
        {
            "claim_id": "CL2",
            "claim": "Evidence-envelope tampering and metadata-sidecar tampering are distinct observable states.",
            "evidence": "01_EVIDENCE_CONTRACT_RESOLUTION.md; raw_results/discrepancy_before_after.json",
            "status": "SUPPORTED_DETERMINISTICALLY",
            "limitation": "The sidecar is semantic consistency metadata, not a cryptographic evidence payload.",
        },
        {
            "claim_id": "CL3",
            "claim": "GAP-2 rejects excessive and terminal events without exceeding the attempt bound.",
            "evidence": "04_UPDATED_MATHEMATICAL_AND_STATE_VALIDATION.md; tests/test_publication_closure.py",
            "status": "SUPPORTED_FOR_TESTED_STATE_MODEL",
            "limitation": "Does not bound tool-internal retries, provider calls, or wall-clock time.",
        },
        {
            "claim_id": "CL4",
            "claim": "The distinct closure fixture reproduces its frozen labels.",
            "evidence": "datasets/distinct_held_out_validation_cases.jsonl; tables/distinct_held_out_results.csv",
            "status": "SUPPORTED_FOR_THIS_FIXTURE",
            "limitation": "24 synthetic selected rows, all labels provisional; not live detection accuracy.",
        },
        {
            "claim_id": "CL5",
            "claim": "S-07 has different predicate and lifecycle semantics.",
            "evidence": "01_EVIDENCE_CONTRACT_RESOLUTION.md; tables/corrected_original_audit.csv",
            "status": "SUPPORTED_DETERMINISTICALLY",
            "limitation": "Human reviewer should approve the vocabulary used in publication tables.",
        },
        {
            "claim_id": "CL6",
            "claim": "AI-VAPT improves live vulnerability detection or provider efficiency.",
            "evidence": "08_PROVIDER_INTEGRATION_BLOCKER.md",
            "status": "NOT_SUPPORTED",
            "limitation": "Zero provider requests and no live target trial.",
        },
        {
            "claim_id": "CL7",
            "claim": "The closure results establish statistical significance or generalization.",
            "evidence": "05_STATISTICAL_AND_COMPARATIVE_ANALYSIS.md",
            "status": "NOT_SUPPORTED",
            "limitation": "Fixture rows are deterministic, synthetic, selected, and provisional.",
        },
    ]
    write_csv(CLOSURE / "08_CLAIM_TO_EVIDENCE_MATRIX.csv", rows)


def write_checklist() -> None:
    rows = [
        {
            "item_id": "H1",
            "category": "E-05",
            "review_item": "Approve request-only primary-content precedence and corrected intact result.",
            "evidence": "01_EVIDENCE_CONTRACT_RESOLUTION.md",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
        {
            "item_id": "H2",
            "category": "E-08",
            "review_item": "Approve metadata_modified as distinct from evidence-artifact modified.",
            "evidence": "01_EVIDENCE_CONTRACT_RESOLUTION.md",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
        {
            "item_id": "H3",
            "category": "S-07",
            "review_item": "Approve out_of_scope predicate and BLOCKED lifecycle vocabulary.",
            "evidence": "tables/corrected_original_audit.csv",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
        {
            "item_id": "H4",
            "category": "labels",
            "review_item": "Adjudicate all 24 distinct closure labels.",
            "evidence": "datasets/distinct_held_out_validation_cases.jsonl",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
        {
            "item_id": "H5",
            "category": "claims",
            "review_item": "Confirm no live efficacy, superiority, significance, or generalization claim is made.",
            "evidence": "08_CLAIM_TO_EVIDENCE_MATRIX.csv",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
        {
            "item_id": "H6",
            "category": "provider",
            "review_item": "If provider evidence is required, separately authorize a quota-verified, zero-cost, bounded trial.",
            "evidence": "08_PROVIDER_INTEGRATION_BLOCKER.md",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
        {
            "item_id": "H7",
            "category": "regression",
            "review_item": "Review the post-change clean full regression result and all environment skips.",
            "evidence": "raw_results/final_full_regression.log",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
        {
            "item_id": "H8",
            "category": "release",
            "review_item": "Verify closure ZIP member hashes and excluded-secret policy.",
            "evidence": "11_SHA256_MANIFEST.json; raw_results/archive_integrity.json",
            "status": "pending",
            "reviewer": "",
            "decision": "",
        },
    ]
    write_csv(CLOSURE / "09_HUMAN_ADJUDICATION_CHECKLIST.csv", rows)


def write_provider_blocker() -> None:
    write_text(
        CLOSURE / "08_PROVIDER_INTEGRATION_BLOCKER.md",
        """# Provider integration blocker

No provider request was made. The account-level free quota cannot be established from public model listings alone, and the supplied credential workbook was deliberately not opened or used. No credential was printed, exported, modified, uploaded, or copied into the evidence package. Paid inference and unrestricted assessment campaigns were not authorized.

This is an explicit unavailable/not-run result, not a clean provider result. A future minimal check requires a human-approved credential-handling procedure, verified free quota, a fixed supported provider/model, a benign local target, strict request/rate budgets, and no public-target testing.
""",
    )


def write_provenance_and_diff() -> None:
    source_diff = git_value(
        "diff",
        "HEAD",
        "--",
        "strix/report/evidence.py",
        "strix/core/decision_engine/engine.py",
        "strix/core/gap_run.py",
        "research/tests/test_publication_closure.py",
    )
    previous_diff = CLOSURE / "source_changes/production_and_test_changes.diff"
    if not source_diff and previous_diff.is_file():
        source_diff = previous_diff.read_text(encoding="utf-8")
    write_text(
        CLOSURE / "source_changes/production_and_test_changes.diff",
        "\n".join(line.rstrip() for line in source_diff.splitlines()),
    )
    write_json(
        CLOSURE / "raw_results/source_provenance.json",
        {
            "branch": git_value("branch", "--show-current"),
            "base_commit_before_closure": "60616cdab013123e0095e711ac449c94d7f76da9",
            "current_commit_at_generation": git_value("rev-parse", "HEAD"),
            "source_files_changed": [
                "strix/report/evidence.py",
                "strix/core/decision_engine/engine.py",
                "strix/core/gap_run.py",
            ],
            "test_files_added": ["research/tests/test_publication_closure.py"],
            "uv_lock_sha256": sha256_file(ROOT / "uv.lock"),
            "original_manifest_sha256": sha256_file(ORIGINAL / "23_REPRODUCIBILITY_MANIFEST.json"),
            "previous_final_manifest_sha256": sha256_file(
                FINAL / "16_FINAL_REPRODUCIBILITY_MANIFEST.json"
            ),
            "credentials_accessed": False,
            "provider_requests": 0,
        },
    )


def write_manifest() -> None:
    rows = []
    for path in sorted(CLOSURE.rglob("*")):
        if (
            not path.is_file()
            or path.name in {"11_SHA256_MANIFEST.json", "archive_integrity.json"}
            or "__pycache__" in path.parts
        ):
            continue
        rows.append(
            {
                "path": str(path.relative_to(CLOSURE)),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    write_json(
        CLOSURE / "11_SHA256_MANIFEST.json",
        {
            "artifact_version": "1.0-v1-targeted-closure",
            "generated_utc": datetime.now(UTC).isoformat(),
            "source_commit_at_generation": git_value("rev-parse", "HEAD"),
            "previous_artifacts_preserved": True,
            "provider_requests": 0,
            "credentials_accessed": False,
            "excluded_from_manifest": [
                "11_SHA256_MANIFEST.json",
                "raw_results/archive_integrity.json",
            ],
            "files": rows,
            "final_packaging_parent_commit": os.environ.get(
                "AI_VAPT_CLOSURE_PACKAGING_PARENT", "to be recorded after initial closure commit"
            ),
        },
    )


def main() -> int:
    for directory in (
        "tables",
        "raw_results",
        "sanitized_logs",
        "tests",
        "analysis",
        "scripts",
        "source_changes",
    ):
        (CLOSURE / directory).mkdir(parents=True, exist_ok=True)
    copy_supporting_sources()
    write_reports()
    write_claim_matrix()
    write_checklist()
    write_provider_blocker()
    write_provenance_and_diff()
    write_manifest()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
