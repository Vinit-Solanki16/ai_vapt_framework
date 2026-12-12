# ruff: noqa: INP001
"""Schema checks for the generated publication-validation artifact."""

from __future__ import annotations

import csv
import json
from pathlib import Path


REPOSITORY = Path(__file__).resolve().parents[3]
ROOT = REPOSITORY / "research/publication_validation"


def test_required_deliverables_exist_after_generation() -> None:
    required = [
        "00_MASTER_RESEARCH_FINDINGS.md",
        "02_MATHEMATICAL_FORMULATION.md",
        "03_FORMAL_PROPERTIES_AND_PROOFS.md",
        "20_CLAIM_TO_EVIDENCE_MATRIX.csv",
        "21_COMPLETE_EXPERIMENT_RESULTS.csv",
        "22_TEST_RESULTS.json",
        "23_REPRODUCIBILITY_MANIFEST.json",
        "24_REFERENCES.bib",
        "25_EXPERIMENT_EXECUTION_LEDGER.csv",
        "26_PROVIDER_AND_MODEL_EVALUATION.json",
    ]
    missing = [name for name in required if not (ROOT / name).is_file()]
    assert not missing, missing


def test_dataset_has_provisional_labels_and_no_secret_like_fields() -> None:
    rows = [
        json.loads(line)
        for line in (ROOT / "datasets/independent_evaluation_cases.jsonl").read_text().splitlines()
    ]
    assert len(rows) >= 30
    assert all(row["review_status"] == "provisional" for row in rows)
    serialized = json.dumps(rows).lower()
    assert "api_key" not in serialized
    assert "sk-" not in serialized


def test_reproducibility_manifest_hashes_current_files() -> None:
    manifest = json.loads((ROOT / "23_REPRODUCIBILITY_MANIFEST.json").read_text())
    assert manifest["source"]["head_commit"]
    assert manifest["provider"]["keys_printed"] is False
    assert manifest["provider"]["provider_requests_this_campaign"] == 0
    assert manifest["files"]


def test_machine_readable_results_have_headers() -> None:
    for relative in (
        "20_CLAIM_TO_EVIDENCE_MATRIX.csv",
        "21_COMPLETE_EXPERIMENT_RESULTS.csv",
        "25_EXPERIMENT_EXECUTION_LEDGER.csv",
    ):
        with (ROOT / relative).open(encoding="utf-8", newline="") as handle:
            assert next(csv.reader(handle))
