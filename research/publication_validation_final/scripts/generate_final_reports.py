"""Generate the final publication-evidence reports from frozen raw results.

The generator is deliberately report-only: it reads the original artifact and
the independent verification outputs, then writes a new sibling artifact. It
does not edit ``research/publication_validation``.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
FINAL = ROOT / "research/publication_validation_final"
ORIGINAL = ROOT / "research/publication_validation"


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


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


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def git_value(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def copy_original_tables() -> None:
    for name in (
        "configuration_comparison.csv",
        "evidence_classification.csv",
        "gap1_boundary_conditions.csv",
        "literature_matrix.csv",
        "summary_metrics.csv",
    ):
        source = ORIGINAL / "tables" / name
        if source.is_file():
            shutil.copy2(source, FINAL / "tables" / name)


def write_reconciliation() -> None:
    rows = [
        {
            "run": "historical_clean_full_regression",
            "commit": "175121ea71be4200fd410e8453adfc0c3ac725d9",
            "passed": 3017,
            "skipped": 1,
            "xfailed": 3,
            "warnings": 108,
            "duration_seconds": 364.93,
            "status": "completed",
            "interpretation": "Historical recorded result; target availability was not preserved as a per-test log.",
        },
        {
            "run": "release_v1_7_1_baseline_full_suite",
            "commit": "6c677a8368ac518360980c91f5d0da7a3eb556e6",
            "passed": 3014,
            "skipped": 4,
            "xfailed": 3,
            "warnings": "not_recorded",
            "duration_seconds": 406.31,
            "status": "completed",
            "interpretation": "Release baseline recorded in the historical evidence artifact.",
        },
        {
            "run": "current_full_regression",
            "commit": "e645aa7b6883098b15646539c2c43a77fa4173ed",
            "passed": 3014,
            "skipped": 4,
            "xfailed": 3,
            "warnings": 108,
            "duration_seconds": 329.72,
            "status": "completed",
            "interpretation": "Reconfirmed on the current branch; same aggregate counts as the release baseline.",
        },
        {
            "run": "current_targeted_skip_probe",
            "commit": "e645aa7b6883098b15646539c2c43a77fa4173ed",
            "passed": 75,
            "skipped": 4,
            "xfailed": 0,
            "warnings": 1,
            "duration_seconds": "not_recorded",
            "status": "completed",
            "interpretation": "Four skips were identified: live cloud endpoint not configured; authorized local target offline for SPA spider, active fuzzer, and GAP-1 triage.",
        },
        {
            "run": "isolated_research_gate_reproduction",
            "commit": "2c7523960aa8fc6c42428f181928e42b89104011",
            "passed": 22,
            "skipped": 0,
            "xfailed": 0,
            "warnings": 0,
            "duration_seconds": 7.43,
            "status": "completed",
            "interpretation": "Research gate source reproduced in a detached frozen worktree.",
        },
    ]
    write_csv(FINAL / "tables/regression_skip_reconciliation.csv", rows)


def write_literature_table() -> None:
    rows = [
        {"key": "deng2024pentestgpt", "status": "verified_primary", "authors": "Gelei Deng; Yi Liu; Víctor Mayoral-Vilches; Peng Liu; Yuekang Li; Yuan Xu; Tianwei Zhang; Yang Liu; Martin Pinzger; Stefan Rass", "venue": "33rd USENIX Security Symposium", "year": 2024, "pages": "847--864", "doi": "", "url": "https://www.usenix.org/conference/usenixsecurity24/presentation/deng", "verification_note": "Official USENIX presentation and BibTeX."},
        {"key": "shen2025pentestagent", "status": "verified_primary", "authors": "Xiangmin Shen; Lingzhi Wang; Zhenyuan Li; Yan Chen; Wencheng Zhao; Dawei Sun; Jiashui Wang; Wei Ruan", "venue": "20th ACM Asia Conference on Computer and Communications Security", "year": 2025, "pages": "375--391", "doi": "10.1145/3708821.3733882", "url": "https://doi.org/10.1145/3708821.3733882", "verification_note": "Publisher DOI and camera-ready author copy."},
        {"key": "gioacchini2025autopenbench", "status": "verified_primary", "authors": "Luca Gioacchini; Alexander Delsanto; Idilio Drago; Marco Mellia; Giuseppe Siracusano; Roberto Bifulco", "venue": "EMNLP Industry Track", "year": 2025, "pages": "1615--1624", "doi": "10.18653/v1/2025.emnlp-industry.114", "url": "https://aclanthology.org/2025.emnlp-industry.114/", "verification_note": "ACL Anthology official paper record."},
        {"key": "yao2023react", "status": "verified_primary", "authors": "Shunyu Yao; Jeffrey Zhao; Dian Yu; Nan Du; Izhak Shafran; Karthik Narasimhan; Yuan Cao", "venue": "International Conference on Learning Representations", "year": 2023, "pages": "", "doi": "10.48550/arXiv.2210.03629", "url": "https://react-lm.github.io/", "verification_note": "Official project page linking the paper and author list; arXiv DOI used."},
        {"key": "happe2023hackingbuddy", "status": "verified_primary", "authors": "Andreas Happe; Jürgen Cito", "venue": "ACSAC 2023", "year": 2023, "pages": "not verified in this pass", "doi": "10.1145/3611643.3613083", "url": "https://doi.org/10.1145/3611643.3613083", "verification_note": "DOI and title/authors verified; pages intentionally not inferred."},
        {"key": "sheng2026pentestllmagent", "status": "verified_primary", "authors": "Shuo Sheng; Jixin Zhang; Jia Yang; Ke Cheng; Zheng Qin", "venue": "Proceedings of the Thirty-Fifth IJCAI", "year": 2026, "pages": "6518--6527", "doi": "10.24963/ijcai.2026/725", "url": "https://ijcai.org/proceedings/2026/725", "verification_note": "Official IJCAI proceedings record."},
        {"key": "autosecagent2026", "status": "verified_primary_partial_authors", "authors": "Abdallah Al-Sabbagh; Eddy Abdo; Khouloud Samrouth; Ahmad A. A. Alkhatib; ...; Mahmoud Elkhodr", "venue": "The Journal of Supercomputing, volume 82, article 318", "year": 2026, "pages": "article 318", "doi": "10.1007/s11227-026-08439-z", "url": "https://link.springer.com/article/10.1007/s11227-026-08439-z", "verification_note": "Springer primary record verified; page exposes abbreviated author list and article number."},
        {"key": "nist800115", "status": "verified_primary", "authors": "National Institute of Standards and Technology", "venue": "NIST Special Publication 800-115", "year": 2008, "pages": "", "doi": "10.6028/NIST.SP.800-115", "url": "https://csrc.nist.gov/pubs/sp/800/115/final", "verification_note": "NIST publication record."},
        {"key": "owasp-wstg", "status": "verified_primary_living", "authors": "OWASP Foundation", "venue": "Web Security Testing Guide", "year": "versioned/living", "pages": "", "doi": "", "url": "https://owasp.org/projects/web-security-testing-guide", "verification_note": "Official living project page; no fixed 2026 publication year asserted."},
    ]
    write_csv(FINAL / "tables/literature_verification.csv", rows)


def write_claim_matrix() -> None:
    rows = [
        {"claim_id": "C1", "claim": "The GAP-1 composite formula is deterministic and bounded under the documented inputs.", "evidence": "00_MASTER_RESEARCH_FINDINGS.md; tests/test_phase_b_gates.py; raw_results/reproduction_metrics.json", "result": "SUPPORTED_WITH_SCOPE", "basis": "22/22 research gates pass; exhaustive 1,323-row reproduction has zero absolute error.", "caveat": "This is formula correctness, not vulnerability-detection accuracy."},
        {"claim_id": "C2", "claim": "The GAP-2 attempt bound holds for the tested finite-candidate state model.", "evidence": "05_GAP2_STATE_MACHINE_VALIDATION.md; raw_results/reproduction_metrics.json", "result": "SUPPORTED_WITH_ASSUMPTIONS", "basis": "12/12 deterministic rows satisfy the bound; zero violations.", "caveat": "It is not a proof of behavior under arbitrary external integrations."},
        {"claim_id": "C3", "claim": "Evidence integrity and report reconciliation provide useful safeguards.", "evidence": "10_EVIDENCE_ASSURANCE_RESULTS.md; tables/case_audit.csv", "result": "PARTIALLY_SUPPORTED", "basis": "45/48 original fixture labels agree; all 20 held-out process cases agree.", "caveat": "E-05 and E-08 expose contract/label mismatches; no live target accuracy claim."},
        {"claim_id": "C4", "claim": "The held-out synthetic process audit reproduces frozen labels.", "evidence": "datasets/held_out_validation_cases.jsonl; tables/held_out_results.csv; raw_results/held_out_confusion_matrix.json", "result": "SUPPORTED_FOR_THIS_FIXTURE", "basis": "20/20 agreement, 1.0 per family.", "caveat": "Labels are provisional and scenarios are synthetic, not a benchmark sample."},
        {"claim_id": "C5", "claim": "The A/B/C/D comparison demonstrates adapter treatment wiring.", "evidence": "tables/configuration_comparison.csv; 04_COMPARATIVE_VALIDITY_REPORT.md", "result": "SUPPORTED_AS_ADAPTER_CHECK", "basis": "The four deterministic rows execute with documented flag combinations.", "caveat": "Adapter-only; no live matched ablation or inferential comparison."},
        {"claim_id": "C6", "claim": "The framework improves live web vulnerability detection over a baseline.", "evidence": "raw_results/historical_live_ledger.csv; 08_PROVIDER_INTEGRATION_EVIDENCE.md", "result": "NOT_SUPPORTED", "basis": "Provider campaign has zero requests in the final evidence campaign; live target probes were unavailable/offline.", "caveat": "Requires a separately authorized, quota-backed matched experiment."},
        {"claim_id": "C7", "claim": "The score is model-derived when provider/model metadata is present.", "evidence": "tests/test_phase_b_gates.py; 05_STATISTICAL_ANALYSIS.md", "result": "NOT_SUPPORTED", "basis": "Production assessor reports heuristic provenance when no model invocation occurs.", "caveat": "Provider integration remains untested in this final campaign."},
        {"claim_id": "C8", "claim": "The frozen V1 artifact is independently reproducible at core data/metric level.", "evidence": "07_INDEPENDENT_REPRODUCTION_REPORT.md; raw_results/reproduction_file_comparison.json", "result": "SUPPORTED_WITH_METADATA_VARIANCE", "basis": "45 exact files and 7 expected metadata/timing changes in a detached frozen worktree.", "caveat": "Full artifact byte identity is not claimed because timestamps, source metadata, test output, and timing vary."},
    ]
    write_csv(FINAL / "13_FINAL_CLAIM_TO_EVIDENCE_MATRIX.csv", rows)


def write_experiment_results() -> None:
    rows = [
        {"experiment_id": "E1", "name": "GAP-1 exhaustive deterministic reproduction", "n": 1323, "primary_metric": "MAE", "value": 0.0, "secondary_metric": "exact_match_count", "secondary_value": 1323, "status": "pass", "evidence": "raw_results/reproduction_metrics.json"},
        {"experiment_id": "E2", "name": "GAP-2 deterministic state reproduction", "n": 12, "primary_metric": "bound_violations", "value": 0, "secondary_metric": "mean_attempts", "secondary_value": 6.5, "status": "pass", "evidence": "raw_results/reproduction_metrics.json"},
        {"experiment_id": "E3", "name": "Independent audit of frozen original dataset", "n": 48, "primary_metric": "agreement", "value": "45/48", "secondary_metric": "disagreements", "secondary_value": "E-05; E-08; S-07", "status": "review_required", "evidence": "tables/case_audit.csv"},
        {"experiment_id": "E4", "name": "Held-out benign synthetic process audit", "n": 20, "primary_metric": "agreement", "value": "20/20", "secondary_metric": "per_family_accuracy", "secondary_value": "1.0, each family", "status": "pass_with_provisional_labels", "evidence": "tables/held_out_results.csv"},
        {"experiment_id": "E5", "name": "Research gate reproduction", "n": 22, "primary_metric": "passed", "value": 22, "secondary_metric": "failed", "secondary_value": 0, "status": "pass", "evidence": "sanitized_logs/reproduction_commands.log"},
        {"experiment_id": "E6", "name": "Current full regression", "n": 3014, "primary_metric": "passed", "value": 3014, "secondary_metric": "skip/xfailed", "secondary_value": "4/3", "status": "pass_with_environment_skips", "evidence": "01_REGRESSION_AND_PROVENANCE_RECONCILIATION.md"},
        {"experiment_id": "E7", "name": "Provider integration", "n": 0, "primary_metric": "provider_requests", "value": 0, "secondary_metric": "status", "secondary_value": "blocked/not run", "status": "not_run", "evidence": "08_PROVIDER_INTEGRATION_EVIDENCE.md"},
    ]
    write_csv(FINAL / "14_FINAL_EXPERIMENT_RESULTS.csv", rows)


def write_human_checklist() -> None:
    rows = [
        {"item_id": "H1", "category": "dataset", "review_item": "Adjudicate E-05 request-only evidence contract mismatch.", "evidence": "tables/case_audit.csv", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H2", "category": "dataset", "review_item": "Adjudicate E-08 metadata-sidecar versus evidence-envelope semantics.", "evidence": "tables/case_audit.csv", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H3", "category": "state", "review_item": "Decide whether S-07 should be labeled blocked or out_of_scope and update the data contract if needed.", "evidence": "tables/case_audit.csv", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H4", "category": "labels", "review_item": "Approve or revise all 20 held-out provisional labels before publication.", "evidence": "datasets/held_out_validation_cases.jsonl", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H5", "category": "claims", "review_item": "Confirm the paper does not call adapter results live efficacy or statistical significance.", "evidence": "13_FINAL_CLAIM_TO_EVIDENCE_MATRIX.csv", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H6", "category": "providers", "review_item": "If live efficacy is required, approve an authorized free-quota/provider plan and matched benchmark.", "evidence": "08_PROVIDER_INTEGRATION_EVIDENCE.md", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H7", "category": "static_analysis", "review_item": "Decide whether the Pyright 2359-diagnostic baseline is remediated or disclosed.", "evidence": "01_REGRESSION_AND_PROVENANCE_RECONCILIATION.md", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H8", "category": "literature", "review_item": "Have an independent researcher review novelty positioning and the complete AutoSecAgent author list.", "evidence": "tables/literature_verification.csv; 09_RESEARCH_NOVELTY_VERIFICATION.md", "status": "pending", "reviewer": "", "decision": ""},
        {"item_id": "H9", "category": "release", "review_item": "Verify the final ZIP contents and confirm no credentials, private config, caches, or pre-existing ZIPs were included.", "evidence": "16_FINAL_REPRODUCIBILITY_MANIFEST.json; archive_integrity.json", "status": "pending", "reviewer": "", "decision": ""},
    ]
    write_csv(FINAL / "12_HUMAN_ADJUDICATION_CHECKLIST.csv", rows)


def write_test_results() -> None:
    value = {
        "artifact": "AI-VAPT V1 final independent verification",
        "source_commit": "e645aa7b6883098b15646539c2c43a77fa4173ed",
        "frozen_reproduction_commit": "2c7523960aa8fc6c42428f181928e42b89104011",
        "research_gates": {"passed": 22, "failed": 0, "duration_seconds": 7.43},
        "current_full_regression": {"passed": 3014, "skipped": 4, "xfailed": 3, "warnings": 108, "duration_seconds": 329.72, "exit_code": 0},
        "historical_reconciliation": {"recorded_175121e": {"passed": 3017, "skipped": 1, "xfailed": 3, "warnings": 108, "duration_seconds": 364.93}, "release_6c677a8": {"passed": 3014, "skipped": 4, "xfailed": 3, "duration_seconds": 406.31}},
        "independent_dataset_audit": {"n": 48, "observed": 48, "agreement": 45, "disagreement": 3, "disagreement_ids": ["E-05", "E-08", "S-07"]},
        "held_out_audit": {"n": 20, "observed": 20, "agreement": 20, "disagreement": 0, "labels_provisional": True},
        "static_quality": {"ruff_format": "pass", "ruff_lint": "pass", "mypy_strix": "pass", "pyright": "baseline_failure_2359_diagnostics"},
        "provider_integration": {"requests": 0, "status": "not_run", "reason": "No independently verified legitimate free quota and no paid inference authorized."},
    }
    write_json(FINAL / "15_FINAL_TEST_RESULTS.json", value)


def write_references() -> None:
    value = """@inproceedings{deng2024pentestgpt,
  author = {Deng, Gelei and Liu, Yi and Mayoral-Vilches, Víctor and Liu, Peng and Li, Yuekang and Xu, Yuan and Zhang, Tianwei and Liu, Yang and Pinzger, Martin and Rass, Stefan},
  title = {PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing},
  booktitle = {33rd USENIX Security Symposium}, pages = {847--864}, year = {2024},
  url = {https://www.usenix.org/conference/usenixsecurity24/presentation/deng}
}

@inproceedings{shen2025pentestagent,
  author = {Shen, Xiangmin and Wang, Lingzhi and Li, Zhenyuan and Chen, Yan and Zhao, Wencheng and Sun, Dawei and Wang, Jiashui and Ruan, Wei},
  title = {PentestAgent: Incorporating LLM Agents to Automated Penetration Testing},
  booktitle = {Proceedings of the 20th ACM Asia Conference on Computer and Communications Security}, pages = {375--391}, year = {2025},
  doi = {10.1145/3708821.3733882}, url = {https://doi.org/10.1145/3708821.3733882}
}

@inproceedings{gioacchini2025autopenbench,
  author = {Gioacchini, Luca and Delsanto, Alexander and Drago, Idilio and Mellia, Marco and Siracusano, Giuseppe and Bifulco, Roberto},
  title = {AutoPenBench: A Vulnerability Testing Benchmark for Generative Agents},
  booktitle = {Proceedings of the EMNLP Industry Track}, pages = {1615--1624}, year = {2025},
  doi = {10.18653/v1/2025.emnlp-industry.114}, url = {https://aclanthology.org/2025.emnlp-industry.114/}
}

@inproceedings{yao2023react,
  author = {Yao, Shunyu and Zhao, Jeffrey and Yu, Dian and Du, Nan and Shafran, Izhak and Narasimhan, Karthik and Cao, Yuan},
  title = {ReAct: Synergizing Reasoning and Acting in Language Models},
  booktitle = {International Conference on Learning Representations}, year = {2023},
  doi = {10.48550/arXiv.2210.03629}, url = {https://react-lm.github.io/}
}

@inproceedings{happe2023hackingbuddy,
  author = {Happe, Andreas and Cito, Jürgen},
  title = {Getting Pwn'd by AI: Penetration Testing with Large Language Models},
  booktitle = {ACSAC 2023}, year = {2023},
  doi = {10.1145/3611643.3613083}, url = {https://doi.org/10.1145/3611643.3613083},
  note = {Page range not asserted because it was not verified in this pass.}
}

@inproceedings{sheng2026pentestllmagent,
  author = {Sheng, Shuo and Zhang, Jixin and Yang, Jia and Cheng, Ke and Qin, Zheng},
  title = {PENTESTLLMAGENT: A Task Dependency Graph Planning-Based Multi-Agent Framework for Automated Penetration Testing},
  booktitle = {Proceedings of the Thirty-Fifth International Joint Conference on Artificial Intelligence}, pages = {6518--6527}, year = {2026},
  doi = {10.24963/ijcai.2026/725}, url = {https://ijcai.org/proceedings/2026/725}
}

@article{autosecagent2026,
  author = {Al-Sabbagh, Abdallah and Abdo, Eddy and Samrouth, Khouloud and Alkhatib, Ahmad A. A. and others and Elkhodr, Mahmoud},
  title = {Autosecagent: a semi-automated AI-driven penetration testing framework through recursive memory and real-time RAG},
  journal = {The Journal of Supercomputing}, volume = {82}, number = {318}, year = {2026},
  doi = {10.1007/s11227-026-08439-z}, url = {https://link.springer.com/article/10.1007/s11227-026-08439-z},
  note = {Springer article number 318; the primary page abbreviated the complete author list during verification.}
}

@techreport{nist800115,
  author = {{National Institute of Standards and Technology}},
  title = {Technical Guide to Information Security Testing and Assessment}, number = {SP 800-115}, year = {2008},
  doi = {10.6028/NIST.SP.800-115}, url = {https://csrc.nist.gov/pubs/sp/800/115/final}
}

@misc{owasp-wstg,
  author = {{OWASP Foundation}}, title = {Web Security Testing Guide},
  year = {versioned/living}, url = {https://owasp.org/projects/web-security-testing-guide},
  note = {Living project; cite the specific version consulted, such as v4.2, in a paper.}
}
"""
    write_text(FINAL / "17_VERIFIED_REFERENCES.bib", value)


def write_figures() -> None:
    summary = load_json(FINAL / "raw_results/held_out_confusion_matrix.json")
    agreement = summary["agreement_count"]
    total = summary["case_count"]
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="720" height="260" viewBox="0 0 720 260">
<rect width="720" height="260" fill="white"/><text x="30" y="35" font-family="sans-serif" font-size="20">Held-out benign process audit</text>
<text x="30" y="70" font-family="sans-serif" font-size="14">Independent label agreement: {agreement}/{total}</text>
<rect x="30" y="95" width="600" height="42" fill="#e8eef5" stroke="#334e68"/><rect x="30" y="95" width="600" height="42" fill="#2f855a"/>
<text x="330" y="123" text-anchor="middle" font-family="sans-serif" font-size="16" fill="white">100% agreement (20/20)</text>
<text x="30" y="185" font-family="sans-serif" font-size="13">Evidence 5/5</text><text x="180" y="185" font-family="sans-serif" font-size="13">State 5/5</text><text x="310" y="185" font-family="sans-serif" font-size="13">Scoring 5/5</text><text x="470" y="185" font-family="sans-serif" font-size="13">Report scope 5/5</text>
<text x="30" y="225" font-family="sans-serif" font-size="11">Labels are frozen provisional synthetic process labels; this is not live detection accuracy.</text></svg>"""
    write_text(FINAL / "figures/held_out_agreement.svg", svg)


def write_snapshot() -> None:
    original_manifest = load_json(ORIGINAL / "23_REPRODUCIBILITY_MANIFEST.json")
    snapshot = {
        "snapshot_type": "read_only_original_artifact_snapshot",
        "original_directory": "research/publication_validation",
        "original_manifest_sha256": sha256_file(ORIGINAL / "23_REPRODUCIBILITY_MANIFEST.json"),
        "original_artifact_manifest": original_manifest,
        "source_commits": {
            "base_release": "6c677a8368ac518360980c91f5d0da7a3eb556e6",
            "upstream_merge": "3fc1ab0f56d1054e0db1ae8d702ec27c9f67bdf3",
            "research_correction_commit": "2c7523960aa8fc6c42428f181928e42b89104011",
            "artifact_refresh_commit": "01a2b8b18888c72b7da19ba1e1a5cce782c737f8",
            "final_original_manifest_commit": "e645aa7b6883098b15646539c2c43a77fa4173ed",
        },
        "historical_regression_records": {"clean_3017": "175121ea71be4200fd410e8453adfc0c3ac725d9", "release_3014": "6c677a8368ac518360980c91f5d0da7a3eb556e6"},
        "docker_immutable_references": {
            "juice_shop": "bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4",
            "strix_sandbox": "ghcr.io/usestrix/strix-sandbox@sha256:f6906c3114e504fd1a218fcf028d7a0e46851118403a438b63956de6ea7c4331",
        },
        "original_working_tree_note": "The original manifest recorded the three pre-existing untracked ZIPs; the physical original directory also contains an ignored compiled test cache. Neither is treated as new final evidence content.",
        "new_archive_policy": {"original_directory_unchanged": True, "compiled_cache_excluded": True, "credentials_and_private_configs_excluded": True, "existing_archives_preserved": True},
    }
    write_json(FINAL / "original_snapshot/ORIGINAL_EVIDENCE_SNAPSHOT.json", snapshot)
    rows = []
    for path in sorted(ORIGINAL.rglob("*")):
        if path.is_file():
            rel = path.relative_to(ORIGINAL)
            rows.append({"path": str(rel), "bytes": path.stat().st_size, "sha256": sha256_file(path), "compiled_cache": "__pycache__" in rel.parts})
    write_csv(FINAL / "original_snapshot/ORIGINAL_FILE_HASHES.csv", rows)


def write_manifest() -> None:
    rows = []
    for path in sorted(FINAL.rglob("*")):
        if not path.is_file() or path.name in {"16_FINAL_REPRODUCIBILITY_MANIFEST.json", "archive_integrity.json"} or "__pycache__" in path.parts:
            continue
        rows.append({"path": str(path.relative_to(FINAL)), "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    manifest = {
        "artifact_version": "3.0-final-independent-verification",
        "generated_utc": datetime.now(UTC).isoformat(),
        "source": {
            "current_packaging_source_commit": git_value("rev-parse", "HEAD"),
            "frozen_reproduction_commit": "2c7523960aa8fc6c42428f181928e42b89104011",
            "base_release": "6c677a8368ac518360980c91f5d0da7a3eb556e6",
            "correction_commits": ["175121e", "2c75239", "01a2b8b", "e645aa7"],
        },
        "environment": {"python": "3.12.14", "uv": "0.12.19", "uv_lock_sha256": sha256_file(ROOT / "uv.lock"), "cpu_count": 12, "memory_total_kib": 7981708, "docker_immutable_references": {"juice_shop": "bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4", "strix_sandbox": "ghcr.io/usestrix/strix-sandbox@sha256:f6906c3114e504fd1a218fcf028d7a0e46851118403a438b63956de6ea7c4331"}},
        "validation": {"original_case_count": 48, "held_out_case_count": 20, "gap1_rows": 1323, "gap2_rows": 12, "original_dataset_unchanged": True, "provider_requests": 0, "provider_status": "not_run", "pyright_status": "baseline_failure_2359_diagnostics"},
        "archive_policy": {"existing_zip_files_preserved": True, "excluded": ["credentials", "API/provider workbook", "tokens", "private config", "compiled .pyc caches", "virtual environments", "existing ZIP archives"], "archive_integrity_note": "archive_integrity.json is a separate self-audit record and is excluded from this manifest to avoid a hash cycle; it excludes this manifest from its own member-hash list for the same reason."},
        "files": rows,
        "final_packaging_parent_commit": os.environ.get("AI_VAPT_FINAL_PACKAGING_PARENT", "to be recorded after the initial evidence commit"),
    }
    write_json(FINAL / "16_FINAL_REPRODUCIBILITY_MANIFEST.json", manifest)


def write_reports() -> None:
    audit = load_json(FINAL / "raw_results/dataset_audit_summary.json")
    heldout = load_json(FINAL / "raw_results/held_out_confusion_matrix.json")
    metrics = load_json(FINAL / "raw_results/reproduction_metrics.json")
    comparison = load_json(FINAL / "raw_results/reproduction_file_comparison.json")
    shared = "The original artifact is preserved as a read-only reference. All final conclusions are scoped to deterministic process behavior, frozen fixtures, and the explicitly recorded environment."
    write_text(FINAL / "00_FINAL_MASTER_RESEARCH_FINDINGS.md", f"""# AI-VAPT V1 final independent research findings

## Decision

The final evidence package is reproducible for the deterministic research claims, but it does not support a live web vulnerability-detection superiority claim. {shared}

## Verified results

- GAP-1 exhaustive reproduction: {metrics['gap1']['exact_match_count']}/{metrics['gap1']['n']} exact rows; MAE, median absolute error, population standard deviation, and maximum absolute error are all zero.
- GAP-2 state reproduction: {metrics['gap2']['n']}/{metrics['gap2']['n']} rows satisfy the attempt bound; bound violations are {metrics['gap2']['bound_violations']}; mean attempts are {metrics['gap2']['mean_attempts']}.
- Original 48-case independent audit: {audit['agreement_count']}/{audit['case_count']} labels agree. Disagreements are E-05, E-08, and S-07 and are retained for human adjudication.
- Held-out benign synthetic process audit: {heldout['agreement_count']}/{heldout['case_count']} labels agree, with labels frozen before evaluation. This is not a live detection benchmark.
- Research gates: 22 passed, 0 failed. Current full regression: 3014 passed, 4 skipped, 3 xfailed, 108 warnings, exit code 0.
- Detached reproduction: {comparison['exact_count']} core artifact files exact and {comparison['changed_count']} metadata/timing-dependent files changed.

## Claims that remain unverified

Provider/model efficacy, live target vulnerability detection, superiority over a baseline, and model-derived scoring were not established. The provider campaign generated zero requests because legitimate free quota/availability was not independently verified and paid inference was not authorized.

## Required publication posture

Present the work as a deterministic correctness and evidence-assurance study with an adapter-only comparative check. Mark live efficacy, generalization, statistical significance, and novelty as open or provisional until the limitations and human-review items in this package are resolved.
""")
    write_text(FINAL / "01_REGRESSION_AND_PROVENANCE_RECONCILIATION.md", """# Regression and provenance reconciliation

## Provenance chain

- Base release: `6c677a8368ac518360980c91f5d0da7a3eb556e6`.
- Historical clean regression record: commit `175121ea71be4200fd410e8453adfc0c3ac725d9`, 3017 passed, 1 skipped, 3 xfailed, 108 warnings, 364.93 seconds.
- Research correction/source commit used for isolated reproduction: `2c7523960aa8fc6c42428f181928e42b89104011`.
- Original artifact refresh commits: `01a2b8b18888c72b7da19ba1e1a5cce782c737f8` and `e645aa7b6883098b15646539c2c43a77fa4173ed`.
- No test or `pyproject.toml`/`uv.lock` changes occur between the recorded 3017 commit and the release baseline; the count difference is therefore not attributed to a test-source regression.

## Exact current skip reasons

The current full suite recorded four skips. A targeted probe identified them as: the live cloud endpoint is not configured; the authorized local target is offline for the SPA-route spider; the authorized local target is offline for the active fuzzer; and the authorized local target is offline for the GAP-1 triage integration. Historical logs do not preserve enough per-test detail to assert that these were the exact historical one-skip test names; that distinction is retained.

The 3017/1 record is historical, the 3014/4 record is the release baseline, and the current branch reconfirms 3014/4. The complete reconciliation table is `tables/regression_skip_reconciliation.csv`.

## Static analysis

Ruff format, Ruff lint, and Mypy over `strix` passed in the recorded checks. Pyright was run and failed with 2359 baseline diagnostics in existing code; this package does not represent that baseline as clean.

## Immutable runtime references

- Juice Shop: `bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4`.
- Strix sandbox: `ghcr.io/usestrix/strix-sandbox@sha256:f6906c3114e504fd1a218fcf028d7a0e46851118403a438b63956de6ea7c4331`.

The full original manifest and hash snapshot are under `original_snapshot/`; the original directory itself was not edited.
""")
    write_text(FINAL / "02_INDEPENDENT_DATASET_AUDIT.md", """# Independent dataset audit

The frozen 48-case JSONL was read without modification and evaluated through production interfaces. Each row records the frozen expected label, observed label, independent justification, production reference, and adjudication status in `tables/case_audit.csv`.

## Result

Agreement is 45/48. Evidence cases agree 10/12; state cases agree 11/12; scoring cases agree 12/12; report-scope cases agree 12/12. All 48 cases were observed. Labels remain provisional.

## Discrepancies retained

- **E-05:** request-only capture. The recorder stores a digest over the request-containing canonical envelope, while the verifier path hashes the canonical response-oriented envelope. The observed result is `modified` against the frozen `intact` label. This is a contract mismatch, not evidence that a live artifact was tampered with.
- **E-08:** metadata sidecar changed while the evidence envelope was unchanged. The observed result is `intact`; the frozen label is `modified`. The independent label basis is ambiguous because it treats the sidecar as relevant while the verifier checks the evidence artifact. Human adjudication is required.
- **S-07:** an out-of-authorization candidate is observed as `out_of_scope`; the frozen label is `blocked`. The semantics are related but not identical, so the mismatch is not silently normalized.

No case was deleted, relabeled, or hidden. The original JSONL and CSV are copied into `datasets/` as reference copies, with their original hashes recorded separately.
""")
    write_text(FINAL / "03_HELD_OUT_VALIDATION_RESULTS.md", """# Held-out validation results

The held-out set contains 20 benign synthetic process cases, five each for evidence, state, scoring, and report scope. Expected labels and justifications were written before evaluation; every row remains `provisional` pending human adjudication.

Observed agreement is 20/20, with 1.0 accuracy in each family and a diagonal confusion matrix. Cases exercise explicit zero, missing values, non-finite input, evidence tampering, legacy synthetic hashes, scope rejection, retry/redirect separation, self-pivot rejection, and report reconciliation.

This result validates the executable process semantics represented by these fixtures. It does not estimate live vulnerability detection accuracy, recall, precision, or generalization to real applications.
""")
    write_text(FINAL / "04_COMPARATIVE_VALIDITY_REPORT.md", """# Comparative validity report

The A/B/C/D comparison is a deterministic adapter check over identical benign candidate records. It uses production GAP-1 ranking and a bounded synthetic GAP-2 outcome sequence, not a live Strix engagement or a matched provider-backed ablation.

| configuration | GAP-1 | GAP-2 | attempts | successful candidates | pivot decisions | bound |
|---|---:|---:|---:|---:|---:|---:|
| A | off | off | 3 | 1 | 0 | 3 |
| B | on | off | 3 | 1 | 0 | 3 |
| C | off | on | 5 | 2 | 1 | 6 |
| D | on | on | 5 | 2 | 1 | 6 |

The table demonstrates treatment wiring and the nested dependency shape in the adapter. It cannot support a claim that D is better, nor that either mechanism improves live detection, because there is one deterministic adapter execution per condition, no live target outcome, and no independent repeated samples.
""")
    write_text(FINAL / "05_STATISTICAL_ANALYSIS.md", """# Statistical analysis

The 1,323-row GAP-1 grid and 12-row GAP-2 table are exhaustive deterministic enumerations. Exact equality, error summaries, and bound violations are the correct descriptive outputs; inferential confidence intervals, p-values, and statistical-significance claims are not justified.

- GAP-1: n=1323; exact matches=1323; MAE=0; median absolute error=0; population standard deviation=0; maximum absolute error=0.
- GAP-2: n=12; mean attempts=6.5; median=5.0; population standard deviation=4.924428900898052; bound violations=0.
- Original fixture audit: 45/48 agreement, but the denominator is a provisional synthetic label set and three discrepancies are explicit.
- Held-out audit: 20/20 agreement; this is process-fixture agreement, not a sampled estimate of operational accuracy.

The adapter has one deterministic run per A/B/C/D condition. Paired differences are descriptive only. No remote provider request, cost, token count, or model latency was generated.
""")
    write_text(FINAL / "06_RESOURCE_AND_PERFORMANCE_RESULTS.md", """# Resource and performance results

The frozen reproduction used Python 3.12.14, uv 0.12.19, Linux WSL2, 12 logical CPUs, and recorded total memory metadata of 7,981,708 KiB. The research-gate reproduction completed in 7.43 seconds. The current full regression completed in 329.72 seconds with 3014 passed, 4 skipped, 3 xfailed, and 108 warnings.

The final independent audit itself recorded 0.3107 seconds wall time and 47,836 KiB peak RSS in its process. The original deterministic timing recorded 1,323 math rows, 12 state rows, and 49,228 KiB peak RSS. These are local process measurements, not provider latency or production capacity measurements.

Provider token counts, remote latency, model cost, and cloud resource consumption are `null`/not applicable because the provider campaign made zero requests. No zero value is used to imply a measured remote resource cost.
""")
    write_text(FINAL / "07_INDEPENDENT_REPRODUCTION_REPORT.md", f"""# Independent reproduction report

An isolated detached worktree at `/tmp/ai_vapt_v1_reproduction` was created from frozen commit `2c7523960aa8fc6c42428f181928e42b89104011`. `uv sync --locked --python 3.12.14` succeeded. The research gates produced 22 passed tests. The deterministic validation produced 48 dataset rows, 1,323 GAP-1 rows, 12 GAP-2 rows, zero mismatches, and zero provider requests.

Core artifact comparison found {comparison['exact_count']} exact files and {comparison['changed_count']} changed files. The seven changed files are timestamp/source metadata, test-output metadata, or timing-dependent records; deterministic datasets, mathematical tables, scripts, figures, and core metrics are exact. Full rows and hashes are in `raw_results/reproduction_file_comparison.json`.

The reproduction is therefore byte-exact for the core deterministic evidence, not a claim of byte identity for generated metadata. Commands are in `sanitized_logs/reproduction_commands.log`.
""")
    write_text(FINAL / "08_PROVIDER_INTEGRATION_EVIDENCE.md", """# Provider integration evidence

No live provider integration was executed in the final campaign. The decision was made because legitimate free quota/availability was not independently verified and no paid inference was authorized. The historical provider ledger is preserved in `raw_results/historical_live_ledger.csv`; it contains failed, timed-out, or not-run pilot records and one historical completed run, but it is not a new matched experiment.

The final campaign made zero provider requests, exported no keys, printed no keys, and records no model, token, cost, or remote latency result. This is an explicit block, not a clean live result. A future live experiment requires authorization, a documented free-quota check, a fixed provider/model, a reachable authorized target, a matched baseline, and a pre-registered stop budget.
""")
    write_text(FINAL / "09_RESEARCH_NOVELTY_VERIFICATION.md", """# Research novelty verification

Primary-source checks were completed for representative related work: PentestGPT, PentestAgent, AutoPenBench, ReAct, HackingBuddyGPT, PENTESTLLMAGENT, AutoSecAgent, NIST SP 800-115, and the OWASP Web Security Testing Guide. The verified bibliography and source URLs are in `17_VERIFIED_REFERENCES.bib` and `tables/literature_verification.csv`.

The literature supports positioning this work among LLM-assisted penetration testing, agent benchmarks, tool-grounded reasoning, and testing guidance. It does not establish that AI-VAPT is novel. The defensible contribution statement is narrower: an implementation-specific combination of bounded state accounting, evidence/reconciliation controls, and deterministic publication validation. A novelty claim requires expert review, broader database search, and comparison against the exact final system and contemporaneous work.
""")
    write_text(FINAL / "10_FINAL_LIMITATIONS.md", """# Final limitations and threats to validity

- The dataset is synthetic, small, frozen, and provisionally labeled; three original labels disagree with current production semantics.
- Held-out validation is synthetic process validation, not live application detection.
- The A/B/C/D table is adapter-only with one deterministic run per condition.
- No provider-backed efficacy, cost, latency, model comparison, or live target detection result was generated in this final campaign.
- Local target availability and cloud endpoint configuration caused four current regression skips; historical per-test skip identity is not fully recoverable.
- Pyright has 2359 baseline diagnostics; a clean full static-analysis claim is invalid.
- Resource measurements are local and workload-specific; they do not establish scalability.
- Docker references are immutable digests recorded from the prior environment evidence, but the final campaign did not rerun live Juice Shop or provider experiments.
- Literature verification supports citation accuracy and positioning, not priority or legal novelty.
- Human review is still required for E-05, E-08, S-07, all provisional labels, provider-blocked conclusions, and the final paper wording.
""")
    write_text(FINAL / "11_RESEARCH_PAPER_V2_CONTENT_GUIDE.md", """# Research paper V2 content guide

Use the final paper as a cautious empirical systems paper. Recommended order: problem and scope; system contribution; formal GAP-1/GAP-2 definitions; evidence/reconciliation design; frozen dataset and label protocol; deterministic results; adapter comparison; reproducibility; limitations; ethics and authorization.

Report exact denominators and distinguish: formula correctness, state-machine invariants, fixture-label agreement, live detection efficacy, provider behavior, and novelty. Include the three original audit discrepancies rather than averaging them away. State that held-out cases are benign synthetic process cases and that no provider request was made in the final campaign.

Before submission, resolve the human checklist, replace provisional labels with adjudicated labels, add a properly powered authorized live benchmark if the paper claims efficacy, and either remediate or explicitly disclose the Pyright baseline.
""")


def main() -> int:
    for directory in ("tables", "figures", "original_snapshot"):
        (FINAL / directory).mkdir(parents=True, exist_ok=True)
    copy_original_tables()
    write_reconciliation()
    write_literature_table()
    write_claim_matrix()
    write_experiment_results()
    write_human_checklist()
    write_test_results()
    write_references()
    write_figures()
    write_snapshot()
    write_reports()
    write_manifest()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
