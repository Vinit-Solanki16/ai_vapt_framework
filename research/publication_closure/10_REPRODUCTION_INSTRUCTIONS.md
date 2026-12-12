# V1 closure reproduction instructions

From the repository root, with Python 3.12.14 and the lockfile available:

```bash
uv sync --locked --python 3.12.14
uv run pytest research/tests/test_publication_closure.py -q --tb=short
uv run python research/publication_closure/scripts/run_closure_verification.py
uv run pytest research/tests/test_phase_b_gates.py research/tests/test_publication_closure.py tests/test_phase2_execution_evidence_and_gap_integrity.py tests/test_release_hardening.py -q --tb=short
uv run pytest -q --tb=short
```

The workflow uses only benign synthetic fixtures and local production interfaces. It requires no credentials, provider request, public target, Docker target, or external assessment campaign. Expected labels are frozen in `datasets/distinct_held_out_validation_cases.jsonl`; do not edit them before running the evaluator. Verify `11_SHA256_MANIFEST.json` after generation and inspect the archive integrity record after extracting the ZIP.
