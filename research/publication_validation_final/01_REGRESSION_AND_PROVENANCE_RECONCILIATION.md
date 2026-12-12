# Regression and provenance reconciliation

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
