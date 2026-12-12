# Reproducibility guide

1. Use Python 3.12+ and the repository lockfile.
2. Run `uv run pytest research/tests/test_phase_b_gates.py -q`.
3. Run `uv run python research/publication_validation/scripts/run_deterministic_validation.py --skip-tests` to regenerate deterministic data, reports, and SVG figures.
4. Add `--full-regression` when a complete six-minute regression run is desired.
5. Run `uv run python research/publication_validation/analysis/reproduce_metrics.py`.
6. Inspect `23_REPRODUCIBILITY_MANIFEST.json` and the SHA-256 artifact manifest.

The deterministic workflow requires no API key, Docker target, external network, or provider account. Do not put the workbook or credentials in the artifact.
