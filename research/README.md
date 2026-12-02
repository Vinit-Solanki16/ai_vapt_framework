# AI-VAPT Research Evaluation Bundle

This directory contains the reproducible research evaluation harness, provenance manifests, deterministic correctness gates, ground-truth dataset, and analysis scripts for `Vinit-Solanki16/ai_vapt_framework` (`release/v1.7.1`, commit `6c677a8368ac518360980c91f5d0da7a3eb556e6`).

## Quick Reproduction

```bash
# 1. Preflight environment check
uv run python research/harness/run_research.py preflight

# 2. Run Phase B deterministic correctness gates (B01-B12)
uv run python research/harness/run_research.py verify

# 3. Run Phase F analysis
uv run python research/harness/run_research.py analyze
```
