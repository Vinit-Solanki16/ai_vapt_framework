# Experimental Reproducibility Guide

```bash
git checkout research/v1.7.1-validation
uv run python research/harness/run_research.py preflight
uv run pytest research/tests/test_phase_b_gates.py -v
uv run python research/harness/run_research.py analyze
```
