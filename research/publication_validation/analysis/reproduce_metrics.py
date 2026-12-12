#!/usr/bin/env python3
"""Reproduce publication-validation summary metrics from CSV artifacts."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from statistics import mean, median, pstdev


ROOT = Path(__file__).resolve().parents[1]


def read_csv(name: str) -> list[dict[str, str]]:
    with (ROOT / "datasets" / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def main() -> int:
    sensitivity = read_csv("gap1_sensitivity.csv")
    state = read_csv("gap2_state_results.csv")
    errors = [float(row["absolute_error"]) for row in sensitivity]
    attempts = [int(row["attempts"]) for row in state]
    metrics = {
        "gap1": {
            "n": len(sensitivity),
            "mean_absolute_error": mean(errors) if errors else None,
            "median_absolute_error": median(errors) if errors else None,
            "population_std_absolute_error": pstdev(errors) if len(errors) > 1 else 0.0,
            "max_absolute_error": max(errors) if errors else None,
            "exact_match_count": sum(error == 0 for error in errors),
        },
        "gap2": {
            "n": len(state),
            "mean_attempts": mean(attempts) if attempts else None,
            "median_attempts": median(attempts) if attempts else None,
            "population_std_attempts": pstdev(attempts) if len(attempts) > 1 else 0.0,
            "bound_violations": sum(row["bound_holds"].lower() != "true" for row in state),
        },
        "interpretation": "Exhaustive deterministic enumeration; no inferential significance claim.",
    }
    target = ROOT / "raw_results" / "reproduced_metrics.json"
    target.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    sys.stdout.write(json.dumps(metrics, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
