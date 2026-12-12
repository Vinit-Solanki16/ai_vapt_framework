#!/usr/bin/env python3
"""Reproducible Research Harness for AI-VAPT Evaluation."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
RESEARCH_DIR = ROOT / "research"


def run_bounded_command(
    cmd: list[str],
    env: dict[str, str] | None = None,
    timeout_s: int = 1200,
) -> dict[str, Any]:
    """Execute a command in its own process group with a strict wall-clock deadline."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    proc = subprocess.Popen(
        cmd,
        cwd=ROOT,
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        return {
            "status": "COMPLETED" if proc.returncode == 0 else "FAILED",
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
        }
    except subprocess.TimeoutExpired:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        proc.wait()
        return {
            "status": "TIMED_OUT",
            "returncode": -9,
            "stdout": "",
            "stderr": f"Exceeded {timeout_s}s wall-clock deadline",
        }


def cmd_preflight() -> int:
    report = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_head": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "git_branch": subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "docker_available": subprocess.run(
            ["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode
        == 0,
    }
    (RESEARCH_DIR / "manifests" / "preflight_status.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0


def cmd_verify() -> int:
    return subprocess.run(
        ["uv", "run", "pytest", "research/tests/test_phase_b_gates.py", "-v"], cwd=ROOT
    ).returncode


def cmd_analyze() -> int:
    return subprocess.run(
        ["uv", "run", "python", "research/analysis/analyze_results.py"], cwd=ROOT
    ).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-VAPT Research Evaluation Harness")
    parser.add_argument("command", choices=["preflight", "verify", "analyze"])
    args = parser.parse_args()
    if args.command == "preflight":
        return cmd_preflight()
    if args.command == "verify":
        return cmd_verify()
    return cmd_analyze()


if __name__ == "__main__":
    sys.exit(main())
