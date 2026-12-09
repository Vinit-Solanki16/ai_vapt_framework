#!/usr/bin/env python3
"""
AI-VAPT 2.0 Clean Release Packager & Programmatic Release Archive Auditor.

Builds a clean release ZIP excluding runtime state, credentials, caches, and
AI Studio artifacts, then re-opens the built ZIP and verifies:
  1. All required source, Docker, DevContainer, lockfile, and launcher files are present.
  2. Zero forbidden runtime state, credential, cache, or AI Studio entries exist.
  3. Deployment safeguards (Yarn GPG fix, DinD v2, default auth, Juice Shop port 3001) are intact.
"""

from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = Path("/tmp/ai-vapt-2.0-release.zip")

EXCLUDED_DIRS = {
    ".git",
    ".ai_vapt_state",
    ".aistudio",
    ".playwright-cli",
    ".run",
    ".venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "logs",
    "strix_runs",
    "strix_runs_main",
    "agent_runs",
    "Reports",
    "screenshots",
    "headless_qa_results",
    "__pycache__",
    ".benchmarks",
    "references",
}

EXCLUDED_EXACT_FILES = {
    ".env",
    ".env.local",
    ".env.development.local",
    ".env.test.local",
    ".env.production.local",
    ".ai_vapt.pid",
    ".ai-vapt.pid",
    "ai_vapt_server.log",
    ".DS_Store",
    "metadata.json",
}

EXCLUDED_SUFFIXES = (
    ".pyc",
    ".pyo",
    ".log",
    ".pid",
    ".sqlite",
    ".db",
    ".enc.json",
    ".token",
)

REQUIRED_FILES = [
    ".devcontainer/Dockerfile",
    ".devcontainer/Dockerfile.codespaces",
    ".devcontainer/devcontainer.json",
    "Dockerfile",
    "Dockerfile.console",
    "Dockerfile.gateway",
    "containers/Dockerfile",
    "containers/Dockerfile.sandbox",
    "containers/docker-entrypoint.sh",
    "docker-compose.yml",
    "docker-compose.dind.yml",
    "package.json",
    "package-lock.json",
    "pyproject.toml",
    "uv.lock",
    "setup.sh",
    "ai-vapt.sh",
    "start.sh",
    "stop.sh",
    "juice-shop.sh",
    ".env.example",
    "server.ts",
    "server/engines/advisoryDatabase.ts",
    "server/engines/externalToolRunner.ts",
    "server/engines/correlationEngine.ts",
    "strix/interface/api.py",
    "strix/interface/auth.py",
    "strix/interface/schemas.py",
    "strix/core/safety/scope_validator.py",
]

FORBIDDEN_PREFIXES = (
    ".ai_vapt_state/",
    ".aistudio/",
    ".playwright-cli/",
    "node_modules/",
    ".venv/",
    "dist/",
    "logs/",
    "strix_runs/",
    ".git/",
    ".run/",
)


def should_exclude(rel_path: Path) -> bool:
    parts = rel_path.parts
    for part in parts[:-1]:
        if part in EXCLUDED_DIRS:
            return True
    name = rel_path.name
    if name in EXCLUDED_DIRS or name in EXCLUDED_EXACT_FILES:
        return True
    if any(name.endswith(sfx) for sfx in EXCLUDED_SUFFIXES):
        return True
    return False


def build_release_zip(output_path: Path) -> int:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    count = 0
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(ROOT):
            rel_dir = Path(dirpath).relative_to(ROOT)
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
            for filename in sorted(filenames):
                rel_file = rel_dir / filename if str(rel_dir) != "." else Path(filename)
                if should_exclude(rel_file):
                    continue
                abs_file = ROOT / rel_file
                if abs_file.is_symlink():
                    continue
                zf.write(abs_file, arcname=rel_file.as_posix())
                count += 1
    return count


def audit_release_zip(zip_path: Path) -> tuple[bool, list[str], dict[str, object]]:
    errors: list[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        name_set = set(names)

        # 1. Required files check
        missing = [req for req in REQUIRED_FILES if req not in name_set]
        if missing:
            errors.append(f"Missing required files: {missing}")

        # 2. Forbidden entries check
        forbidden_hits: list[str] = []
        for entry in names:
            if entry.startswith(FORBIDDEN_PREFIXES):
                forbidden_hits.append(entry)
                continue
            base = os.path.basename(entry)
            if base in EXCLUDED_EXACT_FILES or any(base.endswith(sfx) for sfx in EXCLUDED_SUFFIXES):
                forbidden_hits.append(entry)
                continue
            if "/__pycache__/" in entry or entry.startswith("__pycache__/"):
                forbidden_hits.append(entry)
        if forbidden_hits:
            errors.append(f"Forbidden runtime/state/artifact entries found ({len(forbidden_hits)}): {forbidden_hits[:10]}")

        # 3. Deployment safeguard checks inside archive contents
        for dc_name in (".devcontainer/Dockerfile", ".devcontainer/Dockerfile.codespaces"):
            if dc_name in name_set:
                dc_docker = zf.read(dc_name).decode("utf-8", errors="replace")
                if "yarn*.list" not in dc_docker:
                    errors.append(f"{dc_name} is missing Yarn GPG cleanup fix.")
                if "binutils" not in dc_docker:
                    errors.append(f"{dc_name} is missing binutils package for integrated ELF inspection.")
        if "setup.sh" in name_set:
            setup_sh = zf.read("setup.sh").decode("utf-8", errors="replace")
            if "yarn*.list" not in setup_sh:
                errors.append("setup.sh is missing Yarn GPG cleanup fix.")
        if ".devcontainer/devcontainer.json" in name_set:
            dc_json = json.loads(zf.read(".devcontainer/devcontainer.json").decode("utf-8"))
            features = dc_json.get("features", {})
            if "ghcr.io/devcontainers/features/docker-in-docker:2" not in features:
                errors.append(".devcontainer/devcontainer.json is missing docker-in-docker:2 feature.")
        if "docker-compose.yml" in name_set:
            compose = zf.read("docker-compose.yml").decode("utf-8", errors="replace")
            if 'AI_VAPT_REQUIRE_AUTH: "${AI_VAPT_REQUIRE_AUTH:-0}"' not in compose:
                errors.append("docker-compose.yml does not default AI_VAPT_REQUIRE_AUTH to 0 (trusted local mode).")
            if '"${AI_VAPT_HOST:-127.0.0.1}:${PORT:-3000}:3000"' not in compose:
                errors.append("docker-compose.yml does not default host port publish to 127.0.0.1.")
        if ".env.example" in name_set:
            env_ex = zf.read(".env.example").decode("utf-8", errors="replace")
            if "AI_VAPT_REQUIRE_AUTH=0" not in env_ex:
                errors.append(".env.example does not default AI_VAPT_REQUIRE_AUTH=0.")
            if "AI_VAPT_HOST=127.0.0.1" not in env_ex:
                errors.append(".env.example does not default AI_VAPT_HOST=127.0.0.1.")
        if "juice-shop.sh" in name_set:
            js_sh = zf.read("juice-shop.sh").decode("utf-8", errors="replace")
            if "3001" not in js_sh:
                errors.append("juice-shop.sh does not reference non-conflicting port 3001.")

        stats = {
            "zip_path": str(zip_path),
            "zip_size_bytes": zip_path.stat().st_size,
            "file_count": len(names),
            "required_verified": len(REQUIRED_FILES) - len(missing),
            "required_total": len(REQUIRED_FILES),
            "forbidden_hits": len(forbidden_hits),
            "uv_lock_present": "uv.lock" in name_set,
            "package_lock_present": "package-lock.json" in name_set,
        }

    return len(errors) == 0, errors, stats


def main() -> int:
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUTPUT
    file_count = build_release_zip(output)
    ok, errors, stats = audit_release_zip(output)
    print(json.dumps({"ok": ok, "packaged_files": file_count, "stats": stats, "errors": errors}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
