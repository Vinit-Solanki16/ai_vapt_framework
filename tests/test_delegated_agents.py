"""Offline unit tests for optional Antigravity (Hydrogen) and Codex delegated-agent adapters."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from strix.llm import delegated_agents


@pytest.mark.asyncio
async def test_unavailable_binaries_degrade_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(delegated_agents.shutil, "which", lambda _name: None)
    statuses = await delegated_agents.list_delegated_runtimes()

    assert statuses["antigravity"].available is False
    assert statuses["antigravity"].authenticated is False
    assert statuses["codex"].available is False
    assert statuses["codex"].authenticated is False

    res = await delegated_agents.get_delegated_runtime("antigravity").run_task(
        delegated_agents.DelegatedTaskRequest(task_id="t1", instruction="Review findings")
    )
    assert res.status == "unavailable"
    assert res.is_verified_evidence is False


def test_unsafe_tmp_binary_rejected(tmp_path: Path) -> None:
    fake_bin = tmp_path / "agy"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    # Files under /tmp must be rejected by trusted binary verification
    assert delegated_agents._resolve_trusted_binary("agy", str(fake_bin)) is None


@pytest.mark.asyncio
async def test_antigravity_adapter_lifecycle_reasoning_and_sanitization(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    bin_path = "/usr/local/bin/agy"
    monkeypatch.setattr(
        delegated_agents,
        "_resolve_trusted_binary",
        lambda name, explicit=None: bin_path if name == "agy" else None,
    )
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-v1-should-never-leak-1234567890123456")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-never-leak-12345678901234567890")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")  # noqa: S108 - synthetic env test string

    captured_calls: list[dict[str, Any]] = []

    async def fake_run(
        args: list[str],
        *,
        cwd: Path,
        stdin_text: str | None = None,
        timeout_seconds: float = 90.0,
    ) -> tuple[int, str, str]:
        cleaned_env = delegated_agents._clean_subprocess_env()
        assert "OPENROUTER_API_KEY" not in cleaned_env
        assert "OPENAI_API_KEY" not in cleaned_env
        assert "LD_PRELOAD" not in cleaned_env

        captured_calls.append({"args": args, "cwd": cwd, "staged": [p.name for p in cwd.iterdir()]})
        if args[1:3] == ["login", "--status"]:
            return 0, "Signed in as user@example.com (Google OAuth).", ""
        # Verify sanitized artifact redacted embedded key before staging
        artifact_txt = (cwd / "summary.md").read_text(encoding="utf-8")
        assert "sk-or-v1-" not in artifact_txt
        assert "[REDACTED]" in artifact_txt
        return (
            0,
            json.dumps(
                {
                    "result": {
                        "summary": "Report sections align with artifacts.",
                        "observations": ["2 confirmed findings match PoC logs"],
                        "inconsistencies": [],
                        "recommendations": ["Clarify CWE-89 rationale"],
                    }
                }
            ),
            "",
        )

    monkeypatch.setattr(delegated_agents, "_run_subprocess", fake_run)

    adapter = delegated_agents.AntigravityDelegatedAdapter()
    status = await adapter.get_status()
    assert status.available is True
    assert status.authenticated is True
    assert status.auth_mode == "google_oauth_subscription"
    assert status.models[0].id == "gemini-4-hydrogen"

    # Routine task asking for 'high' should stay bounded to 'medium' per Hydrogen policy
    res = await adapter.run_task(
        delegated_agents.DelegatedTaskRequest(
            task_id="rev-1",
            instruction="Check consistency for OpenRouter token sk-or-v1-abc12345678901234567890",
            artifacts={"summary.md": "Found key sk-or-v1-abc12345678901234567890"},
            reasoning_effort="high",
            complex_task=False,
        )
    )
    assert res.status == "completed"
    assert res.model == "gemini-4-hydrogen"
    assert res.reasoning_effort == "medium"
    assert res.auth_mode == "google_oauth_subscription"
    assert res.is_verified_evidence is False
    assert res.structured_output is not None
    assert res.structured_output["summary"] == "Report sections align with artifacts."
    run_args = captured_calls[-1]["args"]
    assert "--effort" in run_args and run_args[run_args.index("--effort") + 1] == "medium"
    assert "--sandbox" in run_args
    assert "--mode" in run_args and run_args[run_args.index("--mode") + 1] == "plan"


@pytest.mark.asyncio
async def test_codex_adapter_model_discovery_subscription_auth_and_limits(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    bin_path = "/usr/local/bin/codex"
    monkeypatch.setattr(
        delegated_agents,
        "_resolve_trusted_binary",
        lambda name, explicit=None: bin_path if name == "codex" else None,
    )

    cache_path = tmp_path / "models_cache.json"
    cache_path.write_text(
        json.dumps(
            {
                "models": [
                    {
                        "slug": "hidden-model",
                        "visibility": "hidden",
                        "default_reasoning_level": "medium",
                        "supported_reasoning_levels": [{"effort": "low"}],
                    },
                    {
                        "slug": "gpt-6.3-astra",
                        "display_name": "gpt-6.3-astra",
                        "visibility": "list",
                        "default_reasoning_level": "medium",
                        "supported_reasoning_levels": [{"effort": "low"}, {"effort": "high"}],
                        "context_window": 272000,
                    },
                    {
                        "slug": "gpt-5.6-luna",
                        "display_name": "gpt-5.6-luna",
                        "visibility": "list",
                        "default_reasoning_level": "low",
                        "supported_reasoning_levels": [{"effort": "low"}, {"effort": "medium"}],
                        "context_window": 200000,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    async def fake_run(
        args: list[str],
        *,
        cwd: Path,
        stdin_text: str | None = None,
        timeout_seconds: float = 90.0,
    ) -> tuple[int, str, str]:
        if args[1:3] == ["login", "status"]:
            return 0, "Logged in using ChatGPT", ""
        assert "--sandbox" in args and "read-only" in args
        assert "--ephemeral" in args
        assert "-m" in args and args[args.index("-m") + 1] == "gpt-5.6-luna"
        jsonl = "\n".join(
            [
                json.dumps({"type": "thread.started"}),
                json.dumps(
                    {
                        "type": "item.completed",
                        "item": {
                            "type": "agent_message",
                            "text": json.dumps(
                                {
                                    "summary": "Diagnostics OK",
                                    "observations": ["No regression"],
                                    "inconsistencies": [],
                                    "recommendations": ["Proceed"],
                                }
                            ),
                        },
                    }
                ),
            ]
        )
        return 0, jsonl, ""

    monkeypatch.setattr(delegated_agents, "_run_subprocess", fake_run)

    adapter = delegated_agents.CodexDelegatedAdapter(models_cache_path=cache_path)
    status = await adapter.get_status()
    assert status.authenticated is True
    assert status.auth_mode == "chatgpt_subscription"
    assert [m.id for m in status.models] == ["gpt-6.3-astra", "gpt-5.6-luna"]

    # Reject unsafe artifact traversal filename
    bad = await adapter.run_task(
        delegated_agents.DelegatedTaskRequest(
            task_id="c-bad",
            instruction="check",
            artifacts={"../../etc/passwd": "nope"},
        )
    )
    assert bad.status == "error"

    res = await adapter.run_task(
        delegated_agents.DelegatedTaskRequest(
            task_id="c-1",
            instruction="Summarize diagnostics",
            complex_task=False,
        )
    )
    assert res.status == "completed"
    assert res.model == "gpt-5.6-luna"
    assert res.reasoning_effort == "low"
    assert res.auth_mode == "chatgpt_subscription"
    assert res.is_verified_evidence is False
    assert res.structured_output is not None
    assert res.structured_output["summary"] == "Diagnostics OK"


@pytest.mark.asyncio
async def test_codex_rejects_metered_non_subscription_and_handles_timeout_cancel_quota(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        delegated_agents,
        "_resolve_trusted_binary",
        lambda name, explicit=None: f"/usr/bin/{name}",
    )

    # 1. API-key auth instead of ChatGPT subscription must not be treated as subscription-authenticated
    async def api_key_status(*_args: Any, **_kwargs: Any) -> tuple[int, str, str]:
        return 0, "Logged in using API key", ""

    monkeypatch.setattr(delegated_agents, "_run_subprocess", api_key_status)
    codex = delegated_agents.CodexDelegatedAdapter(models_cache_path=tmp_path / "missing.json")
    res_unauth = await codex.run_task(
        delegated_agents.DelegatedTaskRequest(task_id="t-api", instruction="review")
    )
    assert res_unauth.status == "unauthenticated"

    # 2. Timeout handling
    async def timeout_run(args: list[str], **_kwargs: Any) -> tuple[int, str, str]:
        if args[1:3] == ["login", "status"]:
            return 0, "Logged in using ChatGPT", ""
        raise TimeoutError("timed out")

    monkeypatch.setattr(delegated_agents, "_run_subprocess", timeout_run)
    res_to = await codex.run_task(
        delegated_agents.DelegatedTaskRequest(
            task_id="t-to", instruction="review", timeout_seconds=5.0
        )
    )
    assert res_to.status == "timeout"

    # 3. Quota exhaustion handling
    async def quota_run(args: list[str], **_kwargs: Any) -> tuple[int, str, str]:
        if args[1:3] == ["login", "status"]:
            return 0, "Logged in using ChatGPT", ""
        return 1, "", "429 usage limit reached for subscription tier"

    monkeypatch.setattr(delegated_agents, "_run_subprocess", quota_run)
    res_quota = await codex.run_task(
        delegated_agents.DelegatedTaskRequest(task_id="t-q", instruction="review")
    )
    assert res_quota.status == "quota_exhausted"

    # 4. Cancellation handling
    async def cancel_run(args: list[str], **_kwargs: Any) -> tuple[int, str, str]:
        if args[1:3] == ["login", "status"]:
            return 0, "Logged in using ChatGPT", ""
        raise asyncio.CancelledError

    monkeypatch.setattr(delegated_agents, "_run_subprocess", cancel_run)
    res_cancel = await codex.run_task(
        delegated_agents.DelegatedTaskRequest(task_id="t-c", instruction="review")
    )
    assert res_cancel.status == "cancelled"
