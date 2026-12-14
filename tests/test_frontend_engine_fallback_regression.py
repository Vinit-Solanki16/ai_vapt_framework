"""Offline integration tests reproducing run-47a6ccf2 and verifying frontend-to-engine fallback."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace
from typing import Any

import httpx
import litellm
import pytest
from agents import ModelSettings
from agents.items import ModelResponse
from agents.models.interface import Model
from agents.usage import Usage
from fastapi.testclient import TestClient
from openai import RateLimitError
from openai.types.responses import ResponseOutputMessage, ResponseOutputText

from strix.config import load_settings
from strix.config.models import _GatewayModel, configure_sdk_model_defaults
from strix.core.runtime_credentials import clear_runtime_credentials
from strix.interface import api
from strix.llm import context_budget
from strix.llm.fallback_gateway import (
    AllProvidersExhaustedError,
    CredentialRecord,
    get_fallback_gateway,
)


@pytest.fixture(autouse=True)
def _clean_env_and_gw(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Any:
    env_keys = (
        "OPENROUTER_API_KEY",
        "GROQ_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "LLM_API_KEY",
        "LLM_API_BASE",
        "OPENAI_BASE_URL",
        "OPENROUTER_API_BASE",
        "STRIX_LLM_API_BASE",
        "STRIX_API_TYPE",
        "STRIX_LLM",
        "STRIX_LLM_PROVIDER",
        "STRIX_RESOURCE_EFFICIENT",
        "STRIX_LLM_MAX_CONCURRENT",
        "STRIX_MAX_CONCURRENT_LLM_CALLS",
    )
    saved_env = {var: os.environ.get(var) for var in env_keys}
    for var in env_keys:
        os.environ.pop(var, None)
    monkeypatch.setattr(api, "CLI_CONFIG_FILE", tmp_path / "cli-config.json")
    monkeypatch.setattr("strix.core.runtime_credentials._read_strix_cli_config", dict)
    clear_runtime_credentials()
    litellm.api_base = None
    get_fallback_gateway().reset_for_test()
    try:
        yield
    finally:
        for var, prev in saved_env.items():
            if prev is None:
                os.environ.pop(var, None)
            else:
                os.environ[var] = prev
        clear_runtime_credentials()
        litellm.api_base = None
        get_fallback_gateway().reset_for_test()


def test_stale_tunnel_api_base_cleared_on_provider_select_and_ignored_for_native_cloud(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """Stale LLM_API_BASE from an earlier cloud_hosted tunnel must not hijack OpenRouter/Gemini."""
    cli_cfg_file = tmp_path / "cli-config.json"
    cli_cfg_file.write_text(
        json.dumps(
            {
                "env": {
                    "STRIX_LLM_PROVIDER": "cloud_hosted",
                    "STRIX_LLM": "openai/kaggle-model",
                    "LLM_API_BASE": "https://dead-tunnel.trycloudflare.com/v1",
                    "OPENAI_BASE_URL": "https://dead-tunnel.trycloudflare.com/v1",
                    "STRIX_API_TYPE": "chat_completions",
                    "LLM_API_KEY": "none",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        api, "_read_full_strix_cli_config", lambda: json.loads(cli_cfg_file.read_text())
    )
    written: dict[str, Any] = {}

    def fake_write(data: dict[str, Any]) -> None:
        written.clear()
        written.update(data)
        cli_cfg_file.write_text(json.dumps(data), encoding="utf-8")

    monkeypatch.setattr(api, "_write_full_strix_cli_config", fake_write)
    monkeypatch.setenv("LLM_API_BASE", "https://dead-tunnel.trycloudflare.com/v1")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://dead-tunnel.trycloudflare.com/v1")

    client = TestClient(api.app)
    resp = client.post(
        "/settings/llm",
        json={
            "provider": "openrouter",
            "model": "openrouter/free",
            "api_key": "sk-or-v1-valid-test-key-1234567890",
            "reasoning_effort": "low",
        },
        headers={"Authorization": "Bearer test"},
    )
    # Depending on local auth middleware in test env, also exercise update directly when needed
    if resp.status_code in (401, 403):
        app_ovr = api.app.dependency_overrides
        app_ovr[api.require_admin] = lambda: {"role": "admin"}
        try:
            resp = client.post(
                "/settings/llm",
                json={
                    "provider": "openrouter",
                    "model": "openrouter/free",
                    "api_key": "sk-or-v1-valid-test-key-1234567890",
                    "reasoning_effort": "low",
                },
            )
        finally:
            app_ovr.pop(api.require_admin, None)

    assert resp.status_code == 200
    saved_env = written.get("env") or {}
    assert "LLM_API_BASE" not in saved_env
    assert "STRIX_API_TYPE" not in saved_env
    assert saved_env.get("STRIX_LLM_PROVIDER") == "openrouter"
    assert saved_env.get("STRIX_LLM") == "openrouter/openrouter/free"

    # Also confirm models.py + context_budget.py ignore a foreign tunnel URL even if injected via env
    monkeypatch.setenv("LLM_API_BASE", "https://dead-tunnel.trycloudflare.com/v1")
    monkeypatch.setenv("STRIX_LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("STRIX_LLM", "openrouter/openrouter/free")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-v1-valid-test-key-1234567890")
    litellm.api_base = "https://dead-tunnel.trycloudflare.com/v1"
    settings = load_settings()
    configure_sdk_model_defaults(settings)
    assert litellm.api_base is None

    probed_urls: list[str] = []
    monkeypatch.setattr(
        context_budget,
        "probe_endpoint_model_context",
        lambda base, *_a, **_kw: probed_urls.append(base) or 64_000,
    )
    context_budget.resolve_and_record_model_context(
        "openrouter/nvidia/nemotron-3.5-super-vl:free",
        settings=settings,
    )
    assert probed_urls == []


def test_concurrency_env_aliases_and_xlsx_credentials_loaded() -> None:
    import os

    os.environ["STRIX_LLM_MAX_CONCURRENT"] = "3"
    gw = get_fallback_gateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/free",
        load_xlsx=True,
        verify_metadata=False,
    )
    assert gw._max_concurrent == 3
    snap = gw.get_status_snapshot()
    # Read real spreadsheet presence if mounted on host without exposing any secret
    from pathlib import Path

    xlsx_default = Path("/mnt/d/Google_Drive/API/API_KEYS.xlsx")
    if xlsx_default.is_file():
        assert snap["credentials_loaded"] >= 25
        assert snap["credentials_by_provider"]["openrouter"] >= 11
        assert snap["credentials_by_provider"]["groq"] >= 11
        assert snap["credentials_by_provider"]["google"] >= 3
        assert snap["free_only_mode"] is True


@pytest.mark.asyncio
async def test_openrouter_quota_exhausted_skips_oversized_groq_and_continues_on_gemini(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reproduces 20k request on OpenRouter 429 + Groq 12k cap -> seamlessly finishes on Gemini."""
    gw = get_fallback_gateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/free",
        free_only_mode=True,
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=[
            CredentialRecord(
                cred_id="or:1",
                provider="openrouter",
                account_label="or1",
                _secret="sk-or-v1-unitfakeor1234567890abcdef1234567890",
                quota_scope_group="openrouter:acct1",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="grq:1",
                provider="groq",
                account_label="grq1",
                _secret="gsk_unitfakegroq1234567890abcdef1234",
                quota_scope_group="groq:acct1",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="gem:1",
                provider="google",
                account_label="gem1",
                _secret="AIzaSyUnitFakeGemini1234567890abcdef1234",
                quota_scope_group="google:acct1",
                source="explicit",
                status="HEALTHY",
            ),
        ],
    )

    attempted_models: list[str] = []

    class _FakeProvider:
        def _build_single_model(
            self,
            route_model: str,
            *,
            override_api_key: str | None = None,
            override_base_url: str | None = None,
        ) -> Model:
            class _Inner(Model):
                def __init__(self) -> None:
                    self.model = route_model

                async def close(self) -> None:
                    return None

                def get_retry_advice(self, _req: Any) -> Any:
                    return None

                async def stream_response(self, *_a: Any, **_kw: Any) -> Any:
                    raise NotImplementedError

                async def get_response(self, *_a: Any, **_kw: Any) -> ModelResponse:
                    attempted_models.append(route_model)
                    if route_model.startswith("openrouter/"):
                        raise RateLimitError(
                            "Rate limit exceeded: free-models-per-day",
                            response=httpx.Response(
                                429,
                                request=httpx.Request(
                                    "POST", "https://openrouter.ai/api/v1/chat/completions"
                                ),
                                headers={"X-RateLimit-Remaining": "0"},
                            ),
                            body=None,
                        )
                    msg = ResponseOutputMessage(
                        id="m1",
                        type="message",
                        role="assistant",
                        status="completed",
                        content=[
                            ResponseOutputText(
                                type="output_text", text="continued-on-gemini", annotations=[]
                            )
                        ],
                    )
                    return ModelResponse(output=[msg], usage=Usage(), response_id="resp-gem-1")

            return _Inner()

    gw_model = _GatewayModel(_FakeProvider(), "openrouter/openrouter/free")  # type: ignore[arg-type]
    # Force an ~18k token varied-word prompt (exceeds unverified Groq 12k cap, fits OpenRouter/Gemini)
    big_instructions = " ".join(f"tok{i}" for i in range(18_000))
    resp = await gw_model.get_response(
        big_instructions,
        [{"role": "user", "content": "scan"}],
        ModelSettings(),
        [],
        None,
        [],
        SimpleNamespace(is_disabled=lambda: True),
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    )
    assert resp.response_id == "resp-gem-1"
    # OpenRouter attempted & 429'd -> Groq skipped by admission -> Gemini executed automatically
    assert any(m.startswith("openrouter/") for m in attempted_models)
    assert not any(m.startswith("groq/") for m in attempted_models)
    assert any(m.startswith("gemini/") for m in attempted_models)
    assert "gemini-flash-latest" in attempted_models[-1]

    # When ALL remaining routes become exhausted, gateway raises AllProvidersExhaustedError cleanly
    gw.record_failure(
        provider="google",
        scope_group="google:acct1",
        cred_id="gem:1",
        model=attempted_models[-1],
        exc=RateLimitError(
            "429 Exceeded your current quota: daily limit reached",
            response=httpx.Response(
                429, request=httpx.Request("POST", "https://generativelanguage.googleapis.com")
            ),
            body=None,
        ),
    )
    with pytest.raises(AllProvidersExhaustedError):
        await gw_model.get_response(
            big_instructions,
            [{"role": "user", "content": "scan"}],
            ModelSettings(),
            [],
            None,
            [],
            SimpleNamespace(is_disabled=lambda: True),
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )


def test_api_execute_run_worker_reproduces_run_47a6ccf2_and_marks_paused_provider_limit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """Reproduce exact run-47a6ccf2 ret_code=1 + status=provider_blocked -> must stay paused, NOT FAILED."""
    monkeypatch.setattr(api, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(api, "_load_runs_from_disk", lambda: None)
    monkeypatch.setattr(api, "_save_run_to_disk", lambda _r: None)
    monkeypatch.setattr(api, "runs_base_dir", lambda: tmp_path / "strix_runs")
    monkeypatch.setattr(api, "_is_docker_available", lambda: True)
    monkeypatch.setattr(
        "strix.core.triage.exploit_assessor.run_gap1_triage",
        lambda *_a, **_kw: [
            {
                "id": "sqli-login",
                "name": "SQL Injection",
                "endpoint": "/rest/user/login",
                "composite_score": 0.98,
                "priority_rank": 1,
                "attempts": 0,
                "state": "PENDING",
            }
        ],
    )
    monkeypatch.setattr(
        api,
        "_read_strix_cli_config",
        lambda: {
            "STRIX_LLM_PROVIDER": "cloud_hosted",
            "LLM_API_BASE": "https://dead-tunnel.trycloudflare.com/v1",
            "STRIX_API_TYPE": "chat_completions",
            "STRIX_RESOURCE_EFFICIENT": "1",
            "STRIX_LLM_MAX_CONCURRENT": "2",
        },
    )

    run_id = "run-47a6ccf2-repro"
    engine_id = f"{run_id}-engine"
    run_base = tmp_path / "strix_runs"
    (run_base / run_id / "control").mkdir(parents=True, exist_ok=True)
    engine_dir = run_base / engine_id
    (engine_dir / ".state").mkdir(parents=True, exist_ok=True)
    (engine_dir / "strix.log").write_text(
        "2026-12-14 01:42:36.479 WARNING run-47a6ccf2-repro-engine - strix.core.runner: Scan paused\n",
        encoding="utf-8",
    )
    (engine_dir / "findings.sarif").write_text(
        json.dumps({"version": "2.1.0", "runs": [{"results": []}]}), encoding="utf-8"
    )
    (engine_dir / "run.json").write_text(
        json.dumps(
            {
                "run_id": engine_id,
                "status": "provider_blocked",
                "scan_ended_exit_reason": "rate_limited",
                "provider_error": "All compatible AI providers temporarily exhausted. Resume once quota resets.",
                "api_requests_summary": {"total_attempts": 6, "successful": 0, "failed": 6},
                "llm_usage": {"requests": 0, "input_tokens": 0, "output_tokens": 0},
                "candidates": [{"id": "sqli-login", "attempts": 0, "state": "NOT_TESTED"}],
            }
        ),
        encoding="utf-8",
    )

    captured_sub_env: dict[str, str] = {}

    class FakeProc:
        def __init__(self) -> None:
            self.returncode = 1
            self.pid = 99999
            self.stdout = self
            self.stderr = None
            self._lines = [
                f"Output strix_runs/{engine_id}\n",
                "ERROR strix.interface.main: Scan did not complete successfully (status: provider_blocked, exit_reason: rate_limited)\n",
            ]

        def readline(self) -> str:
            return self._lines.pop(0) if self._lines else ""

        def poll(self) -> int:
            return 1

        def wait(self, timeout: float | None = None) -> int:
            return 1

    def fake_popen(_cmd: list[str], *, env: dict[str, str], **_kw: Any) -> FakeProc:
        captured_sub_env.update(env)
        return FakeProc()

    monkeypatch.setattr(api.subprocess, "Popen", fake_popen)

    run_entry: dict[str, Any] = {
        "run_id": run_id,
        "status": "queued",
        "scenario": "web_assessment",
        "mode": "autonomous",
        "target_url": "http://127.0.0.1:3000",
        "provider": "openrouter",
        "model": "openrouter/free",
        "scan_mode": "quick",
        "max_turns": 50,
        "events": [],
        "decision_trace": [],
        "candidates": [
            {
                "id": "sqli-login",
                "name": "SQL Injection",
                "endpoint": "/rest/user/login",
                "attempts": 0,
                "state": "NOT_TESTED",
            }
        ],
        "pivot_events": [],
        "findings": [],
        "stats": {"attempts": 0, "pivots": 0, "findings": 0},
    }
    api._RUNS[run_id] = run_entry
    req = api.RunRequest(
        target_url="http://127.0.0.1:3000",
        mode="autonomous",
        scan_mode="quick",
        provider="openrouter",
        model="openrouter/free",
        max_turns=50,
    )

    try:
        api._execute_run_worker(run_id, req, "sk-or-v1-unitfakeor1234567890abcdef1234567890")
    finally:
        api._RUNS.pop(run_id, None)

    # 1. Stale cloud_hosted tunnel env vars MUST NOT leak into native openrouter subprocess
    assert "LLM_API_BASE" not in captured_sub_env
    assert "STRIX_API_TYPE" not in captured_sub_env
    assert captured_sub_env.get("STRIX_RESOURCE_EFFICIENT") == "1"
    assert captured_sub_env.get("STRIX_LLM_MAX_CONCURRENT") == "2"

    # 2. Parent status MUST be recoverable paused_provider_limit (NEVER permanently "failed")
    assert run_entry["status"] == "paused_provider_limit"
    assert any(ev.get("event") == "RUN_PAUSED_PROVIDER_LIMIT" for ev in run_entry["events"])
    assert not any(ev.get("event") == "RUN_FAILED" for ev in run_entry["events"])
    assert "All compatible AI providers temporarily exhausted" in str(
        run_entry.get("provider_error")
    )
    assert run_entry["candidates"][0]["attempts"] == 0
    assert len(run_entry["pivot_events"]) == 0


def test_temporary_429_burst_recovers_after_cooldown_and_preserves_gap_state(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """Short 429 burst recovers to HEALTHY once cooldown expires, and exhaustion leaves GAP state clean."""
    from strix.core.gap_run import GapRun
    from strix.llm.fallback_gateway import RequestEnvelope

    now = [1_700_000_000.0]
    monkeypatch.setattr("strix.llm.fallback_gateway.time.time", lambda: now[0])

    gw = get_fallback_gateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/free",
        free_only_mode=True,
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=[
            CredentialRecord(
                cred_id="or1",
                provider="openrouter",
                account_label="or1",
                _secret="sk-or-v1-unit0temp000000000000000000000000",
                quota_scope_group="or_acc_temp",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="gem1",
                provider="google",
                account_label="gem1",
                _secret="AIzaSyTestTemp000000000000000000000000000",
                quota_scope_group="gem_acc_temp",
                source="explicit",
                status="HEALTHY",
            ),
        ],
    )
    env = RequestEnvelope(
        estimated_input_tokens=10_000,
        reserved_output_tokens=2_000,
        estimated_total_tokens=12_000,
    )
    route1, res1 = gw.resolve_route_with_reservation(envelope=env, agent_id="root")
    assert route1 is not None and route1.provider == "openrouter"
    gw.release_reservation(res1)

    # Record a transient 2s 429 cooldown (Retry-After: 2)
    req = httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    resp = httpx.Response(429, headers={"Retry-After": "2"}, request=req)
    gw.record_failure(
        provider="openrouter",
        scope_group="or_acc_temp",
        cred_id="or1",
        model="openrouter/openrouter/free",
        exc=RateLimitError("Too Many Requests", response=resp, body=None),
    )

    # During cooldown, gateway switches cleanly to compatible Gemini route
    route2, res2 = gw.resolve_route_with_reservation(envelope=env, agent_id="root")
    assert route2 is not None and route2.provider == "google"
    gw.release_reservation(res2)

    # Once cooldown window elapses, OpenRouter bucket becomes available again cleanly
    now[0] += 65.0
    or_bucket = gw._buckets[("openrouter", "or_acc_temp")]
    assert gw._is_bucket_available_locked(or_bucket, now[0]) is True

    # Calling record_success clears consecutive failures/429 counters and cooldowns
    gw.record_success("openrouter", "or_acc_temp", "openrouter/openrouter/free")
    assert or_bucket.consecutive_failures == 0
    assert or_bucket.last_429_count == 0
    assert or_bucket.cooldown_until is None

    # Verify GAP-1/GAP-2 state remains clean under infrastructure provider exhaustion
    gap_run = GapRun("run-temp-exhaust", tmp_path)
    gap_run.attach_candidate(
        candidate_id="cand-1",
        title="SQL Injection",
        endpoint="/rest/user/login",
        category="sqli",
        score=0.92,
        rank=1,
    )
    assert len(gap_run.candidates) == 1
    assert gap_run.candidates["cand-1"].attempts == 0
    assert gap_run.probe_outcomes == []


def test_startup_heals_dead_tunnel_cli_config_and_isolates_runtime_model(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """Dead ephemeral tunnel defaults in cli-config.json heal on startup without breaking live hosts."""
    import socket

    from strix.core.runtime_credentials import get_runtime_model

    cli_cfg_file = tmp_path / "cli-config.json"
    cli_cfg_file.write_text(
        json.dumps(
            {
                "env": {
                    "STRIX_LLM_PROVIDER": "cloud_hosted",
                    "STRIX_LLM": "openai/kaggle-model",
                    "LLM_API_BASE": "https://dead-tunnel.trycloudflare.com/v1",
                    "OPENAI_BASE_URL": "https://dead-tunnel.trycloudflare.com/v1",
                    "STRIX_API_TYPE": "chat_completions",
                    "OPENROUTER_API_KEY": "sk-or-v1-unitfakeor1234567890abcdef1234567890",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "strix.core.runtime_credentials._read_strix_cli_config",
        lambda: json.loads(cli_cfg_file.read_text()).get("env", {}),
    )
    monkeypatch.setattr(
        api, "_read_full_strix_cli_config", lambda: json.loads(cli_cfg_file.read_text())
    )
    monkeypatch.setattr(
        api,
        "_write_full_strix_cli_config",
        lambda data: cli_cfg_file.write_text(json.dumps(data), encoding="utf-8"),
    )

    # 1. Cross-provider isolation: OpenRouter must not inherit cloud_hosted's openai/kaggle-model
    assert get_runtime_model("openrouter") is None
    assert get_runtime_model("cloud_hosted") == "openai/kaggle-model"

    # 2. If DNS resolves (live tunnel), startup keeps user's active cloud_hosted config intact
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *_a, **_kw: [(socket.AF_INET, 1, 6, "", ("1.2.3.4", 0))]
    )
    assert api._heal_stale_ephemeral_tunnel_config() is False

    # 3. If ephemeral tunnel DNS fails, startup heals back to openrouter/free with fallback ready
    def _fail_dns(*_a: Any, **_kw: Any) -> Any:
        raise OSError("Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", _fail_dns)
    assert api._heal_stale_ephemeral_tunnel_config() is True
    healed = json.loads(cli_cfg_file.read_text())["env"]
    assert healed["STRIX_LLM_PROVIDER"] == "openrouter"
    assert healed["STRIX_LLM"] == f"openrouter/{api.DEFAULT_OPENROUTER_MODEL}"
    assert "LLM_API_BASE" not in healed
    assert "STRIX_API_TYPE" not in healed


def test_deprecated_gemini_excluded_hydrogen_discovered_and_404_route_scoped_cache(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """Deprecated Gemini models are excluded, Hydrogen eligible when discovered, and 404 cached per route."""
    from strix.llm.fallback_gateway import ProviderFallbackGateway, RequestEnvelope

    cache_file = tmp_path / "model_availability.json"
    gw = ProviderFallbackGateway()
    gw._availability_cache_path = cache_file
    gw.configure(
        primary_provider="google",
        primary_model="gemini-flash-latest",
        free_only_mode=True,
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=[
            CredentialRecord(
                cred_id="gem:a",
                provider="google",
                account_label="gem_a",
                _secret="AIzaSyProjectA00000000000000000000000000",
                quota_scope_group="gem_proj_a",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="gem:b",
                provider="google",
                account_label="gem_b",
                _secret="AIzaSyProjectB00000000000000000000000000",
                quota_scope_group="gem_proj_b",
                source="explicit",
                status="HEALTHY",
            ),
        ],
    )
    gw._store_google_models(
        {
            "models": [
                {
                    "name": "models/gemini-2.5-flash",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 1_048_576,
                },
                {
                    "name": "models/gemini-2.5-flash-lite",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 1_048_576,
                },
                {
                    "name": "models/gemini-4-hydrogen",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 1_048_576,
                },
                {
                    "name": "models/gemini-3.5-flash-lite",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 1_048_576,
                },
                {
                    "name": "models/gemini-flash-latest",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 1_048_576,
                },
            ]
        }
    )
    discovered_ids = [m.raw_id for m in gw._default_models_for_provider("google")]
    assert "gemini-2.5-flash" not in discovered_ids
    assert "gemini-2.5-flash-lite" not in discovered_ids
    assert discovered_ids[0] == "gemini-flash-latest"
    assert "gemini-3.5-flash-lite" in discovered_ids
    assert "gemini-4-hydrogen" in discovered_ids

    # Project-specific 404 on gemini-3.5-flash-lite blocks ONLY project A without blacklisting project B or google
    import time as _time

    now_ts = _time.time()
    monkeypatch.setattr("strix.llm.fallback_gateway.time.time", lambda: now_ts)
    exc_proj_404 = RuntimeError('{"error":{"code":404,"message":"Model not found for project"}}')
    exc_proj_404.status_code = 404  # type: ignore[attr-defined]

    env = RequestEnvelope(
        estimated_input_tokens=15_000,
        reserved_output_tokens=2_000,
        estimated_total_tokens=17_000,
    )
    gw.record_failure(
        provider="google",
        scope_group="gem_proj_a",
        cred_id="gem:a",
        model="gemini/gemini-3.5-flash-lite",
        exc=exc_proj_404,
        envelope=env,
    )
    snap = gw.get_status_snapshot()
    assert snap["http_404_errors"] == 1
    assert snap["quota_exhaustion_events"] == 0
    assert cache_file.is_file()

    # Project A skips gemini-3.5-flash-lite while Project B still allows it (no global blacklist)
    gw2 = ProviderFallbackGateway()
    gw2._availability_cache_path = cache_file
    gw2.configure(
        primary_provider="google",
        primary_model="gemini-3.5-flash-lite",
        free_only_mode=True,
        load_xlsx=False,
        verify_metadata=False,
    )
    assert (
        gw2._is_model_available_locked(
            "google", "gemini/gemini-3.5-flash-lite", 0.0, scope_group="gem_proj_a"
        )
        is False
    )
    assert (
        gw2._is_model_available_locked(
            "google", "gemini/gemini-3.5-flash-lite", 0.0, scope_group="gem_proj_b"
        )
        is True
    )


def test_no_phantom_groq_switches_when_envelope_passed_to_record_failure() -> None:
    """OpenRouter 429 on a 40k request switches straight to Gemini with 0 phantom Groq switches."""
    from strix.llm.fallback_gateway import ProviderFallbackGateway, RequestEnvelope

    gw = ProviderFallbackGateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="nvidia/nemotron-3.5-super-vl:free",
        free_only_mode=True,
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=[
            CredentialRecord(
                cred_id="or1",
                provider="openrouter",
                account_label="or1",
                _secret="sk-or-v1-unitnopant00000000000000000000000",
                quota_scope_group="or_acc_np",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="g1",
                provider="groq",
                account_label="g1",
                _secret="gsk_unitnophantom00000000000000000000000",
                quota_scope_group="groq_acc_np",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="gem1",
                provider="google",
                account_label="gem1",
                _secret="AIzaSyUnitNoPhant0000000000000000000000",
                quota_scope_group="gem_acc_np",
                source="explicit",
                status="HEALTHY",
            ),
        ],
    )
    big_env = RequestEnvelope(
        estimated_input_tokens=40_000,
        reserved_output_tokens=2_000,
        estimated_total_tokens=42_000,
    )
    req = httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    resp = httpx.Response(429, request=req)
    gw.record_failure(
        provider="openrouter",
        scope_group="or_acc_np",
        cred_id="or1",
        model="openrouter/nvidia/nemotron-3.5-super-vl:free",
        exc=RateLimitError("Rate limit exceeded: free-models-per-day", response=resp, body=None),
        envelope=big_env,
    )
    route, res_id = gw.resolve_route_with_reservation(envelope=big_env, agent_id="root")
    assert route is not None and route.provider == "google"
    gw.release_reservation(res_id)

    switches = gw.get_switches()
    assert len(switches) == 1
    assert switches[0]["from_provider"] == "openrouter"
    assert switches[0]["to_provider"] == "google"
    assert switches[0]["switch_type"] == "provider_fallback"
    assert not any(s["to_provider"] == "groq" for s in switches)
    snap = gw.get_status_snapshot()
    assert snap["provider_fallback_count"] == 1
    assert snap["model_fallback_count"] == 0
    assert snap["quota_exhaustion_events"] == 1


def test_execution_limit_autofinalize_vs_unfinished_gaps_and_resume_preserves_provider(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    """Verify auto-finalization only when work is complete, honest paused state with open gaps, and active provider preservation on resume."""
    from strix.core.hooks import ReportUsageHooks

    # 1. Verify turn-budget finalization reserve sets _turn_reserve_active cleanly inside max_turns
    hooks = ReportUsageHooks(model="gemini/gemini-flash-latest", max_turns=50, interactive=False)
    items: list[Any] = []
    ctx = SimpleNamespace(
        context={"parent_id": None, "_turn_limit": 50},
        usage=SimpleNamespace(requests=46),  # turns_used=47, remaining=3 <= reserve(4)
    )
    hooks._maybe_warn_turns(ctx, items)  # type: ignore[arg-type]
    assert ctx.context.get("_turn_reserve_active") is True
    assert any("Finalization reserve reached" in str(m.get("content", "")) for m in items)

    # 2. Verify deduplication & honest verified vs harvested counts + auto-finalization vs pause
    monkeypatch.setattr(api, "runs_base_dir", lambda: tmp_path)
    monkeypatch.setattr(api, "_save_run_to_disk", lambda *_a, **_kw: None)

    def _run_turn_limit_scenario(run_id: str, with_open_gaps: bool) -> dict[str, Any]:
        u_dir = tmp_path / f"{run_id}-engine"
        (u_dir / ".state").mkdir(parents=True, exist_ok=True)
        (u_dir / "vulnerabilities.json").write_text(
            json.dumps(
                [
                    {
                        "id": "vuln-0001",
                        "title": "SQL Injection (/rest/user/login)",
                        "severity": "high",
                        "location": "/rest/user/login",
                        "verification_state": "verified",
                        "reproducible_request": "GET /rest/user/login?id=1'",
                        "reproducible_response": "SQLITE_ERROR: near ''''",
                        "validation_method": "Confirmed boolean SQLi",
                    },
                    {
                        "id": "vuln-0002",
                        "title": "Missing Anti-CSRF Token",
                        "severity": "medium",
                        "location": "/login",
                        "verification_state": "candidate",
                    },
                ]
            ),
            encoding="utf-8",
        )
        # Same vuln-0001 ID with different target string must NOT duplicate findings!
        (u_dir / "findings.sarif").write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "results": [
                                {
                                    "ruleId": "vuln-0001",
                                    "message": {"text": "SQL Injection (/rest/user/login)"},
                                    "properties": {
                                        "strix": {
                                            "target": "http://127.0.0.1:3000/user/login",
                                            "severity": "HIGH",
                                        }
                                    },
                                }
                            ]
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (u_dir / "coverage.json").write_text(
            json.dumps(
                {
                    "entries": [
                        {
                            "surface": "/rest/user/login",
                            "risk_area": "sqli",
                            "outcome": "needs_follow_up" if with_open_gaps else "reported",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        (u_dir / ".state" / "agents.json").write_text(
            json.dumps(
                {
                    "statuses": {"root1": "running", "sub1": "completed"},
                    "parent_of": {"root1": None, "sub1": "root1"},
                }
            ),
            encoding="utf-8",
        )
        (u_dir / "run.json").write_text(
            json.dumps(
                {
                    "run_id": f"{run_id}-engine",
                    "status": "paused_execution_limit",
                    "scan_ended_exit_reason": "turn_limit_reached",
                    "active_provider": "gemini",
                    "active_model": "gemini-flash-latest",
                    "api_requests_summary": {
                        "total_attempts": 12,
                        "successful": 11,
                        "failed": 1,
                        "retried": 0,
                    },
                }
            ),
            encoding="utf-8",
        )
        (u_dir / "strix.log").write_text(
            "Calling LLM\nStarting turn 50\nInvoking tool exec_command completed.\n",
            encoding="utf-8",
        )

        class _FakeProc:
            returncode = 0

            def poll(self) -> int:
                return 0

            def wait(self, timeout: float | None = None) -> int:
                return 0

            def terminate(self) -> None:
                return None

            def kill(self) -> None:
                return None

            stderr = iter([])
            stdout = iter(
                ["Calling LLM\nStarting turn 50\nInvoking tool exec_command completed.\n"]
            )

        def _fake_popen(*_a: Any, **_kw: Any) -> _FakeProc:
            # Populate engine gap_state.json for whatever candidates triage produced
            eng_cands = {
                str(c.get("id")): {
                    "id": str(c.get("id")),
                    "status": "investigated",
                    "investigation_outcome": "positive",
                    "attempts": 1,
                }
                for c in run_entry.get("candidates", [])
                if c.get("id")
            }
            eng_probes = [
                {"candidate_id": cid, "outcome": "positive", "preparatory": False}
                for cid in eng_cands
            ]
            (u_dir / ".state" / "gap_state.json").write_text(
                json.dumps({"candidates": eng_cands, "probe_outcomes": eng_probes}),
                encoding="utf-8",
            )
            return _FakeProc()

        monkeypatch.setattr(api.subprocess, "Popen", _fake_popen)
        monkeypatch.setattr(api, "_is_docker_available", lambda: True)
        monkeypatch.setattr(
            api,
            "productive_tool_count",
            lambda *_a, **_kw: 1,
        )
        run_entry: dict[str, Any] = {
            "run_id": run_id,
            "status": "queued",
            "scenario": "web_assessment",
            "mode": "autonomous",
            "target_url": "http://127.0.0.1:3000",
            "provider": "openrouter",
            "model": "nvidia/nemotron-3.5-super-vl:free",
            "scan_mode": "quick",
            "max_turns": 50,
            "events": [],
            "decision_trace": [],
            "candidates": [
                {
                    "id": "sqli-1",
                    "name": "SQLi",
                    "endpoint": "/rest/user/login",
                    "attempts": 1,
                    "state": "VALIDATED",
                    "status": "VALIDATED",
                }
            ],
            "pivot_events": [],
            "findings": [],
            "stats": {"attempts": 0, "pivots": 0, "findings": 0},
        }
        api._RUNS[run_id] = run_entry
        req = api.RunRequest(
            target_url="http://127.0.0.1:3000",
            mode="autonomous",
            scan_mode="quick",
            provider="openrouter",
            model="nvidia/nemotron-3.5-super-vl:free",
            max_turns=50,
        )
        api._execute_run_worker(run_id, req, "sk-or-v1-unitfakeor1234567890abcdef1234567890")
        return run_entry

    # Case A: Open coverage gaps remain -> stays paused_execution_limit with reconciled counts (no false complete)
    paused_entry = _run_turn_limit_scenario("run-open-gaps", with_open_gaps=True)
    assert paused_entry["status"] == "paused_execution_limit"
    assert len(paused_entry["findings"]) == 2
    assert sum(paused_entry["verification_states"].values()) == len(paused_entry["findings"])
    assert "2 finding(s) (1 verified)" in str(paused_entry.get("error"))
    assert "1 open coverage gap(s) remaining" in str(paused_entry.get("error"))
    assert not (tmp_path / "run-open-gaps" / "penetration_test_report.md").is_file()

    # Verify POST /runs/{id}/resume preserves healthy active fallback provider (gemini-flash-latest -> google) and extends max_turns
    captured_resume: dict[str, Any] = {}
    client = TestClient(api.app)
    app_ovr = api.app.dependency_overrides
    app_ovr[api.require_operator] = lambda: {"role": "operator"}
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                api,
                "_execute_run_worker",
                lambda rid, rreq, rkey: captured_resume.update(
                    {
                        "provider": rreq.provider,
                        "model": rreq.model,
                        "max_turns": rreq.max_turns,
                    }
                ),
            )
            res_resume = client.post(
                "/runs/run-open-gaps/resume",
                json={
                    "provider": "openrouter",
                    "model": "nvidia/nemotron-3.5-super-vl:free",
                    "additional_turns": 25,
                },
            )
    finally:
        app_ovr.pop(api.require_operator, None)
        api._RUNS.pop("run-open-gaps", None)

    assert res_resume.status_code == 200
    assert captured_resume["provider"] == "google"
    assert captured_resume["model"] == "gemini-flash-latest"
    assert captured_resume["max_turns"] == 75

    # Case B: Zero open gaps, zero unresolved candidates, zero unfinished subagents -> auto-generates report deterministically
    done_entry = _run_turn_limit_scenario("run-all-done", with_open_gaps=False)
    try:
        assert done_entry["status"] == "completed"
        assert done_entry["report_status"] == "completed_report_persisted"
        assert (tmp_path / "run-all-done" / "penetration_test_report.md").is_file()
        assert len(done_entry["findings"]) == 2
        assert sum(done_entry["verification_states"].values()) == 2
    finally:
        api._RUNS.pop("run-all-done", None)
