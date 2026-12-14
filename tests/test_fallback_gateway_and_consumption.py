"""Comprehensive mocked tests for centralized AI fallback, quota scoping, and API consumption fixes."""

from __future__ import annotations

import json
import zipfile
from typing import Any
from xml.sax.saxutils import escape

import httpx
import pytest
from agents import ModelSettings
from agents.items import ModelResponse
from agents.models.interface import Model, ModelTracing
from agents.usage import Usage
from openai import BadRequestError, RateLimitError
from openai.types.responses import ResponseCompletedEvent, ResponseOutputMessage, ResponseOutputText

from strix.agents import factory
from strix.config.models import _completed_stream_event, _GatewayModel
from strix.core import execution
from strix.core.inputs import child_initial_input
from strix.core.runtime_credentials import clear_runtime_credentials
from strix.llm import request_log
from strix.llm.fallback_gateway import (
    AllProvidersExhaustedError,
    CredentialRecord,
    ProviderFallbackGateway,
    classify_llm_error,
    get_fallback_gateway,
    is_model_allowed_free_only,
    load_credentials_from_xlsx,
)
from strix.report.state import ReportState, record_llm_request, set_global_report_state


def _req() -> httpx.Request:
    return httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")


def _rate_limit_daily() -> RateLimitError:
    body = {
        "error": {
            "message": "Rate limit exceeded: free-models-per-day.",
            "code": 429,
            "metadata": {
                "headers": {
                    "X-RateLimit-Limit": "50",
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": "1999999999000",
                },
                "limit_source": "openrouter_free_tier_daily",
            },
        }
    }
    return RateLimitError(
        json.dumps(body),
        response=httpx.Response(429, request=_req(), headers={"X-RateLimit-Reset": "1999999999000"}),
        body=body,
    )


def _rate_limit_burst(retry_after: str = "120") -> RateLimitError:
    return RateLimitError(
        "Too many requests: rate limit reached",
        response=httpx.Response(429, request=_req(), headers={"Retry-After": retry_after}),
        body=None,
    )


def _org_restricted_400() -> BadRequestError:
    return BadRequestError(
        '{"error":{"message":"Organization has been restricted.","code":"organization_restricted"}}',
        response=httpx.Response(400, request=_req()),
        body=None,
    )


def _sample_creds() -> list[CredentialRecord]:
    return [
        CredentialRecord(
            cred_id="or:1",
            provider="openrouter",
            account_label="acct1",
            _secret="sk-or-v1-secret-openrouter-12345",
            quota_scope_group="openrouter:user_1",
            source="explicit",
            status="HEALTHY",
        ),
        CredentialRecord(
            cred_id="or:2",
            provider="openrouter",
            account_label="acct2",
            _secret="sk-or-v1-secret-openrouter-99999",
            quota_scope_group="openrouter:user_1",  # Same account scope!
            source="xlsx",
            status="HEALTHY",
        ),
        CredentialRecord(
            cred_id="groq:restricted",
            provider="groq",
            account_label="acct_bad",
            _secret="gsk_restricted_org_key_1234567890",
            quota_scope_group="groq:acct_bad",
            source="xlsx",
            status="ORG_RESTRICTED",
        ),
        CredentialRecord(
            cred_id="groq:1",
            provider="groq",
            account_label="acct_ok",
            _secret="gsk_valid_secret_key_123456789012",
            quota_scope_group="groq:acct_ok",
            source="xlsx",
            status="HEALTHY",
        ),
        CredentialRecord(
            cred_id="google:1",
            provider="google",
            account_label="acct_gem",
            _secret="AIzaSySecretGeminiKey1234567890",
            quota_scope_group="google:acct_gem",
            source="xlsx",
            status="HEALTHY",
        ),
    ]


@pytest.fixture(autouse=True)
def _reset_gw(monkeypatch: pytest.MonkeyPatch) -> Any:
    for env_var in (
        "OPENROUTER_API_KEY",
        "GROQ_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    ):
        monkeypatch.delenv(env_var, raising=False)
    monkeypatch.setattr("strix.core.runtime_credentials._read_strix_cli_config", dict)
    clear_runtime_credentials()
    gw = get_fallback_gateway()
    gw.reset_for_test()
    yield
    clear_runtime_credentials()
    gw.reset_for_test()


def test_free_only_policy_blocks_paid_models() -> None:
    assert is_model_allowed_free_only("openrouter", "openrouter/nvidia/nemotron-3.5-super-vl:free")[0]
    assert is_model_allowed_free_only("groq", "groq/openai/gpt-oss-120b")[0]
    assert is_model_allowed_free_only("google", "gemini/gemini-2.5-flash")[0]

    assert not is_model_allowed_free_only("openai", "openai/gpt-4o")[0]
    assert not is_model_allowed_free_only("anthropic", "anthropic/claude-3-5-sonnet-20241022")[0]
    assert not is_model_allowed_free_only("google", "gemini/gemini-2.5-pro")[0]
    assert not is_model_allowed_free_only("openrouter", "openrouter/openai/gpt-4o")[0]


def test_error_classification_rules() -> None:
    c_daily = classify_llm_error(_rate_limit_daily())
    assert c_daily.category == "daily_quota_exhausted"
    assert c_daily.retryable_same_model is False
    assert c_daily.triggers_fallback is True

    c_burst = classify_llm_error(_rate_limit_burst("45"))
    assert c_burst.category == "rate_limit_burst"
    assert c_burst.retry_after_s == 45.0
    assert c_burst.triggers_fallback is True

    c_org = classify_llm_error(_org_restricted_400())
    assert c_org.category == "auth_or_org_error"
    assert c_org.retryable_same_model is False
    assert c_org.triggers_fallback is True

    c_malformed = classify_llm_error(
        BadRequestError("invalid parameter schema", response=httpx.Response(400, request=_req()), body=None)
    )
    assert c_malformed.category == "client_error_non_retryable"
    assert c_malformed.retryable_same_model is False
    assert c_malformed.triggers_fallback is False

    c_overflow = classify_llm_error(
        BadRequestError(
            "This model's maximum context length is 131072 tokens, reduce the length of the messages",
            response=httpx.Response(400, request=_req()),
            body=None,
        )
    )
    assert c_overflow.category == "context_overflow"
    assert c_overflow.triggers_fallback is False

    c_refusal = classify_llm_error(execution.ProviderRefusalError("Refused by policy"))
    assert c_refusal.category == "safety_refusal"
    assert c_refusal.retryable_same_model is False
    assert c_refusal.triggers_fallback is False

    gemini_tpm = RateLimitError(
        '{"error":{"code":429,"message":"You exceeded your current quota... '
        'GenerateContentInputTokensPerModelPerMinute-FreeTier. Please retry in 14.98s.","retryDelay":"14s"}}',
        response=httpx.Response(429, request=_req()),
        body=None,
    )
    c_gtpm = classify_llm_error(gemini_tpm)
    assert c_gtpm.category == "rate_limit_burst"
    assert c_gtpm.is_model_level_only is True
    assert c_gtpm.retry_after_s == pytest.approx(14.98, abs=0.1)


def test_shared_scope_bucket_and_no_key_rotation_circumvention() -> None:
    gw = ProviderFallbackGateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/nvidia/nemotron-3.5-super-vl:free",
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=_sample_creds(),
    )
    r1 = gw.resolve_route(agent_id="root")
    assert r1 is not None
    assert r1.provider == "openrouter"
    assert r1.cred_id == "or:1"

    # Exhausting OpenRouter daily quota MUST NOT rotate to or:2 (same user/provider policy)
    # and MUST immediately switch to healthy Groq credential (skipping restricted org key).
    gw.record_failure(
        provider="openrouter",
        scope_group=r1.scope_group,
        cred_id=r1.cred_id,
        model=r1.model,
        exc=_rate_limit_daily(),
        agent_id="root",
    )
    # A second specialist agent immediately sees Groq, never hitting OpenRouter again!
    r2 = gw.resolve_route(agent_id="sub-sqli")
    assert r2 is not None
    assert r2.provider == "groq"
    assert r2.cred_id == "groq:1"

    # Exhausting Groq switches to Gemini free tier
    gw.record_failure(
        provider="groq",
        scope_group=r2.scope_group,
        cred_id=r2.cred_id,
        model=r2.model,
        exc=_rate_limit_burst("300"),
        agent_id="sub-sqli",
    )
    r3 = gw.resolve_route(agent_id="sub-xss")
    assert r3 is not None
    assert r3.provider == "google"
    assert r3.cred_id == "google:1"
    assert "flash" in r3.model

    # Exhausting Gemini leaves no compatible free providers -> AllProvidersExhaustedError
    gw.record_failure(
        provider="google",
        scope_group=r3.scope_group,
        cred_id=r3.cred_id,
        model=r3.model,
        exc=_rate_limit_daily(),
        agent_id="sub-xss",
    )
    assert gw.resolve_route(agent_id="root") is None

    # Secrets must be redacted everywhere in snapshots and switches
    snap_json = json.dumps(gw.get_status_snapshot())
    assert "sk-or-v1-secret" not in snap_json
    assert "gsk_valid_secret" not in snap_json
    assert "AIzaSySecret" not in snap_json
    assert len(gw.get_switches()) >= 2


@pytest.mark.asyncio
async def test_gateway_model_switches_mid_run_without_restarting(monkeypatch: pytest.MonkeyPatch) -> None:
    """_GatewayModel catches 429 pre-stream and seamlessly completes turn on Groq."""
    gw = get_fallback_gateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/nvidia/nemotron-3.5-super-vl:free",
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=_sample_creds(),
    )

    calls: list[str] = []

    class _FakeInnerModel(Model):
        def __init__(self, model_name: str) -> None:
            self.model = model_name

        async def close(self) -> None:
            return None

        def get_retry_advice(self, _req: Any) -> Any:
            return None

        async def get_response(self, *_a: Any, **_kw: Any) -> ModelResponse:
            raise NotImplementedError

        async def stream_response(self, *_a: Any, **_kw: Any) -> Any:
            calls.append(self.model)
            if self.model.startswith("openrouter/"):
                raise _rate_limit_daily()
            msg = ResponseOutputMessage(
                id="msg_1",
                type="message",
                role="assistant",
                status="completed",
                content=[ResponseOutputText(type="output_text", text="ok", annotations=[])],
            )
            resp = ModelResponse(output=[msg], usage=Usage(requests=1, input_tokens=100, output_tokens=10), response_id="r1")
            yield _completed_stream_event(resp, self.model)

    class _FakeProvider:
        def _build_single_model(self, model_name: str | None, **_kw: Any) -> Model:
            return _FakeInnerModel(model_name or "")

    gw_model = _GatewayModel(_FakeProvider(), "openrouter/nvidia/nemotron-3.5-super-vl:free")  # type: ignore[arg-type]
    events = [
        ev
        async for ev in gw_model.stream_response(
            None,
            "hello",
            ModelSettings(),
            [],
            None,
            [],
            ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )
    ]
    assert len(events) == 1
    assert isinstance(events[0], ResponseCompletedEvent)
    assert calls[0].startswith("openrouter/")
    assert calls[1].startswith("groq/")
    assert gw.resolve_route().provider == "groq"  # type: ignore[union-attr]


@pytest.mark.asyncio
async def test_gateway_model_refusal_never_triggers_fallback() -> None:
    gw = get_fallback_gateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/nvidia/nemotron-3.5-super-vl:free",
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=_sample_creds(),
    )
    calls: list[str] = []

    class _RefusalInner(Model):
        def __init__(self, model_name: str) -> None:
            self.model = model_name

        async def close(self) -> None:
            return None

        def get_retry_advice(self, _req: Any) -> Any:
            return None

        async def get_response(self, *_a: Any, **_kw: Any) -> ModelResponse:
            raise NotImplementedError

        async def stream_response(self, *_a: Any, **_kw: Any) -> Any:
            calls.append(self.model)
            raise execution.ProviderRefusalError("Safety policy refusal")
            yield  # pragma: no cover

    class _FakeProvider:
        def _build_single_model(self, model_name: str | None, **_kw: Any) -> Model:
            return _RefusalInner(model_name or "")

    gw_model = _GatewayModel(_FakeProvider(), "openrouter/nvidia/nemotron-3.5-super-vl:free")  # type: ignore[arg-type]
    with pytest.raises(execution.ProviderRefusalError):
        async for _ in gw_model.stream_response(
            None,
            "hello",
            ModelSettings(),
            [],
            None,
            [],
            ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        ):
            pass
    assert len(calls) == 1
    assert gw.get_switches() == []


@pytest.mark.asyncio
async def test_gateway_model_all_exhausted_raises_safe_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_MAX_COOLDOWN_WAIT_SECONDS", "0")
    gw = get_fallback_gateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/nvidia/nemotron-3.5-super-vl:free",
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=_sample_creds(),
    )

    class _Always429Inner(Model):
        def __init__(self, model_name: str) -> None:
            self.model = model_name

        async def close(self) -> None:
            return None

        def get_retry_advice(self, _req: Any) -> Any:
            return None

        async def get_response(self, *_a: Any, **_kw: Any) -> ModelResponse:
            raise NotImplementedError

        async def stream_response(self, *_a: Any, **_kw: Any) -> Any:
            raise _rate_limit_daily()
            yield  # pragma: no cover

    class _FakeProvider:
        def _build_single_model(self, model_name: str | None, **_kw: Any) -> Model:
            return _Always429Inner(model_name or "")

    gw_model = _GatewayModel(_FakeProvider(), "openrouter/nvidia/nemotron-3.5-super-vl:free")  # type: ignore[arg-type]
    with pytest.raises(AllProvidersExhaustedError):
        async for _ in gw_model.stream_response(
            None,
            "hello",
            ModelSettings(),
            [],
            None,
            [],
            ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        ):
            pass


def test_xlsx_loader_reads_safely_without_leaking_secrets(tmp_path: Any) -> None:
    xlsx_file = tmp_path / "keys.xlsx"
    shared = ["Sr. No.", "ID", "API", "OPENROUTER", "GROQ", "GEMINI", "acctA", "sk-or-v1-test1234567890", "gsk_test12345678901234", "AIzaSyTest1234567890"]
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{escape(s)}</t></si>" for s in shared)
        + "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>'
        '<row r="2"><c r="C2" t="s"><v>3</v></c><c r="D2" t="s"><v>4</v></c><c r="E2" t="s"><v>5</v></c></row>'
        '<row r="3"><c r="B3" t="s"><v>6</v></c><c r="C3" t="s"><v>7</v></c><c r="D3" t="s"><v>8</v></c><c r="E3" t="s"><v>9</v></c></row>'
        "</sheetData></worksheet>"
    )
    with zipfile.ZipFile(xlsx_file, "w") as zf:
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)

    creds = load_credentials_from_xlsx(xlsx_file)
    assert len(creds) == 3
    assert {c.provider for c in creds} == {"openrouter", "groq", "google"}
    for c in creds:
        assert c.secret not in repr(c)


def test_context_and_request_accounting_optimizations(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    # 1. Root prompt + black-box tools substantially smaller than bloated baseline
    root = factory.build_strix_agent(
        name="Root",
        skills=[],
        is_root=True,
        is_whitebox=False,
        include_mcp_tools=False,
        include_dependency_tool=False,
    )
    assert len(root.instructions or "") < 80_000
    assert "create_dependency_report" not in [t.name for t in root.tools]
    assert "list_mcps" not in [t.name for t in root.tools]

    # 2. Child history compaction bounds oversized inherited history
    big_hist = [{"role": "user", "content": "X" * 5000} for _ in range(5)]
    child_inp = child_initial_input(
        name="SQLi",
        child_id="c1",
        parent_id="p1",
        task="test login",
        parent_history=big_hist,
    )
    assert len(child_inp[0]["content"]) < 4_500

    # 3. Request accounting accurately tracks total, success, failed, retried
    rs = ReportState("run-acct")
    set_global_report_state(rs)
    try:
        from datetime import UTC, datetime

        now = datetime.now(UTC)
        record_llm_request(
            request_log.LlmRequestEvent(
                call_id="1",
                route="litellm",
                provider="openrouter",
                model="openrouter/nvidia/nemotron-3.5-super-vl:free",
                api_host="openrouter.ai",
                streaming=True,
                outcome="success",
                status_code=200,
                provider_request_id="req1",
                response_id="resp1",
                error_type=None,
                error_message=None,
                started_at=now,
                finished_at=now,
                duration_ms=100,
                input_tokens=12000,
                output_tokens=200,
                retry_attempt=0,
            )
        )
        record_llm_request(
            request_log.LlmRequestEvent(
                call_id="2",
                route="litellm",
                provider="openrouter",
                model="openrouter/nvidia/nemotron-3.5-super-vl:free",
                api_host="openrouter.ai",
                streaming=True,
                outcome="error",
                status_code=429,
                provider_request_id="req2",
                response_id=None,
                error_type="RateLimitError",
                error_message="429",
                started_at=now,
                finished_at=now,
                duration_ms=50,
                retry_attempt=1,
            )
        )
        summary = rs.run_record["api_requests_summary"]
        assert summary["total_attempts"] == 2
        assert summary["successful"] == 1
        assert summary["failed"] == 1
        assert summary["retried"] == 1
        assert summary["input_tokens"] == 12000
    finally:
        set_global_report_state(None)


def test_intelligent_model_scoring_and_efficient_reasoning() -> None:
    from openai.types.shared import Reasoning

    from strix.config.models import StrixProvider
    from strix.llm.fallback_gateway import DiscoveredModel

    gw = ProviderFallbackGateway()
    gw.configure(
        primary_provider="openrouter",
        primary_model="openrouter/nvidia/nemotron-3.5-super-vl:free",
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=_sample_creds(),
    )
    # Tool-call-only models are rejected
    assert not is_model_allowed_free_only("openrouter", "openrouter/scaledown/toolcall:free")[0]

    strong = DiscoveredModel(
        provider="google",
        litellm_model="gemini/gemini-3.5-flash",
        raw_id="gemini-3.5-flash",
        pricing_tier="FREE_TIER_ELIGIBLE",
        context_length=1_048_576,
        supports_tools=True,
    )
    small_ctx = DiscoveredModel(
        provider="groq",
        litellm_model="groq/llama-3.1-8b-instant",
        raw_id="llama-3.1-8b-instant",
        pricing_tier="FREE_TIER_ELIGIBLE",
        context_length=8192,
        supports_tools=True,
    )
    assert gw._score_model_locked(small_ctx, required_tokens=32_000) < 0
    assert gw._score_model_locked(strong, required_tokens=32_000) > 0

    # Efficient reasoning defaults high/medium effort to low on reasoning-capable models
    wrapper = _GatewayModel(StrixProvider(), "groq/openai/gpt-oss-120b")
    adapted = wrapper._adapt_settings(
        ModelSettings(reasoning=Reasoning(effort="high")),
        "groq",
        "groq/openai/gpt-oss-120b",
    )
    assert adapted.reasoning is not None
    assert adapted.reasoning.effort == "low"
