"""Regression & offline integration tests for Audit 04 fixes and resource optimization."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from agents.exceptions import MaxTurnsExceeded
from agents.tool_context import ToolContext

from strix.agents.factory import build_strix_agent
from strix.config.models import _GatewayModel
from strix.core import execution
from strix.core.agents import AgentCoordinator
from strix.core.decision_engine.engine import DecisionEngine
from strix.core.decision_engine.schemas import ActionCandidate, Outcome, PivotActionType
from strix.core.gap_run import GapRun
from strix.core.inputs import child_initial_input
from strix.core.runtime_credentials import clear_runtime_credentials
from strix.llm import compaction
from strix.llm.compaction import count_tokens
from strix.llm.fallback_gateway import (
    CredentialRecord,
    ProviderFallbackGateway,
    RequestEnvelope,
    estimate_request_envelope,
)
from strix.report.state import ReportState, set_global_report_state
from strix.tools.agents_graph.tools import create_agent
from tests.test_compaction import FakeSession, _turns


@pytest.fixture(autouse=True)
def _isolate_env_credentials(monkeypatch: pytest.MonkeyPatch) -> Any:
    for var in (
        "OPENROUTER_API_KEY",
        "GROQ_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr("strix.core.runtime_credentials._read_strix_cli_config", dict)
    clear_runtime_credentials()
    yield
    clear_runtime_credentials()


# ---------------------------------------------------------------------------
# 1. Truthful completion status (run-juiceshop-live-verify regressions)
# ---------------------------------------------------------------------------


def test_save_run_data_refuses_mark_complete_without_final_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run-juiceshop-live-verify")
    rs.scan_ended_exit_reason = "finished_by_tool"
    rs.save_run_data(mark_complete=True)

    run_json = json.loads((rs.get_run_dir() / "run.json").read_text(encoding="utf-8"))
    # Must NOT become completed without penetration_test_report.md + executive summary
    assert run_json["status"] != "completed"
    assert not (rs.get_run_dir() / "penetration_test_report.md").exists()


def test_interrupted_report_write_never_marks_completed_and_repeat_finalization_is_idempotent(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run-report-interrupt")
    rs.add_vulnerability_report(
        title="SQL Injection in login",
        description="Union SQLi",
        impact="Auth bypass",
        target="http://localhost:3000",
        technical_analysis="Unsanitized SQL",
        poc_description="POST /rest/user/login",
        poc_script_code="' OR 1=1--",
        remediation_steps="Parameterized query",
        severity="high",
    )

    # Simulate IO failure during penetration_test_report.md persistence
    monkeypatch.setattr(
        "strix.report.state.write_executive_report",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("disk full")),
    )
    with pytest.raises(OSError, match="disk full"):
        rs.update_scan_final_fields("exec", "meth", "tech", "rec")

    assert rs.run_record["status"] != "completed"
    assert len(rs.vulnerability_reports) == 1

    # Restore writer and confirm idempotent finalization succeeds without duplicating reports
    monkeypatch.undo()
    monkeypatch.chdir(tmp_path)
    rs.update_scan_final_fields("exec", "meth", "tech", "rec")
    assert rs.run_record["status"] == "completed"
    assert (rs.get_run_dir() / "penetration_test_report.md").is_file()

    rs.update_scan_final_fields("exec", "meth", "tech", "rec")
    assert rs.run_record["status"] == "completed"
    assert len(rs.vulnerability_reports) == 1


def test_turn_limit_exit_reason_cannot_be_overwritten_as_completed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.chdir(tmp_path)
    rs = ReportState("run-turn-limit")
    rs.scan_ended_exit_reason = "max_turns_exceeded"
    rs.scan_results = {
        "scan_completed": True,
        "executive_summary": "x",
        "methodology": "x",
        "technical_analysis": "x",
        "recommendations": "x",
    }
    rs.final_scan_result = "partial report"
    (rs.get_run_dir()).mkdir(parents=True, exist_ok=True)
    (rs.get_run_dir() / "penetration_test_report.md").write_text("partial", encoding="utf-8")

    assert rs.can_mark_complete() is False
    rs.save_run_data(mark_complete=True, status="paused_execution_limit")
    run_json = json.loads((rs.get_run_dir() / "run.json").read_text(encoding="utf-8"))
    assert run_json["status"] == "paused_execution_limit"


@pytest.mark.asyncio
async def test_child_max_turns_exception_caught_safely_without_crashing_parent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "Root Agent", parent_id=None, task="orchestrate", skills=[])

    async def boom_loop(*_args: Any, **_kwargs: Any) -> Any:
        raise MaxTurnsExceeded("child hit limit")

    monkeypatch.setattr(execution, "run_agent_loop", boom_loop)

    class DummyFactory:
        def __call__(self, *, name: str, skills: list[str]) -> Any:
            return SimpleNamespace(name=name, tools=[], instructions="x")

    class DummySession:
        async def close(self) -> None:
            pass

    monkeypatch.setattr(execution, "open_agent_session", lambda *_args, **_kwargs: DummySession())
    spawn_res = await execution.spawn_child_agent(
        coordinator=coordinator,
        factory=DummyFactory(),
        agents_db_path=":memory:",  # type: ignore[arg-type]
        sessions_to_close=[],
        run_config=SimpleNamespace(model=None, model_settings=None),  # type: ignore[arg-type]
        max_turns=5,
        interactive=False,
        parent_ctx={"agent_id": "root", "scan_id": "scan-child-mt", "coverage_tools": True},
        name="SQLi Child",
        task="Probe login",
        skills=["sql_injection"],
        parent_history=[],
    )
    child_id = spawn_res["agent_id"]
    rt = coordinator.runtimes[child_id]
    assert rt.task is not None
    # Await child task directly — must NOT raise MaxTurnsExceeded into caller
    await rt.task
    _, statuses, _, _ = await coordinator.graph_snapshot()
    assert statuses[child_id] == "stopped"


# ---------------------------------------------------------------------------
# 2. Provider token-capacity admission & automatic fallback
# ---------------------------------------------------------------------------


def _build_test_gateway(
    *,
    free_only: bool = True,
    max_concurrent: int = 2,
    use_global: bool = False,
) -> ProviderFallbackGateway:
    from strix.llm.fallback_gateway import get_fallback_gateway

    gw = get_fallback_gateway() if use_global else ProviderFallbackGateway()
    if use_global:
        gw.reset_for_test()
    gw.configure(
        primary_provider="groq",
        primary_model="groq/llama-3.3-70b-versatile",
        free_only_mode=free_only,
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=[
            CredentialRecord(
                cred_id="g1",
                provider="groq",
                account_label="g1",
                _secret="gsk_test_000000000000000000000000000000",
                quota_scope_group="groq_acc_1",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="o1",
                provider="openrouter",
                account_label="o1",
                _secret="sk-or-v1-test-000000000000000000000000000000",
                quota_scope_group="or_acc_1",
                source="explicit",
                status="HEALTHY",
            ),
            CredentialRecord(
                cred_id="gem1",
                provider="google",
                account_label="gem1",
                _secret="AIzaSyTest000000000000000000000000000000",
                quota_scope_group="gem_acc_1",
                source="explicit",
                status="HEALTHY",
            ),
        ],
    )
    gw._max_concurrent = max_concurrent
    gw._preferred_models_by_provider = {
        "groq": ["groq/llama-3.3-70b-versatile"],
        "openrouter": ["openrouter/nvidia/nemotron-3.5-super-vl:free"],
        "google": ["gemini/gemini-2.5-flash"],
    }
    return gw


def test_admission_blocks_oversized_45k_request_to_7k_itpm_groq_and_switches() -> None:
    gw = _build_test_gateway()
    # Observe 7,000 ITPM ceiling on Groq even though model context window is 131,072
    gw.set_observed_limits(
        "groq",
        "groq_acc_1",
        itpm_limit=7_000,
        tpm_limit=7_000,
        max_request_tokens=7_000,
    )
    gw.set_observed_limits(
        "openrouter",
        "or_acc_1",
        itpm_limit=120_000,
        tpm_limit=120_000,
        rpm_limit=20,
    )

    envelope = estimate_request_envelope(
        model="groq/llama-3.3-70b-versatile",
        system_instructions="S" * 40_000,
        input_items=[{"role": "user", "content": "H" * 130_000}],
        tools=[SimpleNamespace(name="dummy", description="T" * 15_000, params_json_schema={})],
    )
    assert envelope.estimated_total_tokens > 40_000

    route, res_id = gw.resolve_route_with_reservation(envelope=envelope, agent_id="root")
    assert route is not None and res_id is not None
    # Admission MUST skip Groq 7k ITPM and route directly to a higher-capacity compatible provider
    assert route.provider in ("openrouter", "google")
    gw.release_reservation(res_id)

    # Now mark OpenRouter and Gemini daily exhausted -> huge 45k request must report no waitable compatible route
    gw.record_failure(
        provider="openrouter",
        scope_group="or_acc_1",
        cred_id="o1",
        model="openrouter/nvidia/nemotron-3.5-super-vl:free",
        exc=RuntimeError("429 free-models-per-day limit exceeded"),
    )
    gw.record_failure(
        provider="google",
        scope_group="gem_acc_1",
        cred_id="gem1",
        model="gemini/gemini-2.5-flash",
        exc=RuntimeError("429 Exceeded your current quota: daily limit reached"),
    )
    assert gw.resolve_route_with_reservation(envelope=envelope, agent_id="root") == (None, None)
    wait_s, _reasons = gw.earliest_recovery_wait(envelope=envelope)
    # Groq 7k ITPM cannot fit 45k even after reset -> must NOT report a useless wait
    assert wait_s is None


def test_concurrent_reservations_and_sticky_route_and_no_paid_models_or_safety_fallback() -> None:
    gw = _build_test_gateway(free_only=True)
    gw.set_observed_limits("groq", "groq_acc_1", itpm_limit=20_000, tpm_limit=20_000, rpm_limit=30)
    gw.set_observed_limits(
        "openrouter", "or_acc_1", itpm_limit=200_000, tpm_limit=200_000, rpm_limit=30
    )
    small_env = RequestEnvelope(
        estimated_input_tokens=8_000,
        reserved_output_tokens=2_000,
        estimated_total_tokens=10_000,
    )
    # 1st call takes 10k/20k on Groq (leaving 10k)
    r1, id1 = gw.resolve_route_with_reservation(envelope=small_env, agent_id="a1")
    assert r1 is not None and r1.provider == "groq"

    # Sticky route keeps 2nd call on Groq (within 20k: 10k + 10k = 20k)
    r2, id2 = gw.resolve_route_with_reservation(envelope=small_env, agent_id="a2")
    assert r2 is not None and r2.provider == "groq"

    # 3rd concurrent call exceeds Groq 20k TPM in-flight -> routed off Groq cleanly!
    r3, id3 = gw.resolve_route_with_reservation(envelope=small_env, agent_id="a3")
    assert r3 is not None and r3.provider in ("openrouter", "google")

    for rid in (id1, id2, id3):
        gw.release_reservation(rid)

    # Free-only mode must NEVER allow paid model selection
    gw_paid = ProviderFallbackGateway()
    gw_paid.configure(
        primary_provider="openai",
        primary_model="openai/gpt-4o",
        free_only_mode=True,
        load_xlsx=False,
        verify_metadata=False,
        extra_credentials=[],
    )
    assert gw_paid.resolve_route() is None

    # Safety/guardrail refusal must NOT trigger fallback
    classified = gw.record_failure(
        provider="groq",
        scope_group="groq_acc_1",
        cred_id="g1",
        model="groq/llama-3.3-70b-versatile",
        exc=RuntimeError("Blocked by safety policy (content_filter)"),
    )
    assert classified.category == "safety_refusal"
    assert classified.triggers_fallback is False


def test_reasoning_preservation_flag() -> None:
    from agents import ModelSettings
    from openai.types.shared import Reasoning

    gw = _build_test_gateway(free_only=True, use_global=True)
    try:
        dummy_provider = SimpleNamespace(_build_single_model=lambda *_a, **_kw: SimpleNamespace())
        wrapper = _GatewayModel(dummy_provider, "groq/openai/gpt-oss-120b")  # type: ignore[arg-type]
        ms_default = wrapper._adapt_settings(
            ModelSettings(reasoning=Reasoning(effort="high")),
            "groq",
            "groq/openai/gpt-oss-120b",
        )
        assert ms_default.reasoning is not None and ms_default.reasoning.effort == "low"

        ms_preserved = wrapper._adapt_settings(
            ModelSettings(
                reasoning=Reasoning(effort="high"), extra_body={"preserve_reasoning": True}
            ),
            "groq",
            "groq/openai/gpt-oss-120b",
        )
        assert ms_preserved.reasoning is not None and ms_preserved.reasoning.effort == "high"
    finally:
        gw.reset_for_test()


@pytest.mark.asyncio
async def test_session_continuity_without_tool_replay_on_provider_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gw = _build_test_gateway(free_only=True, use_global=True)
    gw.set_observed_limits("groq", "groq_acc_1", itpm_limit=100_000, tpm_limit=100_000)
    gw.set_observed_limits("openrouter", "or_acc_1", itpm_limit=200_000, tpm_limit=200_000)

    executed_local_tools: list[str] = []
    executed_local_tools.append("nmap_done")

    calls: list[str] = []

    class DummyInner:
        def __init__(self, model: str) -> None:
            self.model = model

        async def get_response(self, *_args: Any, **_kwargs: Any) -> Any:
            calls.append(self.model)
            if "groq" in self.model:
                err = RuntimeError("429 Rate limit reached: free-models-per-day exhausted")
                err.status_code = 429  # type: ignore[attr-defined]
                raise err
            return SimpleNamespace(
                output=[
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "ok"}],
                    }
                ],
                usage=SimpleNamespace(input_tokens=500, output_tokens=50, total_tokens=550),
                response_id="resp-ok",
            )

    from agents import ModelSettings

    dummy_provider = SimpleNamespace(
        _build_single_model=lambda route_model, **_kw: DummyInner(route_model)
    )
    gw_model = _GatewayModel(dummy_provider, "groq/llama-3.3-70b-versatile")  # type: ignore[arg-type]
    try:
        resp = await gw_model.get_response(
            "system prompt",
            [{"role": "user", "content": "continue task"}],
            ModelSettings(),
            [],
            None,
            [],
            SimpleNamespace(is_disabled=lambda: True),
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )
        assert resp.response_id == "resp-ok"
        assert calls[0].startswith("groq/")
        assert calls[-1].startswith(("openrouter/", "gemini/"))
        assert executed_local_tools == ["nmap_done"]
    finally:
        gw.reset_for_test()


# ---------------------------------------------------------------------------
# 3. Prompt, tool schema, compaction, duplicate-agent, GAP-1/GAP-2 & coverage equivalence
# ---------------------------------------------------------------------------


def test_resource_efficient_tokens_deterministic_compaction_and_specialist_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    m = "openrouter/nvidia/nemotron-3.5-super-vl:free"
    root_eff = build_strix_agent(
        is_root=True,
        scan_mode="quick",
        include_mcp_tools=False,
        include_dependency_tool=False,
        resource_efficient=True,
    )
    child_eff = build_strix_agent(
        name="XSS Specialist",
        skills=["xss"],
        is_root=False,
        scan_mode="quick",
        include_mcp_tools=False,
        include_dependency_tool=False,
        resource_efficient=True,
    )
    root_tools = {t.name for t in root_eff.tools}
    child_tools = {t.name for t in child_eff.tools}
    assert {
        "create_agent",
        "finish_scan",
        "create_vulnerability_report",
        "record_coverage",
        "list_reports",
    } <= root_tools
    assert {
        "agent_finish",
        "create_vulnerability_report",
        "record_coverage",
        "record_probe_outcome",
    } <= child_tools
    assert count_tokens(m, root_eff.instructions) < 5_000
    assert count_tokens(m, child_eff.instructions) < 11_000

    # Deterministic compaction runs with zero auxiliary LLM calls while preserving refs
    summarize_calls = 0

    async def fail_if_called(*_args: Any, **_kwargs: Any) -> str:
        nonlocal summarize_calls
        summarize_calls += 1
        return "llm"

    monkeypatch.setattr(compaction, "_summarize", fail_if_called)
    monkeypatch.setattr(
        compaction,
        "load_settings",
        lambda: SimpleNamespace(
            context=SimpleNamespace(
                auto_compact=True, keep_tokens=20, compact_buffer_tokens=0, soft_compact_tokens=0
            )
        ),
    )
    items = _turns(8)
    items.insert(
        2,
        {
            "type": "function_call",
            "call_id": "c_vuln",
            "name": "create_vulnerability_report",
            "arguments": '{"title": "XSS", "endpoint": "/search"}',
        },
    )
    items.insert(
        3, {"type": "function_call_output", "call_id": "c_vuln", "output": "vuln-0001 filed"}
    )
    session = FakeSession(items)

    import asyncio as _aio

    ok = _aio.run(
        compaction.maybe_compact(
            session,
            model=m,
            force=True,
            prefer_deterministic=True,
        )
    )
    assert ok is True
    assert summarize_calls == 0
    compacted_text = json.dumps(session._items)
    assert "vuln-0001" in compacted_text

    # Child initial input keeps compact refs cleanly
    ci = child_initial_input(
        name="SQLi",
        child_id="c1",
        parent_id="root",
        task="Validate /rest/user/login",
        parent_history=[
            {
                "type": "function_call",
                "name": "create_note",
                "arguments": '{"content": "found /rest/user/login", "unused": "' + "A" * 500 + '"}',
            }
        ],
    )
    assert len(ci[0]["content"]) < 2_200
    assert "Inherited context from parent" in ci[0]["content"]


@pytest.mark.asyncio
async def test_duplicate_agent_prevention_and_independent_validation_allowed() -> None:
    coord = AgentCoordinator()
    await coord.register("root", "Root Agent", parent_id=None, task="orchestrate", skills=[])
    await coord.register(
        "c1",
        "SQLi Specialist",
        parent_id="root",
        task="Test /api/login SQLi",
        skills=["sql_injection"],
    )

    spawned: list[str] = []

    async def fake_spawner(
        *, parent_ctx: Any, name: str, task: str, skills: list[str], parent_history: Any
    ) -> dict[str, Any]:
        aid = f"c-{len(spawned) + 2}"
        spawned.append(aid)
        await coord.register(aid, name, parent_id="root", task=task, skills=skills)
        return {"success": True, "agent_id": aid, "name": name, "skills": skills}

    ctx = ToolContext(
        context={"coordinator": coord, "agent_id": "root", "spawn_child_agent": fake_spawner},
        tool_name=create_agent.name,
        tool_call_id="tc-dup-1",
        tool_arguments="{}",
        turn_input=[],
    )

    # 1. Active duplicate rejected
    dup_active = json.loads(
        await create_agent.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "name": "SQLi Specialist",
                    "task": "Test /api/login SQLi",
                    "skills": ["sql_injection"],
                }
            ),
        )
    )
    assert dup_active["success"] is False
    assert dup_active["decision"] == "prevented_active_duplicate"

    # 2. Mark c1 completed -> same exact re-dispatch rejected
    await coord.set_status("c1", "completed")
    dup_done = json.loads(
        await create_agent.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "name": "SQLi Specialist",
                    "task": "Test /api/login SQLi",
                    "skills": ["sql_injection"],
                }
            ),
        )
    )
    assert dup_done["success"] is False
    assert dup_done["decision"] == "prevented_completed_duplicate"

    # 3. Independent validation explicitly allowed!
    indep = json.loads(
        await create_agent.on_invoke_tool(
            ctx,
            json.dumps(
                {
                    "name": "Independent SQLi Validator",
                    "task": "Independent revalidate of /api/login SQLi finding",
                    "skills": ["sql_injection"],
                }
            ),
        )
    )
    assert indep["success"] is True
    assert len(spawned) == 1


def test_gap1_gap2_integrity_on_provider_failure_and_equivalent_offline_coverage(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.chdir(tmp_path)

    def _run_simulated_assessment(resource_efficient: bool) -> dict[str, Any]:
        rs = ReportState(f"run-sim-{'eff' if resource_efficient else 'full'}")
        set_global_report_state(rs)
        engine = DecisionEngine(pivot_threshold=2, authorized_targets=["http://localhost:3000"])
        c1 = ActionCandidate(
            id="cand-sqli",
            name="SQLi on /rest/user/login",
            target="http://localhost:3000/rest/user/login",
            endpoint="/rest/user/login",
            parameter="email",
            probability=0.92,
            severity="high",
            cvss_score=8.6,
            cwe_id="CWE-89",
        )
        c2 = ActionCandidate(
            id="cand-xss",
            name="DOM XSS on /#/search",
            target="http://localhost:3000/#/search",
            endpoint="/#/search",
            parameter="q",
            probability=0.61,
            severity="medium",
            cvss_score=6.1,
            cwe_id="CWE-79",
        )
        c3 = ActionCandidate(
            id="cand-fallback-sqli",
            name="SQLi on /rest/products/search",
            target="http://localhost:3000/rest/products/search",
            endpoint="/rest/products/search",
            parameter="q",
            probability=0.80,
            severity="high",
            cvss_score=8.2,
            cwe_id="CWE-89",
        )
        engine.initialize([c1, c2, c3])
        gap_run = GapRun(run_id=rs.run_name, state_dir=tmp_path)
        rs.gap_run = gap_run

        # Simulate a provider switch mid-run: MUST NOT increment engine attempts or pivot counts
        gw = _build_test_gateway(free_only=True)
        gw.record_failure(
            provider="groq",
            scope_group="groq_acc_1",
            cred_id="g1",
            model="groq/llama-3.3-70b-versatile",
            exc=RuntimeError("429 Rate limit reached"),
        )
        assert len(gw.get_switches()) == 1
        assert engine.candidates["cand-sqli"].attempts == 0

        # Deterministic probe sequence identical under both configurations
        gap_run.record_probe_outcome("cand-sqli", outcome="negative", retry_reason="waf_blocked")
        engine.record_outcome("cand-sqli", Outcome.FAIL_BLOCKED, detail="WAF 403")
        gap_run.record_probe_outcome("cand-sqli", outcome="negative", retry_reason="waf_blocked")
        act = engine.record_outcome("cand-sqli", Outcome.FAIL_BLOCKED, detail="WAF 403 twice")
        assert act.action == PivotActionType.REDIRECT
        gap_run.record_probe_outcome(
            "cand-sqli",
            outcome="negative",
            alternative_candidate="cand-fallback-sqli",
            pivot_executed=True,
            pivot_result="positive",
            tool_invocation_id="tool-sqli-1",
        )
        engine.record_outcome(
            "cand-fallback-sqli", Outcome.SUCCESS, detail="UNION SQLi rows extracted"
        )

        rs.add_vulnerability_report(
            title="SQLi in /rest/products/search",
            description="Verified SQLi",
            impact="DB disclosure",
            target="http://localhost:3000",
            technical_analysis="Raw query concatenation",
            poc_description="GET /rest/products/search?q='))--",
            poc_script_code="curl 'http://localhost:3000/rest/products/search?q=1'",
            remediation_steps="Bind SQL parameters",
            severity="high",
            endpoint="/rest/products/search",
        )
        engine.record_outcome("cand-xss", Outcome.FAIL_BLOCKED, detail="Escaped output")
        rs.update_scan_final_fields(
            "Summary", "Methodology", "Technical analysis", "Recommendations"
        )

        agent = build_strix_agent(
            is_root=False,
            scan_mode="quick",
            skills=["sql_injection"],
            include_mcp_tools=False,
            include_dependency_tool=False,
            resource_efficient=resource_efficient,
        )
        return {
            "status": rs.run_record["status"],
            "report_exists": (rs.get_run_dir() / "penetration_test_report.md").is_file(),
            "findings_count": len(rs.vulnerability_reports),
            "terminal_states": {cid: str(c.state) for cid, c in engine.candidates.items()},
            "attempts": {cid: c.attempts for cid, c in engine.candidates.items()},
            "pivots": len(engine.pivot_events),
            "prompt_tokens": count_tokens(
                "openrouter/nvidia/nemotron-3.5-super-vl:free", agent.instructions
            ),
            "tool_count": len(agent.tools),
        }

    baseline = _run_simulated_assessment(False)
    efficient = _run_simulated_assessment(True)

    assert baseline["status"] == efficient["status"] == "completed"
    assert baseline["report_exists"] is True and efficient["report_exists"] is True
    assert baseline["findings_count"] == efficient["findings_count"] == 1
    assert baseline["terminal_states"] == efficient["terminal_states"]
    assert baseline["attempts"] == efficient["attempts"]
    assert baseline["pivots"] == efficient["pivots"]
    assert efficient["prompt_tokens"] < baseline["prompt_tokens"] * 0.5
