"""Multi-agent graph tools backed by AgentCoordinator."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any, Literal, get_args

from agents import RunContextWrapper, function_tool

from strix.core.agents import ACTIVE_STATUSES, Status, coordinator_from_context
from strix.core.execution import notify_parent_on_terminal
from strix.core.hooks import LLM_TURN_KEY
from strix.report.state import get_global_report_state
from strix.skills import validate_requested_skills


logger = logging.getLogger(__name__)


def _ctx(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


def _filed_reports_by(agent_id: str) -> list[dict[str, Any]]:
    """Vulnerability reports the agent actually filed, from report state.

    The narrative ``findings`` an agent hands to ``agent_finish`` is prose; a
    parent that wants to act on a child's work needs the report ids. Read them
    from the report state rather than trusting the child's description.
    """
    state = get_global_report_state()
    if state is None:
        return []
    filed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for report in state.get_existing_vulnerabilities():
        if report.get("agent_id") != agent_id:
            continue
        report_id = str(report.get("id") or "")
        if not report_id or report_id in seen:
            continue
        seen.add(report_id)
        filed.append(report)
    return filed


def _render_filed_report(report: dict[str, Any]) -> str:
    line = f"- {report.get('id')}"
    severity = report.get("severity")
    if severity:
        line += f" [{str(severity).upper()}]"
    title = report.get("title")
    if title:
        line += f" {title}"
    return line


def _render_completion_report(
    *,
    agent_name: str,
    agent_id: str,
    task: str,
    success: bool,
    result_summary: str,
    findings: list[str],
    recommendations: list[str],
    open_items: list[str],
    filed_reports: list[dict[str, Any]] | None = None,
) -> str:
    """Render a child's completion report as plain structured text.

    Goes into the parent's SDK session with coordinator-added sender
    metadata, so this body just carries the contents. No XML — no
    escaping concerns, no parser ambiguity.
    """
    status = "SUCCESS" if success else "FAILED"
    completion_time = datetime.now(UTC).isoformat()

    lines: list[str] = [
        f"== Completion report from {agent_name} ({agent_id}) ==",
        f"Status: {status}",
        f"Time: {completion_time}",
    ]
    if task:
        lines.append(f"Task: {task}")
    lines.append("")
    lines.append("Summary:")
    lines.append(result_summary or "(none)")
    if findings:
        lines.append("")
        lines.append("Findings:")
        lines.extend(f"- {f}" for f in findings)
    lines.append("")
    lines.append("Vulnerability reports filed by this agent (authoritative; use these ids):")
    if filed_reports:
        lines.extend(_render_filed_report(r) for r in filed_reports)
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("Open items (unresolved, need follow-up):")
    if open_items:
        lines.extend(f"- {o}" for o in open_items)
    else:
        lines.append("- (none)")
    if recommendations:
        lines.append("")
        lines.append("Recommendations:")
        lines.extend(f"- {r}" for r in recommendations)
    return "\n".join(lines)


@function_tool(timeout=30)
async def view_agent_graph(ctx: RunContextWrapper) -> str:
    """Print the multi-agent tree — every agent, its parent, its status.

    Use before spawning a new agent (don't duplicate work — check whether
    something specialized for that task already exists) and any time you
    want a snapshot of who's still ``running`` / ``waiting`` /
    ``completed`` / ``crashed`` / ``stopped``. Output is an indented
    bullet list with status in brackets; the agent that called this tool
    is marked ``← you``.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator not initialized in context"},
            ensure_ascii=False,
            default=str,
        )

    parent_of, statuses, names, _ = await coordinator.graph_snapshot()

    lines: list[str] = []

    def render(aid: str, depth: int) -> None:
        status = statuses.get(aid, "?")
        marker = "  ← you" if aid == me else ""
        lines.append(f"{'  ' * depth}- {names.get(aid, aid)} ({aid}) [{status}]{marker}")
        for child, p in parent_of.items():
            if p == aid:
                render(child, depth + 1)

    roots = [aid for aid, parent in parent_of.items() if parent is None]
    for root in roots:
        render(root, 0)

    counts = Counter(statuses.values())
    summary: dict[str, int] = {"total": len(parent_of)}
    for status_name in get_args(Status):
        summary[status_name] = counts.get(status_name, 0)
    return json.dumps(
        {
            "success": True,
            "graph_structure": "\n".join(lines) or "(no agents)",
            "summary": summary,
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def send_message_to_agent(
    ctx: RunContextWrapper,
    target_agent_id: str,
    message: str,
    message_type: Literal["query", "instruction", "information"] = "information",
    priority: Literal["low", "normal", "high", "urgent"] = "normal",
) -> str:
    """Send a message to another agent's inbox — sparingly.

    Inter-agent messages are appended to the target's SDK session and
    interrupt any active target turn so the next run cycle sees them.
    Use only when essential:

    - Sharing a discovered finding/credential another agent needs.
    - Asking a specialist a focused question.
    - Coordinating who covers what (avoid overlap).
    - Telling a child to wrap up or change course.

    **Don't** use for routine "hello/status" pings, for context the
    target already has (children inherit parent history), or when
    parent/child completion via ``agent_finish`` already covers the
    flow. In interactive runs a message wakes the target regardless of
    status, so a follow-up can restart a completed/stopped/failed agent.
    In non-interactive runs a finished agent is gone for good: the call
    fails with the target's status, and you should read its filed
    reports (``list_reports``) or spawn a new agent instead of waiting.

    Args:
        target_agent_id: Recipient's 8-char id.
        message: The full message body. Be specific — include payloads,
            URLs, or what you want them to do, not just headlines.
        message_type: ``query`` (you want a reply), ``instruction``
            (you're directing them), ``information`` (FYI, no reply
            expected). Default ``information``.
        priority: ``low`` / ``normal`` / ``high`` / ``urgent``.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )
    if target_agent_id == me:
        return json.dumps(
            {
                "success": False,
                "error": (
                    "Cannot send a message to yourself; use `think` to record a "
                    "private note, or `agent_finish` / `finish_scan` to terminate"
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    msg_id = f"msg_{uuid.uuid4().hex[:8]}"
    delivered = await coordinator.send(
        target_agent_id,
        {
            "id": msg_id,
            "from": me,
            "content": message,
            "type": message_type,
            "priority": priority,
        },
    )
    if not delivered:
        _, status = await coordinator.reachability(target_agent_id)
        if status is None:
            error = f"Target agent '{target_agent_id}' not found"
        else:
            error = (
                f"Target agent '{target_agent_id}' is '{status}' and cannot be woken in "
                "this run; it will never read this message. Its filed reports are in "
                "list_reports / get_report. Do not wait_for_agents on it - spawn a new "
                "agent if more work is needed."
            )
        return json.dumps(
            {
                "success": False,
                "error": error,
                "target_agent_id": target_agent_id,
                "target_status": status,
                "delivery_status": "not_delivered",
            },
            ensure_ascii=False,
            default=str,
        )
    return json.dumps(
        {
            "success": True,
            "message_id": msg_id,
            "target_agent_id": target_agent_id,
            "delivery_status": "delivered",
        },
        ensure_ascii=False,
        default=str,
    )


def _session_items_payload(items: list[Any]) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, dict):
            role = item.get("role")
            content = item.get("content")
            payload.append({"role": role, "content": content})
        else:
            payload.append({"content": str(item)})
    return payload


_WAIT_DEFAULT_TIMEOUT_S = 300
# Enforced by the SDK around the whole tool call, so it caps an oversized
# ``timeout_seconds`` the model asks for. One second of headroom lets the
# tool's own timeout fire first and return a clean result.
_WAIT_HARD_CEILING_S = _WAIT_DEFAULT_TIMEOUT_S + 1
_WAITED_TURN_KEY = "waited_llm_turn"


@function_tool(timeout=_WAIT_HARD_CEILING_S)
async def wait_for_agents(  # noqa: PLR0911
    ctx: RunContextWrapper,
    reason: str = "Waiting for messages from other agents",
    timeout_seconds: int = _WAIT_DEFAULT_TIMEOUT_S,
) -> str:
    """Pause until another agent messages your inbox (or timeout elapses). Issue one wait per turn; resumes automatically when a message arrives. Never call with no active agents remaining or to wait on shell commands/users.

    Args:
        reason: Brief note shown in agent graph snapshots while waiting.
        timeout_seconds: Upper bound in seconds (capped at 300; returns immediately on any incoming message).
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    interactive = bool(inner.get("interactive", False))
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )

    turn = inner.get(LLM_TURN_KEY)
    if turn is not None and inner.get(_WAITED_TURN_KEY) == turn:
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "already_waited",
                "reason": reason,
                "note": (
                    "You already waited in this turn. A single wait_for_agents blocks and "
                    "resumes on its own, so queueing more waits only strands you — issue one "
                    "wait, then react to what it returns."
                ),
            },
            ensure_ascii=False,
            default=str,
        )
    inner[_WAITED_TURN_KEY] = turn

    async with coordinator._lock:
        stopped = coordinator.statuses.get(me) == "stopped"
    if stopped:
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "stopped",
                "reason": reason,
                "note": "Wait ended because this agent is stopped.",
            },
            ensure_ascii=False,
            default=str,
        )

    pending, items = await coordinator.consume_pending(me, include_items=True)
    if pending > 0:
        await coordinator.mark_running(me)
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "message_arrived",
                "pending_messages": pending,
                "messages": _session_items_payload(items),
                "reason": reason,
            },
            ensure_ascii=False,
            default=str,
        )

    if interactive:
        await coordinator.park_waiting(me, wait_kind="agents")
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "waiting",
                "reason": reason,
                "note": "Agent parked; execution will resume when a message arrives.",
            },
            ensure_ascii=False,
            default=str,
        )

    # Non-interactive agents cannot be woken once terminal, so with nobody
    # running or waiting there is no message left to wait for.
    if not await coordinator.active_agents_except(me):
        _, statuses, names, _ = await coordinator.graph_snapshot()
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "no_active_agents",
                "reason": reason,
                "agents": [
                    {"agent_id": aid, "name": names.get(aid, aid), "status": status}
                    for aid, status in statuses.items()
                    if aid != me
                ],
                "note": (
                    "No other agent is running or waiting, so no message can arrive. "
                    "Finished agents' results are in list_reports / get_report and their "
                    "completion reports are already in your history. Continue your own "
                    "work, spawn a new agent, or finish."
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    await coordinator.park_waiting(me, wait_kind="agents")
    try:
        await asyncio.wait_for(coordinator.wait_for_message(me), timeout_seconds)
    except TimeoutError:
        await coordinator.mark_running(me)
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "timeout",
                "timeout_seconds": timeout_seconds,
                "reason": reason,
                "note": "No messages within timeout — continue work or call agent_finish.",
            },
            ensure_ascii=False,
            default=str,
        )

    async with coordinator._lock:
        stopped = coordinator.statuses.get(me) == "stopped"
    if stopped:
        return json.dumps(
            {
                "success": True,
                "wait_outcome": "stopped",
                "reason": reason,
                "note": "Wait ended because this agent is stopped.",
            },
            ensure_ascii=False,
            default=str,
        )

    pending, items = await coordinator.consume_pending(me, include_items=True)
    await coordinator.mark_running(me)

    return json.dumps(
        {
            "success": True,
            "wait_outcome": "message_arrived",
            "pending_messages": pending,
            "messages": _session_items_payload(items),
            "reason": reason,
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=120)
async def create_agent(
    ctx: RunContextWrapper,
    name: str,
    task: str,
    inherit_context: bool = True,
    skills: list[str] | None = None,
) -> str:
    """Spawn a focused specialist child agent to run asynchronously (calls ``agent_finish`` when done).

    Check ``view_agent_graph`` first to avoid duplicating active or completed work. Prefer 1-3 skills (max 5). Do not spawn for trivial one-shot checks.

    Args:
        name: Focused agent name (e.g. ``XSS Specialist``).
        task: Concrete objective, target/threat-model reference, known state to reuse, and completion criteria.
        inherit_context: Whether to pass compact parent context summary (default ``True``; set ``False`` for a clean slate).
        skills: 1-3 specialist skill names (max 5).
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    parent_id = inner.get("agent_id")
    spawner = inner.get("spawn_child_agent")

    if coordinator is None or parent_id is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )
    if not callable(spawner):
        return json.dumps(
            {
                "success": False,
                "error": "Scan runner did not provide a child-agent spawner in context",
            },
            ensure_ascii=False,
            default=str,
        )

    skill_list = list(skills or [])
    skill_error = validate_requested_skills(skill_list)
    if skill_error:
        return json.dumps(
            {"success": False, "error": skill_error, "agent_id": None},
            ensure_ascii=False,
            default=str,
        )

    import os as _os

    from strix.llm.fallback_gateway import get_fallback_gateway

    if ctx.context.get("_turn_reserve_active"):
        return json.dumps(
            {
                "success": False,
                "error": (
                    "Turn-budget finalization reserve is active: finish remaining validation "
                    "directly and call finish_scan rather than spawning new child agents."
                ),
                "agent_id": None,
            },
            ensure_ascii=False,
            default=str,
        )

    _, statuses, names, _errors = await coordinator.graph_snapshot()
    coord_metadata = dict(getattr(coordinator, "metadata", {}) or {})
    norm_name = " ".join(name.lower().split())
    norm_task = " ".join((task or "").lower().split())
    independent_validation = any(
        kw in norm_task
        for kw in (
            "independent",
            "revalidate",
            "re-validate",
            "second opinion",
            "retest",
            "verify ",
        )
    )
    active_children: list[str] = []
    for aid, st in statuses.items():
        if aid == parent_id:
            continue
        meta = coord_metadata.get(aid) or {}
        if not isinstance(meta, dict):
            meta = {}
        existing_name = " ".join(str(names.get(aid) or "").lower().split())
        existing_task = " ".join(str(meta.get("task") or "").lower().split())
        if st in ACTIVE_STATUSES:
            if not independent_validation and (
                existing_name == norm_name or (norm_task and existing_task == norm_task)
            ):
                logger.info(
                    "create_agent: prevented duplicate active agent name=%r matching existing=%s (%s)",
                    name,
                    aid,
                    st,
                )
                return json.dumps(
                    {
                        "success": False,
                        "error": (
                            f"Active agent '{names.get(aid, aid)}' ({aid}, status={st}) already covers this "
                            "role/task. Use `send_message_to_agent` or `wait_for_agents` instead of spawning a duplicate."
                        ),
                        "existing_agent_id": aid,
                        "decision": "prevented_active_duplicate",
                    },
                    ensure_ascii=False,
                    default=str,
                )
            if st == "running":
                active_children.append(aid)
        elif st == "completed" and not independent_validation and norm_task:
            if existing_name == norm_name and existing_task == norm_task:
                filed = _filed_reports_by(aid)
                logger.info(
                    "create_agent: prevented duplicate dispatch of completed agent name=%r existing=%s",
                    name,
                    aid,
                )
                return json.dumps(
                    {
                        "success": False,
                        "error": (
                            f"Completed agent '{names.get(aid, aid)}' ({aid}) already completed this exact task. "
                            "Review its completion message, filed reports, notes, or coverage rather than re-running."
                        ),
                        "already_completed_agent_id": aid,
                        "filed_reports_count": len(filed),
                        "decision": "prevented_completed_duplicate",
                    },
                    ensure_ascii=False,
                    default=str,
                )

    max_active_raw = _os.environ.get("STRIX_MAX_ACTIVE_SUBAGENTS", "").strip()
    gw = get_fallback_gateway()
    max_active = (
        int(max_active_raw) if max_active_raw.isdigit() else gw.recommended_max_concurrent_agents()
    )
    if max_active > 0 and len(active_children) >= max_active:
        logger.info(
            "create_agent: throttled spawn name=%r active=%d limit=%d",
            name,
            len(active_children),
            max_active,
        )
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"{len(active_children)} specialist subagents are already running concurrently "
                    f"(capacity limit={max_active}). Call `wait_for_agents` to collect their results before spawning more."
                ),
                "active_agent_ids": active_children,
                "decision": "throttled_concurrency",
            },
            ensure_ascii=False,
            default=str,
        )

    parent_history = list(ctx.turn_input) if inherit_context and ctx.turn_input else []
    try:
        result = await spawner(
            parent_ctx=inner,
            name=name,
            task=task,
            skills=skill_list,
            parent_history=parent_history,
        )
    except Exception as e:
        logger.exception("create_agent: scan runner failed to spawn child '%s'", name)
        return json.dumps(
            {"success": False, "error": f"child spawn failed: {e!s}"},
            ensure_ascii=False,
            default=str,
        )

    logger.info(
        "create_agent: spawned %s (%s) parent=%s skills=%d task_len=%d",
        result.get("agent_id"),
        name,
        parent_id or "-",
        len(skill_list),
        len(task or ""),
    )

    return json.dumps(
        result,
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def agent_finish(
    ctx: RunContextWrapper,
    result_summary: str,
    findings: list[str] | None = None,
    open_items: list[str] | None = None,
    success: bool = True,
    report_to_parent: bool = True,
    final_recommendations: list[str] | None = None,
) -> str:
    """Subagent termination — post a completion report to the parent.

    **Subagents only.** Root agents must call ``finish_scan`` instead;
    this tool refuses to run for root agents. Calling this:

    1. Marks the subagent as ``completed``.
    2. Posts a structured completion report to the parent's inbox
       (when ``report_to_parent`` is true).
    3. Stops this subagent's execution.

    **Vulnerability findings must already be filed via
    ``create_vulnerability_report`` (or ``create_dependency_report``
    for known-CVE dependency/supply-chain findings) before calling
    this.** The ``findings`` field here is for narrative summary only
    — it does not register vulns in the scan report.

    Write the summary as if the parent has no idea what you were
    doing: what did you test, what did you find/confirm/rule out,
    what's still open.

    **Close out honestly.** Before calling this, anything you could
    neither confirm nor rule out belongs in ``open_items`` — an
    unresolved candidate handed up to the parent is useful, a silently
    dropped one is a missed vulnerability. Reporting nothing and
    listing no open items asserts the area is clean; only say that if
    you mean it.

    Args:
        result_summary: What you accomplished and discovered. Concrete
            and specific (URLs, parameters, payloads that worked).
        findings: Optional bullet list of confirmed observations. For
            credit-bearing vulnerabilities, file
            ``create_vulnerability_report`` first (or
            ``create_dependency_report`` for dependency CVEs); this is
            for narrative.
        open_items: Candidates you could NOT confirm and could NOT rule
            out with a named control, plus anything you ran out of time
            or access to test. State the specific gap (e.g. "password
            reset token entropy — could not obtain a second account to
            compare tokens"). Pass an empty list only when nothing is
            genuinely left open.
        success: Whether the assigned subtask was completed
            successfully. Default ``True``.
        report_to_parent: Whether to deliver the completion report to
            the parent's inbox. Default ``True``.
        final_recommendations: Optional next-step suggestions for the
            parent (e.g., "prioritize testing X", "spawn an agent to
            cover Y").
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )

    parent_id = inner.get("parent_id")
    if parent_id is None:
        return json.dumps(
            {
                "success": False,
                "error": (
                    "agent_finish is for subagents. Root/main agents must call "
                    f"{coordinator.root_finish_tool} instead"
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    filed_reports = _filed_reports_by(me)
    filed_report_ids = [str(r.get("id")) for r in filed_reports]

    parent_notified = False
    if report_to_parent and await coordinator.claim_parent_notice(me):
        async with coordinator._lock:
            agent_name = coordinator.names.get(me, me)
        report = _render_completion_report(
            agent_name=agent_name,
            agent_id=me,
            task=str(inner.get("task", "")),
            success=success,
            result_summary=result_summary,
            findings=list(findings or []),
            recommendations=list(final_recommendations or []),
            open_items=list(open_items or []),
            filed_reports=filed_reports,
        )
        await coordinator.send(
            parent_id,
            {
                "id": f"report_{uuid.uuid4().hex[:8]}",
                "from": me,
                "content": report,
                "type": "completion",
                "priority": "high",
                "filed_report_ids": filed_report_ids,
            },
        )
        parent_notified = True

    await coordinator.set_status(me, "completed")
    if not parent_notified:
        # Silence here would leave a parent waiting on a report that is never coming.
        await notify_parent_on_terminal(coordinator, me, "completed")

    logger.info(
        "agent_finish: %s success=%s findings=%d filed_reports=%d parent_notified=%s",
        me,
        success,
        len(findings or []),
        len(filed_report_ids),
        parent_notified,
    )

    return json.dumps(
        {
            "success": True,
            "agent_completed": True,
            "parent_notified": parent_notified,
            "agent_id": me,
            "summary": result_summary,
            "filed_report_ids": filed_report_ids,
            "findings_count": len(findings or []),
            "open_items_count": len(open_items or []),
            "has_recommendations": bool(final_recommendations),
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def stop_agent(
    ctx: RunContextWrapper,
    target_agent_id: str,
    cascade: bool = True,
    reason: str = "",
) -> str:
    """Gracefully stop a running agent (and optionally its descendants).

    Uses the SDK's ``RunResultStreaming.cancel(mode="after_turn")`` so the
    target's current turn finishes — including saving items to its
    session — before the run loop honors the cancel. The agent's
    interactive outer loop parks as ``stopped``; later user/peer
    messages can wake it again.

    Use sparingly. Prefer ``send_message_to_agent`` (asking the agent
    to wrap up) for soft-stop scenarios. Reach for ``stop_agent`` when
    a child has gone off-track and won't self-correct.

    Args:
        target_agent_id: The 8-char id from ``view_agent_graph`` /
            ``create_agent``. Cannot stop yourself.
        cascade: If ``True`` (default), also stop every descendant of
            ``target_agent_id`` leaves-first. ``False`` stops only the
            target.
        reason: Optional human-readable reason for the stop, surfaced
            in logs and telemetry.
    """
    inner = _ctx(ctx)
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    if coordinator is None or me is None:
        return json.dumps(
            {"success": False, "error": "Agent coordinator or agent_id missing in context"},
            ensure_ascii=False,
            default=str,
        )
    if target_agent_id == me:
        return json.dumps(
            {
                "success": False,
                "error": "Cannot stop yourself; call agent_finish or finish_scan instead",
            },
            ensure_ascii=False,
            default=str,
        )
    _, statuses, _, _ = await coordinator.graph_snapshot()
    if target_agent_id not in statuses:
        return json.dumps(
            {"success": False, "error": f"Unknown agent_id: {target_agent_id}"},
            ensure_ascii=False,
            default=str,
        )

    current_status = statuses[target_agent_id]
    if current_status not in ACTIVE_STATUSES:
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"Agent {target_agent_id} is already '{current_status}'; "
                    "stop_agent only acts on running/waiting/paused agents — use "
                    "view_agent_graph to find still-active descendants and "
                    "stop them individually, or send_message_to_agent if you "
                    "want to wake this one with new instructions"
                ),
                "target_agent_id": target_agent_id,
                "current_status": current_status,
            },
            ensure_ascii=False,
            default=str,
        )

    if cascade:
        stopped = await coordinator.cancel_descendants_graceful(target_agent_id)
    else:
        await coordinator.request_stop(target_agent_id)
        stopped = [target_agent_id]

    # The stopper knows what it just did; anyone else waiting on those agents does not.
    async with coordinator._lock:
        orphaned = [aid for aid in stopped if coordinator.parent_of.get(aid) not in (None, me)]
    for aid in orphaned:
        await notify_parent_on_terminal(coordinator, aid, "stopped")

    logger.info(
        "stop_agent: target=%s cascade=%s reason=%r",
        target_agent_id,
        cascade,
        reason,
    )
    return json.dumps(
        {
            "success": True,
            "target_agent_id": target_agent_id,
            "cascade": cascade,
            "reason": reason,
            "note": "Cancellation is graceful — current turn completes first.",
        },
        ensure_ascii=False,
        default=str,
    )
