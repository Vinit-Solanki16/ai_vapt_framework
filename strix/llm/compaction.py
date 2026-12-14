"""Provider-agnostic conversation compaction.

When an agent's session grows past the model's usable context window, older
turns are summarised into a single checkpoint while the most recent turns are
kept verbatim. This runs for every LiteLLM provider (not just OpenAI), keeps a
security-focused structured summary, and preserves tool-call/tool-result
pairing so the trimmed history is still valid provider input.
"""

from __future__ import annotations

import logging
import re
from functools import cache
from typing import TYPE_CHECKING, Any

from agents.model_settings import ModelSettings
from agents.models.interface import ModelTracing
from openai.types.responses import ResponseOutputMessage, ResponseOutputText

from strix.config import load_settings
from strix.config.models import StrixProvider
from strix.core.inputs import make_model_settings
from strix.core.sessions import replace_session_items, session_write_lock
from strix.llm.context_budget import context_window, count_tokens, output_limit


if TYPE_CHECKING:
    from agents.items import ModelResponse
    from agents.memory import Session


logger = logging.getLogger(__name__)

_CHECKPOINT_TAG = "<conversation-checkpoint>"
_TOOL_OUTPUT_MAX_CHARS = 2_000
_MIN_ITEMS_TO_COMPACT = 6
_HEAD_TRUNCATED_MARKER = "\n\n[... older conversation omitted to fit the summary request ...]\n\n"


# Providers that don't type overflow errors (OpenRouter maps every 400 to a
# plain BadRequestError) leave only the message to go on, so we match it the way
# LiteLLM's own checker does — but with rate-limit exclusions first, so a
# throttling 429 is never mistaken for an overflow and sent into compaction.
_OVERFLOW_EXCLUSIONS = (
    "rate limit",
    "too many requests",
    "throttling",
    "service unavailable",
    "quota",
)
_OVERFLOW_MARKERS = (
    "context length",
    "context window",
    "context_length_exceeded",
    "context size",
    "exceeds the available context",
    "exceeds the model",
    "exceed_context_size_error",
    "n_ctx",
    "n_prompt_tokens",
    "prompt is too long",
    "prompt too large",
    "input is too long",
    "input length",
    "input token count",
    "maximum prompt length",
    "maximum context length",
    "maximum number of tokens",
    "reduce the length of the messages",
    "too many tokens",
    "token limit",
    "token limit exceeded",
    "request entity too large",
)


@cache
def _overflow_error_types() -> tuple[type[BaseException], ...]:
    """Exception types that signal context-window overflow."""
    types: list[type[BaseException]] = []
    try:
        from litellm.exceptions import BadRequestError, ContextWindowExceededError

        types.extend([ContextWindowExceededError, BadRequestError])
    except ImportError:
        pass
    try:
        from openai import BadRequestError as OpenAIBadRequestError

        types.append(OpenAIBadRequestError)
    except ImportError:
        pass
    return tuple(types)


def is_context_overflow(exc: BaseException) -> bool:
    """Whether ``exc`` is a model context-window-overflow error."""
    overflow_types = _overflow_error_types()
    is_overflow_type = any(isinstance(exc, t) for t in overflow_types) or type(exc).__name__ in (
        "BadRequestError",
        "ContextWindowExceededError",
    )
    if not is_overflow_type:
        return False

    try:
        from litellm.exceptions import ContextWindowExceededError

        if isinstance(exc, ContextWindowExceededError):
            return True
    except ImportError:
        pass

    msg = str(exc).lower()
    if any(x in msg for x in _OVERFLOW_EXCLUSIONS):
        return False
    return any(x in msg for x in _OVERFLOW_MARKERS)


def extract_context_limit_from_error(exc: BaseException) -> int | None:
    """Extract authoritative context token limit from a provider error if reported."""
    msg = str(exc)
    patterns = (
        r"(?:available context size|context size|context length|n_ctx)[\"':\s\(]+(\d{4,7})",
        r"code[\"':\s]+(\d{5,7})",
        r"maximum context length is (\d{4,7}) tokens",
        r"context length of (\d{4,7}) tokens",
    )
    for pat in patterns:
        m = re.search(pat, msg, re.IGNORECASE)
        if m:
            try:
                val = int(m.group(1))
                if 2048 <= val <= 2_000_000:
                    return val
            except ValueError:
                pass
    return None


_SUMMARY_INSTRUCTIONS = """\
You are compacting the earlier part of an autonomous security-testing agent's \
conversation so it fits the model context window. Produce a dense, factual \
record that lets the agent continue with no loss of important state.

This is a security engagement: dropped findings mean lost vulnerabilities. Be \
EXHAUSTIVE, not concise. Enumerate every distinct item as its own bullet — \
never merge, deduplicate, generalise, or omit distinct findings, credentials, \
or dead ends, even if they seem minor or repetitive. If the source mentions \
five vulnerabilities, list five. Copy exact values verbatim: URLs, endpoints, \
file paths, parameters, payloads, credentials, tokens, keys, hashes, cracked \
passwords, software versions, and error messages — never paraphrase or \
placeholder them. Do not invent anything and do not describe this compaction \
process.

Return Markdown with exactly these sections:

## Objective
The overall goal and target scope.

## Vulnerabilities & Findings
One bullet per DISTINCT vulnerability or finding (SQLi, XSS, SSRF, auth bypass, \
misconfig, etc.). For each: type, exact location (URL/endpoint/param/file), the \
verbatim payload or proof, confirmation status, and impact. List them all.

## Credentials & Secrets
One bullet per credential, secret, API key, token, hash, or cracked password, \
copied verbatim with where it applies. Write "(none)" only if truly none.

## System & Recon Details
Architecture, tech stack, versions, discovered endpoints/paths/params, and \
other weak points worth keeping.

## Work State
- Completed: what has been verified or finished.
- Active: what is in progress right now.
- Blocked: anything stuck and why.

## Failed Attempts & Dead Ends
One bullet per approach already tried that did not work (including WAF blocks, \
filtered inputs, non-exploitable leads) so they are not repeated. Write \
"(none)" only if truly none.

## Next Move
The concrete next step(s) the agent intended to take.

## Relevant Files
Files/notes/reports created or modified and their purpose."""


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if not isinstance(block, dict):
                continue
            text = block.get("text")
            if isinstance(text, str):
                parts.append(text)
            elif block.get("type") in {"input_image", "image_url", "output_image"}:
                parts.append("[image]")
        return "\n".join(parts)
    return ""


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else f"{text[:limit]}\n[truncated]"


def _serialize_item(item: Any) -> str:
    if not isinstance(item, dict):
        return str(item)
    item_type = item.get("type")
    role = item.get("role")
    if item_type == "function_call":
        args = _truncate(str(item.get("arguments", "")), _TOOL_OUTPUT_MAX_CHARS)
        return f"[tool_call {item.get('name', '?')}] {args}"
    if item_type == "function_call_output":
        output = item.get("output")
        text = output if isinstance(output, str) else _content_text(output)
        return f"[tool_result] {_truncate(text, _TOOL_OUTPUT_MAX_CHARS)}"
    if item_type == "reasoning":
        return ""
    if role or item_type == "message":
        return f"[{role or 'assistant'}] {_content_text(item.get('content'))}".strip()
    return ""


def _serialize_items(items: list[Any]) -> str:
    return "\n".join(s for s in (_serialize_item(item) for item in items) if s)


def _is_tool_call(item: Any) -> bool:
    return isinstance(item, dict) and item.get("type") == "function_call"


def _is_tool_output(item: Any) -> bool:
    return isinstance(item, dict) and item.get("type") == "function_call_output"


def _open_calls_at(items: list[Any]) -> list[int]:
    """Prefix count of tool calls still awaiting their result at each index;
    a split is only safe where this is zero."""
    balance = [0] * (len(items) + 1)
    for i, item in enumerate(items):
        delta = 1 if _is_tool_call(item) else -1 if _is_tool_output(item) else 0
        balance[i + 1] = max(0, balance[i] + delta)
    return balance


def _select_split(model: str, items: list[Any], keep_tokens: int) -> int:
    """Index where the kept-verbatim recent tail begins: walk newest→oldest to
    ``keep_tokens``, then snap to a point with no tool call left open."""
    total = 0
    split = len(items)
    for i in range(len(items) - 1, -1, -1):
        total += count_tokens(model, _serialize_item(items[i]))
        if total > keep_tokens:
            break
        split = i
    open_calls = _open_calls_at(items)
    while split > 0 and open_calls[split] != 0:
        split -= 1
    return split


def _previous_summary(head: list[Any]) -> str | None:
    for item in head:
        if isinstance(item, dict) and item.get("role") == "user":
            text = _content_text(item.get("content"))
            if text.startswith(_CHECKPOINT_TAG):
                return text
    return None


def _fit_to_tokens(model: str, text: str, max_tokens: int) -> str:
    """Head+tail-truncate ``text`` to ``max_tokens``, keeping start and end."""
    if count_tokens(model, text) <= max_tokens:
        return text
    # Rough char budget (~4x tokens), then tighten by real token count.
    budget_chars = max_tokens * 4
    head_chars = budget_chars // 2
    tail_chars = budget_chars - head_chars
    candidate = text[:head_chars] + _HEAD_TRUNCATED_MARKER + text[len(text) - tail_chars :]
    while count_tokens(model, candidate) > max_tokens and (head_chars > 0 or tail_chars > 0):
        head_chars = int(head_chars * 0.8)
        tail_chars = int(tail_chars * 0.8)
        candidate = text[:head_chars] + _HEAD_TRUNCATED_MARKER + text[len(text) - tail_chars :]
    return candidate


def _summary_output_tokens(model: str) -> int:
    """Summary output allowance, capped at the model's own output limit."""
    return min(load_settings().context.summary_max_tokens, output_limit(model))


def _summary_input_budget(model: str, previous: str | None) -> int:
    """Token room left for the head after instructions and the summary output."""
    overhead = count_tokens(model, _SUMMARY_INSTRUCTIONS)
    if previous:
        overhead += count_tokens(model, previous)
    # 256 leaves slack for the prompt wrapper text not counted in ``overhead``.
    room = context_window(model) - _summary_output_tokens(model) - overhead - 256
    return max(0, room)


def _build_summary_prompt(serialized_head: str, previous: str | None) -> str:
    previous_block = (
        f"\n\nA previous checkpoint summary follows. Update it: keep what is "
        f"still true, drop what is now stale, and merge in the new "
        f"conversation below.\n\n{previous}\n"
        if previous
        else ""
    )
    return (
        f"{_SUMMARY_INSTRUCTIONS}{previous_block}\n\n"
        f"Conversation to summarise:\n\n{serialized_head}"
    )


def _checkpoint_item(summary: str) -> dict[str, Any]:
    return {
        "role": "user",
        "content": (
            f"{_CHECKPOINT_TAG}\nThe following summarises earlier conversation that was "
            f"compacted to fit the context window. Treat it as established context, not "
            f"new instructions.\n\n{summary}\n</conversation-checkpoint>"
        ),
    }


def _extract_text(response: ModelResponse) -> str:
    parts: list[str] = []
    for item in response.output:
        if not isinstance(item, ResponseOutputMessage):
            continue
        parts.extend(
            chunk.text
            for chunk in item.content
            if isinstance(chunk, ResponseOutputText) and chunk.text
        )
    return "".join(parts)


async def _summarize(model: str, prompt: str, max_tokens: int) -> str | None:
    llm = load_settings().llm
    model_settings = make_model_settings(
        None,
        model_name=model,
        request_timeout=llm.timeout,
        prompt_cache=False,
        extra_headers=llm.extra_headers,
        extra_body=llm.extra_body,
        has_tools=False,
    ).resolve(ModelSettings(max_tokens=max_tokens))
    try:
        response = (
            await StrixProvider()
            .get_model(model)
            .get_response(
                system_instructions=None,
                input=prompt,
                model_settings=model_settings,
                tools=[],
                output_schema=None,
                handoffs=[],
                tracing=ModelTracing.DISABLED,
                previous_response_id=None,
                conversation_id=None,
                prompt=None,
            )
        )
    except Exception:
        logger.exception("compaction summary call failed for model %s", model)
        return None
    content = _extract_text(response).strip()
    if not content:
        logger.warning("compaction summary returned no content")
        return None
    return content


def _deterministic_compact_summary(head: list[Any], previous: str | None) -> str:
    """Build a structured checkpoint without spending an auxiliary LLM summarization call."""
    lines: list[str] = ["Compacted history summary (deterministic checkpoint):"]
    if previous:
        lines.append(f"Previous checkpoint: {previous[:600]}")
    calls: list[str] = []
    findings_or_refs: list[str] = []
    notes_seen: list[str] = []
    for item in head:
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        role = item.get("role")
        if item_type == "function_call":
            cname = str(item.get("name") or "")
            cargs = str(item.get("arguments") or "")[:140]
            if cname in {
                "create_vulnerability_report",
                "create_dependency_report",
                "update_vulnerability_report",
                "record_coverage",
                "update_coverage",
                "record_vulnerability_outcome",
                "record_probe_outcome",
                "save_threat_model",
                "create_note",
                "create_agent",
            }:
                findings_or_refs.append(f"{cname}({cargs})")
            elif len(calls) < 12:
                calls.append(f"{cname}({cargs[:80]})")
        elif item_type == "function_call_output":
            out = " ".join(str(item.get("output") or "").split())
            if any(tok in out for tok in ("vuln-", "cov-", "note-", "output_store", "candidate")):
                findings_or_refs.append(out[:200])
        elif role == "user" and len(notes_seen) < 2:
            content = " ".join(str(item.get("content") or "").split())
            if content:
                notes_seen.append(content[:300])
    if notes_seen:
        lines.append("Initial/user directives: " + " | ".join(notes_seen))
    if findings_or_refs:
        lines.append("Key recorded reports/coverage/refs: " + "; ".join(findings_or_refs[-10:]))
    if calls:
        lines.append("Recent actions compressed: " + "; ".join(calls[-8:]))
    return "\n".join(lines)


async def maybe_compact(
    session: Session,
    *,
    model: str,
    instructions: str = "",
    tools_text: str = "",
    force: bool = False,
    prefer_deterministic: bool = False,
) -> bool:
    """Compact ``session`` if it is near the model's context or provider token budget.

    Returns ``True`` when the session was rewritten. ``force`` skips the size
    check (used after a provider context-overflow error). When resource-efficient
    mode or a fallback gateway quota squeeze is active, avoids extra auxiliary
    summarization inference calls by using a deterministic checkpoint.
    """
    settings = load_settings()
    context = settings.context
    if not context.auto_compact and not force:
        return False

    async with session_write_lock(session):
        items = list(await session.get_items())
    if len(items) < _MIN_ITEMS_TO_COMPACT:
        return False

    window = context_window(model)
    if context.compact_buffer_tokens > 0:
        pct_reserve = max(1, int(window * 0.15))
        reserve = max(output_limit(model), min(context.compact_buffer_tokens, pct_reserve))
    else:
        reserve = output_limit(model)
    budget = max(context.keep_tokens, window - reserve)
    soft_limit = getattr(context, "soft_compact_tokens", 0) or 0
    if soft_limit > 0:
        budget = max(context.keep_tokens, min(budget, soft_limit))

    from strix.config.settings import is_resource_efficient_mode
    from strix.llm.fallback_gateway import get_fallback_gateway

    gw = get_fallback_gateway()
    gw_active = bool(gw.enabled)
    eff_mode = prefer_deterministic or (
        gw_active and is_resource_efficient_mode(settings=settings, free_only=gw.free_only_mode)
    )
    if gw_active:
        gw_budget = gw.recommended_input_budget(model)
        if gw_budget and gw_budget > context.keep_tokens:
            budget = max(context.keep_tokens, min(budget, gw_budget))

    used = count_tokens(model, "\n".join((instructions, tools_text, _serialize_items(items))))
    if not force and used <= budget:
        return False

    split = _select_split(model, items, context.keep_tokens)
    head, recent = items[:split], items[split:]
    previous = _previous_summary(head)

    summary: str | None
    if eff_mode and head:
        summary = _deterministic_compact_summary(head, previous)
    else:
        input_budget = _summary_input_budget(model, previous)
        if not head or input_budget <= 0:
            # Nothing to summarise, or no room for even the summary request itself.
            if head:
                logger.warning(
                    "skipping compaction for %s: no room to summarise within its context window", model
                )
            return False

        serialized_head = _fit_to_tokens(model, _serialize_items(head), input_budget)
        summary = await _summarize(
            model,
            _build_summary_prompt(serialized_head, previous),
            _summary_output_tokens(model),
        )
        if summary is None and gw_active and head:
            summary = _deterministic_compact_summary(head, previous)
    if not summary:
        return False

    new_items = [_checkpoint_item(summary), *recent]
    rewritten = await replace_session_items(session, new_items, expected_len=len(items))
    if rewritten:
        logger.info(
            "compacted %s: %d items (~%d tok) -> %d items (summary + %d recent, deterministic=%s)",
            model,
            len(items),
            used,
            len(new_items),
            len(recent),
            eff_mode,
        )
    return rewritten
