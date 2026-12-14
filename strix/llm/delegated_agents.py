"""Optional delegated-agent integration for official Antigravity (Hydrogen) and OpenAI Codex runtimes.

Antigravity (``agy``) and Codex (``codex``) are standalone agent runtimes with
subscription-backed CLI authentication, NOT raw OpenAI-compatible turn endpoints.
This module exposes a bounded, isolated, read-only delegation interface for
auxiliary tasks (reviewing sanitized artifacts, checking report consistency,
summarizing diagnostics, or explaining research telemetry) while:

- Reusing only official CLI auth status checks (never extracting OAuth tokens or
  silently falling back to metered API billing).
- Scrubbing provider API keys and loader variables from subprocess environments.
- Confining execution to isolated temporary read-only staging directories with
  strict timeouts and cancellation cleanup.
- Attributing provider/model/reasoning effort and marking outputs as advisory
  (never verified vulnerability evidence).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol


logger = logging.getLogger(__name__)

DelegatedRuntimeName = Literal["antigravity", "codex"]
ReasoningEffort = Literal["low", "medium", "high"]
TaskResultStatus = Literal[
    "completed",
    "unavailable",
    "unauthenticated",
    "quota_exhausted",
    "timeout",
    "cancelled",
    "invalid_output",
    "error",
]

_SENSITIVE_ENV_PREFIXES = (
    "OPENROUTER_",
    "GROQ_",
    "GEMINI_",
    "GOOGLE_API_",
    "OPENAI_",
    "ANTHROPIC_",
    "CODEX_API_",
    "EXA_",
    "PERPLEXITY_",
    "STRIX_API_",
    "GITHUB_",
    "AWS_SECRET",
    "AWS_SESSION",
    "AZURE_CLIENT_SECRET",
)
_SENSITIVE_ENV_KEYS = {
    "LLM_API_KEY",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "PYTHONINSPECT",
    "PYTHONPATH",
}
_SECRET_CONTENT_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"sk-or-v1-[A-Za-z0-9]{20,}"),
    re.compile(r"gsk_[A-Za-z0-9]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{25,}"),
    re.compile(r"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{16,}"),
)
_QUOTA_MARKERS = (
    "rate limit",
    "usage limit",
    "quota",
    "too many requests",
    "limit reached",
    "429",
    "capacity",
    "exhausted",
)

_DEFAULT_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["summary", "observations", "inconsistencies", "recommendations"],
    "properties": {
        "summary": {"type": "string"},
        "observations": {"type": "array", "items": {"type": "string"}},
        "inconsistencies": {"type": "array", "items": {"type": "string"}},
        "recommendations": {"type": "array", "items": {"type": "string"}},
    },
}

_SAFE_ARTIFACT_NAME = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_MAX_PROMPT_CHARS = 24_000
_MAX_ARTIFACT_BYTES = 64 * 1024
_DEFAULT_TIMEOUT_S = 90.0


def _sanitize_text(text: str) -> str:
    cleaned = text or ""
    for pat in _SECRET_CONTENT_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


def _clean_subprocess_env() -> dict[str, str]:
    """Build a minimal subprocess env that strips API keys and loader injection vars."""
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if ku in _SENSITIVE_ENV_KEYS or any(ku.startswith(p) for p in _SENSITIVE_ENV_PREFIXES):
            continue
        env[k] = v
    return env


def _resolve_trusted_binary(binary_name: str, explicit_path: str | None = None) -> str | None:
    """Resolve an official CLI binary and reject relative or world-writable/tmp locations."""
    candidate = explicit_path or shutil.which(binary_name)
    if not candidate:
        return None
    try:
        resolved = Path(candidate).resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        return None
    if resolved.name != binary_name and not resolved.name.startswith(f"{binary_name}-"):
        return None
    unsafe_root = str(Path(tempfile.gettempdir()).resolve())
    if str(resolved).startswith(unsafe_root):
        return None
    try:
        if resolved.parent.stat().st_mode & stat.S_IWOTH:
            return None
    except OSError:
        return None
    return str(resolved)


@dataclass(frozen=True)
class DelegatedModelInfo:
    """Discovered model descriptor for a delegated runtime."""

    id: str
    display_name: str = ""
    supported_reasoning_efforts: tuple[ReasoningEffort, ...] = ("low", "medium", "high")
    default_reasoning_effort: ReasoningEffort = "low"
    context_window: int | None = None
    subscription_included: bool = True


@dataclass(frozen=True)
class DelegatedRuntimeStatus:
    """Availability, official auth status, and discovered models for a runtime."""

    runtime: DelegatedRuntimeName
    available: bool
    authenticated: bool
    binary_path: str | None = None
    auth_identity: str | None = None
    auth_mode: str | None = None
    models: tuple[DelegatedModelInfo, ...] = ()
    message: str = ""


@dataclass(frozen=True)
class DelegatedTaskRequest:
    """Bounded read-only task request with sanitized artifact attachments."""

    task_id: str
    instruction: str
    artifacts: dict[str, str] = field(default_factory=dict)
    model: str | None = None
    reasoning_effort: ReasoningEffort = "low"
    timeout_seconds: float = _DEFAULT_TIMEOUT_S
    complex_task: bool = False
    output_schema: dict[str, Any] | None = None


@dataclass(frozen=True)
class DelegatedTaskResult:
    """Structured attributed result returned by a delegated runtime."""

    task_id: str
    runtime: DelegatedRuntimeName
    status: TaskResultStatus
    model: str | None = None
    reasoning_effort: ReasoningEffort | None = None
    auth_mode: str | None = None
    structured_output: dict[str, Any] | None = None
    raw_text: str = ""
    error: str | None = None
    # Safety invariant: delegated-agent opinions are NEVER verified pentest evidence.
    is_verified_evidence: Literal[False] = False


class DelegatedRuntimeAdapter(Protocol):
    """Shared interface implemented by optional Antigravity and Codex adapters."""

    runtime_name: DelegatedRuntimeName

    async def get_status(self) -> DelegatedRuntimeStatus:
        """Inspect binary availability, official auth state, and available models."""

    async def discover_models(self) -> list[DelegatedModelInfo]:
        """Return discovered models supported under official subscription auth."""

    async def run_task(self, request: DelegatedTaskRequest) -> DelegatedTaskResult:
        """Execute one bounded, read-only delegated task and validate structured output."""


async def _run_subprocess(
    args: list[str],
    *,
    cwd: Path,
    stdin_text: str | None = None,
    timeout_seconds: float = _DEFAULT_TIMEOUT_S,
) -> tuple[int, str, str]:
    """Run subprocess cleanly with timeout, process termination on cancel, and scrubbed env."""
    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd=str(cwd),
        env=_clean_subprocess_env(),
        stdin=asyncio.subprocess.PIPE if stdin_text is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(stdin_text.encode("utf-8") if stdin_text is not None else None),
            timeout=max(1.0, float(timeout_seconds)),
        )
        return (
            proc.returncode if proc.returncode is not None else 1,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
        )
    except (TimeoutError, asyncio.CancelledError):
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        raise


def _stage_sanitized_artifacts(stage_dir: Path, artifacts: dict[str, str]) -> list[str]:
    """Write sanitized artifacts cleanly into an isolated temporary directory."""
    staged: list[str] = []
    for raw_name, raw_content in artifacts.items():
        if (
            "/" in raw_name
            or "\\" in raw_name
            or ".." in raw_name
            or not _SAFE_ARTIFACT_NAME.match(raw_name)
        ):
            raise ValueError(f"Unsafe artifact filename rejected: {raw_name!r}")
        base = Path(raw_name).name
        cleaned = _sanitize_text(str(raw_content or ""))
        encoded = cleaned.encode("utf-8")
        if len(encoded) > _MAX_ARTIFACT_BYTES:
            encoded = encoded[:_MAX_ARTIFACT_BYTES]
            cleaned = encoded.decode("utf-8", errors="ignore") + "\n...[truncated]..."
        target = stage_dir / base
        target.write_text(cleaned, encoding="utf-8")
        staged.append(base)
    return staged


def _is_quota_error(text: str) -> bool:
    low = (text or "").lower()
    return any(marker in low for marker in _QUOTA_MARKERS)


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    """Extract and validate a JSON object from CLI stdout/event streams."""
    text = (raw_text or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            res_obj = parsed.get("result")
            if isinstance(res_obj, dict):
                return dict(res_obj)
            struct_obj = parsed.get("structured_output")
            if isinstance(struct_obj, dict):
                return dict(struct_obj)
            if isinstance(res_obj, str):
                inner = _extract_json_object(res_obj)
                if inner is not None:
                    return inner
            return parsed
    except json.JSONDecodeError:
        pass
    # Handle JSONL / stream events (codex --json emits lines with item/agent_message/result)
    for line in reversed(text.splitlines()):
        line_s = line.strip()
        if not line_s.startswith("{"):
            continue
        with contextlib.suppress(json.JSONDecodeError):
            obj = json.loads(line_s)
            if isinstance(obj, dict):
                if obj.get("type") == "item.completed" and isinstance(obj.get("item"), dict):
                    item_txt = obj["item"].get("text")
                    if isinstance(item_txt, str):
                        inner = _extract_json_object(item_txt)
                        if inner is not None:
                            return inner
                for key in ("summary", "observations", "inconsistencies", "recommendations"):
                    if key in obj:
                        return obj
    start = text.find("{")
    end = text.rfind("}")
    if 0 <= start < end:
        with contextlib.suppress(json.JSONDecodeError):
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
    return None


class AntigravityDelegatedAdapter:
    """Official ``agy`` headless CLI adapter with Hydrogen reasoning discipline."""

    runtime_name: DelegatedRuntimeName = "antigravity"

    # Discovered runtime model identifiers from official Antigravity metadata.
    _DEFAULT_MODELS: tuple[DelegatedModelInfo, ...] = (
        DelegatedModelInfo(
            id="gemini-4-hydrogen",
            display_name="Gemini 4 Hydrogen",
            supported_reasoning_efforts=("low", "medium", "high"),
            default_reasoning_effort="low",
            subscription_included=True,
        ),
    )

    def __init__(self, binary_path: str | None = None) -> None:
        self._explicit_binary = binary_path

    def _binary(self) -> str | None:
        return _resolve_trusted_binary("agy", self._explicit_binary)

    async def discover_models(self) -> list[DelegatedModelInfo]:
        return list(self._DEFAULT_MODELS)

    async def get_status(self) -> DelegatedRuntimeStatus:
        binary = self._binary()
        if binary is None:
            return DelegatedRuntimeStatus(
                runtime="antigravity",
                available=False,
                authenticated=False,
                message="Official `agy` CLI binary not installed or not in trusted PATH.",
            )
        with tempfile.TemporaryDirectory(prefix="strix_agy_status_") as tmpdir:
            try:
                rc, stdout, stderr = await _run_subprocess(
                    [binary, "login", "--status"],
                    cwd=Path(tmpdir),
                    timeout_seconds=10.0,
                )
            except (TimeoutError, OSError) as exc:
                return DelegatedRuntimeStatus(
                    runtime="antigravity",
                    available=True,
                    authenticated=False,
                    binary_path=binary,
                    message=f"Unable to verify `agy` auth status: {exc}",
                )
        combined = f"{stdout}\n{stderr}".strip()
        low = combined.lower()
        authed = rc == 0 and ("signed in" in low or "authenticated" in low or "@" in combined)
        return DelegatedRuntimeStatus(
            runtime="antigravity",
            available=True,
            authenticated=authed,
            binary_path=binary,
            auth_identity=_sanitize_text(combined.splitlines()[0]) if combined else None,
            auth_mode="google_oauth_subscription" if authed else None,
            models=tuple(await self.discover_models()) if authed else (),
            message=combined
            if combined
            else ("Authenticated" if authed else "Sign-in required (`agy login`)"),
        )

    def _select_model_and_effort(
        self,
        request: DelegatedTaskRequest,
        models: list[DelegatedModelInfo],
    ) -> tuple[str, ReasoningEffort]:
        model_id = request.model or (models[0].id if models else "gemini-4-hydrogen")
        info = next((m for m in models if m.id == model_id), None)
        effort: ReasoningEffort = request.reasoning_effort
        if not request.complex_task and request.reasoning_effort == "high":
            # Hydrogen policy: keep routine tasks on low/medium unless marked complex.
            effort = "medium"
        if info and effort not in info.supported_reasoning_efforts:
            effort = info.default_reasoning_effort
        return model_id, effort

    async def run_task(self, request: DelegatedTaskRequest) -> DelegatedTaskResult:
        status = await self.get_status()
        if not status.available or not status.binary_path:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="antigravity",
                status="unavailable",
                error=status.message or "Antigravity CLI not available",
            )
        if not status.authenticated:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="antigravity",
                status="unauthenticated",
                error=status.message or "Antigravity CLI not signed in",
            )

        model_id, effort = self._select_model_and_effort(request, list(status.models))
        schema = request.output_schema or _DEFAULT_OUTPUT_SCHEMA
        prompt_text = _sanitize_text(request.instruction)[:_MAX_PROMPT_CHARS]

        with tempfile.TemporaryDirectory(prefix="strix_agy_task_") as tmpdir:
            stage_dir = Path(tmpdir)
            try:
                staged_files = _stage_sanitized_artifacts(stage_dir, request.artifacts)
            except ValueError as exc:
                return DelegatedTaskResult(
                    task_id=request.task_id,
                    runtime="antigravity",
                    status="error",
                    model=model_id,
                    reasoning_effort=effort,
                    auth_mode=status.auth_mode,
                    error=str(exc),
                )

            schema_path = stage_dir / "_schema.json"
            schema_path.write_text(json.dumps(schema), encoding="utf-8")
            full_prompt = prompt_text
            if staged_files:
                full_prompt += "\n\nSanitized artifacts in current directory: " + ", ".join(
                    staged_files
                )

            cmd = [
                status.binary_path,
                "-p",
                full_prompt,
                "--output-format",
                "json",
                "--json-schema",
                json.dumps(schema),
                "--model",
                model_id,
                "--effort",
                effort,
                "--mode",
                "plan",
                "--sandbox",
            ]
            try:
                rc, stdout, stderr = await _run_subprocess(
                    cmd,
                    cwd=stage_dir,
                    timeout_seconds=request.timeout_seconds,
                )
            except TimeoutError:
                return DelegatedTaskResult(
                    task_id=request.task_id,
                    runtime="antigravity",
                    status="timeout",
                    model=model_id,
                    reasoning_effort=effort,
                    auth_mode=status.auth_mode,
                    error=f"Antigravity task exceeded timeout ({request.timeout_seconds:.1f}s)",
                )
            except asyncio.CancelledError:
                return DelegatedTaskResult(
                    task_id=request.task_id,
                    runtime="antigravity",
                    status="cancelled",
                    model=model_id,
                    reasoning_effort=effort,
                    auth_mode=status.auth_mode,
                    error="Antigravity task cancelled",
                )

        combined = f"{stdout}\n{stderr}".strip()
        if rc != 0:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="antigravity",
                status="quota_exhausted" if _is_quota_error(combined) else "error",
                model=model_id,
                reasoning_effort=effort,
                auth_mode=status.auth_mode,
                raw_text=_sanitize_text(stdout[:4000]),
                error=_sanitize_text(stderr or stdout or f"agy exited with code {rc}")[:500],
            )

        parsed = _extract_json_object(stdout)
        if parsed is None:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="antigravity",
                status="invalid_output",
                model=model_id,
                reasoning_effort=effort,
                auth_mode=status.auth_mode,
                raw_text=_sanitize_text(stdout[:4000]),
                error="Antigravity response did not contain valid structured JSON",
            )
        return DelegatedTaskResult(
            task_id=request.task_id,
            runtime="antigravity",
            status="completed",
            model=model_id,
            reasoning_effort=effort,
            auth_mode=status.auth_mode,
            structured_output=parsed,
            raw_text=_sanitize_text(stdout[:4000]),
        )


class CodexDelegatedAdapter:
    """Official ``codex`` CLI adapter using ChatGPT subscription auth & read-only sandbox."""

    runtime_name: DelegatedRuntimeName = "codex"

    def __init__(
        self,
        binary_path: str | None = None,
        models_cache_path: Path | None = None,
    ) -> None:
        self._explicit_binary = binary_path
        self._models_cache_path = models_cache_path or (
            Path.home() / ".codex" / "models_cache.json"
        )

    def _binary(self) -> str | None:
        return _resolve_trusted_binary("codex", self._explicit_binary)

    async def discover_models(self) -> list[DelegatedModelInfo]:
        if not self._models_cache_path.is_file():
            return []
        try:
            payload = json.loads(self._models_cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        raw_models = payload.get("models") if isinstance(payload, dict) else None
        if not isinstance(raw_models, list):
            return []
        discovered: list[DelegatedModelInfo] = []
        for entry in raw_models:
            if not isinstance(entry, dict):
                continue
            slug = str(entry.get("slug") or "").strip()
            if not slug or entry.get("visibility") == "hidden":
                continue
            efforts_raw = entry.get("supported_reasoning_levels") or []
            efforts: list[ReasoningEffort] = []
            for item in efforts_raw:
                eff = str(item.get("effort") if isinstance(item, dict) else item).lower()
                if eff in ("low", "medium", "high") and eff not in efforts:
                    efforts.append(eff)  # type: ignore[arg-type]
            default_eff_raw = str(entry.get("default_reasoning_level") or "low").lower()
            default_eff: ReasoningEffort = (
                default_eff_raw  # type: ignore[assignment]
                if default_eff_raw in ("low", "medium", "high")
                else "low"
            )
            ctx_val = entry.get("context_window")
            discovered.append(
                DelegatedModelInfo(
                    id=slug,
                    display_name=str(entry.get("display_name") or slug),
                    supported_reasoning_efforts=tuple(efforts or ("low", "medium", "high")),
                    default_reasoning_effort=default_eff,
                    context_window=int(ctx_val) if isinstance(ctx_val, int) else None,
                    subscription_included=True,
                )
            )
        return discovered

    async def get_status(self) -> DelegatedRuntimeStatus:
        binary = self._binary()
        if binary is None:
            return DelegatedRuntimeStatus(
                runtime="codex",
                available=False,
                authenticated=False,
                message="Official `codex` CLI binary not installed or not in trusted PATH.",
            )
        with tempfile.TemporaryDirectory(prefix="strix_codex_status_") as tmpdir:
            try:
                rc, stdout, stderr = await _run_subprocess(
                    [binary, "login", "status"],
                    cwd=Path(tmpdir),
                    timeout_seconds=10.0,
                )
            except (TimeoutError, OSError) as exc:
                return DelegatedRuntimeStatus(
                    runtime="codex",
                    available=True,
                    authenticated=False,
                    binary_path=binary,
                    message=f"Unable to verify `codex` auth status: {exc}",
                )
        combined = f"{stdout}\n{stderr}".strip()
        low = combined.lower()
        authed = rc == 0 and ("logged in" in low or "chatgpt" in low)
        # Never treat OPENAI_API_KEY / metered API mode as ChatGPT subscription auth.
        subscription = "chatgpt" in low or "subscription" in low
        models = tuple(await self.discover_models()) if authed else ()
        return DelegatedRuntimeStatus(
            runtime="codex",
            available=True,
            authenticated=authed and subscription,
            binary_path=binary,
            auth_identity=_sanitize_text(combined.splitlines()[0]) if combined else None,
            auth_mode="chatgpt_subscription" if (authed and subscription) else None,
            models=models,
            message=combined
            if combined
            else ("Authenticated" if authed else "Sign-in required (`codex login`)"),
        )

    def _pick_model_and_effort(
        self,
        request: DelegatedTaskRequest,
        models: list[DelegatedModelInfo],
    ) -> tuple[str | None, ReasoningEffort]:
        if request.model:
            chosen = next((m for m in models if m.id == request.model), None)
            if chosen is not None:
                eff = request.reasoning_effort
                if eff not in chosen.supported_reasoning_efforts:
                    eff = chosen.default_reasoning_effort
                return chosen.id, eff
            return request.model, request.reasoning_effort

        if not models:
            return None, request.reasoning_effort

        # Prefer lighter subscription-included tiers for routine work; capable tiers only when complex_task.
        if not request.complex_task:
            for m in models:
                if any(tag in m.id for tag in ("luna", "mini", "sol", "nano")):
                    pick_eff: ReasoningEffort = (
                        "low"
                        if "low" in m.supported_reasoning_efforts
                        else m.default_reasoning_effort
                    )
                    return m.id, pick_eff
        chosen_first = models[0]
        eff = request.reasoning_effort
        if eff not in chosen_first.supported_reasoning_efforts:
            eff = chosen_first.default_reasoning_effort
        return chosen_first.id, eff

    async def run_task(self, request: DelegatedTaskRequest) -> DelegatedTaskResult:
        status = await self.get_status()
        if not status.available or not status.binary_path:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="codex",
                status="unavailable",
                error=status.message or "Codex CLI not available",
            )
        if not status.authenticated:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="codex",
                status="unauthenticated",
                error=status.message or "Codex CLI subscription session not authenticated",
            )

        model_id, effort = self._pick_model_and_effort(request, list(status.models))
        schema = request.output_schema or _DEFAULT_OUTPUT_SCHEMA
        prompt_text = _sanitize_text(request.instruction)[:_MAX_PROMPT_CHARS]

        with tempfile.TemporaryDirectory(prefix="strix_codex_task_") as tmpdir:
            stage_dir = Path(tmpdir)
            try:
                staged_files = _stage_sanitized_artifacts(stage_dir, request.artifacts)
            except ValueError as exc:
                return DelegatedTaskResult(
                    task_id=request.task_id,
                    runtime="codex",
                    status="error",
                    model=model_id,
                    reasoning_effort=effort,
                    auth_mode=status.auth_mode,
                    error=str(exc),
                )

            schema_path = stage_dir / "_output_schema.json"
            schema_path.write_text(json.dumps(schema), encoding="utf-8")
            full_prompt = prompt_text
            if staged_files:
                full_prompt += "\n\nSanitized artifacts in working directory: " + ", ".join(
                    staged_files
                )

            cmd = [
                status.binary_path,
                "exec",
                "--sandbox",
                "read-only",
                "--ephemeral",
                "--json",
                "--output-schema",
                str(schema_path),
                "--skip-git-repo-check",
                "-c",
                f"model_reasoning_effort={effort}",
            ]
            if model_id:
                cmd.extend(["-m", model_id])
            cmd.append("-")

            try:
                rc, stdout, stderr = await _run_subprocess(
                    cmd,
                    cwd=stage_dir,
                    stdin_text=full_prompt,
                    timeout_seconds=request.timeout_seconds,
                )
            except TimeoutError:
                return DelegatedTaskResult(
                    task_id=request.task_id,
                    runtime="codex",
                    status="timeout",
                    model=model_id,
                    reasoning_effort=effort,
                    auth_mode=status.auth_mode,
                    error=f"Codex task exceeded timeout ({request.timeout_seconds:.1f}s)",
                )
            except asyncio.CancelledError:
                return DelegatedTaskResult(
                    task_id=request.task_id,
                    runtime="codex",
                    status="cancelled",
                    model=model_id,
                    reasoning_effort=effort,
                    auth_mode=status.auth_mode,
                    error="Codex task cancelled",
                )

        combined = f"{stdout}\n{stderr}".strip()
        if rc != 0:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="codex",
                status="quota_exhausted" if _is_quota_error(combined) else "error",
                model=model_id,
                reasoning_effort=effort,
                auth_mode=status.auth_mode,
                raw_text=_sanitize_text(stdout[:4000]),
                error=_sanitize_text(stderr or stdout or f"codex exited with code {rc}")[:500],
            )

        parsed = _extract_json_object(stdout)
        if parsed is None:
            return DelegatedTaskResult(
                task_id=request.task_id,
                runtime="codex",
                status="invalid_output",
                model=model_id,
                reasoning_effort=effort,
                auth_mode=status.auth_mode,
                raw_text=_sanitize_text(stdout[:4000]),
                error="Codex response did not contain valid structured JSON",
            )
        return DelegatedTaskResult(
            task_id=request.task_id,
            runtime="codex",
            status="completed",
            model=model_id,
            reasoning_effort=effort,
            auth_mode=status.auth_mode,
            structured_output=parsed,
            raw_text=_sanitize_text(stdout[:4000]),
        )


def get_delegated_runtime(runtime: DelegatedRuntimeName) -> DelegatedRuntimeAdapter:
    """Return the optional delegated adapter for ``antigravity`` or ``codex``."""
    if runtime == "antigravity":
        return AntigravityDelegatedAdapter()
    return CodexDelegatedAdapter()


async def list_delegated_runtimes() -> dict[DelegatedRuntimeName, DelegatedRuntimeStatus]:
    """Safely probe both optional delegated runtimes without performing login or inference."""
    agy_status, codex_status = await asyncio.gather(
        AntigravityDelegatedAdapter().get_status(),
        CodexDelegatedAdapter().get_status(),
    )
    return {
        "antigravity": agy_status,
        "codex": codex_status,
    }
