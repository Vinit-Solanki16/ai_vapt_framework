"""Centralized quota-aware AI provider fallback gateway and credential vault.

Inspired by QuantMind AI's multi-provider gateway (``aiProviders.ts`` /
``aiModelDiscovery.ts``), adapted for AI-VAPT 1.0:

- Reads authorized OpenRouter, Groq, and Gemini credentials from runtime
  configuration, environment variables, and (read-only) the configured XLSX
  credential spreadsheet without ever logging or persisting raw API keys.
- Tracks quotas and cooldowns at actual account / organization / project scope
  (``quota_scope_group``) — never rotating keys to bypass provider limits.
- Strictly enforces ``free_only_mode`` when running on free-tier models so paid
  models are never silently selected.
- Shares cooldown, daily-quota exhaustion, circuit-breaker state, and a
  lightweight concurrency gate across the root agent and all specialist
  subagents so an exhausted bucket is never hammered by parallel agents.
- Performs safe inference-boundary provider/model switching without restarting
  the assessment or losing session / GAP-1 / GAP-2 state.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from strix.config import codex
from strix.llm.compaction import is_context_overflow


logger = logging.getLogger(__name__)

DEFAULT_XLSX_PATH = "/mnt/d/Google_Drive/API/API_KEYS.xlsx"
DEFAULT_FAILOVER_ORDER: tuple[str, ...] = ("openrouter", "groq", "google")
ALWAYS_PAID_PROVIDERS: frozenset[str] = frozenset({"openai", "anthropic"})

_OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models"
_OPENROUTER_AUTH_URL = "https://openrouter.ai/api/v1/auth/key"
_GROQ_MODELS_URL = "https://api.groq.com/openai/v1/models"
_GEMINI_MODELS_URL = "https://generativelanguage.googleapis.com/v1beta/models"

_NON_CHAT_MODEL_RE = re.compile(
    r"(whisper|tts|playai|orpheus|embedding|embed|moderation|dall-e|imagen|veo|"
    r"sora|aqa|babbage|davinci|audio|transcribe|realtime|prompt-guard|safeguard|"
    r"lyria|deep-research|computer-use|-image\b|toolcall)",
    re.IGNORECASE,
)

_DAILY_QUOTA_MARKERS: tuple[str, ...] = (
    "free-models-per-day",
    "openrouter_free_tier_daily",
    "daily reset",
    "daily limit",
    "insufficient_quota",
    "exceeded your current quota",
    "requests per day",
    "tokens per day",
    "rpd",
)

_ORG_RESTRICTED_MARKERS: tuple[str, ...] = (
    "organization has been restricted",
    "organization_restricted",
    "account has been suspended",
    "account_suspended",
)

_MODEL_UNAVAILABLE_MARKERS: tuple[str, ...] = (
    "model_decommissioned",
    "model_not_found",
    "does not exist or you do not have access",
    "no endpoints found",
    "not a valid model",
    "no longer available to new users",
    "unsupported api version",
    '"status": "not_found"',
)

_RETIRED_MODEL_MARKERS: tuple[str, ...] = (
    "no longer available to new users",
    "model_decommissioned",
    "not a valid model",
    "deprecated",
    "has been shut down",
)

_SAFETY_REFUSAL_MARKERS: tuple[str, ...] = (
    "content_filter",
    "safety refusal",
    "safety policy",
    "blocked by safety",
    "prohibited_content",
)

_CIRCUIT_FAILURE_THRESHOLD = 3
_CIRCUIT_COOLDOWN_SECONDS = 90.0
_DEFAULT_MAX_COOLDOWN_WAIT_S = 60.0
_MODEL_CATALOG_TTL_S = 900.0
_MODEL_404_COOLDOWN_SECONDS = 86_400.0
_DEFAULT_AVAILABILITY_CACHE_FILE = "~/.strix/model_availability.json"

# Curated free-tier priority preferences (used to rank live discovered models)
_PREFERRED_OPENROUTER_FREE: tuple[str, ...] = (
    "nvidia/nemotron-3.5-super-vl:free",
    "nvidia/nemotron-3.5-lightning:free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "google/gemma-4-31b-it:free",
    "google/gemma-4-26b-a4b-it:free",
    "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
    "meta-llama/llama-3.3-70b-instruct:free",
    "openrouter/free",
)

_PREFERRED_GROQ_FREE: tuple[str, ...] = (
    "llama-3.3-70b-versatile",
    "openai/gpt-oss-120b",
    "qwen/qwen3.8-27b",
    "qwen/qwen3-32b",
    "openai/gpt-oss-20b",
    "llama-3.1-8b-instant",
)

_PREFERRED_GOOGLE_FREE: tuple[str, ...] = (
    "gemini-flash-latest",
    "gemini-3.5-flash-lite",
    "gemini-3.8-flash",
    "gemini-3.1-flash-lite",
    "gemini-4-hydrogen",
    "gemini-flash-lite-latest",
    "gemini-3.5-flash",
)

_DEPRECATED_GOOGLE_MODELS: frozenset[str] = frozenset(
    {
        "gemini-2.5-flash",
        "gemini-2.5-flash-lite",
        "gemini-2.0-flash",
        "gemini-2.0-flash-lite",
        "gemini-1.5-flash",
        "gemini-1.5-pro",
    }
)

# Providers that are paid by default unless a free-tier model is explicitly confirmed
_GROQ_KNOWN_FREE_CHAT_RE = re.compile(
    r"^(llama-3\.1-|llama-3\.3-|llama3-|mixtral-|gemma2?-|qwen|openai/gpt-oss-|"
    r"deepseek-r1-distill-|meta-llama/llama-4-|moonshotai/)",
    re.IGNORECASE,
)

_GEMINI_FREE_FLASH_RE = re.compile(
    r"^(?:gemini-(?:flash(?:-lite)?-latest|(?:1\.5|2\.0|2\.5|3\.0|3\.1|3\.5|3\.6|3\.7|3\.8)-flash(?:-lite|-8b)?(?:-preview.*)?)|gemini-4-hydrogen)$",
    re.IGNORECASE,
)


class AllProvidersExhaustedError(RuntimeError):
    """Raised when every compatible free provider/model is unavailable or exhausted."""

    def __init__(
        self,
        message: str,
        *,
        earliest_retry_at: float | None = None,
        reasons: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.earliest_retry_at = earliest_retry_at
        self.reasons = reasons or []


@dataclass
class CredentialRecord:
    """In-memory credential metadata; secret stays strictly in ``_secret``."""

    cred_id: str
    provider: str
    account_label: str
    _secret: str
    quota_scope_group: str
    source: str = "xlsx"
    status: str = "UNVERIFIED"  # UNVERIFIED | HEALTHY | AUTH_FAILED | ORG_RESTRICTED
    last_error: str | None = None
    daily_remaining: int | None = None
    daily_limit: int | None = None
    last_checked_at: float = 0.0

    @property
    def secret(self) -> str:
        return self._secret

    def __repr__(self) -> str:  # pragma: no cover - defensive redaction
        return (
            f"CredentialRecord(cred_id={self.cred_id!r}, provider={self.provider!r}, "
            f"scope={self.quota_scope_group!r}, status={self.status!r})"
        )


@dataclass
class DiscoveredModel:
    provider: str
    litellm_model: str
    raw_id: str
    pricing_tier: str  # CONFIRMED_FREE | FREE_TIER_ELIGIBLE | PAID | UNKNOWN
    context_length: int
    supports_tools: bool = True
    supports_images: bool = False
    supports_structured_output: bool = True
    max_output_tokens: int = 8_192


@dataclass
class QuotaLimitInfo:
    """Observed or conservative provider/model quota limits and sliding-window state."""

    tpm_limit: int | None = None
    itpm_limit: int | None = None
    tpd_limit: int | None = None
    rpm_limit: int | None = None
    rpd_limit: int | None = None
    max_request_tokens: int | None = None
    remaining_tokens: int | None = None
    remaining_requests: int | None = None
    tokens_reset_at: float | None = None
    requests_reset_at: float | None = None
    updated_at: float = 0.0


@dataclass(frozen=True)
class RequestEnvelope:
    """Estimated resource footprint of an outbound LLM request before dispatch."""

    estimated_input_tokens: int
    reserved_output_tokens: int
    estimated_total_tokens: int
    system_tokens: int = 0
    history_tokens: int = 0
    tool_schema_tokens: int = 0
    output_schema_tokens: int = 0
    multimodal_tokens: int = 0
    formatting_overhead_tokens: int = 0
    needs_tools: bool = False
    needs_images: bool = False
    needs_structured_output: bool = False
    reasoning_effort: str | None = None


@dataclass
class QuotaBucketState:
    provider: str
    scope_group: str
    cooldown_until: float | None = None
    daily_exhausted_until: float | None = None
    consecutive_failures: int = 0
    circuit_open_until: float | None = None
    last_429_count: int = 0
    last_error: str | None = None
    rpm_timestamps: list[float] = field(default_factory=list)
    token_events: list[tuple[float, int, int]] = field(default_factory=list)
    inflight_reservations: dict[str, tuple[float, int, int, str]] = field(default_factory=dict)
    limits: QuotaLimitInfo = field(default_factory=QuotaLimitInfo)


@dataclass(frozen=True)
class ResolvedRoute:
    provider: str
    model: str
    api_key: str | None
    api_base: str | None
    cred_id: str | None
    scope_group: str
    context_window: int
    supports_images: bool
    is_fallback: bool
    reason: str | None = None


@dataclass(frozen=True)
class ClassifiedError:
    category: str
    retryable_same_model: bool
    triggers_fallback: bool
    status_code: int | None = None
    retry_after_s: float | None = None
    reset_epoch_s: float | None = None
    is_model_level_only: bool = False
    observed_tpm_limit: int | None = None
    observed_itpm_limit: int | None = None
    observed_tpd_limit: int | None = None
    observed_rpm_limit: int | None = None
    observed_rpd_limit: int | None = None
    observed_max_request_tokens: int | None = None
    requested_tokens: int | None = None
    message: str = ""


def normalize_provider(provider: str | None, model_name: str | None = None) -> str:
    """Normalize provider identifier across UI/CLI/LiteLLM spellings."""
    raw = (provider or "").strip().lower()
    if raw in ("gemini", "google", "google_ai_studio"):
        return "google"
    if raw in (
        "openrouter",
        "groq",
        "openai",
        "anthropic",
        "ollama",
        "cloud_hosted",
        "custom_cloud",
        "custom",
    ):
        return raw

    m = (model_name or "").strip().lower()
    if m.startswith("openrouter/"):
        return "openrouter"
    if m.startswith("groq/"):
        return "groq"
    if m.startswith(("gemini/", "google/")):
        return "google"
    if m.startswith("anthropic/") or "claude" in m:
        return "anthropic"
    if m.startswith("ollama/"):
        return "ollama"
    if m.startswith("openai/"):
        return "openai"
    return raw or "openrouter"


def to_litellm_model(provider: str, raw_model: str) -> str:
    """Normalize a model name for LiteLLM routing."""
    prov = normalize_provider(provider, raw_model)
    m = (raw_model or "").strip()
    if not m:
        if prov == "openrouter":
            return "openrouter/nvidia/nemotron-3.5-super-vl:free"
        if prov == "groq":
            return "groq/openai/gpt-oss-120b"
        if prov == "google":
            return "gemini/gemini-flash-latest"
        return "openrouter/nvidia/nemotron-3.5-super-vl:free"

    if prov == "openrouter":
        from strix.llm.router import format_openrouter_model

        return format_openrouter_model(m)
    if prov == "groq":
        return m if m.startswith("groq/") else f"groq/{m}"
    if prov == "google":
        bare = m.removeprefix("google/").removeprefix("gemini/")
        return f"gemini/{bare}"
    if prov == "openai":
        return m if m.startswith("openai/") else f"openai/{m}"
    if prov == "anthropic":
        return m if m.startswith("anthropic/") else f"anthropic/{m}"
    return m


def bare_model_id(model_name: str) -> str:
    """Strip routing prefixes to obtain the upstream model identifier."""
    m = (model_name or "").strip()
    for prefix in (
        "openrouter/openrouter/",
        "openrouter/",
        "groq/",
        "gemini/",
        "google/",
        "openai/",
        "anthropic/",
    ):
        if m.startswith(prefix):
            if prefix == "openrouter/openrouter/":
                return "openrouter/" + m[len(prefix) :]
            return m[len(prefix) :]
    return m


def classify_model_pricing_tier(
    provider: str, model_id: str, pricing: dict[str, Any] | None = None
) -> str:
    """Classify pricing tier strictly; paid or unverified models are never marked free."""
    prov = normalize_provider(provider, model_id)
    bare = bare_model_id(model_id).lower()

    if prov in ALWAYS_PAID_PROVIDERS:
        return "PAID"
    if prov == "ollama":
        return "CONFIRMED_FREE"
    if prov == "openrouter":
        if isinstance(pricing, dict) and pricing:
            try:
                raw_p = pricing.get("prompt")
                raw_c = pricing.get("completion")
                p = float(raw_p) if raw_p is not None else -1.0
                c = float(raw_c) if raw_c is not None else -1.0
                if p == 0.0 and c == 0.0:
                    return "CONFIRMED_FREE"
                if p > 0.0 or c > 0.0:
                    return "PAID"
            except (TypeError, ValueError):
                pass
        if bare.endswith(":free") or bare == "openrouter/free":
            return "CONFIRMED_FREE"
        return "UNKNOWN"
    if prov == "groq":
        if _NON_CHAT_MODEL_RE.search(bare) or bare == "allam-2-7b":
            return "UNKNOWN"
        if _GROQ_KNOWN_FREE_CHAT_RE.match(bare):
            return "FREE_TIER_ELIGIBLE"
        return "UNKNOWN"
    if prov == "google":
        if _NON_CHAT_MODEL_RE.search(bare):
            return "UNKNOWN"
        if "pro" in bare or "ultra" in bare:
            return "PAID"
        if _GEMINI_FREE_FLASH_RE.match(bare):
            return "FREE_TIER_ELIGIBLE"
        return "UNKNOWN"
    return "UNKNOWN"


def is_model_allowed_free_only(
    provider: str,
    model_id: str,
    *,
    free_only_mode: bool = True,
    pricing: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Return ``(allowed, reason)`` under Free-Only AI policy."""
    if not free_only_mode:
        return True, ""
    prov = normalize_provider(provider, model_id)
    if _NON_CHAT_MODEL_RE.search(bare_model_id(model_id)):
        return (
            False,
            f"Model '{model_id}' is non-chat/tool-call-only and excluded for agent workflows.",
        )
    if prov in ALWAYS_PAID_PROVIDERS:
        return False, f"Free-Only policy blocks paid provider '{prov}'."
    tier = classify_model_pricing_tier(prov, model_id, pricing=pricing)
    if tier in ("CONFIRMED_FREE", "FREE_TIER_ELIGIBLE"):
        return True, ""
    return False, f"Free-Only policy blocks model '{model_id}' (tier={tier})."


def infer_free_only_mode(provider: str, model_name: str | None) -> bool:
    """Respect explicit STRIX_FREE_ONLY env, else default True when starting on a free model."""
    env_val = (os.environ.get("STRIX_FREE_ONLY") or "").strip().lower()
    if env_val in ("1", "true", "yes", "on"):
        return True
    if env_val in ("0", "false", "no", "off"):
        return False
    prov = normalize_provider(provider, model_name)
    if prov in ALWAYS_PAID_PROVIDERS:
        return False
    if not model_name:
        return True
    tier = classify_model_pricing_tier(prov, model_name)
    return tier in ("CONFIRMED_FREE", "FREE_TIER_ELIGIBLE")


def load_credentials_from_xlsx(xlsx_path: str | Path | None = None) -> list[CredentialRecord]:
    """Read credentials read-only from the API_KEYS spreadsheet without exposing secrets."""
    if os.environ.get("AI_VAPT_DISABLE_XLSX_VAULT", "").strip().lower() in ("1", "true", "yes"):
        return []
    path = Path(xlsx_path or os.environ.get("AI_VAPT_API_KEYS_XLSX") or DEFAULT_XLSX_PATH)
    if not path.is_file():
        return []

    records: list[CredentialRecord] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            shared_strings: list[str] = []
            if "xl/sharedStrings.xml" in zf.namelist():
                ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))  # noqa: S314
                for si in ss_root:
                    shared_strings.append(
                        "".join(t.text or "" for t in si.iter() if t.tag.endswith("}t"))
                    )
            sheet_name = next(
                (
                    n
                    for n in sorted(zf.namelist())
                    if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
                ),
                None,
            )
            if not sheet_name:
                return []
            ws_root = ET.fromstring(zf.read(sheet_name))  # noqa: S314
            rows: list[dict[str, str]] = []
            for row_el in ws_root.iter():
                if not row_el.tag.endswith("}row"):
                    continue
                vals: dict[str, str] = {}
                for cell in row_el:
                    ref = cell.attrib.get("r", "")
                    col = "".join(ch for ch in ref if ch.isalpha())
                    cell_type = cell.attrib.get("t")
                    raw_v = next((ch.text for ch in cell if ch.tag.endswith("}v")), None)
                    if cell_type == "s" and raw_v is not None:
                        idx = int(raw_v)
                        raw_v = shared_strings[idx] if 0 <= idx < len(shared_strings) else ""
                    if raw_v is not None:
                        vals[col] = str(raw_v).strip()
                if vals:
                    rows.append(vals)
    except Exception as exc:
        logger.warning("Could not read credential spreadsheet metadata: %s", type(exc).__name__)
        return []

    # Locate the subheader row naming OPENROUTER / GROQ / GEMINI columns
    col_map: dict[str, str] = {}
    acct_col = "B"
    start_idx = 0
    for idx, row in enumerate(rows):
        upper_vals = {k: v.strip().upper() for k, v in row.items()}
        if "OPENROUTER" in upper_vals.values() or "GROQ" in upper_vals.values():
            for col, val in upper_vals.items():
                if val == "OPENROUTER":
                    col_map["openrouter"] = col
                elif val == "GROQ":
                    col_map["groq"] = col
                elif val in ("GEMINI", "GOOGLE"):
                    col_map["google"] = col
            start_idx = idx + 1
            break
        if any(v.upper() == "ID" for v in row.values()):
            for col, val in upper_vals.items():
                if val == "ID":
                    acct_col = col

    if not col_map:
        col_map = {"openrouter": "C", "groq": "D", "google": "E"}
        start_idx = 2 if len(rows) > 2 else 0

    counters: dict[str, int] = {"openrouter": 0, "groq": 0, "google": 0}
    for row_idx, row in enumerate(rows[start_idx:], 1):
        acct = (row.get(acct_col) or f"acct-{row_idx}").strip()
        for prov, col in col_map.items():
            secret = (row.get(col) or "").strip()
            if not secret or secret.upper() in ("NONE", "NULL", "N/A", "-"):
                continue
            counters[prov] += 1
            records.append(
                CredentialRecord(
                    cred_id=f"{prov}:xlsx:{counters[prov]}",
                    provider=prov,
                    account_label=acct,
                    _secret=secret,
                    quota_scope_group=f"{prov}:acct:{acct}",
                    source="xlsx",
                )
            )
    return records


def _http_get_json(url: str, headers: dict[str, str], timeout: float = 6.0) -> tuple[int, Any, str]:
    req = urllib.request.Request(
        url, headers={"User-Agent": "AI-VAPT/1.0", **headers}, method="GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(raw), ""
    except urllib.error.HTTPError as err:
        body = ""
        try:
            body = err.read().decode("utf-8", errors="replace")[:400]
        except Exception:
            pass
        return int(err.code), None, body
    except Exception as exc:
        return -1, None, str(exc)[:200]


def _next_utc_midnight_epoch(now_ts: float | None = None) -> float:
    now_dt = datetime.fromtimestamp(now_ts if now_ts is not None else time.time(), tz=UTC)
    tomorrow = (now_dt + timedelta(days=1)).replace(hour=0, minute=0, second=5, microsecond=0)
    return tomorrow.timestamp()


def _parse_retry_after_s(
    headers: dict[str, Any] | None, body_text: str, now_ts: float
) -> float | None:
    if headers:
        lower = {str(k).lower(): str(v).strip() for k, v in headers.items() if v is not None}
        for key in ("retry-after", "x-ratelimit-reset-requests", "x-ratelimit-reset-tokens"):
            val = lower.get(key)
            if not val:
                continue
            try:
                num = float(val)
                if num > 0:
                    return min(300.0, max(1.0, num))
            except ValueError:
                pass
            m = re.match(r"^(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?$", val, re.IGNORECASE)
            if m and (m.group(1) or m.group(2)):
                total = float(m.group(1) or 0) * 60.0 + float(m.group(2) or 0)
                if total > 0:
                    return min(300.0, max(1.0, total))
    for pat in (
        r"(?:try again|retry) in\s+(\d+(?:\.\d+)?)\s*(ms|s|m)",
        r'"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)(ms|s|m)"',
    ):
        match = re.search(pat, body_text, re.IGNORECASE)
        if match:
            delay_val = float(match.group(1))
            unit = match.group(2).lower()
            secs = (
                delay_val / 1000.0
                if unit == "ms"
                else (delay_val * 60.0 if unit == "m" else delay_val)
            )
            return min(300.0, max(1.0, secs))
    return None


def _parse_reset_epoch(
    headers: dict[str, Any] | None, body_text: str, now_ts: float
) -> float | None:
    candidates: list[str] = []
    if headers:
        for k, v in headers.items():
            if (
                str(k).lower().removeprefix("llm_provider-") == "x-ratelimit-reset"
                and v is not None
            ):
                candidates.append(str(v).strip())
    m = re.search(r'"X-RateLimit-Reset"\s*:\s*"?(\d{10,13})"?', body_text)
    if m:
        candidates.append(m.group(1))
    for raw in candidates:
        try:
            num = float(raw)
        except ValueError:
            continue
        epoch_s = num / 1000.0 if num > 10_000_000_000 else num
        if epoch_s > now_ts:
            return epoch_s
    return None


def _parse_int_header(headers: dict[str, str], *keys: str) -> int | None:
    lower = {
        str(k).lower().removeprefix("llm_provider-"): str(v).strip()
        for k, v in headers.items()
        if v is not None
    }
    for key in keys:
        val = lower.get(key)
        if not val:
            continue
        if val.isdigit():
            return int(val)
        try:
            fval = float(val)
            if fval >= 0:
                return int(fval)
        except ValueError:
            continue
    return None


def _parse_duration_header(headers: dict[str, str], *keys: str) -> float | None:
    lower = {
        str(k).lower().removeprefix("llm_provider-"): str(v).strip()
        for k, v in headers.items()
        if v is not None
    }
    for key in keys:
        val = lower.get(key)
        if not val:
            continue
        try:
            num = float(val)
            if num > 0:
                return min(86_400.0, num)
        except ValueError:
            pass
        m = re.match(r"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?$", val, re.IGNORECASE)
        if m and (m.group(1) or m.group(2) or m.group(3)):
            total = (
                float(m.group(1) or 0) * 3600.0
                + float(m.group(2) or 0) * 60.0
                + float(m.group(3) or 0)
            )
            if total > 0:
                return min(86_400.0, total)
    return None


def _parse_quota_metadata(
    headers: dict[str, str] | None, body_text: str, now_ts: float
) -> dict[str, Any]:
    """Extract provider-reported TPM/ITPM/TPD/RPM/RPD and remaining quota from headers/body."""
    hdrs = headers or {}
    meta: dict[str, Any] = {}

    lim_tok = _parse_int_header(hdrs, "x-ratelimit-limit-tokens")
    rem_tok = _parse_int_header(hdrs, "x-ratelimit-remaining-tokens")
    lim_req = _parse_int_header(hdrs, "x-ratelimit-limit-requests", "x-ratelimit-limit")
    rem_req = _parse_int_header(hdrs, "x-ratelimit-remaining-requests", "x-ratelimit-remaining")
    rst_tok_s = _parse_duration_header(hdrs, "x-ratelimit-reset-tokens")
    rst_req_s = _parse_duration_header(hdrs, "x-ratelimit-reset-requests")

    if lim_tok is not None:
        meta["tpm_limit"] = lim_tok
    if rem_tok is not None:
        meta["remaining_tokens"] = rem_tok
    if lim_req is not None:
        meta["rpm_limit"] = lim_req
    if rem_req is not None:
        meta["remaining_requests"] = rem_req
    if rst_tok_s is not None:
        meta["tokens_reset_at"] = now_ts + rst_tok_s
    if rst_req_s is not None:
        meta["requests_reset_at"] = now_ts + rst_req_s

    body = body_text or ""
    body_lower = body.lower()

    # Groq / OpenAI style: "Limit 7000, Requested 45912" or "TPM: Limit 6000, Used 5000, Requested 2000"
    lim_match = re.search(r"\bLimit\s*[:=]?\s*(\d{2,9})\b", body, re.IGNORECASE)
    req_match = re.search(r"\bRequested\s*[:=]?\s*(\d{2,9})\b", body, re.IGNORECASE)
    if req_match:
        meta["requested_tokens"] = int(req_match.group(1))
    if lim_match:
        limit_val = int(lim_match.group(1))
        if "tokens per day" in body_lower or "(tpd)" in body_lower:
            meta["tpd_limit"] = limit_val
        elif "requests per day" in body_lower or "(rpd)" in body_lower:
            meta["rpd_limit"] = limit_val
        elif "requests per min" in body_lower or "(rpm)" in body_lower:
            meta["rpm_limit"] = limit_val
        elif "input tokens per" in body_lower or "(itpm)" in body_lower:
            meta["itpm_limit"] = limit_val
        elif (
            "tokens per min" in body_lower
            or "(tpm)" in body_lower
            or "request too large" in body_lower
        ):
            meta["tpm_limit"] = limit_val
            if "requested" in body_lower and req_match and int(req_match.group(1)) > limit_val:
                meta["max_request_tokens"] = limit_val

    return meta


def _item_text_and_images(item: Any) -> tuple[str, int]:
    if isinstance(item, str):
        return item, 0
    if not isinstance(item, dict):
        return str(item), 0
    parts: list[str] = []
    images = 0
    itype = item.get("type")
    if itype == "function_call":
        parts.append(f"{item.get('name', '')} {item.get('arguments', '')}")
    elif itype == "function_call_output":
        out = item.get("output")
        if isinstance(out, str):
            parts.append(out)
        elif isinstance(out, list):
            for blk in out:
                t, img = _item_text_and_images(blk)
                if t:
                    parts.append(t)
                images += img
        elif out is not None:
            parts.append(str(out))
    elif itype in {"input_image", "image_url", "output_image"}:
        images += 1
    else:
        content = item.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for blk in content:
                t, img = _item_text_and_images(blk)
                if t:
                    parts.append(t)
                images += img
        text = item.get("text")
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts), images


def estimate_request_envelope(
    *,
    model: str | None,
    system_instructions: str | None,
    input_items: str | list[Any],
    tools: list[Any] | None = None,
    output_schema: Any = None,
    model_settings: Any = None,
) -> RequestEnvelope:
    """Estimate complete outbound token footprint including prompts, history, tools, and output allowance."""
    from strix.llm.context_budget import count_tokens, output_limit

    tok_model = model or "gpt-4o"
    system_tokens = count_tokens(tok_model, system_instructions or "") if system_instructions else 0

    history_parts: list[str] = []
    image_count = 0
    item_count = 0
    if isinstance(input_items, str):
        item_count = 1
        history_parts.append(input_items)
    elif isinstance(input_items, list):
        item_count = len(input_items)
        for item in input_items:
            t, img = _item_text_and_images(item)
            if t:
                history_parts.append(t)
            image_count += img
    history_tokens = count_tokens(tok_model, "\n".join(history_parts)) if history_parts else 0

    tool_parts: list[str] = []
    for tool in tools or ():
        name = getattr(tool, "name", "") or ""
        desc = getattr(tool, "description", "") or ""
        schema = getattr(tool, "params_json_schema", None)
        schema_str = json.dumps(schema, separators=(",", ":")) if schema else ""
        tool_parts.append(f"{name} {desc} {schema_str}")
    tool_schema_tokens = count_tokens(tok_model, "\n".join(tool_parts)) if tool_parts else 0

    output_schema_tokens = 0
    if output_schema is not None:
        raw_schema = (
            output_schema.json_schema()
            if callable(getattr(output_schema, "json_schema", None))
            else str(output_schema)
        )
        output_schema_tokens = count_tokens(
            tok_model,
            json.dumps(raw_schema, separators=(",", ":"))
            if isinstance(raw_schema, dict)
            else str(raw_schema),
        )

    multimodal_tokens = image_count * 1_024
    formatting_overhead_tokens = max(128, 8 * item_count + 8 * len(tools or ()))

    effort = getattr(getattr(model_settings, "reasoning", None), "effort", None)
    reasoning_allowance = (
        4_096
        if effort in ("high", "xhigh", "max")
        else (2_048 if effort == "medium" else (1_024 if effort == "low" else 0))
    )
    max_tok_setting = getattr(model_settings, "max_tokens", None)
    base_out = min(output_limit(tok_model), int(max_tok_setting) if max_tok_setting else 4_096)
    reserved_output_tokens = base_out + reasoning_allowance

    estimated_input_tokens = (
        system_tokens
        + history_tokens
        + tool_schema_tokens
        + output_schema_tokens
        + multimodal_tokens
        + formatting_overhead_tokens
    )
    return RequestEnvelope(
        estimated_input_tokens=estimated_input_tokens,
        reserved_output_tokens=reserved_output_tokens,
        estimated_total_tokens=estimated_input_tokens + reserved_output_tokens,
        system_tokens=system_tokens,
        history_tokens=history_tokens,
        tool_schema_tokens=tool_schema_tokens,
        output_schema_tokens=output_schema_tokens,
        multimodal_tokens=multimodal_tokens,
        formatting_overhead_tokens=formatting_overhead_tokens,
        needs_tools=bool(tools),
        needs_images=image_count > 0,
        needs_structured_output=output_schema is not None,
        reasoning_effort=effort,
    )


def _extract_error_headers(exc: BaseException) -> dict[str, str]:
    out: dict[str, str] = {}
    for attr in ("litellm_response_headers", "headers"):
        raw = getattr(exc, attr, None)
        if isinstance(raw, dict):
            out.update({str(k): str(v) for k, v in raw.items() if v is not None})
    resp = getattr(exc, "response", None)
    resp_headers = getattr(resp, "headers", None)
    if resp_headers is not None:
        try:
            for k, v in resp_headers.items():
                out.setdefault(str(k), str(v))
        except Exception:
            pass
    return out


def classify_llm_error(exc: BaseException, *, now_ts: float | None = None) -> ClassifiedError:
    """Classify an LLM exception without misclassifying refusals, overflow, or 4xx."""
    now = now_ts if now_ts is not None else time.time()
    code_raw = getattr(exc, "status_code", None)
    status_code = int(code_raw) if isinstance(code_raw, int) else None
    msg = str(exc) or type(exc).__name__
    msg_lower = msg.lower()
    headers = _extract_error_headers(exc)

    # 1. Safety refusals: NEVER retry, NEVER fallback to bypass
    if type(exc).__name__ == "ProviderRefusalError" or codex.is_content_guardrail_error(exc):
        return ClassifiedError(
            category="safety_refusal",
            retryable_same_model=False,
            triggers_fallback=False,
            status_code=status_code,
            message=msg,
        )
    if any(m in msg_lower for m in _SAFETY_REFUSAL_MARKERS):
        return ClassifiedError(
            category="safety_refusal",
            retryable_same_model=False,
            triggers_fallback=False,
            status_code=status_code,
            message=msg,
        )

    # 2. Context overflow: handled by compaction, not provider fallback
    if is_context_overflow(exc):
        return ClassifiedError(
            category="context_overflow",
            retryable_same_model=False,
            triggers_fallback=False,
            status_code=status_code,
            message=msg,
        )

    # 3. Auth / organization restriction
    if status_code in (401, 403) or any(m in msg_lower for m in _ORG_RESTRICTED_MARKERS):
        return ClassifiedError(
            category="auth_or_org_error",
            retryable_same_model=False,
            triggers_fallback=True,
            status_code=status_code,
            message=msg,
        )

    # 4. Model not found / decommissioned
    if status_code == 404 or any(m in msg_lower for m in _MODEL_UNAVAILABLE_MARKERS):
        return ClassifiedError(
            category="model_not_found",
            retryable_same_model=False,
            triggers_fallback=True,
            status_code=status_code,
            is_model_level_only=True,
            message=msg,
        )

    # 5. Daily / permanent quota exhaustion (never treat per-minute TPM/RPM bursts as daily)
    is_per_minute_burst = any(
        m in msg_lower
        for m in (
            "perminute",
            "per minute",
            "per_minute",
            "tokens per min",
            "requests per min",
            "retrydelay",
        )
    ) and not any(
        m in msg_lower
        for m in ("perday", "per day", "per_day", "requests per day", "tokens per day", "limit: 0")
    )
    if not is_per_minute_burst and any(m in msg_lower for m in _DAILY_QUOTA_MARKERS):
        reset_s = _parse_reset_epoch(headers, msg, now) or _next_utc_midnight_epoch(now)
        return ClassifiedError(
            category="daily_quota_exhausted",
            retryable_same_model=False,
            triggers_fallback=True,
            status_code=status_code or 429,
            reset_epoch_s=reset_s,
            message=msg,
        )

    # 6. Rate-limit burst (429) or TPM request-too-large (413)
    if (
        status_code in (429, 413)
        or "rate limit" in msg_lower
        or "too many requests" in msg_lower
        or "request too large" in msg_lower
        or is_per_minute_burst
    ):
        retry_after = _parse_retry_after_s(headers, msg, now)
        burst_reset_s = _parse_reset_epoch(headers, msg, now)
        qmeta = _parse_quota_metadata(headers, msg, now)
        req_tok = qmeta.get("requested_tokens")
        eff_limit = (
            qmeta.get("itpm_limit") or qmeta.get("tpm_limit") or qmeta.get("max_request_tokens")
        )
        is_too_large = status_code == 413 or (
            isinstance(req_tok, int)
            and isinstance(eff_limit, int)
            and eff_limit > 0
            and req_tok > eff_limit
        )
        is_upstream_model = (
            "temporarily rate-limited upstream" in msg_lower
            or "permodel" in msg_lower
            or "per_model" in msg_lower
        )
        return ClassifiedError(
            category="request_too_large_for_quota" if is_too_large else "rate_limit_burst",
            retryable_same_model=False,
            triggers_fallback=True,
            status_code=status_code or (413 if is_too_large else 429),
            retry_after_s=retry_after,
            reset_epoch_s=burst_reset_s,
            is_model_level_only=is_upstream_model or is_too_large,
            observed_tpm_limit=qmeta.get("tpm_limit"),
            observed_itpm_limit=qmeta.get("itpm_limit"),
            observed_tpd_limit=qmeta.get("tpd_limit"),
            observed_rpm_limit=qmeta.get("rpm_limit"),
            observed_rpd_limit=qmeta.get("rpd_limit"),
            observed_max_request_tokens=qmeta.get("max_request_tokens")
            or (eff_limit if is_too_large else None),
            requested_tokens=req_tok,
            message=msg,
        )

    # 7. Non-recoverable client 4xx (400 / 422) — NEVER blindly retry 5x
    if status_code in (400, 422):
        return ClassifiedError(
            category="client_error_non_retryable",
            retryable_same_model=False,
            triggers_fallback=False,
            status_code=status_code,
            message=msg,
        )

    # 8. Transient server or network/timeout errors
    if (
        status_code in (408, 409, 500, 502, 503, 504)
        or isinstance(exc, (TimeoutError, ConnectionError, OSError))
        or type(exc).__name__
        in (
            "APITimeoutError",
            "APIConnectionError",
            "InternalServerError",
            "ServiceUnavailableError",
        )
    ):
        return ClassifiedError(
            category="transient_error",
            retryable_same_model=True,
            triggers_fallback=True,
            status_code=status_code,
            message=msg,
        )

    return ClassifiedError(
        category="unknown_error",
        retryable_same_model=False,
        triggers_fallback=False,
        status_code=status_code,
        message=msg,
    )


class ProviderFallbackGateway:
    """Centralized, thread-safe + async-safe provider/model fallback gateway."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._initialized = False
        self._enabled = False
        self._free_only_mode = True
        self._primary_provider = "openrouter"
        self._primary_model = "openrouter/nvidia/nemotron-3.5-super-vl:free"
        self._active_provider = "openrouter"
        self._active_model = "openrouter/nvidia/nemotron-3.5-super-vl:free"
        self._active_cred_id: str | None = None
        self._credentials: list[CredentialRecord] = []
        self._buckets: dict[tuple[str, str], QuotaBucketState] = {}
        self._model_limits: dict[tuple[str, str, str], QuotaLimitInfo] = {}
        self._model_cooldowns: dict[tuple[str, str], float] = {}
        self._route_model_cooldowns: dict[tuple[str, str, str], tuple[float, str]] = {}
        self._availability_cache_path: Path | None = (
            None
            if os.environ.get("PYTEST_CURRENT_TEST")
            else Path(
                os.environ.get("STRIX_MODEL_AVAILABILITY_CACHE") or _DEFAULT_AVAILABILITY_CACHE_FILE
            ).expanduser()
        )
        self._model_stats: dict[tuple[str, str], dict[str, float]] = {}
        self._catalog_cache: dict[str, tuple[float, list[DiscoveredModel]]] = {}
        self._switches: list[dict[str, Any]] = []
        self._admission_rejections: list[dict[str, Any]] = []
        self._event_counts: dict[str, int] = {
            "quota_exhaustion_events": 0,
            "temporary_rate_limit_events": 0,
            "http_404_errors": 0,
            "auth_failures": 0,
            "network_server_errors": 0,
            "other_errors": 0,
        }
        self._reservations_index: dict[str, tuple[str, str]] = {}
        self._secrets: set[str] = set()
        self._concurrency_sem: asyncio.Semaphore | None = None
        self._sem_loop: asyncio.AbstractEventLoop | None = None
        self._max_concurrent = max(
            1,
            int(
                os.environ.get("STRIX_MAX_CONCURRENT_LLM_CALLS")
                or os.environ.get("STRIX_LLM_MAX_CONCURRENT")
                or "2"
            ),
        )

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    @property
    def free_only_mode(self) -> bool:
        with self._lock:
            return self._free_only_mode

    def reset_for_test(self) -> None:
        with self._lock:
            self._initialized = False
            self._enabled = False
            self._credentials.clear()
            self._buckets.clear()
            self._model_limits.clear()
            self._model_cooldowns.clear()
            self._route_model_cooldowns.clear()
            self._catalog_cache.clear()
            self._switches.clear()
            self._admission_rejections.clear()
            self._event_counts = {
                "quota_exhaustion_events": 0,
                "temporary_rate_limit_events": 0,
                "http_404_errors": 0,
                "auth_failures": 0,
                "network_server_errors": 0,
                "other_errors": 0,
            }
            self._reservations_index.clear()
            self._secrets.clear()
            self._concurrency_sem = None
            self._sem_loop = None

    def configure(
        self,
        *,
        primary_provider: str,
        primary_model: str,
        primary_api_key: str | None = None,
        free_only_mode: bool | None = None,
        load_xlsx: bool = True,
        verify_metadata: bool = True,
        extra_credentials: list[CredentialRecord] | None = None,
    ) -> None:
        """Initialize the shared gateway at scan start or resume."""
        with self._lock:
            prov = normalize_provider(primary_provider, primary_model)
            lit_model = to_litellm_model(prov, primary_model)
            self._primary_provider = prov
            self._primary_model = lit_model
            self._active_provider = prov
            self._active_model = lit_model
            self._active_cred_id = None
            self._free_only_mode = (
                infer_free_only_mode(prov, lit_model)
                if free_only_mode is None
                else bool(free_only_mode)
            )
            self._credentials = []
            self._buckets.clear()
            self._model_limits.clear()
            self._model_cooldowns.clear()
            self._route_model_cooldowns.clear()
            self._switches.clear()
            self._admission_rejections.clear()
            self._event_counts = {
                "quota_exhaustion_events": 0,
                "temporary_rate_limit_events": 0,
                "http_404_errors": 0,
                "auth_failures": 0,
                "network_server_errors": 0,
                "other_errors": 0,
            }
            self._reservations_index.clear()
            self._secrets.clear()
            self._load_availability_cache_locked()

            # Disable automatic cross-provider fallback only when explicitly turned off
            # or when user runs a custom/local-only endpoint (ollama / custom_cloud / codex).
            explicit_off = os.environ.get("STRIX_AUTO_FALLBACK", "1").strip().lower() in (
                "0",
                "false",
                "no",
                "off",
            )
            local_only = prov in ("ollama", "cloud_hosted", "custom_cloud", "custom") or bool(
                codex.subscription_model(lit_model)
            )
            self._enabled = not explicit_off and not local_only

            if not self._enabled:
                self._initialized = True
                return

            seen_secrets: set[str] = set()

            def _add_cred(rec: CredentialRecord) -> None:
                sec = rec.secret.strip()
                if not sec or sec in seen_secrets:
                    return
                from strix.core.runtime_credentials import is_placeholder_credential

                if is_placeholder_credential(sec):
                    return
                seen_secrets.add(sec)
                self._secrets.add(sec)
                self._credentials.append(rec)

            # 1. Explicit primary credential first
            if primary_api_key:
                _add_cred(
                    CredentialRecord(
                        cred_id=f"{prov}:primary",
                        provider=prov,
                        account_label="primary",
                        _secret=primary_api_key.strip(),
                        quota_scope_group=f"{prov}:primary",
                        source="explicit",
                    )
                )

            # 2. Runtime & environment credentials
            from strix.core.runtime_credentials import get_runtime_credential

            for p_name, env_names in (
                ("openrouter", ("OPENROUTER_API_KEY",)),
                ("groq", ("GROQ_API_KEY",)),
                ("google", ("GEMINI_API_KEY", "GOOGLE_API_KEY")),
                ("openai", ("OPENAI_API_KEY",)),
                ("anthropic", ("ANTHROPIC_API_KEY",)),
            ):
                if self._free_only_mode and p_name in ALWAYS_PAID_PROVIDERS:
                    continue
                rt_key = get_runtime_credential(p_name)
                if rt_key:
                    _add_cred(
                        CredentialRecord(
                            cred_id=f"{p_name}:runtime",
                            provider=p_name,
                            account_label="runtime",
                            _secret=rt_key,
                            quota_scope_group=f"{p_name}:runtime",
                            source="runtime",
                        )
                    )
                for env_k in env_names:
                    ev = (os.environ.get(env_k) or "").strip()
                    if ev:
                        _add_cred(
                            CredentialRecord(
                                cred_id=f"{p_name}:env:{env_k}",
                                provider=p_name,
                                account_label=env_k,
                                _secret=ev,
                                quota_scope_group=f"{p_name}:env",
                                source="env",
                            )
                        )

            # 3. Spreadsheet credentials (read-only)
            if load_xlsx:
                for rec in load_credentials_from_xlsx():
                    _add_cred(rec)

            # 4. Test-injected credentials if any
            if extra_credentials:
                for rec in extra_credentials:
                    _add_cred(rec)

            # Refresh concurrency setting from env in case spawned or updated at runtime
            env_conc = (
                os.environ.get("STRIX_MAX_CONCURRENT_LLM_CALLS")
                or os.environ.get("STRIX_LLM_MAX_CONCURRENT")
                or ""
            ).strip()
            if env_conc.isdigit() and int(env_conc) > 0:
                self._max_concurrent = int(env_conc)
                self._concurrency_sem = None
                self._sem_loop = None

            self._initialized = True

        if verify_metadata and self._enabled:
            self._preflight_metadata_discovery()

        with self._lock:
            if self._enabled and self._active_cred_id is None:
                initial = self._select_route_locked(now_ts=time.time())
                if initial is not None and (
                    self._free_only_mode or initial.provider == self._primary_provider
                ):
                    self._active_provider = initial.provider
                    self._active_model = initial.model
                    self._active_cred_id = initial.cred_id

    def _preflight_metadata_discovery(self) -> None:
        """Validate credentials and discover live free models via metadata-only GET endpoints."""
        with self._lock:
            creds = list(self._credentials)

        checked_providers: set[str] = set()
        healthy_providers: set[str] = set()
        for cred in creds:
            # Verify at most until we have healthy metadata + model catalog per provider,
            # while still checking Groq keys so restricted orgs are filtered upfront.
            if cred.provider in ("openrouter", "google") and cred.provider in healthy_providers:
                continue
            if cred.provider == "groq" and "groq" in healthy_providers and cred.source == "xlsx":
                continue
            if cred.provider == "openrouter":
                status, body, err = _http_get_json(
                    _OPENROUTER_AUTH_URL, {"Authorization": f"Bearer {cred.secret}"}, timeout=5.0
                )
                with self._lock:
                    cred.last_checked_at = time.time()
                    if status == 200 and isinstance(body, dict):
                        data = body.get("data") or {}
                        uid = str(data.get("creator_user_id") or "").strip()
                        if uid:
                            cred.quota_scope_group = f"openrouter:{uid}"
                        daily = data.get("free_model_daily_requests") or {}
                        rem = daily.get("remaining")
                        lim = daily.get("limit")
                        cred.daily_remaining = int(rem) if isinstance(rem, int) else None
                        cred.daily_limit = int(lim) if isinstance(lim, int) else None
                        if cred.daily_remaining is not None and cred.daily_remaining <= 0:
                            cred.status = "HEALTHY"
                            bucket = self._get_bucket_locked("openrouter", cred.quota_scope_group)
                            bucket.daily_exhausted_until = _next_utc_midnight_epoch()
                            bucket.last_error = (
                                "OpenRouter daily free quota exhausted (0 remaining)"
                            )
                        else:
                            cred.status = "HEALTHY"
                            healthy_providers.add("openrouter")
                        if "openrouter" not in checked_providers:
                            checked_providers.add("openrouter")
                            self._discover_openrouter_models(cred.secret)
                    elif status in (401, 403):
                        cred.status = "AUTH_FAILED"
                        cred.last_error = f"HTTP {status}"
                    elif status == 429:
                        cred.status = "HEALTHY"
                        bucket = self._get_bucket_locked("openrouter", cred.quota_scope_group)
                        if any(m in err.lower() for m in _DAILY_QUOTA_MARKERS):
                            bucket.daily_exhausted_until = _next_utc_midnight_epoch()
                        else:
                            bucket.cooldown_until = time.time() + 30.0
            elif cred.provider == "groq":
                status, body, err = _http_get_json(
                    _GROQ_MODELS_URL, {"Authorization": f"Bearer {cred.secret}"}, timeout=5.0
                )
                with self._lock:
                    cred.last_checked_at = time.time()
                    if status == 200 and isinstance(body, dict):
                        cred.status = "HEALTHY"
                        healthy_providers.add("groq")
                        if "groq" not in checked_providers:
                            checked_providers.add("groq")
                            self._store_groq_models(body)
                    elif status == 400 and any(m in err.lower() for m in _ORG_RESTRICTED_MARKERS):
                        cred.status = "ORG_RESTRICTED"
                        cred.last_error = "organization_restricted"
                    elif status in (401, 403):
                        cred.status = "AUTH_FAILED"
                        cred.last_error = f"HTTP {status}"
            elif cred.provider == "google":
                status, body, err = _http_get_json(
                    _GEMINI_MODELS_URL, {"x-goog-api-key": cred.secret}, timeout=5.0
                )
                with self._lock:
                    cred.last_checked_at = time.time()
                    if status == 200 and isinstance(body, dict):
                        cred.status = "HEALTHY"
                        healthy_providers.add("google")
                        if "google" not in checked_providers:
                            checked_providers.add("google")
                            self._store_google_models(body)
                    elif status in (400, 401, 403):
                        cred.status = "AUTH_FAILED"
                        cred.last_error = f"HTTP {status}"

        # Set initial active cred id
        with self._lock:
            route = self._select_route_locked(now_ts=time.time())
            if route is not None:
                self._active_provider = route.provider
                self._active_model = route.model
                self._active_cred_id = route.cred_id

    def _discover_openrouter_models(self, api_key: str) -> None:
        status, body, _ = _http_get_json(
            _OPENROUTER_MODELS_URL, {"Authorization": f"Bearer {api_key}"}, timeout=6.0
        )
        if status != 200 or not isinstance(body, dict):
            return
        models: list[DiscoveredModel] = []
        for item in body.get("data") or []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            raw_id = str(item["id"])
            pricing = item.get("pricing") if isinstance(item.get("pricing"), dict) else None
            tier = classify_model_pricing_tier("openrouter", raw_id, pricing=pricing)
            if self._free_only_mode and tier != "CONFIRMED_FREE":
                continue
            if _NON_CHAT_MODEL_RE.search(raw_id):
                continue
            sp = item.get("supported_parameters") or []
            supports_tools = (not sp) or ("tools" in sp)
            if not supports_tools:
                continue
            modalities = (item.get("architecture") or {}).get("input_modalities") or []
            supports_img = "image" in [str(x).lower() for x in modalities]
            ctx = int(item.get("context_length") or 131_072)
            models.append(
                DiscoveredModel(
                    provider="openrouter",
                    litellm_model=to_litellm_model("openrouter", raw_id),
                    raw_id=raw_id,
                    pricing_tier=tier,
                    context_length=ctx,
                    supports_tools=True,
                    supports_images=supports_img,
                )
            )
        pref_idx = {m: i for i, m in enumerate(_PREFERRED_OPENROUTER_FREE)}
        models.sort(key=lambda m: (pref_idx.get(m.raw_id, 999), -m.context_length, m.raw_id))
        if models:
            self._catalog_cache["openrouter"] = (time.time(), models)

    def _store_groq_models(self, body: dict[str, Any]) -> None:
        models: list[DiscoveredModel] = []
        for item in body.get("data") or []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            if item.get("active") is False:
                continue
            raw_id = str(item["id"])
            if _NON_CHAT_MODEL_RE.search(raw_id):
                continue
            tier = classify_model_pricing_tier("groq", raw_id)
            if self._free_only_mode and tier not in ("CONFIRMED_FREE", "FREE_TIER_ELIGIBLE"):
                continue
            ctx = int(item.get("context_window") or 32_768)
            if ctx < 32_768:
                continue
            models.append(
                DiscoveredModel(
                    provider="groq",
                    litellm_model=to_litellm_model("groq", raw_id),
                    raw_id=raw_id,
                    pricing_tier=tier,
                    context_length=ctx,
                    supports_tools=True,
                    supports_images=False,
                )
            )
        pref_idx = {m: i for i, m in enumerate(_PREFERRED_GROQ_FREE)}
        models.sort(key=lambda m: (pref_idx.get(m.raw_id, 999), -m.context_length, m.raw_id))
        if models:
            self._catalog_cache["groq"] = (time.time(), models)

    def _store_google_models(self, body: dict[str, Any]) -> None:
        models: list[DiscoveredModel] = []
        for item in body.get("models") or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            raw_id = str(item["name"]).replace("models/", "")
            methods = item.get("supportedGenerationMethods") or []
            if methods and "generateContent" not in methods:
                continue
            if _NON_CHAT_MODEL_RE.search(raw_id):
                continue
            tier = classify_model_pricing_tier("google", raw_id)
            if self._free_only_mode and tier not in ("CONFIRMED_FREE", "FREE_TIER_ELIGIBLE"):
                continue
            ctx = int(item.get("inputTokenLimit") or 1_048_576)
            models.append(
                DiscoveredModel(
                    provider="google",
                    litellm_model=to_litellm_model("google", raw_id),
                    raw_id=raw_id,
                    pricing_tier=tier,
                    context_length=ctx,
                    supports_tools=True,
                    supports_images=True,
                )
            )
        # Filter deprecated/shut-down Gemini IDs when active non-deprecated free models exist
        non_deprecated = [m for m in models if m.raw_id.lower() not in _DEPRECATED_GOOGLE_MODELS]
        selected_models = non_deprecated if non_deprecated else models
        pref_idx = {m: i for i, m in enumerate(_PREFERRED_GOOGLE_FREE)}
        selected_models.sort(
            key=lambda m: (
                1 if m.raw_id.lower() in _DEPRECATED_GOOGLE_MODELS else 0,
                pref_idx.get(m.raw_id, 999),
                -m.context_length,
                m.raw_id,
            )
        )
        if selected_models:
            self._catalog_cache["google"] = (time.time(), selected_models)

    def _default_models_for_provider(self, provider: str) -> list[DiscoveredModel]:
        cached = self._catalog_cache.get(provider)
        if cached and (time.time() - cached[0]) < _MODEL_CATALOG_TTL_S and cached[1]:
            return cached[1]
        if provider == "openrouter":
            return [
                DiscoveredModel(
                    provider="openrouter",
                    litellm_model=to_litellm_model("openrouter", m),
                    raw_id=m,
                    pricing_tier="CONFIRMED_FREE",
                    context_length=262_144 if "gemma" in m else 1_000_000,
                    supports_images=("vl" in m or "gemma" in m),
                )
                for m in _PREFERRED_OPENROUTER_FREE
            ]
        if provider == "groq":
            return [
                DiscoveredModel(
                    provider="groq",
                    litellm_model=to_litellm_model("groq", m),
                    raw_id=m,
                    pricing_tier="FREE_TIER_ELIGIBLE",
                    context_length=131_072,
                    supports_images=False,
                )
                for m in _PREFERRED_GROQ_FREE[:3]
            ]
        if provider == "google":
            return [
                DiscoveredModel(
                    provider="google",
                    litellm_model=to_litellm_model("google", m),
                    raw_id=m,
                    pricing_tier="FREE_TIER_ELIGIBLE",
                    context_length=1_048_576,
                    supports_images=True,
                )
                for m in _PREFERRED_GOOGLE_FREE[:4]
            ]
        return []

    def _get_bucket_locked(self, provider: str, scope_group: str) -> QuotaBucketState:
        key = (provider, scope_group)
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = QuotaBucketState(provider=provider, scope_group=scope_group)
            self._buckets[key] = bucket
        return bucket

    def _is_bucket_available_locked(self, bucket: QuotaBucketState, now_ts: float) -> bool:
        if bucket.daily_exhausted_until is not None and now_ts < bucket.daily_exhausted_until:
            return False
        if bucket.daily_exhausted_until is not None and now_ts >= bucket.daily_exhausted_until:
            bucket.daily_exhausted_until = None
        if bucket.cooldown_until is not None and now_ts < bucket.cooldown_until:
            return False
        return not (bucket.circuit_open_until is not None and now_ts < bucket.circuit_open_until)

    def _load_availability_cache_locked(self) -> None:
        path = self._availability_cache_path
        if path is None or not path.is_file():
            return
        now_ts = time.time()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return
        entries = data.get("unavailable_routes") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return
        for item in entries:
            if not isinstance(item, dict):
                continue
            prov = str(item.get("provider") or "").strip()
            scope = str(item.get("scope_group") or "*").strip()
            model = str(item.get("model") or "").strip()
            reason = str(item.get("reason") or "unavailable_404").strip()
            until = float(item.get("until") or 0.0)
            if prov and model and until > now_ts:
                if scope == "*":
                    self._model_cooldowns[(prov, model)] = max(
                        self._model_cooldowns.get((prov, model), 0.0), until
                    )
                else:
                    self._route_model_cooldowns[(prov, scope, model)] = (until, reason)

    def _save_availability_cache_locked(self) -> None:
        path = self._availability_cache_path
        if path is None:
            return
        now_ts = time.time()
        entries: list[dict[str, Any]] = []
        for (prov, model), until in self._model_cooldowns.items():
            if until > now_ts:
                entries.append(
                    {
                        "provider": prov,
                        "scope_group": "*",
                        "model": model,
                        "reason": "retired_or_invalid_model",
                        "until": until,
                    }
                )
        for (prov, scope, model), (until, reason) in self._route_model_cooldowns.items():
            if until > now_ts:
                entries.append(
                    {
                        "provider": prov,
                        "scope_group": scope,
                        "model": model,
                        "reason": reason,
                        "until": until,
                    }
                )
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps({"unavailable_routes": entries}, indent=2),
                encoding="utf-8",
            )
        except Exception:
            pass

    def _is_model_available_locked(
        self,
        provider: str,
        litellm_model: str,
        now_ts: float,
        scope_group: str | None = None,
    ) -> bool:
        until = self._model_cooldowns.get((provider, litellm_model))
        if until is not None and now_ts < until:
            return False
        if until is not None and now_ts >= until:
            self._model_cooldowns.pop((provider, litellm_model), None)
        if scope_group:
            r_entry = self._route_model_cooldowns.get((provider, scope_group, litellm_model))
            if r_entry is not None:
                r_until, _ = r_entry
                if now_ts < r_until:
                    return False
                self._route_model_cooldowns.pop((provider, scope_group, litellm_model), None)
        return True

    def _candidate_credentials_for_provider_locked(self, provider: str) -> list[CredentialRecord]:
        """Return usable credentials for ``provider`` without cycling accounts to evade daily limits."""
        usable = [
            c
            for c in self._credentials
            if c.provider == provider and c.status not in ("AUTH_FAILED", "ORG_RESTRICTED")
        ]
        # Prefer explicit/runtime/env credential first, then spreadsheet
        usable.sort(
            key=lambda c: (
                0 if c.source == "explicit" else (1 if c.source in ("runtime", "env") else 2),
                0 if c.status == "HEALTHY" else 1,
                c.cred_id,
            )
        )
        # Anti-circumvention: keep one primary authorized scope per provider by default;
        # only consider another credential if it was explicitly supplied or the first was
        # unusable (e.g. AUTH_FAILED / ORG_RESTRICTED), unless multi-account fallback is
        # explicitly enabled by the operator.
        allow_multi = os.environ.get("STRIX_ALLOW_MULTI_ACCOUNT_FALLBACK", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        if not allow_multi and len(usable) > 1:
            return usable[:1]
        return usable

    def _provider_order_locked(self) -> list[str]:
        order: list[str] = [self._primary_provider]
        for p in DEFAULT_FAILOVER_ORDER:
            if p not in order:
                order.append(p)
        return order

    def _get_model_limits_locked(
        self, provider: str, scope_group: str, model: str
    ) -> QuotaLimitInfo:
        key = (provider, scope_group, model)
        info = self._model_limits.get(key)
        if info is None:
            info = QuotaLimitInfo()
            self._model_limits[key] = info
        return info

    def set_observed_limits(
        self,
        provider: str,
        scope_group: str,
        model: str | None = None,
        *,
        tpm_limit: int | None = None,
        itpm_limit: int | None = None,
        tpd_limit: int | None = None,
        rpm_limit: int | None = None,
        rpd_limit: int | None = None,
        max_request_tokens: int | None = None,
        remaining_tokens: int | None = None,
        remaining_requests: int | None = None,
        tokens_reset_at: float | None = None,
        requests_reset_at: float | None = None,
    ) -> None:
        """Record authoritative provider/model quota limits from headers, metadata, or errors."""
        now_ts = time.time()
        with self._lock:
            bucket = self._get_bucket_locked(provider, scope_group)
            targets = [bucket.limits]
            if model:
                targets.append(self._get_model_limits_locked(provider, scope_group, model))
            for tgt in targets:
                if tpm_limit is not None:
                    tgt.tpm_limit = tpm_limit
                if itpm_limit is not None:
                    tgt.itpm_limit = itpm_limit
                if tpd_limit is not None:
                    tgt.tpd_limit = tpd_limit
                if rpm_limit is not None:
                    tgt.rpm_limit = rpm_limit
                if rpd_limit is not None:
                    tgt.rpd_limit = rpd_limit
                if max_request_tokens is not None:
                    tgt.max_request_tokens = max_request_tokens
                if remaining_tokens is not None:
                    tgt.remaining_tokens = remaining_tokens
                if remaining_requests is not None:
                    tgt.remaining_requests = remaining_requests
                if tokens_reset_at is not None:
                    tgt.tokens_reset_at = tokens_reset_at
                if requests_reset_at is not None:
                    tgt.requests_reset_at = requests_reset_at
                tgt.updated_at = now_ts

    def _prune_window_locked(self, bucket: QuotaBucketState, now_ts: float) -> None:
        cutoff = now_ts - 60.0
        if bucket.token_events:
            bucket.token_events = [ev for ev in bucket.token_events if ev[0] >= cutoff]
        if bucket.rpm_timestamps:
            bucket.rpm_timestamps = [ts for ts in bucket.rpm_timestamps if ts >= cutoff]
        if bucket.inflight_reservations:
            stale = [
                rid
                for rid, (created_ts, _, _, _) in bucket.inflight_reservations.items()
                if (now_ts - created_ts) > 600.0
            ]
            for rid in stale:
                bucket.inflight_reservations.pop(rid, None)
                self._reservations_index.pop(rid, None)

    def _check_capacity_locked(
        self,
        *,
        provider: str,
        scope_group: str,
        model: DiscoveredModel,
        envelope: RequestEnvelope | None,
        now_ts: float,
    ) -> tuple[bool, str | None, float | None]:
        """Check context window, TPM/ITPM/RPM/RPD limits, and in-flight reservations.

        Returns ``(admitted, rejection_reason, retry_wait_s)``.
        ``retry_wait_s is None`` means permanently incompatible for this request size;
        ``retry_wait_s > 0`` means temporarily saturated until cooldown/window reset.
        """
        if envelope is None:
            return True, None, None

        if envelope.needs_tools and not model.supports_tools:
            return False, "model_missing_tool_support", None
        if envelope.needs_structured_output and not model.supports_structured_output:
            return False, "model_missing_structured_output", None

        if envelope.estimated_input_tokens >= model.context_length:
            return (
                False,
                f"input_tokens ({envelope.estimated_input_tokens}) >= context_window ({model.context_length})",
                None,
            )
        if envelope.estimated_total_tokens > model.context_length:
            return (
                False,
                f"total_tokens ({envelope.estimated_total_tokens}) > context_window ({model.context_length})",
                None,
            )

        bucket = self._get_bucket_locked(provider, scope_group)
        self._prune_window_locked(bucket, now_ts)
        blim = bucket.limits
        mlim = self._model_limits.get((provider, scope_group, model.litellm_model))

        max_req = (mlim.max_request_tokens if mlim else None) or blim.max_request_tokens
        itpm = (mlim.itpm_limit if mlim else None) or blim.itpm_limit
        tpm = (mlim.tpm_limit if mlim else None) or blim.tpm_limit
        tpd = (mlim.tpd_limit if mlim else None) or blim.tpd_limit
        rpm = (mlim.rpm_limit if mlim else None) or blim.rpm_limit

        if max_req is not None and envelope.estimated_input_tokens > max_req:
            return (
                False,
                f"input_tokens ({envelope.estimated_input_tokens}) > max_request_tokens ({max_req})",
                None,
            )
        if itpm is not None and envelope.estimated_input_tokens > itpm:
            return (
                False,
                f"input_tokens ({envelope.estimated_input_tokens}) > provider_itpm ({itpm})",
                None,
            )
        if tpm is not None and envelope.estimated_total_tokens > tpm:
            return (
                False,
                f"total_tokens ({envelope.estimated_total_tokens}) > provider_tpm ({tpm})",
                None,
            )
        if tpd is not None and envelope.estimated_total_tokens > tpd:
            return (
                False,
                f"total_tokens ({envelope.estimated_total_tokens}) > provider_tpd ({tpd})",
                None,
            )

        # Do not treat unknown free-tier Groq quota as unlimited: guard against
        # oversized requests until headers report an authoritative TPM ceiling.
        if (
            provider == "groq"
            and self._free_only_mode
            and itpm is None
            and tpm is None
            and max_req is None
        ):
            raw_cap = os.environ.get("STRIX_GROQ_UNVERIFIED_MAX_INPUT_TOKENS", "12000").strip()
            unverified_cap = int(raw_cap) if raw_cap.isdigit() else 12_000
            if envelope.estimated_input_tokens > unverified_cap:
                return (
                    False,
                    f"input_tokens ({envelope.estimated_input_tokens}) > conservative_groq_cap ({unverified_cap})",
                    None,
                )

        # Sliding-window & active in-flight reservations
        used_in = sum(ev[1] for ev in bucket.token_events)
        used_tot = sum(ev[2] for ev in bucket.token_events)
        used_reqs = len(bucket.token_events)
        inflight_in = sum(r[1] for r in bucket.inflight_reservations.values())
        inflight_tot = sum(r[2] for r in bucket.inflight_reservations.values())
        inflight_reqs = len(bucket.inflight_reservations)

        oldest_wait = (
            max(1.0, bucket.token_events[0][0] + 60.0 - now_ts) if bucket.token_events else 15.0
        )

        if itpm is not None and (used_in + inflight_in + envelope.estimated_input_tokens) > itpm:
            return (
                False,
                f"itpm_window_saturated ({used_in}+{inflight_in}+{envelope.estimated_input_tokens}>{itpm})",
                oldest_wait,
            )

        if tpm is not None:
            if (
                blim.remaining_tokens is not None
                and blim.tokens_reset_at
                and now_ts < blim.tokens_reset_at
            ):
                avail = max(0, blim.remaining_tokens - inflight_tot)
                if envelope.estimated_total_tokens > avail:
                    return (
                        False,
                        f"tpm_remaining_insufficient (need={envelope.estimated_total_tokens}, avail={avail})",
                        max(1.0, blim.tokens_reset_at - now_ts),
                    )
            if (used_tot + inflight_tot + envelope.estimated_total_tokens) > tpm:
                return (
                    False,
                    f"tpm_window_saturated ({used_tot}+{inflight_tot}+{envelope.estimated_total_tokens}>{tpm})",
                    oldest_wait,
                )

        if rpm is not None:
            if (used_reqs + inflight_reqs + 1) > rpm:
                return (
                    False,
                    f"rpm_window_saturated ({used_reqs}+{inflight_reqs}+1>{rpm})",
                    oldest_wait,
                )
            if (
                blim.remaining_requests is not None
                and blim.remaining_requests <= inflight_reqs
                and blim.requests_reset_at
                and now_ts < blim.requests_reset_at
            ):
                return (
                    False,
                    f"rpm_remaining_exhausted (inflight={inflight_reqs})",
                    max(1.0, blim.requests_reset_at - now_ts),
                )

        return True, None, None

    def _record_admission_rejection_locked(
        self,
        *,
        provider: str,
        model: str,
        reason: str,
        envelope: RequestEnvelope | None,
    ) -> None:
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "provider": provider,
            "model": model,
            "reason": reason[:200],
            "estimated_input_tokens": envelope.estimated_input_tokens if envelope else 0,
            "estimated_total_tokens": envelope.estimated_total_tokens if envelope else 0,
        }
        self._admission_rejections.append(entry)
        if len(self._admission_rejections) > 50:
            self._admission_rejections = self._admission_rejections[-50:]

    def _model_object_for_locked(self, provider: str, litellm_model: str) -> DiscoveredModel:
        for m in self._default_models_for_provider(provider):
            if m.litellm_model == litellm_model:
                return m
        return DiscoveredModel(
            provider=provider,
            litellm_model=litellm_model,
            raw_id=bare_model_id(litellm_model),
            pricing_tier=classify_model_pricing_tier(provider, litellm_model),
            context_length=131_072,
            supports_images=(provider in ("openrouter", "google")),
        )

    def _select_route_locked(
        self,
        *,
        now_ts: float,
        envelope: RequestEnvelope | None = None,
    ) -> ResolvedRoute | None:
        if not self._enabled:
            return None

        req_tokens = envelope.estimated_total_tokens if envelope else 0
        needs_tools = envelope.needs_tools if envelope else True
        needs_images = envelope.needs_images if envelope else False

        # 0. Sticky active route: avoid unnecessary switches when the current route
        #    is healthy, free-compliant, and passes capacity admission.
        if self._active_provider and self._active_model:
            for cred in self._candidate_credentials_for_provider_locked(self._active_provider):
                if self._active_cred_id and cred.cred_id != self._active_cred_id:
                    continue
                bucket = self._get_bucket_locked(self._active_provider, cred.quota_scope_group)
                if not self._is_bucket_available_locked(bucket, now_ts):
                    continue
                allowed, _ = is_model_allowed_free_only(
                    self._active_provider, self._active_model, free_only_mode=self._free_only_mode
                )
                if not allowed:
                    continue
                if not self._is_model_available_locked(
                    self._active_provider,
                    self._active_model,
                    now_ts,
                    scope_group=cred.quota_scope_group,
                ):
                    continue
                active_mdl = self._model_object_for_locked(
                    self._active_provider, self._active_model
                )
                if needs_images and not active_mdl.supports_images:
                    # Only stay on non-vision active model if no vision model can admit it.
                    pass
                else:
                    ok, reason, _ = self._check_capacity_locked(
                        provider=self._active_provider,
                        scope_group=cred.quota_scope_group,
                        model=active_mdl,
                        envelope=envelope,
                        now_ts=now_ts,
                    )
                    if ok:
                        is_fb = (
                            self._active_provider != self._primary_provider
                            or self._active_model != self._primary_model
                        )
                        return ResolvedRoute(
                            provider=self._active_provider,
                            model=self._active_model,
                            api_key=cred.secret,
                            api_base=None,
                            cred_id=cred.cred_id,
                            scope_group=cred.quota_scope_group,
                            context_window=active_mdl.context_length,
                            supports_images=active_mdl.supports_images,
                            is_fallback=is_fb,
                        )
                    if reason:
                        self._record_admission_rejection_locked(
                            provider=self._active_provider,
                            model=self._active_model,
                            reason=reason,
                            envelope=envelope,
                        )

        # 1. Scan providers in failover order and select best admitted candidate
        for prov in self._provider_order_locked():
            if self._free_only_mode and prov in ALWAYS_PAID_PROVIDERS:
                continue
            creds = self._candidate_credentials_for_provider_locked(prov)
            if not creds:
                continue

            models = list(self._default_models_for_provider(prov))
            if prov == self._primary_provider:
                allowed, _ = is_model_allowed_free_only(
                    prov, self._primary_model, free_only_mode=self._free_only_mode
                )
                if allowed:
                    prim_bare = bare_model_id(self._primary_model)
                    if not any(m.litellm_model == self._primary_model for m in models):
                        models.insert(
                            0,
                            DiscoveredModel(
                                provider=prov,
                                litellm_model=self._primary_model,
                                raw_id=prim_bare,
                                pricing_tier=classify_model_pricing_tier(prov, self._primary_model),
                                context_length=131_072,
                                supports_images=(prov in ("openrouter", "google")),
                            ),
                        )
            models.sort(
                key=lambda m: self._score_model_locked(
                    m,
                    required_tokens=req_tokens,
                    needs_tools=needs_tools,
                    needs_images=needs_images,
                    is_primary=(
                        prov == self._primary_provider and m.litellm_model == self._primary_model
                    ),
                ),
                reverse=True,
            )

            for cred in creds:
                bucket = self._get_bucket_locked(prov, cred.quota_scope_group)
                if not self._is_bucket_available_locked(bucket, now_ts):
                    continue
                for mdl in models:
                    allowed, _ = is_model_allowed_free_only(
                        prov, mdl.litellm_model, free_only_mode=self._free_only_mode
                    )
                    if not allowed:
                        continue
                    if not self._is_model_available_locked(
                        prov,
                        mdl.litellm_model,
                        now_ts,
                        scope_group=cred.quota_scope_group,
                    ):
                        continue
                    ok, reason, _ = self._check_capacity_locked(
                        provider=prov,
                        scope_group=cred.quota_scope_group,
                        model=mdl,
                        envelope=envelope,
                        now_ts=now_ts,
                    )
                    if not ok:
                        if reason:
                            self._record_admission_rejection_locked(
                                provider=prov,
                                model=mdl.litellm_model,
                                reason=reason,
                                envelope=envelope,
                            )
                        continue
                    is_fb = (
                        prov != self._primary_provider
                        or mdl.litellm_model != self._primary_model
                        or (
                            self._active_cred_id is not None
                            and cred.cred_id != self._active_cred_id
                        )
                    )
                    return ResolvedRoute(
                        provider=prov,
                        model=mdl.litellm_model,
                        api_key=cred.secret,
                        api_base=None,
                        cred_id=cred.cred_id,
                        scope_group=cred.quota_scope_group,
                        context_window=mdl.context_length,
                        supports_images=mdl.supports_images,
                        is_fallback=is_fb,
                    )
        return None

    def resolve_route(
        self,
        *,
        agent_id: str | None = None,
        envelope: RequestEnvelope | None = None,
    ) -> ResolvedRoute | None:
        """Select a healthy, free-compliant, capacity-admitted route."""
        with self._lock:
            if not self._enabled:
                return None
            now_ts = time.time()
            route = self._select_route_locked(now_ts=now_ts, envelope=envelope)
            if route is None:
                return None
            if (route.provider, route.model) != (
                self._active_provider,
                self._active_model,
            ):
                self._record_switch_locked(
                    from_provider=self._active_provider,
                    from_model=self._active_model,
                    to_provider=route.provider,
                    to_model=route.model,
                    reason=route.reason
                    or "active route switched to healthy capacity-compatible model",
                    agent_id=agent_id,
                )
            self._active_provider = route.provider
            self._active_model = route.model
            self._active_cred_id = route.cred_id
            return route

    def resolve_route_with_reservation(
        self,
        *,
        agent_id: str | None = None,
        envelope: RequestEnvelope | None = None,
    ) -> tuple[ResolvedRoute | None, str | None]:
        """Atomically select a route and reserve its estimated token/request capacity."""
        with self._lock:
            if not self._enabled:
                return None, None
            now_ts = time.time()
            route = self._select_route_locked(now_ts=now_ts, envelope=envelope)
            if route is None:
                return None, None
            if (route.provider, route.model) != (
                self._active_provider,
                self._active_model,
            ):
                self._record_switch_locked(
                    from_provider=self._active_provider,
                    from_model=self._active_model,
                    to_provider=route.provider,
                    to_model=route.model,
                    reason=route.reason
                    or "active route switched to healthy capacity-compatible model",
                    agent_id=agent_id,
                )
            self._active_provider = route.provider
            self._active_model = route.model
            self._active_cred_id = route.cred_id

            res_id = f"res-{int(now_ts * 1000)}-{len(self._reservations_index) + 1}"
            in_tok = envelope.estimated_input_tokens if envelope else 0
            tot_tok = envelope.estimated_total_tokens if envelope else 0
            bucket = self._get_bucket_locked(route.provider, route.scope_group)
            bucket.inflight_reservations[res_id] = (now_ts, in_tok, tot_tok, route.model)
            self._reservations_index[res_id] = (route.provider, route.scope_group)
            return route, res_id

    def release_reservation(
        self,
        reservation_id: str | None,
        *,
        committed: bool = False,
        actual_input_tokens: int | None = None,
        actual_output_tokens: int | None = None,
    ) -> None:
        """Release an in-flight capacity reservation and optionally commit token usage to the window."""
        if not reservation_id:
            return
        now_ts = time.time()
        with self._lock:
            key = self._reservations_index.pop(reservation_id, None)
            if key is None:
                return
            bucket = self._buckets.get(key)
            if bucket is None:
                return
            res = bucket.inflight_reservations.pop(reservation_id, None)
            if committed and res is not None:
                _, est_in, est_tot, _ = res
                in_tok = actual_input_tokens if actual_input_tokens is not None else est_in
                tot_tok = (
                    (actual_input_tokens or 0) + (actual_output_tokens or 0)
                    if actual_input_tokens is not None or actual_output_tokens is not None
                    else est_tot
                )
                bucket.token_events.append((now_ts, max(0, in_tok), max(0, tot_tok)))
                bucket.rpm_timestamps.append(now_ts)
                self._prune_window_locked(bucket, now_ts)

    def _record_switch_locked(
        self,
        *,
        from_provider: str,
        from_model: str,
        to_provider: str,
        to_model: str,
        reason: str,
        agent_id: str | None = None,
    ) -> None:
        switch_type = (
            "provider_fallback"
            if from_provider != to_provider
            else ("model_fallback" if from_model != to_model else "credential_rotation")
        )
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "from_provider": from_provider,
            "from_model": from_model,
            "to_provider": to_provider,
            "to_model": to_model,
            "switch_type": switch_type,
            "reason": self.redact_secrets(reason)[:300],
            "agent_id": agent_id,
        }
        self._switches.append(entry)
        logger.warning(
            "AI fallback switch (%s): %s/%s -> %s/%s (%s)",
            agent_id or "system",
            from_provider,
            bare_model_id(from_model),
            to_provider,
            bare_model_id(to_model),
            entry["reason"],
        )
        try:
            from strix.report.state import get_global_report_state

            rs = get_global_report_state()
            if rs is not None:
                switches = rs.run_record.setdefault("provider_switches", [])
                if isinstance(switches, list):
                    switches.append(entry)
                rs.run_record["active_provider"] = to_provider
                rs.run_record["active_model"] = to_model
        except Exception:
            pass

    def _score_model_locked(
        self,
        model: DiscoveredModel,
        *,
        required_tokens: int = 0,
        needs_tools: bool = True,
        needs_images: bool = False,
        is_primary: bool = False,
    ) -> float:
        """Score an eligible model by capability tier, context window, reliability, and latency."""
        if needs_tools and not model.supports_tools:
            return -1e9
        if required_tokens > 0 and model.context_length < required_tokens:
            return -1e9
        score = 500.0 if is_primary else 0.0
        if needs_images and model.supports_images:
            score += 500.0
        pref_map: dict[str, tuple[str, ...]] = {
            "openrouter": _PREFERRED_OPENROUTER_FREE,
            "groq": _PREFERRED_GROQ_FREE,
            "google": _PREFERRED_GOOGLE_FREE,
        }
        prefs = pref_map.get(model.provider, ())
        if model.raw_id in prefs:
            score += 1000.0 - prefs.index(model.raw_id) * 50.0
        score += min(100.0, model.context_length / 10_000.0)
        stats = self._model_stats.get((model.provider, model.litellm_model))
        if stats:
            score += min(50.0, stats.get("successes", 0.0) * 2.0)
            score -= stats.get("failures", 0.0) * 25.0
            score -= min(50.0, stats.get("avg_latency_ms", 0.0) / 200.0)
        return score

    def record_response_headers(
        self,
        provider: str,
        scope_group: str,
        model: str,
        headers: dict[str, str] | None,
    ) -> None:
        """Update observed provider/model quota limits from HTTP response headers."""
        if not headers:
            return
        now_ts = time.time()
        qmeta = _parse_quota_metadata(headers, "", now_ts)
        if not qmeta:
            return
        self.set_observed_limits(
            provider,
            scope_group,
            model,
            tpm_limit=qmeta.get("tpm_limit"),
            itpm_limit=qmeta.get("itpm_limit"),
            tpd_limit=qmeta.get("tpd_limit"),
            rpm_limit=qmeta.get("rpm_limit"),
            rpd_limit=qmeta.get("rpd_limit"),
            max_request_tokens=qmeta.get("max_request_tokens"),
            remaining_tokens=qmeta.get("remaining_tokens"),
            remaining_requests=qmeta.get("remaining_requests"),
            tokens_reset_at=qmeta.get("tokens_reset_at"),
            requests_reset_at=qmeta.get("requests_reset_at"),
        )

    def record_success(
        self,
        provider: str,
        scope_group: str,
        model: str,
        *,
        latency_ms: float | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        if headers:
            self.record_response_headers(provider, scope_group, model, headers)
        with self._lock:
            bucket = self._get_bucket_locked(provider, scope_group)
            bucket.consecutive_failures = 0
            bucket.last_429_count = 0
            bucket.cooldown_until = None
            bucket.circuit_open_until = None
            bucket.last_error = None
            self._model_cooldowns.pop((provider, model), None)
            st = self._model_stats.setdefault(
                (provider, model), {"successes": 0.0, "failures": 0.0, "avg_latency_ms": 0.0}
            )
            st["successes"] += 1.0
            if latency_ms is not None and latency_ms >= 0:
                n = st["successes"]
                st["avg_latency_ms"] = ((st["avg_latency_ms"] * (n - 1.0)) + latency_ms) / n

    def record_failure(
        self,
        *,
        provider: str,
        scope_group: str,
        cred_id: str | None,
        model: str,
        exc: BaseException,
        agent_id: str | None = None,
        envelope: RequestEnvelope | None = None,
    ) -> ClassifiedError:
        """Update shared quota/cooldown state from an inference failure and return classification."""
        now_ts = time.time()
        classified = classify_llm_error(exc, now_ts=now_ts)
        safe_msg = self.redact_secrets(classified.message)[:300]
        err_headers = _extract_error_headers(exc)

        with self._lock:
            st = self._model_stats.setdefault(
                (provider, model), {"successes": 0.0, "failures": 0.0, "avg_latency_ms": 0.0}
            )
            st["failures"] += 1.0
            bucket = self._get_bucket_locked(provider, scope_group)

            # Record any authoritative limits parsed from headers / error body
            if (
                classified.observed_tpm_limit
                or classified.observed_itpm_limit
                or classified.observed_tpd_limit
                or classified.observed_rpm_limit
                or classified.observed_rpd_limit
                or classified.observed_max_request_tokens
                or err_headers
            ):
                qmeta = _parse_quota_metadata(err_headers, classified.message, now_ts)
                self.set_observed_limits(
                    provider,
                    scope_group,
                    model,
                    tpm_limit=classified.observed_tpm_limit or qmeta.get("tpm_limit"),
                    itpm_limit=classified.observed_itpm_limit or qmeta.get("itpm_limit"),
                    tpd_limit=classified.observed_tpd_limit or qmeta.get("tpd_limit"),
                    rpm_limit=classified.observed_rpm_limit or qmeta.get("rpm_limit"),
                    rpd_limit=classified.observed_rpd_limit or qmeta.get("rpd_limit"),
                    max_request_tokens=classified.observed_max_request_tokens
                    or qmeta.get("max_request_tokens"),
                    remaining_tokens=qmeta.get("remaining_tokens"),
                    remaining_requests=qmeta.get("remaining_requests"),
                    tokens_reset_at=qmeta.get("tokens_reset_at"),
                    requests_reset_at=qmeta.get("requests_reset_at"),
                )

            if classified.category == "auth_or_org_error":
                self._event_counts["auth_failures"] += 1
                for c in self._credentials:
                    if c.cred_id == cred_id or (
                        c.provider == provider and c.quota_scope_group == scope_group
                    ):
                        c.status = (
                            "ORG_RESTRICTED"
                            if any(m in safe_msg.lower() for m in _ORG_RESTRICTED_MARKERS)
                            else "AUTH_FAILED"
                        )
                        c.last_error = safe_msg
                bucket.last_error = safe_msg
            elif classified.category == "daily_quota_exhausted":
                self._event_counts["quota_exhaustion_events"] += 1
                until = classified.reset_epoch_s or _next_utc_midnight_epoch(now_ts)
                bucket.daily_exhausted_until = max(bucket.daily_exhausted_until or 0.0, until)
                bucket.last_error = safe_msg
                logger.warning(
                    "Quota exhausted for %s [%s] until %s — stopping requests to this bucket",
                    provider,
                    scope_group,
                    datetime.fromtimestamp(until, tz=UTC).isoformat(),
                )
            elif classified.category == "model_not_found":
                self._event_counts["http_404_errors"] += 1
                until = now_ts + _MODEL_404_COOLDOWN_SECONDS
                msg_low = safe_msg.lower()
                is_retired = any(m in msg_low for m in _RETIRED_MODEL_MARKERS)
                self._route_model_cooldowns[(provider, scope_group, model)] = (
                    until,
                    "retired_model" if is_retired else "project_or_endpoint_404",
                )
                if is_retired:
                    self._model_cooldowns[(provider, model)] = max(
                        self._model_cooldowns.get((provider, model), 0.0), until
                    )
                self._save_availability_cache_locked()
                bucket.last_error = safe_msg
            elif classified.category == "request_too_large_for_quota":
                self._event_counts["temporary_rate_limit_events"] += 1
                # The single request exceeded this model's TPM/ITPM/request ceiling.
                # Do NOT put the entire provider bucket in long cooldown; record the
                # ceiling on this model (above) and short-cooldown the model so a
                # larger-capacity route handles this request while smaller requests
                # remain eligible on other models.
                self._model_cooldowns[(provider, model)] = max(
                    self._model_cooldowns.get((provider, model), 0.0),
                    now_ts + (classified.retry_after_s or 15.0),
                )
                bucket.last_error = safe_msg
            elif classified.category == "rate_limit_burst":
                self._event_counts["temporary_rate_limit_events"] += 1
                bucket.last_429_count += 1
                backoff = classified.retry_after_s or min(
                    180.0, 15.0 * (2 ** min(3, bucket.last_429_count - 1))
                )
                until = max(now_ts + backoff, classified.reset_epoch_s or 0.0)
                if classified.is_model_level_only:
                    self._model_cooldowns[(provider, model)] = until
                else:
                    bucket.cooldown_until = max(bucket.cooldown_until or 0.0, until)
                bucket.last_error = safe_msg
            elif classified.category == "transient_error":
                self._event_counts["network_server_errors"] += 1
                bucket.consecutive_failures += 1
                bucket.last_error = safe_msg
                if bucket.consecutive_failures >= _CIRCUIT_FAILURE_THRESHOLD:
                    bucket.circuit_open_until = now_ts + _CIRCUIT_COOLDOWN_SECONDS
                    logger.warning(
                        "Circuit breaker OPEN for %s [%s] for %.0fs",
                        provider,
                        scope_group,
                        _CIRCUIT_COOLDOWN_SECONDS,
                    )
            else:
                self._event_counts["other_errors"] += 1

            if classified.triggers_fallback and self._enabled:
                next_route = self._select_route_locked(now_ts=now_ts, envelope=envelope)
                if next_route is not None and (
                    next_route.provider != self._active_provider
                    or next_route.model != self._active_model
                    or next_route.cred_id != self._active_cred_id
                ):
                    self._record_switch_locked(
                        from_provider=provider,
                        from_model=model,
                        to_provider=next_route.provider,
                        to_model=next_route.model,
                        reason=f"{classified.category}: {safe_msg[:120]}",
                        agent_id=agent_id,
                    )
                    self._active_provider = next_route.provider
                    self._active_model = next_route.model
                    self._active_cred_id = next_route.cred_id

        return classified

    def earliest_recovery_wait(
        self, *, envelope: RequestEnvelope | None = None
    ) -> tuple[float | None, list[str]]:
        """Return ``(wait_seconds, reasons)`` for the soonest cooldown/window reset among compatible routes.

        Routes that are permanently incompatible with ``envelope`` (e.g. request larger than
        the provider's TPM/ITPM or model context window even after reset) do NOT contribute a
        wait time, preventing pointless sleeping before guaranteed rejection.
        """
        now_ts = time.time()
        waits: list[float] = []
        reasons: list[str] = []
        seen_reasons: set[str] = set()

        def _add_reason(msg: str) -> None:
            if msg not in seen_reasons:
                seen_reasons.add(msg)
                reasons.append(msg)

        with self._lock:
            for prov in self._provider_order_locked():
                if self._free_only_mode and prov in ALWAYS_PAID_PROVIDERS:
                    continue
                creds = self._candidate_credentials_for_provider_locked(prov)
                if not creds:
                    continue
                models = list(self._default_models_for_provider(prov))
                for cred in creds:
                    b = self._get_bucket_locked(prov, cred.quota_scope_group)
                    if b.daily_exhausted_until and b.daily_exhausted_until > now_ts:
                        _add_reason(f"{prov} [{cred.quota_scope_group}]: daily quota exhausted")
                        continue
                    cd = max(b.cooldown_until or 0.0, b.circuit_open_until or 0.0)
                    for mdl in models or [self._model_object_for_locked(prov, self._primary_model)]:
                        allowed, _ = is_model_allowed_free_only(
                            prov, mdl.litellm_model, free_only_mode=self._free_only_mode
                        )
                        if not allowed:
                            continue
                        ok, rej_reason, cap_wait = self._check_capacity_locked(
                            provider=prov,
                            scope_group=cred.quota_scope_group,
                            model=mdl,
                            envelope=envelope,
                            now_ts=now_ts,
                        )
                        if not ok and cap_wait is None:
                            if rej_reason:
                                _add_reason(f"{prov}/{mdl.raw_id}: {rej_reason}")
                            continue
                        mdl_cd = self._model_cooldowns.get((prov, mdl.litellm_model), 0.0)
                        route_entry = self._route_model_cooldowns.get(
                            (prov, cred.quota_scope_group, mdl.litellm_model)
                        )
                        route_cd = route_entry[0] if route_entry is not None else 0.0
                        total_cd = max(cd, mdl_cd, route_cd)
                        if total_cd > now_ts:
                            waits.append(total_cd - now_ts)
                            _add_reason(
                                f"{prov} [{cred.quota_scope_group}]: cooling down ({int(total_cd - now_ts)}s)"
                            )
                        elif cap_wait is not None and cap_wait > 0:
                            waits.append(cap_wait)
                            _add_reason(
                                f"{prov} [{cred.quota_scope_group}]: window saturated ({int(cap_wait)}s)"
                            )
        return (min(waits) if waits else None), reasons

    async def acquire_concurrency_slot(self) -> asyncio.Semaphore | None:
        """Return the shared event-loop semaphore gating concurrent free-tier LLM calls."""
        if not self.enabled:
            return None
        loop = asyncio.get_running_loop()
        with self._lock:
            if self._concurrency_sem is None or self._sem_loop is not loop:
                self._concurrency_sem = asyncio.Semaphore(self._max_concurrent)
                self._sem_loop = loop
            return self._concurrency_sem

    def recommended_input_budget(self, model: str | None = None) -> int | None:
        """Return effective single-request input token ceiling for the active/requested route."""
        with self._lock:
            prov = self._active_provider or self._primary_provider
            mdl_name = model or self._active_model or self._primary_model
            cred = (
                next(
                    (c for c in self._credentials if c.cred_id == self._active_cred_id),
                    None,
                )
                if self._active_cred_id
                else None
            )
            scope_group = cred.quota_scope_group if cred is not None else "global"
            bucket = self._buckets.get((prov, scope_group))
            spec = self._model_object_for_locked(prov, mdl_name)
            ctx = spec.context_length if spec is not None else None
            candidates: list[int] = []
            if ctx:
                candidates.append(int(ctx * 0.85))
            if bucket is not None:
                if bucket.limits.max_request_tokens:
                    candidates.append(int(bucket.limits.max_request_tokens * 0.85))
                if bucket.limits.itpm_limit:
                    candidates.append(int(bucket.limits.itpm_limit * 0.80))
                if bucket.limits.tpm_limit:
                    candidates.append(int(bucket.limits.tpm_limit * 0.80))
            return min(candidates) if candidates else None

    def recommended_max_concurrent_agents(self) -> int:
        """Return quota-aware specialist subagent concurrency (minimum 2 to keep validation enabled)."""
        now_ts = time.time()
        with self._lock:
            if not self._enabled:
                return 0
            healthy_creds = 0
            tight_itpm = False
            for cred in self._credentials:
                if cred.status in ("AUTH_FAILED", "ORG_RESTRICTED"):
                    continue
                if self._free_only_mode and cred.provider in ALWAYS_PAID_PROVIDERS:
                    continue
                bucket = self._get_bucket_locked(cred.provider, cred.quota_scope_group)
                if bucket.daily_exhausted_until and bucket.daily_exhausted_until > now_ts:
                    continue
                if bucket.circuit_open_until and bucket.circuit_open_until > now_ts:
                    continue
                healthy_creds += 1
                if bucket.limits.itpm_limit and bucket.limits.itpm_limit <= 20_000:
                    tight_itpm = True
            if healthy_creds <= 1 or tight_itpm:
                return 2
            if healthy_creds == 2 or self._free_only_mode:
                return min(3, max(2, self._max_concurrent))
            return min(4, max(2, self._max_concurrent))

    def get_switches(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._switches)

    def redact_secrets(self, text: str) -> str:
        if not text:
            return text
        with self._lock:
            secrets = list(self._secrets)
        out = text
        for sec in secrets:
            if sec and len(sec) > 6 and sec in out:
                out = out.replace(sec, "[REDACTED_API_KEY]")
        return out

    def get_status_snapshot(self) -> dict[str, Any]:
        """Return non-secret gateway telemetry for logs/reports/API."""
        now_ts = time.time()
        with self._lock:
            return {
                "enabled": self._enabled,
                "free_only_mode": self._free_only_mode,
                "primary_provider": self._primary_provider,
                "primary_model": self._primary_model,
                "active_provider": self._active_provider,
                "active_model": self._active_model,
                "credentials_loaded": len(self._credentials),
                "credentials_by_provider": {
                    p: sum(1 for c in self._credentials if c.provider == p)
                    for p in ("openrouter", "groq", "google")
                },
                "healthy_by_provider": {
                    p: sum(
                        1
                        for c in self._credentials
                        if c.provider == p and c.status not in ("AUTH_FAILED", "ORG_RESTRICTED")
                    )
                    for p in ("openrouter", "groq", "google")
                },
                "buckets": [
                    {
                        "provider": b.provider,
                        "scope_group": b.scope_group,
                        "daily_exhausted": bool(
                            b.daily_exhausted_until and b.daily_exhausted_until > now_ts
                        ),
                        "cooldown_remaining_s": max(0, int((b.cooldown_until or 0.0) - now_ts)),
                        "circuit_open": bool(
                            b.circuit_open_until and b.circuit_open_until > now_ts
                        ),
                        "inflight_reservations": len(b.inflight_reservations),
                        "observed_tpm_limit": b.limits.tpm_limit,
                        "observed_itpm_limit": b.limits.itpm_limit,
                        "observed_rpm_limit": b.limits.rpm_limit,
                        "last_error": b.last_error,
                    }
                    for b in self._buckets.values()
                ],
                "switches": list(self._switches),
                "provider_fallback_count": sum(
                    1
                    for s in self._switches
                    if s.get("switch_type") == "provider_fallback"
                    or s.get("from_provider") != s.get("to_provider")
                ),
                "model_fallback_count": sum(
                    1
                    for s in self._switches
                    if s.get("switch_type") == "model_fallback"
                    or (
                        s.get("from_provider") == s.get("to_provider")
                        and s.get("from_model") != s.get("to_model")
                    )
                ),
                "quota_exhaustion_events": self._event_counts["quota_exhaustion_events"],
                "temporary_rate_limit_events": self._event_counts["temporary_rate_limit_events"],
                "http_404_errors": self._event_counts["http_404_errors"],
                "auth_failures": self._event_counts["auth_failures"],
                "network_server_errors": self._event_counts["network_server_errors"],
                "admission_rejections_count": len(self._admission_rejections),
                "route_unavailable_models": [
                    {"provider": prov, "scope_group": scope, "model": mdl, "reason": rsn}
                    for (prov, scope, mdl), (until, rsn) in self._route_model_cooldowns.items()
                    if until > now_ts
                ],
                "admission_rejections": list(self._admission_rejections[-20:]),
            }


_GATEWAY = ProviderFallbackGateway()


def get_fallback_gateway() -> ProviderFallbackGateway:
    return _GATEWAY


def max_cooldown_wait_seconds() -> float:
    try:
        return max(
            0.0,
            float(os.environ.get("STRIX_MAX_COOLDOWN_WAIT_SECONDS", _DEFAULT_MAX_COOLDOWN_WAIT_S)),
        )
    except ValueError:
        return _DEFAULT_MAX_COOLDOWN_WAIT_S
