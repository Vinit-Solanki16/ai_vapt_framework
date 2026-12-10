import { execFile, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { GoogleGenAI, ThinkingLevel } from "@google/genai";
import type {
  AgentRoleId,
  AiProviderConfig,
  AntigravityAuthMethod,
  AntigravityConfig,
  AntigravityInteractionStep,
  AntigravityReasoningLevel,
  AntigravityStatusSnapshot,
  ConfidentialityConfig,
} from "../types.ts";
import { redactForExternalAi } from "./confidentiality.ts";

const execFileAsync = promisify(execFile);

const USER_AGENT_HEADERS = { "User-Agent": "aistudio-build" };
const GOOGLE_OAUTH_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo";
type AgyIsolationMode = "bubblewrap" | "process_only_test" | "unavailable";

async function resolveAgySandboxBinary(): Promise<string | null> {
  const candidates = [
    (process.env.AI_VAPT_AGY_SANDBOX_BIN || "").trim(),
    "bwrap",
    "bubblewrap",
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      await execFileAsync(candidate, ["--version"], { timeout: 1500 });
      return candidate;
    } catch {
      // Try the next supported OS sandbox implementation.
    }
  }
  return null;
}

async function getAgyIsolationMode(): Promise<AgyIsolationMode> {
  const sandbox = await resolveAgySandboxBinary();
  if (sandbox) return "bubblewrap";
  // The test-only fallback is used exclusively by controlled fake-agy fixtures.
  if (
    process.argv.includes("--test") ||
    process.env.NODE_ENV === "test" ||
    process.argv.some((arg) => arg.endsWith(".test.ts") || arg.endsWith(".test.js"))
  ) {
    return "process_only_test";
  }
  return "unavailable";
}

/**
 * In-memory ephemeral Google OAuth Bearer session (NEVER persisted to disk or localStorage).
 * Populated only when an operator connects an official Google OAuth 2.0 access token
 * (for example via Google Identity Services or `gcloud auth print-access-token`).
 */
interface EphemeralGoogleOAuthSession {
  accessToken: string;
  accountEmail?: string;
  scopes: string[];
  expiresAt?: string;
  gcpProjectId?: string;
  connectedAt: string;
}

let oauthSession: EphemeralGoogleOAuthSession | null = null;
let oauthExpiredNeedsReauth = false;

interface DiscoveredModelEntry {
  id: string;
  displayName?: string;
  verified: boolean;
  source: "agy_cli_models" | "google_oauth_api" | "vertex_adc_api" | "reference_catalog";
  supportedReasoningLevels: AntigravityReasoningLevel[];
}

interface AntigravityVerificationCache {
  verifiedAt: string;
  authPath: AntigravityStatusSnapshot["activeAuthPath"];
  status: "verified" | "access_denied";
  detail: string;
  discoveredModels: DiscoveredModelEntry[];
}

let lastVerificationCache: AntigravityVerificationCache | null = null;

interface ActiveAgyCliLoginSession {
  child: ChildProcess;
  startedAt: string;
  authUrl?: string;
  detail: string;
  timer: ReturnType<typeof setTimeout>;
  sandboxDir: string;
  cancelledByOperator?: boolean;
}

let activeAgyCliLogin: ActiveAgyCliLoginSession | null = null;
let lastAgyCliLoginError: string | undefined;

function createIsolatedAgySandboxDir(prefix = "ai-vapt-agy-sandbox-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // Best-effort permission hardening on platforms without POSIX chmod
  }
  return dir;
}

function removeIsolatedAgySandboxDir(dir?: string): void {
  if (!dir) return;
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Non-fatal temp cleanup
  }
}

function isProcessGroupAlive(pid: number): boolean {
  if (pid <= 0) return false;
  try {
    process.kill(process.platform !== "win32" ? -pid : pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

export function terminateChildProcessGroup(child: ChildProcess, signal: NodeJS.Signals = "SIGTERM"): void {
  const pid = child.pid;
  if (typeof pid === "number" && pid > 0 && process.platform !== "win32") {
    try {
      process.kill(-pid, signal);
    } catch {
      try {
        child.kill(signal);
      } catch {
        // already exited
      }
    }
    if (signal === "SIGTERM") {
      const killTimer = setTimeout(() => {
        try {
          process.kill(-pid, "SIGKILL");
        } catch {
          try {
            child.kill("SIGKILL");
          } catch {
            // already exited
          }
        }
      }, 1000);
      if (typeof killTimer.unref === "function") killTimer.unref();
    }
    return;
  }
  try {
    child.kill(signal);
  } catch {
    // already exited
  }
}

/**
 * Sends SIGTERM to the child's process group, escalates to SIGKILL if needed,
 * and waits until the child/process group is confirmed exited (or timeout expires).
 */
export async function terminateChildProcessGroupAndConfirm(
  child: ChildProcess,
  timeoutMs = 2500
): Promise<boolean> {
  const pid = child.pid;
  if (!pid || child.exitCode !== null || child.signalCode !== null) {
    return !pid || !isProcessGroupAlive(pid);
  }

  terminateChildProcessGroup(child, "SIGTERM");

  const deadline = Date.now() + Math.max(300, timeoutMs);
  const escalateAt = Date.now() + Math.min(800, Math.floor(timeoutMs / 2));
  let escalated = false;

  while (Date.now() < deadline) {
    const childExited = child.exitCode !== null || child.signalCode !== null;
    if (childExited && !isProcessGroupAlive(pid)) {
      return true;
    }
    if (!escalated && Date.now() >= escalateAt) {
      escalated = true;
      terminateChildProcessGroup(child, "SIGKILL");
    }
    await new Promise((r) => setTimeout(r, 40));
  }

  terminateChildProcessGroup(child, "SIGKILL");
  await new Promise((r) => setTimeout(r, 60));
  return (child.exitCode !== null || child.signalCode !== null) && !isProcessGroupAlive(pid);
}

export function resetAntigravityVerificationCacheForTests(): void {
  lastVerificationCache = null;
  oauthSession = null;
  oauthExpiredNeedsReauth = false;
  lastAgyCliLoginError = undefined;
  if (activeAgyCliLogin) {
    activeAgyCliLogin.cancelledByOperator = true;
    clearTimeout(activeAgyCliLogin.timer);
    terminateChildProcessGroup(activeAgyCliLogin.child, "SIGTERM");
    removeIsolatedAgySandboxDir(activeAgyCliLogin.sandboxDir);
    activeAgyCliLogin = null;
  }
}

export function normalizeAntigravityAuthMethod(
  method?: string
): "agy_cli_google_account" | "google_adc_vertex" | "google_oauth_bearer" {
  if (method === "google_adc_vertex") return "google_adc_vertex";
  if (method === "google_oauth_bearer") return "google_oauth_bearer";
  // Legacy alias "antigravity_cli_google_auth" or removed "server_standard_hydrogen" map to official agy CLI Google Account
  return "agy_cli_google_account";
}

export const ANTIGRAVITY_ROLE_COMPATIBILITY: Record<
  AgentRoleId,
  { compatible: boolean; note: string }
> = {
  coordinator: {
    compatible: false,
    note: "Python Strix LiteLLM coordinator requires a Model Inference provider (OpenRouter, OpenAI, Anthropic, Google Gemini API, Ollama, or Cloud Hosted). Google Antigravity is an Agent Runtime and is never silently substituted.",
  },
  defensive_reviewer: {
    compatible: false,
    note: "Defensive reviewer directives run inside the Python Strix LiteLLM session; assign a Model Inference provider or inherit active.",
  },
  evidence_verifier: {
    compatible: true,
    note: "Deterministic Stage 3 SHA-256 verification; compatible with Google Antigravity when used for proof review.",
  },
  remediation_architect: {
    compatible: true,
    note: "Supports genuine Google Antigravity (`agy` CLI Google Account / Vertex ADC / OAuth Bearer) for defensive remediation guidance with pre-egress redaction.",
  },
  reporting_disclosure: {
    compatible: true,
    note: "Supports genuine Google Antigravity for human-approved report framing.",
  },
  ai_security_reviewer: {
    compatible: true,
    note: "Supports genuine Google Antigravity as an isolated Evaluator AI for AI & ML security assessments.",
  },
  application_assistant: {
    compatible: true,
    note: "Primary runtime for genuine Google Antigravity (`agy` CLI / Google Auth / Hydrogen) with default Low reasoning and bounded escalation.",
  },
};

export interface AntigravityModelDescriptor {
  id: string;
  label: string;
  tier: "standard" | "paid_managed";
  supportedReasoningLevels: AntigravityReasoningLevel[];
  googleAuthSupported: boolean;
  notes: string;
}

export const ANTIGRAVITY_MODELS: AntigravityModelDescriptor[] = [
  {
    id: "gemini-4-hydrogen",
    label: "Gemini 4 Hydrogen",
    tier: "standard",
    supportedReasoningLevels: ["low", "medium", "high", "xhigh"],
    googleAuthSupported: true,
    notes:
      "Reference catalog entry (unverified until live discovery succeeds). Fast, default-low reasoning model suitable for routine Assistant and security review tasks.",
  },
  {
    id: "antigravity-preview-09-2026",
    label: "Antigravity Managed Agent",
    tier: "paid_managed",
    supportedReasoningLevels: ["low", "medium", "high", "xhigh"],
    googleAuthSupported: true,
    notes:
      "Official Antigravity autonomous agent runtime via local `agy` CLI (Google Account login) or Vertex AI ADC / paid Interactions API tier.",
  },
];

const REASONING_ORDER: AntigravityReasoningLevel[] = ["low", "medium", "high", "xhigh"];

export function mapReasoningLevelToAgyEffort(
  level: AntigravityReasoningLevel
): "low" | "medium" | "high" | "xhigh" {
  // Official Google Antigravity `agy` CLI reasoning effort tiers: low | medium | high | xhigh
  if (level === "xhigh") return "xhigh";
  return level;
}

/**
 * Resolves a requested catalog model against the models actually exposed by the
 * authenticated `agy` session. Catalog entries are never treated as live access.
 */
export function resolveAvailableAntigravityModel(
  requestedModel: string,
  discoveredModels: Array<Pick<DiscoveredModelEntry, "id" | "verified">>,
  level: AntigravityReasoningLevel
): string | undefined {
  const requested = requestedModel.trim();
  if (!requested) return undefined;
  const verified = discoveredModels.filter((entry) => entry.verified && entry.id.trim());
  if (verified.length === 0) return requested;

  const candidates = [requested, `${requested}-${level}`];
  for (const candidate of candidates) {
    const exact = verified.find((entry) => entry.id === candidate);
    if (exact) return exact.id;
  }

  const prefixed = verified.filter((entry) => entry.id.startsWith(`${requested}-`));
  return prefixed.find((entry) => entry.id.endsWith(`-${level}`))?.id || prefixed[0]?.id;
}

export interface ParsedAgyStreamEvent {
  isJson: boolean;
  eventType: string;
  textDelta: string;
  finalResultText: string;
  promptTokens: number;
  completionTokens: number;
  cacheReadTokens: number;
  step?: Omit<AntigravityInteractionStep, "index">;
  isError: boolean;
  errorMessage?: string;
}

function extractTextFromUnknownContent(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object") {
          const rec = item as Record<string, unknown>;
          if (typeof rec.text === "string") return rec.text;
          if (typeof rec.delta === "string") return rec.delta;
          if (typeof rec.content === "string") return rec.content;
        }
        return "";
      })
      .join("");
  }
  if (value && typeof value === "object") {
    const rec = value as Record<string, unknown>;
    if (typeof rec.text === "string") return rec.text;
    if (typeof rec.delta === "string") return rec.delta;
    if (typeof rec.content === "string") return rec.content;
    if (Array.isArray(rec.parts)) return extractTextFromUnknownContent(rec.parts);
    if (Array.isArray(rec.content)) return extractTextFromUnknownContent(rec.content);
  }
  return "";
}

function extractUsageTokens(obj: Record<string, unknown> | undefined): {
  promptTokens: number;
  completionTokens: number;
  cacheReadTokens: number;
} {
  if (!obj) return { promptTokens: 0, completionTokens: 0, cacheReadTokens: 0 };
  const promptTokens = Number(obj.input_tokens ?? obj.prompt_tokens ?? obj.promptTokenCount ?? 0) || 0;
  const completionTokens =
    Number(obj.output_tokens ?? obj.completion_tokens ?? obj.candidatesTokenCount ?? 0) || 0;
  const cacheReadTokens =
    Number(
      obj.cache_read_tokens ??
        obj.cache_read_input_tokens ??
        obj.cachedContentTokenCount ??
        0
    ) || 0;
  return { promptTokens, completionTokens, cacheReadTokens };
}

/**
 * Parses a single NDJSON line from official `agy -p ... --output-format stream-json`.
 * Handles official `init`, nested `step_update` (with `step_type`, `step`, `tool_info`,
 * `subagent_info`, text deltas, and nested usage), terminal `result` records (`result`,
 * `response`, `output_text`, `status`, `is_error`, `usage` including `cache_read_tokens`),
 * and flat legacy/assistant events.
 */
export function parseAgyStreamJsonLine(line: string): ParsedAgyStreamEvent {
  const clean = line.trim();
  if (!clean) {
    return {
      isJson: false,
      eventType: "empty",
      textDelta: "",
      finalResultText: "",
      promptTokens: 0,
      completionTokens: 0,
      cacheReadTokens: 0,
      isError: false,
    };
  }

  let ev: Record<string, unknown>;
  try {
    const parsed = JSON.parse(clean);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        isJson: false,
        eventType: "plain",
        textDelta: "",
        finalResultText: "",
        promptTokens: 0,
        completionTokens: 0,
        cacheReadTokens: 0,
        isError: false,
      };
    }
    ev = parsed as Record<string, unknown>;
  } catch {
    return {
      isJson: false,
      eventType: "plain",
      textDelta: "",
      finalResultText: "",
      promptTokens: 0,
      completionTokens: 0,
      cacheReadTokens: 0,
      isError: false,
    };
  }

  const evType = String(ev.type || ev.event || "event");
  const nestedStep =
    ev.step && typeof ev.step === "object" && !Array.isArray(ev.step)
      ? (ev.step as Record<string, unknown>)
      : undefined;
  const nestedData =
    ev.data && typeof ev.data === "object" && !Array.isArray(ev.data)
      ? (ev.data as Record<string, unknown>)
      : undefined;

  const usageCandidate = (ev.usage ||
    ev.usageMetadata ||
    nestedStep?.usage ||
    nestedStep?.usageMetadata ||
    nestedData?.usage) as Record<string, unknown> | undefined;
  const usage = extractUsageTokens(usageCandidate);

  let textDelta = "";
  let finalResultText = "";
  let step: Omit<AntigravityInteractionStep, "index"> | undefined;
  let isError = false;
  let errorMessage: string | undefined;

  if (evType === "init") {
    const modelName = typeof ev.model === "string" ? ev.model : undefined;
    const sessionId = typeof ev.session_id === "string" ? ev.session_id : undefined;
    step = {
      type: "init",
      summary: modelName
        ? `Initialized agy stream-json session (${modelName})`
        : "Initialized agy stream-json session",
      detail: sessionId ? `session_id=${sessionId}` : undefined,
      timestamp: new Date().toISOString(),
    };
  } else if (evType === "step_update") {
    const stepType = String(
      ev.step_type || nestedStep?.step_type || nestedStep?.type || ev.subtype || "step_update"
    );
    const toolInfo = (ev.tool_info || nestedStep?.tool_info || ev.tool) as
      | Record<string, unknown>
      | undefined;
    const subagentInfo = (ev.subagent_info || nestedStep?.subagent_info || ev.subagent) as
      | Record<string, unknown>
      | undefined;

    const isThoughtStep = /thought|thinking|reasoning/i.test(stepType);
    const isToolOrSubagent = Boolean(toolInfo || subagentInfo || /tool|subagent|action|call/i.test(stepType));

    const plannerResp =
      nestedStep?.plannerResponse && typeof nestedStep.plannerResponse === "object"
        ? (nestedStep.plannerResponse as Record<string, unknown>)
        : undefined;

    if (!isThoughtStep && !isToolOrSubagent) {
      textDelta =
        (typeof ev.delta === "string" ? ev.delta : "") ||
        (typeof nestedStep?.delta === "string" ? nestedStep.delta : "") ||
        (typeof ev.text === "string" ? ev.text : "") ||
        (typeof nestedStep?.text === "string" ? nestedStep.text : "") ||
        (typeof plannerResp?.response === "string" ? plannerResp.response : "") ||
        (typeof plannerResp?.modifiedResponse === "string" ? plannerResp.modifiedResponse : "") ||
        extractTextFromUnknownContent(ev.content) ||
        extractTextFromUnknownContent(nestedStep?.content) ||
        extractTextFromUnknownContent(ev.message) ||
        extractTextFromUnknownContent(nestedStep?.message) ||
        extractTextFromUnknownContent(ev.part);
    }

    if (typeof plannerResp?.thought === "string" && plannerResp.thought.trim()) {
      step = {
        type: "reasoning",
        summary: `step_update:${stepType}`,
        detail: plannerResp.thought.slice(0, 220),
        timestamp: new Date().toISOString(),
      };
    }

    if (toolInfo) {
      const toolName = String(toolInfo.name || toolInfo.tool_name || toolInfo.tool || "tool");
      const toolStatus = String(toolInfo.status || toolInfo.state || ev.status || "update");
      step = {
        type: `step_update:${stepType}`,
        summary: `Tool ${toolName} (${toolStatus})`.slice(0, 180),
        detail:
          typeof toolInfo.summary === "string"
            ? toolInfo.summary.slice(0, 400)
            : typeof toolInfo.output === "string"
              ? toolInfo.output.slice(0, 400)
              : undefined,
        timestamp: new Date().toISOString(),
      };
    } else if (subagentInfo) {
      const subName = String(subagentInfo.name || subagentInfo.role || subagentInfo.id || "subagent");
      const subStatus = String(subagentInfo.status || subagentInfo.state || "update");
      step = {
        type: `step_update:${stepType}`,
        summary: `Subagent ${subName} (${subStatus})`.slice(0, 180),
        detail: typeof subagentInfo.task === "string" ? subagentInfo.task.slice(0, 400) : undefined,
        timestamp: new Date().toISOString(),
      };
    } else if (!step && (isThoughtStep || /status|plan|progress/i.test(stepType))) {
      const thoughtPreview = String(
        ev.summary ||
          nestedStep?.summary ||
          ev.text ||
          nestedStep?.text ||
          ev.delta ||
          stepType
      ).slice(0, 180);
      step = {
        type: `step_update:${stepType}`,
        summary: thoughtPreview,
        detail: typeof ev.detail === "string" ? ev.detail.slice(0, 400) : undefined,
        timestamp: new Date().toISOString(),
      };
    }
  } else if (evType === "result") {
    const statusStr = typeof ev.status === "string" ? ev.status.toLowerCase() : "";
    if (ev.is_error === true || statusStr === "error" || statusStr === "failed" || Boolean(ev.error)) {
      isError = true;
      errorMessage = String(
        (typeof ev.error === "object" && ev.error && "message" in ev.error
          ? (ev.error as { message?: unknown }).message
          : ev.error) ||
          ev.message ||
          ev.result ||
          "agy CLI returned an error result"
      );
    } else {
      finalResultText =
        extractTextFromUnknownContent(ev.result) ||
        extractTextFromUnknownContent(ev.response) ||
        extractTextFromUnknownContent(ev.output_text) ||
        extractTextFromUnknownContent(ev.text) ||
        extractTextFromUnknownContent(ev.content) ||
        extractTextFromUnknownContent(ev.message);
    }
  } else if (evType === "error") {
    isError = true;
    errorMessage = String(ev.message || ev.error || "Unknown `agy` CLI error");
  } else {
    // Flat assistant/delta/content events
    textDelta =
      typeof ev.delta === "string"
        ? ev.delta
        : typeof ev.text === "string" &&
            (evType.includes("text") ||
              evType.includes("delta") ||
              evType === "assistant" ||
              evType === "model_output")
          ? ev.text
          : evType === "assistant" || evType === "message"
            ? extractTextFromUnknownContent(ev.content || ev.message)
            : "";

    if (evType.includes("tool") || evType.includes("thought") || evType === "status" || evType === "step") {
      step = {
        type: evType,
        summary: String(ev.summary || ev.tool_name || ev.name || ev.message || evType).slice(0, 180),
        detail: typeof ev.detail === "string" ? ev.detail.slice(0, 400) : undefined,
        timestamp: new Date().toISOString(),
      };
    }
  }

  return {
    isJson: true,
    eventType: evType,
    textDelta,
    finalResultText,
    promptTokens: usage.promptTokens,
    completionTokens: usage.completionTokens,
    cacheReadTokens: usage.cacheReadTokens,
    step,
    isError,
    errorMessage,
  };
}

export function setGoogleOAuthBearerSession(params: {
  accessToken: string;
  accountEmail?: string;
  scopes?: string[];
  expiresInSeconds?: number;
  gcpProjectId?: string;
}): {
  connected: boolean;
  accountEmail?: string;
  expiresAt?: string;
  scopes: string[];
} {
  const token = params.accessToken.trim();
  if (!token) {
    oauthSession = null;
    return { connected: false, scopes: [] };
  }
  const expiresAt =
    typeof params.expiresInSeconds === "number" && Number.isFinite(params.expiresInSeconds)
      ? new Date(Date.now() + params.expiresInSeconds * 1000).toISOString()
      : undefined;
  oauthSession = {
    accessToken: token,
    accountEmail: params.accountEmail?.trim() || undefined,
    scopes: Array.isArray(params.scopes) ? params.scopes : [],
    expiresAt,
    gcpProjectId: params.gcpProjectId?.trim() || undefined,
    connectedAt: new Date().toISOString(),
  };
  oauthExpiredNeedsReauth = false;
  lastVerificationCache = null;
  return {
    connected: true,
    accountEmail: oauthSession.accountEmail,
    expiresAt: oauthSession.expiresAt,
    scopes: oauthSession.scopes,
  };
}

export function clearGoogleOAuthBearerSession(): void {
  oauthSession = null;
  oauthExpiredNeedsReauth = false;
  if (lastVerificationCache?.authPath === "google_oauth_bearer") {
    lastVerificationCache = null;
  }
}

export function getGoogleOAuthBearerSessionMeta(): {
  active: boolean;
  expired?: boolean;
  accountEmail?: string;
  expiresAt?: string;
  scopes: string[];
  gcpProjectId?: string;
} {
  if (!oauthSession) {
    return { active: false, expired: oauthExpiredNeedsReauth, scopes: [] };
  }
  if (oauthSession.expiresAt && Date.parse(oauthSession.expiresAt) <= Date.now()) {
    oauthSession = null;
    oauthExpiredNeedsReauth = true;
    if (lastVerificationCache?.authPath === "google_oauth_bearer") {
      lastVerificationCache = null;
    }
    return { active: false, expired: true, scopes: [] };
  }
  return {
    active: true,
    expired: false,
    accountEmail: oauthSession.accountEmail,
    expiresAt: oauthSession.expiresAt,
    scopes: oauthSession.scopes,
    gcpProjectId: oauthSession.gcpProjectId,
  };
}

/**
 * Verifies an official Google OAuth 2.0 access token against Google's public tokeninfo endpoint
 * before activating an in-memory Google Auth session. Never scrapes cookies or private endpoints.
 */
export async function verifyAndConnectGoogleOAuthToken(params: {
  accessToken: string;
  gcpProjectId?: string;
}): Promise<{
  ok: boolean;
  accountEmail?: string;
  scopes: string[];
  expiresAt?: string;
  detail: string;
}> {
  const trimmed = params.accessToken.trim();
  if (!trimmed || trimmed.length < 20) {
    return {
      ok: false,
      scopes: [],
      detail: "Invalid or empty Google OAuth access token.",
    };
  }
  try {
    const res = await fetch(
      `${GOOGLE_OAUTH_TOKENINFO_URL}?access_token=${encodeURIComponent(trimmed)}`,
      {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(8000),
      }
    );
    if (!res.ok) {
      return {
        ok: false,
        scopes: [],
        detail: `Google OAuth token verification rejected (HTTP ${res.status}). Obtain a fresh official token via gcloud auth print-access-token or Google OAuth 2.0.`,
      };
    }
    const info = (await res.json()) as {
      email?: string;
      scope?: string;
      expires_in?: string | number;
    };
    const scopes = (info.scope || "").split(/\s+/).filter(Boolean);
    const expiresSec = Number(info.expires_in || 0) || 3500;
    const saved = setGoogleOAuthBearerSession({
      accessToken: trimmed,
      accountEmail: info.email,
      scopes,
      expiresInSeconds: expiresSec,
      gcpProjectId: params.gcpProjectId,
    });
    return {
      ok: true,
      accountEmail: saved.accountEmail,
      scopes: saved.scopes,
      expiresAt: saved.expiresAt,
      detail: saved.accountEmail
        ? `Verified Google OAuth session for ${saved.accountEmail} (held in server memory only).`
        : "Verified Google OAuth Bearer session (held in server memory only).",
    };
  } catch (err) {
    return {
      ok: false,
      scopes: [],
      detail: `Unable to reach Google OAuth tokeninfo endpoint: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Smart reasoning-level selection for Gemini 4 Hydrogen & Antigravity `agy --effort`:
 * - Defaults to `low` (or operator's saved defaultReasoningLevel) for routine queries.
 * - Escalates to `medium` when justified by multi-factor technical complexity.
 * - Escalates to `high` ONLY when strictly necessary (deep audit / root-cause / exploit chain / threat model)
 *   and capped by both `config.maxEscalatedLevel` and the target model's supported reasoning levels.
 */
export function selectHydrogenReasoningLevel(params: {
  prompt: string;
  config: AntigravityConfig;
  explicitOverride?: AntigravityReasoningLevel;
  taskComplexity?: "routine" | "complex" | "deep_audit";
  supportedLevels?: AntigravityReasoningLevel[];
}): {
  level: AntigravityReasoningLevel;
  escalated: boolean;
  rationale: string;
} {
  const { prompt, config, explicitOverride, taskComplexity, supportedLevels } = params;
  const allowed =
    Array.isArray(supportedLevels) && supportedLevels.length > 0
      ? REASONING_ORDER.filter((l) => supportedLevels.includes(l))
      : REASONING_ORDER;

  const clampSupported = (lvl: AntigravityReasoningLevel): AntigravityReasoningLevel => {
    if (allowed.includes(lvl)) return lvl;
    const idx = REASONING_ORDER.indexOf(lvl);
    for (let i = idx; i >= 0; i--) {
      if (allowed.includes(REASONING_ORDER[i])) return REASONING_ORDER[i];
    }
    return allowed[0] || "low";
  };

  const baseLevel = clampSupported(
    REASONING_ORDER.includes(config.defaultReasoningLevel) ? config.defaultReasoningLevel : "low"
  );

  if (explicitOverride && REASONING_ORDER.includes(explicitOverride)) {
    const clamped = clampSupported(explicitOverride);
    return {
      level: clamped,
      escalated: clamped !== baseLevel,
      rationale:
        clamped === explicitOverride
          ? `Operator selected explicit reasoning level '${clamped}'.`
          : `Requested '${explicitOverride}' clamped to model-supported level '${clamped}'.`,
    };
  }

  if (config.escalationPolicy === "stay_low" || config.escalationPolicy === "manual_only") {
    return {
      level: baseLevel,
      escalated: false,
      rationale: `Escalation policy '${config.escalationPolicy}' keeps reasoning at '${baseLevel}'.`,
    };
  }

  const maxIdx = Math.max(0, REASONING_ORDER.indexOf(config.maxEscalatedLevel || "high"));
  const baseIdx = Math.max(0, REASONING_ORDER.indexOf(baseLevel));

  const lower = prompt.toLowerCase();
  const deepSignals = [
    "deep audit",
    "threat model",
    "root cause",
    "cross-file",
    "architecture review",
    "exploit chain",
    "verify regression",
    "full remediation plan",
    "xhigh",
  ];
  const complexSignals = [
    "compare",
    "refactor",
    "debug",
    "stack trace",
    "owasp",
    "mitre atlas",
    "gap-1",
    "gap-2",
    "diff",
    "patch",
    "correlate",
    "analyze",
    "diagnose",
  ];

  let targetIdx = baseIdx;
  let reason = `Routine prompt; staying on '${baseLevel}' reasoning for fast turnaround.`;

  if (taskComplexity === "deep_audit" || deepSignals.some((k) => lower.includes(k)) || prompt.length > 1600) {
    targetIdx = Math.min(maxIdx, Math.max(baseIdx, 2)); // "high" capped by maxEscalatedLevel
    reason = `Deep security/architecture reasoning needed; escalated to '${REASONING_ORDER[targetIdx]}'.`;
  } else if (
    taskComplexity === "complex" ||
    complexSignals.some((k) => lower.includes(k)) ||
    prompt.length > 480
  ) {
    targetIdx = Math.min(maxIdx, Math.max(baseIdx, 1)); // "medium" capped by maxEscalatedLevel
    reason = `Multi-factor technical analysis detected; escalated to '${REASONING_ORDER[targetIdx]}'.`;
  }

  const selected = clampSupported(REASONING_ORDER[targetIdx] || baseLevel);
  return {
    level: selected,
    escalated: selected !== baseLevel,
    rationale: reason,
  };
}

/**
 * Gemini 4 parameter hygiene:
 * - Maps reasoning levels cleanly to @google/genai ThinkingLevel (LOW, MEDIUM, HIGH, XHIGH).
 * - NEVER emits temperature, topP, topK, thinkingBudget, or "minimal" (all unsupported/harmful on Gemini 4).
 */
export function buildHydrogenGenerationConfig(
  level: AntigravityReasoningLevel,
  systemInstruction?: string
): {
  thinkingConfig: { thinkingLevel: ThinkingLevel };
  systemInstruction?: string;
} {
  const map: Record<AntigravityReasoningLevel, ThinkingLevel> = {
    low: ThinkingLevel.LOW,
    medium: ThinkingLevel.MEDIUM,
    high: ThinkingLevel.HIGH,
    xhigh: ThinkingLevel.XHIGH,
  };
  const cfg: {
    thinkingConfig: { thinkingLevel: ThinkingLevel };
    systemInstruction?: string;
  } = {
    thinkingConfig: {
      thinkingLevel: map[level] ?? ThinkingLevel.LOW,
    },
  };
  if (systemInstruction && systemInstruction.trim()) {
    cfg.systemInstruction = systemInstruction.trim();
  }
  return cfg;
}

/**
 * Extracts live "proof of work" steps and aggregates text across ALL `model_output` steps
 * from a Gemini Interactions / Antigravity response object.
 */
export function extractInteractionStepsAndText(interaction: unknown): {
  text: string;
  steps: AntigravityInteractionStep[];
} {
  const obj = (interaction && typeof interaction === "object" ? interaction : {}) as Record<string, unknown>;
  const rawSteps = Array.isArray(obj.steps)
    ? obj.steps
    : Array.isArray(obj.outputs)
      ? obj.outputs
      : [];
  const steps: AntigravityInteractionStep[] = [];
  const textParts: string[] = [];

  for (let i = 0; i < rawSteps.length; i++) {
    const s = rawSteps[i] as Record<string, unknown>;
    const type = String(s.type || s.kind || "step");
    let summary = "";
    let detail: string | undefined;

    if (typeof s.text === "string" && s.text.trim()) {
      summary = s.text.trim().slice(0, 180);
      detail = s.text.trim();
      if (type === "model_output" || type === "text" || type === "assistant") {
        textParts.push(s.text);
      }
    } else if (typeof s.summary === "string" && s.summary.trim()) {
      summary = s.summary.trim().slice(0, 180);
      detail = s.summary.trim();
    } else if (Array.isArray(s.content)) {
      const joined = s.content
        .map((c) => (c && typeof c === "object" && "text" in c ? String((c as Record<string, unknown>).text || "") : ""))
        .filter(Boolean)
        .join("\n");
      if (joined) {
        summary = joined.slice(0, 180);
        detail = joined;
        if (type === "model_output" || type === "assistant") {
          textParts.push(joined);
        }
      }
    } else if (typeof s.tool_name === "string" || typeof s.name === "string") {
      summary = `Tool step: ${String(s.tool_name || s.name)}`;
      detail = s.arguments ? JSON.stringify(s.arguments).slice(0, 400) : undefined;
    } else {
      summary = `Interaction step (${type})`;
    }

    steps.push({
      index: i + 1,
      type,
      summary,
      detail,
      timestamp: typeof s.timestamp === "string" ? s.timestamp : undefined,
    });
  }

  if (textParts.length === 0 && Array.isArray(obj.outputs)) {
    for (const out of obj.outputs as Array<Record<string, unknown>>) {
      if (typeof out?.text === "string" && out.text.trim()) {
        textParts.push(out.text);
      }
    }
  }
  if (textParts.length === 0 && typeof obj.output_text === "string" && obj.output_text.trim()) {
    textParts.push(obj.output_text);
  }

  return {
    text: textParts.join("\n\n").trim(),
    steps,
  };
}

/**
 * Parses model descriptors returned by `agy models` (JSON array/object OR human-readable lines).
 */
export function parseAgyModelsOutput(rawStdout: string): DiscoveredModelEntry[] {
  const trimmed = rawStdout.trim();
  if (!trimmed) return [];

  // 1) Try structured JSON output if `agy models` emits JSON
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const items = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === "object" && Array.isArray((parsed as { models?: unknown[] }).models)
          ? (parsed as { models: unknown[] }).models
          : [];
      const results: DiscoveredModelEntry[] = [];
      for (const item of items) {
        if (typeof item === "string" && item.trim()) {
          results.push({
            id: item.trim(),
            displayName: item.trim(),
            verified: true,
            source: "agy_cli_models",
            supportedReasoningLevels: ["low", "medium", "high", "xhigh"],
          });
        } else if (item && typeof item === "object") {
          const obj = item as Record<string, unknown>;
          const id = String(obj.id || obj.name || obj.model || "").replace(/^models\//, "").trim();
          if (!id) continue;
          const rawLevels = Array.isArray(obj.supportedReasoningLevels)
            ? obj.supportedReasoningLevels
            : Array.isArray(obj.effortLevels)
              ? obj.effortLevels
              : null;
          const levels: AntigravityReasoningLevel[] = rawLevels
            ? rawLevels
                .map((x) => {
                  const s = String(x).toLowerCase();
                  return s === "max" ? "xhigh" : (s as AntigravityReasoningLevel);
                })
                .filter((x): x is AntigravityReasoningLevel => REASONING_ORDER.includes(x))
            : ["low", "medium", "high", "xhigh"];
          results.push({
            id,
            displayName: String(obj.displayName || obj.label || id),
            verified: true,
            source: "agy_cli_models",
            supportedReasoningLevels: levels.length > 0 ? levels : ["low", "medium", "high"],
          });
        }
      }
      if (results.length > 0) return results.slice(0, 24);
    } catch {
      // Fall through to text parser
    }
  }

  // 2) Parse standard CLI table/list output from `agy models`
  const seen = new Set<string>();
  const models: DiscoveredModelEntry[] = [];
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("-") || line.startsWith("=")) continue;
    if (/^(model|id|available models|name)\b/i.test(line)) continue;
    // Strip bullet/asterisk markers (`* gemini-4-hydrogen (default)`)
    const cleaned = line.replace(/^[*•\-+]\s+/, "").trim();
    const token = cleaned.split(/\s+/)[0]?.replace(/[,:;]+$/, "");
    if (!token || !/^[a-z0-9][a-z0-9._:/-]{2,}$/i.test(token)) continue;
    if (seen.has(token)) continue;
    seen.add(token);
    const labelRest = cleaned.slice(token.length).trim().replace(/^[—–-]\s*/, "");
    models.push({
      id: token,
      displayName: labelRest ? `${token} (${labelRest.slice(0, 60)})` : token,
      verified: true,
      source: "agy_cli_models",
      supportedReasoningLevels: ["low", "medium", "high", "xhigh"],
    });
  }
  return models.slice(0, 24);
}

async function resolveBinaryPath(name: string): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync("which", [name], { timeout: 2500 });
    const bin = stdout.trim().split(/\r?\n/)[0]?.trim();
    return bin || null;
  } catch {
    return null;
  }
}

async function resolveOfficialAgyBinary(): Promise<{
  binPath: string | null;
  binaryName: "agy" | "antigravity" | null;
  legacyWarning?: string;
}> {
  const override = (process.env.AI_VAPT_AGY_BIN || "").trim();
  if (override) {
    try {
      fs.accessSync(override, fs.constants.X_OK);
      return { binPath: override, binaryName: "agy" };
    } catch {
      return {
        binPath: null,
        binaryName: null,
        legacyWarning: `AI_VAPT_AGY_BIN ('${override}') is not executable.`,
      };
    }
  }

  const agyPath = await resolveBinaryPath("agy");
  if (agyPath) {
    return { binPath: agyPath, binaryName: "agy" };
  }

  const legacyPath = await resolveBinaryPath("antigravity");
  if (legacyPath) {
    return {
      binPath: null,
      binaryName: "antigravity",
      legacyWarning:
        "Detected a legacy 'antigravity' binary, not the official Google Antigravity 'agy' CLI. Per https://antigravity.google/docs/, install the official 'agy' CLI and authenticate interactively by running `agy`.",
    };
  }

  return { binPath: null, binaryName: null };
}

/**
 * Strict minimal allowlist for spawning official `agy` CLI subprocesses.
 * Never copies arbitrary `process.env` secrets (OPENAI_API_KEY, OPENROUTER_API_KEY,
 * ANTHROPIC_API_KEY, GEMINI_API_KEY, AI_VAPT_*, STRIX_*, AWS_*, GITHUB_TOKEN, etc.).
 */
const AGY_CHILD_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "USERNAME",
  "SHELL",
  "TERM",
  "COLORTERM",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TMPDIR",
  "TEMP",
  "TMP",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_CACHE_HOME",
  "XDG_RUNTIME_DIR",
  "DISPLAY",
  "WAYLAND_DISPLAY",
  "DBUS_SESSION_BUS_ADDRESS",
  "SSH_CONNECTION",
  "SSH_TTY",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "SYSTEMROOT",
  "WINDIR",
  "APPDATA",
  "LOCALAPPDATA",
  "USERPROFILE",
  "PATHEXT",
] as const;

const AGY_ADC_ENV_ALLOWLIST = [
  "GOOGLE_APPLICATION_CREDENTIALS",
  "GOOGLE_CLOUD_PROJECT",
  "GCLOUD_PROJECT",
  "GOOGLE_CLOUD_LOCATION",
  "CLOUDSDK_CONFIG",
] as const;

export function buildAgyChildEnv(
  useAdcAuth: boolean,
  sourceEnv: NodeJS.ProcessEnv = process.env
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of AGY_CHILD_ENV_ALLOWLIST) {
    const val = sourceEnv[key];
    if (typeof val === "string" && val.length > 0) {
      env[key] = val;
    }
  }
  if (useAdcAuth) {
    env.AGY_ADC_AUTH = "1";
    for (const key of AGY_ADC_ENV_ALLOWLIST) {
      const val = sourceEnv[key];
      if (typeof val === "string" && val.length > 0) {
        env[key] = val;
      }
    }
  }
  return env;
}

async function probeAgyAcpSupport(binPath: string): Promise<boolean> {
  try {
    const res = await execFileAsync(binPath, ["acp", "--help"], {
      timeout: 2500,
      cwd: os.tmpdir(),
      env: buildAgyChildEnv(false),
    });
    const out = `${res.stdout || ""}\n${res.stderr || ""}`;
    return /acp|agent client protocol|--login/i.test(out);
  } catch {
    return false;
  }
}

/**
 * Starts an official interactive Google Account sign-in flow using the installed `agy` CLI
 * (`agy auth login --no-browser`, falling back to `agy acp --login` if needed).
 * Captures both immediate and delayed official Google authorization URLs printed by `agy`,
 * runs in an isolated 0o700 temp directory with strict allowlisted env, and NEVER claims
 * login succeeded solely from exit code 0 without live account verification.
 */
export async function startAgyCliLoginFlow(config?: AntigravityConfig): Promise<{
  ok: boolean;
  pending: boolean;
  verified?: boolean;
  authUrl?: string;
  detail: string;
}> {
  const resolved = await resolveOfficialAgyBinary();
  if (!resolved.binPath) {
    return {
      ok: false,
      pending: false,
      verified: false,
      detail:
        resolved.legacyWarning ||
        "Official Google Antigravity CLI (`agy`) is not installed on this host. Install `agy` per https://antigravity.google/docs/ and then sign in with your Google Account.",
    };
  }

  if (activeAgyCliLogin) {
    return {
      ok: true,
      pending: true,
      verified: false,
      authUrl: activeAgyCliLogin.authUrl,
      detail: activeAgyCliLogin.detail,
    };
  }

  lastAgyCliLoginError = undefined;
  const binPath = resolved.binPath;
  const acpSupported = await probeAgyAcpSupport(binPath);
  const attempts: string[][] = [
    ["auth", "login", "--no-browser"],
    ...(acpSupported ? [["acp", "--login"]] : []),
  ];

  for (const cmdArgs of attempts) {
    const sandboxDir = createIsolatedAgySandboxDir("ai-vapt-agy-login-");
    let keepSandboxForPending = false;
    const loginIsolation = await getAgyIsolationMode();

    const attemptResult = await new Promise<{
      launched: boolean;
      exitedEarly: boolean;
      exitCode: number | null;
      authUrl?: string;
      output: string;
      child?: ChildProcess;
    }>((resolve) => {
      let command = binPath;
      let args = cmdArgs;
      if (loginIsolation === "bubblewrap") {
        const realBin = fs.realpathSync(binPath);
        const binDir = path.dirname(realBin);
        const mountedBin = binDir.startsWith("/usr/") || binDir === "/usr"
          ? realBin
          : "/opt/ai-vapt-agy-bin/" + path.basename(realBin);
        fs.mkdirSync(path.join(sandboxDir, "home"), { recursive: true, mode: 0o700 });
        const wrapperArgs = [
          "--die-with-parent", "--new-session",
          "--ro-bind", "/usr", "/usr",
          "--ro-bind", "/etc", "/etc",
          "--ro-bind", "/lib", "/lib",
          "--ro-bind", "/lib64", "/lib64",
          "--proc", "/proc", "--dev", "/dev",
          "--tmpfs", "/tmp",
          "--bind", sandboxDir, "/work",
          "--chdir", "/work",
          "--setenv", "HOME", "/work/home",
          "--setenv", "TMPDIR", "/tmp",
        ];
        if (mountedBin !== realBin) wrapperArgs.push("--ro-bind", binDir, "/opt/ai-vapt-agy-bin");
        command = (process.env.AI_VAPT_AGY_SANDBOX_BIN || "bwrap").trim();
        args = [...wrapperArgs, "--", mountedBin, ...cmdArgs];
      }
      const child = spawn(command, args, {
        cwd: sandboxDir,
        env: buildAgyChildEnv(false),
        stdio: ["ignore", "pipe", "pipe"],
        detached: process.platform !== "win32",
      });
      let output = "";
      let authUrl: string | undefined;
      let done = false;

      const extractUrl = (chunk: string) => {
        output += chunk;
        const match = output.match(
          /https:\/\/(?:accounts\.google\.com|[\w.-]+\.google\.com|[\w.-]+\.googleusercontent\.com)[^\s"'<>]+/i
        );
        if (match) {
          const cleanUrl = match[0].replace(/[.,;)]+$/, "");
          if (!authUrl) {
            authUrl = cleanUrl;
          }
          // CRITICAL: also update activeAgyCliLogin dynamically when URL arrives AFTER the 3.5s window
          if (activeAgyCliLogin?.child === child) {
            activeAgyCliLogin.authUrl = cleanUrl;
            activeAgyCliLogin.detail =
              "Official `agy` CLI generated a Google Account sign-in link. Open or copy the link in your browser, complete sign-in, and AI-VAPT will verify live account access.";
          }
          if (!done) {
            done = true;
            clearTimeout(probeTimer);
            resolve({ launched: true, exitedEarly: false, exitCode: null, authUrl: cleanUrl, output, child });
          }
        }
      };

      child.stdout?.on("data", (d: Buffer) => extractUrl(d.toString("utf8")));
      child.stderr?.on("data", (d: Buffer) => extractUrl(d.toString("utf8")));

      child.on("error", (err) => {
        if (!done) {
          done = true;
          clearTimeout(probeTimer);
          resolve({ launched: false, exitedEarly: true, exitCode: -1, output: err.message });
        }
      });

      child.on("close", (code) => {
        const wasPending = activeAgyCliLogin?.child === child;
        const wasCancelled = Boolean(activeAgyCliLogin?.cancelledByOperator);
        if (wasPending && activeAgyCliLogin) {
          clearTimeout(activeAgyCliLogin.timer);
          removeIsolatedAgySandboxDir(activeAgyCliLogin.sandboxDir);
          activeAgyCliLogin = null;
          lastVerificationCache = null;
          if (!wasCancelled && code !== 0) {
            lastAgyCliLoginError = `Official \`agy ${cmdArgs.join(" ")}\` sign-in exited with code ${code ?? "unknown"}: ${output.trim().slice(0, 220) || "no output"}.`;
          }
        }
        if (!done) {
          done = true;
          clearTimeout(probeTimer);
          resolve({ launched: true, exitedEarly: true, exitCode: code, authUrl, output });
        }
      });

      const probeTimer = setTimeout(() => {
        if (!done) {
          done = true;
          resolve({ launched: true, exitedEarly: false, exitCode: null, authUrl, output, child });
        }
      }, 3500);
    });

    if (attemptResult.exitedEarly) {
      removeIsolatedAgySandboxDir(sandboxDir);
      if (attemptResult.exitCode === 0) {
        // NEVER claim login succeeded merely because subprocess exited 0 — perform real live verification!
        lastVerificationCache = null;
        if (config) {
          const verification = await verifyAntigravityAccountAndDiscoverModels(config);
          if (verification.ok && verification.accountAccessStatus === "verified") {
            return {
              ok: true,
              pending: false,
              verified: true,
              authUrl: attemptResult.authUrl,
              detail: `Official \`agy\` CLI sign-in verified: ${verification.detail}`,
            };
          }
          lastAgyCliLoginError = `Official \`agy ${cmdArgs.join(" ")}\` exited 0, but live verification did not confirm an active Google Antigravity session: ${verification.detail}`;
          return {
            ok: false,
            pending: false,
            verified: false,
            authUrl: attemptResult.authUrl,
            detail: lastAgyCliLoginError,
          };
        }
        const liveProbe = await probeAntigravityCli({ useAdcAuth: false });
        if (liveProbe.authStatus === "authenticated") {
          return {
            ok: true,
            pending: false,
            verified: true,
            authUrl: attemptResult.authUrl,
            detail: `Official \`agy\` CLI sign-in verified: ${liveProbe.detail}`,
          };
        }
        lastAgyCliLoginError = `Official \`agy ${cmdArgs.join(" ")}\` exited 0, but \`agy models\` did not confirm an authenticated Google Account session (${liveProbe.detail}).`;
        return {
          ok: false,
          pending: false,
          verified: false,
          authUrl: attemptResult.authUrl,
          detail: lastAgyCliLoginError,
        };
      }
      if (/unknown command|unrecognized|invalid argument|usage:/i.test(attemptResult.output)) {
        continue;
      }
      lastAgyCliLoginError = `Official \`agy ${cmdArgs.join(" ")}\` exited (${attemptResult.exitCode}): ${attemptResult.output.trim().slice(0, 220) || "no output"}. Run \`agy\` interactively in a local terminal to complete Google Sign-In.`;
      return {
        ok: false,
        pending: false,
        verified: false,
        detail: lastAgyCliLoginError,
      };
    }

    const loginChild = attemptResult.child;
    if (loginChild) {
      keepSandboxForPending = true;
      const cleanupTimer = setTimeout(() => {
        if (activeAgyCliLogin?.child === loginChild) {
          activeAgyCliLogin.cancelledByOperator = false;
          lastAgyCliLoginError = "Official `agy` CLI Google Account sign-in timed out after 5 minutes without completing.";
          terminateChildProcessGroup(loginChild, "SIGTERM");
          removeIsolatedAgySandboxDir(activeAgyCliLogin.sandboxDir);
          activeAgyCliLogin = null;
        }
      }, 5 * 60 * 1000);
      if (typeof cleanupTimer.unref === "function") cleanupTimer.unref();

      const detail = attemptResult.authUrl
        ? "Official `agy` CLI generated a Google Account sign-in link. Open or copy the link in your browser, complete sign-in, and AI-VAPT will verify live account access."
        : `Official \`agy ${cmdArgs.join(" ")}\` is waiting for interactive Google Account sign-in (5 min timeout). Waiting for authorization URL or browser sign-in completion...`;

      activeAgyCliLogin = {
        child: loginChild,
        startedAt: new Date().toISOString(),
        authUrl: attemptResult.authUrl,
        detail,
        timer: cleanupTimer,
        sandboxDir,
      };
      return {
        ok: true,
        pending: true,
        verified: false,
        authUrl: attemptResult.authUrl,
        detail,
      };
    }

    if (!keepSandboxForPending) {
      removeIsolatedAgySandboxDir(sandboxDir);
    }
  }

  lastAgyCliLoginError =
    "Installed `agy` CLI did not expose a non-interactive login URL flag. Run `agy` directly in your local terminal to complete Google Account Sign-In (OS keyring).";
  return {
    ok: false,
    pending: false,
    verified: false,
    detail: lastAgyCliLoginError,
  };
}

/**
 * Cancels an in-progress official `agy` CLI sign-in subprocess and confirms process-group exit.
 */
export async function cancelAgyCliLoginFlow(): Promise<{
  ok: boolean;
  terminated: boolean;
  detail: string;
}> {
  lastAgyCliLoginError = undefined;
  if (!activeAgyCliLogin) {
    return {
      ok: true,
      terminated: true,
      detail: "No pending official `agy` CLI Google sign-in flow was active.",
    };
  }
  const session = activeAgyCliLogin;
  session.cancelledByOperator = true;
  clearTimeout(session.timer);
  activeAgyCliLogin = null;
  const terminated = await terminateChildProcessGroupAndConfirm(session.child, 2500);
  removeIsolatedAgySandboxDir(session.sandboxDir);
  return {
    ok: terminated,
    terminated,
    detail: terminated
      ? "Cancelled pending official `agy` CLI Google sign-in flow and confirmed process termination."
      : "Requested cancellation of pending `agy` CLI login, but could not confirm immediate process exit.",
  };
}

/**
 * Signs out / clears active Antigravity session state cleanly and HONESTLY verifies
 * whether official `agy` CLI or host ADC credentials remain authenticated afterward.
 * Never claims sign-out succeeded if the official `agy` CLI session is still authenticated.
 */
export async function logoutAntigravitySession(config?: AntigravityConfig): Promise<{
  ok: boolean;
  stillAuthenticated: boolean;
  detail: string;
}> {
  clearGoogleOAuthBearerSession();
  lastVerificationCache = null;
  lastAgyCliLoginError = undefined;

  if (activeAgyCliLogin) {
    await cancelAgyCliLoginFlow();
  }

  const resolved = await resolveOfficialAgyBinary();
  let cliLogoutAttempted = false;
  let cliLogoutCommandOk = false;

  if (resolved.binPath) {
    cliLogoutAttempted = true;
    const sandboxDir = createIsolatedAgySandboxDir("ai-vapt-agy-logout-");
    try {
      for (const logoutArgs of [["auth", "logout"], ["logout"]]) {
        try {
          await execFileAsync(resolved.binPath, logoutArgs, {
            timeout: 5000,
            cwd: sandboxDir,
            env: buildAgyChildEnv(false),
          });
          cliLogoutCommandOk = true;
          break;
        } catch {
          // Try next supported logout subcommand
        }
      }
    } finally {
      removeIsolatedAgySandboxDir(sandboxDir);
    }
  }

  // Re-probe actual authentication state to verify logout truly took effect
  const cliAfter = await probeAntigravityCli({ useAdcAuth: false });
  const adcAfter = await probeGoogleCloudAdc(config);
  const adcStillActive = Boolean(
    adcAfter.adcDetected &&
      (process.env.AGY_ADC_AUTH === "1" || config?.preferredAuthMethod === "google_adc_vertex")
  );

  if (cliAfter.authStatus === "authenticated") {
    return {
      ok: false,
      stillAuthenticated: true,
      detail: cliLogoutCommandOk
        ? "Cleared in-memory OAuth session, but official `agy` CLI still reports an authenticated session (`agy models` succeeded). Run `/logout` inside interactive `agy` to clear the OS keyring session."
        : "Cleared in-memory OAuth session, but official `agy` CLI does not support headless logout or failed to clear the OS keyring session (`agy models` is still authenticated). Run `/logout` inside interactive `agy`.",
    };
  }

  if (adcStillActive) {
    return {
      ok: false,
      stillAuthenticated: true,
      detail:
        "Cleared in-memory OAuth session and `agy` CLI session, but host Google Cloud ADC credentials remain active (`gcloud auth application-default revoke` or unset `GOOGLE_APPLICATION_CREDENTIALS` / `AGY_ADC_AUTH` to fully disconnect).",
    };
  }

  return {
    ok: true,
    stillAuthenticated: false,
    detail: cliLogoutAttempted
      ? "Signed out of official `agy` CLI session, verified no active Antigravity credentials remain, and cleared all in-memory OAuth / verification caches."
      : "Cleared in-memory Google OAuth session and Antigravity verification cache; verified no active Antigravity session remains.",
  };
}

/**
 * Probes the official Google Antigravity CLI (`agy`) per https://antigravity.google/docs/.
 * Non-interactive `agy models` probes cached OS keyring credentials or `AGY_ADC_AUTH=1` ADC
 * without blocking, and `agy acp --help` checks Agent Client Protocol support.
 */
export async function probeAntigravityCli(options?: { useAdcAuth?: boolean }): Promise<{
  installed: boolean;
  cliBinary: "agy" | "antigravity" | null;
  cliBinaryPath?: string;
  version?: string;
  acpSupported: boolean;
  authStatus: "authenticated" | "not_authenticated" | "cli_not_installed" | "unverified";
  detail: string;
  legacyCliWarning?: string;
  discoveredModels?: DiscoveredModelEntry[];
}> {
  const resolved = await resolveOfficialAgyBinary();
  if (!resolved.binPath) {
    return {
      installed: false,
      cliBinary: resolved.binaryName,
      acpSupported: false,
      authStatus: "cli_not_installed",
      legacyCliWarning: resolved.legacyWarning,
      detail:
        resolved.legacyWarning ||
        "Official Google Antigravity CLI (`agy`) is not installed on this host. Install `agy` per https://antigravity.google/docs/ and run `agy` (or `agy auth login --no-browser` / `agy acp --login`) to sign in with your Google Account, or set `AGY_ADC_AUTH=1` with Google Cloud ADC.",
    };
  }

  const bin = resolved.binPath;
  const probeCwd = createIsolatedAgySandboxDir("ai-vapt-agy-probe-");
  try {
    let version: string | undefined;
    try {
      const ver = await execFileAsync(bin, ["--version"], {
        timeout: 3000,
        cwd: probeCwd,
        env: buildAgyChildEnv(false),
      });
      version = (ver.stdout || ver.stderr).trim().split(/\r?\n/)[0]?.slice(0, 80);
    } catch {
      version = undefined;
    }
    const acpSupported = await probeAgyAcpSupport(bin);

    const useAdc = Boolean(options?.useAdcAuth || process.env.AGY_ADC_AUTH === "1");
    try {
      const res = await execFileAsync(bin, ["models"], {
        timeout: 6000,
        cwd: probeCwd,
        env: buildAgyChildEnv(useAdc),
      });
      const combined = `${res.stdout}\n${res.stderr}`.trim();
      if (/not authenticated|sign in|login required|unauthenticated|run `agy`/i.test(combined)) {
      return {
        installed: true,
        cliBinary: "agy",
        cliBinaryPath: bin,
        version,
        acpSupported,
        authStatus: "not_authenticated",
        detail:
          "Official `agy` CLI detected, but no Google Account session is signed in yet. Click 'Sign in with Google (agy CLI)' or run `agy` / `agy auth login --no-browser` (or enable `AGY_ADC_AUTH=1` with ADC).",
      };
    }
    const parsedModels = parseAgyModelsOutput(res.stdout || "");
    if (parsedModels.length > 0) {
      return {
        installed: true,
        cliBinary: "agy",
        cliBinaryPath: bin,
        version,
        acpSupported,
        authStatus: "authenticated",
        detail: useAdc
          ? `Authenticated via official \`agy\` CLI with AGY_ADC_AUTH=1 (${parsedModels.length} model(s) discovered${acpSupported ? ", ACP supported" : ""}).`
          : `Authenticated via official \`agy\` CLI Google Account keyring session (${parsedModels.length} model(s) discovered${acpSupported ? ", ACP supported" : ""}).`,
        discoveredModels: parsedModels,
      };
    }
    return {
      installed: true,
      cliBinary: "agy",
      cliBinaryPath: bin,
      version,
      acpSupported,
      authStatus: "unverified",
      detail:
        "`agy` CLI responded to `agy models` without a parseable model list. Run `agy` interactively to confirm Google Account login.",
    };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    const combined = `${e.stdout || ""}\n${e.stderr || ""}\n${e.message || ""}`.trim();
    if (/auth|sign in|login|credential|unauthenticated|401|403/i.test(combined)) {
      return {
        installed: true,
        cliBinary: "agy",
        cliBinaryPath: bin,
        version,
        acpSupported,
        authStatus: "not_authenticated",
        detail:
          "Official `agy` CLI detected, but headless check reported authentication required. Sign in with Google Account (`agy auth login --no-browser` or interactive `agy`) or set `AGY_ADC_AUTH=1` with Google Cloud ADC.",
      };
    }
    return {
      installed: true,
      cliBinary: "agy",
      cliBinaryPath: bin,
      version,
      acpSupported,
      authStatus: "unverified",
      detail: `Official \`agy\` CLI detected (${version || bin}), but non-interactive \`agy models\` failed: ${combined.slice(0, 180)}`,
    };
  }
  } finally {
    removeIsolatedAgySandboxDir(probeCwd);
  }
}

export async function probeGoogleCloudAdc(config?: AntigravityConfig): Promise<{
  gcloudInstalled: boolean;
  adcDetected: boolean;
  adcSource: "env_credentials_file" | "gcloud_user_adc" | "none";
  adcProject?: string;
  adcLocation: string;
}> {
  let gcloudInstalled = false;
  try {
    const { stdout } = await execFileAsync("which", ["gcloud"], { timeout: 2500 });
    gcloudInstalled = Boolean(stdout.trim());
  } catch {
    gcloudInstalled = false;
  }

  const envCreds = (process.env.GOOGLE_APPLICATION_CREDENTIALS || "").trim();
  const defaultAdcPath = path.join(os.homedir(), ".config", "gcloud", "application_default_credentials.json");
  let adcDetected = false;
  let adcSource: "env_credentials_file" | "gcloud_user_adc" | "none" = "none";
  let parsedProject: string | undefined;

  const inspectCredFile = (filePath: string): boolean => {
    try {
      if (!fs.existsSync(filePath)) return false;
      const raw = JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<string, unknown>;
      if (typeof raw.quota_project_id === "string" && raw.quota_project_id.trim()) {
        parsedProject = raw.quota_project_id.trim();
      } else if (typeof raw.project_id === "string" && raw.project_id.trim()) {
        parsedProject = raw.project_id.trim();
      }
      return Boolean(raw.type);
    } catch {
      return false;
    }
  };

  if (envCreds && inspectCredFile(envCreds)) {
    adcDetected = true;
    adcSource = "env_credentials_file";
  } else if (inspectCredFile(defaultAdcPath)) {
    adcDetected = true;
    adcSource = "gcloud_user_adc";
  }

  const adcProject =
    config?.gcpProjectId?.trim() ||
    (process.env.GOOGLE_CLOUD_PROJECT || process.env.GCLOUD_PROJECT || "").trim() ||
    parsedProject;
  const adcLocation = config?.gcpLocation?.trim() || (process.env.GOOGLE_CLOUD_LOCATION || "us-central1").trim();

  return {
    gcloudInstalled,
    adcDetected,
    adcSource,
    adcProject,
    adcLocation,
  };
}

export async function getAntigravityStatus(config: AntigravityConfig): Promise<AntigravityStatusSnapshot> {
  const normalizedPref = normalizeAntigravityAuthMethod(config.preferredAuthMethod);
  const adc = await probeGoogleCloudAdc(config);
  const agyAdcAuthEnv = process.env.AGY_ADC_AUTH === "1";
  const cli = await probeAntigravityCli({
    useAdcAuth: agyAdcAuthEnv || (normalizedPref === "google_adc_vertex" && adc.adcDetected),
  });
  const filesystemIsolation = await getAgyIsolationMode();
  const oauthMeta = getGoogleOAuthBearerSessionMeta();
  const separateGeminiApiKeyDetected = Boolean((process.env.GEMINI_API_KEY || "").trim());

  let activeAuthPath: AntigravityStatusSnapshot["activeAuthPath"] = "unauthenticated";
  let activeAuthDetail =
    "No genuine Google Antigravity authentication session is active on this host. Install the official `agy` CLI and run `agy` interactively to sign in with your Google Account, configure Google Cloud ADC (`gcloud auth application-default login` + `AGY_ADC_AUTH=1`), or connect a short-lived Google OAuth 2.0 Bearer token.";

  const candidates: Array<{
    method: AntigravityStatusSnapshot["activeAuthPath"];
    ready: boolean;
    detail: string;
  }> = [
    {
      method: "agy_cli_google_account",
      ready: cli.installed && cli.authStatus === "authenticated" && filesystemIsolation !== "unavailable",
      detail: cli.detail,
    },
    {
      method: "google_adc_vertex",
      ready: adc.adcDetected && Boolean(adc.adcProject),
      detail: `Google Cloud ADC detected (${adc.adcSource}) for Vertex AI project '${adc.adcProject}' (${adc.adcLocation}) — supports headless \`AGY_ADC_AUTH=1\` and keyless Vertex AI.`,
    },
    {
      method: "google_oauth_bearer",
      ready: oauthMeta.active,
      detail: oauthMeta.accountEmail
        ? `In-memory Google OAuth 2.0 Bearer session active (${oauthMeta.accountEmail}) — zero API key stored.`
        : "In-memory Google OAuth 2.0 Bearer session active — zero API key stored.",
    },
  ];

  const preferred = candidates.find((c) => c.method === normalizedPref && c.ready);
  const firstReady = preferred || candidates.find((c) => c.ready);
  if (firstReady) {
    activeAuthPath = firstReady.method;
    activeAuthDetail = firstReady.detail;
  }

  let managedAgentStatus: AntigravityStatusSnapshot["managedAgentStatus"] = "unavailable";
  let managedAgentDetail =
    "Genuine Google Antigravity execution requires an authenticated official `agy` CLI session (run `agy` interactively or set `AGY_ADC_AUTH=1` with ADC) or Google Cloud ADC / Vertex AI.";

  if (cli.installed && cli.authStatus === "authenticated" && filesystemIsolation !== "unavailable") {
    managedAgentStatus = "ready_cli";
    managedAgentDetail =
      "Official `agy` CLI is authenticated and ready for headless streaming (`agy -p ... --output-format stream-json --model ... --effort ...`).";
  } else if (adc.adcDetected && adc.adcProject) {
    managedAgentStatus = "ready_vertex_adc";
    managedAgentDetail = `Google Cloud ADC detected for project '${adc.adcProject}' (${adc.adcLocation}).`;
  } else if (!config.paidAgentEnabled) {
    managedAgentStatus = "paid_key_required";
  }

  const notes: string[] = [
    "Official Google Antigravity CLI binary is `agy` (https://antigravity.google/docs/). Authenticate via interactive `agy`, `agy auth login --no-browser`, `agy acp --login` (ACP), or `AGY_ADC_AUTH=1` with Google Cloud ADC.",
    "Antigravity headless prompts run without unrestricted workspace access or `--yolo`/`--turbo` flags so AI-VAPT's confidentiality redaction and human-approval boundaries remain authoritative.",
    "Ordinary Gemini API key inference (`GEMINI_API_KEY`) is strictly isolated to the separate 'Google Gemini API' provider and is NEVER substituted or presented as genuine Google Antigravity.",
    "Browser cookies and private OAuth endpoints are never scraped or bypassed.",
  ];
  if (filesystemIsolation === "unavailable") {
    notes.push(
      "Strict Antigravity filesystem isolation is unavailable: install bubblewrap (bwrap) before enabling local CLI execution. AI-VAPT will fail closed rather than run a production agy worker without an OS sandbox."
    );
  }
  if (cli.legacyCliWarning) {
    notes.push(cli.legacyCliWarning);
  }
  if (!cli.installed) {
    notes.push("Host probe: official `agy` CLI binary is not installed in this container.");
  }
  if (!adc.adcDetected) {
    notes.push(
      "Host probe: Google Cloud ADC file not found (`~/.config/gcloud/application_default_credentials.json`). Run `gcloud auth application-default login` on your local workstation to enable headless ADC."
    );
  }
  if (separateGeminiApiKeyDetected) {
    notes.push(
      "Note: A separate GEMINI_API_KEY environment variable is present on this host for the 'Google Gemini API' Model Inference provider — it is NOT used by Google Antigravity."
    );
  }
  if (oauthMeta.expired) {
    notes.push("Previous in-memory Google OAuth Bearer token expired; re-authentication is required.");
  }

  let accountAccessStatus: AntigravityStatusSnapshot["accountAccessStatus"] = "unauthenticated";
  let accountAccessDetail =
    "No genuine Google Antigravity session detected. Install `agy` and sign in interactively, configure Google Cloud ADC, or connect an official OAuth 2.0 Bearer token.";
  let accountVerifiedAt: string | undefined;
  let discoveredModels: DiscoveredModelEntry[] = ANTIGRAVITY_MODELS.map((m) => ({
    id: m.id,
    displayName: m.label,
    verified: false,
    source: "reference_catalog",
    supportedReasoningLevels: m.supportedReasoningLevels,
  }));

  if (activeAuthPath === "agy_cli_google_account" && cli.discoveredModels && cli.discoveredModels.length > 0) {
    // Live `agy models` already returned verified models from the active authenticated CLI
    discoveredModels = cli.discoveredModels;
    if (lastVerificationCache && lastVerificationCache.authPath === activeAuthPath) {
      accountAccessStatus = lastVerificationCache.status;
      accountAccessDetail = lastVerificationCache.detail;
      accountVerifiedAt = lastVerificationCache.verifiedAt;
    } else {
      accountAccessStatus = "verified";
      accountAccessDetail = cli.detail;
      accountVerifiedAt = new Date().toISOString();
    }
  } else if (activeAuthPath !== "unauthenticated") {
    if (lastVerificationCache && lastVerificationCache.authPath === activeAuthPath) {
      accountAccessStatus = lastVerificationCache.status;
      accountAccessDetail = lastVerificationCache.detail;
      accountVerifiedAt = lastVerificationCache.verifiedAt;
      if (lastVerificationCache.discoveredModels.length > 0) {
        discoveredModels = lastVerificationCache.discoveredModels;
      }
    } else {
      accountAccessStatus = "credentials_unverified";
      accountAccessDetail =
        "Google credentials detected locally, but live model/account access has not been verified yet. Click 'Verify Account & Discover Models' to test actual access.";
    }
  }

  const reauthRequired = Boolean(
    oauthMeta.expired ||
      (lastVerificationCache &&
        lastVerificationCache.authPath === activeAuthPath &&
        lastVerificationCache.status === "access_denied")
  );

  return {
    probedAt: new Date().toISOString(),
    activeAuthPath,
    activeAuthDetail,
    isGenuineAntigravityActive: activeAuthPath !== "unauthenticated",
    accountAccessStatus,
    accountAccessDetail,
    accountVerifiedAt,
    reauthRequired,
    discoveredModels,
    capabilities: {
      directHydrogen: activeAuthPath !== "unauthenticated",
      localCliExec: cli.installed && cli.authStatus === "authenticated" && filesystemIsolation !== "unavailable",
      managedAgent: managedAgentStatus === "ready_cli" || managedAgentStatus === "ready_vertex_adc",
      supportsStreamJson: cli.installed && cli.cliBinary === "agy",
      supportsAcp: cli.acpSupported,
      supportsMcp: cli.installed && cli.cliBinary === "agy",
      filesystemIsolation,
      reasoningLevels: ["low", "medium", "high", "xhigh"],
      embeddedOAuthSupported: false,
      embeddedOAuthNote:
        "Official Google Antigravity authenticates locally via `agy` (`agy auth login --no-browser`, `agy acp --login`, or interactive `agy` stored in OS keyring), headless ADC (`AGY_ADC_AUTH=1` + `gcloud auth application-default login`), or a short-lived Google OAuth 2.0 Bearer token held in server RAM only.",
    },
    cliInstalled: cli.installed,
    cliBinary: cli.cliBinary,
    cliBinaryPath: cli.cliBinaryPath,
    cliVersion: cli.version,
    cliAuthStatus: cli.authStatus,
    cliAuthDetail: cli.detail,
    acpSupported: cli.acpSupported,
    cliLoginPending: Boolean(activeAgyCliLogin),
    cliLoginStartedAt: activeAgyCliLogin?.startedAt,
    cliLoginAuthUrl: activeAgyCliLogin?.authUrl,
    cliLoginDetail: activeAgyCliLogin?.detail,
    cliLoginError: lastAgyCliLoginError,
    legacyCliWarning: cli.legacyCliWarning,
    agyAdcAuthEnv,
    gcloudInstalled: adc.gcloudInstalled,
    adcDetected: adc.adcDetected,
    adcSource: adc.adcSource,
    adcProject: adc.adcProject,
    adcLocation: adc.adcLocation,
    oauthBearerActive: oauthMeta.active,
    oauthAccountEmail: oauthMeta.accountEmail || config.oauthAccountEmail,
    oauthTokenExpiresAt: oauthMeta.expiresAt,
    separateGeminiApiKeyDetected,
    managedAgentStatus,
    managedAgentDetail,
    config: {
      ...config,
      preferredAuthMethod: normalizedPref,
    },
    notes,
  };
}

/**
 * Actively verifies live Google account & model access via the active official Antigravity/Google channel
 * and discovers actually accessible models (`agy models`, Google OAuth `/v1beta/models`, or Vertex AI ADC).
 * NEVER marks reference catalog models as verified when live discovery returns nothing or fails.
 */
export async function verifyAntigravityAccountAndDiscoverModels(
  config: AntigravityConfig
): Promise<{
  ok: boolean;
  accountAccessStatus: AntigravityStatusSnapshot["accountAccessStatus"];
  detail: string;
  discoveredModels: DiscoveredModelEntry[];
  snapshot: AntigravityStatusSnapshot;
}> {
  const preStatus = await getAntigravityStatus(config);
  const catalogFallback: DiscoveredModelEntry[] = ANTIGRAVITY_MODELS.map((m) => ({
    id: m.id,
    displayName: m.label,
    verified: false,
    source: "reference_catalog",
    supportedReasoningLevels: m.supportedReasoningLevels,
  }));

  if (preStatus.activeAuthPath === "unauthenticated") {
    lastVerificationCache = null;
    return {
      ok: false,
      accountAccessStatus: "unauthenticated",
      detail: preStatus.activeAuthDetail,
      discoveredModels: catalogFallback,
      snapshot: preStatus,
    };
  }

  const verifiedAt = new Date().toISOString();

  try {
    if (preStatus.activeAuthPath === "agy_cli_google_account" && preStatus.cliBinaryPath) {
      const useAdc =
        preStatus.agyAdcAuthEnv ||
        (normalizeAntigravityAuthMethod(config.preferredAuthMethod) === "google_adc_vertex" && preStatus.adcDetected);
      const { stdout, stderr } = await execFileAsync(preStatus.cliBinaryPath, ["models"], {
        timeout: 8000,
        env: buildAgyChildEnv(useAdc),
      });
      const discovered = parseAgyModelsOutput(stdout || "");
      if (discovered.length === 0) {
        const msg = (stderr || stdout || "No models returned by `agy models`.").trim().slice(0, 220);
        lastVerificationCache = {
          verifiedAt,
          authPath: "agy_cli_google_account",
          status: "access_denied",
          detail: `\`agy models\` did not return any accessible models: ${msg}`,
          discoveredModels: catalogFallback,
        };
        const snapshot = await getAntigravityStatus(config);
        return {
          ok: false,
          accountAccessStatus: "access_denied",
          detail: lastVerificationCache.detail,
          discoveredModels: catalogFallback,
          snapshot,
        };
      }
      const hasHydrogen = discovered.some((m) => /hydrogen/i.test(m.id));
      lastVerificationCache = {
        verifiedAt,
        authPath: "agy_cli_google_account",
        status: "verified",
        detail: `Verified genuine \`agy\` CLI Google Account access (${discovered.length} model(s) discovered${hasHydrogen ? ", Hydrogen verified" : ""}).`,
        discoveredModels: discovered,
      };
      const snapshot = await getAntigravityStatus(config);
      return {
        ok: true,
        accountAccessStatus: "verified",
        detail: lastVerificationCache.detail,
        discoveredModels: discovered,
        snapshot,
      };
    }

    if (preStatus.activeAuthPath === "google_oauth_bearer" && oauthSession) {
      const res = await fetch("https://generativelanguage.googleapis.com/v1beta/models?pageSize=25", {
        method: "GET",
        headers: {
          Authorization: `Bearer ${oauthSession.accessToken}`,
          Accept: "application/json",
          ...USER_AGENT_HEADERS,
        },
        signal: AbortSignal.timeout(8000),
      });
      if (res.status === 401 || res.status === 403) {
        oauthExpiredNeedsReauth = true;
        lastVerificationCache = {
          verifiedAt,
          authPath: "google_oauth_bearer",
          status: "access_denied",
          detail: `Google OAuth Bearer token was rejected by Google API (HTTP ${res.status}). Re-authenticate with an authorized scope.`,
          discoveredModels: catalogFallback,
        };
        const snapshot = await getAntigravityStatus(config);
        return {
          ok: false,
          accountAccessStatus: "access_denied",
          detail: lastVerificationCache.detail,
          discoveredModels: catalogFallback,
          snapshot,
        };
      }
      if (!res.ok) {
        const errBody = await res.text().catch(() => "");
        throw new Error(`HTTP ${res.status}: ${errBody.slice(0, 180)}`);
      }
      const data = (await res.json()) as { models?: Array<{ name?: string; displayName?: string }> };
      const discovered: DiscoveredModelEntry[] = (data.models || [])
        .map((m) => ({
          id: (m.name || "").replace(/^models\//, ""),
          displayName: m.displayName || (m.name || "").replace(/^models\//, ""),
          verified: true,
          source: "google_oauth_api" as const,
          supportedReasoningLevels: ["low", "medium", "high", "xhigh"] as AntigravityReasoningLevel[],
        }))
        .filter((m) => Boolean(m.id))
        .slice(0, 20);
      if (discovered.length === 0) {
        throw new Error("Google API returned 0 accessible models for this OAuth token.");
      }
      lastVerificationCache = {
        verifiedAt,
        authPath: "google_oauth_bearer",
        status: "verified",
        detail: `Verified live Google OAuth 2.0 model access (${discovered.length} model(s) returned by Google API).`,
        discoveredModels: discovered,
      };
      const snapshot = await getAntigravityStatus(config);
      return {
        ok: true,
        accountAccessStatus: "verified",
        detail: lastVerificationCache.detail,
        discoveredModels: discovered,
        snapshot,
      };
    }

    // Vertex AI ADC verification ONLY (never GEMINI_API_KEY)
    const client = createVertexAdcGenAiClient(preStatus);
    if (!client) {
      throw new Error("Google Cloud ADC / Vertex AI project is not configured on this host.");
    }
    const pager = await client.models.list({ config: { pageSize: 16 } });
    const discovered: DiscoveredModelEntry[] = [];
    for await (const item of pager) {
      const id = String(item.name || "").replace(/^models\//, "");
      if (id) {
        discovered.push({
          id,
          displayName: item.displayName || id,
          verified: true,
          source: "vertex_adc_api",
          supportedReasoningLevels: ["low", "medium", "high", "xhigh"],
        });
      }
      if (discovered.length >= 16) break;
    }
    if (discovered.length === 0) {
      throw new Error("Vertex AI ADC models.list() returned 0 models.");
    }
    lastVerificationCache = {
      verifiedAt,
      authPath: "google_adc_vertex",
      status: "verified",
      detail: `Verified live Vertex AI ADC model access (${discovered.length} model(s) discovered).`,
      discoveredModels: discovered,
    };
    const snapshot = await getAntigravityStatus(config);
    return {
      ok: true,
      accountAccessStatus: "verified",
      detail: lastVerificationCache.detail,
      discoveredModels: discovered,
      snapshot,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    lastVerificationCache = {
      verifiedAt,
      authPath: preStatus.activeAuthPath,
      status: "access_denied",
      detail: `Live Google Antigravity verification failed via ${preStatus.activeAuthPath}: ${msg}`,
      discoveredModels: catalogFallback,
    };
    const snapshot = await getAntigravityStatus(config);
    return {
      ok: false,
      accountAccessStatus: "access_denied",
      detail: lastVerificationCache.detail,
      discoveredModels: catalogFallback,
      snapshot,
    };
  }
}

/**
 * Executes an authenticated local official `agy` CLI prompt in headless mode using:
 *   `agy -p <prompt> --output-format stream-json --model <model> --effort <low|medium|high|xhigh>`
 * Security & runtime guarantees:
 * - Zero shell interpolation (`spawn` with argv array).
 * - Never passes `--yolo`, `--turbo`, or unrestricted workspace directories by default so
 *   `agy` cannot bypass AI-VAPT's secret redaction or human-approval boundaries.
 * - Full official NDJSON parser (`init`, nested `step_update`, terminal `result`, `cache_read_tokens`).
 * - Detached POSIX process-group termination (`SIGTERM` -> 1500ms `SIGKILL`) on cancel/timeout.
 */
export async function invokeLocalAntigravityCli(params: {
  prompt: string;
  systemInstruction?: string;
  model: string;
  level: AntigravityReasoningLevel;
  addDir?: string;
  allowWorkspaceDir?: boolean;
  useAdcAuth?: boolean;
  signal?: AbortSignal;
  timeoutMs?: number;
  onToken?: (chunk: string) => void;
  onStep?: (step: AntigravityInteractionStep) => void;
}): Promise<{
  text: string;
  promptTokens: number;
  completionTokens: number;
  cacheReadTokens: number;
  steps: AntigravityInteractionStep[];
  streamed: boolean;
}> {
  const resolved = await resolveOfficialAgyBinary();
  if (!resolved.binPath) {
    throw new Error(
      resolved.legacyWarning ||
        "Official Google Antigravity CLI (`agy`) is not installed on this host."
    );
  }

  const confinementNotice =
    !params.allowWorkspaceDir
      ? "[AI-VAPT CONFINEMENT: Respond strictly from the redacted context supplied below. Do NOT read local workspace files, execute shell commands, or modify files directly; return structured recommendations or diff proposals for operator approval.]\n\n"
      : "";

  const combinedPrompt = params.systemInstruction
    ? `${confinementNotice}${params.systemInstruction}\n\n${params.prompt}`
    : `${confinementNotice}${params.prompt}`;

  const args: string[] = [
    "-p",
    combinedPrompt,
    "--output-format",
    "stream-json",
    "--model",
    params.model,
    "--effort",
    mapReasoningLevelToAgyEffort(params.level),
  ];
  if (params.allowWorkspaceDir && params.addDir) {
    args.push("--add-dir", params.addDir);
  }

  const timeoutMs = params.timeoutMs ?? 60_000;
  const isolation = await getAgyIsolationMode();
  if (isolation === "unavailable") {
    throw new Error(
      "Refusing to execute official agy: genuine filesystem isolation is unavailable. Install bubblewrap (bwrap) and retry."
    );
  }
  const isolatedSandboxDir = createIsolatedAgySandboxDir("ai-vapt-agy-exec-");
  let spawnCommand = resolved.binPath!;
  let spawnArgs = args;
  let effectiveCwd = params.allowWorkspaceDir && params.addDir ? params.addDir : isolatedSandboxDir;
  let spawnEnv = buildAgyChildEnv(Boolean(params.useAdcAuth));

  if (isolation === "bubblewrap") {
    const realBin = fs.realpathSync(resolved.binPath!);
    const binDir = path.dirname(realBin);
    const mountedBin = binDir.startsWith("/usr/") || binDir === "/usr"
      ? realBin
      : "/opt/ai-vapt-agy-bin/" + path.basename(realBin);
    fs.mkdirSync(path.join(isolatedSandboxDir, "home"), { recursive: true, mode: 0o700 });
    const wrapperArgs = [
      "--die-with-parent",
      "--new-session",
      "--ro-bind",
      "/usr",
      "/usr",
      "--ro-bind",
      "/etc",
      "/etc",
      "--ro-bind",
      "/lib",
      "/lib",
      "--ro-bind",
      "/lib64",
      "/lib64",
      "--proc",
      "/proc",
      "--dev",
      "/dev",
      "--tmpfs",
      "/tmp",
      "--bind",
      isolatedSandboxDir,
      "/work",
      "--chdir",
      "/work",
      "--setenv",
      "HOME",
      "/work/home",
      "--setenv",
      "TMPDIR",
      "/tmp",
    ];
    if (mountedBin !== realBin) {
      wrapperArgs.push("--ro-bind", binDir, "/opt/ai-vapt-agy-bin");
    }
    if (params.allowWorkspaceDir && params.addDir) {
      const authorizedDir = fs.realpathSync(params.addDir);
      wrapperArgs.push("--ro-bind", authorizedDir, "/authorized-workspace");
      spawnArgs = args.slice();
      const addDirIndex = spawnArgs.lastIndexOf(params.addDir);
      if (addDirIndex >= 0) spawnArgs[addDirIndex] = "/authorized-workspace";
      effectiveCwd = isolatedSandboxDir;
    } else {
      effectiveCwd = isolatedSandboxDir;
    }
    const credentialPath = spawnEnv.GOOGLE_APPLICATION_CREDENTIALS;
    if (credentialPath && fs.existsSync(credentialPath)) {
      wrapperArgs.push(
        "--dir", "/run",
        "--dir", "/run/ai-vapt",
        "--ro-bind", credentialPath, "/run/ai-vapt/google-credentials.json"
      );
      spawnEnv = { ...spawnEnv, GOOGLE_APPLICATION_CREDENTIALS: "/run/ai-vapt/google-credentials.json" };
    }
    spawnCommand = (process.env.AI_VAPT_AGY_SANDBOX_BIN || "bwrap").trim();
    spawnArgs = [...wrapperArgs, "--", mountedBin, ...spawnArgs];
  }

  return new Promise((resolve, reject) => {
    if (params.signal?.aborted) {
      removeIsolatedAgySandboxDir(isolatedSandboxDir);
      reject(new Error("Operation cancelled by operator."));
      return;
    }

    const child = spawn(spawnCommand, spawnArgs, {
      cwd: effectiveCwd,
      env: spawnEnv,
      stdio: ["ignore", "pipe", "pipe"],
      detached: process.platform !== "win32",
    });

    let stdoutBuffer = "";
    let stderrText = "";
    let assembledText = "";
    let finalResultFallback = "";
    let rawPlainFallback = "";
    let promptTokens = 0;
    let completionTokens = 0;
    let cacheReadTokens = 0;
    let streamedChunks = 0;
    let streamErrorText = "";
    const steps: AntigravityInteractionStep[] = [];
    let settled = false;
    let sandboxCleaned = false;

    const cleanupSandbox = () => {
      if (sandboxCleaned) return;
      sandboxCleaned = true;
      removeIsolatedAgySandboxDir(isolatedSandboxDir);
    };

    const finish = (err: Error | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      params.signal?.removeEventListener("abort", onAbort);
      if (err) {
        reject(err);
      } else {
        const finalText = (assembledText || finalResultFallback || rawPlainFallback).trim();
        resolve({
          text: finalText,
          promptTokens,
          completionTokens,
          cacheReadTokens,
          steps,
          streamed: streamedChunks > 0,
        });
      }
    };

    const onAbort = () => {
      void terminateChildProcessGroupAndConfirm(child, 2500).finally(() => {
        cleanupSandbox();
        finish(new Error("Operation cancelled by operator."));
      });
    };
    params.signal?.addEventListener("abort", onAbort, { once: true });

    const timer = setTimeout(() => {
      void terminateChildProcessGroupAndConfirm(child, 2500).finally(() => {
        cleanupSandbox();
        finish(new Error(`Official \`agy\` CLI timed out after ${timeoutMs}ms.`));
      });
    }, timeoutMs);

    const handleJsonLine = (line: string) => {
      const clean = line.trim();
      if (!clean) return;
      const parsed = parseAgyStreamJsonLine(clean);
      if (!parsed.isJson) {
        rawPlainFallback += `${clean}\n`;
        return;
      }

      if (parsed.promptTokens > 0) promptTokens = parsed.promptTokens;
      if (parsed.completionTokens > 0) completionTokens = parsed.completionTokens;
      if (parsed.cacheReadTokens > 0) cacheReadTokens = parsed.cacheReadTokens;

      if (parsed.textDelta) {
        assembledText += parsed.textDelta;
        streamedChunks += 1;
        params.onToken?.(parsed.textDelta);
      }

      if (parsed.finalResultText) {
        finalResultFallback = parsed.finalResultText;
        if (assembledText.length === 0) {
          streamedChunks += 1;
          params.onToken?.(parsed.finalResultText);
        }
      }

      if (parsed.step) {
        const step: AntigravityInteractionStep = {
          index: steps.length + 1,
          ...parsed.step,
        };
        steps.push(step);
        params.onStep?.(step);
      }

      if (parsed.isError && parsed.errorMessage) {
        streamErrorText += `${parsed.errorMessage}\n`;
        stderrText += `\n${parsed.errorMessage}`;
      }
    };

    child.stdout?.on("data", (chunk: Buffer) => {
      stdoutBuffer += chunk.toString("utf8");
      const lines = stdoutBuffer.split(/\r?\n/);
      stdoutBuffer = lines.pop() || "";
      for (const line of lines) {
        handleJsonLine(line);
      }
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      stderrText += chunk.toString("utf8");
    });

    child.on("error", (err) => {
      cleanupSandbox();
      finish(new Error(`Failed to execute official \`agy\` CLI: ${err.message}`));
    });

    child.on("close", (code) => {
      cleanupSandbox();
      if (stdoutBuffer.trim()) {
        handleJsonLine(stdoutBuffer);
      }
      if (params.signal?.aborted) {
        finish(new Error("Operation cancelled by operator."));
        return;
      }
      if (code !== 0 || (streamErrorText.trim() && !assembledText && !finalResultFallback)) {
        const errSnippet = (streamErrorText.trim() || stderrText.trim()).slice(0, 280) || `exit code ${code}`;
        const err = new Error(`Official \`agy\` CLI failed (${errSnippet})`);
        if (/\b429\b|rate.?limit|resource_exhausted/i.test(errSnippet)) {
          (err as Error & { status?: number }).status = 429;
        }
        finish(err);
        return;
      }
      finish(null);
    });
  });
}

/**
 * Calls Gemini via an active in-memory Google OAuth 2.0 Bearer token directly against
 * official Vertex AI or Generative Language REST endpoints (zero API key).
 */
async function invokeWithGoogleOAuthBearer(params: {
  model: string;
  prompt: string;
  systemInstruction?: string;
  level: AntigravityReasoningLevel;
  gcpProjectId?: string;
  gcpLocation?: string;
  signal?: AbortSignal;
}): Promise<{ text: string; promptTokens: number; completionTokens: number }> {
  if (!oauthSession) {
    throw new Error("Google OAuth Bearer session is not active.");
  }
  const project = params.gcpProjectId || oauthSession.gcpProjectId;
  const location = params.gcpLocation || "us-central1";
  const url = project
    ? `https://${location}-aiplatform.googleapis.com/v1/projects/${encodeURIComponent(project)}/locations/${encodeURIComponent(location)}/publishers/google/models/${encodeURIComponent(params.model)}:generateContent`
    : `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(params.model)}:generateContent`;

  const headers: Record<string, string> = {
    Authorization: `Bearer ${oauthSession.accessToken}`,
    "Content-Type": "application/json",
    ...USER_AGENT_HEADERS,
  };
  if (project) {
    headers["x-goog-user-project"] = project;
  }

  const body: Record<string, unknown> = {
    contents: [{ role: "user", parts: [{ text: params.prompt }] }],
    generationConfig: {
      thinkingConfig: {
        thinkingLevel: params.level.toUpperCase(),
      },
    },
  };
  if (params.systemInstruction) {
    body.systemInstruction = { parts: [{ text: params.systemInstruction }] };
  }

  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal: params.signal ?? AbortSignal.timeout(45000),
  });

  if (res.status === 429) {
    const err = new Error("Google API rate limited (HTTP 429).");
    (err as Error & { status?: number }).status = 429;
    throw err;
  }
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`Google OAuth Bearer inference failed (HTTP ${res.status}): ${errText.slice(0, 260)}`);
  }

  const json = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    usageMetadata?: { promptTokenCount?: number; candidatesTokenCount?: number };
  };
  const text = (json.candidates?.[0]?.content?.parts || [])
    .map((p) => p.text || "")
    .join("")
    .trim();

  return {
    text,
    promptTokens: Number(json.usageMetadata?.promptTokenCount || 0),
    completionTokens: Number(json.usageMetadata?.candidatesTokenCount || 0),
  };
}

/**
 * Creates a @google/genai client ONLY via genuine Google Cloud ADC / Vertex AI.
 * NEVER falls back to GEMINI_API_KEY so ordinary Gemini API key inference is never
 * misrepresented as Google Antigravity.
 */
function createVertexAdcGenAiClient(status: AntigravityStatusSnapshot): GoogleGenAI | null {
  if (status.adcDetected && status.adcProject) {
    return new GoogleGenAI({
      vertexai: true,
      project: status.adcProject,
      location: status.adcLocation || "us-central1",
      httpOptions: { headers: USER_AGENT_HEADERS },
    });
  }
  return null;
}

function isRateLimitError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { status?: number; code?: number; message?: string };
  if (e.status === 429 || e.code === 429) return true;
  return Boolean(e.message && /\b429\b|resource_exhausted|rate.?limit/i.test(e.message));
}

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw new Error("Operation cancelled by operator.");
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error("Operation cancelled by operator."));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export interface HydrogenInvokeResult {
  ok: boolean;
  text: string;
  model: string;
  authPathUsed: string;
  isGenuineAntigravity: boolean;
  streamedLive?: boolean;
  reasoningLevel: AntigravityReasoningLevel;
  escalated: boolean;
  reasoningRationale: string;
  steps: AntigravityInteractionStep[];
  promptTokens: number;
  completionTokens: number;
  cacheReadTokens?: number;
  redactionsApplied: number;
  rateLimited?: boolean;
  fallbackRecommended?: boolean;
  error?: string;
}

/**
 * Invokes genuine Google Antigravity respecting saved executionMode, preferredAuthMethod,
 * model, and reasoning settings:
 * 1) Official `agy` CLI (`agy -p ... --output-format stream-json --model <m> --effort <lvl>`)
 *    with OS keyring Google Account auth OR `AGY_ADC_AUTH=1` headless ADC.
 * 2) In-memory Google OAuth 2.0 Bearer token against official Vertex AI / GenAI endpoints.
 * 3) Google Cloud ADC / Vertex AI via @google/genai (zero API key).
 *
 * NEVER silently substitutes GEMINI_API_KEY or an unrelated third-party provider.
 */
export async function invokeHydrogenInteraction(params: {
  prompt: string;
  systemInstruction?: string;
  config: AntigravityConfig;
  confidentiality: ConfidentialityConfig;
  explicitReasoningOverride?: AntigravityReasoningLevel;
  taskComplexity?: "routine" | "complex" | "deep_audit";
  workspaceDir?: string;
  signal?: AbortSignal;
  maxRetriesOn429?: number;
  baseBackoffMs?: number;
  onToken?: (chunk: string) => void;
  onStep?: (step: AntigravityInteractionStep) => void;
  /** Optional custom invoker hook for deterministic unit tests (never used in production). */
  testInvoker?: () => Promise<{ text: string; promptTokens?: number; completionTokens?: number }>;
}): Promise<HydrogenInvokeResult> {
  const {
    prompt,
    systemInstruction,
    config,
    confidentiality,
    explicitReasoningOverride,
    taskComplexity,
    workspaceDir,
    signal,
    maxRetriesOn429 = 2,
    baseBackoffMs = 350,
    onToken,
    onStep,
    testInvoker,
  } = params;

  const redacted = redactForExternalAi(prompt, confidentiality);
  const requestedModel = (config.model || "gemini-4-hydrogen").trim();

  if (testInvoker) {
    const decision = selectHydrogenReasoningLevel({
      prompt: redacted.redactedText,
      config,
      explicitOverride: explicitReasoningOverride,
      taskComplexity,
    });
    let attempt = 0;
    while (true) {
      try {
        const out = await testInvoker();
        return {
          ok: true,
          text: out.text,
          model: requestedModel,
          authPathUsed: "test_invoker",
          isGenuineAntigravity: true,
          reasoningLevel: decision.level,
          escalated: decision.escalated,
          reasoningRationale: decision.rationale,
          steps: [],
          promptTokens: out.promptTokens ?? 0,
          completionTokens: out.completionTokens ?? 0,
          redactionsApplied: redacted.redactionCount,
        };
      } catch (err) {
        if (isRateLimitError(err) && attempt < maxRetriesOn429) {
          attempt++;
          await sleepWithAbort(baseBackoffMs * Math.pow(2, attempt - 1), signal);
          continue;
        }
        return {
          ok: false,
          text: "",
          model: requestedModel,
          authPathUsed: "test_invoker",
          isGenuineAntigravity: false,
          reasoningLevel: decision.level,
          escalated: decision.escalated,
          reasoningRationale: decision.rationale,
          steps: [],
          promptTokens: 0,
          completionTokens: 0,
          redactionsApplied: redacted.redactionCount,
          rateLimited: isRateLimitError(err),
          fallbackRecommended: isRateLimitError(err),
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
  }

  const status = await getAntigravityStatus(config);
  const decision = selectHydrogenReasoningLevel({
    prompt: redacted.redactedText,
    config,
    explicitOverride: explicitReasoningOverride,
    taskComplexity,
    supportedLevels: status.discoveredModels?.find((m) => m.id === requestedModel)?.supportedReasoningLevels,
  });
  const model = resolveAvailableAntigravityModel(requestedModel, status.discoveredModels || [], decision.level);
  if (!model) {
    return {
      ok: false,
      text: "",
      model: requestedModel,
      authPathUsed: status.activeAuthPath,
      isGenuineAntigravity: false,
      reasoningLevel: decision.level,
      escalated: decision.escalated,
      reasoningRationale: decision.rationale,
      steps: [],
      promptTokens: 0,
      completionTokens: 0,
      redactionsApplied: redacted.redactionCount,
      fallbackRecommended: false,
      error: `Requested Antigravity model '${requestedModel}' is not exposed by the authenticated account. Click Verify Account & Discover Models and select an available model.`,
    };
  }

  if (status.activeAuthPath === "unauthenticated") {
    return {
      ok: false,
      text: "",
      model,
      authPathUsed: "unauthenticated",
      isGenuineAntigravity: false,
      reasoningLevel: decision.level,
      escalated: decision.escalated,
      reasoningRationale: decision.rationale,
      steps: [],
      promptTokens: 0,
      completionTokens: 0,
      redactionsApplied: redacted.redactionCount,
      fallbackRecommended: false,
      error: status.activeAuthDetail,
    };
  }

  const genConfig = buildHydrogenGenerationConfig(decision.level, systemInstruction);
  const normalizedPref = normalizeAntigravityAuthMethod(config.preferredAuthMethod);

  const tryExecute = async (): Promise<{
    text: string;
    promptTokens: number;
    completionTokens: number;
    cacheReadTokens?: number;
    authPathUsed: string;
    steps: AntigravityInteractionStep[];
    streamedLive: boolean;
  }> => {
    const cliReady = status.cliInstalled && status.cliAuthStatus === "authenticated";

    // Strict adherence to local_cli execution mode OR preferred agy CLI Google Account
    if (config.executionMode === "local_cli") {
      if (!cliReady) {
        throw new Error(
          "Saved Antigravity execution mode is 'local_cli', but official `agy` CLI is not installed and authenticated on this host. Run `agy` interactively or switch execution mode."
        );
      }
      const out = await invokeLocalAntigravityCli({
        model,
        prompt: redacted.redactedText,
        systemInstruction,
        level: decision.level,
        addDir: workspaceDir,
        useAdcAuth: status.agyAdcAuthEnv || (normalizedPref === "google_adc_vertex" && status.adcDetected),
        signal,
        onToken,
        onStep,
      });
      return {
        text: out.text,
        promptTokens: out.promptTokens,
        completionTokens: out.completionTokens,
        cacheReadTokens: out.cacheReadTokens,
        authPathUsed: "agy_cli_google_account",
        steps: out.steps,
        streamedLive: out.streamed,
      };
    }

    // Antigravity Agent mode: prefer authenticated official `agy` CLI first, else managed Vertex ADC interaction
    if (config.executionMode === "antigravity_agent") {
      if (cliReady) {
        const out = await invokeLocalAntigravityCli({
          model,
          prompt: redacted.redactedText,
          systemInstruction,
          level: decision.level,
          addDir: workspaceDir,
          useAdcAuth: status.agyAdcAuthEnv || (normalizedPref === "google_adc_vertex" && status.adcDetected),
          signal,
          onToken,
          onStep,
        });
        return {
          text: out.text,
          promptTokens: out.promptTokens,
          completionTokens: out.completionTokens,
          cacheReadTokens: out.cacheReadTokens,
          authPathUsed: "agy_cli_google_account",
          steps: out.steps,
          streamedLive: out.streamed,
        };
      }
      const managed = await startAntigravityManagedInteraction({
        input: redacted.redactedText,
        config,
        confidentiality,
      });
      if (!managed.ok) {
        throw new Error(managed.detail);
      }
      return {
        text: managed.text || managed.detail,
        promptTokens: 0,
        completionTokens: 0,
        authPathUsed: "google_adc_vertex",
        steps: managed.steps,
        streamedLive: false,
      };
    }

    // Hydrogen direct mode: honor active official Google auth path
    if (status.activeAuthPath === "agy_cli_google_account" && cliReady) {
      const out = await invokeLocalAntigravityCli({
        model,
        prompt: redacted.redactedText,
        systemInstruction,
        level: decision.level,
        addDir: workspaceDir,
        useAdcAuth: status.agyAdcAuthEnv,
        signal,
        onToken,
        onStep,
      });
      return {
        text: out.text,
        promptTokens: out.promptTokens,
        completionTokens: out.completionTokens,
        cacheReadTokens: out.cacheReadTokens,
        authPathUsed: "agy_cli_google_account",
        steps: out.steps,
        streamedLive: out.streamed,
      };
    }

    if (status.activeAuthPath === "google_oauth_bearer" && oauthSession) {
      const out = await invokeWithGoogleOAuthBearer({
        model,
        prompt: redacted.redactedText,
        systemInstruction,
        level: decision.level,
        gcpProjectId: config.gcpProjectId,
        gcpLocation: config.gcpLocation,
        signal,
      });
      return { ...out, authPathUsed: "google_oauth_bearer", steps: [], streamedLive: false };
    }

    const client = createVertexAdcGenAiClient(status);
    if (!client) {
      throw new Error(
        "No genuine Google Antigravity session (`agy` CLI, Google Cloud ADC/Vertex AI, or Google OAuth Bearer) is active. Ordinary GEMINI_API_KEY is intentionally not substituted."
      );
    }

    const response = await client.models.generateContent({
      model,
      contents: redacted.redactedText,
      config: genConfig,
    });
    const text = (response.text || "").trim();
    const usage = response.usageMetadata;
    return {
      text,
      promptTokens: Number(usage?.promptTokenCount || 0),
      completionTokens: Number(usage?.candidatesTokenCount || 0),
      authPathUsed: "google_adc_vertex",
      steps: [],
      streamedLive: false,
    };
  };

  let attempt = 0;
  while (true) {
    if (signal?.aborted) {
      return {
        ok: false,
        text: "",
        model,
        authPathUsed: status.activeAuthPath,
        isGenuineAntigravity: false,
        reasoningLevel: decision.level,
        escalated: decision.escalated,
        reasoningRationale: decision.rationale,
        steps: [],
        promptTokens: 0,
        completionTokens: 0,
        redactionsApplied: redacted.redactionCount,
        error: "Cancelled by operator.",
      };
    }
    try {
      const res = await tryExecute();
      return {
        ok: true,
        text: res.text,
        model,
        authPathUsed: res.authPathUsed,
        isGenuineAntigravity: true,
        streamedLive: res.streamedLive,
        reasoningLevel: decision.level,
        escalated: decision.escalated,
        reasoningRationale: decision.rationale,
        steps:
          res.steps.length > 0
            ? res.steps
            : [
                {
                  index: 1,
                  type: "model_output",
                  summary: `Completed ${model} via ${res.authPathUsed} (reasoning: ${decision.level})`,
                  timestamp: new Date().toISOString(),
                },
              ],
        promptTokens: res.promptTokens,
        completionTokens: res.completionTokens,
        cacheReadTokens: res.cacheReadTokens ?? 0,
        redactionsApplied: redacted.redactionCount,
      };
    } catch (err) {
      if (isRateLimitError(err) && attempt < maxRetriesOn429) {
        attempt++;
        await sleepWithAbort(baseBackoffMs * Math.pow(2, attempt - 1), signal);
        continue;
      }
      return {
        ok: false,
        text: "",
        model,
        authPathUsed: status.activeAuthPath,
        isGenuineAntigravity: false,
        reasoningLevel: decision.level,
        escalated: decision.escalated,
        reasoningRationale: decision.rationale,
        steps: [],
        promptTokens: 0,
        completionTokens: 0,
        redactionsApplied: redacted.redactionCount,
        rateLimited: isRateLimitError(err),
        fallbackRecommended: isRateLimitError(err),
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

/**
 * Antigravity Managed Agent launcher (`antigravity-preview-09-2026`).
 * Strictly enforces official Google Auth (authenticated `agy` CLI or Vertex AI ADC):
 * - NEVER substitutes ordinary GEMINI_API_KEY.
 * - Never passes top-level `model` or `generation_config` alongside `agent` (official Interactions API contract).
 */
export async function startAntigravityManagedInteraction(params: {
  input: string;
  config: AntigravityConfig;
  confidentiality: ConfidentialityConfig;
  maxTotalTokens?: string;
}): Promise<{
  ok: boolean;
  paidKeyRequired?: boolean;
  interactionId?: string;
  status?: string;
  text?: string;
  steps: AntigravityInteractionStep[];
  detail: string;
}> {
  const status = await getAntigravityStatus(params.config);
  const redacted = redactForExternalAi(params.input, params.confidentiality);

  if (status.cliInstalled && status.cliAuthStatus === "authenticated") {
    try {
      const cliOut = await invokeLocalAntigravityCli({
        prompt: redacted.redactedText,
        model: params.config.model || "gemini-4-hydrogen",
        level: params.config.defaultReasoningLevel || "low",
        useAdcAuth: status.agyAdcAuthEnv,
      });
      return {
        ok: true,
        status: "completed",
        text: cliOut.text,
        steps: cliOut.steps,
        detail: "Executed genuine Google Antigravity via official local `agy` CLI.",
      };
    } catch (err) {
      return {
        ok: false,
        steps: [],
        detail: `Official \`agy\` CLI execution failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  if (status.managedAgentStatus !== "ready_vertex_adc") {
    return {
      ok: false,
      paidKeyRequired: true,
      steps: [],
      detail:
        "Antigravity agent execution requires an authenticated official `agy` CLI session (run `agy` interactively or set `AGY_ADC_AUTH=1`) or Google Cloud ADC / Vertex AI. Ordinary GEMINI_API_KEY is never substituted.",
    };
  }

  const client = createVertexAdcGenAiClient(status);
  if (!client) {
    return {
      ok: false,
      paidKeyRequired: true,
      steps: [],
      detail: "Unable to initialize Vertex AI ADC @google/genai client for Antigravity managed agent.",
    };
  }

  try {
    const interaction = await (client as unknown as {
      interactions: {
        create: (req: Record<string, unknown>) => Promise<Record<string, unknown>>;
      };
    }).interactions.create({
      agent: "antigravity-preview-09-2026",
      environment: "remote",
      agent_config: {
        type: "antigravity",
        model: params.config.model || "gemini-4-hydrogen",
        max_total_tokens: params.maxTotalTokens || "250000",
      },
      input: redacted.redactedText,
      background: true,
    });

    const parsed = extractInteractionStepsAndText(interaction);
    return {
      ok: true,
      interactionId: typeof interaction.id === "string" ? interaction.id : undefined,
      status: typeof interaction.status === "string" ? interaction.status : "in_progress",
      text: parsed.text,
      steps: parsed.steps,
      detail: "Antigravity managed interaction started via Vertex AI ADC.",
    };
  } catch (err) {
    return {
      ok: false,
      steps: [],
      detail: `Antigravity managed agent call failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export async function testAntigravityProviderConnection(
  _provider: AiProviderConfig,
  config: AntigravityConfig
): Promise<{
  ok: boolean;
  status: AiProviderConfig["lastStatus"];
  latencyMs: number;
  detail: string;
}> {
  const started = Date.now();
  const verification = await verifyAntigravityAccountAndDiscoverModels(config);
  const latencyMs = Date.now() - started;

  if (verification.accountAccessStatus === "unauthenticated") {
    return {
      ok: false,
      status: "unconfigured",
      latencyMs,
      detail: verification.detail,
    };
  }
  if (!verification.ok) {
    return {
      ok: false,
      status: "error",
      latencyMs,
      detail: verification.detail,
    };
  }

  return {
    ok: true,
    status: "reachable",
    latencyMs,
    detail: verification.detail,
  };
}
