import type {
  AgentHierarchyNode,
  AgentRoleId,
  AiProviderConfig,
  EngagementRecord,
  EvidenceRecord,
  Gap1CandidateRecord,
  Gap2TraceEvent,
  LiveTelemetryEvent,
  Severity,
} from "../types.ts";
import { ANTIGRAVITY_ROLE_COMPATIBILITY } from "./antigravityClient.ts";
import { resolveInternalBridgeToken } from "./internalAuth.ts";

export interface StrixGatewayLaunchInput {
  targetUrl: string;
  scanMode: "quick" | "standard" | "deep";
  executionMode: "autonomous" | "lightweight";
  gap2PivotThreshold: number;
  projectName: string;
  engagementId?: string;
  additionalAuthorizedHosts?: string[];
  maxTurns?: number;
  instruction?: string;
  provider?: AiProviderConfig;
  providerApiKey?: string;
  reasoningEffort?: "low" | "medium" | "high";
}

export interface StrixGatewayLaunchResult {
  ok: boolean;
  externalRunId?: string;
  executionMode?: string;
  error?: string;
  httpStatus?: number;
}

export interface StrixNormalizedFinding {
  title: string;
  description: string;
  severity: Severity;
  cvssScore: number | null;
  confidence: number | null;
  verified: boolean;
  verificationState: string;
  cweId?: string;
  owaspCategory?: string;
  location: string;
  parameter?: string;
  reproducibleRequest?: string;
  evidenceSnippet: string;
  evidenceHash?: string;
  evidenceHashType?: EvidenceRecord["originalEvidenceHashType"];
  remediationSummary: string;
  remediationTechnical?: string;
  demonstratedImpact?: string;
}

export interface StrixLlmUsageSnapshot {
  measured: boolean;
  requests: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  estimatedCostUsd: number;
}

export interface StrixGatewayStatusSnapshot {
  ok: boolean;
  status: "queued" | "running" | "completed" | "failed" | "blocked" | "cancelled";
  rawStatus: string;
  isTerminal: boolean;
  resumable: boolean;
  stage: string;
  progressPercent: number;
  progressMeasured: boolean;
  activeAgent?: string;
  activeTask?: string;
  turnsConsumed: number;
  maxTurns?: number;
  gap1Identified: number;
  gap1Investigated: number;
  gap1Candidates: Gap1CandidateRecord[];
  gap2Pivots: number;
  gap2AttemptedProbes: number;
  gap2Trace: Gap2TraceEvent[];
  events: LiveTelemetryEvent[];
  findingsCount: number;
  normalizedFindings: StrixNormalizedFinding[];
  verificationStates?: Record<string, number>;
  openPorts?: Array<{ port: number; service: string; state: string; severity?: string }>;
  scanMatrix?: Array<{ category: string; rules: number; mode: string; identified: number }>;
  spiderStats?: { routesDiscovered?: number; formsFound?: number; endpoints?: number };
  liveComponents?: Array<{ name: string; version: string; status: string; cves?: string[] }>;
  processExitCode?: number | null;
  exitCodeInterpretation?: string;
  activeDurationSeconds?: number | null;
  wallClockDurationSeconds?: number | null;
  candidateCompletionPercent?: number | null;
  categoryCoveragePercent?: number | null;
  assessmentCompletenessPercent?: number | null;
  executionEvidence?: {
    llmCalls: number;
    securityToolCalls: number;
    hasModelParticipation: boolean;
    hasSecurityExecution: boolean;
  };
  agentHierarchy?: AgentHierarchyNode[];
  agentHierarchySource?: string;
  systemMetrics?: {
    measuredAt?: string;
    cpuCount?: number;
    loadAverage1m?: number;
    cpuUtilizationPercent?: number;
    memoryTotalMb?: number;
    memoryUsedMb?: number;
    memoryUtilizationPercent?: number;
  };
  llmUsage: StrixLlmUsageSnapshot;
  provider?: string;
  model?: string;
  terminationReason?: string;
  error?: string;
}

export function getStrixGatewayBaseUrl(): string {
  return (process.env.AI_VAPT_PYTHON_GATEWAY_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
}

export function buildStrixGatewayHeaders(extra?: Record<string, string>): Record<string, string> {
  const { token } = resolveInternalBridgeToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Requested-With": "AI-VAPT-Bridge",
    Authorization: `Bearer ${token}`,
    ...(extra || {}),
  };
  return headers;
}

export function isProviderCompatibleWithStrixGateway(
  kind?: AiProviderConfig["provider"]
): boolean {
  if (!kind) return true;
  return kind !== "google_antigravity";
}

export function checkRoleProviderCompatibility(
  roleId: AgentRoleId,
  provider?: AiProviderConfig
): { compatible: boolean; reason?: string } {
  if (!provider) return { compatible: true };
  if (provider.provider === "google_antigravity") {
    const entry = ANTIGRAVITY_ROLE_COMPATIBILITY[roleId];
    if (entry && !entry.compatible) {
      return { compatible: false, reason: entry.note };
    }
  }
  return { compatible: true };
}

function mapProviderKindForStrix(kind?: AiProviderConfig["provider"]): string {
  switch (kind) {
    case "google_antigravity":
      throw new Error(
        "Google Antigravity is an Agent Runtime (Google Auth / Gemini 4 Hydrogen) and cannot be silently mapped to OpenRouter or dispatched as a Python Strix LiteLLM model provider. Select a Model Inference provider (OpenRouter, OpenAI, Anthropic, Google Gemini API, Local Ollama, or Cloud Hosted) for Strix Web VAPT runs."
      );
    case "google":
      return "google";
    case "openai":
      return "openai";
    case "anthropic":
      return "anthropic";
    case "ollama":
      return "ollama";
    case "cloud_hosted":
      return "cloud_hosted";
    case "openrouter":
    case undefined:
      return "openrouter";
    default:
      throw new Error(`Unsupported Strix LiteLLM provider kind: ${String(kind)}`);
  }
}

function buildProviderKeyHeaders(
  provider?: AiProviderConfig,
  apiKey?: string
): Record<string, string> {
  if (!provider || !apiKey || !apiKey.trim()) return {};
  const trimmed = apiKey.trim();
  switch (provider.provider) {
    case "google":
      return { "X-Google-API-Key": trimmed };
    case "openrouter":
      return { "X-OpenRouter-API-Key": trimmed };
    case "anthropic":
      return { "X-Anthropic-API-Key": trimmed };
    case "openai":
    case "cloud_hosted":
      return { "X-OpenAI-API-Key": trimmed };
    default:
      return {};
  }
}

/**
 * Builds an exact schema-valid RunRequest payload for strix/interface/schemas.py.
 * Never omits `mode` (which would silently default to "simulation" on the Python side)
 * and always forwards explicit scope acknowledgement, GAP-2 max_attempts, and provider settings.
 */
export function buildStrixRunRequestPayload(input: StrixGatewayLaunchInput): Record<string, unknown> {
  let host = input.targetUrl;
  let port = 8080;
  let urlPath = "/";
  try {
    const parsed = new URL(
      /^https?:\/\//i.test(input.targetUrl) ? input.targetUrl : `http://${input.targetUrl}`
    );
    host = parsed.hostname || input.targetUrl;
    port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
    urlPath = parsed.pathname || "/";
  } catch {
    // keep defaults
  }

  const strixProvider = mapProviderKindForStrix(input.provider?.provider);
  const useLlm = Boolean(
    input.executionMode === "autonomous" ||
      (input.provider && (input.provider.provider === "ollama" || input.providerApiKey || input.provider.hasApiKey))
  );

  const defaultTurns = input.scanMode === "quick" ? 50 : input.scanMode === "deep" ? 250 : 100;
  const maxTurns = Math.max(1, Math.min(1000, Math.floor(input.maxTurns ?? defaultTurns)));

  const payload: Record<string, unknown> = {
    scenario: input.projectName.slice(0, 120) || "authorized-web-vapt",
    mode: input.executionMode === "autonomous" ? "autonomous" : "lightweight",
    assessment_type: input.executionMode === "autonomous" ? "strix_autonomous" : "web",
    target_url: input.targetUrl,
    target: host,
    port,
    path: urlPath,
    target_scope_acknowledged: true,
    max_attempts: Math.max(1, Math.min(10, Math.floor(input.gap2PivotThreshold || 2))),
    scan_mode: input.scanMode,
    max_turns: maxTurns,
    engagement_id: input.engagementId || "default-local",
    additional_authorized_hosts: (input.additionalAuthorizedHosts || []).filter(
      (h) => h && !h.includes("*") && !h.startsWith("lab://")
    ),
    assessor: useLlm ? "llm" : "deterministic",
    assessor_provider: strixProvider,
    provider: strixProvider,
  };

  if (input.instruction?.trim()) {
    payload.instruction = input.instruction.trim();
  }
  if (input.provider?.model) {
    payload.assessor_model = input.provider.model;
    payload.model = input.provider.model;
  }
  if (input.provider?.baseUrl) {
    payload.assessor_api_base = input.provider.baseUrl;
    payload.api_base = input.provider.baseUrl;
  }
  if (input.providerApiKey && input.provider?.provider === "cloud_hosted") {
    payload.assessor_api_key = input.providerApiKey;
  }
  if (input.reasoningEffort) {
    payload.reasoning_effort = input.reasoningEffort;
  }

  return payload;
}

/**
 * Maps all 16 Python RunStatus status literals accurately without ever collapsing
 * blocked/aborted/failed/partial states into "running" or clean "completed".
 */
export function mapStrixStatus(rawStatus: string): {
  status: StrixGatewayStatusSnapshot["status"];
  isTerminal: boolean;
  detail?: string;
} {
  const s = rawStatus.trim().toLowerCase();
  if (s === "completed" || s === "completed_with_findings" || s === "finished") {
    return { status: "completed", isTerminal: true };
  }
  if (s === "queued" || s === "pending") {
    return { status: "queued", isTerminal: false };
  }
  if (s === "running") {
    return { status: "running", isTerminal: false };
  }
  if (s === "cancelled" || s === "stopped" || s === "aborted") {
    return { status: "cancelled", isTerminal: true, detail: `Stopped (${s})` };
  }
  if (s === "blocked" || s === "provider_blocked") {
    return { status: "blocked", isTerminal: true, detail: s === "provider_blocked" ? "Blocked by AI provider limit or credential error" : "Blocked by runtime or policy gate" };
  }
  if (
    s === "failed" ||
    s === "error" ||
    s === "failed_infrastructure" ||
    s === "failed_agent" ||
    s === "interrupted" ||
    s === "partial" ||
    s === "paused_provider_limit" ||
    s === "paused_execution_limit"
  ) {
    return {
      status: "failed",
      isTerminal: true,
      detail: `Ended in non-complete state: ${s}`,
    };
  }
  return { status: "failed", isTerminal: true, detail: `Unrecognized gateway status: ${s}` };
}

function normalizeSeverity(raw: unknown): Severity {
  const s = String(raw || "medium").toLowerCase().trim();
  if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info") {
    return s;
  }
  if (s === "informational") return "info";
  return "medium";
}

function normalizeCandidateState(raw: unknown): Gap1CandidateRecord["state"] {
  const s = String(raw || "PENDING").toUpperCase();
  if (s.includes("VERIFIED") || s.includes("VALIDATED")) return "VALIDATED";
  if (s.includes("ABANDON") || s.includes("RULED_OUT") || s.includes("FALSE_POSITIVE")) return "ABANDONED";
  if (s.includes("BLOCK")) return "BLOCKED";
  if (s.includes("INVESTIGAT") || s.includes("ATTEMPT") || s.includes("PROBE")) return "ATTEMPTING";
  return "PENDING";
}

const RESUMABLE_STRIX_STATUSES = new Set([
  "paused_provider_limit",
  "paused_execution_limit",
  "provider_blocked",
  "interrupted",
  "partial",
  "failed",
  "failed_infrastructure",
  "failed_agent",
  "aborted",
]);

function toFiniteNumberOrNull(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function toOptionalTimestamp(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeEvidenceHashType(
  raw: unknown,
  hasHash: boolean
): EvidenceRecord["originalEvidenceHashType"] {
  const s = String(raw || "").trim().toLowerCase();
  if (
    s === "authentic_sha256" ||
    s === "modified" ||
    s === "unverified" ||
    s === "synthetic_legacy" ||
    s === "local_computed"
  ) {
    return s;
  }
  return hasHash ? "unverified" : undefined;
}

function extractPythonLlmUsage(
  data: Record<string, unknown>,
  statsObj: Record<string, unknown>,
  execEvRaw: Record<string, unknown> | null
): StrixLlmUsageSnapshot {
  const usageSource = (
    (data.llm_usage && typeof data.llm_usage === "object" ? data.llm_usage : null) ||
    (statsObj.llm_usage && typeof statsObj.llm_usage === "object" ? statsObj.llm_usage : null) ||
    (data.token_usage && typeof data.token_usage === "object" ? data.token_usage : null) ||
    (statsObj.token_usage && typeof statsObj.token_usage === "object" ? statsObj.token_usage : null)
  ) as Record<string, unknown> | null;

  const llmCallsFromExec = toFiniteNumberOrNull(execEvRaw?.llm_calls);

  if (!usageSource) {
    return {
      measured: false,
      requests: Math.max(0, Math.round(llmCallsFromExec ?? 0)),
      promptTokens: 0,
      completionTokens: 0,
      totalTokens: 0,
      estimatedCostUsd: 0,
    };
  }

  const promptTokens = toFiniteNumberOrNull(
    usageSource.prompt_tokens ?? usageSource.input_tokens ?? usageSource.promptTokens
  );
  const completionTokens = toFiniteNumberOrNull(
    usageSource.completion_tokens ?? usageSource.output_tokens ?? usageSource.completionTokens
  );
  const totalTokens = toFiniteNumberOrNull(usageSource.total_tokens ?? usageSource.totalTokens);
  const costUsd = toFiniteNumberOrNull(
    usageSource.cost_usd ?? usageSource.total_cost ?? usageSource.cost ?? usageSource.estimated_cost_usd
  );
  const requests = toFiniteNumberOrNull(
    usageSource.requests ?? usageSource.llm_calls ?? usageSource.calls ?? llmCallsFromExec
  );

  const hasMeasuredField =
    promptTokens !== null || completionTokens !== null || totalTokens !== null || costUsd !== null;

  const pTok = Math.max(0, Math.round(promptTokens ?? 0));
  const cTok = Math.max(0, Math.round(completionTokens ?? 0));
  const tTok = Math.max(pTok + cTok, Math.round(totalTokens ?? 0));

  return {
    measured: hasMeasuredField,
    requests: Math.max(0, Math.round(requests ?? 0)),
    promptTokens: pTok,
    completionTokens: cTok,
    totalTokens: tTok,
    estimatedCostUsd: Number(Math.max(0, costUsd ?? 0).toFixed(6)),
  };
}

/**
 * Authoritatively normalizes a Python Strix GET /runs/{id} response into unified telemetry.
 * Never fabricates progress percentages, CVSS scores, confidence scores, timestamps, candidates, or pivot counts.
 */
export function normalizeStrixRunSnapshot(
  data: Record<string, unknown>,
  fallbackTarget = "/"
): StrixGatewayStatusSnapshot {
  const rawStatus = String(data.status || "failed");
  const mapped = mapStrixStatus(rawStatus);
  const progressObj = (data.progress && typeof data.progress === "object"
    ? (data.progress as Record<string, unknown>)
    : {}) as Record<string, unknown>;
  const gap1Obj = (progressObj.gap1 && typeof progressObj.gap1 === "object"
    ? (progressObj.gap1 as Record<string, unknown>)
    : {}) as Record<string, unknown>;
  const gap2Obj = (progressObj.gap2 && typeof progressObj.gap2 === "object"
    ? (progressObj.gap2 as Record<string, unknown>)
    : {}) as Record<string, unknown>;

  const hasExplicitPercent =
    typeof data.progress_percent === "number" ||
    typeof progressObj.percent === "number" ||
    typeof data.assessment_completeness_percent === "number";

  const rawPercent =
    typeof data.progress_percent === "number"
      ? data.progress_percent
      : typeof progressObj.percent === "number"
        ? progressObj.percent
        : typeof data.assessment_completeness_percent === "number"
          ? data.assessment_completeness_percent
          : mapped.status === "completed"
            ? 100
            : 0;

  // Map authoritative GAP-1 candidates from Python Strix CandidateSchema (never fabricate unmeasured scores)
  const rawCandidates = Array.isArray(data.candidates)
    ? (data.candidates as Array<Record<string, unknown>>)
    : [];
  const gap1Candidates: Gap1CandidateRecord[] = rawCandidates
    .map((c, idx) => {
      const score = toFiniteNumberOrNull(c.composite_score);
      const cvss = toFiniteNumberOrNull(c.cvss_score ?? c.cvss);
      const confidence = toFiniteNumberOrNull(c.confidence);
      const uRankRaw = typeof c.usability_rank === "string" ? c.usability_rank.toUpperCase().trim() : "";
      const usabilityRank: "HIGH" | "MEDIUM" | "LOW" | undefined =
        uRankRaw === "HIGH" || uRankRaw === "MEDIUM" || uRankRaw === "LOW" ? uRankRaw : undefined;
      const exploitViable =
        typeof c.exploit_viable === "boolean" ? c.exploit_viable : null;
      const httpStatus = toFiniteNumberOrNull(c.http_status);
      const maxAttemptsVal = toFiniteNumberOrNull(c.max_attempts);
      return {
        rank: idx + 1,
        findingId: String(c.id || `cand-${idx + 1}`),
        title: String(c.name || c.title || c.id || "Candidate"),
        domain: "web_vapt" as const,
        severity: normalizeSeverity(c.severity),
        location: String(c.target || c.endpoint || fallbackTarget),
        cvssScore: cvss,
        confidence,
        usabilityRank,
        exploitViable,
        reasoning: typeof c.reasoning === "string" && c.reasoning.trim() ? c.reasoning.trim() : undefined,
        cweId: c.cwe_id ? String(c.cwe_id) : c.cwe ? String(c.cwe) : undefined,
        owaspCategory: c.owasp_category ? String(c.owasp_category) : undefined,
        toolSelected: typeof c.tool_selected === "string" && c.tool_selected.trim() ? c.tool_selected.trim() : undefined,
        toolInvocationId:
          typeof c.tool_invocation_id === "string" && c.tool_invocation_id.trim()
            ? c.tool_invocation_id.trim()
            : undefined,
        httpStatus,
        verificationState:
          typeof c.verification_state === "string" && c.verification_state.trim()
            ? c.verification_state.trim()
            : undefined,
        verificationResult:
          typeof c.verification_result === "string" && c.verification_result.trim()
            ? c.verification_result.trim()
            : undefined,
        stateTransitionReason:
          typeof c.state_transition_reason === "string" && c.state_transition_reason.trim()
            ? c.state_transition_reason.trim()
            : undefined,
        agentAssignment:
          typeof c.agent_assignment === "string" && c.agent_assignment.trim()
            ? c.agent_assignment.trim()
            : undefined,
        compositeScore: score,
        algorithm: "GAP-1-validated" as const,
        state: normalizeCandidateState(c.state),
        attempts: Math.max(0, Number(c.attempts ?? 0)),
        maxAttempts: maxAttemptsVal !== null ? Math.max(1, Math.round(maxAttemptsVal)) : undefined,
      };
    })
    .sort((a, b) => (b.compositeScore ?? -1) - (a.compositeScore ?? -1))
    .map((c, idx) => ({ ...c, rank: idx + 1 }));

  // Deduplicate genuine verified pivots matching strix/interface/api.py genuine_pivot_key()
  const rawPivotEvents = Array.isArray(data.pivot_events)
    ? (data.pivot_events as Array<Record<string, unknown>>)
    : [];
  const seenPivotKeys = new Set<string>();
  const gap2Trace: Gap2TraceEvent[] = [];

  for (const p of rawPivotEvents) {
    const origin = String(p.candidate_id || "");
    const target = String(p.next_candidate || p.to_candidate || p.alternative_candidate || "");
    const rawType = String(p.event || p.type || "GAP2_PIVOT");
    const isExecutedPivot = p.pivot_executed === true && Boolean(origin && target && origin !== target);
    if (isExecutedPivot) {
      const key = `${origin}->${target}`;
      if (seenPivotKeys.has(key)) continue;
      seenPivotKeys.add(key);
    }

    const mappedEventType: Gap2TraceEvent["eventType"] = isExecutedPivot
      ? "PIVOT_VERIFIED"
      : rawType.toUpperCase().includes("ABANDON")
        ? "ABANDON"
        : rawType.toUpperCase().includes("BLOCK")
          ? "SCOPE_BLOCKED"
          : rawType.toUpperCase().includes("FAIL")
            ? "FAILURE"
            : rawType.toUpperCase().includes("INIT")
              ? "INIT"
              : rawType.toUpperCase().includes("COMPLETE")
                ? "COMPLETED"
                : "DISPATCH";

    gap2Trace.push({
      timestamp: toOptionalTimestamp(p.timestamp),
      eventType: mappedEventType,
      candidateId: origin || undefined,
      toCandidateId: target || undefined,
      attempt: typeof p.attempt === "number" ? p.attempt : undefined,
      maxAttempts: typeof p.max_attempts === "number" ? p.max_attempts : undefined,
      pivotExecuted: isExecutedPivot,
      toolInvocationId: p.tool_invocation_id ? String(p.tool_invocation_id) : undefined,
      detail: String(
        p.message ||
          p.reason ||
          (origin && target ? `Candidate ${origin} -> ${target}` : `GAP-2 event: ${rawType}`)
      ),
    });
  }

  // Also include decision_trace strings/objects if pivot_events was empty (never fabricate timestamps)
  const rawDecisionTrace = Array.isArray(data.decision_trace) ? data.decision_trace : [];
  if (gap2Trace.length === 0 && rawDecisionTrace.length > 0) {
    for (const item of rawDecisionTrace.slice(-40)) {
      if (typeof item === "string") {
        gap2Trace.push({
          timestamp: undefined,
          eventType: "DISPATCH",
          detail: item,
        });
      } else if (item && typeof item === "object") {
        const obj = item as Record<string, unknown>;
        gap2Trace.push({
          timestamp: toOptionalTimestamp(obj.timestamp),
          eventType: "DISPATCH",
          candidateId: obj.candidate_id ? String(obj.candidate_id) : undefined,
          detail: String(obj.message || obj.detail || obj.event || JSON.stringify(obj)),
        });
      }
    }
  }

  // Authoritative events from Python backend (never fabricate timestamps; attach stable eventId)
  const rawEvents = Array.isArray(data.events)
    ? (data.events as Array<Record<string, unknown>>)
    : [];
  const events: LiveTelemetryEvent[] = rawEvents.slice(-120).map((ev, idx) => ({
    seq: idx + 1,
    eventId: String(ev.id || ev.event_id || `strix-ev-${idx + 1}-${String(ev.event || ev.type || "evt").slice(0, 24)}`),
    timestamp: toOptionalTimestamp(ev.timestamp),
    type: String(ev.event || ev.type || "").toLowerCase().includes("error")
      ? "error"
      : String(ev.event || ev.type || "").toLowerCase().includes("pivot")
        ? "gap2_event"
        : String(ev.event || ev.type || "").toLowerCase().includes("tool")
          ? "tool_completed"
          : "stage_changed",
    stage: String(ev.phase || ev.stage || progressObj.phase || rawStatus),
    message: String(ev.message || ev.detail || ev.event || "Gateway telemetry event"),
  }));

  // Normalize authoritative findings preserving full reproducible proof, original SHA-256 hash & hash type
  // Never fabricate unmeasured CVSS or confidence scores!
  const rawFindings = Array.isArray(data.findings)
    ? (data.findings as Array<Record<string, unknown>>)
    : [];
  const normalizedFindings: StrixNormalizedFinding[] = rawFindings.map((rf) => {
    const vState = String(rf.verification_state || (rf.verified ? "verified" : "unconfirmed"));
    const verified =
      rf.verified === true || vState.toLowerCase() === "verified";
    const evidenceHash = typeof rf.evidence_hash === "string" && rf.evidence_hash.trim()
      ? rf.evidence_hash.trim()
      : undefined;
    return {
      title: String(rf.title || rf.name || "Dynamic Web Security Finding"),
      description: String(
        rf.description || rf.summary || rf.demonstrated_impact || "Detected by Python Strix engine."
      ),
      severity: normalizeSeverity(rf.severity),
      cvssScore: toFiniteNumberOrNull(rf.cvss_score ?? rf.cvss),
      confidence: toFiniteNumberOrNull(rf.confidence),
      verified,
      verificationState: vState,
      cweId: rf.cwe_id ? String(rf.cwe_id) : rf.cwe ? String(rf.cwe) : undefined,
      owaspCategory: rf.owasp_category ? String(rf.owasp_category) : undefined,
      location: String(rf.location || rf.endpoint || rf.url || fallbackTarget),
      parameter: rf.parameter ? String(rf.parameter) : undefined,
      reproducibleRequest: rf.reproducible_request ? String(rf.reproducible_request) : undefined,
      evidenceSnippet: String(
        rf.evidence_snippet || rf.evidence || rf.proof || rf.description || "Evidence captured by Strix engine."
      ),
      evidenceHash,
      evidenceHashType: normalizeEvidenceHashType(rf.evidence_hash_type, Boolean(evidenceHash)),
      remediationSummary: String(
        rf.remediation_summary || rf.remediation || "Apply vendor-recommended input validation and access controls."
      ),
      remediationTechnical: rf.remediation_technical ? String(rf.remediation_technical) : undefined,
      demonstratedImpact: rf.demonstrated_impact ? String(rf.demonstrated_impact) : undefined,
    };
  });

  const execEvRaw =
    data.execution_evidence && typeof data.execution_evidence === "object"
      ? (data.execution_evidence as Record<string, unknown>)
      : null;

  const statsObj =
    data.stats && typeof data.stats === "object" ? (data.stats as Record<string, unknown>) : {};

  const genuinePivots = Math.max(
    seenPivotKeys.size,
    Number(gap2Obj.executed_pivots ?? data.gap2_pivots ?? data.pivots ?? 0)
  );

  const stageLabel = String(
    progressObj.phase ||
      progressObj.stage ||
      data.active_task ||
      data.run_lifecycle_status ||
      rawStatus
  );

  const errorText =
    typeof data.error === "string" && data.error.trim()
      ? data.error.trim()
      : mapped.detail;

  const llmUsage = extractPythonLlmUsage(data, statsObj, execEvRaw);
  const resumable = RESUMABLE_STRIX_STATUSES.has(rawStatus.trim().toLowerCase());

  // Extract authoritative verification states, network ports, scan matrix, spider stats & SCA inventory when provided
  let verificationStates: Record<string, number> | undefined;
  if (data.verification_states && typeof data.verification_states === "object" && !Array.isArray(data.verification_states)) {
    const mappedStates: Record<string, number> = {};
    for (const [k, v] of Object.entries(data.verification_states as Record<string, unknown>)) {
      const n = toFiniteNumberOrNull(v);
      if (n !== null) mappedStates[k] = Math.max(0, Math.round(n));
    }
    if (Object.keys(mappedStates).length > 0) verificationStates = mappedStates;
  }

  const openPorts = Array.isArray(data.open_ports)
    ? (data.open_ports as Array<Record<string, unknown>>)
        .map((p) => {
          const portNum = toFiniteNumberOrNull(p.port);
          if (portNum === null) return null;
          return {
            port: Math.round(portNum),
            service: String(p.service || "unknown"),
            state: String(p.state || "open"),
            severity: p.severity ? String(p.severity) : undefined,
          };
        })
        .filter((x): x is NonNullable<typeof x> => x !== null)
    : undefined;

  const scanMatrix = Array.isArray(data.scan_matrix)
    ? (data.scan_matrix as Array<Record<string, unknown>>)
        .filter((row) => row && typeof row === "object")
        .map((row) => ({
          category: String(row.category || row.name || "Unknown"),
          rules: Math.max(0, Math.round(toFiniteNumberOrNull(row.rules) ?? 0)),
          mode: String(row.mode || "standard"),
          identified: Math.max(0, Math.round(toFiniteNumberOrNull(row.identified ?? row.findings) ?? 0)),
        }))
    : undefined;

  let spiderStats: StrixGatewayStatusSnapshot["spiderStats"] | undefined;
  if (data.spider_stats && typeof data.spider_stats === "object" && !Array.isArray(data.spider_stats)) {
    const sp = data.spider_stats as Record<string, unknown>;
    const routes = toFiniteNumberOrNull(
      sp.routes_discovered ?? sp.routesDiscovered ?? sp.urls_discovered ?? sp.urls
    );
    const forms = toFiniteNumberOrNull(
      sp.forms_found ?? sp.formsFound ?? sp.forms_discovered ?? sp.forms
    );
    const endpoints = toFiniteNumberOrNull(sp.endpoints ?? sp.api_endpoints ?? sp.parameters_discovered);
    if (routes !== null || forms !== null || endpoints !== null) {
      spiderStats = {
        routesDiscovered: routes !== null ? Math.max(0, Math.round(routes)) : undefined,
        formsFound: forms !== null ? Math.max(0, Math.round(forms)) : undefined,
        endpoints: endpoints !== null ? Math.max(0, Math.round(endpoints)) : undefined,
      };
    }
  }

  const liveComponents = Array.isArray(data.components)
    ? (data.components as Array<Record<string, unknown>>)
        .filter((comp) => comp && typeof comp === "object")
        .map((comp) => ({
          name: String(comp.name || comp.package || "unknown"),
          version: String(comp.version || "unknown"),
          status: String(comp.status || "detected"),
          cves: Array.isArray(comp.cves) ? comp.cves.map(String) : undefined,
        }))
    : undefined;

  // Authoritative agent hierarchy extraction (never fabricate subagents when backend reports none)
  const agentHierarchy: AgentHierarchyNode[] = [];
  const normalizeAgentStatus = (s: unknown): AgentHierarchyNode["status"] => {
    const lower = String(s || "").toLowerCase();
    if (lower.includes("run") || lower.includes("active")) return "running";
    if (lower.includes("comp") || lower.includes("done") || lower.includes("finish")) return "completed";
    if (lower.includes("fail") || lower.includes("err")) return "failed";
    if (lower.includes("stop") || lower.includes("cancel") || lower.includes("abort")) return "stopped";
    if (lower.includes("idle") || lower.includes("wait")) return "idle";
    return "unknown";
  };

  const rawAgents = Array.isArray(data.agent_hierarchy) && (data.agent_hierarchy as unknown[]).length > 0
    ? (data.agent_hierarchy as Array<Record<string, unknown>>)
    : Array.isArray(data.agents)
      ? (data.agents as Array<Record<string, unknown>>)
      : data.agent_graph && typeof data.agent_graph === "object" && Array.isArray((data.agent_graph as Record<string, unknown>).nodes)
        ? ((data.agent_graph as Record<string, unknown>).nodes as Array<Record<string, unknown>>)
        : [];
  const agentHierarchySource =
    data.agent_graph && typeof data.agent_graph === "object" && typeof (data.agent_graph as Record<string, unknown>).source === "string"
      ? String((data.agent_graph as Record<string, unknown>).source)
      : rawAgents.length > 0
        ? String(rawAgents[0]?.source || "strix_authoritative")
        : undefined;

  for (const ag of rawAgents.slice(0, 64)) {
    const id = String(ag.agent_id || ag.id || ag.name || "");
    if (!id) continue;
    agentHierarchy.push({
      agentId: id,
      parentId: ag.parent_id ? String(ag.parent_id) : ag.parentId ? String(ag.parentId) : null,
      name: String(ag.name || ag.agent_name || id),
      role: String(ag.role || ag.task_type || (ag.parent_id ? "subagent" : "root_coordinator")),
      status: normalizeAgentStatus(ag.status || ag.state),
      currentTask: ag.task ? String(ag.task) : ag.current_task ? String(ag.current_task) : undefined,
      model: ag.model ? String(ag.model) : undefined,
      turnsUsed: toFiniteNumberOrNull(ag.turns_used ?? ag.iteration ?? ag.tool_calls) ?? undefined,
      findingsCount: toFiniteNumberOrNull(ag.findings_count) ?? undefined,
      source: "strix_authoritative",
    });
  }

  // If Strix only reported a single active_agent string without a full graph, represent that single coordinator honestly
  if (agentHierarchy.length === 0 && typeof data.active_agent === "string" && data.active_agent.trim()) {
    agentHierarchy.push({
      agentId: "root-coordinator",
      parentId: null,
      name: data.active_agent.trim(),
      role: "root_coordinator",
      status: mapped.status === "running" ? "running" : mapped.status === "completed" ? "completed" : mapped.status === "failed" ? "failed" : "stopped",
      currentTask: typeof data.active_task === "string" ? data.active_task : undefined,
      model: data.model ? String(data.model) : undefined,
      turnsUsed: Number(data.turns_consumed ?? 0),
      findingsCount: normalizedFindings.length,
      source: "strix_authoritative",
    });
  }

  return {
    ok: true,
    status: mapped.status,
    rawStatus,
    isTerminal: mapped.isTerminal,
    resumable,
    stage: stageLabel,
    progressPercent: Math.max(0, Math.min(100, Math.round(Number.isFinite(rawPercent) ? rawPercent : 0))),
    progressMeasured: hasExplicitPercent || mapped.status === "completed",
    activeAgent: data.active_agent ? String(data.active_agent) : undefined,
    activeTask: data.active_task ? String(data.active_task) : undefined,
    turnsConsumed: Number(data.turns_consumed ?? 0),
    maxTurns: typeof data.max_turns === "number" ? data.max_turns : undefined,
    gap1Identified: Math.max(
      gap1Candidates.length,
      Number(gap1Obj.identified ?? data.gap1_candidates_identified ?? 0)
    ),
    gap1Investigated: Number(
      gap1Obj.investigated ??
        (data.candidate_accounting as Record<string, unknown> | undefined)?.investigated ??
        gap1Candidates.filter((c) => c.attempts > 0).length
    ),
    gap1Candidates,
    gap2Pivots: genuinePivots,
    gap2AttemptedProbes: Number(
      data.actual_probe_count ?? statsObj.attempts ?? gap1Candidates.reduce((s, c) => s + c.attempts, 0)
    ),
    gap2Trace,
    events,
    findingsCount: normalizedFindings.length,
    normalizedFindings,
    verificationStates,
    openPorts: openPorts && openPorts.length > 0 ? openPorts : undefined,
    scanMatrix: scanMatrix && scanMatrix.length > 0 ? scanMatrix : undefined,
    spiderStats,
    liveComponents: liveComponents && liveComponents.length > 0 ? liveComponents : undefined,
    processExitCode: toFiniteNumberOrNull(data.process_exit_code),
    exitCodeInterpretation:
      typeof data.exit_code_interpretation === "string" && data.exit_code_interpretation.trim()
        ? data.exit_code_interpretation.trim()
        : undefined,
    activeDurationSeconds: toFiniteNumberOrNull(data.active_duration_seconds),
    wallClockDurationSeconds: toFiniteNumberOrNull(data.wall_clock_duration_seconds),
    candidateCompletionPercent: toFiniteNumberOrNull(
      data.candidate_completion_percent ?? progressObj.candidate_completion_percent
    ),
    categoryCoveragePercent: toFiniteNumberOrNull(
      data.category_coverage_percent ?? progressObj.category_coverage_percent
    ),
    assessmentCompletenessPercent: toFiniteNumberOrNull(
      data.assessment_completeness_percent ?? progressObj.assessment_completeness_percent
    ),
    executionEvidence: execEvRaw
      ? {
          llmCalls: Number(execEvRaw.llm_calls ?? 0),
          securityToolCalls: Number(execEvRaw.security_tool_calls ?? 0),
          hasModelParticipation: Boolean(execEvRaw.has_model_participation),
          hasSecurityExecution: Boolean(execEvRaw.has_security_execution),
        }
      : undefined,
    agentHierarchy: agentHierarchy.length > 0 ? agentHierarchy : undefined,
    agentHierarchySource,
    systemMetrics:
      data.system_metrics && typeof data.system_metrics === "object"
        ? {
            measuredAt: (data.system_metrics as Record<string, unknown>).measured_at
              ? String((data.system_metrics as Record<string, unknown>).measured_at)
              : undefined,
            cpuCount: toFiniteNumberOrNull((data.system_metrics as Record<string, unknown>).cpu_count) ?? undefined,
            loadAverage1m:
              toFiniteNumberOrNull((data.system_metrics as Record<string, unknown>).load_average_1m) ?? undefined,
            cpuUtilizationPercent:
              toFiniteNumberOrNull((data.system_metrics as Record<string, unknown>).cpu_utilization_percent) ??
              undefined,
            memoryTotalMb:
              toFiniteNumberOrNull((data.system_metrics as Record<string, unknown>).memory_total_mb) ?? undefined,
            memoryUsedMb:
              toFiniteNumberOrNull((data.system_metrics as Record<string, unknown>).memory_used_mb) ?? undefined,
            memoryUtilizationPercent:
              toFiniteNumberOrNull((data.system_metrics as Record<string, unknown>).memory_utilization_percent) ??
              undefined,
          }
        : undefined,
    llmUsage,
    provider: data.provider ? String(data.provider) : undefined,
    model: data.model ? String(data.model) : undefined,
    terminationReason: data.termination_reason ? String(data.termination_reason) : undefined,
    error: errorText,
  };
}

/**
 * Dispatches an authorized dynamic Web VAPT run directly to the local Python Strix
 * FastAPI backend (strix/interface/api.py) using automatic internal IPC authentication.
 */
export async function launchStrixGatewayRun(
  input: StrixGatewayLaunchInput
): Promise<StrixGatewayLaunchResult> {
  if (input.provider && !isProviderCompatibleWithStrixGateway(input.provider.provider)) {
    return {
      ok: false,
      httpStatus: 400,
      error:
        "Google Antigravity cannot be dispatched to the Python Strix LiteLLM gateway and will NOT be silently substituted with OpenRouter. Select a compatible Model Inference provider (OpenRouter, OpenAI, Anthropic, Google Gemini API, Local Ollama, or Cloud Hosted) for Strix Web VAPT runs.",
    };
  }

  const baseUrl = getStrixGatewayBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);

  try {
    const payload = buildStrixRunRequestPayload(input);
    const headers = buildStrixGatewayHeaders(
      buildProviderKeyHeaders(input.provider, input.providerApiKey)
    );
    const resp = await fetch(`${baseUrl}/runs`, {
      method: "POST",
      headers,
      signal: controller.signal,
      body: JSON.stringify(payload),
    });
    clearTimeout(timer);
    const data = (await resp.json().catch(() => ({}))) as {
      run_id?: string;
      id?: string;
      execution_mode?: string;
      detail?: string | Array<{ msg?: string; loc?: unknown[] }>;
      error?: string;
    };
    if (!resp.ok) {
      const detailMsg = Array.isArray(data.detail)
        ? data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ")
        : data.detail;
      return {
        ok: false,
        httpStatus: resp.status,
        error: detailMsg || data.error || `Strix Gateway rejected launch (HTTP ${resp.status}).`,
      };
    }
    const externalRunId = data.run_id || data.id;
    if (!externalRunId) {
      return { ok: false, error: "Strix Gateway did not return a run identifier." };
    }
    return { ok: true, externalRunId, executionMode: data.execution_mode };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      error: `Could not reach Python Strix Gateway at ${baseUrl}: ${err instanceof Error ? err.message : "connection failed"}`,
    };
  }
}

export async function pollStrixGatewayRun(
  externalRunId: string,
  fallbackTarget = "/"
): Promise<StrixGatewayStatusSnapshot> {
  const baseUrl = getStrixGatewayBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const resp = await fetch(`${baseUrl}/runs/${encodeURIComponent(externalRunId)}`, {
      method: "GET",
      headers: buildStrixGatewayHeaders(),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) {
      return {
        ok: false,
        status: "failed",
        rawStatus: `http_${resp.status}`,
        isTerminal: true,
        resumable: false,
        stage: "Gateway Polling Error",
        progressPercent: 0,
        progressMeasured: false,
        turnsConsumed: 0,
        gap1Identified: 0,
        gap1Investigated: 0,
        gap1Candidates: [],
        gap2Pivots: 0,
        gap2AttemptedProbes: 0,
        gap2Trace: [],
        events: [],
        findingsCount: 0,
        normalizedFindings: [],
        llmUsage: {
          measured: false,
          requests: 0,
          promptTokens: 0,
          completionTokens: 0,
          totalTokens: 0,
          estimatedCostUsd: 0,
        },
        error: `Strix Gateway returned HTTP ${resp.status}`,
      };
    }
    const data = (await resp.json()) as Record<string, unknown>;
    return normalizeStrixRunSnapshot(data, fallbackTarget);
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      status: "failed",
      rawStatus: "unreachable",
      isTerminal: false,
      resumable: false,
      stage: "Gateway Unreachable",
      progressPercent: 0,
      progressMeasured: false,
      turnsConsumed: 0,
      gap1Identified: 0,
      gap1Investigated: 0,
      gap1Candidates: [],
      gap2Pivots: 0,
      gap2AttemptedProbes: 0,
      gap2Trace: [],
      events: [],
      findingsCount: 0,
      normalizedFindings: [],
      llmUsage: {
        measured: false,
        requests: 0,
        promptTokens: 0,
        completionTokens: 0,
        totalTokens: 0,
        estimatedCostUsd: 0,
      },
      error: err instanceof Error ? err.message : "Strix Gateway polling error",
    };
  }
}

export async function stopStrixGatewayRun(
  externalRunId: string
): Promise<{ ok: boolean; error?: string }> {
  const baseUrl = getStrixGatewayBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const resp = await fetch(`${baseUrl}/runs/${encodeURIComponent(externalRunId)}/stop`, {
      method: "POST",
      headers: buildStrixGatewayHeaders(),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) {
      const errBody = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
      return {
        ok: false,
        error: errBody.detail || errBody.error || `Strix Gateway stop returned HTTP ${resp.status}`,
      };
    }
    return { ok: true };
  } catch (err) {
    clearTimeout(timer);
    return { ok: false, error: err instanceof Error ? err.message : "Failed to stop Strix run" };
  }
}

/**
 * Synchronizes active AI provider settings from the Unified Operations Console
 * to the local Python Strix Gateway (`POST /settings/llm`) whenever reachable,
 * ensuring consistent model/provider usage across both backends.
 */
export async function syncProviderToStrixGateway(
  provider: AiProviderConfig,
  apiKey?: string,
  reasoningEffort: "low" | "medium" | "high" = "low"
): Promise<{ synced: boolean; detail: string; skippedReason?: string }> {
  if (!isProviderCompatibleWithStrixGateway(provider.provider)) {
    return {
      synced: false,
      skippedReason: "google_antigravity_agent_runtime_not_strix_litellm",
      detail:
        "Google Antigravity is an Agent Runtime (Google Auth / Hydrogen) used by the AI-VAPT Assistant, AI Security Evaluator, and remediation roles. It is NOT silently synced or substituted as OpenRouter on the Python Strix LiteLLM gateway.",
    };
  }
  const baseUrl = getStrixGatewayBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  try {
    const resp = await fetch(`${baseUrl}/settings/llm`, {
      method: "POST",
      headers: buildStrixGatewayHeaders(),
      signal: controller.signal,
      body: JSON.stringify({
        provider: mapProviderKindForStrix(provider.provider),
        model: provider.model,
        api_base: provider.baseUrl,
        api_key: apiKey || "",
        reasoning_effort: reasoningEffort,
      }),
    });
    clearTimeout(timer);
    if (!resp.ok) {
      const reason = `Gateway returned HTTP ${resp.status}`;
      return { synced: false, detail: `Strix Gateway sync failed (${reason}).`, skippedReason: reason };
    }
    return {
      synced: true,
      detail: `Synchronized ${provider.name} (${provider.model}, reasoning: ${reasoningEffort}) to local Strix Gateway.`,
    };
  } catch {
    clearTimeout(timer);
    return {
      synced: false,
      detail: "Local Python Strix Gateway offline; provider saved to console state and will be supplied on next run.",
      skippedReason: "Python Strix Gateway offline",
    };
  }
}

/**
 * Synchronizes a Node EngagementRecord into the Python Strix Gateway's scope store
 * (`POST /engagements`) so authorized hosts, exclusions, and approval/revocation states stay consistent.
 */
export async function syncEngagementToStrixGateway(
  engagement: EngagementRecord
): Promise<{ synced: boolean; detail: string }> {
  const baseUrl = getStrixGatewayBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const authorizedHosts = engagement.inScopeAssets
      .map((a) => a.trim())
      .filter((a) => a && !a.startsWith("lab://"));
    const excludedHosts = engagement.outOfScopeExclusions
      .map((e) => e.trim())
      .filter(Boolean);
    const allowedPorts = Array.isArray(engagement.allowedPorts)
      ? engagement.allowedPorts
      : [80, 443, 3000, 3001, 5000, 8000, 8080, 8443, 8888, 9191];
    const resp = await fetch(`${baseUrl}/engagements`, {
      method: "POST",
      headers: buildStrixGatewayHeaders(),
      signal: controller.signal,
      body: JSON.stringify({
        id: engagement.id,
        name: engagement.name,
        authorized_hosts: authorizedHosts,
        excluded_hosts: excludedHosts,
        out_of_scope_exclusions: excludedHosts,
        allowed_ports: allowedPorts,
        valid_from: engagement.validFrom,
        valid_until: engagement.validUntil,
        max_requests_per_second: engagement.maxRequestsPerSecond,
        automation_policy: engagement.automationPolicy,
        engagement_mode: engagement.engagementMode || "artifact_only",
        permitted_domains: engagement.permittedDomains,
        test_restrictions: engagement.testRestrictions || [],
        require_human_disclosure_approval: engagement.requireHumanDisclosureApproval !== false,
        owner_approval: engagement.status === "approved",
        status: engagement.status,
        authorization_ref: engagement.authorizationRef,
      }),
    });
    clearTimeout(timer);
    if (!resp.ok) {
      const errBody = (await resp.json().catch(() => ({}))) as { detail?: string; error?: string };
      return {
        synced: false,
        detail:
          errBody.detail ||
          errBody.error ||
          `Python Strix Gateway engagement sync failed (HTTP ${resp.status}).`,
      };
    }
    return {
      synced: true,
      detail: `Synchronized engagement "${engagement.id}" (${engagement.status}, ${authorizedHosts.length} hosts, ${excludedHosts.length} exclusions, ${allowedPorts.length} ports) to Python Strix Gateway.`,
    };
  } catch {
    clearTimeout(timer);
    return {
      synced: false,
      detail: "Python Strix Gateway offline; engagement saved in console state and will sync on next launch.",
    };
  }
}

export async function deleteEngagementFromStrixGateway(
  engagementId: string
): Promise<{ synced: boolean; detail: string }> {
  const baseUrl = getStrixGatewayBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const resp = await fetch(`${baseUrl}/engagements/${encodeURIComponent(engagementId)}`, {
      method: "DELETE",
      headers: buildStrixGatewayHeaders(),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok && resp.status !== 404) {
      return {
        synced: false,
        detail: `Python Strix Gateway engagement delete failed (HTTP ${resp.status}).`,
      };
    }
    return {
      synced: true,
      detail: `Deleted engagement "${engagementId}" from Python Strix Gateway.`,
    };
  } catch {
    clearTimeout(timer);
    return {
      synced: false,
      detail: "Python Strix Gateway offline; engagement deleted from local console state.",
    };
  }
}

export interface StrixResumePayloadOptions {
  provider?: AiProviderConfig;
  modelOverride?: string;
  providerApiKey?: string;
  maxTurns?: number;
  currentMaxTurns?: number;
  extraTurns?: number;
  additionalAuthorizedHosts?: string[];
}

/**
 * Builds an exact schema-valid ResumeRunRequest payload for strix/interface/schemas.py:
 * { provider, model, api_key, api_base, max_turns, additional_authorized_hosts }.
 */
export function buildStrixResumePayload(options?: StrixResumePayloadOptions): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (options?.provider) {
    body.provider = mapProviderKindForStrix(options.provider.provider);
    body.model = options.modelOverride?.trim() || options.provider.model;
    if (options.provider.baseUrl) body.api_base = options.provider.baseUrl;
  } else if (options?.modelOverride?.trim()) {
    body.model = options.modelOverride.trim();
  }
  if (options?.providerApiKey?.trim()) {
    body.api_key = options.providerApiKey.trim();
  }
  if (typeof options?.maxTurns === "number" && options.maxTurns > 0) {
    body.max_turns = Math.max(1, Math.min(1000, Math.round(options.maxTurns)));
  } else if (typeof options?.extraTurns === "number" && options.extraTurns > 0) {
    const baseTurns = Math.max(1, Math.round(options.currentMaxTurns ?? 50));
    body.max_turns = Math.min(1000, baseTurns + Math.round(options.extraTurns));
  }
  if (options?.additionalAuthorizedHosts && options.additionalAuthorizedHosts.length > 0) {
    body.additional_authorized_hosts = options.additionalAuthorizedHosts.filter(
      (h) => h && !h.includes("*") && !h.startsWith("lab://")
    );
  }
  return body;
}

/**
 * Invokes the Python Strix Gateway's native resume control (`POST /runs/{run_id}/resume`)
 * for paused, interrupted, partial, or aborted dynamic assessment runs.
 */
export async function resumeStrixGatewayRun(
  externalRunId: string,
  options?: StrixResumePayloadOptions
): Promise<{ ok: boolean; status?: string; error?: string }> {
  const baseUrl = getStrixGatewayBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const body = buildStrixResumePayload(options);
    const resp = await fetch(`${baseUrl}/runs/${encodeURIComponent(externalRunId)}/resume`, {
      method: "POST",
      headers: buildStrixGatewayHeaders(
        buildProviderKeyHeaders(options?.provider, options?.providerApiKey)
      ),
      signal: controller.signal,
      body: JSON.stringify(body),
    });
    clearTimeout(timer);
    const data = (await resp.json().catch(() => ({}))) as { detail?: string; status?: string; error?: string };
    if (!resp.ok) {
      return {
        ok: false,
        error: data.detail || data.error || `Strix Gateway resume rejected (HTTP ${resp.status}).`,
      };
    }
    return { ok: true, status: data.status || "running" };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Failed to reach Python Strix Gateway to resume run.",
    };
  }
}

