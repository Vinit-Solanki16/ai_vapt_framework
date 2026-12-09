import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EventEmitter } from "node:events";
import type {
  AgentRoleConfig,
  AgentRoleId,
  AiProviderConfig,
  AssessmentRun,
  ConfidentialityConfig,
  DisclosureSubmission,
  EngagementRecord,
  LiveTelemetryEvent,
  ResourceUsageSnapshot,
  RunLiveTelemetry,
} from "./types.ts";
import {
  clearProviderCredential,
  getProviderCredentialWithSource,
  setProviderCredential,
} from "./engines/credentialVault.ts";
import { inspectDeepRuntimeReadiness } from "./engines/readiness.ts";
import { DEFAULT_ALLOWED_PORTS, hydrateEngagementLifecycle } from "./engines/bugBountyLifecycle.ts";

const STATE_DIR = path.resolve(process.cwd(), ".ai_vapt_state");
const STATE_FILE = path.join(STATE_DIR, "platform_state.json");
const MAX_STORED_RUNS = 50;

export const MAX_CONCURRENT_RUNS = Math.max(
  1,
  Math.min(6, Number(process.env.AI_VAPT_MAX_CONCURRENT_RUNS || 2))
);

export interface PlatformState {
  schemaVersion: 25;
  engagements: EngagementRecord[];
  runs: AssessmentRun[];
  disclosures: DisclosureSubmission[];
  aiProviders: AiProviderConfig[];
  agentRoles: AgentRoleConfig[];
  confidentiality: ConfidentialityConfig;
}

// Active job registry for cancellation & concurrency enforcement
interface ActiveJobHandle {
  runId: string;
  controller: AbortController;
  externalStrixRunId?: string;
  startedAt: number;
}

const activeJobs = new Map<string, ActiveJobHandle>();
const runEventBus = new EventEmitter();
runEventBus.setMaxListeners(100);

export function getActiveRunCount(): number {
  return activeJobs.size;
}

export function registerActiveJob(runId: string, controller: AbortController): void {
  activeJobs.set(runId, { runId, controller, startedAt: Date.now() });
}

export function attachExternalStrixRunId(runId: string, externalRunId: string): void {
  const h = activeJobs.get(runId);
  if (h) h.externalStrixRunId = externalRunId;
}

export function unregisterActiveJob(runId: string): void {
  activeJobs.delete(runId);
}

export function getActiveJob(runId: string): ActiveJobHandle | undefined {
  return activeJobs.get(runId);
}

export function publishRunStreamEvent(
  runId: string,
  payload: { event: LiveTelemetryEvent; runStatus: AssessmentRun["status"]; telemetry: RunLiveTelemetry }
): void {
  runEventBus.emit(`run:${runId}`, payload);
}

export function subscribeRunStream(
  runId: string,
  listener: (payload: {
    event: LiveTelemetryEvent;
    runStatus: AssessmentRun["status"];
    telemetry: RunLiveTelemetry;
  }) => void
): () => void {
  const channel = `run:${runId}`;
  runEventBus.on(channel, listener);
  return () => {
    runEventBus.off(channel, listener);
  };
}

export function captureResourceUsage(): ResourceUsageSnapshot {
  const mem = process.memoryUsage();
  const load = os.loadavg();
  return {
    capturedAt: new Date().toISOString(),
    rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
    heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
    hostFreeMemGb: Number((os.freemem() / 1024 ** 3).toFixed(2)),
    hostTotalMemGb: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
    cpuLoad1m: Number((load[0] ?? 0).toFixed(2)),
  };
}

export function setRuntimeProviderApiKey(
  providerId: string,
  apiKey: string,
  persistEncrypted = false
): { source: "none" | "memory" | "encrypted_vault"; warning?: string } {
  return setProviderCredential(providerId, apiKey, { persistEncrypted });
}

export function getRuntimeProviderApiKey(providerId: string): string | undefined {
  return getProviderCredentialWithSource(providerId).apiKey;
}

export function clearRuntimeProviderApiKey(providerId: string): void {
  clearProviderCredential(providerId);
}

function createEmptyTelemetry(aiProviderLabel = "Deterministic Local Engine"): RunLiveTelemetry {
  return {
    currentStage: "Completed",
    progressPercent: 100,
    activeWorkerCount: 0,
    workers: [],
    toolSummaries: [],
    gap1Candidates: [],
    gap1AlgorithmUsed: "none",
    gap2ExecutedPivots: 0,
    gap2AttemptedProbes: 0,
    events: [],
    errors: [],
    resourceUsage: captureResourceUsage(),
    aiUsage: {
      providerLabel: aiProviderLabel,
      requests: 0,
      promptTokens: 0,
      completionTokens: 0,
      estimatedCostUsd: 0,
      budgetBlocked: false,
      confidentialityRedactions: 0,
    },
  };
}

export function buildDefaultAgentRoles(): AgentRoleConfig[] {
  const inheritedPolicies = {
    enforcesEngagementScope: true as const,
    enforcesConfidentialityRedaction: true as const,
    enforcesBudgetCap: true as const,
    requiresHumanDisclosureApproval: true as const,
  };
  return [
    {
      id: "coordinator",
      name: "Assessment Coordinator",
      description: "Configures provider/model routing, turn caps, reasoning effort, and coordinator directive forwarded to Python Strix Gateway.",
      enabled: true,
      executionBinding: "strix_gateway_dispatch",
      executesIndependentWorker: false,
      executionSummary: "Dispatches model, reasoning effort, max_turns, and coordinator instruction to Python Strix Gateway (does not spawn a separate worker process).",
      providerId: "inherit_active",
      reasoningEffort: "medium",
      maxTurns: 100,
      maxTokensPerCall: 800,
      systemDirective:
        "Coordinate authorized assessment stages strictly within documented engagement scope. Never bypass exclusions, rate caps, or human approval gates.",
      inheritedPolicies,
    },
    {
      id: "defensive_reviewer",
      name: "Defensive Security Reviewer",
      description: "Supplies the defensive review system directive merged into Python Strix assessment instructions.",
      enabled: true,
      executionBinding: "strix_review_directive",
      executesIndependentWorker: false,
      executionSummary: "Appends defensive review instructions to Python Strix runs when enabled (shared within the Strix engine session, not an independent worker).",
      providerId: "inherit_active",
      reasoningEffort: "medium",
      maxTurns: 80,
      maxTokensPerCall: 700,
      systemDirective:
        "Identify real security weaknesses strictly from provided artifacts and observed responses. Do not invent unverified findings.",
      inheritedPolicies,
    },
    {
      id: "evidence_verifier",
      name: "Evidence & Proof Verifier",
      description: "Controls Stage 3 evidence integrity verification (local SHA-256 envelope + preserved original engine hash checks).",
      enabled: true,
      executionBinding: "evidence_verification_stage",
      executesIndependentWorker: false,
      executionSummary: "Executes deterministic SHA-256 and original-hash integrity verification during Stage 3 finalization (not an independent LLM worker).",
      providerId: "inherit_active",
      reasoningEffort: "high",
      maxTurns: 40,
      maxTokensPerCall: 600,
      systemDirective:
        "Verify whether each finding carries complete reproducible proof and accurate severity classification. Mark weak signals as potential or inconclusive.",
      inheritedPolicies,
    },
    {
      id: "remediation_architect",
      name: "Remediation Architect",
      description: "Routes optional AI-assisted remediation triage calls (with confidentiality redaction and budget enforcement).",
      enabled: true,
      executionBinding: "ai_remediation_triage",
      executesIndependentWorker: false,
      executionSummary: "Invokes configured AI provider during optional static AI triage stage using role model, token cap, and directive.",
      providerId: "inherit_active",
      reasoningEffort: "medium",
      maxTurns: 30,
      maxTokensPerCall: 550,
      systemDirective:
        "Provide concrete, safe defensive remediation steps tailored to the affected language, framework, or infrastructure manifest.",
      inheritedPolicies,
    },
    {
      id: "reporting_disclosure",
      name: "Reporting & Disclosure Analyst",
      description: "Applies reporting framing and responsible disclosure policy checks when assembling human-review-gated disclosure drafts.",
      enabled: true,
      executionBinding: "report_disclosure_stage",
      executesIndependentWorker: false,
      executionSummary: "Shapes deterministic report/disclosure draft framing and enforces human-approval metadata (does not spawn an autonomous external submission worker).",
      providerId: "inherit_active",
      reasoningEffort: "low",
      maxTurns: 20,
      maxTokensPerCall: 600,
      systemDirective:
        "Summarize verified evidence clearly and flag any untested scope or runtime limitations honestly. Never automate external disclosure.",
      inheritedPolicies,
    },
  ];
}

function buildDefaultState(): PlatformState {
  const now = new Date().toISOString();
  const nextYear = new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString();

  const defaultEngagements: EngagementRecord[] = ([
    {
      id: "default-local",
      name: "Local Laboratory & Sandbox Scope",
      platform: "Internal Authorized",
      organization: "Local Development Environment",
      authorizationRef: "AUTH-LOCAL-LAB-001",
      authorizedBy: "Workspace Operator",
      validFrom: now,
      validUntil: nextYear,
      status: "approved",
      inScopeAssets: ["localhost", "127.0.0.1", "host.docker.internal", "lab://*"],
      outOfScopeExclusions: [
        "169.254.169.254",
        "metadata.google.internal",
        "*.gov",
        "*.mil",
      ],
      allowedPorts: [...DEFAULT_ALLOWED_PORTS],
      permittedDomains: [
        "web_vapt",
        "api_security",
        "bug_bounty",
        "source_code",
        "desktop_software",
        "mobile_app",
        "binary_firmware",
        "container_supply_chain",
        "cloud_iac",
        "devsecops",
      ],
      automationPolicy: "permitted_within_scope",
      maxRequestsPerSecond: 10,
      policyNotes:
        "Authorized local laboratory engagement for OWASP Juice Shop, static artifact evaluation, and automated testing.",
      requireHumanDisclosureApproval: true,
      engagementMode: "controlled_local_lab",
      scopeHistory: [
        {
          id: "audit-init-local",
          timestamp: now,
          actor: "System Default",
          action: "created",
          summary: "Initialized default local laboratory engagement scope.",
          changedFields: ["created"],
        },
      ],
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "bb-acme-staging-vdp",
      name: "Sample Bug Bounty Policy Template (Staging Only)",
      platform: "HackerOne",
      organization: "Example Program Template (Non-Production)",
      authorizationRef: "TEMPLATE-VDP-2026",
      authorizedBy: "Program Policy Template",
      validFrom: now,
      validUntil: nextYear,
      status: "approved",
      inScopeAssets: [
        "staging.example-lab.local",
        "api.staging.example-lab.local",
        "*.sandbox.example-lab.local",
      ],
      outOfScopeExclusions: [
        "prod.example-lab.local",
        "payments-live.example-lab.local",
        "status.example-lab.local",
      ],
      allowedPorts: [80, 443, 8080, 8443],
      permittedDomains: ["api_security", "bug_bounty", "source_code", "mobile_app"],
      automationPolicy: "rate_limited_only",
      maxRequestsPerSecond: 2,
      policyNotes:
        "Rate limit strictly capped at 2 req/s. Exclusions override all automation. Mandatory human review required before external disclosure.",
      requireHumanDisclosureApproval: true,
      engagementMode: "artifact_only",
      scopeHistory: [
        {
          id: "audit-init-template",
          timestamp: now,
          actor: "System Default",
          action: "created",
          summary: "Initialized sample staging bug bounty policy template.",
          changedFields: ["created"],
        },
      ],
      createdAt: now,
      updatedAt: now,
    },
  ] satisfies EngagementRecord[]).map((e) => hydrateEngagementLifecycle(e));

  const defaultProviders: AiProviderConfig[] = [
    {
      id: "provider-openrouter",
      name: "OpenRouter Hub",
      provider: "openrouter",
      baseUrl: "https://openrouter.ai/api/v1",
      model: "meta-llama/llama-3.3-70b-instruct:free",
      contextWindow: 131072,
      hasApiKey: Boolean(getProviderCredentialWithSource("provider-openrouter").apiKey),
      credentialSource: getProviderCredentialWithSource("provider-openrouter").source,
      isActive: true,
      tier: "free",
      monthlyBudgetUsd: 25,
      estimatedSpendUsd: 0,
      totalRequests: 0,
      totalPromptTokens: 0,
      totalCompletionTokens: 0,
      lastStatus: getProviderCredentialWithSource("provider-openrouter").apiKey ? "reachable" : "unconfigured",
      lastInferenceStatus: "untested",
    },
    {
      id: "provider-openai",
      name: "OpenAI API",
      provider: "openai",
      baseUrl: "https://api.openai.com/v1",
      model: "gpt-4o-mini",
      contextWindow: 128000,
      hasApiKey: Boolean(getProviderCredentialWithSource("provider-openai").apiKey),
      credentialSource: getProviderCredentialWithSource("provider-openai").source,
      isActive: false,
      tier: "paid",
      monthlyBudgetUsd: 50,
      estimatedSpendUsd: 0,
      totalRequests: 0,
      totalPromptTokens: 0,
      totalCompletionTokens: 0,
      lastStatus: getProviderCredentialWithSource("provider-openai").apiKey ? "reachable" : "unconfigured",
      lastInferenceStatus: "untested",
    },
    {
      id: "provider-anthropic",
      name: "Anthropic Claude",
      provider: "anthropic",
      baseUrl: "https://api.anthropic.com/v1",
      model: "claude-3-5-sonnet-latest",
      contextWindow: 200000,
      hasApiKey: Boolean(getProviderCredentialWithSource("provider-anthropic").apiKey),
      credentialSource: getProviderCredentialWithSource("provider-anthropic").source,
      isActive: false,
      tier: "paid",
      monthlyBudgetUsd: 50,
      estimatedSpendUsd: 0,
      totalRequests: 0,
      totalPromptTokens: 0,
      totalCompletionTokens: 0,
      lastStatus: getProviderCredentialWithSource("provider-anthropic").apiKey ? "reachable" : "unconfigured",
      lastInferenceStatus: "untested",
    },
    {
      id: "provider-google",
      name: "Google Gemini",
      provider: "google",
      baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
      model: "gemini-2.5-flash",
      contextWindow: 1000000,
      hasApiKey: Boolean(getProviderCredentialWithSource("provider-google").apiKey),
      credentialSource: getProviderCredentialWithSource("provider-google").source,
      isActive: false,
      tier: "free",
      monthlyBudgetUsd: 25,
      estimatedSpendUsd: 0,
      totalRequests: 0,
      totalPromptTokens: 0,
      totalCompletionTokens: 0,
      lastStatus: getProviderCredentialWithSource("provider-google").apiKey ? "reachable" : "unconfigured",
      lastInferenceStatus: "untested",
    },
    {
      id: "provider-ollama",
      name: "Local Ollama (Offline)",
      provider: "ollama",
      baseUrl: process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434/v1",
      model: "qwen2.5-coder:14b",
      contextWindow: 32768,
      hasApiKey: true,
      credentialSource: "none",
      isActive: false,
      tier: "local",
      monthlyBudgetUsd: 0,
      estimatedSpendUsd: 0,
      totalRequests: 0,
      totalPromptTokens: 0,
      totalCompletionTokens: 0,
      lastStatus: "unconfigured",
      lastInferenceStatus: "untested",
    },
    {
      id: "provider-cloud-hosted",
      name: "Cloud Hosted (Custom OpenAI-Compatible)",
      provider: "cloud_hosted",
      baseUrl: process.env.LLM_API_BASE || "",
      model: "qwen3-coder-30b",
      contextWindow: 131072,
      hasApiKey: Boolean(getProviderCredentialWithSource("provider-cloud-hosted").apiKey),
      credentialSource: getProviderCredentialWithSource("provider-cloud-hosted").source,
      isActive: false,
      tier: "custom",
      monthlyBudgetUsd: 0,
      estimatedSpendUsd: 0,
      totalRequests: 0,
      totalPromptTokens: 0,
      totalCompletionTokens: 0,
      lastStatus: process.env.LLM_API_BASE ? "reachable" : "unconfigured",
      lastInferenceStatus: "untested",
    },
  ];

  // Clean workspace: NEVER prepopulate demonstration findings into genuine assessment history.
  return {
    schemaVersion: 25,
    engagements: defaultEngagements,
    runs: [],
    disclosures: [],
    aiProviders: defaultProviders,
    agentRoles: buildDefaultAgentRoles(),
    confidentiality: {
      redactSecretsBeforeExternalAi: true,
      redactEmailsAndPii: true,
      redactInternalIps: true,
      blockSourceUploadToPaidCloud: false,
      localOnlyForSensitiveArtifacts: false,
    },
  };
}

let cachedState: PlatformState | null = null;

function hydrateLegacyRun(raw: Partial<AssessmentRun>): AssessmentRun {
  const isLab =
    typeof raw.isLabFixture === "boolean"
      ? raw.isLabFixture
      : Boolean(raw.targetSummary?.startsWith("lab://") || raw.id === "run-baseline-lab-01");

  return {
    id: raw.id || "run-unknown",
    projectName: raw.projectName || "Assessment Run",
    domain: raw.domain || "source_code",
    executionKind: raw.executionKind || (isLab ? "lab_fixture_evaluation" : "static_analysis"),
    isLabFixture: isLab,
    dynamicVerificationStatus:
      raw.dynamicVerificationStatus || (raw.domain === "web_vapt" ? "static_review_only" : "not_applicable"),
    engagementId: raw.engagementId || "default-local",
    targetSummary: raw.targetSummary || "",
    status: raw.status || "completed",
    createdAt: raw.createdAt || new Date().toISOString(),
    completedAt: raw.completedAt,
    durationMs: raw.durationMs ?? 0,
    filesAnalyzed: raw.filesAnalyzed ?? 0,
    bytesAnalyzed: raw.bytesAnalyzed ?? 0,
    gap2PivotThreshold: raw.gap2PivotThreshold ?? 2,
    gap2Trace: Array.isArray(raw.gap2Trace) ? raw.gap2Trace : [],
    findings: Array.isArray(raw.findings) ? raw.findings : [],
    sbomComponents: Array.isArray(raw.sbomComponents) ? raw.sbomComponents : [],
    binarySummaries: Array.isArray(raw.binarySummaries) ? raw.binarySummaries : [],
    untestedCategories: Array.isArray(raw.untestedCategories) ? raw.untestedCategories : [],
    limitations: Array.isArray(raw.limitations) ? raw.limitations : [],
    summaryCounts: raw.summaryCounts || { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    aiProviderUsed: raw.aiProviderUsed,
    confidentialityRedactions: raw.confidentialityRedactions ?? 0,
    telemetry: raw.telemetry || createEmptyTelemetry(raw.aiProviderUsed),
  };
}

export function loadState(): PlatformState {
  if (cachedState) return cachedState;
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, "utf8");
      const parsed = JSON.parse(raw) as Partial<PlatformState>;
      if (parsed && Array.isArray(parsed.engagements) && Array.isArray(parsed.runs)) {
        const migratedProviders = (parsed.aiProviders || buildDefaultState().aiProviders).map((p) => {
          const cred = getProviderCredentialWithSource(p.id);
          return {
            ...p,
            hasApiKey: p.provider === "ollama" ? true : Boolean(cred.apiKey),
            credentialSource: p.provider === "ollama" ? ("none" as const) : cred.source,
            totalRequests: p.totalRequests ?? 0,
            totalPromptTokens: p.totalPromptTokens ?? 0,
            totalCompletionTokens: p.totalCompletionTokens ?? 0,
            lastInferenceStatus: p.lastInferenceStatus ?? "untested",
          };
        });

        // Remove legacy auto-seeded v2.0 baseline run during migration
        const runs = parsed.runs
          .filter((r) => !(Number(parsed.schemaVersion || 0) < 21 && r.id === "run-baseline-lab-01"))
          .map((r) => hydrateLegacyRun(r));

        const defaultRoles = buildDefaultAgentRoles();
        const savedRolesMap = new Map(
          (Array.isArray(parsed.agentRoles) ? parsed.agentRoles : []).map((r) => [r.id, r])
        );
        const mergedRoles: AgentRoleConfig[] = defaultRoles.map((def) => {
          const saved = savedRolesMap.get(def.id);
          if (!saved) return def;
          return {
            ...def,
            enabled: typeof saved.enabled === "boolean" ? saved.enabled : def.enabled,
            executionBinding: def.executionBinding,
            executesIndependentWorker: def.executesIndependentWorker,
            executionSummary: def.executionSummary,
            providerId: saved.providerId || def.providerId,
            modelOverride: saved.modelOverride?.trim() || undefined,
            reasoningEffort:
              saved.reasoningEffort === "low" ||
              saved.reasoningEffort === "medium" ||
              saved.reasoningEffort === "high"
                ? saved.reasoningEffort
                : def.reasoningEffort,
            maxTurns: Math.max(5, Math.min(1000, Number(saved.maxTurns || def.maxTurns))),
            maxTokensPerCall: Math.max(128, Math.min(4096, Number(saved.maxTokensPerCall || def.maxTokensPerCall))),
            systemDirective:
              typeof saved.systemDirective === "string" && saved.systemDirective.trim()
                ? saved.systemDirective.trim().slice(0, 600)
                : def.systemDirective,
            inheritedPolicies: def.inheritedPolicies,
          };
        });

        cachedState = {
          schemaVersion: 25,
          engagements: parsed.engagements.map((e) =>
            hydrateEngagementLifecycle({
              ...e,
              allowedPorts:
                Array.isArray(e.allowedPorts) && e.allowedPorts.length > 0
                  ? e.allowedPorts
                  : [...DEFAULT_ALLOWED_PORTS],
              scopeHistory: Array.isArray(e.scopeHistory) ? e.scopeHistory : [],
            })
          ),
          runs: runs.slice(0, MAX_STORED_RUNS),
          disclosures: Array.isArray(parsed.disclosures) ? parsed.disclosures : [],
          aiProviders: migratedProviders,
          agentRoles: mergedRoles,
          confidentiality: {
            redactSecretsBeforeExternalAi: true,
            redactEmailsAndPii: true,
            redactInternalIps: true,
            blockSourceUploadToPaidCloud: false,
            localOnlyForSensitiveArtifacts: false,
            ...(parsed.confidentiality || {}),
          },
        };
        if (parsed.schemaVersion !== 25) {
          saveState(cachedState);
        }
        return cachedState;
      }
    }
  } catch {
    // Fall back to fresh state
  }
  cachedState = buildDefaultState();
  saveState(cachedState);
  return cachedState;
}

const MAX_GAP2_TRACE_EVENTS = 400;
const MAX_TELEMETRY_EVENTS = 250;
let pendingAsyncSaveTimer: ReturnType<typeof setTimeout> | null = null;
let asyncWriteInFlight = false;

function normalizeAndBoundState(state: PlatformState): void {
  if (state.runs.length > MAX_STORED_RUNS) {
    state.runs = state.runs.slice(0, MAX_STORED_RUNS);
  }
  for (const r of state.runs) {
    if (Array.isArray(r.gap2Trace) && r.gap2Trace.length > MAX_GAP2_TRACE_EVENTS) {
      r.gap2Trace = r.gap2Trace.slice(-MAX_GAP2_TRACE_EVENTS);
    }
    if (r.telemetry && Array.isArray(r.telemetry.events) && r.telemetry.events.length > MAX_TELEMETRY_EVENTS) {
      r.telemetry.events = r.telemetry.events.slice(-MAX_TELEMETRY_EVENTS);
    }
  }
}

export function saveState(state: PlatformState): void {
  if (pendingAsyncSaveTimer) {
    clearTimeout(pendingAsyncSaveTimer);
    pendingAsyncSaveTimer = null;
  }
  normalizeAndBoundState(state);
  cachedState = state;
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    const tmp = `${STATE_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, STATE_FILE);
  } catch {
    // Keep operating in-memory if filesystem is read-only
  }
}

/**
 * Coalesced non-blocking state flush for high-frequency live polling ticks so
 * rapid SSE/gateway updates never block the Node.js event loop.
 */
export function scheduleSaveState(state: PlatformState, delayMs = 750): void {
  normalizeAndBoundState(state);
  cachedState = state;
  if (pendingAsyncSaveTimer) return;
  pendingAsyncSaveTimer = setTimeout(() => {
    pendingAsyncSaveTimer = null;
    if (asyncWriteInFlight || !cachedState) return;
    asyncWriteInFlight = true;
    const snapshot = JSON.stringify(cachedState, null, 2);
    const tmp = `${STATE_FILE}.${process.pid}.async.tmp`;
    fs.promises
      .mkdir(STATE_DIR, { recursive: true })
      .then(() => fs.promises.writeFile(tmp, snapshot, { encoding: "utf8", mode: 0o600 }))
      .then(() => fs.promises.rename(tmp, STATE_FILE))
      .catch(() => {
        // Keep operating in-memory if filesystem is read-only
      })
      .finally(() => {
        asyncWriteInFlight = false;
      });
  }, delayMs);
}

export function resetStateCacheForTests(): void {
  if (pendingAsyncSaveTimer) {
    clearTimeout(pendingAsyncSaveTimer);
    pendingAsyncSaveTimer = null;
  }
  cachedState = null;
}

export function resolveRoleAiConfig(
  state: PlatformState,
  roleId: AgentRoleId
): {
  role: AgentRoleConfig;
  provider?: AiProviderConfig;
  effectiveModel?: string;
} {
  const role =
    state.agentRoles.find((r) => r.id === roleId) ||
    buildDefaultAgentRoles().find((r) => r.id === roleId)!;

  const baseProvider =
    role.providerId !== "inherit_active"
      ? state.aiProviders.find((p) => p.id === role.providerId) ||
        state.aiProviders.find((p) => p.isActive)
      : state.aiProviders.find((p) => p.isActive);

  if (!baseProvider) {
    return { role };
  }

  const effectiveModel = role.modelOverride?.trim() || baseProvider.model;
  return {
    role,
    provider: { ...baseProvider, model: effectiveModel },
    effectiveModel,
  };
}

export async function getSystemReadinessAndMatrix(forceRefresh = false) {
  return inspectDeepRuntimeReadiness({
    activeRunsCount: getActiveRunCount(),
    maxConcurrentRuns: MAX_CONCURRENT_RUNS,
    forceRefresh,
  });
}
