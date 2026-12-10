import crypto from "node:crypto";
import type {
  ArtifactInputFile,
  AssessmentDomain,
  AssessmentRun,
  BinaryHardeningSummary,
  DynamicVerificationStatus,
  ExecutionKind,
  LiveTelemetryEvent,
  SbomComponent,
  ToolExecutionSummary,
  UnifiedFinding,
  WorkerActivityRecord,
} from "./types.ts";
import {
  buildGap1CandidateRecords,
  buildUnifiedFinding,
  Gap2DecisionEngine,
  summarizeSeverityCounts,
  verifyEvidenceIntegrity,
} from "./engines/evidenceAndGap.ts";
import { redactForExternalAi, validateTargetAgainstEngagement } from "./engines/confidentiality.ts";
import { analyzeSourceCodeArtifacts } from "./engines/sourceAnalyzer.ts";
import { analyzeBinaryAndFirmwareArtifacts } from "./engines/binaryAnalyzer.ts";
import { analyzeMobileArtifacts } from "./engines/mobileAnalyzer.ts";
import {
  analyzeCloudIacArtifacts,
  analyzeContainerArtifacts,
} from "./engines/containerAndCloudAnalyzer.ts";
import {
  analyzeApiSpecifications,
  analyzeDevSecOpsArtifacts,
} from "./engines/apiAndDevSecOpsAnalyzer.ts";
import { analyzeAiSecurityArtifacts } from "./engines/aiSecurityAnalyzer.ts";
import { correlateAndDeduplicateFindings } from "./engines/correlationEngine.ts";
import { runIntegratedExternalSecurityTools } from "./engines/externalToolRunner.ts";
import { enrichSbomWithOsvBatch } from "./engines/advisoryDatabase.ts";
import { getLabFixtureForDomain } from "./engines/labFixtures.ts";
import {
  checkProviderPolicyAndBudget,
  estimateTokenCostUsd,
  invokeProviderChat,
} from "./engines/aiProviderClient.ts";
import { inspectDeepRuntimeReadiness } from "./engines/readiness.ts";
import {
  launchStrixGatewayRun,
  pollStrixGatewayRun,
  resumeStrixGatewayRun,
  stopStrixGatewayRun,
  syncEngagementToStrixGateway,
  type StrixGatewayStatusSnapshot,
} from "./engines/strixBridge.ts";
import {
  attachExternalStrixRunId,
  captureResourceUsage,
  getActiveJob,
  getActiveRunCount,
  listActiveJobsForEngagement,
  loadState,
  MAX_CONCURRENT_RUNS,
  publishRunStreamEvent,
  registerActiveJob,
  resolveRoleAiConfig,
  saveState,
  scheduleSaveState,
  unregisterActiveJob,
  waitForActiveJobSettlement,
} from "./store.ts";
import { getProviderCredentialWithSource } from "./engines/credentialVault.ts";

export interface RunAssessmentInput {
  projectName: string;
  domain: AssessmentDomain;
  engagementId: string;
  targetSummary?: string;
  files?: ArtifactInputFile[];
  useLabFixture?: boolean;
  gap2PivotThreshold?: number;
  enableAiTriage?: boolean;
  webVaptMode?: "strix_dynamic" | "strix_lightweight" | "static_review_only";
  scanMode?: "quick" | "standard" | "deep";
}

function yieldTick(ms = 35): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function createRunRecorder(run: AssessmentRun) {
  let seq = run.telemetry.events.length;

  const emit = (
    type: LiveTelemetryEvent["type"],
    message: string,
    stage?: string,
    data?: Record<string, unknown>
  ) => {
    seq += 1;
    const ev: LiveTelemetryEvent = {
      seq,
      timestamp: new Date().toISOString(),
      type,
      stage: stage || run.telemetry.currentStage,
      message,
      data,
    };
    run.telemetry.events.push(ev);
    if (run.telemetry.events.length > 250) {
      run.telemetry.events = run.telemetry.events.slice(-250);
    }
    run.telemetry.resourceUsage = captureResourceUsage();
    run.durationMs = Math.max(1, Date.now() - Date.parse(run.createdAt));
    publishRunStreamEvent(run.id, {
      event: ev,
      runStatus: run.status,
      telemetry: run.telemetry,
    });
  };

  const upsertWorker = (worker: WorkerActivityRecord) => {
    const idx = run.telemetry.workers.findIndex((w) => w.workerId === worker.workerId);
    if (idx >= 0) {
      run.telemetry.workers[idx] = worker;
    } else {
      run.telemetry.workers.push(worker);
    }
    run.telemetry.activeWorkerCount = run.telemetry.workers.filter((w) => w.status === "running").length;
    emit("worker_activity", `${worker.name}: ${worker.currentTask} (${worker.status})`, undefined, {
      workerId: worker.workerId,
      status: worker.status,
    });
  };

  const recordTool = (summary: ToolExecutionSummary) => {
    const idx = run.telemetry.toolSummaries.findIndex((t) => t.invocationId === summary.invocationId);
    if (idx >= 0) {
      run.telemetry.toolSummaries[idx] = summary;
    } else {
      run.telemetry.toolSummaries.push(summary);
    }
    emit(
      summary.status === "running" ? "tool_started" : "tool_completed",
      `${summary.toolName} [${summary.invocationId}] ${summary.status} (${summary.itemsProcessed} item(s), ${summary.findingsProduced} finding(s))`,
      summary.stage,
      { invocationId: summary.invocationId, status: summary.status }
    );
  };

  return { emit, upsertWorker, recordTool };
}

function resolveAlgorithmSummary(findings: UnifiedFinding[]): AssessmentRun["telemetry"]["gap1AlgorithmUsed"] {
  const algos = new Set(findings.map((f) => f.gap1Algorithm).filter(Boolean));
  if (algos.size === 0) return "none";
  if (algos.size === 1) {
    return Array.from(algos)[0] as
      | "GAP-1-validated"
      | "GAP-1-v2-generalized"
      | "GAP-1-v2-ai-security";
  }
  return "mixed";
}

function deriveStaticVerificationStates(findings: UnifiedFinding[]): Record<string, number> {
  const counts: Record<string, number> = {
    discovered: 0,
    candidate: 0,
    under_investigation: 0,
    exploitation_attempted: 0,
    verified: 0,
    unconfirmed: 0,
    false_positive: 0,
    blocked: 0,
    inconclusive: 0,
  };
  for (const f of findings) {
    if (f.verificationStatus === "confirmed") counts.verified += 1;
    else if (f.verificationStatus === "potential") counts.candidate += 1;
    else if (f.verificationStatus === "unverified") counts.unconfirmed += 1;
    else if (f.verificationStatus === "false_positive") counts.false_positive += 1;
    else if (f.verificationStatus === "inconclusive") counts.inconclusive += 1;
    else counts.discovered += 1;
  }
  return counts;
}

/**
 * Applies an authoritative Python Strix Gateway status snapshot to a unified AssessmentRun,
 * preserving original engine evidence hashes/types, honest unmeasured nulls, resumable flags,
 * rich v1.7.1 research/recon telemetry, and accumulating measured Python LLM token/cost deltas.
 */
function applyStrixSnapshotToRun(params: {
  run: AssessmentRun;
  snap: StrixGatewayStatusSnapshot;
  baseGap2Trace: AssessmentRun["gap2Trace"];
  strixWorker?: WorkerActivityRecord;
  emit: ReturnType<typeof createRunRecorder>["emit"];
  upsertWorker: ReturnType<typeof createRunRecorder>["upsertWorker"];
  seenStrixEventKeys: Set<string>;
  lastAccountedLlmUsage: { requests: number; promptTokens: number; completionTokens: number; estimatedCostUsd: number };
}) {
  const { run, snap, baseGap2Trace, strixWorker, emit, upsertWorker, seenStrixEventKeys, lastAccountedLlmUsage } =
    params;

  run.telemetry.currentStage = snap.stage;
  if (typeof snap.progressPercent === "number") {
    run.telemetry.progressPercent = snap.progressPercent;
  }
  run.telemetry.progressMeasured = snap.progressMeasured;
  run.telemetry.strixRawStatus = snap.rawStatus;
  run.telemetry.resumable = snap.resumable;
  if (snap.terminationReason) {
    run.telemetry.terminationReason = snap.terminationReason;
  }
  if (snap.activeAgent) run.telemetry.activeAgent = snap.activeAgent;
  if (snap.activeTask) run.telemetry.activeTask = snap.activeTask;
  if (typeof snap.turnsConsumed === "number") run.telemetry.turnsConsumed = snap.turnsConsumed;
  if (typeof snap.maxTurns === "number") run.telemetry.maxTurns = snap.maxTurns;
  if (snap.verificationStates) run.telemetry.verificationStates = snap.verificationStates;
  if (snap.openPorts) run.telemetry.openPorts = snap.openPorts;
  if (snap.scanMatrix) run.telemetry.scanMatrix = snap.scanMatrix;
  if (snap.spiderStats) run.telemetry.spiderStats = snap.spiderStats;
  if (snap.liveComponents) run.telemetry.liveComponents = snap.liveComponents;
  if (snap.processExitCode !== undefined) run.telemetry.processExitCode = snap.processExitCode;
  if (snap.exitCodeInterpretation) run.telemetry.exitCodeInterpretation = snap.exitCodeInterpretation;
  if (snap.activeDurationSeconds !== undefined) run.telemetry.activeDurationSeconds = snap.activeDurationSeconds;
  if (snap.wallClockDurationSeconds !== undefined) run.telemetry.wallClockDurationSeconds = snap.wallClockDurationSeconds;
  if (snap.candidateCompletionPercent !== undefined) run.telemetry.candidateCompletionPercent = snap.candidateCompletionPercent;
  if (snap.categoryCoveragePercent !== undefined) run.telemetry.categoryCoveragePercent = snap.categoryCoveragePercent;
  if (snap.assessmentCompletenessPercent !== undefined) run.telemetry.assessmentCompletenessPercent = snap.assessmentCompletenessPercent;
  if (snap.executionEvidence) run.telemetry.executionEvidence = snap.executionEvidence;
  if (snap.agentHierarchy) run.telemetry.agentHierarchy = snap.agentHierarchy;
  if (snap.agentHierarchySource) run.telemetry.agentHierarchySource = snap.agentHierarchySource;
  if (snap.systemMetrics) run.telemetry.systemMetrics = snap.systemMetrics;

  // Authoritative Python LLM token/cost accounting & provider budget ledger delta update
  const state = loadState();
  const matchedProvider = run.telemetry.aiUsage.providerId
    ? state.aiProviders.find((p) => p.id === run.telemetry.aiUsage.providerId)
    : undefined;

  if (snap.llmUsage.measured) {
    const computedCost =
      snap.llmUsage.estimatedCostUsd > 0
        ? snap.llmUsage.estimatedCostUsd
        : matchedProvider
          ? estimateTokenCostUsd(
              matchedProvider.provider,
              matchedProvider.tier,
              snap.llmUsage.promptTokens,
              snap.llmUsage.completionTokens
            )
          : 0;

    run.telemetry.aiUsage.usageMeasured = true;
    run.telemetry.aiUsage.requests = snap.llmUsage.requests;
    run.telemetry.aiUsage.promptTokens = snap.llmUsage.promptTokens;
    run.telemetry.aiUsage.completionTokens = snap.llmUsage.completionTokens;
    run.telemetry.aiUsage.estimatedCostUsd = Number(computedCost.toFixed(6));

    const deltaReq = Math.max(0, snap.llmUsage.requests - lastAccountedLlmUsage.requests);
    const deltaPrompt = Math.max(0, snap.llmUsage.promptTokens - lastAccountedLlmUsage.promptTokens);
    const deltaComp = Math.max(0, snap.llmUsage.completionTokens - lastAccountedLlmUsage.completionTokens);
    const deltaCost = Math.max(0, computedCost - lastAccountedLlmUsage.estimatedCostUsd);

    if (matchedProvider && (deltaReq > 0 || deltaPrompt > 0 || deltaComp > 0 || deltaCost > 0)) {
      matchedProvider.totalRequests = (matchedProvider.totalRequests ?? 0) + deltaReq;
      matchedProvider.totalPromptTokens = (matchedProvider.totalPromptTokens ?? 0) + deltaPrompt;
      matchedProvider.totalCompletionTokens = (matchedProvider.totalCompletionTokens ?? 0) + deltaComp;
      matchedProvider.estimatedSpendUsd = Number(
        ((matchedProvider.estimatedSpendUsd ?? 0) + deltaCost).toFixed(6)
      );
      if (
        matchedProvider.monthlyBudgetUsd > 0 &&
        matchedProvider.estimatedSpendUsd >= matchedProvider.monthlyBudgetUsd
      ) {
        matchedProvider.lastStatus = "budget_exceeded";
        run.telemetry.aiUsage.budgetBlocked = true;
      }
    }

    lastAccountedLlmUsage.requests = Math.max(lastAccountedLlmUsage.requests, snap.llmUsage.requests);
    lastAccountedLlmUsage.promptTokens = Math.max(lastAccountedLlmUsage.promptTokens, snap.llmUsage.promptTokens);
    lastAccountedLlmUsage.completionTokens = Math.max(
      lastAccountedLlmUsage.completionTokens,
      snap.llmUsage.completionTokens
    );
    lastAccountedLlmUsage.estimatedCostUsd = Math.max(lastAccountedLlmUsage.estimatedCostUsd, computedCost);
  } else {
    run.telemetry.aiUsage.usageMeasured = false;
    if (snap.llmUsage.requests > 0) {
      run.telemetry.aiUsage.requests = snap.llmUsage.requests;
    }
  }

  run.telemetry.gap1Candidates = snap.gap1Candidates;
  run.telemetry.gap1AlgorithmUsed = "GAP-1-validated";
  run.telemetry.gap2ExecutedPivots = snap.gap2Pivots;
  run.telemetry.gap2AttemptedProbes = snap.gap2AttemptedProbes;

  if (snap.gap2Trace.length > 0) {
    run.gap2Trace = [...baseGap2Trace, ...snap.gap2Trace];
  }

  if (snap.normalizedFindings.length > 0) {
    run.findings = snap.normalizedFindings.map((nf) =>
      buildUnifiedFinding({
        runId: run.id,
        domain: "web_vapt",
        title: nf.title,
        description: nf.description,
        severity: nf.severity,
        cvssScore: nf.cvssScore,
        confidence: nf.confidence,
        verificationStatus: nf.verified
          ? "confirmed"
          : nf.verificationState.toLowerCase().includes("potential")
            ? "potential"
            : "unverified",
        origin: "strix_dynamic_agent",
        cweId: nf.cweId,
        owaspCategory: nf.owaspCategory,
        affectedComponent: nf.location,
        remediation: nf.remediationTechnical
          ? `${nf.remediationSummary}\n\nTechnical Guidance: ${nf.remediationTechnical}`
          : nf.remediationSummary,
        location: nf.location,
        excerpt: nf.evidenceSnippet,
        originalEvidenceHash: nf.evidenceHash,
        originalEvidenceHashType: nf.evidenceHashType,
        reproducibleRequest: nf.reproducibleRequest,
        parameter: nf.parameter,
        demonstratedImpact: nf.demonstratedImpact,
      })
    );
    run.summaryCounts = summarizeSeverityCounts(run.findings);
  }

  if (strixWorker && (snap.activeAgent || snap.activeTask)) {
    strixWorker.currentTask = snap.activeTask || `Agent ${snap.activeAgent} (${snap.stage})`;
    strixWorker.updatedAt = new Date().toISOString();
    upsertWorker(strixWorker);
  }

  for (const ev of snap.events) {
    const key = `${ev.timestamp || ""}|${ev.type}|${ev.message}`;
    if (!seenStrixEventKeys.has(key)) {
      seenStrixEventKeys.add(key);
      emit(ev.type, ev.message, ev.stage, ev.data);
    }
  }
}

async function runOptionalAiTriage(
  run: AssessmentRun,
  findings: UnifiedFinding[],
  domain: AssessmentDomain,
  emit: ReturnType<typeof createRunRecorder>["emit"],
  recordTool: ReturnType<typeof createRunRecorder>["recordTool"],
  gap2: Gap2DecisionEngine
): Promise<{ warning?: string }> {
  const state = loadState();
  const roleResolution = resolveRoleAiConfig(state, "remediation_architect");
  if (!roleResolution.role.enabled) {
    run.telemetry.aiUsage.providerLabel = "Remediation Architect Role Disabled (Deterministic)";
    return {};
  }
  const active = roleResolution.provider;
  if (!active) {
    run.telemetry.aiUsage.providerLabel = "Deterministic Engine (No Active AI Provider)";
    return {};
  }
  const effectiveModel = roleResolution.effectiveModel || active.model;
  const invocationProvider = { ...active, model: effectiveModel };

  const invocationId = `tool-ai-${crypto.randomBytes(3).toString("hex")}`;
  const tStart = Date.now();
  recordTool({
    invocationId,
    toolName: `AI Triage · ${roleResolution.role.name} (${active.name})`,
    stage: "AI Remediation Triage",
    status: "running",
    startedAt: new Date(tStart).toISOString(),
    durationMs: 0,
    itemsProcessed: Math.min(5, findings.length),
    findingsProduced: 0,
  });

  if (findings.length === 0) {
    recordTool({
      invocationId,
      toolName: `AI Triage · ${roleResolution.role.name} (${active.name})`,
      stage: "AI Remediation Triage",
      status: "skipped",
      startedAt: new Date(tStart).toISOString(),
      completedAt: new Date().toISOString(),
      durationMs: Date.now() - tStart,
      itemsProcessed: 0,
      findingsProduced: 0,
    });
    return {};
  }

  let totalRedactions = 0;
  const redactedSummary = findings.slice(0, 5).map((f) => {
    const red = redactForExternalAi(f.evidence.excerpt, state.confidentiality);
    totalRedactions += red.redactionCount;
    if (red.redactionCount > 0) {
      f.evidence.redactedForExternalAi = true;
    }
    return {
      id: f.id,
      title: f.title,
      severity: f.severity,
      cwe: f.cweId,
      excerpt: red.redactedText.slice(0, 200),
    };
  });

  run.confidentialityRedactions += totalRedactions;
  run.telemetry.aiUsage.confidentialityRedactions += totalRedactions;
  run.telemetry.aiUsage.providerId = active.id;
  run.telemetry.aiUsage.model = effectiveModel;

  const systemPrompt =
    roleResolution.role.systemDirective.trim() ||
    "You are a defensive AppSec triage engineer. Given deterministic static findings, return a concise JSON object mapping finding id to a 1-sentence prioritized remediation tip. Do not invent new vulnerabilities.";

  const chatRes = await invokeProviderChat(
    invocationProvider,
    [
      {
        role: "system",
        content: `${systemPrompt} Return ONLY a concise JSON object mapping finding id to a 1-sentence prioritized remediation tip. Never invent new vulnerabilities.`,
      },
      {
        role: "user",
        content: JSON.stringify({ domain, findings: redactedSummary }),
      },
    ],
    {
      maxTokens: Math.max(128, Math.min(2048, roleResolution.role.maxTokensPerCall || 450)),
      timeoutMs: 9000,
      confidentiality: state.confidentiality,
    }
  );

  if (!chatRes.ok) {
    active.lastErrorDetail = chatRes.error;
    if (chatRes.budgetBlocked) {
      active.lastStatus = "budget_exceeded";
      run.telemetry.aiUsage.budgetBlocked = true;
    }
    run.telemetry.aiUsage.providerLabel = `${active.name} (Deterministic Fallback)`;

    // Exercise genuine GAP-2 failure handling + bounded fallback pivot when AI triage fails
    const failRes = gap2.recordFailure(chatRes.error || "AI provider unavailable", invocationId);
    let pivotReached = failRes.pivoted;
    while (!pivotReached && gap2.current && gap2.current.id === "stage-ai-triage") {
      const retryRes = gap2.recordFailure("Provider retry skipped after hard policy/network failure", invocationId);
      pivotReached = retryRes.pivoted;
    }
    if (pivotReached) {
      const fallbackToolId = `tool-det-fallback-${crypto.randomBytes(3).toString("hex")}`;
      gap2.recordPivotVerified(
        "stage-ai-triage",
        "stage-finalize",
        fallbackToolId,
        "Pivoted from unavailable AI triage to deterministic remediation engine without losing findings."
      );
      recordTool({
        invocationId: fallbackToolId,
        toolName: "Deterministic Remediation Fallback",
        stage: "GAP-2 Pivot Fallback",
        status: "succeeded",
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: 2,
        itemsProcessed: findings.length,
        findingsProduced: 0,
      });
    }

    recordTool({
      invocationId,
      toolName: `AI Triage (${active.name})`,
      stage: "AI Remediation Triage",
      status: "failed",
      startedAt: new Date(tStart).toISOString(),
      completedAt: new Date().toISOString(),
      durationMs: Date.now() - tStart,
      itemsProcessed: Math.min(5, findings.length),
      findingsProduced: 0,
      errorMessage: chatRes.error,
    });
    emit("warning", chatRes.error || "AI triage degraded to deterministic engine.");
    saveState(state);
    return { warning: chatRes.error };
  }

  // Record real provider usage and budget spend
  active.totalRequests = (active.totalRequests ?? 0) + 1;
  active.totalPromptTokens = (active.totalPromptTokens ?? 0) + chatRes.promptTokens;
  active.totalCompletionTokens = (active.totalCompletionTokens ?? 0) + chatRes.completionTokens;
  active.estimatedSpendUsd = Number(((active.estimatedSpendUsd ?? 0) + chatRes.estimatedCostUsd).toFixed(6));
  active.lastStatus = "reachable";
  active.lastErrorDetail = undefined;

  run.telemetry.aiUsage.providerLabel = `${active.name} (${effectiveModel})`;
  run.telemetry.aiUsage.usageMeasured = true;
  run.telemetry.aiUsage.requests += 1;
  run.telemetry.aiUsage.promptTokens += chatRes.promptTokens;
  run.telemetry.aiUsage.completionTokens += chatRes.completionTokens;
  run.telemetry.aiUsage.estimatedCostUsd = Number(
    (run.telemetry.aiUsage.estimatedCostUsd + chatRes.estimatedCostUsd).toFixed(6)
  );

  if (chatRes.content) {
    const jsonMatch = chatRes.content.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
      try {
        const tips = JSON.parse(jsonMatch[0]) as Record<string, string>;
        for (const f of findings) {
          if (typeof tips[f.id] === "string" && tips[f.id].trim()) {
            f.notes = `[AI-Assisted Triage Guidance — Verify Before Applying]: ${tips[f.id].trim()}`;
          }
        }
      } catch {
        // Ignore malformed JSON from LLM
      }
    }
  }

  recordTool({
    invocationId,
    toolName: `AI Triage (${active.name})`,
    stage: "AI Remediation Triage",
    status: "succeeded",
    startedAt: new Date(tStart).toISOString(),
    completedAt: new Date().toISOString(),
    durationMs: Date.now() - tStart,
    itemsProcessed: Math.min(5, findings.length),
    findingsProduced: 0,
  });
  emit(
    "ai_usage",
    `AI triage completed via ${active.name}: ${chatRes.promptTokens + chatRes.completionTokens} tokens ($${chatRes.estimatedCostUsd.toFixed(5)})`,
    "AI Remediation Triage"
  );
  gap2.recordSuccess(`AI triage enriched top findings (${totalRedactions} redaction(s) applied)`, invocationId);
  saveState(state);
  return {};
}

function buildBlockedRun(
  runId: string,
  startedAt: number,
  input: RunAssessmentInput,
  targetSummary: string,
  executionKind: ExecutionKind,
  dynamicStatus: DynamicVerificationStatus,
  gap2: Gap2DecisionEngine,
  untested: string[],
  limitations: string[]
): AssessmentRun {
  return {
    id: runId,
    projectName: input.projectName?.trim() || "Blocked Assessment",
    domain: input.domain,
    executionKind,
    isLabFixture: Boolean(input.useLabFixture),
    dynamicVerificationStatus: dynamicStatus,
    engagementId: input.engagementId,
    targetSummary,
    status: "blocked",
    createdAt: new Date(startedAt).toISOString(),
    completedAt: new Date().toISOString(),
    durationMs: Math.max(1, Date.now() - startedAt),
    filesAnalyzed: 0,
    bytesAnalyzed: 0,
    gap2PivotThreshold: gap2.pivotThreshold,
    gap2Trace: gap2.trace,
    findings: [],
    sbomComponents: [],
    binarySummaries: [],
    untestedCategories: untested,
    limitations,
    summaryCounts: summarizeSeverityCounts([]),
    aiProviderUsed: "Blocked Before Execution",
    confidentialityRedactions: 0,
    telemetry: {
      currentStage: "Blocked by Preflight / Policy Gate",
      progressPercent: 100,
      activeWorkerCount: 0,
      workers: [],
      toolSummaries: [],
      gap1Candidates: [],
      gap1AlgorithmUsed: "none",
      gap2ExecutedPivots: 0,
      gap2AttemptedProbes: 0,
      events: [
        {
          seq: 1,
          timestamp: new Date().toISOString(),
          type: "error",
          stage: "Authorization & Readiness Preflight",
          message: limitations.join(" "),
        },
      ],
      errors: [...limitations],
      resourceUsage: captureResourceUsage(),
      aiUsage: {
        providerLabel: "None (Blocked)",
        requests: 0,
        promptTokens: 0,
        completionTokens: 0,
        estimatedCostUsd: 0,
        budgetBlocked: false,
        confidentialityRedactions: 0,
      },
    },
  };
}

/**
 * Starts an assessment asynchronously, returning the live AssessmentRun immediately
 * so the Live Assessment Operations Center can stream real backend stages via SSE
 * and survive browser refresh.
 */
export async function startAssessmentAsync(
  input: RunAssessmentInput
): Promise<{ run: AssessmentRun; completion: Promise<AssessmentRun> }> {
  const startedAt = Date.now();
  const state = loadState();
  const runId = `run-${crypto.randomBytes(4).toString("hex")}`;
  const engagement = state.engagements.find((e) => e.id === input.engagementId);
  const gap2 = new Gap2DecisionEngine(input.gap2PivotThreshold ?? 2);

  let targetSummary = (input.targetSummary || "").trim();
  let files: ArtifactInputFile[] = input.files ? [...input.files] : [];
  const isLabFixture = Boolean(input.useLabFixture);

  if (isLabFixture && files.length === 0) {
    const fixture = getLabFixtureForDomain(input.domain);
    files = fixture.files;
    if (!targetSummary) targetSummary = fixture.targetSummary;
  }

  if (!targetSummary) {
    targetSummary =
      files.length > 0 ? files.map((f) => f.name).slice(0, 3).join(", ") : `lab://${input.domain}`;
  }

  const webVaptMode =
    input.domain === "web_vapt"
      ? input.webVaptMode || (isLabFixture || files.length > 0 ? "static_review_only" : "strix_dynamic")
      : undefined;

  const executionKind: ExecutionKind =
    input.domain === "web_vapt" && webVaptMode === "strix_dynamic"
      ? "strix_dynamic_web"
      : input.domain === "web_vapt" && webVaptMode === "strix_lightweight"
        ? "strix_lightweight_web"
        : isLabFixture
          ? "lab_fixture_evaluation"
          : "static_analysis";

  const dynamicVerificationStatus: DynamicVerificationStatus =
    input.domain === "web_vapt"
      ? webVaptMode === "static_review_only"
        ? "static_review_only"
        : "gateway_unavailable"
      : "not_applicable";

  // Concurrency cap (Codespaces 4 vCPU / 16 GB protection)
  if (getActiveRunCount() >= MAX_CONCURRENT_RUNS) {
    gap2.initialize([{ id: "concurrency-gate", label: "Resource Concurrency Gate", target: targetSummary, allowed: false }]);
    const blocked = buildBlockedRun(
      runId,
      startedAt,
      input,
      targetSummary,
      executionKind,
      dynamicVerificationStatus,
      gap2,
      ["Assessment deferred because concurrent worker limit was reached."],
      [`Maximum concurrent assessments (${MAX_CONCURRENT_RUNS}) already running. Wait for an active run to finish or stop it in Live Operations.`]
    );
    state.runs.unshift(blocked);
    saveState(state);
    return { run: blocked, completion: Promise.resolve(blocked) };
  }

  // Stage 1: Fail-closed engagement authorization & domain gate
  if (!engagement || engagement.status !== "approved") {
    gap2.initialize([{ id: "auth-gate", label: "Authorization Gate", target: targetSummary, allowed: false }]);
    const blocked = buildBlockedRun(
      runId,
      startedAt,
      input,
      targetSummary,
      executionKind,
      dynamicVerificationStatus,
      gap2,
      ["Entire assessment blocked pending approved engagement authorization."],
      [
        engagement
          ? `Engagement "${engagement.name}" is in "${engagement.status}" status.`
          : "No valid engagement profile was selected.",
      ]
    );
    state.runs.unshift(blocked);
    saveState(state);
    return { run: blocked, completion: Promise.resolve(blocked) };
  }

  if (!engagement.permittedDomains.includes(input.domain)) {
    gap2.initialize([{ id: "domain-gate", label: "Permitted Domain Gate", target: targetSummary, allowed: false }]);
    const blocked = buildBlockedRun(
      runId,
      startedAt,
      input,
      targetSummary,
      executionKind,
      dynamicVerificationStatus,
      gap2,
      [`Domain "${input.domain}" is not permitted under engagement "${engagement.name}".`],
      [`Engagement policy restricts permitted domains to: ${engagement.permittedDomains.join(", ")}.`]
    );
    state.runs.unshift(blocked);
    saveState(state);
    return { run: blocked, completion: Promise.resolve(blocked) };
  }

  const requiresNetworkScopeCheck =
    input.domain === "web_vapt" ||
    input.domain === "bug_bounty" ||
    /^https?:\/\//i.test(targetSummary);

  if (requiresNetworkScopeCheck) {
    const scopeCheck = validateTargetAgainstEngagement(targetSummary, engagement, {
      isAutomatedScan:
        input.domain === "web_vapt" && webVaptMode !== "static_review_only",
    });
    if (!scopeCheck.allowed) {
      gap2.initialize([{ id: "scope-gate", label: "Fail-Closed Scope Gate", target: targetSummary, allowed: false }]);
      const blocked = buildBlockedRun(
        runId,
        startedAt,
        input,
        targetSummary,
        executionKind,
        dynamicVerificationStatus,
        gap2,
        ["Target blocked by fail-closed scope and SSRF guard."],
        [scopeCheck.reason]
      );
      state.runs.unshift(blocked);
      saveState(state);
      return { run: blocked, completion: Promise.resolve(blocked) };
    }
  }

  // Stage 1b: Honest Dynamic Web VAPT Readiness Gate (NEVER misrepresent static review as dynamic pentesting!)
  if (input.domain === "web_vapt" && (webVaptMode === "strix_dynamic" || webVaptMode === "strix_lightweight")) {
    const readiness = await inspectDeepRuntimeReadiness({ activeRunsCount: getActiveRunCount() });
    const needsDocker = webVaptMode === "strix_dynamic";
    const missingReqs: string[] = [];
    if (!readiness.subsystems.strixGatewayReachable) {
      missingReqs.push(`Local Python Strix Gateway unreachable at ${readiness.subsystems.strixGatewayUrl}`);
    } else if (!needsDocker && !readiness.subsystems.lightweightWebVaptReady) {
      missingReqs.push("Python Strix Gateway reported lightweight mode not ready");
    }
    if (needsDocker && !readiness.subsystems.python312Ready && !readiness.subsystems.strixGatewayReachable) {
      missingReqs.push(`Python 3.12+ required (host has ${readiness.subsystems.pythonVersion || "none"})`);
    }
    if (needsDocker && !readiness.subsystems.dockerDaemonConnected && !readiness.subsystems.strixGatewayAutonomousReady) {
      missingReqs.push("Docker daemon is not connected");
    }
    if (
      needsDocker &&
      (readiness.subsystems.dockerDaemonConnected || readiness.subsystems.strixGatewayReachable) &&
      !readiness.subsystems.sandboxImageAvailable &&
      !readiness.subsystems.strixGatewayAutonomousReady
    ) {
      missingReqs.push(`Strix sandbox image missing (${readiness.subsystems.sandboxImageName})`);
    }

    if (missingReqs.length > 0) {
      gap2.initialize([{ id: "strix-runtime-gate", label: "Dynamic Web VAPT Runtime Gate", target: targetSummary, allowed: false }]);
      const recommendations = readiness.subsystems.strixGatewayRecommendations || [];
      const blocked = buildBlockedRun(
        runId,
        startedAt,
        input,
        targetSummary,
        executionKind,
        "gateway_unavailable",
        gap2,
        [
          needsDocker
            ? "Autonomous Docker Web VAPT requires the local Python 3.12 Strix Gateway, connected Docker daemon, and pulled Strix sandbox image."
            : "Lightweight Active Web VAPT requires the local Python 3.12 Strix Gateway running in-process.",
        ],
        [
          `Dynamic Web VAPT preflight blocked: ${missingReqs.join("; ")}. Start the local unified stack via "./ai-vapt.sh start" (or select "Lightweight Active Web Scan" when Docker is unavailable, or "Static Web & Config Review Only" for artifact-only inspection).`,
          ...recommendations.slice(0, 2),
        ]
      );
      state.runs.unshift(blocked);
      saveState(state);
      return { run: blocked, completion: Promise.resolve(blocked) };
    }
  }

  // Create live running AssessmentRun record immediately
  const run: AssessmentRun = {
    id: runId,
    projectName: input.projectName?.trim() || `${input.domain} Assessment`,
    domain: input.domain,
    executionKind,
    isLabFixture,
    dynamicVerificationStatus:
      input.domain === "web_vapt" && webVaptMode === "static_review_only"
        ? "static_review_only"
        : input.domain === "web_vapt"
          ? "verified_dynamic"
          : "not_applicable",
    engagementId: engagement.id,
    targetSummary,
    status: "running",
    createdAt: new Date(startedAt).toISOString(),
    durationMs: 1,
    filesAnalyzed: 0,
    bytesAnalyzed: 0,
    gap2PivotThreshold: gap2.pivotThreshold,
    gap2Trace: [],
    findings: [],
    sbomComponents: [],
    binarySummaries: [],
    untestedCategories: [],
    limitations: [],
    summaryCounts: summarizeSeverityCounts([]),
    aiProviderUsed: input.enableAiTriage ? "Evaluating Active AI Provider..." : "Deterministic Security Engine (Local)",
    confidentialityRedactions: 0,
    telemetry: {
      currentStage: "Initializing Execution Pipeline",
      progressPercent: 5,
      activeWorkerCount: 1,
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
        providerLabel: input.enableAiTriage ? "Pending" : "Deterministic Local Engine",
        requests: 0,
        promptTokens: 0,
        completionTokens: 0,
        estimatedCostUsd: 0,
        usageMeasured: true,
        budgetBlocked: false,
        confidentialityRedactions: 0,
      },
    },
  };

  state.runs.unshift(run);
  saveState(state);

  const abortController = new AbortController();
  registerActiveJob(runId, abortController, { engagementId: run.engagementId });

  const completion = (async (): Promise<AssessmentRun> => {
    const { emit, upsertWorker, recordTool } = createRunRecorder(run);
    const coordinatorWorker: WorkerActivityRecord = {
      workerId: "wrk-coordinator",
      name: "Assessment Coordinator",
      role: "Policy & GAP-2 Orchestrator",
      status: "running",
      currentTask: "Verifying authorization & initializing stage queue",
      startedAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    try {
      emit(
        "run_started",
        `Started ${executionKind} run "${run.projectName}" under engagement "${engagement.name}"`,
        "Authorization & Policy Gate"
      );
      upsertWorker(coordinatorWorker);

      // Bridged Dynamic Strix Web VAPT Execution Path (Local-First Contract)
      if (input.domain === "web_vapt" && (webVaptMode === "strix_dynamic" || webVaptMode === "strix_lightweight")) {
        run.telemetry.currentStage = "Syncing Engagement & Dispatching to Local Python Strix Gateway";
        run.telemetry.progressPercent = 5;
        gap2.initialize([
          { id: "stage-auth", label: "Authorization & Scope Gate", target: targetSummary },
          { id: "stage-strix-bridge", label: "Python Strix Dynamic Execution", target: targetSummary },
          { id: "stage-finalize", label: "Evidence Verification & Report Packaging", target: targetSummary },
        ]);
        gap2.recordSuccess(`Authorized under "${engagement.name}" (${engagement.authorizationRef})`);

        // Synchronize engagement record (authorized hosts, exclusions, approval status) to Python Gateway
        // Fail closed (AI-VAPT 3.0): NEVER dispatch execution if engagement synchronization failed.
        const engSync = await syncEngagementToStrixGateway(engagement);
        if (!engSync.synced) {
          run.status = "blocked";
          run.completedAt = new Date().toISOString();
          run.durationMs = Math.max(1, Date.now() - startedAt);
          run.dynamicVerificationStatus = "gateway_unavailable";
          const syncErr = `Engagement scope synchronization with local Python Strix Gateway failed (${engSync.detail}). Dynamic execution blocked to prevent scope drift.`;
          run.limitations.push(syncErr);
          run.telemetry.errors.push(syncErr);
          run.telemetry.terminationReason = "engagement_sync_failed";
          run.telemetry.currentStage = "Blocked (Engagement Synchronization Failed)";
          run.telemetry.progressPercent = 100;
          run.telemetry.activeWorkerCount = 0;
          coordinatorWorker.status = "failed";
          coordinatorWorker.currentTask = syncErr;
          coordinatorWorker.completedAt = run.completedAt;
          upsertWorker(coordinatorWorker);
          emit("error", syncErr, "Engagement Scope Synchronization");
          saveState(state);
          return run;
        }
        emit(
          "stage_changed",
          engSync.detail,
          "Engagement Scope Synchronization"
        );

        // Resolve coordinator & defensive reviewer agent role configurations (preserving confidentiality & budget policies)
        const coordinatorConfig = resolveRoleAiConfig(state, "coordinator");
        const reviewerConfig = resolveRoleAiConfig(state, "defensive_reviewer");
        let dispatchProvider = coordinatorConfig.provider;
        let dispatchModel = coordinatorConfig.effectiveModel;
        let dispatchApiKey: string | undefined;

        if (dispatchProvider) {
          if (state.confidentiality.localOnlyForSensitiveArtifacts && dispatchProvider.provider !== "ollama") {
            const localOllama = state.aiProviders.find((p) => p.provider === "ollama");
            run.limitations.push(
              `Local-Only Mode blocked cloud provider "${dispatchProvider.name}" for Strix dynamic assessment; ${
                localOllama ? `falling back to local provider "${localOllama.name}".` : "proceeding without external cloud credentials."
              }`
            );
            dispatchProvider = localOllama;
            dispatchModel = localOllama?.model;
          }
          if (dispatchProvider) {
            const policyCheck = checkProviderPolicyAndBudget(dispatchProvider, state.confidentiality);
            if (!policyCheck.allowed) {
              run.status = "blocked";
              run.completedAt = new Date().toISOString();
              run.dynamicVerificationStatus = "gateway_unavailable";
              run.telemetry.aiUsage.providerId = dispatchProvider.id;
              run.telemetry.aiUsage.providerLabel = `${dispatchProvider.name} (Policy/Budget Blocked)`;
              run.telemetry.aiUsage.budgetBlocked = Boolean(policyCheck.budgetBlocked);
              const blockMsg = policyCheck.reason || "AI provider policy or monthly budget cap blocked dynamic execution.";
              run.limitations.push(blockMsg);
              run.telemetry.errors.push(blockMsg);
              run.telemetry.currentStage = "Blocked by AI Policy / Budget Gate";
              run.telemetry.progressPercent = 100;
              coordinatorWorker.status = "failed";
              coordinatorWorker.currentTask = blockMsg;
              coordinatorWorker.completedAt = new Date().toISOString();
              upsertWorker(coordinatorWorker);
              emit("error", blockMsg);
              saveState(state);
              return run;
            }
          }
          if (dispatchProvider && dispatchProvider.provider !== "ollama") {
            const cred = getProviderCredentialWithSource(dispatchProvider.id);
            dispatchApiKey = cred.apiKey;
          }
        }

        const effectiveProviderForLaunch = dispatchProvider
          ? { ...dispatchProvider, model: dispatchModel || dispatchProvider.model }
          : undefined;

        const directives: string[] = [];
        if (coordinatorConfig.role.enabled && coordinatorConfig.role.systemDirective.trim()) {
          directives.push(coordinatorConfig.role.systemDirective.trim());
        }
        if (reviewerConfig.role.enabled && reviewerConfig.role.systemDirective.trim()) {
          directives.push(reviewerConfig.role.systemDirective.trim());
        }

        const launch = await launchStrixGatewayRun({
          targetUrl: targetSummary,
          scanMode: input.scanMode || "standard",
          executionMode: webVaptMode === "strix_dynamic" ? "autonomous" : "lightweight",
          gap2PivotThreshold: gap2.pivotThreshold,
          projectName: run.projectName,
          engagementId: engagement.id,
          additionalAuthorizedHosts: engagement.inScopeAssets,
          maxTurns: coordinatorConfig.role.maxTurns || 30,
          instruction: directives.join(" "),
          provider: effectiveProviderForLaunch,
          providerApiKey: dispatchApiKey,
          reasoningEffort: coordinatorConfig.role.reasoningEffort,
        });

        if (!launch.ok || !launch.externalRunId) {
          run.status = "failed";
          run.completedAt = new Date().toISOString();
          run.dynamicVerificationStatus = "gateway_unavailable";
          const errMsg = launch.error || "Local Python Strix Gateway failed to launch dynamic run.";
          run.limitations.push(errMsg);
          run.telemetry.errors.push(errMsg);
          run.telemetry.currentStage = "Strix Gateway Dispatch Failed";
          run.telemetry.progressPercent = 100;
          coordinatorWorker.status = "failed";
          coordinatorWorker.currentTask = errMsg;
          coordinatorWorker.completedAt = new Date().toISOString();
          upsertWorker(coordinatorWorker);
          emit("error", errMsg);
          saveState(state);
          return run;
        }

        run.telemetry.strixExternalRunId = launch.externalRunId;
        run.telemetry.maxTurns = coordinatorConfig.role.maxTurns || 30;
        run.telemetry.aiUsage.usageMeasured = false;
        if (effectiveProviderForLaunch) {
          run.aiProviderUsed = `${effectiveProviderForLaunch.name} (${effectiveProviderForLaunch.model})`;
          run.telemetry.aiUsage.providerId = effectiveProviderForLaunch.id;
          run.telemetry.aiUsage.providerLabel = run.aiProviderUsed;
          run.telemetry.aiUsage.model = effectiveProviderForLaunch.model;
        }
        attachExternalStrixRunId(runId, launch.externalRunId);
        emit(
          "stage_changed",
          `Dispatched to local Python Strix Gateway (external run ${launch.externalRunId}, mode: ${
            webVaptMode === "strix_dynamic" ? "autonomous" : "lightweight"
          })`,
          "Strix Dynamic Web Execution"
        );

        const strixWorker: WorkerActivityRecord = {
          workerId: `wrk-strix-${launch.externalRunId.slice(0, 8)}`,
          name: webVaptMode === "strix_dynamic" ? "Strix Autonomous Agent" : "Strix Lightweight Scanner",
          role: "Python Strix Engine (GAP-1 / GAP-2)",
          status: "running",
          currentTask: `Queued on local Strix Gateway (${launch.externalRunId})`,
          startedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        };
        upsertWorker(strixWorker);

        const strixToolId = `strix-${launch.externalRunId}`;
        const strixStart = Date.now();
        recordTool({
          invocationId: strixToolId,
          toolName: webVaptMode === "strix_dynamic" ? "Strix Autonomous Docker Agent" : "Strix Lightweight Web Scanner",
          stage: "Strix Dynamic Web Execution",
          status: "running",
          startedAt: new Date(strixStart).toISOString(),
          durationMs: 0,
          itemsProcessed: 1,
          findingsProduced: 0,
        });

        const seenStrixEventKeys = new Set<string>();
        const lastAccountedLlmUsage = {
          requests: 0,
          promptTokens: 0,
          completionTokens: 0,
          estimatedCostUsd: 0,
        };

        // Resilient polling loop: tolerate up to 3 transient network glitches without aborting prematurely
        let consecutivePollErrors = 0;
        let lastStageSignature = "";
        while (!abortController.signal.aborted) {
          await yieldTick(1500);
          if (abortController.signal.aborted) break;

          const snap = await pollStrixGatewayRun(launch.externalRunId, targetSummary);
          if (!snap.ok) {
            consecutivePollErrors += 1;
            const warnMsg = snap.error || "Transient connection error polling local Strix Gateway";
            emit("warning", `${warnMsg} (retry ${consecutivePollErrors}/3)`, "Strix Dynamic Web Execution");
            if (consecutivePollErrors >= 3) {
              run.telemetry.errors.push(warnMsg);
              run.limitations.push(`Lost connection to local Python Strix Gateway after 3 retries: ${warnMsg}`);
              run.status = "failed";
              run.telemetry.resumable = true;
              run.dynamicVerificationStatus = "gateway_unavailable";
              break;
            }
            continue;
          }
          consecutivePollErrors = 0;
          applyStrixSnapshotToRun({
            run,
            snap,
            baseGap2Trace: gap2.trace,
            strixWorker,
            emit,
            upsertWorker,
            seenStrixEventKeys,
            lastAccountedLlmUsage,
          });

          const stageSig = `${snap.rawStatus}|${snap.stage}|${snap.gap1Investigated}/${snap.gap1Identified}|${snap.gap2Pivots}|${snap.findingsCount}|${snap.turnsConsumed ?? ""}`;
          if (stageSig !== lastStageSignature) {
            lastStageSignature = stageSig;
            emit(
              "stage_changed",
              `Strix [${snap.rawStatus}]: ${snap.stage} (GAP-1: ${snap.gap1Investigated}/${snap.gap1Identified}, GAP-2 pivots: ${snap.gap2Pivots}, findings: ${snap.findingsCount})`,
              snap.stage
            );
          }

          if (snap.isTerminal) {
            run.status = snap.status;
            if (snap.status === "blocked") {
              run.dynamicVerificationStatus = "gateway_unavailable";
              if (snap.terminationReason) run.limitations.push(snap.terminationReason);
            } else if (snap.status === "failed") {
              run.dynamicVerificationStatus =
                run.findings.length > 0 ? "verified_dynamic" : "gateway_unavailable";
              if (snap.terminationReason) {
                run.telemetry.errors.push(snap.terminationReason);
                run.limitations.push(snap.terminationReason);
              }
            } else if (snap.status === "completed") {
              run.dynamicVerificationStatus = "verified_dynamic";
            }
            recordTool({
              invocationId: strixToolId,
              toolName: webVaptMode === "strix_dynamic" ? "Strix Autonomous Docker Agent" : "Strix Lightweight Web Scanner",
              stage: "Strix Dynamic Web Execution",
              status: snap.status === "completed" ? "succeeded" : snap.status === "cancelled" ? "cancelled" : "failed",
              startedAt: new Date(strixStart).toISOString(),
              completedAt: new Date().toISOString(),
              durationMs: Date.now() - strixStart,
              itemsProcessed: Math.max(1, snap.gap1Investigated || 1),
              findingsProduced: run.findings.length,
              errorMessage: snap.status === "failed" || snap.status === "blocked" ? snap.terminationReason : undefined,
            });
            break;
          }
          saveState(state);
        }

        // Graceful cancellation with strict worker termination verification and final harvest
        if (abortController.signal.aborted && run.status === "running") {
          const stopRes = await stopStrixGatewayRun(launch.externalRunId);
          if (!stopRes.ok) {
            const termErr =
              stopRes.error ||
              `Failed to terminate Python Strix worker for external run "${launch.externalRunId}".`;
            run.status = "failed";
            run.telemetry.resumable = false;
            run.telemetry.terminationReason = "worker_termination_failed";
            run.telemetry.currentStage = "Cancellation Failed (Remote Worker Termination Unconfirmed)";
            run.telemetry.errors.push(termErr);
            run.limitations.push(termErr);
            emit("error", termErr, "Strix Dynamic Web Execution");
            recordTool({
              invocationId: strixToolId,
              toolName: webVaptMode === "strix_dynamic" ? "Strix Autonomous Docker Agent" : "Strix Lightweight Web Scanner",
              stage: "Strix Dynamic Web Execution",
              status: "failed",
              startedAt: new Date(strixStart).toISOString(),
              completedAt: new Date().toISOString(),
              durationMs: Date.now() - strixStart,
              itemsProcessed: Math.max(1, run.telemetry.gap1Candidates.length),
              findingsProduced: run.findings.length,
              errorMessage: termErr,
            });
          } else {
            await yieldTick(350);
            const finalSnap = await pollStrixGatewayRun(launch.externalRunId, targetSummary);
            if (finalSnap.ok) {
              applyStrixSnapshotToRun({
                run,
                snap: finalSnap,
                baseGap2Trace: gap2.trace,
                strixWorker,
                emit,
                upsertWorker,
                seenStrixEventKeys,
                lastAccountedLlmUsage,
              });
            }
            run.status = "cancelled";
            run.telemetry.resumable = true;
            run.telemetry.currentStage = "Cancelled by Operator";
            recordTool({
              invocationId: strixToolId,
              toolName: webVaptMode === "strix_dynamic" ? "Strix Autonomous Docker Agent" : "Strix Lightweight Web Scanner",
              stage: "Strix Dynamic Web Execution",
              status: "cancelled",
              startedAt: new Date(strixStart).toISOString(),
              completedAt: new Date().toISOString(),
              durationMs: Date.now() - strixStart,
              itemsProcessed: Math.max(1, run.telemetry.gap1Candidates.length),
              findingsProduced: run.findings.length,
            });
          }
        }

        run.completedAt = new Date().toISOString();
        run.durationMs = Math.max(1, Date.now() - startedAt);
        if (run.status === "completed" || run.status === "cancelled" || run.status === "failed" || run.status === "blocked") {
          run.telemetry.progressPercent = 100;
        }
        if (run.gap2Trace.length === 0) {
          run.gap2Trace = [...gap2.trace];
        }
        strixWorker.status = run.status === "completed" ? "completed" : run.status === "cancelled" ? "cancelled" : "failed";
        strixWorker.currentTask = `Finished (${run.telemetry.strixRawStatus || run.status})`;
        strixWorker.completedAt = new Date().toISOString();
        upsertWorker(strixWorker);

        coordinatorWorker.status = run.status === "completed" ? "completed" : run.status === "cancelled" ? "cancelled" : "failed";
        coordinatorWorker.currentTask = `Finished (${run.status} · ${run.findings.length} finding(s))`;
        coordinatorWorker.completedAt = new Date().toISOString();
        upsertWorker(coordinatorWorker);
        emit(
          run.status === "cancelled" ? "run_stopped" : "run_completed",
          `Dynamic Web VAPT run ${run.status} (${run.findings.length} finding(s), ${run.telemetry.gap2ExecutedPivots} verified GAP-2 pivot(s)).`
        );
        saveState(state);
        return run;
      }

      // Unified Static / Multi-Domain Execution Pipeline with Real GAP-2 Failure/Pivot Support
      const stages = [
        { id: "stage-auth", label: "Authorization & Scope Gate", target: targetSummary },
        { id: "stage-primary-engine", label: `Primary Domain Engine (${input.domain})`, target: targetSummary },
        ...(input.enableAiTriage
          ? [{ id: "stage-ai-triage", label: "AI-Assisted Remediation Triage", target: targetSummary }]
          : []),
        { id: "stage-finalize", label: "GAP-1 Prioritization & SHA-256 Evidence Verification", target: targetSummary },
      ];
      gap2.initialize(stages);
      gap2.recordSuccess(`Authorized under "${engagement.name}" (${engagement.authorizationRef})`);
      run.gap2Trace = [...gap2.trace];
      run.telemetry.gap2AttemptedProbes = gap2.attemptedProbes;
      run.telemetry.currentStage = `Running ${input.domain} Engine`;
      run.telemetry.progressPercent = 25;
      emit("stage_changed", `Authorization verified (${engagement.authorizationRef}); launching domain worker`, run.telemetry.currentStage);
      saveState(state);

      await yieldTick(40);
      if (abortController.signal.aborted) {
        throw new Error("CANCELLED_BY_OPERATOR");
      }

      const domainWorker: WorkerActivityRecord = {
        workerId: `wrk-${input.domain}`,
        name: `${input.domain.replace(/_/g, " ")} Analyzer`,
        role: "Deterministic Security Worker",
        status: "running",
        currentTask: `Inspecting ${files.length} artifact(s)`,
        startedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      upsertWorker(domainWorker);

      let findings: UnifiedFinding[] = [];
      let sbomComponents: SbomComponent[] = [];
      let binarySummaries: BinaryHardeningSummary[] = [];
      let filesAnalyzed = 0;
      let bytesAnalyzed = 0;

      if (files.length === 0) {
        run.limitations.push("No source files, manifests, or binary artifacts were provided; static artifact checks were skipped.");
      }

      const engineToolId = `tool-${input.domain}-${crypto.randomBytes(3).toString("hex")}`;
      const engineStart = Date.now();
      recordTool({
        invocationId: engineToolId,
        toolName: `Domain Engine (${input.domain})`,
        stage: run.telemetry.currentStage,
        status: "running",
        startedAt: new Date(engineStart).toISOString(),
        durationMs: 0,
        itemsProcessed: files.length,
        findingsProduced: 0,
      });

      // Check for genuinely unreadable/corrupted ZIP artifacts to exercise real GAP-2 failure & fallback pivot
      const corruptedArchives: string[] = [];
      const validFiles: ArtifactInputFile[] = [];
      for (const f of files) {
        const isArchiveExt = /\.(zip|apk|ipa)$/i.test(f.name);
        if (isArchiveExt && (f.content.length < 4 || f.content[0] !== 0x50 || f.content[1] !== 0x4b)) {
          corruptedArchives.push(f.name);
        } else {
          validFiles.push(f);
        }
      }

      let pivotedFromCorruptedArchive = false;
      if (corruptedArchives.length > 0) {
        for (let attempt = 1; attempt <= gap2.pivotThreshold; attempt++) {
          const failRes = gap2.recordFailure(
            `Archive container header invalid for ${corruptedArchives.join(", ")} (expected PKZIP magic)`,
            engineToolId
          );
          run.gap2Trace = [...gap2.trace];
          run.telemetry.gap2AttemptedProbes = gap2.attemptedProbes;
          emit(
            "gap2_event",
            `GAP-2 recorded parser failure attempt ${attempt}/${gap2.pivotThreshold} for ${corruptedArchives.join(", ")}`
          );
          if (failRes.pivoted) {
            pivotedFromCorruptedArchive = true;
            break;
          }
        }
        run.limitations.push(
          `Corrupted or non-ZIP archive skipped (${corruptedArchives.join(", ")}); GAP-2 pivoted to fallback raw/text inspection on remaining artifacts.`
        );
      }

      const activeFiles = validFiles.length > 0 ? validFiles : files;
      const fallbackToolId = pivotedFromCorruptedArchive
        ? `tool-fallback-${crypto.randomBytes(3).toString("hex")}`
        : engineToolId;

      switch (input.domain) {
        case "source_code": {
          const res = analyzeSourceCodeArtifacts(runId, activeFiles);
          findings = res.findings;
          sbomComponents = res.sbomComponents;
          filesAnalyzed = res.filesAnalyzed;
          bytesAnalyzed = res.bytesAnalyzed;
          run.limitations.push(...res.warnings);
          run.untestedCategories.push("Dynamic runtime behavioral testing (static source analysis scope only)");
          break;
        }
        case "api_security": {
          const apiRes = analyzeApiSpecifications(runId, activeFiles);
          const srcRes = analyzeSourceCodeArtifacts(runId, activeFiles);
          findings = [...apiRes.findings, ...srcRes.findings.map((f) => ({ ...f, domain: "api_security" as const }))];
          sbomComponents = srcRes.sbomComponents;
          filesAnalyzed = Math.max(apiRes.filesAnalyzed, srcRes.filesAnalyzed);
          bytesAnalyzed = apiRes.bytesAnalyzed;
          run.limitations.push(...apiRes.warnings);
          run.untestedCategories.push("Live authenticated API fuzzing (requires authorized staging target + valid credentials)");
          break;
        }
        case "mobile_app": {
          const res = analyzeMobileArtifacts(runId, activeFiles);
          const srcRes = analyzeSourceCodeArtifacts(runId, activeFiles);
          findings = [
            ...res.findings,
            ...srcRes.findings
              .filter((f) => f.origin === "secret_scanner" || f.origin === "sca_engine")
              .map((f) => ({ ...f, domain: "mobile_app" as const })),
          ];
          sbomComponents = srcRes.sbomComponents;
          binarySummaries = res.binarySummaries;
          filesAnalyzed = res.filesAnalyzed;
          bytesAnalyzed = res.bytesAnalyzed;
          run.limitations.push(...res.warnings);
          run.untestedCategories.push(...res.untestedCategories);
          break;
        }
        case "desktop_software":
        case "binary_firmware": {
          const binFiles: ArtifactInputFile[] = [];
          const textFiles: ArtifactInputFile[] = [];
          for (const f of activeFiles) {
            if (/\.(py|js|ts|c|cpp|cc|h|hpp|cs|rs|go|java|json|yaml|yml|xml|txt|toml|lock)$/i.test(f.name)) {
              textFiles.push(f);
            } else {
              binFiles.push(f);
            }
          }
          if (binFiles.length > 0) {
            const bRes = analyzeBinaryAndFirmwareArtifacts(runId, binFiles, input.domain);
            findings.push(...bRes.findings);
            binarySummaries = bRes.binarySummaries;
            filesAnalyzed += bRes.filesAnalyzed;
            bytesAnalyzed += bRes.bytesAnalyzed;
          }
          if (textFiles.length > 0) {
            const sRes = analyzeSourceCodeArtifacts(runId, textFiles);
            findings.push(...sRes.findings.map((f) => ({ ...f, domain: input.domain })));
            sbomComponents.push(...sRes.sbomComponents);
            filesAnalyzed += sRes.filesAnalyzed;
            bytesAnalyzed += sRes.bytesAnalyzed;
          }
          run.untestedCategories.push(
            input.domain === "desktop_software"
              ? "OS-native dynamic execution (requires isolated Windows or macOS sandbox worker)"
              : "Emulated firmware runtime execution (requires isolated QEMU / hardware test bench)"
          );
          break;
        }
        case "container_supply_chain": {
          const res = analyzeContainerArtifacts(runId, activeFiles);
          const srcRes = analyzeSourceCodeArtifacts(runId, activeFiles);
          findings = [
            ...res.findings,
            ...srcRes.findings
              .filter((f) => f.origin === "secret_scanner" || f.origin === "sca_engine")
              .map((f) => ({ ...f, domain: "container_supply_chain" as const })),
          ];
          sbomComponents = [...res.sbomComponents, ...srcRes.sbomComponents];
          filesAnalyzed = Math.max(res.filesAnalyzed, srcRes.filesAnalyzed);
          bytesAnalyzed = res.bytesAnalyzed;
          run.limitations.push(...res.warnings);
          run.untestedCategories.push("Live OCI registry layer scanning (connect Trivy/Docker in Codespaces for full image layer CVEs)");
          break;
        }
        case "cloud_iac": {
          const res = analyzeCloudIacArtifacts(runId, activeFiles);
          const secRes = analyzeSourceCodeArtifacts(runId, activeFiles);
          findings = [
            ...res.findings,
            ...secRes.findings
              .filter((f) => f.origin === "secret_scanner")
              .map((f) => ({ ...f, domain: "cloud_iac" as const })),
          ];
          filesAnalyzed = res.filesAnalyzed;
          bytesAnalyzed = res.bytesAnalyzed;
          run.limitations.push(...res.warnings);
          run.untestedCategories.push("Live cloud account IAM/API read-only enumeration (requires read-only cloud credentials)");
          break;
        }
        case "devsecops": {
          const res = analyzeDevSecOpsArtifacts(runId, activeFiles);
          const srcRes = analyzeSourceCodeArtifacts(runId, activeFiles);
          const containerRes = analyzeContainerArtifacts(runId, activeFiles);
          findings = [
            ...res.findings,
            ...srcRes.findings.map((f) => ({ ...f, domain: "devsecops" as const })),
            ...containerRes.findings.map((f) => ({ ...f, domain: "devsecops" as const })),
          ];
          sbomComponents = srcRes.sbomComponents;
          filesAnalyzed = Math.max(res.filesAnalyzed, srcRes.filesAnalyzed);
          bytesAnalyzed = res.bytesAnalyzed;
          run.limitations.push(...res.warnings);
          break;
        }
        case "ai_security": {
          const aiRes = analyzeAiSecurityArtifacts(activeFiles, runId, { assessmentMode: "white_box" });
          const textFilesForSec = activeFiles.filter(
            (f) => !/\.(pkl|pickle|pt|pth|bin|ckpt|onnx|safetensors|gguf|h5|hdf5|keras)$/i.test(f.name)
          );
          const srcRes = textFilesForSec.length > 0 ? analyzeSourceCodeArtifacts(runId, textFilesForSec) : null;
          findings = [
            ...aiRes.findings,
            ...(srcRes?.findings || [])
              .filter((f) => f.origin === "secret_scanner")
              .map((f) => ({
                ...f,
                domain: "ai_security" as const,
                gap1Algorithm: "GAP-1-v2-ai-security" as const,
              })),
          ];
          sbomComponents = srcRes?.sbomComponents || [];
          filesAnalyzed = activeFiles.length;
          bytesAnalyzed = activeFiles.reduce((acc, f) => acc + f.content.length, 0);
          run.limitations.push(...aiRes.limitations);
          run.untestedCategories.push(...aiRes.untestedCategories);
          break;
        }
        case "web_vapt":
        case "bug_bounty":
        default: {
          const srcRes = analyzeSourceCodeArtifacts(runId, activeFiles);
          const apiRes = analyzeApiSpecifications(runId, activeFiles);
          const cfgRes = analyzeContainerArtifacts(runId, activeFiles);
          findings = [
            ...srcRes.findings.map((f) => ({ ...f, domain: input.domain })),
            ...apiRes.findings.map((f) => ({ ...f, domain: input.domain })),
            ...cfgRes.findings.map((f) => ({ ...f, domain: input.domain })),
          ];
          sbomComponents = srcRes.sbomComponents;
          filesAnalyzed = Math.max(srcRes.filesAnalyzed, apiRes.filesAnalyzed, cfgRes.filesAnalyzed);
          bytesAnalyzed = srcRes.bytesAnalyzed;
          run.untestedCategories.push(
            "Dynamic browser/HTTP penetration testing was NOT performed in static review mode. Connect Python 3.12 Strix Gateway + Docker to run dynamic Web VAPT."
          );
          if (input.domain === "web_vapt") {
            run.limitations.push(
              "Executed as Static Web & Config Review Only (not dynamic penetration testing)."
            );
          }
          break;
        }
      }

      if (abortController.signal.aborted) {
        throw new Error("CANCELLED_BY_OPERATOR");
      }

      // Run genuinely installed external defensive CLI tools asynchronously with cancellation & live telemetry
      const extToolRes = await runIntegratedExternalSecurityTools(runId, input.domain, activeFiles, {
        signal: abortController.signal,
        onToolUpdate: recordTool,
      });
      if (extToolRes.findings.length > 0) {
        findings.push(...extToolRes.findings);
      }
      if (extToolRes.warnings.length > 0) {
        run.limitations.push(...extToolRes.warnings);
      }
      if (abortController.signal.aborted) {
        throw new Error("CANCELLED_BY_OPERATOR");
      }

      // Optional opt-in live OSV.dev batch advisory enrichment (strictly gated on confidentiality settings)
      const osvEnabled =
        process.env.AI_VAPT_ENABLE_OSV_LOOKUP === "1" || process.env.AI_VAPT_ENABLE_OSV_LOOKUP === "true";
      if (osvEnabled && sbomComponents.length > 0) {
        const osvRes = await enrichSbomWithOsvBatch(sbomComponents, {
          enabled: true,
          localOnlyForSensitiveArtifacts: state.confidentiality.localOnlyForSensitiveArtifacts,
        });
        if (osvRes.warning) {
          run.limitations.push(osvRes.warning);
        }
        if (osvRes.advisoriesAdded > 0) {
          for (const comp of sbomComponents) {
            for (const adv of comp.knownAdvisories) {
              findings.push(
                buildUnifiedFinding({
                  runId,
                  domain: input.domain,
                  title: `Vulnerable Dependency: ${comp.name}@${comp.version} (${adv.id})`,
                  description: adv.summary,
                  severity: adv.severity,
                  cvssScore: adv.severity === "critical" ? 9.6 : adv.severity === "high" ? 7.5 : 6.0,
                  confidence: 95,
                  verificationStatus: "confirmed",
                  origin: "sca_engine",
                  cweId: "CWE-1395",
                  owaspCategory: "A06:2021 Vulnerable and Outdated Components",
                  affectedComponent: `${comp.name}@${comp.version}`,
                  remediation: adv.fixedVersion
                    ? `Upgrade ${comp.name} to version ${adv.fixedVersion} or later and regenerate lockfiles.`
                    : `Upgrade ${comp.name} to a patched release.`,
                  references: [adv.id, comp.purl, "Source: OSV.dev"],
                  location: comp.sourceFile,
                  excerpt: `${comp.purl} -> ${adv.id}: ${adv.summary}`,
                })
              );
            }
          }
        }
      }

      // Deduplicate, cross-correlate related vulnerabilities, and rank by GAP-1 composite score
      const correlated = correlateAndDeduplicateFindings(findings, sbomComponents, activeFiles);
      const dedupedFindings = correlated.findings;
      if (correlated.correlationClusters > 0) {
        emit(
          "stage_changed",
          `Cross-domain correlation linked ${correlated.correlationClusters} related finding(s) and merged ${correlated.duplicatesMerged} duplicate(s).`,
          "Vulnerability Correlation & Deduplication"
        );
      }

      if (pivotedFromCorruptedArchive) {
        gap2.recordPivotVerified(
          "stage-primary-engine",
          "stage-finalize",
          fallbackToolId,
          `Verified fallback static parser execution (${fallbackToolId}) processed ${filesAnalyzed} remaining artifact(s).`
        );
        recordTool({
          invocationId: fallbackToolId,
          toolName: "Fallback Artifact Parser",
          stage: "GAP-2 Pivot Fallback",
          status: "succeeded",
          startedAt: new Date(engineStart).toISOString(),
          completedAt: new Date().toISOString(),
          durationMs: Math.max(1, Date.now() - engineStart),
          itemsProcessed: filesAnalyzed,
          findingsProduced: dedupedFindings.length,
        });
      } else {
        gap2.recordSuccess(
          `Inspected ${filesAnalyzed} artifact(s); produced ${dedupedFindings.length} deduplicated finding(s) and ${sbomComponents.length} SBOM component(s)`,
          engineToolId
        );
      }

      recordTool({
        invocationId: engineToolId,
        toolName: `Domain Engine (${input.domain})`,
        stage: run.telemetry.currentStage,
        status: pivotedFromCorruptedArchive ? "failed" : "succeeded",
        startedAt: new Date(engineStart).toISOString(),
        completedAt: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - engineStart),
        itemsProcessed: filesAnalyzed,
        findingsProduced: dedupedFindings.length,
        errorMessage: pivotedFromCorruptedArchive
          ? `Corrupted archive header in ${corruptedArchives.join(", ")}`
          : undefined,
      });

      domainWorker.status = "completed";
      domainWorker.currentTask = `Completed (${dedupedFindings.length} finding(s), ${sbomComponents.length} SBOM components)`;
      domainWorker.completedAt = new Date().toISOString();
      domainWorker.updatedAt = new Date().toISOString();
      upsertWorker(domainWorker);

      run.filesAnalyzed = filesAnalyzed;
      run.bytesAnalyzed = bytesAnalyzed;
      run.findings = dedupedFindings;
      run.sbomComponents = sbomComponents;
      run.binarySummaries = binarySummaries;
      run.summaryCounts = summarizeSeverityCounts(dedupedFindings);
      run.telemetry.verificationStates = deriveStaticVerificationStates(dedupedFindings);
      run.telemetry.gap1Candidates = buildGap1CandidateRecords(dedupedFindings);
      run.telemetry.gap1AlgorithmUsed = resolveAlgorithmSummary(dedupedFindings);
      run.telemetry.progressMeasured = true;
      run.telemetry.progressPercent = input.enableAiTriage ? 68 : 82;
      run.telemetry.currentStage = input.enableAiTriage
        ? "AI Remediation Triage"
        : "GAP-1 Prioritization & Evidence Hashing";

      emit(
        "gap1_ranked",
        `Ranked ${dedupedFindings.length} finding(s) using ${run.telemetry.gap1AlgorithmUsed} scoring`,
        run.telemetry.currentStage
      );
      for (const f of dedupedFindings.slice(0, 8)) {
        emit("finding_detected", `[${f.severity.toUpperCase()}] ${f.title} (${f.evidence.location})`, run.telemetry.currentStage, {
          findingId: f.id,
          severity: f.severity,
        });
      }
      saveState(state);

      await yieldTick(35);
      if (abortController.signal.aborted) {
        throw new Error("CANCELLED_BY_OPERATOR");
      }

      // Optional AI-assisted triage stage with budget & confidentiality enforcement
      if (input.enableAiTriage) {
        const aiRes = await runOptionalAiTriage(run, dedupedFindings, input.domain, emit, recordTool, gap2);
        if (aiRes.warning) {
          run.limitations.push(aiRes.warning);
        }
        run.aiProviderUsed = run.telemetry.aiUsage.providerLabel;
      } else {
        run.aiProviderUsed = "Deterministic Security Engine (Local)";
      }

      // Finalize GAP-2 stage & Stage 3 Evidence Verification (governed by evidence_verifier role)
      const verifierRole = resolveRoleAiConfig(state, "evidence_verifier").role;
      const finalizeToolId = `tool-verify-${crypto.randomBytes(3).toString("hex")}`;
      if (verifierRole.enabled) {
        const verifiedCount = dedupedFindings.filter((f) => verifyEvidenceIntegrity(f).valid).length;
        gap2.recordSuccess(
          `Verified SHA-256 evidence digests for ${verifiedCount}/${dedupedFindings.length} finding(s)`,
          finalizeToolId
        );
        recordTool({
          invocationId: finalizeToolId,
          toolName: "SHA-256 Evidence & GAP-1 Verifier",
          stage: "Finalization",
          status: "succeeded",
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
          durationMs: 2,
          itemsProcessed: dedupedFindings.length,
          findingsProduced: verifiedCount,
        });
      } else {
        gap2.recordSuccess("Evidence verifier stage disabled by role configuration", finalizeToolId);
        recordTool({
          invocationId: finalizeToolId,
          toolName: "SHA-256 Evidence & GAP-1 Verifier",
          stage: "Finalization",
          status: "skipped",
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
          durationMs: 1,
          itemsProcessed: 0,
          findingsProduced: 0,
        });
      }

      run.gap2Trace = [...gap2.trace];
      run.telemetry.gap2ExecutedPivots = gap2.executedPivots;
      run.telemetry.gap2AttemptedProbes = gap2.attemptedProbes;
      run.telemetry.currentStage = "Completed";
      run.telemetry.progressPercent = 100;
      run.status = "completed";
      run.completedAt = new Date().toISOString();
      run.durationMs = Math.max(1, Date.now() - startedAt);

      coordinatorWorker.status = "completed";
      coordinatorWorker.currentTask = `Completed (${dedupedFindings.length} findings, ${gap2.executedPivots} verified pivots)`;
      coordinatorWorker.completedAt = new Date().toISOString();
      coordinatorWorker.updatedAt = new Date().toISOString();
      upsertWorker(coordinatorWorker);

      emit(
        "run_completed",
        `Assessment completed in ${run.durationMs}ms: ${dedupedFindings.length} finding(s), ${sbomComponents.length} SBOM component(s), ${gap2.executedPivots} GAP-2 executed pivot(s).`,
        "Completed"
      );
      saveState(state);
      return run;
    } catch (err) {
      const cancelled = abortController.signal.aborted || (err instanceof Error && err.message === "CANCELLED_BY_OPERATOR");
      run.status = cancelled ? "cancelled" : "failed";
      run.completedAt = new Date().toISOString();
      run.durationMs = Math.max(1, Date.now() - startedAt);
      run.gap2Trace = [...gap2.trace];
      run.telemetry.gap2ExecutedPivots = gap2.executedPivots;
      run.telemetry.gap2AttemptedProbes = gap2.attemptedProbes;
      run.telemetry.currentStage = cancelled ? "Cancelled by Operator" : "Execution Error";
      run.telemetry.progressPercent = 100;
      const errMsg = cancelled
        ? "Assessment stopped by operator request."
        : err instanceof Error
          ? err.message
          : "Unexpected execution error.";
      if (!cancelled) {
        run.telemetry.errors.push(errMsg);
        run.limitations.push(errMsg);
      }
      coordinatorWorker.status = cancelled ? "cancelled" : "failed";
      coordinatorWorker.currentTask = errMsg;
      coordinatorWorker.completedAt = new Date().toISOString();
      upsertWorker(coordinatorWorker);
      emit(cancelled ? "run_stopped" : "error", errMsg);
      saveState(state);
      return run;
    } finally {
      unregisterActiveJob(runId);
    }
  })();

  return { run, completion };
}

export async function cancelAssessmentRun(
  runId: string,
  options?: { settlementTimeoutMs?: number }
): Promise<{
  ok: boolean;
  status?: string;
  error?: string;
  terminationFailed?: boolean;
}> {
  const state = loadState();
  const run = state.runs.find((r) => r.id === runId);
  const job = getActiveJob(runId);
  if (!run && !job) {
    return { ok: false, error: "Assessment run not found." };
  }
  const externalRunId = job?.externalStrixRunId || run?.telemetry?.strixExternalRunId;
  if (!job && run && run.status !== "running" && run.status !== "queued") {
    return { ok: false, error: `Assessment run "${runId}" is already in "${run.status}" state and cannot be stopped.` };
  }
  if (externalRunId) {
    const stopRes = await stopStrixGatewayRun(externalRunId);
    if (!stopRes.ok) {
      const errMsg =
        stopRes.error ||
        `Failed to terminate remote Python Strix worker for external run "${externalRunId}".`;
      if (run) {
        run.telemetry.errors.push(errMsg);
        const { emit } = createRunRecorder(run);
        emit("error", `Cancellation failed: ${errMsg}`, "Cancellation Control");
        saveState(state);
      }
      return {
        ok: false,
        status: "cancellation_failed",
        terminationFailed: true,
        error: errMsg,
      };
    }
  }
  if (job) {
    job.controller.abort();
    const settled = await waitForActiveJobSettlement(runId, options?.settlementTimeoutMs ?? 5000);
    if (!settled) {
      const errMsg = `Local worker for run "${runId}" did not settle within ${options?.settlementTimeoutMs ?? 5000}ms after abort signal; refusing to falsely report cancelled.`;
      if (run) {
        run.telemetry.errors.push(errMsg);
        run.telemetry.terminationReason = "local_worker_settlement_timeout";
        const { emit } = createRunRecorder(run);
        emit("error", errMsg, "Cancellation Control");
        saveState(state);
      }
      return {
        ok: false,
        status: "cancellation_failed",
        terminationFailed: true,
        error: errMsg,
      };
    }
    if (run && run.status !== "cancelled") {
      const now = new Date().toISOString();
      run.status = "cancelled";
      run.completedAt = run.completedAt || now;
      run.telemetry.resumable = true;
      run.telemetry.currentStage = "Cancelled by Operator";
      run.telemetry.activeWorkerCount = 0;
      saveState(state);
    }
    return { ok: true, status: "cancelled" };
  }
  // External run without local in-memory job handle, confirmed stopped at gateway
  if (run) {
    const now = new Date().toISOString();
    run.status = "cancelled";
    run.completedAt = now;
    run.telemetry.resumable = true;
    run.telemetry.currentStage = "Cancelled by Operator";
    run.telemetry.activeWorkerCount = 0;
    saveState(state);
  }
  return { ok: true, status: "cancelled" };
}

export interface EngagementCancellationResult {
  cancelledRunIds: string[];
  failedCancellationRunIds: Array<{ runId: string; error: string }>;
}

/**
 * Immediately terminates all queued or running assessments bound to a revoked,
 * archived, or scope-reduced engagement (both local workers — including AI Security
 * evaluations — and bridged Python Strix runs). Awaits worker settlement before
 * reporting cancelled and never falsely marks a run cancelled when termination fails.
 */
export async function cancelRunsForEngagement(
  engagementId: string,
  reason: string,
  options?: { settlementTimeoutMs?: number }
): Promise<EngagementCancellationResult> {
  const state = loadState();
  const cancelledRunIds: string[] = [];
  const failedCancellationRunIds: Array<{ runId: string; error: string }> = [];
  const now = new Date().toISOString();
  let stateDirty = false;
  const settlementTimeoutMs = options?.settlementTimeoutMs ?? 5000;

  // Include both persisted running/queued runs AND any active job registered under this engagementId
  const candidateRunIds = new Set<string>();
  for (const run of state.runs) {
    if (run.engagementId === engagementId && (run.status === "running" || run.status === "queued")) {
      candidateRunIds.add(run.id);
    }
  }
  for (const job of listActiveJobsForEngagement(engagementId)) {
    candidateRunIds.add(job.runId);
  }

  for (const runId of candidateRunIds) {
    const run = state.runs.find((r) => r.id === runId);
    const job = getActiveJob(runId);
    const externalRunId = job?.externalStrixRunId || run?.telemetry?.strixExternalRunId;
    if (externalRunId) {
      const stopRes = await stopStrixGatewayRun(externalRunId);
      if (!stopRes.ok) {
        const errMsg =
          stopRes.error ||
          `Failed to terminate Python Strix worker for external run "${externalRunId}".`;
        if (run) {
          run.telemetry.errors.push(errMsg);
          run.telemetry.terminationReason = `worker_termination_failed: ${errMsg}`;
          const { emit } = createRunRecorder(run);
          emit(
            "error",
            `Authorization enforcement failed to terminate remote worker for run "${runId}": ${errMsg}`,
            "Scope Enforcement"
          );
          stateDirty = true;
        }
        failedCancellationRunIds.push({ runId, error: errMsg });
        continue;
      }
    }

    if (job) {
      job.controller.abort();
      const settled = await waitForActiveJobSettlement(runId, settlementTimeoutMs);
      if (!settled) {
        const errMsg = `Local worker for run "${runId}" failed to settle within ${settlementTimeoutMs}ms during authorization enforcement (${reason}).`;
        if (run) {
          run.telemetry.errors.push(errMsg);
          run.telemetry.terminationReason = `worker_termination_failed: ${errMsg}`;
          const { emit } = createRunRecorder(run);
          emit("error", errMsg, "Scope Enforcement");
          stateDirty = true;
        }
        failedCancellationRunIds.push({ runId, error: errMsg });
        continue;
      }
    }

    if (run) {
      run.status = "cancelled";
      run.completedAt = run.completedAt || now;
      run.telemetry.resumable = false;
      run.telemetry.terminationReason = `scope_enforced: ${reason}`;
      run.telemetry.currentStage = "Cancelled (Authorization Revoked / Scope Reduced)";
      run.telemetry.activeWorkerCount = 0;
      for (const w of run.telemetry.workers) {
        if (w.status === "running") {
          w.status = "cancelled";
          w.currentTask = reason;
          w.completedAt = now;
        }
      }
      const { emit } = createRunRecorder(run);
      emit("run_stopped", `Immediate authorization enforcement: ${reason}`, "Scope Enforcement");
      stateDirty = true;
    }
    cancelledRunIds.push(runId);
  }

  if (stateDirty) {
    saveState(state);
  }
  return { cancelledRunIds, failedCancellationRunIds };
}

function attachBackgroundStrixPoller(run: AssessmentRun, externalRunId: string): void {
  if (getActiveJob(run.id)) return;
  const abortController = new AbortController();
  registerActiveJob(run.id, abortController, { engagementId: run.engagementId });
  attachExternalStrixRunId(run.id, externalRunId);

  const { emit, upsertWorker } = createRunRecorder(run);
  const seenStrixEventKeys = new Set<string>(
    run.telemetry.events.map((e) => `${e.timestamp || ""}|${e.type}|${e.message}`)
  );
  const lastAccountedLlmUsage = {
    requests: run.telemetry.aiUsage.requests || 0,
    promptTokens: run.telemetry.aiUsage.promptTokens || 0,
    completionTokens: run.telemetry.aiUsage.completionTokens || 0,
    estimatedCostUsd: run.telemetry.aiUsage.estimatedCostUsd || 0,
  };
  const baseGap2Trace = [...run.gap2Trace];

  void (async () => {
    let consecutivePollErrors = 0;
    try {
      while (!abortController.signal.aborted) {
        await yieldTick(1500);
        if (abortController.signal.aborted) break;
        const snap = await pollStrixGatewayRun(externalRunId, run.targetSummary);
        if (!snap.ok) {
          consecutivePollErrors += 1;
          if (consecutivePollErrors >= 3) {
            run.status = "failed";
            run.telemetry.resumable = true;
            run.telemetry.terminationReason = "gateway_unreachable_during_monitoring";
            run.telemetry.errors.push(snap.error || "Lost connection to Python Strix Gateway.");
            run.completedAt = new Date().toISOString();
            emit("error", snap.error || "Lost connection to Python Strix Gateway.");
            saveState(loadState());
            break;
          }
          continue;
        }
        consecutivePollErrors = 0;
        applyStrixSnapshotToRun({
          run,
          snap,
          baseGap2Trace,
          emit,
          upsertWorker,
          seenStrixEventKeys,
          lastAccountedLlmUsage,
        });
        if (snap.isTerminal) {
          run.status = snap.status;
          run.completedAt = new Date().toISOString();
          run.telemetry.progressPercent = 100;
          if (snap.status === "completed") {
            run.dynamicVerificationStatus = "verified_dynamic";
          }
          emit(
            snap.status === "cancelled" ? "run_stopped" : "run_completed",
            `Recovered/resumed Strix run finished (${run.status}, ${run.findings.length} finding(s)).`
          );
          saveState(loadState());
          break;
        }
        scheduleSaveState(loadState());
      }
      if (abortController.signal.aborted && run.status === "running") {
        const stopRes = await stopStrixGatewayRun(externalRunId);
        if (!stopRes.ok) {
          const termErr =
            stopRes.error || `Failed to terminate resumed Strix worker for "${externalRunId}".`;
          run.status = "failed";
          run.telemetry.resumable = false;
          run.telemetry.terminationReason = "worker_termination_failed";
          run.telemetry.currentStage = "Cancellation Failed (Remote Worker Stop Unconfirmed)";
          run.telemetry.errors.push(termErr);
          run.completedAt = new Date().toISOString();
          emit("error", termErr);
          saveState(loadState());
        } else {
          run.status = "cancelled";
          run.telemetry.resumable = true;
          run.telemetry.currentStage = "Cancelled by Operator";
          run.completedAt = new Date().toISOString();
          emit("run_stopped", "Stopped resumed Strix run by operator request.");
          saveState(loadState());
        }
      }
    } finally {
      unregisterActiveJob(run.id);
    }
  })();
}

/**
 * Startup interrupted execution recovery (AI-VAPT 2.3):
 * - For external Python Strix runs left in "running"/"queued" across a Node restart,
 *   queries the Python Strix Gateway to either reattach live monitoring or record final/resumable state.
 * - For orphaned local static runs left in "running"/"queued", transitions them cleanly to
 *   "failed" with terminationReason="interrupted_on_server_restart" and activeWorkerCount=0.
 */
export async function recoverInterruptedRunsOnStartup(): Promise<{
  checked: number;
  reattached: number;
  recoveredTerminal: number;
  markedInterrupted: number;
}> {
  const state = loadState();
  let checked = 0;
  let reattached = 0;
  let recoveredTerminal = 0;
  let markedInterrupted = 0;

  for (const run of state.runs) {
    if (run.status !== "running" && run.status !== "queued") continue;
    if (getActiveJob(run.id)) continue;
    checked += 1;

    const externalRunId = run.telemetry?.strixExternalRunId;
    if (externalRunId) {
      const snap = await pollStrixGatewayRun(externalRunId, run.targetSummary);
      if (snap.ok) {
        const { emit, upsertWorker } = createRunRecorder(run);
        applyStrixSnapshotToRun({
          run,
          snap,
          baseGap2Trace: run.gap2Trace,
          emit,
          upsertWorker,
          seenStrixEventKeys: new Set(),
          lastAccountedLlmUsage: {
            requests: run.telemetry.aiUsage.requests || 0,
            promptTokens: run.telemetry.aiUsage.promptTokens || 0,
            completionTokens: run.telemetry.aiUsage.completionTokens || 0,
            estimatedCostUsd: run.telemetry.aiUsage.estimatedCostUsd || 0,
          },
        });
        run.telemetry.interruptedRecovered = true;
        if (!snap.isTerminal) {
          run.status = snap.status;
          attachBackgroundStrixPoller(run, externalRunId);
          reattached += 1;
        } else {
          run.status = snap.status;
          run.completedAt = run.completedAt || new Date().toISOString();
          run.telemetry.activeWorkerCount = 0;
          recoveredTerminal += 1;
        }
        continue;
      }

      // Gateway unreachable on restart: mark cleanly interrupted and resumable once gateway returns
      run.status = "failed";
      run.completedAt = new Date().toISOString();
      run.telemetry.interruptedRecovered = true;
      run.telemetry.resumable = true;
      run.telemetry.terminationReason = "interrupted_on_server_restart";
      run.telemetry.currentStage = "Interrupted (Reconnection Pending — Resumable)";
      run.telemetry.activeWorkerCount = 0;
      run.telemetry.errors.push(
        `Console restarted while Strix run "${externalRunId}" was active and Python Gateway was unreachable.`
      );
      markedInterrupted += 1;
      continue;
    }

    // Local static run orphaned by server restart
    run.status = "failed";
    run.completedAt = new Date().toISOString();
    run.telemetry.interruptedRecovered = true;
    run.telemetry.resumable = false;
    run.telemetry.terminationReason = "interrupted_on_server_restart";
    run.telemetry.currentStage = "Interrupted (Server Restarted)";
    run.telemetry.activeWorkerCount = 0;
    for (const w of run.telemetry.workers) {
      if (w.status === "running") {
        w.status = "failed";
        w.completedAt = run.completedAt;
      }
    }
    run.telemetry.errors.push("Server restarted while local assessment was active.");
    markedInterrupted += 1;
  }

  if (checked > 0) {
    saveState(state);
  }
  return { checked, reattached, recoveredTerminal, markedInterrupted };
}

/**
 * Resumes a paused, interrupted, partial, or aborted external Python Strix run via
 * `POST /runs/{external_run_id}/resume` with optional provider/model/turn overrides
 * and reattaches live telemetry polling.
 */
export async function resumeAssessmentRun(
  runId: string,
  options?: {
    providerId?: string;
    modelOverride?: string;
    maxTurns?: number;
    extraTurns?: number;
  }
): Promise<{ ok: boolean; run?: AssessmentRun; error?: string }> {
  const state = loadState();
  const run = state.runs.find((r) => r.id === runId);
  if (!run) {
    return { ok: false, error: "Assessment run not found." };
  }
  if (getActiveJob(runId)) {
    return { ok: false, error: `Assessment run "${runId}" is already actively executing.` };
  }
  const externalRunId = run.telemetry?.strixExternalRunId;
  if (!externalRunId) {
    return {
      ok: false,
      error: "Resume is only supported for bridged Python Strix dynamic/lightweight runs. Start a new assessment for local static runs.",
    };
  }
  if (run.status === "completed") {
    return { ok: false, error: "Completed assessment runs cannot be resumed." };
  }

  // Re-verify engagement authorization and target scope before resuming (fail closed on revoked/expired/invalid scope)
  const engagement = state.engagements.find((e) => e.id === run.engagementId);
  if (!engagement || engagement.status !== "approved") {
    return {
      ok: false,
      error: `Resume blocked: engagement "${engagement?.name || run.engagementId}" is no longer approved (${engagement?.status || "missing"}).`,
    };
  }
  const nowMs = Date.now();
  const validFromMs = engagement.validFrom ? Date.parse(engagement.validFrom) : Number.NaN;
  const validUntilMs = engagement.validUntil ? Date.parse(engagement.validUntil) : Number.NaN;
  if (!Number.isFinite(validFromMs) || !Number.isFinite(validUntilMs) || validUntilMs <= validFromMs) {
    return {
      ok: false,
      error: `Resume blocked: engagement "${engagement.name}" has missing, malformed, or inverted validity dates.`,
    };
  }
  if (nowMs < validFromMs || nowMs > validUntilMs) {
    return {
      ok: false,
      error: `Resume blocked: engagement "${engagement.name}" is outside its active authorization validity window.`,
    };
  }
  if (/^https?:\/\//i.test(run.targetSummary)) {
    const scopeCheck = validateTargetAgainstEngagement(run.targetSummary, engagement, {
      isAutomatedScan: run.executionKind === "strix_dynamic_web" || run.executionKind === "strix_lightweight_web",
    });
    if (!scopeCheck.allowed) {
      return {
        ok: false,
        error: `Resume blocked by scope policy: ${scopeCheck.reason}`,
      };
    }
  }

  const coordinatorConfig = resolveRoleAiConfig(state, "coordinator");
  const requestedProvider = options?.providerId
    ? state.aiProviders.find((p) => p.id === options.providerId)
    : undefined;
  const dispatchProvider = requestedProvider || coordinatorConfig.provider;
  if (dispatchProvider) {
    const policyCheck = checkProviderPolicyAndBudget(dispatchProvider, state.confidentiality);
    if (!policyCheck.allowed) {
      return { ok: false, error: policyCheck.reason || "AI policy or monthly budget cap blocked resume." };
    }
  }
  const apiKey =
    dispatchProvider && dispatchProvider.provider !== "ollama"
      ? getProviderCredentialWithSource(dispatchProvider.id).apiKey
      : undefined;

  // Synchronize current engagement policy to Python Strix Gateway before resuming (fail closed on sync error)
  const engSync = await syncEngagementToStrixGateway(engagement);
  if (!engSync.synced) {
    return {
      ok: false,
      error: `Resume blocked: failed to synchronize engagement "${engagement.name}" with Python Strix Gateway (${engSync.detail}).`,
    };
  }

  const effectiveModel = options?.modelOverride?.trim() || dispatchProvider?.model;
  const res = await resumeStrixGatewayRun(externalRunId, {
    provider: dispatchProvider,
    modelOverride: effectiveModel,
    providerApiKey: apiKey,
    maxTurns: options?.maxTurns,
    currentMaxTurns: run.telemetry.maxTurns,
    extraTurns: options?.extraTurns,
  });
  if (!res.ok) {
    return { ok: false, error: res.error || "Python Strix Gateway rejected resume request." };
  }

  run.status = "running";
  run.completedAt = undefined;
  run.telemetry.resumable = false;
  if (typeof options?.maxTurns === "number" && options.maxTurns > 0) {
    run.telemetry.maxTurns = Math.min(1000, Math.round(options.maxTurns));
  } else if (typeof options?.extraTurns === "number" && options.extraTurns > 0) {
    run.telemetry.maxTurns = Math.min(1000, (run.telemetry.maxTurns ?? 50) + Math.round(options.extraTurns));
  }
  if (dispatchProvider && effectiveModel) {
    run.aiProviderUsed = `${dispatchProvider.name} (${effectiveModel})`;
    run.telemetry.aiUsage.providerId = dispatchProvider.id;
    run.telemetry.aiUsage.providerLabel = run.aiProviderUsed;
    run.telemetry.aiUsage.model = effectiveModel;
  }
  run.telemetry.currentStage = "Resumed on Local Python Strix Gateway";
  const { emit } = createRunRecorder(run);
  emit(
    "stage_changed",
    `Resumed external Python Strix run ${externalRunId}${dispatchProvider ? ` using ${dispatchProvider.name} (${effectiveModel})` : ""}`,
    "Resumed"
  );
  saveState(state);

  attachBackgroundStrixPoller(run, externalRunId);
  return { ok: true, run };
}

/**
 * Synchronous-await helper preserving backward compatibility for tests and CLI callers.
 */
export async function executeAssessment(input: RunAssessmentInput): Promise<AssessmentRun> {
  const { completion } = await startAssessmentAsync(input);
  return completion;
}
