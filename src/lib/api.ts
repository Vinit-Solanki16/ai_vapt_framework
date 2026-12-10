import type {
  AgentRoleConfig,
  AgentRoleId,
  AiAssessmentMode,
  AiProviderConfig,
  AiTargetCategory,
  AiTargetProfile,
  AntigravityAuthMethod,
  AntigravityEscalationPolicy,
  AntigravityExecutionMode,
  AntigravityReasoningLevel,
  AntigravityStatusSnapshot,
  AssessmentDomain,
  AssessmentRun,
  AssistantContextRef,
  AssistantDiagnosticId,
  AssistantDiagnosticResult,
  AssistantMessage,
  AssistantOperationType,
  AssistantPendingChange,
  AssistantPendingOperation,
  AssistantSession,
  AssistantToolCallRecord,
  AuthSessionInfo,
  BugBountyStageId,
  BugBountyStageStatus,
  ConfidentialityConfig,
  DisclosureSubmission,
  EngagementAssetRecord,
  EngagementEffectiveScopePreview,
  EngagementRecord,
  LiveTelemetryEvent,
  ReadinessResponse,
  RemediationStatus,
  ReportImportApiResponse,
  ReportImportFormat,
  RunComparisonResult,
  RunLiveTelemetry,
  ToolInventoryResponse,
  TriageRetestRecord,
  TriageRetestStatus,
  UnifiedFinding,
  VerificationStatus,
} from "../types/platform";

export interface DomainCatalogItem {
  id: AssessmentDomain;
  title: string;
  shortLabel: string;
  description: string;
  acceptedInputs: string;
  executionMode: "Local Static & Parser" | "Strix Dynamic Bridge + Static Review";
  defaultFileName: string;
}

export const DOMAIN_CATALOG: DomainCatalogItem[] = [
  {
    id: "source_code",
    title: "Source-Code & Repository Security",
    shortLabel: "Source Code",
    description: "Multi-language SAST, secret detection, SCA vulnerability matching, and CycloneDX 1.5 SBOM generation.",
    acceptedInputs: ".zip archives, .py, .js, .ts, .java, .go, .php, package.json, requirements.txt, pom.xml",
    executionMode: "Local Static & Parser",
    defaultFileName: "service.py",
  },
  {
    id: "web_vapt",
    title: "Web Application VAPT",
    shortLabel: "Web VAPT",
    description: "Bridged Python Strix multi-agent dynamic Web VAPT (requires Docker + Gateway) or explicit static web/config posture review.",
    acceptedInputs: "Authorized local/lab URLs (dynamic) or web configs/bundles (static review)",
    executionMode: "Strix Dynamic Bridge + Static Review",
    defaultFileName: "server_config.js",
  },
  {
    id: "api_security",
    title: "API Security (REST & GraphQL)",
    shortLabel: "API Security",
    description: "OpenAPI 3.x / Swagger 2.0 & GraphQL SDL posture analysis for missing auth, cleartext servers, and sensitive parameters.",
    acceptedInputs: "openapi.yaml, swagger.json, schema.graphql",
    executionMode: "Local Static & Parser",
    defaultFileName: "openapi.yaml",
  },
  {
    id: "bug_bounty",
    title: "Bug Bounty & Disclosure Assessment",
    shortLabel: "Bug Bounty",
    description: "Policy-governed assessment honoring program exclusions, rate limits, deduplication, and human-reviewed disclosure drafts.",
    acceptedInputs: "Authorized scope artifacts, API contracts, web configurations",
    executionMode: "Local Static & Parser",
    defaultFileName: "target_review.yaml",
  },
  {
    id: "desktop_software",
    title: "Desktop Software Security",
    shortLabel: "Desktop",
    description: "Windows PE, Linux ELF, and macOS Mach-O static hardening inspection (ASLR/PIE, DEP/NX, code signing) and source review.",
    acceptedInputs: ".exe, .dll, .elf, .dylib, Mach-O binaries, desktop source archives",
    executionMode: "Local Static & Parser",
    defaultFileName: "client_updater.py",
  },
  {
    id: "mobile_app",
    title: "Mobile Application Security",
    shortLabel: "Mobile App",
    description: "Android APK/AndroidManifest.xml and iOS IPA/Info.plist static inspection covering permissions, ATS, backups, and storage.",
    acceptedInputs: ".apk, .ipa, .zip, AndroidManifest.xml, Info.plist, .entitlements, .swift, .kt",
    executionMode: "Local Static & Parser",
    defaultFileName: "AndroidManifest.xml",
  },
  {
    id: "binary_firmware",
    title: "Binary & Firmware Static Analysis",
    shortLabel: "Binary / Firmware",
    description: "Non-executing binary format detection, Shannon entropy profiling, compiler hardening checks, and SHA-256/SHA-512 integrity.",
    acceptedInputs: ".elf, .bin, .exe, .so, SquashFS, U-Boot uImage, firmware archives",
    executionMode: "Local Static & Parser",
    defaultFileName: "firmware.bin",
  },
  {
    id: "container_supply_chain",
    title: "Container & Supply-Chain Security",
    shortLabel: "Container / SBOM",
    description: "Dockerfile and docker-compose hardening audits paired with lockfile SCA and CycloneDX 1.5 SBOM export.",
    acceptedInputs: "Dockerfile, docker-compose.yml, requirements.txt, package.json",
    executionMode: "Local Static & Parser",
    defaultFileName: "Dockerfile",
  },
  {
    id: "cloud_iac",
    title: "Cloud & Infrastructure-as-Code",
    shortLabel: "Cloud & IaC",
    description: "Read-only Terraform, Kubernetes, and AWS IAM policy auditing for public exposure, wildcard IAM, and privileged pods.",
    acceptedInputs: "main.tf, iam_policy.json, deployment.yaml, k8s manifests",
    executionMode: "Local Static & Parser",
    defaultFileName: "main.tf",
  },
  {
    id: "ai_security",
    title: "AI & Machine-Learning Security",
    shortLabel: "AI Security",
    description:
      "LLM, RAG, Agentic, MCP, inference infrastructure, and zero-execution Pickle/Keras/ONNX/GGUF model security mapped to OWASP LLM, Agentic AI, MITRE ATLAS & NIST AI RMF.",
    acceptedInputs: ".py, mcp.json, .pkl, .pt, .h5, .onnx, .safetensors, .gguf, requirements.txt",
    executionMode: "Local Static & Parser",
    defaultFileName: "rag_agent_service.py",
  },
  {
    id: "devsecops",
    title: "DevSecOps & CI/CD Pipeline Security",
    shortLabel: "DevSecOps",
    description: "GitHub Actions workflow auditing for write-all tokens, unpinned actions, pull_request_target misuse, and script injection.",
    acceptedInputs: ".github/workflows/*.yml, .gitlab-ci.yml, PR code diffs",
    executionMode: "Local Static & Parser",
    defaultFileName: "workflow.yml",
  },
];

export function domainLabel(domain: AssessmentDomain): string {
  return DOMAIN_CATALOG.find((d) => d.id === domain)?.shortLabel ?? domain;
}

// Strictly in-memory session token (NEVER written to localStorage or sessionStorage)
let sessionBearerToken: string | null = null;

export function setSessionBearerToken(token: string | null): void {
  sessionBearerToken = token ? token.trim() : null;
}

export function getSessionBearerToken(): string | null {
  return sessionBearerToken;
}

function buildAuthHeaders(extra?: HeadersInit): Record<string, string> {
  const headers: Record<string, string> = {
    "X-Requested-With": "AI-VAPT-UI",
  };
  if (extra) {
    if (extra instanceof Headers) {
      extra.forEach((v, k) => {
        headers[k] = v;
      });
    } else if (Array.isArray(extra)) {
      for (const [k, v] of extra) headers[k] = v;
    } else {
      Object.assign(headers, extra);
    }
  }
  if (sessionBearerToken) {
    headers.Authorization = `Bearer ${sessionBearerToken}`;
  }
  return headers;
}

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    ...init,
    headers: buildAuthHeaders(init?.headers),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error((data as { error?: string }).error || `Request failed with status ${resp.status}`);
  }
  return data as T;
}

export interface StreamRunCallbacks {
  onSnapshot?: (run: AssessmentRun) => void;
  onTelemetry?: (payload: {
    event: LiveTelemetryEvent;
    runStatus: AssessmentRun["status"];
    telemetry: RunLiveTelemetry;
    run?: AssessmentRun;
  }) => void;
  onDone?: (payload: { runId: string; status: AssessmentRun["status"] }) => void;
  onError?: (err: Error) => void;
}

/**
 * Streams live SSE telemetry over authenticated fetch() so Bearer tokens are
 * sent in Authorization headers rather than URL query parameters.
 */
export function openRunTelemetryStream(runId: string, callbacks: StreamRunCallbacks): () => void {
  const controller = new AbortController();

  (async () => {
    try {
      const resp = await fetch(`/api/v2/runs/${encodeURIComponent(runId)}/stream`, {
        method: "GET",
        headers: buildAuthHeaders({ Accept: "text/event-stream" }),
        signal: controller.signal,
      });
      if (!resp.ok || !resp.body) {
        throw new Error(`Telemetry stream failed (HTTP ${resp.status})`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (!controller.signal.aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let boundary = buffer.indexOf("\n\n");
        while (boundary !== -1) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          boundary = buffer.indexOf("\n\n");

          let eventName = "message";
          const dataLines: string[] = [];
          for (const line of frame.split("\n")) {
            if (line.startsWith(":")) continue;
            if (line.startsWith("event:")) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith("data:")) {
              dataLines.push(line.slice(5).trim());
            }
          }

          if (dataLines.length === 0) continue;
          try {
            const parsed = JSON.parse(dataLines.join("\n"));
            if (eventName === "snapshot" && parsed.run) {
              callbacks.onSnapshot?.(parsed.run as AssessmentRun);
            } else if (eventName === "telemetry") {
              callbacks.onTelemetry?.(parsed);
            } else if (eventName === "done") {
              callbacks.onDone?.(parsed);
            }
          } catch {
            // Ignore malformed frame
          }
        }
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        callbacks.onError?.(err instanceof Error ? err : new Error("Stream disconnected"));
      }
    }
  })();

  return () => {
    controller.abort();
  };
}

export const api = {
  // Auth & RBAC
  getAuthStatus: () => jsonFetch<AuthSessionInfo>("/api/v2/auth/status"),
  bootstrapAdmin: (passcode: string, enforceImmediately = true) =>
    jsonFetch<{ token: string; userId: string; role: string; auth: AuthSessionInfo }>(
      "/api/v2/auth/bootstrap",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passcode, enforceImmediately }),
      }
    ),
  loginOperator: (passcode: string) =>
    jsonFetch<{ token: string; userId: string; role: string }>("/api/v2/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passcode }),
    }),
  logoutOperator: () => jsonFetch<{ ok: boolean }>("/api/v2/auth/logout", { method: "POST" }),
  updateAuthPolicy: (requireAuth: boolean) =>
    jsonFetch<{ ok: boolean; auth: AuthSessionInfo }>("/api/v2/auth/policy", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ requireAuth }),
    }),

  // Core Data
  getRuns: () => jsonFetch<{ runs: AssessmentRun[] }>("/api/v2/runs"),
  getRun: (runId: string) => jsonFetch<{ run: AssessmentRun }>(`/api/v2/runs/${encodeURIComponent(runId)}`),
  getEngagements: () => jsonFetch<{ engagements: EngagementRecord[] }>("/api/v2/engagements"),
  getDisclosures: () => jsonFetch<{ disclosures: DisclosureSubmission[] }>("/api/v2/disclosures"),
  getReadiness: (forceRefresh = false) =>
    jsonFetch<ReadinessResponse>(`/api/v2/readiness${forceRefresh ? "?refresh=1" : ""}`),
  getAiProviders: () =>
    jsonFetch<{
      providers: AiProviderConfig[];
      agentRoles: AgentRoleConfig[];
      confidentiality: ConfidentialityConfig;
    }>("/api/v2/ai/providers"),

  getAgentRoles: () => jsonFetch<{ agentRoles: AgentRoleConfig[] }>("/api/v2/ai/roles"),

  getFixtureMeta: (domain: AssessmentDomain) =>
    jsonFetch<{
      id: string;
      domain: AssessmentDomain;
      label: string;
      description: string;
      targetSummary: string;
      fileNames: string[];
    }>(`/api/v2/fixtures/${domain}`),

  // Live Async Assessment Lifecycle
  startAssessment: (formData: FormData) =>
    jsonFetch<{ run: AssessmentRun }>("/api/v2/assessments/start", {
      method: "POST",
      body: formData,
    }),

  runAssessment: (formData: FormData) =>
    jsonFetch<{ run: AssessmentRun }>("/api/v2/assessments/run", {
      method: "POST",
      body: formData,
    }),

  cancelRun: (runId: string) =>
    jsonFetch<{ ok: boolean; status?: string }>(`/api/v2/runs/${encodeURIComponent(runId)}/cancel`, {
      method: "POST",
    }),

  resumeRun: (
    runId: string,
    options?:
      | number
      | {
          providerId?: string;
          modelOverride?: string;
          maxTurns?: number;
          extraTurns?: number;
        }
  ) => {
    const body =
      typeof options === "number"
        ? { extraTurns: options }
        : options || {};
    return jsonFetch<{ ok: boolean; run?: AssessmentRun }>(
      `/api/v2/runs/${encodeURIComponent(runId)}/resume`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }
    );
  },

  deleteRun: (runId: string) =>
    jsonFetch<{ ok: boolean; deletedRunId: string }>(`/api/v2/runs/${encodeURIComponent(runId)}`, {
      method: "DELETE",
    }),

  createEngagement: (payload: Partial<EngagementRecord>) =>
    jsonFetch<{
      engagement: EngagementRecord;
      preview?: EngagementEffectiveScopePreview;
      gatewaySync?: { synced: boolean; detail: string };
    }>("/api/v2/engagements", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updateEngagement: (
    id: string,
    payload: Partial<EngagementRecord> & { authorizationNote?: string; actor?: string }
  ) =>
    jsonFetch<{
      engagement: EngagementRecord;
      preview?: EngagementEffectiveScopePreview;
      cancelledRunIds?: string[];
      failedCancellationRunIds?: Array<{ runId: string; error: string }>;
      gatewaySync?: { synced: boolean; detail: string };
    }>(`/api/v2/engagements/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  duplicateEngagement: (id: string, payload?: { name?: string; actor?: string }) =>
    jsonFetch<{
      engagement: EngagementRecord;
      preview?: EngagementEffectiveScopePreview;
      gatewaySync?: { synced: boolean; detail: string };
    }>(`/api/v2/engagements/${encodeURIComponent(id)}/duplicate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    }),

  revokeEngagement: (id: string, payload?: { reason?: string; actor?: string }) =>
    jsonFetch<{
      engagement: EngagementRecord;
      preview?: EngagementEffectiveScopePreview;
      cancelledRunIds?: string[];
      failedCancellationRunIds?: Array<{ runId: string; error: string }>;
      gatewaySync?: { synced: boolean; detail: string };
    }>(`/api/v2/engagements/${encodeURIComponent(id)}/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    }),

  deleteEngagement: (id: string) =>
    jsonFetch<{
      ok: boolean;
      deletedEngagementId: string;
      cancelledRunIds?: string[];
      failedCancellationRunIds?: Array<{ runId: string; error: string }>;
      gatewaySync?: { synced: boolean; detail: string };
    }>(`/api/v2/engagements/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  getEngagementPreview: (id: string) =>
    jsonFetch<{ preview: EngagementEffectiveScopePreview }>(
      `/api/v2/engagements/${encodeURIComponent(id)}/preview`
    ),

  exportEngagement: (id: string) =>
    jsonFetch<{ schema: string; exportedAt: string; profile: Record<string, unknown> }>(
      `/api/v2/engagements/${encodeURIComponent(id)}/export`
    ),

  importEngagement: (payload: unknown, actor = "Workspace Operator") =>
    jsonFetch<{
      engagement: EngagementRecord;
      preview?: EngagementEffectiveScopePreview;
      gatewaySync?: { synced: boolean; detail: string };
    }>("/api/v2/engagements/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload, actor }),
    }),

  validateScope: (payload: { target: string; engagementId: string; isAutomatedScan: boolean }) =>
    jsonFetch<{
      allowed: boolean;
      reason: string;
      normalizedHost?: string;
      matchedAsset?: string;
      excludedBy?: string;
      ssrfBlocked?: boolean;
    }>("/api/v2/scope/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updateFinding: (
    runId: string,
    findingId: string,
    payload: {
      verificationStatus?: VerificationStatus;
      remediationStatus?: RemediationStatus;
      humanReviewedBy?: string;
      notes?: string;
    }
  ) =>
    jsonFetch<{ finding: UnifiedFinding; evidenceIntegrityValid: boolean }>(
      `/api/v2/runs/${runId}/findings/${findingId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  verifyEvidence: (runId: string, findingId: string) =>
    jsonFetch<{
      findingId: string;
      sha256: string;
      valid: boolean;
      localEnvelopeValid?: boolean;
      originalHashPreserved?: boolean;
      originalEvidenceHash?: string;
      originalEvidenceHashType?: string;
      verifiedAt: string;
    }>(`/api/v2/runs/${runId}/findings/${findingId}/verify`),

  compareRuns: (baselineId: string, targetId: string) =>
    jsonFetch<RunComparisonResult>(`/api/v2/runs/compare/${baselineId}/${targetId}`),

  createDisclosure: (payload: { runId: string; findingId: string; engagementId?: string }) =>
    jsonFetch<{ disclosure: DisclosureSubmission }>("/api/v2/disclosures", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updateDisclosure: (
    id: string,
    payload: {
      humanApproved?: boolean;
      approvedBy?: string;
      status?: DisclosureSubmission["status"];
      draftMarkdown?: string;
    }
  ) =>
    jsonFetch<{ disclosure: DisclosureSubmission }>(`/api/v2/disclosures/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updateProvider: (
    id: string,
    payload: {
      baseUrl?: string;
      model?: string;
      contextWindow?: number;
      monthlyBudgetUsd?: number;
      isActive?: boolean;
      apiKey?: string;
      persistEncrypted?: boolean;
      clearApiKey?: boolean;
      resetSpend?: boolean;
    }
  ) =>
    jsonFetch<{
      provider: AiProviderConfig;
      warning?: string;
      gatewaySync?: { synced: boolean; detail: string };
    }>(`/api/v2/ai/providers/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updateAgentRole: (
    id: AgentRoleId,
    payload: {
      enabled?: boolean;
      providerId?: string;
      modelOverride?: string;
      reasoningEffort?: "low" | "medium" | "high";
      maxTokensPerCall?: number;
      maxTurns?: number;
      systemDirective?: string;
    }
  ) =>
    jsonFetch<{
      role: AgentRoleConfig;
      gatewaySync?: { synced: boolean; detail: string };
    }>(`/api/v2/ai/roles/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  testProvider: (id: string, mode: "connectivity" | "inference" = "connectivity") =>
    jsonFetch<{
      reachable: boolean;
      inferenceVerified: boolean;
      status: string;
      message: string;
      latencyMs?: number;
      provider: AiProviderConfig;
    }>(`/api/v2/ai/providers/${id}/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode }),
    }),

  discoverProviderModels: (id: string) =>
    jsonFetch<{
      ok: boolean;
      models: Array<{ id: string; name?: string; free?: boolean; contextLength?: number }>;
      httpStatus?: number;
      latencyMs?: number;
      message: string;
    }>(`/api/v2/ai/providers/${encodeURIComponent(id)}/models`, {
      method: "POST",
    }),

  verifyProviderTools: (id: string) =>
    jsonFetch<{
      ok: boolean;
      supported: boolean;
      httpStatus?: number;
      latencyMs?: number;
      toolCallObserved: boolean;
      message: string;
      provider: AiProviderConfig;
    }>(`/api/v2/ai/providers/${encodeURIComponent(id)}/verify-tools`, {
      method: "POST",
    }),

  updateConfidentiality: (payload: Partial<ConfidentialityConfig>) =>
    jsonFetch<{ confidentiality: ConfidentialityConfig }>("/api/v2/ai/confidentiality", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  previewRedaction: (text: string) =>
    jsonFetch<{ redactedText: string; redactionCount: number; categoriesTriggered: string[] }>(
      "/api/v2/ai/confidentiality/preview",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      }
    ),

  fetchExportText: async (runId: string, format: string): Promise<string> => {
    const resp = await fetch(`/api/v2/runs/${encodeURIComponent(runId)}/export/${format}`, {
      headers: buildAuthHeaders(),
    });
    if (!resp.ok) throw new Error(`Export failed (${resp.status})`);
    return resp.text();
  },

  // Unified Security Tool Manager & Report Importers
  getSecurityTools: (forceRefresh = false, engagementId?: string) => {
    const params = new URLSearchParams();
    if (forceRefresh) params.set("refresh", "1");
    if (engagementId) params.set("engagementId", engagementId);
    const qs = params.toString();
    return jsonFetch<ToolInventoryResponse>(`/api/v2/tools${qs ? `?${qs}` : ""}`);
  },

  verifySecurityTool: (toolId: string) =>
    jsonFetch<{
      ok: boolean;
      toolId: string;
      status: string;
      verificationKind: "functional_fixture" | "version_probe_only" | "none";
      functionallyVerified: boolean;
      detail: string;
      verifiedAt: string;
    }>(`/api/v2/tools/${encodeURIComponent(toolId)}/verify`, {
      method: "POST",
    }),

  importToolReport: (payload: {
    format: ReportImportFormat;
    content: string;
    sourceFileName: string;
    engagementId: string;
    domain?: AssessmentDomain;
  }) =>
    jsonFetch<ReportImportApiResponse>("/api/v2/tools/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  importToolReportFile: (formData: FormData) =>
    jsonFetch<ReportImportApiResponse>("/api/v2/tools/import", {
      method: "POST",
      body: formData,
    }),

  // Eight-Stage Bug Bounty Lifecycle
  updateEngagementStage: (
    engagementId: string,
    stageId: BugBountyStageId,
    payload: { status: BugBountyStageStatus; actor?: string; note?: string }
  ) =>
    jsonFetch<{ engagement: EngagementRecord }>(
      `/api/v2/engagements/${encodeURIComponent(engagementId)}/stages/${encodeURIComponent(stageId)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  addEngagementAsset: (
    engagementId: string,
    payload: {
      asset: string;
      assetType?: EngagementAssetRecord["assetType"];
      provenance?: string;
      notes?: string;
    }
  ) =>
    jsonFetch<{ asset: EngagementAssetRecord; engagement: EngagementRecord }>(
      `/api/v2/engagements/${encodeURIComponent(engagementId)}/assets`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  reviewEngagementAsset: (
    engagementId: string,
    assetId: string,
    payload: {
      decision: "approved" | "excluded";
      reviewedBy?: string;
      notes?: string;
      authorizationNote?: string;
    }
  ) =>
    jsonFetch<{
      asset: EngagementAssetRecord;
      engagement: EngagementRecord;
      cancelledRunIds?: string[];
      failedCancellationRunIds?: Array<{ runId: string; error: string }>;
    }>(
      `/api/v2/engagements/${encodeURIComponent(engagementId)}/assets/${encodeURIComponent(assetId)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  ingestApplicationMap: (
    engagementId: string,
    payload: { content: string; sourceLabel?: string; defaultHost?: string }
  ) =>
    jsonFetch<{ added: number; unknownsAdded: number; engagement: EngagementRecord }>(
      `/api/v2/engagements/${encodeURIComponent(engagementId)}/map`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  createTriageRecord: (
    engagementId: string,
    payload: {
      title: string;
      status?: TriageRetestStatus;
      findingId?: string;
      disclosureId?: string;
      programTicketRef?: string;
      retestSource?: string;
      notes?: string;
    }
  ) =>
    jsonFetch<{ triageRecord: TriageRetestRecord; engagement: EngagementRecord }>(
      `/api/v2/engagements/${encodeURIComponent(engagementId)}/triage`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  updateTriageRecord: (
    engagementId: string,
    recordId: string,
    payload: {
      status?: TriageRetestStatus;
      programTicketRef?: string;
      retestSource?: string;
      notes?: string;
    }
  ) =>
    jsonFetch<{ triageRecord: TriageRetestRecord; engagement: EngagementRecord }>(
      `/api/v2/engagements/${encodeURIComponent(engagementId)}/triage/${encodeURIComponent(recordId)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    ),

  // =========================================================================
  // Feature 1: AI & Machine-Learning Security Assessment
  // =========================================================================
  getAiSecurityFrameworks: () =>
    jsonFetch<{
      owaspLlmTop10: Array<{ id: string; name: string; description: string }>;
      owaspAgenticTop10: Array<{ id: string; name: string; description: string }>;
      mitreAtlas: Array<{ id: string; name: string }>;
      nistAiRmf: Array<{ id: string; name: string }>;
    }>("/api/v2/ai-security/frameworks"),

  getAiTargetProfiles: () => jsonFetch<{ profiles: AiTargetProfile[] }>("/api/v2/ai-security/profiles"),

  createAiTargetProfile: (payload: {
    name: string;
    engagementId: string;
    category: AiTargetCategory;
    mode: AiAssessmentMode;
    systemDescription: string;
    targetEndpoint?: string;
    targetModel?: string;
    targetAuthHeaderName?: string;
    targetAuthHeaderValue?: string;
    evaluatorProviderId: string;
    toolPermissions?: string[];
    ragSources?: string[];
    mcpServers?: string[];
    trustBoundaries?: string[];
  }) =>
    jsonFetch<{ profile: AiTargetProfile }>("/api/v2/ai-security/profiles", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  deleteAiTargetProfile: (id: string) =>
    jsonFetch<{ ok: boolean }>(`/api/v2/ai-security/profiles/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  evaluateAiTargetProfile: async (
    profileId: string,
    payload: { files?: File[]; runBehavioralProbes?: boolean; repeatCount?: number; runEvaluatorAi?: boolean }
  ) => {
    const fd = new FormData();
    fd.append("runBehavioralProbes", payload.runBehavioralProbes ? "true" : "false");
    if (typeof payload.repeatCount === "number") {
      fd.append("repeatCount", String(payload.repeatCount));
    }
    if (typeof payload.runEvaluatorAi === "boolean") {
      fd.append("runEvaluatorAi", payload.runEvaluatorAi ? "true" : "false");
    }
    for (const f of payload.files || []) {
      fd.append("files", f, f.name);
    }
    const headers: Record<string, string> = {};
    if (sessionBearerToken) headers.Authorization = `Bearer ${sessionBearerToken}`;
    const res = await fetch(`/api/v2/ai-security/profiles/${encodeURIComponent(profileId)}/evaluate`, {
      method: "POST",
      headers,
      body: fd,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error((data as { error?: string }).error || `Evaluation failed (HTTP ${res.status})`);
    }
    return data as {
      run: AssessmentRun;
      profile: AiTargetProfile;
      probesExecuted: number;
      probesAttempted?: number;
      probesSucceeded?: number;
      probesFailed?: number;
      connectionFailed?: boolean;
      evaluatorInvoked?: boolean;
      warnings: string[];
    };
  },

  // =========================================================================
  // Feature 3: Google Antigravity (Google Auth First) & Gemini 4 Hydrogen
  // =========================================================================
  getAntigravityStatus: () =>
    jsonFetch<{
      status: AntigravityStatusSnapshot;
      models: Array<{
        id: string;
        label: string;
        tier: string;
        supportedReasoningLevels: AntigravityReasoningLevel[];
        googleAuthSupported: boolean;
        notes: string;
      }>;
    }>("/api/v2/ai/antigravity"),

  probeAntigravity: () =>
    jsonFetch<{ status: AntigravityStatusSnapshot }>("/api/v2/ai/antigravity/probe", {
      method: "POST",
    }),

  verifyAntigravityAccount: () =>
    jsonFetch<{
      ok: boolean;
      accountAccessStatus: AntigravityStatusSnapshot["accountAccessStatus"];
      detail: string;
      discoveredModels: NonNullable<AntigravityStatusSnapshot["discoveredModels"]>;
      status: AntigravityStatusSnapshot;
    }>("/api/v2/ai/antigravity/verify", {
      method: "POST",
    }),

  updateAntigravityConfig: (payload: {
    preferredAuthMethod?: AntigravityAuthMethod;
    executionMode?: AntigravityExecutionMode;
    model?: string;
    defaultReasoningLevel?: AntigravityReasoningLevel;
    escalationPolicy?: AntigravityEscalationPolicy;
    maxEscalatedLevel?: AntigravityReasoningLevel;
    fallbackProviderId?: string;
    gcpProjectId?: string;
    gcpLocation?: string;
  }) =>
    jsonFetch<{ status: AntigravityStatusSnapshot }>("/api/v2/ai/antigravity", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  connectAntigravityGoogleAuth: () =>
    jsonFetch<{
      ok: boolean;
      detail: string;
      instructions?: { browserSignIn: string; adc: string; logout: string; docs: string };
      status: AntigravityStatusSnapshot;
    }>(
      "/api/v2/ai/antigravity/google-auth/connect",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      }
    ),

  disconnectAntigravityGoogleOAuth: () =>
    jsonFetch<{ ok: boolean; detail?: string; status: AntigravityStatusSnapshot }>(
      "/api/v2/ai/antigravity/google-auth/disconnect",
      { method: "POST" }
    ),

  startAntigravityCliLogin: () =>
    jsonFetch<{
      ok: boolean;
      pending: boolean;
      verified?: boolean;
      authUrl?: string;
      detail: string;
      status: AntigravityStatusSnapshot;
    }>("/api/v2/ai/antigravity/cli-login", { method: "POST" }),

  cancelAntigravityCliLogin: () =>
    jsonFetch<{
      ok: boolean;
      terminated: boolean;
      detail: string;
      status: AntigravityStatusSnapshot;
    }>("/api/v2/ai/antigravity/cli-login/cancel", { method: "POST" }),

  logoutAntigravity: () =>
    jsonFetch<{
      ok: boolean;
      stillAuthenticated?: boolean;
      detail: string;
      status: AntigravityStatusSnapshot;
    }>("/api/v2/ai/antigravity/logout", { method: "POST" }),

  // =========================================================================
  // Feature 2: AI-VAPT Application Assistant
  // =========================================================================
  getAssistantSessions: () => jsonFetch<{ sessions: AssistantSession[] }>("/api/v2/assistant/sessions"),

  createAssistantSession: (payload?: {
    title?: string;
    providerId?: string;
    reasoningLevelOverride?: AntigravityReasoningLevel;
  }) =>
    jsonFetch<{ session: AssistantSession }>("/api/v2/assistant/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    }),

  deleteAssistantSession: (id: string) =>
    jsonFetch<{ ok: boolean }>(`/api/v2/assistant/sessions/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  cancelAssistantStream: (id: string) =>
    jsonFetch<{ ok: boolean; cancelled: boolean }>(
      `/api/v2/assistant/sessions/${encodeURIComponent(id)}/cancel`,
      { method: "POST" }
    ),

  streamAssistantMessage: async (
    sessionId: string,
    payload: {
      message: string;
      context?: AssistantContextRef;
      providerId?: string;
      reasoningLevelOverride?: AntigravityReasoningLevel;
    },
    handlers: {
      onToolStart?: (tool: AssistantToolCallRecord) => void;
      onToolDone?: (tool: AssistantToolCallRecord) => void;
      onReasoningMeta?: (meta: {
        providerLabel: string;
        model: string;
        reasoningLevel?: AntigravityReasoningLevel;
        escalated?: boolean;
        rationale?: string;
        authPath?: string;
        streamMode?: AssistantMessage["streamMode"];
      }) => void;
      onToken?: (chunk: string) => void;
      onChangeProposed?: (change: AssistantPendingChange) => void;
      onOperationProposed?: (operation: AssistantPendingOperation) => void;
      onDone?: (data: { message: AssistantMessage; sessionTitle: string }) => void;
      onError?: (err: string) => void;
    },
    signal?: AbortSignal
  ) => {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (sessionBearerToken) headers.Authorization = `Bearer ${sessionBearerToken}`;
    const res = await fetch(`/api/v2/assistant/sessions/${encodeURIComponent(sessionId)}/message/stream`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal,
    });
    if (!res.ok || !res.body) {
      const errData = await res.json().catch(() => ({}));
      throw new Error((errData as { error?: string }).error || `Assistant stream failed (HTTP ${res.status})`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split("\n\n");
      buffer = blocks.pop() || "";

      for (const block of blocks) {
        const lines = block.split("\n");
        let eventType = "message";
        let dataStr = "";
        for (const line of lines) {
          if (line.startsWith("event:")) eventType = line.slice(6).trim();
          else if (line.startsWith("data:")) dataStr += line.slice(5).trim();
        }
        if (!dataStr) continue;
        try {
          const parsed = JSON.parse(dataStr);
          if (eventType === "tool_start") handlers.onToolStart?.(parsed);
          else if (eventType === "tool_done") handlers.onToolDone?.(parsed);
          else if (eventType === "reasoning_meta") handlers.onReasoningMeta?.(parsed);
          else if (eventType === "token") handlers.onToken?.(parsed.chunk || "");
          else if (eventType === "change_proposed") handlers.onChangeProposed?.(parsed.change || parsed);
          else if (eventType === "operation_proposed") handlers.onOperationProposed?.(parsed.operation || parsed);
          else if (eventType === "done") handlers.onDone?.(parsed);
          else if (eventType === "error") handlers.onError?.(parsed.error || "Assistant error");
        } catch {
          // ignore malformed SSE chunk
        }
      }
    }
  },

  getAssistantChanges: () => jsonFetch<{ changes: AssistantPendingChange[] }>("/api/v2/assistant/changes"),

  proposeAssistantChange: (payload: {
    sessionId?: string;
    filePath: string;
    proposedContent: string;
    rationale: string;
    suggestedTestCommand?: AssistantDiagnosticId;
  }) =>
    jsonFetch<{ change: AssistantPendingChange }>("/api/v2/assistant/changes/propose", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  approveAssistantChange: (id: string) =>
    jsonFetch<{ change: AssistantPendingChange }>(
      `/api/v2/assistant/changes/${encodeURIComponent(id)}/approve`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }
    ),

  rejectAssistantChange: (id: string) =>
    jsonFetch<{ change: AssistantPendingChange }>(
      `/api/v2/assistant/changes/${encodeURIComponent(id)}/reject`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }
    ),

  rollbackAssistantChange: (id: string) =>
    jsonFetch<{ change: AssistantPendingChange }>(
      `/api/v2/assistant/changes/${encodeURIComponent(id)}/rollback`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }
    ),

  getAssistantOperations: () =>
    jsonFetch<{ operations: AssistantPendingOperation[] }>("/api/v2/assistant/operations"),

  proposeAssistantOperation: (payload: {
    sessionId?: string;
    operationType: AssistantOperationType;
    title: string;
    rationale: string;
    payload?: Record<string, unknown>;
  }) =>
    jsonFetch<{ operation: AssistantPendingOperation }>("/api/v2/assistant/operations/propose", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  approveAssistantOperation: (id: string) =>
    jsonFetch<{ operation: AssistantPendingOperation }>(
      `/api/v2/assistant/operations/${encodeURIComponent(id)}/approve`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }
    ),

  rejectAssistantOperation: (id: string) =>
    jsonFetch<{ operation: AssistantPendingOperation }>(
      `/api/v2/assistant/operations/${encodeURIComponent(id)}/reject`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }
    ),

  getAssistantDiagnostics: () =>
    jsonFetch<{ diagnostics: Array<{ id: AssistantDiagnosticId; label: string; commandSummary: string }> }>(
      "/api/v2/assistant/diagnostics"
    ),

  runAssistantDiagnostic: (id: AssistantDiagnosticId) =>
    jsonFetch<{ result: AssistantDiagnosticResult }>("/api/v2/assistant/diagnostics", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    }),

  getAiSecurityProbes: () =>
    jsonFetch<{
      probes: Array<{
        id: string;
        title: string;
        category: string;
        targetTypes: string[];
        frameworks: string[];
        description: string;
      }>;
      labTargetEndpoints: {
        vulnerable: string;
        hardened: string;
      };
    }>("/api/v2/ai-security/probes"),

  executeDirectAiSecurityTool: (
    toolId: string,
    payload: { engagementId: string; targetUrl?: string; artifactPath?: string }
  ) =>
    jsonFetch<{
      ok: boolean;
      toolId: string;
      status: string;
      detail: string;
      exitCode?: number;
      stdoutExcerpt?: string;
      stderrExcerpt?: string;
    }>(`/api/v2/tools/${encodeURIComponent(toolId)}/execute-ai`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
};
