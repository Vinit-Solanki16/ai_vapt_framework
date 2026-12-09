import crypto from "node:crypto";
import type {
  ApplicationMapEntry,
  AssessmentDomain,
  AutomationPolicy,
  BugBountyPlatform,
  BugBountyStageId,
  BugBountyStageState,
  BugBountyStageStatus,
  EngagementAssetRecord,
  EngagementEffectiveScopePreview,
  EngagementMode,
  EngagementRecord,
  EngagementStatus,
  ScopeAuditEntry,
  TriageRetestRecord,
  TriageRetestStatus,
} from "../types.ts";

export const DEFAULT_ALLOWED_PORTS = [80, 443, 3000, 3001, 5000, 8000, 8080, 8443, 8888, 9191];

const FORBIDDEN_APPROVAL_PATTERNS = [
  /^169\.254\.169\.254$/i,
  /^metadata\.google\.internal$/i,
  /^100\.100\.100\.200$/i,
  /\.gov$/i,
  /\.mil$/i,
];

export interface PolicyGateEvaluation {
  allowed: boolean;
  reason: string;
  violations: string[];
  engagementMode: EngagementMode;
}

export function inferEngagementMode(engagement: EngagementRecord): EngagementMode {
  if (engagement.engagementMode) return engagement.engagementMode;
  if (engagement.id === "default-local") return "controlled_local_lab";
  const allLocal =
    engagement.inScopeAssets.length > 0 &&
    engagement.inScopeAssets.every((a) =>
      /^(localhost|127\.0\.0\.1|::1|host\.docker\.internal|lab:\/\/)/i.test(a.trim())
    );
  return allLocal ? "controlled_local_lab" : "artifact_only";
}

export function normalizeAssetHost(raw: string): string {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed) return "";
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      return new URL(trimmed).hostname.toLowerCase();
    } catch {
      return trimmed;
    }
  }
  const withoutPath = trimmed.split("/")[0] || trimmed;
  if (withoutPath.includes(":") && !withoutPath.startsWith("[")) {
    return withoutPath.split(":")[0];
  }
  return withoutPath;
}

export function findMatchingExclusion(asset: string, exclusions: string[]): string | null {
  const cleanAsset = String(asset || "").trim().toLowerCase();
  const assetHost = normalizeAssetHost(cleanAsset);
  if (!cleanAsset) return null;

  for (const rawExcl of exclusions || []) {
    const excl = String(rawExcl || "").trim();
    const exclLower = excl.toLowerCase();
    if (!exclLower) continue;
    const exclHost = normalizeAssetHost(exclLower);

    if (cleanAsset === exclLower || (assetHost && exclHost && assetHost === exclHost)) {
      return excl;
    }
    if (exclHost.startsWith("*.")) {
      const suffix = exclHost.slice(2);
      if (assetHost === suffix || assetHost.endsWith(`.${suffix}`)) {
        return excl;
      }
    } else if (exclHost && assetHost && assetHost.endsWith(`.${exclHost}`)) {
      return excl;
    }
    if (exclLower.startsWith("/") && cleanAsset.includes(exclLower)) {
      return excl;
    }
  }
  return null;
}

/**
 * Deterministic Stage 1 Policy Reviewer — fails closed whenever authorization,
 * validity window (missing, malformed, inverted, future, or expired), explicit scope
 * assets, or approval state is invalid/revoked/archived.
 */
export function evaluateEngagementPolicyGate(
  engagement: EngagementRecord,
  nowMs = Date.now()
): PolicyGateEvaluation {
  const mode = inferEngagementMode(engagement);
  const violations: string[] = [];

  if (engagement.status !== "approved") {
    violations.push(`Engagement status is '${engagement.status}' (must be 'approved').`);
  }
  if (!engagement.authorizationRef || !engagement.authorizationRef.trim()) {
    violations.push("Missing documented authorization reference.");
  }
  if (!Array.isArray(engagement.inScopeAssets) || engagement.inScopeAssets.length === 0) {
    violations.push("No explicit in-scope assets documented.");
  }

  const rawFrom = String(engagement.validFrom || "").trim();
  const rawUntil = String(engagement.validUntil || "").trim();
  const validFromMs = rawFrom ? Date.parse(rawFrom) : Number.NaN;
  const validUntilMs = rawUntil ? Date.parse(rawUntil) : Number.NaN;

  if (!rawFrom || !Number.isFinite(validFromMs)) {
    violations.push("Missing or malformed authorization start date (validFrom); failing closed.");
  }
  if (!rawUntil || !Number.isFinite(validUntilMs)) {
    violations.push("Missing or malformed authorization end date (validUntil); failing closed.");
  }
  if (Number.isFinite(validFromMs) && Number.isFinite(validUntilMs)) {
    if (validUntilMs <= validFromMs) {
      violations.push(
        `Invalid authorization window: validUntil (${rawUntil}) must be after validFrom (${rawFrom}).`
      );
    } else {
      if (nowMs < validFromMs) {
        violations.push(`Engagement validity window has not started (${rawFrom}).`);
      }
      if (nowMs > validUntilMs) {
        violations.push(`Engagement validity window expired on ${rawUntil}.`);
      }
    }
  }

  if (violations.length > 0) {
    return {
      allowed: false,
      reason: violations[0],
      violations,
      engagementMode: mode,
    };
  }
  return {
    allowed: true,
    reason: `Policy verified (${engagement.authorizationRef}, mode: ${mode}).`,
    violations: [],
    engagementMode: mode,
  };
}

export function buildDefaultLifecycleStages(engagement: EngagementRecord): BugBountyStageState[] {
  const now = new Date().toISOString();
  const gate = evaluateEngagementPolicyGate(engagement);
  const mode = gate.engagementMode;

  const stage1Status: BugBountyStageStatus = gate.allowed ? "completed" : "blocked";
  const stage1Approvals = gate.allowed
    ? []
    : ["Approve engagement status, valid authorization window, and explicit scope assets."];

  const hasAssets = (engagement.discoveredAssets?.length ?? 0) > 0;
  const hasMap = (engagement.applicationMap?.length ?? 0) > 0;
  const hasTriage = (engagement.triageRecords?.length ?? 0) > 0;

  return [
    {
      stageNumber: 1,
      id: "scope_and_rules",
      name: "Scope and Rules",
      status: stage1Status,
      statusSource: "policy_gate",
      assignedRole: "coordinator",
      evidenceSources: [
        `Authorization Ref: ${engagement.authorizationRef || "missing"}`,
        `Automation Policy: ${engagement.automationPolicy} (max ${engagement.maxRequestsPerSecond} req/s)`,
      ],
      pendingHumanApprovals: stage1Approvals,
      limitations: [
        "Deterministic policy gate fails closed on missing authorization, expired windows, or excluded assets.",
      ],
      notes: gate.reason,
      updatedAt: now,
      history: [
        {
          timestamp: now,
          fromStatus: "not_started",
          toStatus: stage1Status,
          actor: "policy_reviewer",
          note: gate.reason,
        },
      ],
    },
    {
      stageNumber: 2,
      id: "asset_inventory",
      name: "Asset Inventory & Recon Review",
      status: gate.allowed ? (hasAssets ? "in_review" : "not_started") : "blocked",
      assignedRole: "defensive_reviewer",
      evidenceSources: hasAssets
        ? [`${engagement.discoveredAssets?.length} discovered asset candidate(s)`]
        : ["Operator manual input or Subfinder/httpx/Nmap report import"],
      pendingHumanApprovals: [
        "All imported or discovered assets start UNAPPROVED and require explicit operator scope approval.",
      ],
      limitations: [
        "Active external subdomain enumeration is disabled by default; use operator-supplied inventories or isolated local labs.",
      ],
      notes: "",
      updatedAt: now,
      history: [],
    },
    {
      stageNumber: 3,
      id: "application_mapping",
      name: "Application Mapping",
      status: gate.allowed ? (hasMap ? "in_review" : "not_started") : "blocked",
      assignedRole: "defensive_reviewer",
      evidenceSources: hasMap
        ? [`${engagement.applicationMap?.length} mapped endpoint(s)`]
        : ["OpenAPI / Swagger / GraphQL specs, source routes, HAR/Caido/Katana imports"],
      pendingHumanApprovals: [],
      limitations: [
        "Uninspected endpoints and unauthenticated vs authenticated surface gaps must be logged under coverage unknowns.",
      ],
      notes: "",
      updatedAt: now,
      history: [],
    },
    {
      stageNumber: 4,
      id: "prioritization",
      name: "Prioritization (GAP-1)",
      status: gate.allowed ? "not_started" : "blocked",
      assignedRole: "coordinator",
      evidenceSources: ["GAP-1 validated Strix candidate ranking & static finding triage"],
      pendingHumanApprovals: [],
      limitations: [
        "Priority ranking orders defensive review workload only; high priority never grants additional execution permissions.",
      ],
      notes: "",
      updatedAt: now,
      history: [],
    },
    {
      stageNumber: 5,
      id: "security_assessment",
      name: "Security Assessment",
      status: gate.allowed ? "not_started" : "blocked",
      assignedRole: "defensive_reviewer",
      evidenceSources: [
        mode === "controlled_local_lab"
          ? "Local Strix engine (lab target), static/SCA/IaC/binary analyzers, and imported tool reports"
          : "Static/SCA/config analyzers and operator-imported defensive tool reports",
      ],
      pendingHumanApprovals: [],
      limitations: [
        "Raw imported scanner observations are tagged unverified until validated; active DAST is restricted to authorized local labs.",
      ],
      notes: "",
      updatedAt: now,
      history: [],
    },
    {
      stageNumber: 6,
      id: "evidence_validation",
      name: "Evidence & Impact Validation",
      status: gate.allowed ? "not_started" : "blocked",
      assignedRole: "evidence_verifier",
      evidenceSources: ["SHA-256 evidence digests, original engine hashes, and reproducibility notes"],
      pendingHumanApprovals: [
        "Escalate uncertain, high-impact, or sensitive-data findings for explicit human verification.",
      ],
      limitations: [
        "Static findings cannot claim dynamic runtime proof unless verified against an authorized live build.",
      ],
      notes: "",
      updatedAt: now,
      history: [],
    },
    {
      stageNumber: 7,
      id: "reporting",
      name: "Responsible Reporting",
      status: gate.allowed ? "not_started" : "blocked",
      assignedRole: "reporting_disclosure",
      evidenceSources: ["Sanitized disclosure drafts, SARIF 2.1.0, HTML/Markdown evidence packages"],
      pendingHumanApprovals: [
        "Mandatory explicit human approval required before any disclosure draft can be marked submitted (HTTP 403 gate).",
      ],
      limitations: [
        "No automated external submission to bug bounty platforms is permitted.",
      ],
      notes: "",
      updatedAt: now,
      history: [],
    },
    {
      stageNumber: 8,
      id: "triage_and_retest",
      name: "Triage & Retest",
      status: gate.allowed ? (hasTriage ? "in_review" : "not_started") : "blocked",
      assignedRole: "operator",
      evidenceSources: ["Program triage tracker (duplicate/accepted/rejected/resolved) & patched artifact retests"],
      pendingHumanApprovals: [],
      limitations: [
        "Retest verification relies on patched artifacts, controlled local lab fixtures, or operator-imported authorized retest results.",
      ],
      notes: "",
      updatedAt: now,
      history: [],
    },
  ];
}

export function hydrateEngagementLifecycle(engagement: EngagementRecord): EngagementRecord {
  const mode = inferEngagementMode(engagement);
  const discoveredAssets = Array.isArray(engagement.discoveredAssets) ? engagement.discoveredAssets : [];
  const applicationMap = Array.isArray(engagement.applicationMap) ? engagement.applicationMap : [];
  const mappingUnknowns = Array.isArray(engagement.mappingUnknowns) ? engagement.mappingUnknowns : [];
  const triageRecords = Array.isArray(engagement.triageRecords) ? engagement.triageRecords : [];
  const testRestrictions = Array.isArray(engagement.testRestrictions)
    ? engagement.testRestrictions
    : [
        "No denial-of-service, social engineering, or data exfiltration.",
        "No automated external disclosure submission.",
      ];
  const dataHandlingRules =
    engagement.dataHandlingRules ||
    "Redact secrets, credentials, tokens, and PII before sending any evidence to external AI providers or reports.";

  const hydrated: EngagementRecord = {
    ...engagement,
    engagementMode: mode,
    dataHandlingRules,
    testRestrictions,
    discoveredAssets,
    applicationMap,
    mappingUnknowns,
    triageRecords,
  };

  if (!Array.isArray(engagement.lifecycleStages) || engagement.lifecycleStages.length !== 8) {
    hydrated.lifecycleStages = buildDefaultLifecycleStages(hydrated);
  } else {
    // Re-sync Stage 1 fail-closed policy status if engagement status/window changed
    const gate = evaluateEngagementPolicyGate(hydrated);
    hydrated.lifecycleStages = engagement.lifecycleStages.map((s) => {
      if (s.id === "scope_and_rules") {
        return {
          ...s,
          status: gate.allowed ? (s.status === "blocked" ? "completed" : s.status) : "blocked",
          pendingHumanApprovals: gate.allowed
            ? []
            : gate.violations,
        };
      }
      if (!gate.allowed && s.status !== "skipped") {
        return { ...s, status: "blocked" };
      }
      return s;
    });
  }

  return hydrated;
}

export function transitionEngagementStage(params: {
  engagement: EngagementRecord;
  stageId: BugBountyStageId;
  nextStatus: BugBountyStageStatus;
  actor: string;
  note?: string;
}): { ok: boolean; error?: string; stage?: BugBountyStageState } {
  const eng = hydrateEngagementLifecycle(params.engagement);
  params.engagement.lifecycleStages = eng.lifecycleStages;

  const gate = evaluateEngagementPolicyGate(params.engagement);
  const stage = params.engagement.lifecycleStages!.find((s) => s.id === params.stageId);
  if (!stage) {
    return { ok: false, error: `Unknown lifecycle stage '${params.stageId}'.` };
  }

  // Fail closed on expired/revoked/draft engagements for any progression past Stage 1
  if (
    !gate.allowed &&
    params.stageId !== "scope_and_rules" &&
    !["blocked", "skipped", "not_started"].includes(params.nextStatus)
  ) {
    stage.status = "blocked";
    return {
      ok: false,
      error: `Stage transition blocked by fail-closed policy gate: ${gate.reason}`,
    };
  }

  if (params.stageId === "scope_and_rules" && params.nextStatus === "completed" && !gate.allowed) {
    return {
      ok: false,
      error: `Cannot mark Scope & Rules completed while policy gate fails: ${gate.reason}`,
    };
  }

  if (params.nextStatus === "skipped" && (!params.note || !params.note.trim())) {
    return {
      ok: false,
      error: "Skipping a lifecycle stage requires an explicit reason note for auditability.",
    };
  }

  const now = new Date().toISOString();
  const prev = stage.status;
  stage.status = params.nextStatus;
  if (typeof params.note === "string" && params.note.trim()) {
    stage.notes = params.note.trim().slice(0, 600);
  }
  stage.statusSource = "manual_operator";
  stage.updatedAt = now;
  stage.history = [
    ...(stage.history || []).slice(-19),
    {
      timestamp: now,
      fromStatus: prev,
      toStatus: params.nextStatus,
      actor: params.actor || "operator",
      note: params.note?.trim() || `Manual operator update: ${prev} -> ${params.nextStatus}`,
    },
  ];
  return { ok: true, stage };
}

export function reviewDiscoveredAsset(params: {
  engagement: EngagementRecord;
  assetId: string;
  decision: "approved" | "excluded";
  reviewedBy: string;
  notes?: string;
  authorizationNote?: string;
}): { ok: boolean; error?: string; asset?: EngagementAssetRecord; scopeReduced?: boolean } {
  const hydrated = hydrateEngagementLifecycle(params.engagement);
  params.engagement.discoveredAssets = hydrated.discoveredAssets;
  params.engagement.lifecycleStages = hydrated.lifecycleStages;

  const assetRec = params.engagement.discoveredAssets!.find((a) => a.id === params.assetId);
  if (!assetRec) {
    return { ok: false, error: `Asset '${params.assetId}' not found in engagement inventory.` };
  }

  const cleanAsset = assetRec.asset.trim();
  const actor = params.reviewedBy.trim() || "Workspace Operator";
  const authNote = String(params.authorizationNote || params.notes || "").trim();
  const now = new Date().toISOString();
  let scopeReduced = false;

  if (params.decision === "approved") {
    if (FORBIDDEN_APPROVAL_PATTERNS.some((re) => re.test(cleanAsset))) {
      return {
        ok: false,
        error: `Policy blocked: '${cleanAsset}' matches a globally prohibited metadata or restricted government/military namespace and cannot be approved.`,
      };
    }
    const gate = evaluateEngagementPolicyGate(params.engagement);
    if (!gate.allowed) {
      return {
        ok: false,
        error: `Cannot approve asset while engagement policy gate fails: ${gate.reason}`,
      };
    }
    // Fail-closed: approving an inventory asset must NEVER override or silently remove an exclusion
    const matchedExclusion = findMatchingExclusion(cleanAsset, params.engagement.outOfScopeExclusions);
    if (matchedExclusion) {
      return {
        ok: false,
        error: `Policy blocked: '${cleanAsset}' matches explicit out-of-scope exclusion '${matchedExclusion}'. Asset approval cannot override exclusions; update exclusions explicitly in Scope Manager with documented authorization first.`,
      };
    }
    const alreadyInScope = params.engagement.inScopeAssets.some(
      (a) => a.toLowerCase() === cleanAsset.toLowerCase()
    );
    if (!alreadyInScope) {
      if (authNote.length < 6) {
        return {
          ok: false,
          error:
            "Documented authorization note (minimum 6 characters) is required when approving an inventory asset into authorized scope.",
        };
      }
      params.engagement.inScopeAssets.push(cleanAsset);
    }
  } else {
    const prevInScopeLen = params.engagement.inScopeAssets.length;
    params.engagement.inScopeAssets = params.engagement.inScopeAssets.filter(
      (a) => a.toLowerCase() !== cleanAsset.toLowerCase()
    );
    const removedFromInScope = params.engagement.inScopeAssets.length < prevInScopeLen;
    const alreadyExcluded = params.engagement.outOfScopeExclusions.some(
      (e) => e.toLowerCase() === cleanAsset.toLowerCase()
    );
    if (!alreadyExcluded) {
      params.engagement.outOfScopeExclusions.push(cleanAsset);
    }
    scopeReduced = removedFromInScope || !alreadyExcluded;
  }

  assetRec.approvalStatus = params.decision;
  assetRec.reviewedBy = actor;
  assetRec.reviewedAt = now;
  if (authNote) {
    assetRec.notes = authNote.slice(0, 400);
  }
  params.engagement.updatedAt = now;
  params.engagement.scopeHistory = [
    ...(params.engagement.scopeHistory || []).slice(-49),
    {
      id: `audit-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: now,
      actor,
      action: "asset_reviewed",
      summary:
        params.decision === "approved"
          ? `Approved inventory asset '${cleanAsset}' into authorized scope.`
          : `Excluded inventory asset '${cleanAsset}' into out-of-scope exclusions.`,
      authorizationNote: authNote || undefined,
      changedFields: [params.decision === "approved" ? "inScopeAssets" : "outOfScopeExclusions"],
    },
  ];
  return { ok: true, asset: assetRec, scopeReduced };
}

/**
 * Extracts Stage 3 Application Map entries from OpenAPI/Swagger JSON, GraphQL SDL,
 * or newline `METHOD /path` route lists, while honestly recording coverage unknowns.
 */
export function parseApplicationMapInput(params: {
  content: string;
  sourceLabel: string;
  defaultHost?: string;
}): { entries: ApplicationMapEntry[]; unknowns: string[] } {
  const raw = String(params.content || "").trim();
  const entries: ApplicationMapEntry[] = [];
  const unknowns: string[] = [];
  const now = new Date().toISOString();
  const fallbackHost = params.defaultHost || "unspecified-host";

  if (!raw) {
    return { entries, unknowns: ["Empty mapping specification provided."] };
  }

  // 1. OpenAPI 3.x / Swagger 2.0 JSON
  if (raw.startsWith("{")) {
    try {
      const doc = JSON.parse(raw) as {
        openapi?: string;
        swagger?: string;
        servers?: Array<{ url?: string }>;
        host?: string;
        security?: unknown[];
        paths?: Record<string, Record<string, { parameters?: Array<{ name?: string }>; security?: unknown[]; summary?: string }>>;
      };
      if (doc.paths && typeof doc.paths === "object") {
        let host = doc.host || fallbackHost;
        if (doc.servers?.[0]?.url) {
          try {
            host = new URL(doc.servers[0].url).host || host;
          } catch {
            host = doc.servers[0].url;
          }
        }
        const globalAuth = Array.isArray(doc.security) && doc.security.length > 0;
        for (const [routePath, methodsObj] of Object.entries(doc.paths).slice(0, 150)) {
          if (!methodsObj || typeof methodsObj !== "object") continue;
          for (const [method, op] of Object.entries(methodsObj)) {
            if (!["get", "post", "put", "patch", "delete", "options", "head"].includes(method.toLowerCase())) {
              continue;
            }
            const opHasAuth = Array.isArray(op?.security) ? op.security.length > 0 : globalAuth;
            const paramNames = Array.isArray(op?.parameters)
              ? op.parameters.map((p) => String(p?.name || "")).filter(Boolean)
              : [];
            entries.push({
              id: `map-${crypto.randomBytes(4).toString("hex")}`,
              method: method.toUpperCase(),
              path: routePath,
              host,
              authRequirement: opHasAuth ? "authenticated" : "unknown",
              parameters: paramNames.slice(0, 15),
              source: `OpenAPI (${params.sourceLabel})`,
              notes: op?.summary,
              createdAt: now,
            });
          }
        }
        if (!globalAuth) {
          unknowns.push(`OpenAPI spec "${params.sourceLabel}" omits top-level security schemes; verify per-route auth manually.`);
        }
        return { entries, unknowns };
      }
    } catch {
      unknowns.push("JSON input could not be parsed as OpenAPI; falling back to line-based route parsing.");
    }
  }

  // 2. GraphQL SDL (type Query / Mutation fields)
  if (/\btype\s+(?:Query|Mutation)\s*\{/i.test(raw)) {
    const blocks = [...raw.matchAll(/type\s+(Query|Mutation)\s*\{([\s\S]*?)\}/gi)];
    for (const blk of blocks) {
      const opType = blk[1];
      const body = blk[2];
      for (const line of body.split(/\r?\n/)) {
        const clean = line.replace(/#.*$/, "").trim();
        const m = clean.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?/);
        if (!m) continue;
        const fieldName = m[1];
        const argList = m[2]
          ? m[2]
              .split(",")
              .map((a) => a.split(":")[0]?.trim())
              .filter(Boolean)
          : [];
        entries.push({
          id: `map-${crypto.randomBytes(4).toString("hex")}`,
          method: opType.toUpperCase() === "MUTATION" ? "GQL_MUTATION" : "GQL_QUERY",
          path: `/graphql#${opType}.${fieldName}`,
          host: fallbackHost,
          authRequirement: "unknown",
          parameters: argList.slice(0, 15),
          source: `GraphQL SDL (${params.sourceLabel})`,
          createdAt: now,
        });
      }
    }
    unknowns.push(`GraphQL SDL "${params.sourceLabel}" does not specify resolver-level authorization directives; review access controls manually.`);
    return { entries, unknowns };
  }

  // 3. Newline route list (e.g. "POST /api/v1/login" or "https://host/api/users")
  for (const line of raw.split(/\r?\n/).slice(0, 150)) {
    const l = line.trim();
    if (!l || l.startsWith("#")) continue;
    const methodRoute = l.match(/^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(\S+)(?:\s+(.*))?$/i);
    if (methodRoute) {
      const m = methodRoute[1].toUpperCase();
      const target = methodRoute[2];
      let host = fallbackHost;
      let routePath = target;
      if (/^https?:\/\//i.test(target)) {
        try {
          const u = new URL(target);
          host = u.host;
          routePath = `${u.pathname}${u.search}`;
        } catch {
          // keep raw
        }
      }
      entries.push({
        id: `map-${crypto.randomBytes(4).toString("hex")}`,
        method: m,
        path: routePath,
        host,
        authRequirement: "unknown",
        parameters: [],
        source: params.sourceLabel,
        notes: methodRoute[3]?.trim() || undefined,
        createdAt: now,
      });
    } else if (/^https?:\/\//i.test(l) || l.startsWith("/")) {
      let host = fallbackHost;
      let routePath = l;
      if (/^https?:\/\//i.test(l)) {
        try {
          const u = new URL(l);
          host = u.host;
          routePath = `${u.pathname}${u.search}`;
        } catch {
          // keep raw
        }
      }
      entries.push({
        id: `map-${crypto.randomBytes(4).toString("hex")}`,
        method: "GET",
        path: routePath,
        host,
        authRequirement: "unknown",
        parameters: [],
        source: params.sourceLabel,
        createdAt: now,
      });
    }
  }

  if (entries.length === 0) {
    unknowns.push(`No routes could be extracted from "${params.sourceLabel}".`);
  }
  return { entries, unknowns };
}

export function createTriageRetestRecord(input: {
  title: string;
  status?: TriageRetestStatus;
  findingId?: string;
  disclosureId?: string;
  programTicketRef?: string;
  retestSource?: string;
  notes?: string;
}): TriageRetestRecord {
  const now = new Date().toISOString();
  return {
    id: `triage-${crypto.randomBytes(4).toString("hex")}`,
    title: input.title.trim().slice(0, 180),
    status: input.status || "pending",
    findingId: input.findingId?.trim() || undefined,
    disclosureId: input.disclosureId?.trim() || undefined,
    programTicketRef: input.programTicketRef?.trim() || undefined,
    retestSource: input.retestSource?.trim() || undefined,
    notes: String(input.notes || "").trim().slice(0, 600),
    createdAt: now,
    updatedAt: now,
  };
}

export interface EngagementScopePatch {
  name?: string;
  organization?: string;
  platform?: BugBountyPlatform;
  authorizationRef?: string;
  authorizedBy?: string;
  validFrom?: string;
  validUntil?: string;
  status?: EngagementStatus;
  inScopeAssets?: string[];
  outOfScopeExclusions?: string[];
  allowedPorts?: number[];
  permittedDomains?: AssessmentDomain[];
  automationPolicy?: AutomationPolicy;
  maxRequestsPerSecond?: number;
  policyNotes?: string;
  policySnapshot?: string;
  dataHandlingRules?: string;
  testRestrictions?: string[];
  engagementMode?: EngagementMode;
  requireHumanDisclosureApproval?: boolean;
  authorizationNote?: string;
  actor?: string;
}

const VALID_DOMAINS = new Set<AssessmentDomain>([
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
]);

const VALID_PLATFORMS = new Set<BugBountyPlatform>([
  "HackerOne",
  "Bugcrowd",
  "Intigriti",
  "YesWeHack",
  "Independent VDP",
  "Internal Authorized",
]);

function normalizeStringList(items: unknown): string[] {
  if (!Array.isArray(items)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of items) {
    const val = String(raw ?? "").trim();
    if (!val) continue;
    const key = val.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(val);
    }
  }
  return out;
}

export function normalizeAllowedPorts(ports: unknown): number[] {
  if (!Array.isArray(ports)) return [];
  const seen = new Set<number>();
  for (const raw of ports) {
    const n = Number(raw);
    if (Number.isInteger(n) && n >= 1 && n <= 65535) {
      seen.add(n);
    }
  }
  return Array.from(seen).sort((a, b) => a - b);
}

/**
 * Validates and applies an editable scope/policy update to an engagement while:
 * - Failing closed on invalid/inverted validity dates or forbidden hosts;
 * - Blocking any in-scope asset that conflicts with an explicit exclusion;
 * - Requiring documented authorization (`authorizationNote`) for scope expansions or exclusion removals;
 * - Recording an immutable audit trail in `scopeHistory`.
 */
export function applyEngagementScopeUpdate(
  engagement: EngagementRecord,
  patch: EngagementScopePatch
): {
  ok: boolean;
  error?: string;
  changedFields: string[];
  scopeReducedOrRevoked: boolean;
  auditEntry?: ScopeAuditEntry;
} {
  const now = new Date().toISOString();
  const actor = String(patch.actor || "Workspace Operator").trim() || "Workspace Operator";
  const authNote = String(patch.authorizationNote || "").trim();

  const nextName = patch.name !== undefined ? String(patch.name).trim() : engagement.name;
  if (!nextName) {
    return { ok: false, error: "Engagement name cannot be empty.", changedFields: [], scopeReducedOrRevoked: false };
  }

  const nextValidFrom = patch.validFrom !== undefined ? String(patch.validFrom).trim() : engagement.validFrom;
  const nextValidUntil = patch.validUntil !== undefined ? String(patch.validUntil).trim() : engagement.validUntil;
  const fromMs = Date.parse(nextValidFrom);
  const untilMs = Date.parse(nextValidUntil);
  if (!nextValidFrom || !Number.isFinite(fromMs) || !nextValidUntil || !Number.isFinite(untilMs)) {
    return {
      ok: false,
      error: "Both validFrom and validUntil must be valid ISO-8601 timestamps.",
      changedFields: [],
      scopeReducedOrRevoked: false,
    };
  }
  if (untilMs <= fromMs) {
    return {
      ok: false,
      error: "validUntil must be strictly later than validFrom.",
      changedFields: [],
      scopeReducedOrRevoked: false,
    };
  }

  const nextAssets =
    patch.inScopeAssets !== undefined ? normalizeStringList(patch.inScopeAssets) : [...engagement.inScopeAssets];
  const nextExclusions =
    patch.outOfScopeExclusions !== undefined
      ? normalizeStringList(patch.outOfScopeExclusions)
      : [...engagement.outOfScopeExclusions];

  for (const asset of nextAssets) {
    if (FORBIDDEN_APPROVAL_PATTERNS.some((re) => re.test(asset) || re.test(normalizeAssetHost(asset)))) {
      return {
        ok: false,
        error: `Policy blocked: '${asset}' matches a prohibited metadata or restricted namespace and cannot be added to authorized scope.`,
        changedFields: [],
        scopeReducedOrRevoked: false,
      };
    }
    const conflictingExcl = findMatchingExclusion(asset, nextExclusions);
    if (conflictingExcl) {
      return {
        ok: false,
        error: `Scope conflict: authorized asset '${asset}' is covered by explicit exclusion '${conflictingExcl}'. Remove the exclusion with documented authorization or remove the conflicting asset.`,
        changedFields: [],
        scopeReducedOrRevoked: false,
      };
    }
  }

  const prevAssetsLower = new Set(engagement.inScopeAssets.map((a) => a.toLowerCase()));
  const nextAssetsLower = new Set(nextAssets.map((a) => a.toLowerCase()));
  const addedAssets = nextAssets.filter((a) => !prevAssetsLower.has(a.toLowerCase()));
  const removedAssets = engagement.inScopeAssets.filter((a) => !nextAssetsLower.has(a.toLowerCase()));

  const prevExclLower = new Set(engagement.outOfScopeExclusions.map((e) => e.toLowerCase()));
  const nextExclLower = new Set(nextExclusions.map((e) => e.toLowerCase()));
  const addedExclusions = nextExclusions.filter((e) => !prevExclLower.has(e.toLowerCase()));
  const removedExclusions = engagement.outOfScopeExclusions.filter((e) => !nextExclLower.has(e.toLowerCase()));

  const prevPorts = engagement.allowedPorts ?? [...DEFAULT_ALLOWED_PORTS];
  const nextPorts =
    patch.allowedPorts !== undefined ? normalizeAllowedPorts(patch.allowedPorts) : [...prevPorts];
  if (patch.allowedPorts !== undefined && nextPorts.length === 0) {
    return {
      ok: false,
      error: "At least one valid port (1–65535) must be specified in allowedPorts.",
      changedFields: [],
      scopeReducedOrRevoked: false,
    };
  }
  const addedPorts = nextPorts.filter((p) => !prevPorts.includes(p));
  const removedPorts = prevPorts.filter((p) => !nextPorts.includes(p));

  const nextDomains =
    patch.permittedDomains !== undefined
      ? patch.permittedDomains.filter((d) => VALID_DOMAINS.has(d))
      : [...engagement.permittedDomains];
  if (patch.permittedDomains !== undefined && nextDomains.length === 0) {
    return {
      ok: false,
      error: "At least one permitted assessment domain must be selected.",
      changedFields: [],
      scopeReducedOrRevoked: false,
    };
  }
  const addedDomains = nextDomains.filter((d) => !engagement.permittedDomains.includes(d));
  const removedDomains = engagement.permittedDomains.filter((d) => !nextDomains.includes(d));

  // Snapshot pre-mutation policy values for complete expansion & reduction detection
  const prevFromMs = Date.parse(engagement.validFrom || "");
  const prevUntilMs = Date.parse(engagement.validUntil || "");
  const automationRank = (p: EngagementRecord["automationPolicy"]): number =>
    p === "prohibited" ? 0 : p === "rate_limited_only" ? 1 : 2;
  const modeRank = (m: EngagementMode | undefined): number =>
    m === "artifact_only" ? 0 : m === "manual" ? 1 : 2;

  const prevAutomation = engagement.automationPolicy;
  const nextAutomation = patch.automationPolicy ?? prevAutomation;
  const prevMaxRps = engagement.maxRequestsPerSecond;
  const nextMaxRps =
    typeof patch.maxRequestsPerSecond === "number" && Number.isFinite(patch.maxRequestsPerSecond)
      ? Math.max(0, Math.min(20, patch.maxRequestsPerSecond))
      : prevMaxRps;
  const prevMode: EngagementMode = engagement.engagementMode || "artifact_only";
  const nextMode: EngagementMode = patch.engagementMode ?? prevMode;
  const prevRestrictions = normalizeStringList(engagement.testRestrictions || []);
  const nextRestrictions =
    patch.testRestrictions !== undefined
      ? normalizeStringList(patch.testRestrictions)
      : [...prevRestrictions];
  const prevRestrLower = new Set(prevRestrictions.map((r) => r.toLowerCase()));
  const nextRestrLower = new Set(nextRestrictions.map((r) => r.toLowerCase()));
  const addedRestrictions = nextRestrictions.filter((r) => !prevRestrLower.has(r.toLowerCase()));
  const removedRestrictions = prevRestrictions.filter((r) => !nextRestrLower.has(r.toLowerCase()));
  const prevRequireHumanApproval = engagement.requireHumanDisclosureApproval !== false;
  const nextRequireHumanApproval =
    typeof patch.requireHumanDisclosureApproval === "boolean"
      ? patch.requireHumanDisclosureApproval
      : prevRequireHumanApproval;
  const prevStatus = engagement.status;
  const nextStatus: EngagementStatus = patch.status ?? engagement.status;

  const validityWindowExtended =
    (Number.isFinite(prevFromMs) && fromMs < prevFromMs) ||
    (Number.isFinite(prevUntilMs) && untilMs > prevUntilMs);
  const validityWindowNarrowed =
    (Number.isFinite(prevFromMs) && fromMs > prevFromMs) ||
    (Number.isFinite(prevUntilMs) && untilMs < prevUntilMs);

  const automationLoosened = automationRank(nextAutomation) > automationRank(prevAutomation);
  const automationTightened = automationRank(nextAutomation) < automationRank(prevAutomation);
  const rateIncreased = nextMaxRps > prevMaxRps;
  const rateLowered = nextMaxRps < prevMaxRps;
  const modeExpanded = modeRank(nextMode) > modeRank(prevMode);
  const modeTightened = modeRank(nextMode) < modeRank(prevMode);
  const disclosureGateRelaxed = prevRequireHumanApproval && !nextRequireHumanApproval;
  const disclosureGateTightened = !prevRequireHumanApproval && nextRequireHumanApproval;
  const reApproved = prevStatus !== "approved" && nextStatus === "approved";

  const isScopeExpanded =
    addedAssets.length > 0 ||
    addedPorts.length > 0 ||
    addedDomains.length > 0 ||
    removedExclusions.length > 0 ||
    validityWindowExtended ||
    automationLoosened ||
    rateIncreased ||
    modeExpanded ||
    removedRestrictions.length > 0 ||
    disclosureGateRelaxed ||
    reApproved;
  if (isScopeExpanded && authNote.length < 6) {
    return {
      ok: false,
      error:
        "Documented authorization note (minimum 6 characters) is required when expanding authorized assets, ports, domains, validity window, execution mode, rate limits, automation policy, or removing restrictions/exclusions.",
      changedFields: [],
      scopeReducedOrRevoked: false,
    };
  }

  if (
    nextStatus === "approved" &&
    (!String(patch.authorizationRef ?? engagement.authorizationRef).trim() || nextAssets.length === 0)
  ) {
    return {
      ok: false,
      error: "An approved engagement requires a non-empty authorization reference and at least one in-scope asset.",
      changedFields: [],
      scopeReducedOrRevoked: false,
    };
  }

  const changedFields: string[] = [];
  if (nextName !== engagement.name) {
    engagement.name = nextName;
    changedFields.push("name");
  }
  if (patch.organization !== undefined && patch.organization.trim() !== engagement.organization) {
    engagement.organization = patch.organization.trim();
    changedFields.push("organization");
  }
  if (patch.platform !== undefined && VALID_PLATFORMS.has(patch.platform) && patch.platform !== engagement.platform) {
    engagement.platform = patch.platform;
    changedFields.push("platform");
  }
  if (patch.authorizationRef !== undefined && patch.authorizationRef.trim() !== engagement.authorizationRef) {
    engagement.authorizationRef = patch.authorizationRef.trim();
    changedFields.push("authorizationRef");
  }
  if (patch.authorizedBy !== undefined && patch.authorizedBy.trim() !== engagement.authorizedBy) {
    engagement.authorizedBy = patch.authorizedBy.trim();
    changedFields.push("authorizedBy");
  }
  if (nextValidFrom !== engagement.validFrom) {
    engagement.validFrom = nextValidFrom;
    changedFields.push("validFrom");
  }
  if (nextValidUntil !== engagement.validUntil) {
    engagement.validUntil = nextValidUntil;
    changedFields.push("validUntil");
  }
  if (addedAssets.length > 0 || removedAssets.length > 0) {
    engagement.inScopeAssets = nextAssets;
    changedFields.push("inScopeAssets");
  }
  if (addedExclusions.length > 0 || removedExclusions.length > 0) {
    engagement.outOfScopeExclusions = nextExclusions;
    changedFields.push("outOfScopeExclusions");
  }
  if (addedPorts.length > 0 || removedPorts.length > 0 || engagement.allowedPorts === undefined) {
    engagement.allowedPorts = nextPorts;
    if (addedPorts.length > 0 || removedPorts.length > 0) changedFields.push("allowedPorts");
  }
  if (
    patch.permittedDomains !== undefined &&
    (addedDomains.length > 0 || removedDomains.length > 0)
  ) {
    engagement.permittedDomains = nextDomains;
    changedFields.push("permittedDomains");
  }
  if (nextAutomation !== prevAutomation) {
    engagement.automationPolicy = nextAutomation;
    changedFields.push("automationPolicy");
  }
  if (nextMaxRps !== prevMaxRps) {
    engagement.maxRequestsPerSecond = nextMaxRps;
    changedFields.push("maxRequestsPerSecond");
  }
  if (patch.policyNotes !== undefined && patch.policyNotes !== engagement.policyNotes) {
    engagement.policyNotes = String(patch.policyNotes).slice(0, 4000);
    changedFields.push("policyNotes");
  }
  if (patch.policySnapshot !== undefined && patch.policySnapshot !== engagement.policySnapshot) {
    engagement.policySnapshot = String(patch.policySnapshot).slice(0, 4000);
    changedFields.push("policySnapshot");
  }
  if (patch.dataHandlingRules !== undefined && patch.dataHandlingRules !== engagement.dataHandlingRules) {
    engagement.dataHandlingRules = String(patch.dataHandlingRules).slice(0, 2000);
    changedFields.push("dataHandlingRules");
  }
  if (patch.testRestrictions !== undefined && (addedRestrictions.length > 0 || removedRestrictions.length > 0)) {
    engagement.testRestrictions = nextRestrictions;
    changedFields.push("testRestrictions");
  }
  if (nextMode !== prevMode) {
    engagement.engagementMode = nextMode;
    changedFields.push("engagementMode");
  }
  if (nextRequireHumanApproval !== prevRequireHumanApproval) {
    engagement.requireHumanDisclosureApproval = nextRequireHumanApproval;
    changedFields.push("requireHumanDisclosureApproval");
  }

  if (nextStatus !== prevStatus) {
    engagement.status = nextStatus;
    changedFields.push("status");
    if (nextStatus === "revoked") {
      engagement.revokedAt = now;
      engagement.revokedReason = authNote || "Authorization revoked by operator.";
    } else if (nextStatus === "archived") {
      engagement.archivedAt = now;
    }
  }

  // Comprehensive restrictive policy change detection (AI-VAPT 3.0 audit defect #4):
  // Every scope reduction, revocation, or policy tightening triggers active-run cancellation.
  const scopeReducedOrRevoked =
    (prevStatus === "approved" && nextStatus !== "approved") ||
    removedAssets.length > 0 ||
    addedExclusions.length > 0 ||
    removedPorts.length > 0 ||
    removedDomains.length > 0 ||
    validityWindowNarrowed ||
    automationTightened ||
    rateLowered ||
    modeTightened ||
    addedRestrictions.length > 0 ||
    disclosureGateTightened;

  const action: ScopeAuditEntry["action"] =
    nextStatus === "revoked" && prevStatus !== "revoked"
      ? "revoked"
      : nextStatus === "archived" && prevStatus !== "archived"
        ? "archived"
        : removedExclusions.length > 0
          ? "exclusion_removed"
          : isScopeExpanded
            ? "scope_expanded"
            : addedExclusions.length > 0
              ? "exclusion_added"
              : nextStatus !== prevStatus
                ? "status_changed"
                : "scope_updated";

  const summaryParts: string[] = [];
  if (nextStatus !== prevStatus) summaryParts.push(`status ${prevStatus} -> ${nextStatus}`);
  if (addedAssets.length > 0) summaryParts.push(`+${addedAssets.length} authorized asset(s)`);
  if (removedAssets.length > 0) summaryParts.push(`-${removedAssets.length} authorized asset(s)`);
  if (addedExclusions.length > 0) summaryParts.push(`+${addedExclusions.length} exclusion(s)`);
  if (removedExclusions.length > 0) summaryParts.push(`-${removedExclusions.length} exclusion(s)`);
  if (addedPorts.length > 0 || removedPorts.length > 0) summaryParts.push(`ports updated`);
  if (summaryParts.length === 0) summaryParts.push(`updated ${changedFields.join(", ") || "profile metadata"}`);

  const auditEntry: ScopeAuditEntry = {
    id: `audit-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: now,
    actor,
    action,
    summary: summaryParts.join("; "),
    authorizationNote: authNote || undefined,
    changedFields,
  };

  engagement.updatedAt = now;
  engagement.scopeHistory = [...(engagement.scopeHistory || []).slice(-49), auditEntry];

  const hydrated = hydrateEngagementLifecycle(engagement);
  engagement.lifecycleStages = hydrated.lifecycleStages;

  return { ok: true, changedFields, scopeReducedOrRevoked, auditEntry };
}

export function computeEffectiveScopePreview(
  engagement: EngagementRecord,
  nowMs = Date.now()
): EngagementEffectiveScopePreview {
  const gate = evaluateEngagementPolicyGate(engagement, nowMs);
  const fromMs = Date.parse(engagement.validFrom || "");
  const untilMs = Date.parse(engagement.validUntil || "");
  const isValidFormat = Number.isFinite(fromMs) && Number.isFinite(untilMs) && untilMs > fromMs;
  const isActiveNow = isValidFormat && nowMs >= fromMs && nowMs <= untilMs;
  const daysRemaining = isValidFormat ? Math.ceil((untilMs - nowMs) / (1000 * 60 * 60 * 24)) : null;

  const warnings: string[] = [];
  if (engagement.automationPolicy === "prohibited") {
    warnings.push("Automated dynamic scanning is prohibited; only manual/static/imported evidence is permitted.");
  }
  if (engagement.maxRequestsPerSecond <= 1) {
    warnings.push(`Strict rate cap active (${engagement.maxRequestsPerSecond} req/s).`);
  }
  if (daysRemaining !== null && daysRemaining >= 0 && daysRemaining <= 7) {
    warnings.push(`Authorization expires in ${daysRemaining} day(s).`);
  }
  if (engagement.requireHumanDisclosureApproval) {
    warnings.push("Mandatory human review and approval required prior to any vulnerability disclosure.");
  }

  return {
    engagementId: engagement.id,
    name: engagement.name,
    status: engagement.status,
    policyAllowed: gate.allowed,
    policyReasons: gate.allowed ? [gate.reason] : gate.violations,
    policyWarnings: warnings,
    authorizedAssetCount: engagement.inScopeAssets.length,
    exclusionCount: engagement.outOfScopeExclusions.length,
    allowedPorts:
      engagement.allowedPorts && engagement.allowedPorts.length > 0
        ? [...engagement.allowedPorts]
        : [...DEFAULT_ALLOWED_PORTS],
    permittedDomains: [...engagement.permittedDomains],
    automationPolicy: engagement.automationPolicy,
    maxRequestsPerSecond: engagement.maxRequestsPerSecond,
    engagementMode: gate.engagementMode,
    validityWindow: {
      validFrom: engagement.validFrom,
      validUntil: engagement.validUntil,
      isValidFormat,
      isActiveNow,
      daysRemaining,
    },
    restrictions: [...(engagement.testRestrictions || [])],
    dataHandlingRules: engagement.dataHandlingRules,
    requireHumanDisclosureApproval: engagement.requireHumanDisclosureApproval,
  };
}

export function duplicateEngagementProfile(
  source: EngagementRecord,
  options?: { name?: string; actor?: string }
): EngagementRecord {
  const now = new Date().toISOString();
  const actor = options?.actor?.trim() || "Workspace Operator";
  const copy: EngagementRecord = {
    ...source,
    id: `eng-${crypto.randomUUID().slice(0, 8)}`,
    name: options?.name?.trim() || `${source.name} (Copy)`,
    status: "draft",
    inScopeAssets: [...source.inScopeAssets],
    outOfScopeExclusions: [...source.outOfScopeExclusions],
    allowedPorts: [...(source.allowedPorts ?? DEFAULT_ALLOWED_PORTS)],
    permittedDomains: [...source.permittedDomains],
    testRestrictions: [...(source.testRestrictions || [])],
    discoveredAssets: [],
    applicationMap: [...(source.applicationMap || [])],
    mappingUnknowns: [...(source.mappingUnknowns || [])],
    triageRecords: [],
    lifecycleStages: undefined,
    createdAt: now,
    updatedAt: now,
    revokedAt: undefined,
    revokedReason: undefined,
    archivedAt: undefined,
    scopeHistory: [
      {
        id: `audit-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        actor,
        action: "duplicated",
        summary: `Duplicated from engagement '${source.name}' (${source.id}) as draft profile.`,
        changedFields: ["created"],
      },
    ],
  };
  return hydrateEngagementLifecycle(copy);
}

export function exportEngagementProfile(engagement: EngagementRecord) {
  return {
    schema: "ai-vapt-scope-profile/v3.0",
    exportedAt: new Date().toISOString(),
    profile: {
      name: engagement.name,
      platform: engagement.platform,
      organization: engagement.organization,
      authorizationRef: engagement.authorizationRef,
      authorizedBy: engagement.authorizedBy,
      validFrom: engagement.validFrom,
      validUntil: engagement.validUntil,
      status: engagement.status,
      inScopeAssets: [...engagement.inScopeAssets],
      outOfScopeExclusions: [...engagement.outOfScopeExclusions],
      allowedPorts: [...(engagement.allowedPorts ?? DEFAULT_ALLOWED_PORTS)],
      permittedDomains: [...engagement.permittedDomains],
      automationPolicy: engagement.automationPolicy,
      maxRequestsPerSecond: engagement.maxRequestsPerSecond,
      policyNotes: engagement.policyNotes,
      policySnapshot: engagement.policySnapshot,
      dataHandlingRules: engagement.dataHandlingRules,
      testRestrictions: [...(engagement.testRestrictions || [])],
      engagementMode: engagement.engagementMode,
      requireHumanDisclosureApproval: engagement.requireHumanDisclosureApproval,
    },
  };
}

export function parseImportedEngagementProfile(
  rawPayload: unknown,
  actor = "Workspace Operator"
): { ok: boolean; error?: string; engagement?: EngagementRecord } {
  if (!rawPayload || typeof rawPayload !== "object") {
    return { ok: false, error: "Import payload must be a JSON object." };
  }
  const obj = rawPayload as Record<string, unknown>;
  const src = (obj.profile && typeof obj.profile === "object" ? obj.profile : obj) as Record<string, unknown>;

  const name = String(src.name || "").trim();
  if (!name) {
    return { ok: false, error: "Imported scope profile is missing a required 'name'." };
  }
  const inScopeAssets = normalizeStringList(src.inScopeAssets);
  const outOfScopeExclusions = normalizeStringList(src.outOfScopeExclusions);
  for (const asset of inScopeAssets) {
    if (FORBIDDEN_APPROVAL_PATTERNS.some((re) => re.test(asset) || re.test(normalizeAssetHost(asset)))) {
      return { ok: false, error: `Import rejected: asset '${asset}' matches a prohibited namespace.` };
    }
    const conflict = findMatchingExclusion(asset, outOfScopeExclusions);
    if (conflict) {
      return {
        ok: false,
        error: `Import rejected: in-scope asset '${asset}' conflicts with out-of-scope exclusion '${conflict}'.`,
      };
    }
  }

  const now = new Date();
  const defaultUntil = new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000).toISOString();
  const validFrom = String(src.validFrom || now.toISOString()).trim();
  const validUntil = String(src.validUntil || defaultUntil).trim();
  const fromMs = Date.parse(validFrom);
  const untilMs = Date.parse(validUntil);
  if (!Number.isFinite(fromMs) || !Number.isFinite(untilMs) || untilMs <= fromMs) {
    return { ok: false, error: "Import rejected: validFrom/validUntil timestamps are invalid or inverted." };
  }

  const rawPorts = normalizeAllowedPorts(src.allowedPorts);
  const allowedPorts = rawPorts.length > 0 ? rawPorts : [...DEFAULT_ALLOWED_PORTS];
  const rawDomains = Array.isArray(src.permittedDomains)
    ? (src.permittedDomains as AssessmentDomain[]).filter((d) => VALID_DOMAINS.has(d))
    : [];
  const permittedDomains: AssessmentDomain[] =
    rawDomains.length > 0 ? rawDomains : ["web_vapt", "api_security", "bug_bounty", "source_code"];
  const platform: BugBountyPlatform = VALID_PLATFORMS.has(src.platform as BugBountyPlatform)
    ? (src.platform as BugBountyPlatform)
    : "Independent VDP";

  const automationPolicy: AutomationPolicy =
    src.automationPolicy === "prohibited" ||
    src.automationPolicy === "rate_limited_only" ||
    src.automationPolicy === "permitted_within_scope"
      ? src.automationPolicy
      : "rate_limited_only";

  const engagementMode: EngagementMode =
    src.engagementMode === "manual" ||
    src.engagementMode === "artifact_only" ||
    src.engagementMode === "controlled_local_lab"
      ? src.engagementMode
      : "artifact_only";

  const nowIso = now.toISOString();
  const imported: EngagementRecord = {
    id: `eng-${crypto.randomUUID().slice(0, 8)}`,
    name,
    platform,
    organization: String(src.organization || "Imported Organization").trim(),
    authorizationRef: String(src.authorizationRef || "IMPORTED-PENDING-VERIFICATION").trim(),
    authorizedBy: String(src.authorizedBy || actor).trim(),
    validFrom,
    validUntil,
    status: "draft",
    inScopeAssets,
    outOfScopeExclusions,
    allowedPorts,
    permittedDomains,
    automationPolicy,
    maxRequestsPerSecond: Math.max(0, Math.min(20, Number(src.maxRequestsPerSecond ?? 2) || 2)),
    policyNotes: String(src.policyNotes || "Imported scope profile — verify authorization before approval.").slice(0, 4000),
    policySnapshot: src.policySnapshot ? String(src.policySnapshot).slice(0, 4000) : undefined,
    dataHandlingRules: src.dataHandlingRules ? String(src.dataHandlingRules).slice(0, 2000) : undefined,
    testRestrictions: normalizeStringList(src.testRestrictions),
    engagementMode,
    requireHumanDisclosureApproval: src.requireHumanDisclosureApproval !== false,
    createdAt: nowIso,
    updatedAt: nowIso,
    scopeHistory: [
      {
        id: `audit-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: nowIso,
        actor,
        action: "imported",
        summary: `Imported scope profile '${name}' (${inScopeAssets.length} asset(s), ${outOfScopeExclusions.length} exclusion(s)) in draft status pending explicit approval.`,
        changedFields: ["imported"],
      },
    ],
  };

  return { ok: true, engagement: hydrateEngagementLifecycle(imported) };
}

