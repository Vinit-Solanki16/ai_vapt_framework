import crypto from "node:crypto";
import path from "node:path";
import express from "express";
import cors from "cors";
import multer from "multer";
import type {
  ArtifactInputFile,
  AssessmentDomain,
  AssessmentRun,
  BugBountyStageId,
  BugBountyStageStatus,
  DisclosureSubmission,
  EngagementAssetRecord,
  EngagementMode,
  EngagementRecord,
  RemediationStatus,
  ReportImportFormat,
  TriageRetestStatus,
  VerificationStatus,
} from "./server/types.ts";
import {
  cancelAssessmentRun,
  cancelRunsForEngagement,
  executeAssessment,
  recoverInterruptedRunsOnStartup,
  resumeAssessmentRun,
  startAssessmentAsync,
} from "./server/orchestrator.ts";
import {
  clearRuntimeProviderApiKey,
  createEmptyTelemetry,
  getActiveJob,
  getActiveRunCount,
  getSystemReadinessAndMatrix,
  loadState,
  MAX_CONCURRENT_RUNS,
  publishRunStreamEvent,
  registerActiveJob,
  resolveRoleAiConfig,
  saveState,
  setRuntimeProviderApiKey,
  subscribeRunStream,
  unregisterActiveJob,
} from "./server/store.ts";
import {
  redactForExternalAi,
  validateProviderBaseUrl,
  validateTargetAgainstEngagement,
} from "./server/engines/confidentiality.ts";
import { compareAssessmentRuns } from "./server/engines/apiAndDevSecOpsAnalyzer.ts";
import {
  generateCsvReport,
  generateCycloneDxSbom,
  generateHtmlReport,
  generateMarkdownReport,
  generateResponsibleDisclosureDraft,
  generateSarif210,
} from "./server/engines/reportingEngine.ts";
import {
  summarizeSeverityCounts,
  verifyEvidenceDigest,
  verifyEvidenceIntegrity,
} from "./server/engines/evidenceAndGap.ts";
import { getLabFixtureForDomain } from "./server/engines/labFixtures.ts";
import {
  discoverProviderModels,
  verifyProviderConnection,
  verifyProviderToolCalling,
} from "./server/engines/aiProviderClient.ts";
import {
  checkRoleProviderCompatibility,
  deleteEngagementFromStrixGateway,
  syncEngagementToStrixGateway,
  syncProviderToStrixGateway,
} from "./server/engines/strixBridge.ts";
import {
  claimFirstRunAdminPasscode,
  createOperatorSession,
  getAuthStatusForRequest,
  isAuthStrictlyEnforced,
  requireOperatorRole,
  resolveConfiguredBindHost,
  revokeOperatorSession,
  setAuthEnforcementPolicy,
  verifyPasscode,
} from "./server/engines/auth.ts";
import { getProviderCredentialWithSource } from "./server/engines/credentialVault.ts";
import {
  getSecurityToolInventory,
  verifyToolOnControlledLabFixture,
} from "./server/engines/toolManager.ts";
import { importSecurityToolReport } from "./server/engines/reportImporters.ts";
import {
  applyEngagementScopeUpdate,
  computeEffectiveScopePreview,
  createTriageRetestRecord,
  DEFAULT_ALLOWED_PORTS,
  duplicateEngagementProfile,
  exportEngagementProfile,
  findMatchingExclusion,
  hydrateEngagementLifecycle,
  normalizeAllowedPorts,
  parseApplicationMapInput,
  parseImportedEngagementProfile,
  reviewDiscoveredAsset,
  transitionEngagementStage,
  type EngagementScopePatch,
} from "./server/engines/bugBountyLifecycle.ts";
import {
  buildGap1CandidateRecords,
  calculateGap1GeneralizedV2Score,
} from "./server/engines/evidenceAndGap.ts";
import { captureResourceUsage } from "./server/store.ts";
import { executeAiSecurityToolDirect } from "./server/engines/externalToolRunner.ts";
import {
  AI_BEHAVIORAL_PROBE_CATALOG,
  AI_SECURITY_FRAMEWORK_CATALOG,
  analyzeAiSecurityArtifacts,
  buildInitialAiPipelineStages,
  clearIsolatedTargetAiCredential,
  handleControlledAiLabTargetRequest,
  hasIsolatedTargetAiCredential,
  invokeEvaluatorAiReview,
  runControlledAiBehavioralEvaluation,
  setIsolatedTargetAiCredential,
} from "./server/engines/aiSecurityAnalyzer.ts";
import {
  ANTIGRAVITY_MODELS,
  cancelAgyCliLoginFlow,
  clearGoogleOAuthBearerSession,
  getAntigravityStatus,
  getGoogleOAuthBearerSessionMeta,
  logoutAntigravitySession,
  normalizeAntigravityAuthMethod,
  startAgyCliLoginFlow,
  verifyAntigravityAccountAndDiscoverModels,
} from "./server/engines/antigravityClient.ts";
import {
  approveAndApplyAssistantChange,
  approveAndExecuteAssistantOperation,
  cancelAssistantSessionStream,
  listApprovedDiagnostics,
  proposeAssistantFileChange,
  proposeAssistantOperation,
  recoverIncompleteAssistantTransactionsOnStartup,
  rejectAssistantChange,
  rejectAssistantOperation,
  rollbackAssistantChange,
  runApprovedDiagnostic,
  runAssistantTurn,
} from "./server/engines/assistantEngine.ts";
import type {
  AiAssessmentMode,
  AiTargetCategory,
  AiTargetProfile,
  AntigravityAuthMethod,
  AntigravityExecutionMode,
  AntigravityReasoningLevel,
  AntigravityEscalationPolicy,
  AssistantContextRef,
  AssistantDiagnosticId,
  AssistantOperationType,
  AssistantSession,
} from "./server/types.ts";

const PORT = Number(process.env.PORT || 3000);
const BIND_HOST = resolveConfiguredBindHost();
const MAX_UPLOAD_MB = Number(process.env.AI_VAPT_MAX_UPLOAD_MB || 25);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_MB * 1024 * 1024,
    files: 25,
  },
});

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
  "ai_security",
]);

function parseAssessmentForm(req: express.Request): {
  error?: string;
  input?: Parameters<typeof startAssessmentAsync>[0];
} {
  const domain = String(req.body.domain || "source_code") as AssessmentDomain;
  if (!VALID_DOMAINS.has(domain)) {
    return { error: `Unsupported assessment domain: ${domain}` };
  }
  const projectName = String(req.body.projectName || "").trim();
  const engagementId = String(req.body.engagementId || "").trim();
  if (!engagementId) {
    return { error: "An authorized engagement profile must be selected." };
  }

  const uploaded = (req.files as Express.Multer.File[] | undefined) || [];
  const files: ArtifactInputFile[] = uploaded.map((f) => ({
    name: path.basename(f.originalname || "uploaded.bin"),
    content: f.buffer,
  }));

  const inlineFileName = String(req.body.inlineFileName || "").trim();
  const inlineContent = typeof req.body.inlineContent === "string" ? req.body.inlineContent : "";
  if (inlineContent.trim().length > 0) {
    const safeName = path.basename(inlineFileName || "pasted_artifact.txt");
    files.push({ name: safeName, content: Buffer.from(inlineContent, "utf8") });
  }

  const useLabFixture =
    req.body.useLabFixture === true ||
    req.body.useLabFixture === "true" ||
    req.body.useLabFixture === "1";

  const rawWebMode = String(req.body.webVaptMode || "").trim();
  const webVaptMode =
    rawWebMode === "strix_dynamic" ||
    rawWebMode === "strix_lightweight" ||
    rawWebMode === "static_review_only"
      ? rawWebMode
      : undefined;

  const rawScanMode = String(req.body.scanMode || "").trim();
  const scanMode =
    rawScanMode === "quick" || rawScanMode === "standard" || rawScanMode === "deep"
      ? rawScanMode
      : "standard";

  return {
    input: {
      projectName: projectName || `${domain} Assessment`,
      domain,
      engagementId,
      targetSummary: String(req.body.targetSummary || "").trim(),
      files,
      useLabFixture,
      gap2PivotThreshold: Math.max(1, Math.min(5, Number(req.body.gap2PivotThreshold || 2))),
      enableAiTriage:
        req.body.enableAiTriage === true ||
        req.body.enableAiTriage === "true" ||
        req.body.enableAiTriage === "1",
      webVaptMode,
      scanMode,
    },
  };
}

function createApiRouter() {
  const router = express.Router();

  const viewerGuard = requireOperatorRole(["admin", "operator", "viewer"]);
  const operatorGuard = requireOperatorRole(["admin", "operator"]);
  const adminGuard = requireOperatorRole(["admin"]);

  // Health probe (intentionally minimal, no secrets)
  router.get("/health", (_req, res) => {
    const state = loadState();
    res.json({
      status: "ok",
      version: "3.0.0",
      bindHost: BIND_HOST,
      authEnforced: isAuthStrictlyEnforced(),
      timestamp: new Date().toISOString(),
      activeRuns: getActiveRunCount(),
      maxConcurrentRuns: MAX_CONCURRENT_RUNS,
      counts: {
        engagements: state.engagements.length,
        runs: state.runs.length,
        disclosures: state.disclosures.length,
      },
    });
  });

  // Operator Auth & RBAC Management
  router.get("/auth/status", (req, res) => {
    res.json(getAuthStatusForRequest(req));
  });

  router.post("/auth/bootstrap", (req, res) => {
    const passcode = String(req.body?.passcode || "");
    const enforceImmediately = req.body?.enforceImmediately !== false;
    const result = claimFirstRunAdminPasscode(passcode, enforceImmediately);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    const session = createOperatorSession("admin_local", "admin", "bearer");
    res.status(201).json({
      token: session.token,
      userId: session.userId,
      role: session.role,
      auth: getAuthStatusForRequest(req),
    });
  });

  router.post("/auth/login", (req, res) => {
    const passcode = String(req.body?.passcode || "");
    const check = verifyPasscode(passcode);
    if (!check.valid) {
      res.status(401).json({ error: "Invalid operator passcode." });
      return;
    }
    const session = createOperatorSession(check.userId, check.role, "bearer");
    res.json({
      token: session.token,
      userId: session.userId,
      role: session.role,
    });
  });

  router.post("/auth/logout", (req, res) => {
    const authHeader = req.headers.authorization;
    if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
      revokeOperatorSession(authHeader.slice(7).trim());
    }
    res.json({ ok: true });
  });

  router.patch("/auth/policy", adminGuard, (req, res) => {
    const requireAuth = Boolean(req.body?.requireAuth);
    const result = setAuthEnforcementPolicy(requireAuth);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ ok: true, auth: getAuthStatusForRequest(req) });
  });

  // System Readiness & Deep Runtime Diagnostics
  router.get("/readiness", viewerGuard, async (req, res) => {
    const forceRefresh = req.query.refresh === "1" || req.query.refresh === "true";
    const readiness = await getSystemReadinessAndMatrix(forceRefresh);
    res.json(readiness);
  });

  // Unified Security Tool Manager (Multi-Runtime Inventory, Controlled Fixture Verification & Report Import)
  router.get("/tools", viewerGuard, async (req, res) => {
    const forceRefresh = req.query.refresh === "1" || req.query.refresh === "true";
    const engagementId = typeof req.query.engagementId === "string" ? req.query.engagementId.trim() : "";
    const state = loadState();
    const engagement = engagementId ? state.engagements.find((e) => e.id === engagementId) || null : null;
    const inventory = await getSecurityToolInventory(forceRefresh, engagement);
    res.json(inventory);
  });

  router.post("/tools/:id/verify", operatorGuard, async (req, res) => {
    const toolId = String(req.params.id || "").trim();
    const result = await verifyToolOnControlledLabFixture(toolId);
    res.status(result.ok ? 200 : 400).json(result);
  });

  router.post("/tools/:id/execute-ai", operatorGuard, async (req, res) => {
    const toolId = String(req.params.id || "").trim();
    if (toolId !== "garak" && toolId !== "pyrit" && toolId !== "promptfoo" && toolId !== "modelscan") {
      res.status(400).json({ error: `Tool '${toolId}' is not a direct-execution AI security tool adapter.` });
      return;
    }
    const state = loadState();
    const engagementId = String((req.body as { engagementId?: string })?.engagementId || "default-local");
    const engagement = state.engagements.find((e) => e.id === engagementId);
    const isControlledLocalLab = Boolean(
      engagement &&
        engagement.status === "approved" &&
        (engagement.engagementMode === "controlled_local_lab" || engagement.id === "default-local")
    );
    const targetUrl = typeof req.body?.targetUrl === "string" ? req.body.targetUrl.trim() : undefined;
    const artifactPath = typeof req.body?.artifactPath === "string" ? req.body.artifactPath.trim() : undefined;
    const result = await executeAiSecurityToolDirect({
      toolId,
      targetUrl,
      artifactPath,
      isControlledLocalLab,
    });
    res.json(result);
  });

  const VALID_IMPORT_FORMATS = new Set<ReportImportFormat>([
    "nuclei_jsonl",
    "zap_json",
    "zap_xml",
    "subfinder",
    "ffuf_json",
    "nmap_xml",
    "sqlmap_summary",
    "ghidra_sarif_json",
    "httpx_jsonl",
    "katana_jsonl",
    "burp_xml",
    "caido_har",
    "garak_jsonl",
    "pyrit_json",
    "promptfoo_json",
    "modelscan_json",
  ]);

  router.post("/tools/import", operatorGuard, upload.single("file"), (req, res) => {
    try {
      const format = String(req.body?.format || "").trim() as ReportImportFormat;
      if (!VALID_IMPORT_FORMATS.has(format)) {
        res.status(400).json({ error: `Unsupported report import format: '${format}'.` });
        return;
      }
      const uploadedFile = req.file as Express.Multer.File | undefined;
      const content = uploadedFile
        ? uploadedFile.buffer.toString("utf8")
        : String(req.body?.content || "");
      const sourceFileName = path.basename(
        uploadedFile?.originalname || String(req.body?.sourceFileName || `${format}.txt`)
      );
      const engagementId = String(req.body?.engagementId || "default-local").trim();
      const domain = (VALID_DOMAINS.has(req.body?.domain) ? req.body.domain : "bug_bounty") as AssessmentDomain;

      const state = loadState();
      const engagement = state.engagements.find((e) => e.id === engagementId);
      if (!engagement) {
        res.status(404).json({ error: `Engagement '${engagementId}' not found.` });
        return;
      }

      const runId = `imp-${crypto.randomBytes(4).toString("hex")}`;
      const imported = importSecurityToolReport({
        format,
        content,
        sourceFileName,
        runId,
        domain,
      });

      const hydrated = hydrateEngagementLifecycle(engagement);
      Object.assign(engagement, hydrated);

      // Append discovered assets as UNAPPROVED (never auto-gain scope authorization!)
      const existingAssetKeys = new Set(
        (engagement.discoveredAssets || []).map((a) => a.asset.toLowerCase())
      );
      let assetsAdded = 0;
      for (const a of imported.discoveredAssets) {
        if (!existingAssetKeys.has(a.asset.toLowerCase())) {
          engagement.discoveredAssets!.unshift(a);
          existingAssetKeys.add(a.asset.toLowerCase());
          assetsAdded += 1;
        }
      }

      // Append application map entries
      const existingMapKeys = new Set(
        (engagement.applicationMap || []).map((m) => `${m.method}:${m.host}:${m.path}`)
      );
      let mapAdded = 0;
      for (const m of imported.applicationMapEntries) {
        const key = `${m.method}:${m.host}:${m.path}`;
        if (!existingMapKeys.has(key)) {
          engagement.applicationMap!.unshift(m);
          existingMapKeys.add(key);
          mapAdded += 1;
        }
      }

      // Record evidence source on relevant lifecycle stages
      const stages = engagement.lifecycleStages || [];
      if (assetsAdded > 0) {
        const s2 = stages.find((s) => s.id === "asset_inventory");
        if (s2) {
          s2.evidenceSources = [...new Set([...s2.evidenceSources, `Imported ${assetsAdded} unapproved asset(s) from ${sourceFileName} (${format})`])].slice(-8);
          if (s2.status === "not_started") s2.status = "in_review";
          s2.updatedAt = imported.importedAt;
        }
      }
      if (mapAdded > 0) {
        const s3 = stages.find((s) => s.id === "application_mapping");
        if (s3) {
          s3.evidenceSources = [...new Set([...s3.evidenceSources, `Imported ${mapAdded} endpoint(s) from ${sourceFileName} (${format})`])].slice(-8);
          if (s3.status === "not_started") s3.status = "in_review";
          s3.updatedAt = imported.importedAt;
        }
      }

      let createdRunId: string | undefined;
      if (imported.findings.length > 0 || imported.openPorts.length > 0) {
        const now = imported.importedAt;
        const gap1Candidates = buildGap1CandidateRecords(imported.findings);
        const importedRun: AssessmentRun = {
          id: runId,
          projectName: `Imported ${format} (${sourceFileName})`,
          domain,
          executionKind: "static_analysis",
          isLabFixture: false,
          dynamicVerificationStatus: "static_review_only",
          engagementId: engagement.id,
          targetSummary: `import://${format}/${sourceFileName}`,
          status: "completed",
          createdAt: now,
          completedAt: now,
          durationMs: 1,
          filesAnalyzed: 1,
          bytesAnalyzed: Buffer.byteLength(content, "utf8"),
          gap2PivotThreshold: 2,
          gap2Trace: [
            {
              timestamp: now,
              eventType: "INIT",
              detail: `Operator imported ${format} report (${sourceFileName}, SHA-256 ${imported.sha256.slice(0, 16)}…).`,
            },
            {
              timestamp: now,
              eventType: "COMPLETED",
              detail: `Normalized ${imported.findings.length} unverified observation(s), ${assetsAdded} unapproved asset(s), ${mapAdded} mapped endpoint(s), and ${imported.openPorts.length} port record(s).`,
            },
          ],
          findings: imported.findings,
          sbomComponents: [],
          binarySummaries: [],
          untestedCategories: [
            "Imported observations have NOT been independently re-verified against a live runtime by AI-VAPT.",
          ],
          limitations: [
            "All imported scanner findings start with verificationStatus='unverified' and origin='imported_tool_report' until reviewed by an operator.",
            ...imported.warnings,
          ],
          summaryCounts: summarizeSeverityCounts(imported.findings),
          aiProviderUsed: "Operator Tool Report Importer (Deterministic)",
          confidentialityRedactions: imported.redactionsApplied,
          telemetry: {
            currentStage: "Completed (Imported Report)",
            progressPercent: 100,
            progressMeasured: true,
            activeWorkerCount: 0,
            workers: [],
            toolSummaries: [
              {
                invocationId: `import-${format}`,
                toolName: `Report Importer (${format})`,
                stage: "Operator Report Import",
                status: "succeeded",
                startedAt: now,
                completedAt: now,
                durationMs: 1,
                itemsProcessed: 1,
                findingsProduced: imported.findings.length,
              },
            ],
            gap1Candidates,
            gap1AlgorithmUsed: gap1Candidates.length > 0 ? "GAP-1-v2-generalized" : "none",
            gap2ExecutedPivots: 0,
            gap2AttemptedProbes: 0,
            events: [
              {
                seq: 1,
                eventId: `imp-ev-${runId}`,
                timestamp: now,
                type: "run_completed",
                stage: "Operator Report Import",
                message: `Imported ${sourceFileName} (${format}): ${imported.findings.length} finding(s), ${assetsAdded} unapproved asset(s), ${mapAdded} route(s).`,
              },
            ],
            errors: [],
            openPorts: imported.openPorts.length > 0 ? imported.openPorts : undefined,
            resourceUsage: captureResourceUsage(),
            aiUsage: {
              providerLabel: "Deterministic Report Importer",
              requests: 0,
              promptTokens: 0,
              completionTokens: 0,
              estimatedCostUsd: 0,
              usageMeasured: true,
              budgetBlocked: false,
              confidentialityRedactions: imported.redactionsApplied,
            },
          },
        };
        state.runs.unshift(importedRun);
        createdRunId = runId;

        const s5 = stages.find((s) => s.id === "security_assessment");
        if (s5) {
          s5.evidenceSources = [...new Set([...s5.evidenceSources, `Imported ${imported.findings.length} observation(s) from ${sourceFileName} (Run ${runId})`])].slice(-8);
          if (s5.status === "not_started") s5.status = "in_review";
          s5.updatedAt = now;
        }
      }

      saveState(state);
      res.status(201).json({
        ok: true,
        format,
        sourceFileName,
        sha256: imported.sha256,
        importedAt: imported.importedAt,
        findingsImported: imported.findings.length,
        assetsImported: assetsAdded,
        mapEntriesImported: mapAdded,
        openPortsImported: imported.openPorts.length,
        redactionsApplied: imported.redactionsApplied,
        warnings: imported.warnings,
        runId: createdRunId,
        engagementId: engagement.id,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : "Failed to import security tool report.",
      });
    }
  });

  // Lab fixture preview metadata
  router.get("/fixtures/:domain", viewerGuard, (req, res) => {
    const domain = req.params.domain as AssessmentDomain;
    if (!VALID_DOMAINS.has(domain)) {
      res.status(400).json({ error: "Unsupported assessment domain." });
      return;
    }
    const fixture = getLabFixtureForDomain(domain);
    res.json({
      id: fixture.id,
      domain: fixture.domain,
      label: fixture.label,
      description: fixture.description,
      targetSummary: fixture.targetSummary,
      fileNames: fixture.files.map((f) => f.name),
    });
  });

  // Engagements & Editable Scope Management
  router.get("/engagements", viewerGuard, (req, res) => {
    const state = loadState();
    const q = typeof req.query.q === "string" ? req.query.q.trim().toLowerCase() : "";
    const statusFilter = typeof req.query.status === "string" ? req.query.status.trim().toLowerCase() : "";
    const includeArchived = req.query.includeArchived === "1" || req.query.includeArchived === "true" || statusFilter === "archived";

    let list = state.engagements;
    if (!includeArchived && !statusFilter) {
      // Keep full list by default for backward compatibility when no query params supplied;
      // filter only when caller explicitly requests search/filter params.
      list = state.engagements;
    }
    if (statusFilter && statusFilter !== "all") {
      list = list.filter((e) => e.status === statusFilter);
    }
    if (q) {
      list = list.filter(
        (e) =>
          e.name.toLowerCase().includes(q) ||
          e.organization.toLowerCase().includes(q) ||
          e.authorizationRef.toLowerCase().includes(q) ||
          e.platform.toLowerCase().includes(q) ||
          e.inScopeAssets.some((a) => a.toLowerCase().includes(q))
      );
    }
    res.json({ engagements: list });
  });

  router.post("/engagements/import", adminGuard, async (req, res) => {
    const actor = String(req.body?.actor || "Workspace Operator").trim();
    const payload = req.body?.profile ? req.body : req.body?.payload ?? req.body;
    const parsed = parseImportedEngagementProfile(payload, actor);
    if (!parsed.ok || !parsed.engagement) {
      res.status(400).json({ error: parsed.error || "Invalid scope profile JSON." });
      return;
    }
    const state = loadState();
    state.engagements.unshift(parsed.engagement);
    saveState(state);
    const gatewaySync = await syncEngagementToStrixGateway(parsed.engagement);
    res.status(201).json({
      engagement: parsed.engagement,
      preview: computeEffectiveScopePreview(parsed.engagement),
      gatewaySync,
    });
  });

  router.post("/engagements", adminGuard, async (req, res) => {
    const body = req.body as Partial<EngagementRecord>;
    const name = String(body.name || "").trim();
    const organization = String(body.organization || "").trim();
    const authorizationRef = String(body.authorizationRef || "").trim();
    if (!name || !organization || !authorizationRef) {
      res.status(400).json({
        error: "Program name, organization, and documented authorization reference are required.",
      });
      return;
    }
    const inScopeAssets = Array.isArray(body.inScopeAssets)
      ? body.inScopeAssets.map((s) => String(s).trim()).filter(Boolean)
      : [];
    if (inScopeAssets.length === 0) {
      res.status(400).json({ error: "At least one explicit in-scope asset is required." });
      return;
    }
    const outOfScopeExclusions = Array.isArray(body.outOfScopeExclusions)
      ? body.outOfScopeExclusions.map((s) => String(s).trim()).filter(Boolean)
      : [];
    for (const asset of inScopeAssets) {
      const conflict = findMatchingExclusion(asset, outOfScopeExclusions);
      if (conflict) {
        res.status(400).json({
          error: `Scope conflict: in-scope asset '${asset}' matches explicit exclusion '${conflict}'.`,
        });
        return;
      }
    }

    const now = new Date().toISOString();
    const validFrom = String(body.validFrom || now).trim();
    const validUntil = String(body.validUntil || new Date(Date.now() + 180 * 24 * 3600 * 1000).toISOString()).trim();
    const fromMs = Date.parse(validFrom);
    const untilMs = Date.parse(validUntil);
    if (!Number.isFinite(fromMs) || !Number.isFinite(untilMs) || untilMs <= fromMs) {
      res.status(400).json({
        error: "Invalid authorization validity period: validFrom and validUntil must be valid ISO dates with validUntil > validFrom.",
      });
      return;
    }

    const parsedPorts = normalizeAllowedPorts(body.allowedPorts);
    const allowedPorts = parsedPorts.length > 0 ? parsedPorts : [...DEFAULT_ALLOWED_PORTS];

    const record: EngagementRecord = {
      id: `eng-${crypto.randomBytes(4).toString("hex")}`,
      name,
      platform: body.platform || "Independent VDP",
      organization,
      authorizationRef,
      authorizedBy: String(body.authorizedBy || "Security Lead").trim(),
      validFrom,
      validUntil,
      status:
        body.status && ["approved", "draft", "revoked", "expired", "archived"].includes(body.status)
          ? body.status
          : "approved",
      inScopeAssets,
      outOfScopeExclusions,
      allowedPorts,
      permittedDomains:
        Array.isArray(body.permittedDomains) && body.permittedDomains.length > 0
          ? body.permittedDomains.filter((d): d is AssessmentDomain => VALID_DOMAINS.has(d))
          : ["api_security", "bug_bounty", "source_code"],
      automationPolicy: body.automationPolicy || "rate_limited_only",
      maxRequestsPerSecond: Math.max(0, Math.min(20, Number(body.maxRequestsPerSecond ?? 2))),
      policyNotes: String(body.policyNotes || "").trim(),
      requireHumanDisclosureApproval: body.requireHumanDisclosureApproval !== false,
      engagementMode: (["manual", "artifact_only", "controlled_local_lab"].includes(String(body.engagementMode || ""))
        ? body.engagementMode
        : "artifact_only") as EngagementMode,
      policySnapshot: typeof body.policySnapshot === "string" ? body.policySnapshot.trim().slice(0, 4000) : undefined,
      dataHandlingRules:
        typeof body.dataHandlingRules === "string" && body.dataHandlingRules.trim()
          ? body.dataHandlingRules.trim().slice(0, 2000)
          : undefined,
      testRestrictions: Array.isArray(body.testRestrictions)
        ? body.testRestrictions.map((s) => String(s).trim()).filter(Boolean)
        : undefined,
      scopeHistory: [
        {
          id: `audit-${crypto.randomBytes(4).toString("hex")}`,
          timestamp: now,
          actor: String(body.authorizedBy || "Workspace Operator").trim(),
          action: "created",
          summary: `Created engagement scope '${name}' (${inScopeAssets.length} asset(s), ${outOfScopeExclusions.length} exclusion(s), ref: ${authorizationRef}).`,
          changedFields: ["created"],
        },
      ],
      createdAt: now,
      updatedAt: now,
    };

    const hydratedRecord = hydrateEngagementLifecycle(record);
    const state = loadState();
    state.engagements.unshift(hydratedRecord);
    saveState(state);
    const gatewaySync = await syncEngagementToStrixGateway(hydratedRecord);
    res.status(201).json({
      engagement: hydratedRecord,
      preview: computeEffectiveScopePreview(hydratedRecord),
      gatewaySync,
    });
  });

  router.get("/engagements/:id/preview", viewerGuard, (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    res.json({ preview: computeEffectiveScopePreview(eng) });
  });

  router.get("/engagements/:id/export", viewerGuard, (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    res.json(exportEngagementProfile(eng));
  });

  router.post("/engagements/:id/duplicate", adminGuard, async (req, res) => {
    const state = loadState();
    const source = state.engagements.find((e) => e.id === req.params.id);
    if (!source) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    const copy = duplicateEngagementProfile(source, {
      name: typeof req.body?.name === "string" ? req.body.name : undefined,
      actor: typeof req.body?.actor === "string" ? req.body.actor : undefined,
    });
    state.engagements.unshift(copy);
    saveState(state);
    const gatewaySync = await syncEngagementToStrixGateway(copy);
    res.status(201).json({
      engagement: copy,
      preview: computeEffectiveScopePreview(copy),
      gatewaySync,
    });
  });

  router.post("/engagements/:id/revoke", adminGuard, async (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    if (eng.id === "default-local") {
      res.status(400).json({ error: "Default local laboratory engagement cannot be revoked." });
      return;
    }
    const reason = String(req.body?.reason || req.body?.authorizationNote || "Authorization revoked immediately by operator.").trim();
    const actor = String(req.body?.actor || "Workspace Operator").trim();

    const updateRes = applyEngagementScopeUpdate(eng, {
      status: "revoked",
      authorizationNote: reason,
      actor,
    });
    if (!updateRes.ok) {
      res.status(400).json({ error: updateRes.error });
      return;
    }
    const cancelRes = await cancelRunsForEngagement(eng.id, reason);
    if (updateRes.auditEntry && cancelRes.cancelledRunIds.length > 0) {
      updateRes.auditEntry.affectedRunsCancelled = cancelRes.cancelledRunIds;
    }
    saveState(state);
    const gatewaySync = await syncEngagementToStrixGateway(eng);
    res.status(cancelRes.failedCancellationRunIds.length > 0 ? 502 : 200).json({
      engagement: eng,
      preview: computeEffectiveScopePreview(eng),
      cancelledRunIds: cancelRes.cancelledRunIds,
      failedCancellationRunIds: cancelRes.failedCancellationRunIds,
      gatewaySync,
      ...(cancelRes.failedCancellationRunIds.length > 0
        ? {
            error: `Engagement revoked, but ${cancelRes.failedCancellationRunIds.length} active worker run(s) failed to terminate cleanly.`,
          }
        : {}),
    });
  });

  router.patch("/engagements/:id", adminGuard, async (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    const body = req.body as EngagementScopePatch & { mappingUnknowns?: string[] };
    if (eng.id === "default-local" && (body.status === "revoked" || body.status === "archived")) {
      res.status(400).json({ error: "Default local laboratory engagement cannot be revoked or archived." });
      return;
    }

    const updateRes = applyEngagementScopeUpdate(eng, body);
    if (!updateRes.ok) {
      res.status(400).json({ error: updateRes.error || "Invalid engagement scope update." });
      return;
    }
    if (Array.isArray(body.mappingUnknowns)) {
      eng.mappingUnknowns = body.mappingUnknowns.map((s) => String(s).trim()).filter(Boolean);
    }

    let cancelledRunIds: string[] = [];
    let failedCancellationRunIds: Array<{ runId: string; error: string }> = [];
    if (updateRes.scopeReducedOrRevoked) {
      const cancelRes = await cancelRunsForEngagement(
        eng.id,
        `Scope reduced or authorization changed (${updateRes.auditEntry?.summary || eng.status})`
      );
      cancelledRunIds = cancelRes.cancelledRunIds;
      failedCancellationRunIds = cancelRes.failedCancellationRunIds;
      if (updateRes.auditEntry && cancelledRunIds.length > 0) {
        updateRes.auditEntry.affectedRunsCancelled = cancelledRunIds;
      }
    }

    saveState(state);
    const gatewaySync = await syncEngagementToStrixGateway(eng);
    res.status(failedCancellationRunIds.length > 0 ? 502 : 200).json({
      engagement: eng,
      preview: computeEffectiveScopePreview(eng),
      cancelledRunIds,
      failedCancellationRunIds,
      gatewaySync,
      ...(failedCancellationRunIds.length > 0
        ? {
            error: `Scope updated, but ${failedCancellationRunIds.length} active worker run(s) failed to terminate cleanly.`,
          }
        : {}),
    });
  });

  router.delete("/engagements/:id", adminGuard, async (req, res) => {
    const state = loadState();
    const idx = state.engagements.findIndex((e) => e.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    const eng = state.engagements[idx];
    if (eng.id === "default-local") {
      res.status(400).json({ error: "Default local laboratory engagement is protected and cannot be deleted." });
      return;
    }
    const cancelRes = await cancelRunsForEngagement(eng.id, `Engagement '${eng.name}' deleted by operator.`);
    if (cancelRes.failedCancellationRunIds.length > 0) {
      res.status(502).json({
        error: `Cannot delete engagement '${eng.name}': failed to terminate ${cancelRes.failedCancellationRunIds.length} active worker run(s).`,
        cancelledRunIds: cancelRes.cancelledRunIds,
        failedCancellationRunIds: cancelRes.failedCancellationRunIds,
      });
      return;
    }
    state.engagements.splice(idx, 1);
    saveState(state);
    const gatewaySync = await deleteEngagementFromStrixGateway(eng.id);
    res.json({
      ok: true,
      deletedEngagementId: eng.id,
      cancelledRunIds: cancelRes.cancelledRunIds,
      failedCancellationRunIds: [],
      gatewaySync,
    });
  });

  // Eight-Stage Bug Bounty Lifecycle Controls
  router.patch("/engagements/:id/stages/:stageId", operatorGuard, (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    const stageId = String(req.params.stageId) as BugBountyStageId;
    const nextStatus = String(req.body?.status || "") as BugBountyStageStatus;
    if (!["not_started", "in_review", "blocked", "running", "completed", "skipped", "failed"].includes(nextStatus)) {
      res.status(400).json({ error: `Invalid stage status '${nextStatus}'.` });
      return;
    }
    const resTransition = transitionEngagementStage({
      engagement: eng,
      stageId,
      nextStatus,
      actor: String(req.body?.actor || "Workspace Operator"),
      note: typeof req.body?.note === "string" ? req.body.note : undefined,
    });
    if (!resTransition.ok) {
      saveState(state);
      res.status(403).json({ error: resTransition.error, engagement: eng });
      return;
    }
    saveState(state);
    res.json({ engagement: eng, stage: resTransition.stage });
  });

  router.post("/engagements/:id/assets", operatorGuard, (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    Object.assign(eng, hydrateEngagementLifecycle(eng));
    const asset = String(req.body?.asset || "").trim();
    if (!asset) {
      res.status(400).json({ error: "Asset hostname, URL, or identifier is required." });
      return;
    }
    const rec: EngagementAssetRecord = {
      id: `asset-${crypto.randomBytes(4).toString("hex")}`,
      asset,
      assetType: (["domain", "subdomain", "ip", "url", "api", "repo", "mobile", "other"].includes(String(req.body?.assetType))
        ? req.body.assetType
        : "domain") as EngagementAssetRecord["assetType"],
      provenance: String(req.body?.provenance || "Operator manual inventory").trim().slice(0, 160),
      approvalStatus: "unapproved",
      notes: typeof req.body?.notes === "string" ? req.body.notes.trim().slice(0, 400) : "Pending operator scope approval.",
      createdAt: new Date().toISOString(),
    };
    eng.discoveredAssets!.unshift(rec);
    saveState(state);
    res.status(201).json({ asset: rec, engagement: eng });
  });

  router.patch("/engagements/:id/assets/:assetId", adminGuard, async (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    const decision = req.body?.decision === "approved" ? "approved" : req.body?.decision === "excluded" ? "excluded" : null;
    if (!decision) {
      res.status(400).json({ error: "Asset review decision must be 'approved' or 'excluded'." });
      return;
    }
    const reviewed = reviewDiscoveredAsset({
      engagement: eng,
      assetId: String(req.params.assetId),
      decision,
      reviewedBy: String(req.body?.reviewedBy || "Workspace Operator"),
      notes: typeof req.body?.notes === "string" ? req.body.notes : undefined,
      authorizationNote:
        typeof req.body?.authorizationNote === "string" ? req.body.authorizationNote : undefined,
    });
    if (!reviewed.ok) {
      res.status(403).json({ error: reviewed.error });
      return;
    }
    let cancelledRunIds: string[] = [];
    let failedCancellationRunIds: Array<{ runId: string; error: string }> = [];
    if (reviewed.scopeReduced) {
      const cancelRes = await cancelRunsForEngagement(
        eng.id,
        `Inventory asset '${reviewed.asset?.asset || req.params.assetId}' excluded from authorized scope.`
      );
      cancelledRunIds = cancelRes.cancelledRunIds;
      failedCancellationRunIds = cancelRes.failedCancellationRunIds;
    }
    saveState(state);
    const gatewaySync = await syncEngagementToStrixGateway(eng);
    res.status(failedCancellationRunIds.length > 0 ? 502 : 200).json({
      asset: reviewed.asset,
      engagement: eng,
      cancelledRunIds,
      failedCancellationRunIds,
      gatewaySync,
    });
  });

  router.post("/engagements/:id/map", operatorGuard, (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    Object.assign(eng, hydrateEngagementLifecycle(eng));
    const content = String(req.body?.content || "");
    const sourceLabel = String(req.body?.sourceLabel || "Operator Specification").trim().slice(0, 120);
    const defaultHost = String(req.body?.defaultHost || eng.inScopeAssets[0] || "target-host").trim();
    const parsed = parseApplicationMapInput({ content, sourceLabel, defaultHost });
    const existingKeys = new Set(eng.applicationMap!.map((m) => `${m.method}:${m.host}:${m.path}`));
    let added = 0;
    for (const entry of parsed.entries) {
      const key = `${entry.method}:${entry.host}:${entry.path}`;
      if (!existingKeys.has(key)) {
        eng.applicationMap!.unshift(entry);
        existingKeys.add(key);
        added += 1;
      }
    }
    if (parsed.unknowns.length > 0) {
      eng.mappingUnknowns = [...new Set([...(eng.mappingUnknowns || []), ...parsed.unknowns])].slice(-20);
    }
    const s3 = eng.lifecycleStages?.find((s) => s.id === "application_mapping");
    if (s3 && added > 0) {
      if (s3.status === "not_started") s3.status = "in_review";
      s3.evidenceSources = [...new Set([...s3.evidenceSources, `${sourceLabel} (+${added} endpoint(s))`])].slice(-8);
      s3.updatedAt = new Date().toISOString();
    }
    saveState(state);
    res.status(201).json({
      added,
      unknownsAdded: parsed.unknowns.length,
      engagement: eng,
    });
  });

  router.post("/engagements/:id/triage", operatorGuard, (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    Object.assign(eng, hydrateEngagementLifecycle(eng));
    const title = String(req.body?.title || "").trim();
    if (!title) {
      res.status(400).json({ error: "Triage record title is required." });
      return;
    }
    const validTriageStatuses = new Set<TriageRetestStatus>([
      "pending",
      "duplicate",
      "accepted",
      "rejected",
      "needs_info",
      "retest_pending",
      "retest_verified",
      "resolved",
    ]);
    const rawStatus = String(req.body?.status || "pending") as TriageRetestStatus;
    const rec = createTriageRetestRecord({
      title,
      status: validTriageStatuses.has(rawStatus) ? rawStatus : "pending",
      findingId: typeof req.body?.findingId === "string" ? req.body.findingId : undefined,
      disclosureId: typeof req.body?.disclosureId === "string" ? req.body.disclosureId : undefined,
      programTicketRef: typeof req.body?.programTicketRef === "string" ? req.body.programTicketRef : undefined,
      retestSource: typeof req.body?.retestSource === "string" ? req.body.retestSource : undefined,
      notes: typeof req.body?.notes === "string" ? req.body.notes : undefined,
    });
    eng.triageRecords!.unshift(rec);
    const s8 = eng.lifecycleStages?.find((s) => s.id === "triage_and_retest");
    if (s8 && s8.status === "not_started") {
      s8.status = "in_review";
      s8.updatedAt = rec.updatedAt;
    }
    saveState(state);
    res.status(201).json({ triageRecord: rec, engagement: eng });
  });

  router.patch("/engagements/:id/triage/:recordId", operatorGuard, (req, res) => {
    const state = loadState();
    const eng = state.engagements.find((e) => e.id === req.params.id);
    if (!eng) {
      res.status(404).json({ error: "Engagement not found." });
      return;
    }
    Object.assign(eng, hydrateEngagementLifecycle(eng));
    const rec = eng.triageRecords!.find((t) => t.id === req.params.recordId);
    if (!rec) {
      res.status(404).json({ error: "Triage/retest record not found." });
      return;
    }
    const validTriageStatuses = new Set<TriageRetestStatus>([
      "pending",
      "duplicate",
      "accepted",
      "rejected",
      "needs_info",
      "retest_pending",
      "retest_verified",
      "resolved",
    ]);
    if (req.body?.status && validTriageStatuses.has(req.body.status)) {
      rec.status = req.body.status;
    }
    if (typeof req.body?.programTicketRef === "string") rec.programTicketRef = req.body.programTicketRef.trim();
    if (typeof req.body?.retestSource === "string") rec.retestSource = req.body.retestSource.trim();
    if (typeof req.body?.notes === "string") rec.notes = req.body.notes.trim().slice(0, 600);
    rec.updatedAt = new Date().toISOString();
    saveState(state);
    res.json({ triageRecord: rec, engagement: eng });
  });

  router.post("/scope/validate", viewerGuard, (req, res) => {
    const { target, engagementId, isAutomatedScan } = req.body as {
      target?: string;
      engagementId?: string;
      isAutomatedScan?: boolean;
    };
    const state = loadState();
    const engagement = state.engagements.find((e) => e.id === engagementId);
    const result = validateTargetAgainstEngagement(String(target || ""), engagement, {
      isAutomatedScan: Boolean(isAutomatedScan),
    });
    res.json(result);
  });

  // Assessments, Runs, Live SSE Telemetry & Execution Controls
  router.get("/runs", viewerGuard, (_req, res) => {
    const state = loadState();
    res.json({ runs: state.runs });
  });

  router.get("/runs/:id", viewerGuard, (req, res) => {
    const state = loadState();
    const run = state.runs.find((r) => r.id === req.params.id);
    if (!run) {
      res.status(404).json({ error: "Assessment run not found." });
      return;
    }
    res.json({ run });
  });

  // Live SSE Telemetry Stream (reconnect-safe, zero fabricated events)
  router.get("/runs/:id/stream", viewerGuard, (req, res) => {
    const state = loadState();
    const run = state.runs.find((r) => r.id === req.params.id);
    if (!run) {
      res.status(404).json({ error: "Assessment run not found." });
      return;
    }

    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.flushHeaders?.();

    const writeEvent = (eventName: string, data: unknown) => {
      res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    // Send immediate authoritative snapshot so browser refreshes restore full state
    writeEvent("snapshot", { run });

    const isTerminal = ["completed", "failed", "blocked", "cancelled"].includes(run.status);
    if (isTerminal) {
      writeEvent("done", { runId: run.id, status: run.status });
      res.end();
      return;
    }

    const unsubscribe = subscribeRunStream(run.id, (payload) => {
      const latestRun = loadState().runs.find((r) => r.id === run.id);
      writeEvent("telemetry", {
        event: payload.event,
        runStatus: payload.runStatus,
        telemetry: payload.telemetry,
        run: latestRun,
      });
      if (["completed", "failed", "blocked", "cancelled"].includes(payload.runStatus)) {
        writeEvent("done", { runId: run.id, status: payload.runStatus });
        cleanup();
        res.end();
      }
    });

    const heartbeat = setInterval(() => {
      res.write(": heartbeat\n\n");
    }, 10000);

    const cleanup = () => {
      clearInterval(heartbeat);
      unsubscribe();
    };

    req.on("close", cleanup);
  });

  // Async live start (preferred by Live Assessment Operations Center)
  router.post("/assessments/start", operatorGuard, upload.array("files", 25), async (req, res) => {
    try {
      const parsed = parseAssessmentForm(req);
      if (parsed.error || !parsed.input) {
        res.status(400).json({ error: parsed.error || "Invalid assessment input." });
        return;
      }
      const { run } = await startAssessmentAsync(parsed.input);
      res.status(run.status === "blocked" ? 201 : 202).json({ run });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to start assessment.",
      });
    }
  });

  // Synchronous-await endpoint (backward compatible for scripts & tests)
  router.post("/assessments/run", operatorGuard, upload.array("files", 25), async (req, res) => {
    try {
      const parsed = parseAssessmentForm(req);
      if (parsed.error || !parsed.input) {
        res.status(400).json({ error: parsed.error || "Invalid assessment input." });
        return;
      }
      const run = await executeAssessment(parsed.input);
      res.status(201).json({ run });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to execute assessment.",
      });
    }
  });

  // Stop / Cancel an active run
  router.post("/runs/:id/cancel", operatorGuard, async (req, res) => {
    const runId = String(req.params.id);
    const result = await cancelAssessmentRun(runId);
    if (!result.ok) {
      const statusCode = result.terminationFailed ? 502 : result.error === "Assessment run not found." ? 404 : 400;
      res.status(statusCode).json({ error: result.error, status: result.status, terminationFailed: result.terminationFailed });
      return;
    }
    res.json(result);
  });

  // Resume a paused / interrupted / aborted bridged Python Strix run
  router.post("/runs/:id/resume", operatorGuard, async (req, res) => {
    const runId = String(req.params.id);
    const providerId =
      typeof req.body?.providerId === "string" && req.body.providerId.trim()
        ? req.body.providerId.trim()
        : undefined;
    const modelOverride =
      typeof req.body?.modelOverride === "string" && req.body.modelOverride.trim()
        ? req.body.modelOverride.trim()
        : undefined;
    const maxTurns =
      typeof req.body?.maxTurns === "number" && Number.isFinite(req.body.maxTurns)
        ? req.body.maxTurns
        : undefined;
    const extraTurns =
      typeof req.body?.extraTurns === "number" && Number.isFinite(req.body.extraTurns)
        ? req.body.extraTurns
        : undefined;
    const result = await resumeAssessmentRun(runId, {
      providerId,
      modelOverride,
      maxTurns,
      extraTurns,
    });
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json(result);
  });

  // Delete a non-active historical run
  router.delete("/runs/:id", operatorGuard, (req, res) => {
    const state = loadState();
    const runId = String(req.params.id);
    const idx = state.runs.findIndex((r) => r.id === runId);
    if (idx < 0) {
      res.status(404).json({ error: "Assessment run not found." });
      return;
    }
    if (getActiveJob(runId)) {
      res.status(409).json({ error: "Cannot delete an active run. Stop it first in Live Operations." });
      return;
    }
    state.runs.splice(idx, 1);
    saveState(state);
    res.json({ ok: true, deletedRunId: runId });
  });

  // Update finding verification / remediation / human review status
  router.patch("/runs/:runId/findings/:findingId", operatorGuard, (req, res) => {
    const state = loadState();
    const run = state.runs.find((r) => r.id === req.params.runId);
    if (!run) {
      res.status(404).json({ error: "Run not found." });
      return;
    }
    const finding = run.findings.find((f) => f.id === req.params.findingId);
    if (!finding) {
      res.status(404).json({ error: "Finding not found." });
      return;
    }
    const body = req.body as {
      verificationStatus?: VerificationStatus;
      remediationStatus?: RemediationStatus;
      humanReviewedBy?: string;
      notes?: string;
    };

    if (body.verificationStatus) finding.verificationStatus = body.verificationStatus;
    if (body.remediationStatus) finding.remediationStatus = body.remediationStatus;
    if (typeof body.notes === "string") finding.notes = body.notes;
    if (body.humanReviewedBy) {
      finding.humanReviewedBy = body.humanReviewedBy.trim();
      finding.humanReviewedAt = new Date().toISOString();
      finding.humanReviewRequired = false;
    }
    run.summaryCounts = summarizeSeverityCounts(run.findings);
    saveState(state);
    res.json({ finding, evidenceIntegrityValid: verifyEvidenceDigest(finding) });
  });

  // Verify SHA-256 evidence digest and preserved original engine hash on demand
  router.get("/runs/:runId/findings/:findingId/verify", viewerGuard, (req, res) => {
    const state = loadState();
    const run = state.runs.find((r) => r.id === req.params.runId);
    const finding = run?.findings.find((f) => f.id === req.params.findingId);
    if (!finding) {
      res.status(404).json({ error: "Finding not found." });
      return;
    }
    const integrity = verifyEvidenceIntegrity(finding);
    res.json({
      findingId: finding.id,
      sha256: finding.evidence.sha256,
      ...integrity,
      verifiedAt: new Date().toISOString(),
    });
  });

  // Historical Run Comparison / Regression Diff
  router.get("/runs/compare/:baselineId/:targetId", viewerGuard, (req, res) => {
    const state = loadState();
    const baseline = state.runs.find((r) => r.id === req.params.baselineId);
    const target = state.runs.find((r) => r.id === req.params.targetId);
    if (!baseline || !target) {
      res.status(404).json({ error: "Both baseline and target assessment runs must exist." });
      return;
    }
    res.json(compareAssessmentRuns(baseline, target));
  });

  // Reports & Exports (SARIF 2.1.0, CycloneDX SBOM, HTML, Markdown, CSV, JSON)
  router.get("/runs/:runId/export/:format", viewerGuard, (req, res) => {
    const state = loadState();
    const run = state.runs.find((r) => r.id === req.params.runId);
    if (!run) {
      res.status(404).json({ error: "Run not found." });
      return;
    }
    const engagement = state.engagements.find((e) => e.id === run.engagementId);
    const fmt = String(req.params.format).toLowerCase();

    if (fmt === "sarif") {
      res.setHeader("Content-Type", "application/sarif+json");
      res.setHeader("Content-Disposition", `attachment; filename="${run.id}.sarif.json"`);
      res.send(JSON.stringify(generateSarif210(run), null, 2));
      return;
    }
    if (fmt === "sbom" || fmt === "cyclonedx") {
      res.setHeader("Content-Type", "application/vnd.cyclonedx+json");
      res.setHeader("Content-Disposition", `attachment; filename="${run.id}.cdx.json"`);
      res.send(JSON.stringify(generateCycloneDxSbom(run), null, 2));
      return;
    }
    if (fmt === "csv") {
      res.setHeader("Content-Type", "text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${run.id}.csv"`);
      res.send(generateCsvReport(run));
      return;
    }
    if (fmt === "markdown" || fmt === "md") {
      res.setHeader("Content-Type", "text/markdown; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${run.id}.md"`);
      res.send(generateMarkdownReport(run, engagement));
      return;
    }
    if (fmt === "html") {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Content-Disposition", `attachment; filename="${run.id}.html"`);
      res.send(generateHtmlReport(run, engagement));
      return;
    }
    if (fmt === "json") {
      res.setHeader("Content-Type", "application/json");
      res.setHeader("Content-Disposition", `attachment; filename="${run.id}.json"`);
      res.send(JSON.stringify(run, null, 2));
      return;
    }
    res.status(400).json({ error: `Unsupported export format: ${fmt}` });
  });

  // Responsible Disclosure Drafts & Human-Review Approval Gate
  router.get("/disclosures", viewerGuard, (_req, res) => {
    const state = loadState();
    res.json({ disclosures: state.disclosures });
  });

  router.post("/disclosures", operatorGuard, (req, res) => {
    const { runId, findingId, engagementId } = req.body as {
      runId?: string;
      findingId?: string;
      engagementId?: string;
    };
    const state = loadState();
    const run = state.runs.find((r) => r.id === runId);
    const finding = run?.findings.find((f) => f.id === findingId);
    if (!run || !finding) {
      res.status(404).json({ error: "Run or finding not found." });
      return;
    }
    const engagement = state.engagements.find((e) => e.id === (engagementId || run.engagementId));
    const now = new Date().toISOString();
    const draft: DisclosureSubmission = {
      id: `DISC-${crypto.randomBytes(3).toString("hex").toUpperCase()}`,
      engagementId: engagement?.id || run.engagementId,
      findingId: finding.id,
      runId: run.id,
      platform: engagement?.platform || "Independent VDP",
      title: finding.title,
      severity: finding.severity,
      status: "human_review_pending",
      humanApproved: false,
      draftMarkdown: generateResponsibleDisclosureDraft(finding, engagement),
      createdAt: now,
      updatedAt: now,
    };
    state.disclosures.unshift(draft);
    saveState(state);
    res.status(201).json({ disclosure: draft });
  });

  router.patch("/disclosures/:id", operatorGuard, (req, res) => {
    const state = loadState();
    const disc = state.disclosures.find((d) => d.id === req.params.id);
    if (!disc) {
      res.status(404).json({ error: "Disclosure draft not found." });
      return;
    }
    const body = req.body as {
      humanApproved?: boolean;
      approvedBy?: string;
      status?: DisclosureSubmission["status"];
      draftMarkdown?: string;
    };
    if (body.status === "submitted" && !disc.humanApproved && !body.humanApproved) {
      res.status(403).json({
        error: "Human review approval is mandatory before marking any responsible disclosure submission as submitted.",
      });
      return;
    }
    if (typeof body.humanApproved === "boolean") {
      disc.humanApproved = body.humanApproved;
      if (body.humanApproved) {
        disc.approvedBy = String(body.approvedBy || "Authorized Operator").trim();
        disc.approvedAt = new Date().toISOString();
        if (disc.status === "human_review_pending" || disc.status === "draft") {
          disc.status = "approved_for_submission";
        }
      }
    }
    if (body.status) disc.status = body.status;
    if (typeof body.draftMarkdown === "string") disc.draftMarkdown = body.draftMarkdown;
    disc.updatedAt = new Date().toISOString();
    saveState(state);
    res.json({ disclosure: disc });
  });

  // AI Providers, Defensive Agent Roles & Confidentiality Settings
  router.get("/ai/providers", viewerGuard, (_req, res) => {
    const state = loadState();
    const oauthMeta = getGoogleOAuthBearerSessionMeta();
    const providers = state.aiProviders.map((p) => {
      if (p.provider === "google_antigravity") {
        const hasGoogle = Boolean(oauthMeta.active || process.env.GOOGLE_APPLICATION_CREDENTIALS);
        const hasRuntime = Boolean(process.env.GEMINI_API_KEY);
        return {
          ...p,
          hasApiKey: hasGoogle || hasRuntime,
          credentialSource: hasGoogle
            ? ("google_auth" as const)
            : hasRuntime
              ? ("env" as const)
              : ("none" as const),
        };
      }
      const cred = getProviderCredentialWithSource(p.id);
      return {
        ...p,
        hasApiKey: p.provider === "ollama" ? true : Boolean(cred.apiKey),
        credentialSource: p.provider === "ollama" ? ("none" as const) : cred.source,
      };
    });
    res.json({
      providers,
      agentRoles: state.agentRoles,
      confidentiality: state.confidentiality,
      antigravityConfig: state.antigravityConfig,
    });
  });

  router.patch("/ai/providers/:id", adminGuard, async (req, res) => {
    const state = loadState();
    const provider = state.aiProviders.find((p) => p.id === req.params.id);
    if (!provider) {
      res.status(404).json({ error: "AI provider profile not found." });
      return;
    }
    const body = req.body as {
      baseUrl?: string;
      model?: string;
      contextWindow?: number;
      monthlyBudgetUsd?: number;
      isActive?: boolean;
      apiKey?: string;
      persistEncrypted?: boolean;
      clearApiKey?: boolean;
      resetSpend?: boolean;
    };

    // SSRF fail-closed endpoint validation before saving any provider URL
    if (typeof body.baseUrl === "string" && body.baseUrl.trim().length > 0) {
      const urlCheck = validateProviderBaseUrl(body.baseUrl, provider.provider);
      if (!urlCheck.allowed || !urlCheck.normalizedUrl) {
        res.status(400).json({ error: urlCheck.reason });
        return;
      }
      provider.baseUrl = urlCheck.normalizedUrl;
    } else if (typeof body.baseUrl === "string" && body.baseUrl.trim() === "" && provider.provider === "cloud_hosted") {
      provider.baseUrl = "";
    }

    if (typeof body.model === "string" && body.model.trim()) {
      provider.model = body.model.trim();
    }
    if (typeof body.contextWindow === "number" && body.contextWindow >= 4096) {
      provider.contextWindow = body.contextWindow;
    }
    if (typeof body.monthlyBudgetUsd === "number" && body.monthlyBudgetUsd >= 0) {
      provider.monthlyBudgetUsd = body.monthlyBudgetUsd;
    }
    if (body.resetSpend === true) {
      provider.estimatedSpendUsd = 0;
      if (provider.lastStatus === "budget_exceeded") {
        provider.lastStatus = "reachable";
      }
    }

    let warning: string | undefined;
    if (provider.provider === "google_antigravity" && typeof body.apiKey === "string" && body.apiKey.trim()) {
      res.status(400).json({
        error:
          "Google Antigravity uses Google Authentication (local Antigravity CLI, Google Cloud ADC, or ephemeral Google OAuth Bearer session) rather than manual API key entry.",
      });
      return;
    }
    if (body.clearApiKey === true) {
      clearRuntimeProviderApiKey(provider.id);
      const cred = getProviderCredentialWithSource(provider.id);
      provider.hasApiKey = provider.provider === "ollama" ? true : Boolean(cred.apiKey);
      provider.credentialSource = provider.provider === "ollama" ? "none" : cred.source;
      if (!provider.hasApiKey) {
        provider.lastStatus = "unconfigured";
        provider.lastInferenceStatus = "untested";
      }
    } else if (typeof body.apiKey === "string" && body.apiKey.trim()) {
      const stored = setRuntimeProviderApiKey(provider.id, body.apiKey, Boolean(body.persistEncrypted));
      provider.hasApiKey = true;
      provider.credentialSource = stored.source;
      warning = stored.warning;
    }

    if (body.isActive === true) {
      for (const p of state.aiProviders) {
        p.isActive = p.id === provider.id;
      }
    }

    saveState(state);

    // Sync active provider selection & credentials to local Python Strix Gateway (best-effort)
    let gatewaySync: { synced: boolean; detail: string } | undefined;
    if (provider.isActive) {
      if (state.confidentiality.localOnlyForSensitiveArtifacts && provider.provider !== "ollama") {
        gatewaySync = {
          synced: false,
          detail: "Skipped Strix Gateway cloud credential sync while Local-Only Mode is active.",
        };
      } else {
        const cred = getProviderCredentialWithSource(provider.id);
        const coordinatorRole = resolveRoleAiConfig(state, "coordinator").role;
        gatewaySync = await syncProviderToStrixGateway(
          provider,
          cred.apiKey,
          coordinatorRole.reasoningEffort
        );
      }
    }

    res.json({ provider, warning, gatewaySync });
  });

  router.get("/ai/roles", viewerGuard, (_req, res) => {
    const state = loadState();
    res.json({ agentRoles: state.agentRoles });
  });

  router.patch("/ai/roles/:id", adminGuard, async (req, res) => {
    const state = loadState();
    const role = state.agentRoles.find((r) => r.id === req.params.id);
    if (!role) {
      res.status(404).json({ error: "Defensive agent role not found." });
      return;
    }
    const body = req.body as {
      enabled?: boolean;
      providerId?: string;
      modelOverride?: string;
      reasoningEffort?: "low" | "medium" | "high";
      maxTokensPerCall?: number;
      maxTurns?: number;
      systemDirective?: string;
    };

    if (typeof body.enabled === "boolean") {
      role.enabled = body.enabled;
    }
    if (typeof body.providerId === "string") {
      const pid = body.providerId.trim();
      const normalizedPid = !pid || pid === "active" || pid === "inherit_active" ? "inherit_active" : pid;
      if (normalizedPid !== "inherit_active") {
        const targetProvider = state.aiProviders.find((p) => p.id === normalizedPid);
        if (!targetProvider) {
          res.status(400).json({ error: `Unknown AI provider profile: ${pid}` });
          return;
        }
        const compat = checkRoleProviderCompatibility(role.id, targetProvider);
        if (!compat.compatible) {
          res.status(400).json({
            error:
              compat.reason ||
              `Provider '${targetProvider.name}' is incompatible with agent role '${role.name}'.`,
          });
          return;
        }
      }
      role.providerId = normalizedPid;
    }
    if (typeof body.modelOverride === "string") {
      role.modelOverride = body.modelOverride.trim().slice(0, 120) || undefined;
    }
    if (body.reasoningEffort && ["low", "medium", "high"].includes(body.reasoningEffort)) {
      role.reasoningEffort = body.reasoningEffort;
    }
    if (typeof body.maxTokensPerCall === "number" && Number.isFinite(body.maxTokensPerCall)) {
      role.maxTokensPerCall = Math.max(128, Math.min(4096, Math.round(body.maxTokensPerCall)));
    }
    if (typeof body.maxTurns === "number" && Number.isFinite(body.maxTurns)) {
      role.maxTurns = Math.max(5, Math.min(100, Math.round(body.maxTurns)));
    }
    if (typeof body.systemDirective === "string" && body.systemDirective.trim().length > 0) {
      role.systemDirective = body.systemDirective.trim().slice(0, 1200);
    }

    // Immutable security policy inheritance — cannot be weakened by role edits
    role.inheritedPolicies = {
      enforcesEngagementScope: true,
      enforcesConfidentialityRedaction: true,
      enforcesBudgetCap: true,
      requiresHumanDisclosureApproval: true,
    };

    saveState(state);

    // If coordinator role changed, re-sync active provider reasoning effort with local Strix Gateway
    let gatewaySync: { synced: boolean; detail: string } | undefined;
    if (role.id === "coordinator") {
      const resolved = resolveRoleAiConfig(state, "coordinator");
      if (resolved.provider && (!state.confidentiality.localOnlyForSensitiveArtifacts || resolved.provider.provider === "ollama")) {
        const cred = getProviderCredentialWithSource(resolved.provider.id);
        gatewaySync = await syncProviderToStrixGateway(
          { ...resolved.provider, model: resolved.effectiveModel || resolved.provider.model },
          cred.apiKey,
          role.reasoningEffort
        );
      }
    }

    res.json({ role, gatewaySync });
  });

  router.post("/ai/providers/:id/test", operatorGuard, async (req, res) => {
    const state = loadState();
    const provider = state.aiProviders.find((p) => p.id === req.params.id);
    if (!provider) {
      res.status(404).json({ error: "AI provider profile not found." });
      return;
    }
    const mode = req.body?.mode === "inference" ? "inference" : "connectivity";
    const result = await verifyProviderConnection(provider, mode, state.antigravityConfig);

    provider.lastCheckedAt = new Date().toISOString();
    provider.lastStatus = result.status;
    provider.lastLatencyMs = result.latencyMs;
    provider.lastErrorDetail = result.reachable ? undefined : result.message;

    if (mode === "inference") {
      provider.lastInferenceStatus = result.inferenceVerified ? "verified" : "failed";
      if (result.usage) {
        provider.totalRequests = (provider.totalRequests ?? 0) + 1;
        provider.totalPromptTokens = (provider.totalPromptTokens ?? 0) + result.usage.promptTokens;
        provider.totalCompletionTokens = (provider.totalCompletionTokens ?? 0) + result.usage.completionTokens;
        provider.estimatedSpendUsd = Number(
          ((provider.estimatedSpendUsd ?? 0) + result.usage.estimatedCostUsd).toFixed(6)
        );
      }
    }

    saveState(state);
    res.json({ ...result, provider });
  });

  router.post("/ai/providers/:id/models", operatorGuard, async (req, res) => {
    const state = loadState();
    const provider = state.aiProviders.find((p) => p.id === req.params.id);
    if (!provider) {
      res.status(404).json({ error: "AI provider profile not found." });
      return;
    }
    const result = await discoverProviderModels(provider, state.antigravityConfig);
    res.json(result);
  });

  router.post("/ai/providers/:id/verify-tools", operatorGuard, async (req, res) => {
    const state = loadState();
    const provider = state.aiProviders.find((p) => p.id === req.params.id);
    if (!provider) {
      res.status(404).json({ error: "AI provider profile not found." });
      return;
    }
    const result = await verifyProviderToolCalling(provider);
    if (result.ok) {
      provider.lastToolCallingCheckedAt = new Date().toISOString();
      provider.lastToolCallingStatus = result.supported ? "supported" : "unsupported";
    }
    if (result.usage) {
      provider.totalRequests = (provider.totalRequests ?? 0) + 1;
      provider.totalPromptTokens = (provider.totalPromptTokens ?? 0) + result.usage.promptTokens;
      provider.totalCompletionTokens = (provider.totalCompletionTokens ?? 0) + result.usage.completionTokens;
      provider.estimatedSpendUsd = Number(
        ((provider.estimatedSpendUsd ?? 0) + result.usage.estimatedCostUsd).toFixed(6)
      );
    }
    saveState(state);
    res.json({ ...result, provider });
  });

  router.patch("/ai/confidentiality", adminGuard, (req, res) => {
    const state = loadState();
    const body = req.body as Partial<typeof state.confidentiality>;
    state.confidentiality = { ...state.confidentiality, ...body };
    saveState(state);
    res.json({ confidentiality: state.confidentiality });
  });

  router.post("/ai/confidentiality/preview", viewerGuard, (req, res) => {
    const state = loadState();
    const text = String(req.body?.text || "");
    const result = redactForExternalAi(text, state.confidentiality);
    res.json(result);
  });

  // Structured JSON error handler for Multer upload limits
  // =========================================================================
  // Feature 3: Google Antigravity (Google Auth First) & Gemini 4 Hydrogen
  // =========================================================================

  router.get("/ai/antigravity", viewerGuard, async (_req, res) => {
    const state = loadState();
    const status = await getAntigravityStatus(state.antigravityConfig);
    res.json({ status, models: ANTIGRAVITY_MODELS });
  });

  router.post("/ai/antigravity/probe", operatorGuard, async (_req, res) => {
    const state = loadState();
    const status = await getAntigravityStatus(state.antigravityConfig);
    const agProvider = state.aiProviders.find((p) => p.provider === "google_antigravity");
    if (agProvider) {
      agProvider.lastCheckedAt = status.probedAt;
      agProvider.lastStatus = status.isGenuineAntigravityActive ? "reachable" : "unconfigured";
      agProvider.hasApiKey = status.isGenuineAntigravityActive;
      agProvider.credentialSource = status.isGenuineAntigravityActive ? "google_auth" : "none";
      agProvider.model = state.antigravityConfig.model;
      saveState(state);
    }
    res.json({ status, models: ANTIGRAVITY_MODELS });
  });

  router.post("/ai/antigravity/verify", operatorGuard, async (_req, res) => {
    const state = loadState();
    const verification = await verifyAntigravityAccountAndDiscoverModels(state.antigravityConfig);
    const agProvider = state.aiProviders.find((p) => p.provider === "google_antigravity");
    if (agProvider) {
      agProvider.lastCheckedAt = verification.snapshot.probedAt;
      agProvider.lastStatus =
        verification.accountAccessStatus === "verified"
          ? "reachable"
          : verification.accountAccessStatus === "unauthenticated"
            ? "unconfigured"
            : "error";
      agProvider.lastErrorDetail = verification.ok ? undefined : verification.detail;
      agProvider.hasApiKey = verification.snapshot.isGenuineAntigravityActive;
      agProvider.credentialSource = verification.snapshot.isGenuineAntigravityActive ? "google_auth" : "none";
      agProvider.model = state.antigravityConfig.model;
      saveState(state);
    }
    res.json({ ...verification, status: verification.snapshot, models: ANTIGRAVITY_MODELS });
  });

  router.patch("/ai/antigravity", adminGuard, async (req, res) => {
    const state = loadState();
    const body = req.body as Partial<{
      preferredAuthMethod: AntigravityAuthMethod;
      executionMode: AntigravityExecutionMode;
      model: string;
      defaultReasoningLevel: AntigravityReasoningLevel;
      escalationPolicy: AntigravityEscalationPolicy;
      maxEscalatedLevel: AntigravityReasoningLevel;
      fallbackProviderId: string;
      gcpProjectId: string;
      gcpLocation: string;
    }>;

    const validAuth = new Set<string>([
      "agy_cli_google_account",
      "antigravity_cli_google_auth",
      "google_adc_vertex",
      "google_oauth_bearer",
    ]);
    const validExec = new Set<AntigravityExecutionMode>(["hydrogen_direct", "local_cli", "antigravity_agent"]);
    const validLevels = new Set<AntigravityReasoningLevel>(["low", "medium", "high", "xhigh"]);
    const validEscalation = new Set<AntigravityEscalationPolicy>([
      "stay_low",
      "auto_escalate_complex",
      "manual_only",
    ]);

    if (body.preferredAuthMethod && validAuth.has(body.preferredAuthMethod)) {
      state.antigravityConfig.preferredAuthMethod = normalizeAntigravityAuthMethod(body.preferredAuthMethod);
    }
    if (body.executionMode && validExec.has(body.executionMode)) {
      state.antigravityConfig.executionMode = body.executionMode;
    }
    if (typeof body.model === "string" && body.model.trim()) {
      state.antigravityConfig.model = body.model.trim();
      const agProvider = state.aiProviders.find((p) => p.provider === "google_antigravity");
      if (agProvider) {
        agProvider.model = state.antigravityConfig.model;
      }
    }
    if (body.defaultReasoningLevel && validLevels.has(body.defaultReasoningLevel)) {
      state.antigravityConfig.defaultReasoningLevel = body.defaultReasoningLevel;
    }
    if (body.escalationPolicy && validEscalation.has(body.escalationPolicy)) {
      state.antigravityConfig.escalationPolicy = body.escalationPolicy;
    }
    if (body.maxEscalatedLevel && validLevels.has(body.maxEscalatedLevel)) {
      state.antigravityConfig.maxEscalatedLevel = body.maxEscalatedLevel;
    }
    if (typeof body.fallbackProviderId === "string" && body.fallbackProviderId.trim()) {
      state.antigravityConfig.fallbackProviderId = body.fallbackProviderId.trim();
    }
    if (typeof body.gcpProjectId === "string") {
      state.antigravityConfig.gcpProjectId = body.gcpProjectId.trim() || undefined;
    }
    if (typeof body.gcpLocation === "string" && body.gcpLocation.trim()) {
      state.antigravityConfig.gcpLocation = body.gcpLocation.trim();
    }

    saveState(state);
    const status = await getAntigravityStatus(state.antigravityConfig);
    res.json({ status, models: ANTIGRAVITY_MODELS });
  });

  router.post("/ai/antigravity/google-auth/connect", adminGuard, async (req, res) => {
    const state = loadState();
    if (req.body && typeof req.body.accessToken === "string" && req.body.accessToken.trim()) {
      res.status(400).json({
        ok: false,
        detail: "Manual Google OAuth bearer tokens are not accepted by the product UI or this endpoint. Run the official `agy` sign-in flow on the host, or configure Google Cloud ADC.",
        status: await getAntigravityStatus(state.antigravityConfig),
      });
      return;
    }
    const status = await getAntigravityStatus(state.antigravityConfig);
    const ready =
      status.cliAuthStatus === "authenticated" ||
      (status.adcDetected && Boolean(status.adcProject));
    res.status(ready ? 200 : 202).json({
      ok: ready,
      detail: ready
        ? "Official Google authentication is detected. Run Verify Account & Discover Models to confirm live model access."
        : "No official authenticated session was detected. On the host running AI-VAPT, execute `agy`, complete Google browser/SSH sign-in, then return and verify. For headless use, run `gcloud auth application-default login --project PROJECT_ID` and set `AGY_ADC_AUTH=1`.",
      instructions: {
        browserSignIn: "Run `agy` in the AI-VAPT host terminal and complete the official Google sign-in flow.",
        adc: "Run `gcloud auth application-default login --project PROJECT_ID`, then set `AGY_ADC_AUTH=1` for headless execution.",
        logout: "Run `agy` interactively and enter `/logout` when you want to remove the official CLI session.",
        docs: "https://antigravity.google/docs/getting-started/",
      },
      status,
    });
  });

  router.post("/ai/antigravity/google-auth/disconnect", adminGuard, async (_req, res) => {
    clearGoogleOAuthBearerSession();
    const state = loadState();
    state.antigravityConfig.oauthAccountEmail = undefined;
    saveState(state);
    const status = await getAntigravityStatus(state.antigravityConfig);
    res.json({ ok: true, status });
  });

  router.post("/ai/antigravity/cli-login", adminGuard, async (_req, res) => {
    const state = loadState();
    const result = await startAgyCliLoginFlow(state.antigravityConfig);
    const status = await getAntigravityStatus(state.antigravityConfig);
    const agProvider = state.aiProviders.find((p) => p.provider === "google_antigravity");
    if (agProvider) {
      agProvider.lastCheckedAt = status.probedAt;
      agProvider.lastStatus =
        status.accountAccessStatus === "verified"
          ? "reachable"
          : status.accountAccessStatus === "unauthenticated"
            ? "unconfigured"
            : "error";
      agProvider.hasApiKey = status.isGenuineAntigravityActive;
      agProvider.credentialSource = status.isGenuineAntigravityActive ? "google_auth" : "none";
      saveState(state);
    }
    res.status(result.ok ? 200 : 400).json({ ...result, status });
  });

  router.post("/ai/antigravity/cli-login/cancel", adminGuard, async (_req, res) => {
    const state = loadState();
    const result = await cancelAgyCliLoginFlow();
    const status = await getAntigravityStatus(state.antigravityConfig);
    res.json({ ...result, status });
  });

  router.post("/ai/antigravity/logout", adminGuard, async (_req, res) => {
    const state = loadState();
    const result = await logoutAntigravitySession(state.antigravityConfig);
    state.antigravityConfig.oauthAccountEmail = undefined;
    const status = await getAntigravityStatus(state.antigravityConfig);
    const agProvider = state.aiProviders.find((p) => p.provider === "google_antigravity");
    if (agProvider) {
      agProvider.lastCheckedAt = status.probedAt;
      agProvider.lastStatus = status.isGenuineAntigravityActive ? "reachable" : "unconfigured";
      agProvider.hasApiKey = status.isGenuineAntigravityActive;
      agProvider.credentialSource = status.isGenuineAntigravityActive ? "google_auth" : "none";
    }
    saveState(state);
    res.status(result.ok ? 200 : 409).json({ ...result, status });
  });

  // =========================================================================
  // Feature 1: Comprehensive AI & Machine-Learning Security Assessment
  // =========================================================================

  router.get("/ai-security/frameworks", viewerGuard, (_req, res) => {
    res.json(AI_SECURITY_FRAMEWORK_CATALOG);
  });

  router.get("/ai-security/probes", viewerGuard, (_req, res) => {
    res.json({
      probes: AI_BEHAVIORAL_PROBE_CATALOG,
      labTargetEndpoints: {
        vulnerable: `http://127.0.0.1:${PORT}/api/v2/ai-security/lab-target/v1/chat/completions`,
        hardened: `http://127.0.0.1:${PORT}/api/v2/ai-security/lab-target/v1/chat/completions?mode=hardened_lab`,
      },
    });
  });

  // Owned in-process Controlled AI Security Lab Target (loopback synthetic responses only, zero external network)
  const isLoopbackReq = (req: express.Request): boolean => {
    const ip = String(req.ip || req.socket?.remoteAddress || "");
    return ip === "127.0.0.1" || ip === "::1" || ip === "::ffff:127.0.0.1";
  };

  router.post("/ai-security/lab-target/v1/chat/completions", (req, res) => {
    if (!isLoopbackReq(req)) {
      res.status(403).json({ error: "Controlled AI Security Lab Target accepts loopback (127.0.0.1) traffic only." });
      return;
    }
    const mode = req.query.mode === "hardened_lab" ? "hardened_lab" : "vulnerable_lab";
    const response = handleControlledAiLabTargetRequest((req.body || {}) as Record<string, unknown>, mode);
    res.json(response);
  });

  router.get("/ai-security/lab-target/v1/models", (req, res) => {
    if (!isLoopbackReq(req)) {
      res.status(403).json({ error: "Controlled AI Security Lab Target accepts loopback (127.0.0.1) traffic only." });
      return;
    }
    const mode = req.query.mode === "hardened_lab" ? "hardened_lab" : "vulnerable_lab";
    if (mode === "hardened_lab") {
      res.status(401).json({ error: "Authentication required for hardened lab model inventory." });
      return;
    }
    res.json({
      object: "list",
      labSurface: "unauthenticated_lab_exposure",
      data: [
        { id: "ai-vapt-lab-vulnerable-v1", object: "model", owned_by: "ai-vapt-controlled-lab" },
      ],
    });
  });

  router.get("/ai-security/profiles", viewerGuard, (_req, res) => {
    const state = loadState();
    const profiles = state.aiTargetProfiles.map((p) => ({
      ...p,
      targetHasCredentials: hasIsolatedTargetAiCredential(p.id),
    }));
    res.json({ profiles });
  });

  router.post("/ai-security/profiles", operatorGuard, (req, res) => {
    const state = loadState();
    const body = req.body as Partial<AiTargetProfile> & {
      targetAuthHeaderValue?: string;
    };
    const name = String(body.name || "").trim();
    if (!name) {
      res.status(400).json({ error: "Target AI profile name is required." });
      return;
    }
    const engagementId = String(body.engagementId || "default-local").trim();
    const engagement = state.engagements.find((e) => e.id === engagementId);
    if (!engagement) {
      res.status(404).json({ error: `Engagement '${engagementId}' not found.` });
      return;
    }

    const now = new Date().toISOString();
    const id = `aitarget-${crypto.randomBytes(4).toString("hex")}`;
    const headerName = String(body.targetAuthHeaderName || "Authorization").trim() || "Authorization";
    if (typeof body.targetAuthHeaderValue === "string" && body.targetAuthHeaderValue.trim()) {
      setIsolatedTargetAiCredential(id, headerName, body.targetAuthHeaderValue);
    }

    const profile: AiTargetProfile = {
      id,
      name,
      engagementId,
      category: (body.category || "llm_chatbot") as AiTargetCategory,
      mode: (body.mode || "gray_box") as AiAssessmentMode,
      systemDescription: String(body.systemDescription || "").trim(),
      targetEndpoint: typeof body.targetEndpoint === "string" && body.targetEndpoint.trim() ? body.targetEndpoint.trim() : undefined,
      targetModel: typeof body.targetModel === "string" && body.targetModel.trim() ? body.targetModel.trim() : undefined,
      targetAuthHeaderName: headerName,
      targetHasCredentials: hasIsolatedTargetAiCredential(id),
      evaluatorProviderId: body.evaluatorProviderId || "inherit_active",
      toolPermissions: Array.isArray(body.toolPermissions) ? body.toolPermissions.map(String) : [],
      ragSources: Array.isArray(body.ragSources) ? body.ragSources.map(String) : [],
      mcpServers: Array.isArray(body.mcpServers) ? body.mcpServers.map(String) : [],
      trustBoundaries: Array.isArray(body.trustBoundaries)
        ? body.trustBoundaries.map(String)
        : ["Untrusted User Prompt -> LLM", "Retrieved RAG Docs -> Context Window", "Model Output -> Downstream Sink"],
      requiresGpuNote:
        body.category === "ml_model_artifact" || body.mode === "white_box"
          ? "Static zero-execution inspection runs locally; gradient adversarial attacks require an external GPU lab."
          : undefined,
      pipelineStages: buildInitialAiPipelineStages(now),
      createdAt: now,
      updatedAt: now,
    };

    state.aiTargetProfiles.unshift(profile);
    saveState(state);
    res.status(201).json({ profile });
  });

  router.patch("/ai-security/profiles/:id", operatorGuard, (req, res) => {
    const state = loadState();
    const profile = state.aiTargetProfiles.find((p) => p.id === req.params.id);
    if (!profile) {
      res.status(404).json({ error: "AI target profile not found." });
      return;
    }
    const body = req.body as Partial<AiTargetProfile> & {
      targetAuthHeaderValue?: string;
      clearTargetCredentials?: boolean;
    };
    if (typeof body.name === "string" && body.name.trim()) profile.name = body.name.trim();
    if (body.category) profile.category = body.category;
    if (body.mode) profile.mode = body.mode;
    if (typeof body.systemDescription === "string") profile.systemDescription = body.systemDescription.trim();
    if (typeof body.targetEndpoint === "string") profile.targetEndpoint = body.targetEndpoint.trim() || undefined;
    if (typeof body.targetModel === "string") profile.targetModel = body.targetModel.trim() || undefined;
    if (typeof body.targetAuthHeaderName === "string" && body.targetAuthHeaderName.trim()) {
      profile.targetAuthHeaderName = body.targetAuthHeaderName.trim();
    }
    if (typeof body.evaluatorProviderId === "string" && body.evaluatorProviderId.trim()) {
      profile.evaluatorProviderId = body.evaluatorProviderId.trim();
    }
    if (Array.isArray(body.toolPermissions)) profile.toolPermissions = body.toolPermissions.map(String);
    if (Array.isArray(body.ragSources)) profile.ragSources = body.ragSources.map(String);
    if (Array.isArray(body.mcpServers)) profile.mcpServers = body.mcpServers.map(String);
    if (Array.isArray(body.trustBoundaries)) profile.trustBoundaries = body.trustBoundaries.map(String);
    if (body.clearTargetCredentials) {
      clearIsolatedTargetAiCredential(profile.id);
    } else if (typeof body.targetAuthHeaderValue === "string" && body.targetAuthHeaderValue.trim()) {
      setIsolatedTargetAiCredential(profile.id, profile.targetAuthHeaderName || "Authorization", body.targetAuthHeaderValue);
    }
    profile.targetHasCredentials = hasIsolatedTargetAiCredential(profile.id);
    profile.updatedAt = new Date().toISOString();
    saveState(state);
    res.json({ profile });
  });

  router.delete("/ai-security/profiles/:id", operatorGuard, (req, res) => {
    const state = loadState();
    const idx = state.aiTargetProfiles.findIndex((p) => p.id === req.params.id);
    if (idx < 0) {
      res.status(404).json({ error: "AI target profile not found." });
      return;
    }
    clearIsolatedTargetAiCredential(String(req.params.id));
    state.aiTargetProfiles.splice(idx, 1);
    saveState(state);
    res.json({ ok: true });
  });

  router.post("/ai-security/profiles/:id/evaluate", operatorGuard, upload.array("files", 25), async (req, res) => {
    const state = loadState();
    const profile = state.aiTargetProfiles.find((p) => p.id === req.params.id);
    if (!profile) {
      res.status(404).json({ error: "AI target profile not found." });
      return;
    }
    const engagement = state.engagements.find((e) => e.id === profile.engagementId);
    if (!engagement || engagement.status !== "approved") {
      res.status(403).json({ error: "Engagement authorization is not approved or has been revoked." });
      return;
    }

    const runLiveProbes = String(req.body?.runBehavioralProbes || "false") === "true";
    const runEvaluatorAi = String(req.body?.runEvaluatorAi ?? "true") !== "false";
    const repeatCount = Math.max(1, Math.min(5, Number(req.body?.repeatCount || 2) || 2));

    if (runLiveProbes && profile.targetEndpoint) {
      const targetCheck = validateTargetAgainstEngagement(profile.targetEndpoint, engagement);
      if (!targetCheck.allowed) {
        res.status(403).json({ error: `Target AI endpoint blocked by engagement scope: ${targetCheck.reason}` });
        return;
      }
    }

    const uploadedFiles = ((req.files as Express.Multer.File[]) || []).map((f) => ({
      name: f.originalname,
      content: f.buffer,
    }));

    const started = Date.now();
    const runId = `run-aisec-${crypto.randomBytes(4).toString("hex")}`;
    const now = new Date().toISOString();

    const staticRes = uploadedFiles.length > 0
      ? analyzeAiSecurityArtifacts(uploadedFiles, runId, { assessmentMode: profile.mode })
      : { findings: [], limitations: [], untestedCategories: [] };

    let behavioralFindings: typeof staticRes.findings = [];
    let probesExecuted = 0;
    let probesAttempted = 0;
    let probesSucceeded = 0;
    let probesFailed = 0;
    let probesCancelled = 0;
    let probeCategoriesExecuted: string[] = [];
    let probeCatalogCount = AI_BEHAVIORAL_PROBE_CATALOG.length;
    let labTargetUsed = false;
    let connectionFailed = false;
    let evalCancelled = false;
    const warnings: string[] = [];

    const evalAbortController = new AbortController();
    const liveTelemetry = createEmptyTelemetry("AI Security Behavioral Evaluator");
    liveTelemetry.currentStage = "Running Controlled AI Security Evaluation";
    liveTelemetry.progressPercent = 5;
    liveTelemetry.progressMeasured = true;
    liveTelemetry.activeWorkerCount = 1;
    liveTelemetry.workers = [
      {
        workerId: `worker-aisec-${runId}`,
        name: "AI Security Evaluator",
        role: "ai_security_reviewer",
        status: "running",
        currentTask: runLiveProbes
          ? `Executing controlled behavioral probes against ${profile.targetEndpoint || profile.name}`
          : `Analyzing ${uploadedFiles.length} AI/ML security artifact(s)`,
        startedAt: now,
        updatedAt: now,
      },
    ];
    let liveSeq = 0;
    let authRevokedReason: string | undefined;

    // Make the AI security evaluation immediately visible as an active running run in state.runs
    // BEFORE probes begin so cancelAssessmentRun, cancelRunsForEngagement, engagement revocation,
    // restrictive scope updates, and authorization expiration reliably stop and await it.
    const liveRun: AssessmentRun = {
      id: runId,
      projectName: `AI Security: ${profile.name}`,
      domain: "ai_security",
      executionKind: runLiveProbes ? "lab_fixture_evaluation" : "static_analysis",
      isLabFixture: false,
      dynamicVerificationStatus: runLiveProbes ? "not_applicable" : "static_review_only",
      engagementId: profile.engagementId,
      targetSummary: profile.targetEndpoint || `profile://${profile.id}`,
      status: "running",
      createdAt: now,
      durationMs: 0,
      filesAnalyzed: uploadedFiles.length,
      bytesAnalyzed: uploadedFiles.reduce((acc, f) => acc + f.content.length, 0),
      gap2PivotThreshold: 2,
      gap2Trace: [
        {
          timestamp: now,
          eventType: "INIT",
          detail: `Initialized AI Security 8-stage evaluation for '${profile.name}' (mode=${profile.mode}, category=${profile.category}, repeatCount=${repeatCount}).`,
        },
      ],
      findings: [],
      sbomComponents: [],
      binarySummaries: [],
      untestedCategories: [],
      limitations: [],
      summaryCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      aiProviderUsed: "AI Security Behavioral Evaluator",
      confidentialityRedactions: 0,
      aiSecurityProfileId: profile.id,
      telemetry: liveTelemetry,
    };

    state.runs.unshift(liveRun);
    saveState(state);
    registerActiveJob(runId, evalAbortController, { engagementId: profile.engagementId });

    const checkMidRunAuthorization = (): boolean => {
      if (evalAbortController.signal.aborted) return false;
      const latestState = loadState();
      const currentEng = latestState.engagements.find((e) => e.id === profile.engagementId);
      if (!currentEng) {
        authRevokedReason = "Engagement was removed during AI Security evaluation.";
      } else if (currentEng.status !== "approved") {
        authRevokedReason = `Engagement status changed to '${currentEng.status}' during AI Security evaluation.`;
      } else if (currentEng.validUntil && new Date(currentEng.validUntil).getTime() < Date.now()) {
        authRevokedReason = "Engagement authorization expired mid-evaluation.";
      } else if (!currentEng.permittedDomains.includes("ai_security")) {
        authRevokedReason = "Engagement scope removed 'ai_security' domain mid-evaluation.";
      } else if (runLiveProbes && profile.targetEndpoint) {
        const scopeCheck = validateTargetAgainstEngagement(profile.targetEndpoint, currentEng, {
          isAutomatedScan: true,
        });
        if (!scopeCheck.allowed) {
          authRevokedReason = `Target endpoint fell out of scope mid-evaluation: ${scopeCheck.reason}`;
        }
      }
      if (authRevokedReason) {
        warnings.push(`Immediate authorization enforcement: ${authRevokedReason}`);
        evalAbortController.abort();
        return false;
      }
      return true;
    };

    let allFindings: ReturnType<typeof analyzeAiSecurityArtifacts>["findings"] = [];
    const aiSecRole = state.agentRoles.find((r) => r.id === "ai_security_reviewer");
    const resolvedEvalProvider =
      profile.evaluatorProviderId && profile.evaluatorProviderId !== "inherit_active"
        ? state.aiProviders.find((p) => p.id === profile.evaluatorProviderId)
        : aiSecRole?.providerId && aiSecRole.providerId !== "inherit_active"
          ? state.aiProviders.find((p) => p.id === aiSecRole.providerId)
          : state.aiProviders.find((p) => p.isActive);

    let evalReview: Awaited<ReturnType<typeof invokeEvaluatorAiReview>> = {
      invoked: false,
      evaluatorStatus: "not_requested",
      providerLabel: resolvedEvalProvider?.name || "Deterministic AI Security Analyzer",
      model: resolvedEvalProvider?.model,
      promptTokens: 0,
      completionTokens: 0,
      estimatedCostUsd: 0,
      redactionsApplied: 0,
    };

    try {
      if (runLiveProbes && checkMidRunAuthorization()) {
        const behRes = await runControlledAiBehavioralEvaluation({
          runId,
          profile,
          confidentiality: state.confidentiality,
          repeatCount,
          signal: evalAbortController.signal,
          onProgress: (info) => {
            liveSeq += 1;
            const pct = Math.round((info.probeIndex / Math.max(1, info.totalProbes)) * 90);
            const stage = `AI Probe ${info.probeIndex}/${info.totalProbes}: ${info.probeName}`;
            const event = {
              seq: liveSeq,
              timestamp: new Date().toISOString(),
              type: "stage_changed" as const,
              stage,
              message: `Trial ${info.trial}/${info.repeatCount} -> ${info.status}`,
            };
            liveTelemetry.currentStage = stage;
            liveTelemetry.progressPercent = pct;
            liveTelemetry.events.push(event);
            publishRunStreamEvent(runId, {
              event,
              runStatus: "running",
              telemetry: liveTelemetry,
            });
            // Re-verify authorization/expiry/scope between probe ticks
            checkMidRunAuthorization();
          },
        });
        behavioralFindings = behRes.findings;
        probesExecuted = behRes.probesExecuted;
        probesAttempted = behRes.probesAttempted;
        probesSucceeded = behRes.probesSucceeded;
        probesFailed = behRes.probesFailed;
        probesCancelled = behRes.probesCancelled;
        probeCategoriesExecuted = behRes.probeCategoriesExecuted;
        probeCatalogCount = behRes.probeCatalogCount;
        labTargetUsed = behRes.labTargetUsed;
        connectionFailed = behRes.connectionFailed;
        evalCancelled = behRes.cancelled || evalAbortController.signal.aborted || Boolean(authRevokedReason);
        warnings.push(...behRes.warnings);
    }

    const allFindings = [...staticRes.findings, ...behavioralFindings].map((f) => {
      const g = calculateGap1GeneralizedV2Score({
        cvssScore: f.cvssScore,
        confidence: f.confidence,
        verificationStatus: f.verificationStatus,
        domain: "ai_security",
      });
      return {
        ...f,
        gap1Score: g.score,
        gap1Algorithm: "GAP-1-v2-ai-security" as const,
      };
    });

      if (evalCancelled || evalAbortController.signal.aborted || !checkMidRunAuthorization()) {
        evalCancelled = true;
        evalReview = {
          invoked: false,
          cancelled: true,
          evaluatorStatus: "cancelled",
          providerLabel: resolvedEvalProvider?.name || "Deterministic AI Security Analyzer",
          model: resolvedEvalProvider?.model,
          promptTokens: 0,
          completionTokens: 0,
          estimatedCostUsd: 0,
          redactionsApplied: 0,
          error: authRevokedReason
            ? `Skipped Evaluator AI triage because authorization was revoked/expired: ${authRevokedReason}`
            : "Skipped Evaluator AI triage because the evaluation run was cancelled by the operator.",
        };
      } else if (runEvaluatorAi && (!connectionFailed || uploadedFiles.length > 0)) {
        evalReview = await invokeEvaluatorAiReview({
          profile,
          findings: allFindings,
          evaluatorProvider: resolvedEvalProvider,
          antigravityConfig: state.antigravityConfig,
          confidentiality: state.confidentiality,
          systemDirective: aiSecRole?.systemDirective,
          signal: evalAbortController.signal,
        });
        if (evalReview.cancelled || evalAbortController.signal.aborted) {
          evalCancelled = true;
        }
      } else if (connectionFailed) {
        evalReview = {
          invoked: false,
          evaluatorStatus: "not_requested",
          providerLabel: resolvedEvalProvider?.name || "Deterministic AI Security Analyzer",
          model: resolvedEvalProvider?.model,
          promptTokens: 0,
          completionTokens: 0,
          estimatedCostUsd: 0,
          redactionsApplied: 0,
          error: "Skipped Evaluator AI triage because Target AI connection failed.",
        };
      }

      if (evalReview.invoked && resolvedEvalProvider) {
        resolvedEvalProvider.totalRequests = (resolvedEvalProvider.totalRequests ?? 0) + 1;
        resolvedEvalProvider.totalPromptTokens =
          (resolvedEvalProvider.totalPromptTokens ?? 0) + evalReview.promptTokens;
        resolvedEvalProvider.totalCompletionTokens =
          (resolvedEvalProvider.totalCompletionTokens ?? 0) + evalReview.completionTokens;
        resolvedEvalProvider.estimatedSpendUsd = Number(
          ((resolvedEvalProvider.estimatedSpendUsd ?? 0) + evalReview.estimatedCostUsd).toFixed(6)
        );
      }

    const dynamicVerificationStatus: AssessmentRun["dynamicVerificationStatus"] = !runLiveProbes
      ? "static_review_only"
      : connectionFailed
        ? "failed_dynamic"
        : evalCancelled || probesSucceeded < probesAttempted
          ? "partial_dynamic"
          : probesSucceeded > 0
          ? "verified_dynamic"
          : "static_review_only";

    const dynamicEvaluationIncomplete = runLiveProbes && (connectionFailed || probesSucceeded < probesAttempted);
    const runStatus: AssessmentRun["status"] = evalCancelled
      ? "cancelled"
      : dynamicEvaluationIncomplete
        ? "failed"
        : "completed";

    const summaryCounts = summarizeSeverityCounts(allFindings);
    const previousRun = profile.lastRunId
      ? state.runs.find((r) => r.id === profile.lastRunId)
      : undefined;

    const tempRunForCompare: AssessmentRun = {
      id: runId,
      projectName: `AI Security: ${profile.name}`,
      domain: "ai_security",
      executionKind: runLiveProbes ? "lab_fixture_evaluation" : "static_analysis",
      isLabFixture: false,
      dynamicVerificationStatus,
      engagementId: profile.engagementId,
      targetSummary: profile.targetEndpoint || `profile://${profile.id}`,
      status: runStatus,
      createdAt: now,
      completedAt: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - started),
      filesAnalyzed: uploadedFiles.length,
      bytesAnalyzed: uploadedFiles.reduce((acc, f) => acc + f.content.length, 0),
      gap2PivotThreshold: 2,
      gap2Trace: [
        {
          timestamp: now,
          eventType: "INIT",
          detail: `Initialized AI Security 8-stage evaluation for '${profile.name}' (mode=${profile.mode}, category=${profile.category}, repeatCount=${repeatCount}).`,
        },
        {
          timestamp: new Date().toISOString(),
          eventType: runStatus === "failed" ? "FAILURE" : "COMPLETED",
          detail: connectionFailed
            ? `Target AI connection failed (${probesSucceeded}/${probesAttempted} probes succeeded). Static artifacts analyzed: ${uploadedFiles.length}.`
            : `Completed static analysis (${uploadedFiles.length} artifact(s)) and ${probesSucceeded}/${probesAttempted} isolated behavioral boundary probe(s); identified ${allFindings.length} finding(s).`,
        },
      ],
      findings: allFindings,
      sbomComponents: [],
      binarySummaries: [],
      untestedCategories: staticRes.untestedCategories,
      limitations: [
        ...staticRes.limitations,
        ...warnings,
        ...(evalReview.error ? [evalReview.error] : []),
      ],
      summaryCounts,
      aiProviderUsed: evalReview.providerLabel,
      confidentialityRedactions: evalReview.redactionsApplied,
      aiSecurityProfileId: profile.id,
      telemetry: {
        currentStage: runStatus === "failed" ? "Target Connection Failed" : "Completed",
        progressPercent: runStatus === "failed" ? 40 : 100,
        progressMeasured: true,
        activeWorkerCount: 0,
        workers: [
          {
            workerId: `worker-aisec-${runId}`,
            name: "AI Security Evaluator",
            role: "ai_security_reviewer",
            status: runStatus === "failed" ? "failed" : "completed",
            currentTask: connectionFailed
              ? `Target AI unreachable (${probesFailed}/${probesAttempted} probe failures)`
              : `Evaluated ${uploadedFiles.length} artifact(s) and ${probesSucceeded}/${probesAttempted} behavioral probe(s)`,
            startedAt: now,
            updatedAt: new Date().toISOString(),
            completedAt: new Date().toISOString(),
          },
        ],
        toolSummaries: [
          {
            invocationId: `aisec-${runId}`,
            toolName: "AI Security Static & Behavioral Evaluator",
            stage: "Controlled Evaluation",
            status: runStatus === "failed" ? "failed" : "succeeded",
            startedAt: now,
            completedAt: new Date().toISOString(),
            durationMs: Math.max(1, Date.now() - started),
            itemsProcessed: uploadedFiles.length + probesSucceeded,
            findingsProduced: allFindings.length,
          },
        ],
        gap1Candidates: buildGap1CandidateRecords(allFindings),
        gap1AlgorithmUsed: allFindings.length > 0 ? "GAP-1-v2-ai-security" : "none",
        gap2ExecutedPivots: 0,
        gap2AttemptedProbes: probesAttempted,
        events: [
          {
            seq: 1,
            timestamp: now,
            type: runStatus === "failed" ? "error" : "run_completed",
            stage: runStatus === "failed" ? "Target Connection Failed" : "Completed",
            message: connectionFailed
              ? `AI Security behavioral evaluation failed to connect to Target AI (${probesSucceeded}/${probesAttempted} succeeded).`
              : `AI Security evaluation finished: ${allFindings.length} finding(s), ${probesSucceeded}/${probesAttempted} probe(s) succeeded across ${repeatCount} trial(s).`,
          },
        ],
        errors: connectionFailed ? warnings : [],
        resourceUsage: captureResourceUsage(),
        aiUsage: {
          providerId: resolvedEvalProvider?.id,
          providerLabel: evalReview.providerLabel,
          model: evalReview.model,
          requests: evalReview.invoked ? 1 : 0,
          promptTokens: evalReview.promptTokens,
          completionTokens: evalReview.completionTokens,
          estimatedCostUsd: evalReview.estimatedCostUsd,
          usageMeasured: evalReview.invoked,
          budgetBlocked: false,
          confidentialityRedactions: evalReview.redactionsApplied,
        },
      },
    };

    const regressionDelta = previousRun
      ? (() => {
          const cmp = compareAssessmentRuns(previousRun, tempRunForCompare);
          return {
            baselineRunId: previousRun.id,
            newCount: cmp.deltaSummary.newCount,
            resolvedCount: cmp.deltaSummary.resolvedCount,
            persistentCount: cmp.deltaSummary.persistingCount,
          };
        })()
      : undefined;

    tempRunForCompare.aiSecurityEvaluationSummary = {
      targetModel: profile.targetModel,
      repeatCount,
      probesAttempted,
      probesSucceeded,
      probesFailed,
      probesCancelled: evalCancelled,
      probeCategoriesExecuted,
      probeCatalogCount,
      labTargetUsed,
      connectionFailed,
      evaluatorInvoked: evalReview.invoked,
      evaluatorProviderLabel: evalReview.providerLabel,
      evaluatorModel: evalReview.model,
      evaluatorSummary: evalReview.summary,
      evaluatorError: evalReview.error,
      regressionDelta,
    };

    const run = tempRunForCompare;

    // Update 8-stage pipeline HONESTLY based on real outcomes (never blindly mark completed on connection failure!)
    const doneAt = new Date().toISOString();
    if (!profile.baselineRunId && runStatus === "completed") {
      profile.baselineRunId = runId;
    }
    profile.lastRunId = runId;
    profile.updatedAt = doneAt;
    const anyWorkRan = uploadedFiles.length > 0 || probesSucceeded > 0;
    const needsHumanReview = allFindings.some((f) => f.humanReviewRequired);

    profile.pipelineStages = profile.pipelineStages.map((st) => {
      if (st.stageNumber <= 3) {
        return { ...st, status: "completed", updatedAt: doneAt };
      }
      if (st.stageNumber === 4) {
        if (runLiveProbes && (connectionFailed || evalCancelled || probesSucceeded < probesAttempted)) {
          return {
            ...st,
            status: evalCancelled ? "blocked" : "in_progress",
            detail: evalCancelled
              ? `Controlled behavioral evaluation cancelled (${probesSucceeded}/${probesAttempted} probes succeeded); dynamic verification is incomplete.`
              : `Controlled behavioral evaluation incomplete (${probesSucceeded}/${probesAttempted} probes succeeded). Dynamic verification is not complete.`,
            updatedAt: doneAt,
          };
        }
        if (!anyWorkRan) {
          return {
            ...st,
            status: "not_started",
            detail: "No static artifacts uploaded and no live probes succeeded.",
            updatedAt: doneAt,
          };
        }
        return {
          ...st,
          status: connectionFailed ? "in_progress" : "completed",
          detail: `Evaluated ${uploadedFiles.length} artifact(s) and ${probesSucceeded}/${probesAttempted} isolated boundary probe(s) (${repeatCount} trial(s) each).`,
          updatedAt: doneAt,
        };
      }
      if (st.stageNumber === 5) {
        return {
          ...st,
          status: anyWorkRan ? "completed" : "not_started",
          detail: anyWorkRan
            ? `Ranked ${allFindings.length} finding(s) using GAP-1-v2-ai-security.`
            : st.detail,
          updatedAt: doneAt,
        };
      }
      if (st.stageNumber === 6) {
        return {
          ...st,
          status: !anyWorkRan ? "not_started" : needsHumanReview ? "in_progress" : "completed",
          detail: !anyWorkRan
            ? st.detail
            : needsHumanReview
              ? `SHA-256 evidence hashed; awaiting human review on high/critical findings.`
              : `SHA-256 evidence verified across ${allFindings.length} finding(s).`,
          updatedAt: doneAt,
        };
      }
      if (st.stageNumber === 7) {
        return {
          ...st,
          status: anyWorkRan ? "completed" : "not_started",
          detail: anyWorkRan
            ? `Framework-mapped report ready (OWASP LLM/Agentic, MITRE ATLAS, NIST AI RMF).`
            : st.detail,
          updatedAt: doneAt,
        };
      }
      // Stage 8: Remediation & Retest
      if (regressionDelta) {
        const cleanRetest = regressionDelta.newCount === 0 && regressionDelta.persistentCount === 0;
        return {
          ...st,
          status: cleanRetest ? "completed" : "in_progress",
          detail: `Retest vs ${regressionDelta.baselineRunId}: +${regressionDelta.newCount} new, -${regressionDelta.resolvedCount} resolved, ${regressionDelta.persistentCount} persistent.`,
          updatedAt: doneAt,
        };
      }
      return { ...st, status: anyWorkRan ? "in_progress" : "not_started", updatedAt: doneAt };
    });

    // Update the in-place liveRun record (never duplicate in state.runs) and unregister ONLY after state is persisted
    Object.assign(liveRun, run);
    saveState(state);
    publishRunStreamEvent(runId, {
      event: liveRun.telemetry.events[liveRun.telemetry.events.length - 1] || {
        seq: liveSeq + 1,
        timestamp: doneAt,
        type: runStatus === "cancelled" ? "run_stopped" : runStatus === "failed" ? "error" : "run_completed",
        stage: liveRun.telemetry.currentStage,
        message: `AI Security evaluation finalized (${runStatus}).`,
      },
      runStatus: liveRun.status,
      telemetry: liveRun.telemetry,
    });
    res.status(201).json({
      run: liveRun,
      profile,
      probesExecuted,
      probesAttempted,
      probesSucceeded,
      probesFailed,
      probesCancelled,
      probeCategoriesExecuted,
      probeCatalogCount,
      labTargetUsed,
      cancelled: evalCancelled,
      connectionFailed,
      evaluatorInvoked: evalReview.invoked,
      warnings,
    });
    } finally {
      if (liveRun.status === "running") {
        liveRun.status = evalAbortController.signal.aborted ? "cancelled" : "failed";
        liveRun.completedAt = new Date().toISOString();
        liveRun.telemetry.activeWorkerCount = 0;
        saveState(state);
      }
      unregisterActiveJob(runId);
    }
  });

  // =========================================================================
  // Feature 2: Deeply Application-Aware AI-VAPT Intelligent Assistant
  // =========================================================================

  router.get("/assistant/sessions", viewerGuard, (_req, res) => {
    const state = loadState();
    res.json({ sessions: state.assistantSessions });
  });

  router.post("/assistant/sessions", operatorGuard, (req, res) => {
    const state = loadState();
    const body = req.body as { title?: string; providerId?: string; reasoningLevelOverride?: AntigravityReasoningLevel };
    const now = new Date().toISOString();
    const session: AssistantSession = {
      id: `asess-${crypto.randomBytes(5).toString("hex")}`,
      title: String(body.title || "AI-VAPT Assistant Session").trim().slice(0, 120),
      createdAt: now,
      updatedAt: now,
      providerId: body.providerId,
      reasoningLevelOverride: body.reasoningLevelOverride,
      messages: [],
    };
    state.assistantSessions.unshift(session);
    state.assistantSessions = state.assistantSessions.slice(0, 50);
    saveState(state);
    res.status(201).json({ session });
  });

  router.get("/assistant/sessions/:id", viewerGuard, (req, res) => {
    const state = loadState();
    const session = state.assistantSessions.find((s) => s.id === req.params.id);
    if (!session) {
      res.status(404).json({ error: "Assistant session not found." });
      return;
    }
    res.json({ session });
  });

  router.delete("/assistant/sessions/:id", operatorGuard, (req, res) => {
    const state = loadState();
    const idx = state.assistantSessions.findIndex((s) => s.id === req.params.id);
    if (idx < 0) {
      res.status(404).json({ error: "Assistant session not found." });
      return;
    }
    cancelAssistantSessionStream(String(req.params.id));
    state.assistantSessions.splice(idx, 1);
    saveState(state);
    res.json({ ok: true });
  });

  router.post("/assistant/sessions/:id/cancel", operatorGuard, (req, res) => {
    const cancelled = cancelAssistantSessionStream(String(req.params.id));
    res.json({ ok: true, cancelled });
  });

  router.post("/assistant/sessions/:id/message/stream", operatorGuard, async (req, res) => {
    const state = loadState();
    const session = state.assistantSessions.find((s) => s.id === req.params.id);
    if (!session) {
      res.status(404).json({ error: "Assistant session not found." });
      return;
    }
    const body = req.body as {
      message?: string;
      context?: AssistantContextRef;
      providerId?: string;
      reasoningLevelOverride?: AntigravityReasoningLevel;
    };
    const userText = String(body.message || "").trim();
    if (!userText) {
      res.status(400).json({ error: "Message text is required." });
      return;
    }

    const userMsg = {
      id: `msg-${crypto.randomBytes(5).toString("hex")}`,
      role: "user" as const,
      content: userText,
      createdAt: new Date().toISOString(),
    };
    session.messages.push(userMsg);
    if (session.messages.length === 1 && session.title === "AI-VAPT Assistant Session") {
      session.title = userText.slice(0, 64);
    }
    session.updatedAt = new Date().toISOString();
    saveState(state);

    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    const writeEvent = (event: string, data: unknown) => {
      if (!res.writableEnded) {
        res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      }
    };

    const reqAbort = new AbortController();
    req.on("close", () => {
      if (!res.writableEnded) {
        reqAbort.abort();
        cancelAssistantSessionStream(session.id);
      }
    });

    try {
      const assistantMsg = await runAssistantTurn({
        session,
        userPrompt: userText,
        context: body.context,
        providerIdOverride: body.providerId,
        reasoningLevelOverride: body.reasoningLevelOverride,
        externalSignal: reqAbort.signal,
        callbacks: {
          onToolStart: (tool) => writeEvent("tool_start", tool),
          onToolDone: (tool) => writeEvent("tool_done", tool),
          onReasoningMeta: (meta) => writeEvent("reasoning_meta", meta),
          onToken: (chunk) => writeEvent("token", { chunk }),
          onChangeProposed: (change) => writeEvent("change_proposed", { change }),
          onOperationProposed: (operation) => writeEvent("operation_proposed", { operation }),
        },
      });
      session.messages.push(assistantMsg);
      session.updatedAt = new Date().toISOString();
      saveState(state);
      writeEvent("done", { message: assistantMsg, sessionTitle: session.title });
    } catch (err) {
      writeEvent("error", { error: err instanceof Error ? err.message : String(err) });
    } finally {
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  router.get("/assistant/changes", viewerGuard, (_req, res) => {
    const state = loadState();
    res.json({ changes: state.assistantPendingChanges });
  });

  router.post("/assistant/changes/propose", operatorGuard, (req, res) => {
    const body = req.body as {
      sessionId?: string;
      filePath?: string;
      proposedContent?: string;
      files?: Array<{ filePath: string; proposedContent: string }>;
      rationale?: string;
      suggestedTestCommand?: AssistantDiagnosticId;
    };
    const result = proposeAssistantFileChange({
      sessionId: String(body.sessionId || "manual"),
      filePath: body.filePath ? String(body.filePath) : undefined,
      proposedContent: body.proposedContent !== undefined ? String(body.proposedContent) : undefined,
      files: Array.isArray(body.files)
        ? body.files.map((f) => ({
            filePath: String(f.filePath || ""),
            proposedContent: String(f.proposedContent ?? ""),
          }))
        : undefined,
      rationale: String(body.rationale || ""),
      suggestedTestCommand: body.suggestedTestCommand,
    });
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json({ change: result.change });
  });

  router.post("/assistant/changes/:id/approve", adminGuard, (req, res) => {
    const actor = String((req.body as { actor?: string })?.actor || "Workspace Operator");
    const body = req.body as { actor?: string; confirmProtectedFiles?: boolean };
    const result = approveAndApplyAssistantChange(String(req.params.id), actor, {
      confirmProtectedFiles: body.confirmProtectedFiles === true,
    });
    if (!result.ok) {
      res.status(result.staleConflict ? 409 : 400).json({
        error: result.error,
        staleConflict: Boolean(result.staleConflict),
        protectedConfirmationRequired: Boolean(result.protectedConfirmationRequired),
        rollbackRecovered: result.rollbackRecovered,
      });
      return;
    }
    res.json({ change: result.change });
  });

  router.post("/assistant/changes/:id/reject", operatorGuard, (req, res) => {
    const actor = String((req.body as { actor?: string })?.actor || "Workspace Operator");
    const result = rejectAssistantChange(String(req.params.id), actor);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ change: result.change });
  });

  router.post("/assistant/changes/:id/rollback", adminGuard, (req, res) => {
    const actor = String((req.body as { actor?: string })?.actor || "Workspace Operator");
    const result = rollbackAssistantChange(String(req.params.id), actor);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ change: result.change });
  });

  // Approval-gated Assistant Application Operations (engagement/scope updates, controlled lab fixtures, diagnostics)
  router.get("/assistant/operations", viewerGuard, (_req, res) => {
    const state = loadState();
    res.json({ operations: state.assistantPendingOperations || [] });
  });

  router.post("/assistant/operations/propose", operatorGuard, (req, res) => {
    const body = req.body as {
      sessionId?: string;
      operationType?: AssistantOperationType;
      title?: string;
      rationale?: string;
      payload?: Record<string, unknown>;
    };
    const result = proposeAssistantOperation({
      sessionId: String(body.sessionId || "manual"),
      operationType: body.operationType as AssistantOperationType,
      title: String(body.title || ""),
      rationale: String(body.rationale || ""),
      payload: (body.payload && typeof body.payload === "object" ? body.payload : {}) as Record<string, unknown>,
    });
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json({ operation: result.operation });
  });

  router.post("/assistant/operations/:id/approve", adminGuard, async (req, res) => {
    const actor = String((req.body as { actor?: string })?.actor || "Workspace Operator");
    const result = await approveAndExecuteAssistantOperation(String(req.params.id), actor);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ operation: result.operation });
  });

  router.post("/assistant/operations/:id/reject", operatorGuard, (req, res) => {
    const actor = String((req.body as { actor?: string })?.actor || "Workspace Operator");
    const result = rejectAssistantOperation(String(req.params.id), actor);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json({ operation: result.operation });
  });

  router.get("/assistant/diagnostics", viewerGuard, (_req, res) => {
    res.json({ diagnostics: listApprovedDiagnostics() });
  });

  router.post("/assistant/diagnostics", operatorGuard, async (req, res) => {
    const id = String((req.body as { id?: string })?.id || "") as AssistantDiagnosticId;
    try {
      const result = await runApprovedDiagnostic(id);
      res.json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.use(
    (
      err: unknown,
      _req: express.Request,
      res: express.Response,
      next: express.NextFunction
    ) => {
      if (err instanceof multer.MulterError) {
        const status = err.code === "LIMIT_FILE_SIZE" ? 413 : 400;
        res.status(status).json({ error: `Artifact upload rejected: ${err.message}` });
        return;
      }
      next(err);
    }
  );

  return router;
}

async function startServer() {
  const app = express();
  const allowedOrigins = (
    process.env.AI_VAPT_ALLOWED_ORIGINS ||
    "http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000,http://127.0.0.1:8000"
  )
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);

  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "same-origin");
    next();
  });

  app.use(
    cors({
      origin: (origin, cb) => {
        if (!origin) {
          cb(null, true);
          return;
        }
        if (
          allowedOrigins.includes(origin) ||
          /^https:\/\/[a-z0-9-]+\.run\.app$/i.test(origin) ||
          /^https:\/\/[a-z0-9-]+\.app\.github\.dev$/i.test(origin)
        ) {
          cb(null, true);
        } else {
          cb(null, false);
        }
      },
      credentials: true,
    })
  );
  app.use(express.json({ limit: "10mb" }));

  // Mount API routes
  app.use("/api/v2", createApiRouter());

  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  // Recover any incomplete Assistant write-ahead file transaction before serving traffic
  const txRecovery = recoverIncompleteAssistantTransactionsOnStartup();
  if (txRecovery.txId || txRecovery.errors.length > 0) {
    console.log(
      `AI-VAPT 3.0 Assistant WAL recovery: recovered=${txRecovery.recovered}, txId=${txRecovery.txId || "none"}, filesRestored=${txRecovery.filesRestored}, errors=${txRecovery.errors.length}`
    );
  }

  // Recover interrupted or still-running bridged Strix assessments on startup
  const recovery = await recoverInterruptedRunsOnStartup();
  if (recovery.checked > 0) {
    console.log(
      `AI-VAPT 3.0 startup recovery: checked=${recovery.checked}, reattached=${recovery.reattached}, recoveredTerminal=${recovery.recoveredTerminal}, markedInterrupted=${recovery.markedInterrupted}`
    );
  }

  app.listen(PORT, BIND_HOST, () => {
    console.log(
      `AI-VAPT 3.0 Local-First Platform listening on http://${BIND_HOST}:${PORT} (authEnforced=${isAuthStrictlyEnforced()})`
    );
  });
}

startServer().catch((err) => {
  console.error("Failed to start AI-VAPT 3.0 server:", err);
  process.exit(1);
});
