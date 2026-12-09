import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardList,
  Compass,
  FolderLock,
  Layers,
  Play,
  ShieldAlert,
  ShieldCheck,
  Target,
  Wrench,
  XCircle,
} from "lucide-react";
import type {
  AssessmentDomain,
  AssessmentRun,
  BugBountyStageId,
  BugBountyStageState,
  BugBountyStageStatus,
  DisclosureSubmission,
  EngagementAssetRecord,
  EngagementMode,
  EngagementRecord,
  TriageRetestStatus,
} from "../types/platform";
import { api, domainLabel } from "../lib/api";
import { ScopeManagerPanel } from "./ScopeManagerPanel";

interface BugBountyViewProps {
  engagements: EngagementRecord[];
  disclosures: DisclosureSubmission[];
  runs?: AssessmentRun[];
  selectedEngagementId?: string;
  onSelectEngagementId?: (id: string) => void;
  onStartAssessmentWithEngagement?: (engagementId: string, domain?: AssessmentDomain) => void;
  onInspectRun?: (runId: string) => void;
  onOpenLiveRun?: (runId: string) => void;
  onOpenTools?: () => void;
  onRefresh: () => void | Promise<void>;
}

const MODE_LABELS: Record<EngagementMode, { label: string; cls: string }> = {
  manual: {
    label: "Manual Operator Mode",
    cls: "text-slate-600 dark:text-slate-300",
  },
  artifact_only: {
    label: "Artifact-Only / Static Mode",
    cls: "text-blue-600 dark:text-blue-400",
  },
  controlled_local_lab: {
    label: "Controlled Local Lab Mode",
    cls: "text-emerald-600 dark:text-emerald-400",
  },
};

const STAGE_STATUS_META: Record<BugBountyStageStatus, { label: string; cls: string }> = {
  completed: { label: "Completed", cls: "text-emerald-600 dark:text-emerald-400" },
  in_review: { label: "In Review", cls: "text-blue-600 dark:text-blue-400" },
  running: { label: "Running", cls: "text-sky-600 dark:text-sky-400" },
  blocked: { label: "Blocked", cls: "text-red-600 dark:text-red-400" },
  failed: { label: "Failed", cls: "text-red-600 dark:text-red-400" },
  skipped: { label: "Skipped", cls: "text-amber-600 dark:text-amber-400" },
  not_started: { label: "Not Started", cls: "text-slate-500 dark:text-slate-400" },
};

const STATUS_SOURCE_LABELS: Record<NonNullable<BugBountyStageState["statusSource"]>, string> = {
  policy_gate: "Deterministic Policy Gate",
  manual_operator: "Manual Operator Update",
  linked_evidence: "Linked Assessment Evidence",
};

const TRIAGE_STATUS_OPTIONS: TriageRetestStatus[] = [
  "pending",
  "needs_info",
  "accepted",
  "duplicate",
  "rejected",
  "retest_pending",
  "retest_verified",
  "resolved",
];

const SAMPLE_OPENAPI_MAP = JSON.stringify(
  {
    openapi: "3.0.3",
    servers: [{ url: "https://staging.acme-lab.local" }],
    paths: {
      "/api/v1/health": { get: { summary: "Public health endpoint" } },
      "/api/v1/accounts/{accountId}": {
        get: {
          security: [{ bearerAuth: [] }],
          parameters: [{ name: "accountId", in: "path" }],
        },
        patch: {
          security: [{ bearerAuth: [] }],
          parameters: [{ name: "accountId", in: "path" }],
        },
      },
      "/api/v1/admin/export": {
        post: {
          security: [{ adminRole: [] }],
          parameters: [{ name: "format", in: "query" }],
        },
      },
    },
  },
  null,
  2
);

export function BugBountyView({
  engagements,
  disclosures,
  runs = [],
  selectedEngagementId: controlledEngId,
  onSelectEngagementId,
  onStartAssessmentWithEngagement,
  onInspectRun,
  onOpenLiveRun,
  onOpenTools,
  onRefresh,
}: BugBountyViewProps) {
  const [internalEngId, setInternalEngId] = useState<string>(
    controlledEngId || engagements[0]?.id || "default-local"
  );
  const selectedEngagementId = controlledEngId || internalEngId;
  function setSelectedEngagementId(id: string) {
    setInternalEngId(id);
    onSelectEngagementId?.(id);
  }

  const [activeStageId, setActiveStageId] = useState<BugBountyStageId>("scope_and_rules");
  const [stageNote, setStageNote] = useState("");
  const [workspaceFeedback, setWorkspaceFeedback] = useState<string | null>(null);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);
  const [busyWorkspace, setBusyWorkspace] = useState(false);

  // Stage 2: Asset Inventory & Recon Review state
  const [newAssetValue, setNewAssetValue] = useState("");
  const [newAssetType, setNewAssetType] = useState<EngagementAssetRecord["assetType"]>("subdomain");
  const [newAssetProvenance, setNewAssetProvenance] = useState("manual_operator_entry");
  const [assetAuthorizationNote, setAssetAuthorizationNote] = useState("");

  // Stage 3: Application Mapping state
  const [mapInput, setMapInput] = useState("");
  const [mapSourceLabel, setMapSourceLabel] = useState("openapi_or_routes");

  // Stage 6: Live SHA-256 evidence verification feedback
  const [verifiedFindingMap, setVerifiedFindingMap] = useState<Record<string, { valid: boolean; sha256: string }>>({});

  // Stage 8: Triage & Retest state
  const [triageTitle, setTriageTitle] = useState("");
  const [triageStatus, setTriageStatus] = useState<TriageRetestStatus>("pending");
  const [triageTicketRef, setTriageTicketRef] = useState("");
  const [triageNotes, setTriageNotes] = useState("");

  // Scope preflight validator state
  const [checkEngagementId, setCheckEngagementId] = useState(engagements[0]?.id || "default-local");
  const [checkTarget, setCheckTarget] = useState("http://127.0.0.1:3001/");
  const [checkAutomated, setCheckAutomated] = useState(true);
  const [scopeResult, setScopeResult] = useState<{
    allowed: boolean;
    reason: string;
    matchedAsset?: string;
    excludedBy?: string;
  } | null>(null);

  // Disclosure approval state
  const [approverName, setApproverName] = useState("Authorized Security Researcher");
  const [discFeedback, setDiscFeedback] = useState<string | null>(null);
  const [showAllDisclosures, setShowAllDisclosures] = useState(false);

  useEffect(() => {
    if (engagements.length > 0 && !engagements.some((e) => e.id === selectedEngagementId)) {
      setSelectedEngagementId(engagements[0].id);
    }
    if (engagements.length > 0 && !engagements.some((e) => e.id === checkEngagementId)) {
      setCheckEngagementId(engagements[0].id);
    }
  }, [engagements, selectedEngagementId, checkEngagementId]);

  const activeEngagement = useMemo(
    () => engagements.find((e) => e.id === selectedEngagementId) || engagements[0] || null,
    [engagements, selectedEngagementId]
  );

  // Sync preflight selector when active engagement changes
  useEffect(() => {
    if (activeEngagement?.id) {
      setCheckEngagementId(activeEngagement.id);
    }
  }, [activeEngagement?.id]);

  // Real backend data bound to the selected engagement
  const engagementRuns = useMemo(
    () => (activeEngagement ? runs.filter((r) => r.engagementId === activeEngagement.id) : []),
    [runs, activeEngagement]
  );

  const engagementFindings = useMemo(
    () =>
      engagementRuns.flatMap((run) =>
        run.findings.map((finding) => ({
          runId: run.id,
          runName: run.projectName,
          domain: run.domain,
          finding,
        }))
      ),
    [engagementRuns]
  );

  const engagementGap1Candidates = useMemo(() => {
    const items = engagementRuns.flatMap((run) =>
      (run.telemetry?.gap1Candidates || []).map((c) => ({
        runId: run.id,
        runName: run.projectName,
        candidate: c,
      }))
    );
    return items.sort(
      (a, b) => (b.candidate.compositeScore ?? -1) - (a.candidate.compositeScore ?? -1)
    );
  }, [engagementRuns]);

  const engagementDisclosures = useMemo(
    () =>
      activeEngagement
        ? disclosures.filter((d) => d.engagementId === activeEngagement.id)
        : [],
    [disclosures, activeEngagement]
  );

  const visibleDisclosures = showAllDisclosures ? disclosures : engagementDisclosures;

  const stages: BugBountyStageState[] = activeEngagement?.lifecycleStages || [];
  const activeStage = stages.find((s) => s.id === activeStageId) || stages[0] || null;
  const discoveredAssets = activeEngagement?.discoveredAssets || [];
  const unapprovedCount = discoveredAssets.filter((a) => a.approvalStatus === "unapproved").length;
  const applicationMap = activeEngagement?.applicationMap || [];
  const mappingUnknowns = activeEngagement?.mappingUnknowns || [];
  const triageRecords = activeEngagement?.triageRecords || [];

  async function handleModeChange(nextMode: EngagementMode) {
    if (!activeEngagement) return;
    setBusyWorkspace(true);
    setWorkspaceError(null);
    setWorkspaceFeedback(null);
    try {
      await api.updateEngagement(activeEngagement.id, {
        engagementMode: nextMode,
        actor: approverName || "Workspace Operator",
      });
      setWorkspaceFeedback(`Engagement mode set to ${MODE_LABELS[nextMode].label}.`);
      onRefresh();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to update engagement mode.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleStageTransition(targetStatus: BugBountyStageStatus) {
    if (!activeEngagement || !activeStage) return;
    if (targetStatus === "skipped" && !stageNote.trim()) {
      setWorkspaceError("Provide a documented skip reason before marking a stage as skipped.");
      return;
    }
    setBusyWorkspace(true);
    setWorkspaceError(null);
    setWorkspaceFeedback(null);
    try {
      await api.updateEngagementStage(activeEngagement.id, activeStage.id, {
        status: targetStatus,
        actor: approverName || "operator",
        note: stageNote.trim() || `Manual operator transition of Stage ${activeStage.stageNumber} to ${targetStatus}.`,
      });
      setStageNote("");
      setWorkspaceFeedback(
        `Stage ${activeStage.stageNumber} (${activeStage.name}) updated to ${targetStatus} [Manual Operator Update].`
      );
      onRefresh();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Stage transition blocked by policy.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleAddAsset(e: FormEvent) {
    e.preventDefault();
    if (!activeEngagement || !newAssetValue.trim()) return;
    setBusyWorkspace(true);
    setWorkspaceError(null);
    setWorkspaceFeedback(null);
    try {
      await api.addEngagementAsset(activeEngagement.id, {
        asset: newAssetValue.trim(),
        assetType: newAssetType,
        provenance: newAssetProvenance.trim() || "manual_operator_entry",
      });
      setNewAssetValue("");
      setWorkspaceFeedback("Added candidate asset as UNAPPROVED pending explicit scope review.");
      onRefresh();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to add candidate asset.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleReviewAsset(asset: EngagementAssetRecord, decision: "approved" | "excluded") {
    if (!activeEngagement) return;
    const trimmedAuthNote = assetAuthorizationNote.trim();
    if (decision === "approved" && trimmedAuthNote.length < 6) {
      setWorkspaceError(
        "Documented Authorization Note (min 6 characters) is required before approving an inventory asset into authorized scope."
      );
      return;
    }
    setBusyWorkspace(true);
    setWorkspaceError(null);
    setWorkspaceFeedback(null);
    try {
      const res = await api.reviewEngagementAsset(activeEngagement.id, asset.id, {
        decision,
        reviewedBy: approverName || "operator",
        authorizationNote: trimmedAuthNote || undefined,
        notes: trimmedAuthNote || undefined,
      });
      const cancelledNote =
        res.cancelledRunIds && res.cancelledRunIds.length > 0
          ? ` Cancelled active run(s): ${res.cancelledRunIds.join(", ")}.`
          : "";
      setWorkspaceFeedback(
        decision === "approved"
          ? `Approved ${asset.asset} and promoted to engagement inScopeAssets with documented authorization.`
          : `Excluded ${asset.asset} and added to outOfScopeExclusions.${cancelledNote}`
      );
      if (decision === "approved") {
        setAssetAuthorizationNote("");
      }
      onRefresh();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Asset review rejected by fail-closed guard.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleIngestMap(e: FormEvent) {
    e.preventDefault();
    if (!activeEngagement || !mapInput.trim()) return;
    setBusyWorkspace(true);
    setWorkspaceError(null);
    setWorkspaceFeedback(null);
    try {
      const res = await api.ingestApplicationMap(activeEngagement.id, {
        content: mapInput,
        sourceLabel: mapSourceLabel.trim() || "operator_paste",
        defaultHost: activeEngagement.inScopeAssets[0],
      });
      setMapInput("");
      setWorkspaceFeedback(
        `Mapped ${res.added} endpoint(s) and recorded ${res.unknownsAdded} explicit coverage unknown(s).`
      );
      onRefresh();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to parse application map input.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleVerifyEvidence(runId: string, findingId: string) {
    setBusyWorkspace(true);
    setWorkspaceError(null);
    try {
      const res = await api.verifyEvidence(runId, findingId);
      setVerifiedFindingMap((prev) => ({
        ...prev,
        [findingId]: { valid: res.valid, sha256: res.sha256 },
      }));
      setWorkspaceFeedback(
        `Evidence SHA-256 verification for ${findingId}: ${res.valid ? "VALID" : "MISMATCH"} (${res.sha256.slice(0, 12)}).`
      );
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Evidence verification failed.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleCreateTriage(e: FormEvent) {
    e.preventDefault();
    if (!activeEngagement || !triageTitle.trim()) return;
    setBusyWorkspace(true);
    setWorkspaceError(null);
    setWorkspaceFeedback(null);
    try {
      await api.createTriageRecord(activeEngagement.id, {
        title: triageTitle.trim(),
        status: triageStatus,
        programTicketRef: triageTicketRef.trim() || undefined,
        notes: triageNotes.trim(),
      });
      setTriageTitle("");
      setTriageTicketRef("");
      setTriageNotes("");
      setWorkspaceFeedback("Logged triage & retest tracking record.");
      onRefresh();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to create triage record.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleUpdateTriageStatus(recordId: string, nextStatus: TriageRetestStatus) {
    if (!activeEngagement) return;
    setBusyWorkspace(true);
    setWorkspaceError(null);
    try {
      await api.updateTriageRecord(activeEngagement.id, recordId, { status: nextStatus });
      setWorkspaceFeedback(`Updated triage record ${recordId} to ${nextStatus}.`);
      onRefresh();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to update triage status.");
    } finally {
      setBusyWorkspace(false);
    }
  }

  async function handleScopeCheck(e: FormEvent) {
    e.preventDefault();
    try {
      const res = await api.validateScope({
        target: checkTarget,
        engagementId: checkEngagementId,
        isAutomatedScan: checkAutomated,
      });
      setScopeResult(res);
    } catch (err) {
      setScopeResult({
        allowed: false,
        reason: err instanceof Error ? err.message : "Validation failed",
      });
    }
  }

  async function handleApproveDisclosure(disc: DisclosureSubmission) {
    setDiscFeedback(null);
    try {
      await api.updateDisclosure(disc.id, {
        humanApproved: true,
        approvedBy: approverName || "Authorized Researcher",
      });
      setDiscFeedback(`Approved ${disc.id} for manual external submission.`);
      onRefresh();
    } catch (err) {
      setDiscFeedback(err instanceof Error ? err.message : "Approval failed.");
    }
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Editable Scope Management &amp; 8-Stage Bug Bounty Workspace
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Policy-governed engagement management connected directly to live runs, GAP-1 prioritization, SHA-256 evidence validation, human-approved disclosure, and triage/retest tracking.
          </p>
        </div>
        {activeEngagement && onStartAssessmentWithEngagement && (
          <button
            type="button"
            disabled={activeEngagement.status !== "approved"}
            onClick={() => onStartAssessmentWithEngagement(activeEngagement.id)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            Launch Scoped Assessment
          </button>
        )}
      </div>

      {/* Complete Editable Scope & Engagement Manager */}
      <ScopeManagerPanel
        engagements={engagements}
        selectedEngagementId={selectedEngagementId}
        onSelectEngagementId={setSelectedEngagementId}
        onStartAssessmentWithEngagement={onStartAssessmentWithEngagement}
        onRefresh={onRefresh}
      />

      {/* Eight-Stage Authorized Bug Bounty Lifecycle Workspace */}
      {activeEngagement && (
        <div
          data-testid="bug-bounty-lifecycle-workspace"
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-5"
        >
          {/* Active Engagement Selector + Mode Controls */}
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <FolderLock className="h-4 w-4 text-blue-500" aria-hidden="true" />
                <label htmlFor="active-bb-engagement" className="text-sm font-semibold text-slate-900 dark:text-white">
                  Active 8-Stage Workspace:
                </label>
              </div>
              <select
                id="active-bb-engagement"
                value={activeEngagement.id}
                onChange={(e) => setSelectedEngagementId(e.target.value)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              >
                {engagements.map((eng) => (
                  <option key={eng.id} value={eng.id}>
                    {eng.name} [{eng.status.toUpperCase()}]
                  </option>
                ))}
              </select>
              <span
                className={`text-xs font-mono ${
                  activeEngagement.status === "approved"
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-red-600 dark:text-red-400 font-semibold"
                }`}
              >
                Policy: {activeEngagement.status.toUpperCase()}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-500">Mode:</span>
              <select
                aria-label="Engagement execution mode"
                disabled={busyWorkspace}
                value={activeEngagement.engagementMode || "artifact_only"}
                onChange={(e) => void handleModeChange(e.target.value as EngagementMode)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
              >
                <option value="manual">Manual Operator</option>
                <option value="artifact_only">Artifact-Only / Static</option>
                <option value="controlled_local_lab">Controlled Local Lab</option>
              </select>
              <span className="font-mono text-[11px] text-slate-500">
                Runs: {engagementRuns.length} &middot; Findings: {engagementFindings.length} &middot; Unapproved assets:{" "}
                {unapprovedCount} &middot; Routes: {applicationMap.length}
              </span>
            </div>
          </div>

          {/* 8-Stage Interactive Stepper Grid (2 rows of 4 cards on desktop) */}
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {stages.map((st) => {
              const selected = activeStage?.id === st.id;
              const meta = STAGE_STATUS_META[st.status];
              const liveBadge =
                st.id === "asset_inventory"
                  ? `${discoveredAssets.length} assets`
                  : st.id === "application_mapping"
                    ? `${applicationMap.length} routes`
                    : st.id === "prioritization"
                      ? `${engagementGap1Candidates.length} GAP-1`
                      : st.id === "security_assessment"
                        ? `${engagementRuns.length} runs`
                        : st.id === "evidence_validation"
                          ? `${engagementFindings.length} findings`
                          : st.id === "reporting"
                            ? `${engagementDisclosures.length} drafts`
                            : st.id === "triage_and_retest"
                              ? `${triageRecords.length} triage`
                              : `${activeEngagement.inScopeAssets.length} in-scope`;
              return (
                <button
                  key={st.id}
                  type="button"
                  data-testid={`bb-stage-btn-${st.stageNumber}`}
                  onClick={() => {
                    setActiveStageId(st.id);
                    setWorkspaceError(null);
                  }}
                  className={`rounded-md border p-3 text-left transition-colors ${
                    selected
                      ? "border-blue-500 bg-blue-50/70 dark:bg-blue-950/30"
                      : "border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] hover:border-slate-300 dark:hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[10px] font-mono whitespace-nowrap">
                    <span className="text-slate-500 font-semibold">STAGE {st.stageNumber}</span>
                    <span className={meta.cls}>{meta.label}</span>
                  </div>
                  <div className="mt-1 text-xs font-semibold text-slate-900 dark:text-white truncate">
                    {st.name}
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-1 text-[10px] font-mono text-slate-500">
                    <span className="truncate">{liveBadge}</span>
                    {st.statusSource === "manual_operator" && (
                      <span className="text-amber-600 dark:text-amber-400 shrink-0">manual</span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>

          {workspaceFeedback && (
            <div
              role="status"
              className="rounded-md border border-emerald-300/70 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 px-3 py-2 text-xs font-mono text-emerald-800 dark:text-emerald-300"
            >
              {workspaceFeedback}
            </div>
          )}

          {workspaceError && (
            <div
              role="alert"
              className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-xs text-red-700 dark:text-red-300 flex items-center gap-2"
            >
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{workspaceError}</span>
            </div>
          )}

          {/* Selected Stage Detail & Transition Controls */}
          {activeStage && (
            <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] p-4 space-y-4">
              <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                    <span className="font-semibold text-blue-600 dark:text-blue-400">
                      Stage {activeStage.stageNumber} of 8
                    </span>
                    <span className={STAGE_STATUS_META[activeStage.status].cls}>
                      {STAGE_STATUS_META[activeStage.status].label}
                    </span>
                    <span className="text-slate-500">&middot; Role: {activeStage.assignedRole}</span>
                    {activeStage.statusSource && (
                      <span className="rounded border border-slate-300 dark:border-slate-700 px-1.5 py-0.5 text-[10px] text-slate-600 dark:text-slate-300">
                        {STATUS_SOURCE_LABELS[activeStage.statusSource]}
                      </span>
                    )}
                  </div>
                  <h3 className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-white">
                    {activeStage.name}
                  </h3>
                  {activeStage.notes && (
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{activeStage.notes}</p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <input
                    type="text"
                    aria-label="Stage transition note or skip reason"
                    value={stageNote}
                    onChange={(e) => setStageNote(e.target.value)}
                    placeholder="Manual audit note / skip reason..."
                    className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1 text-xs text-slate-900 dark:text-slate-100 w-48"
                  />
                  <button
                    type="button"
                    disabled={busyWorkspace}
                    onClick={() => void handleStageTransition("in_review")}
                    className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    In Review
                  </button>
                  <button
                    type="button"
                    disabled={busyWorkspace}
                    onClick={() => void handleStageTransition("completed")}
                    className="rounded bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700"
                  >
                    Mark Completed
                  </button>
                  <button
                    type="button"
                    disabled={busyWorkspace}
                    onClick={() => void handleStageTransition("skipped")}
                    className="rounded border border-amber-500/60 px-2.5 py-1 text-xs font-medium text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/30"
                  >
                    Skip
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-xs">
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3">
                  <div className="text-[10px] font-mono uppercase text-slate-500">Evidence Sources</div>
                  {activeStage.evidenceSources.length === 0 ? (
                    <div className="mt-1 text-slate-500">No linked sources yet.</div>
                  ) : (
                    <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                      {activeStage.evidenceSources.slice(0, 5).map((src, i) => (
                        <li key={i} className="truncate">
                          &bull; {src}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3">
                  <div className="text-[10px] font-mono uppercase text-slate-500">Pending Human Approvals</div>
                  {activeStage.pendingHumanApprovals.length === 0 ? (
                    <div className="mt-1 text-emerald-600 dark:text-emerald-400">No blocking approvals pending.</div>
                  ) : (
                    <ul className="mt-1 space-y-0.5 text-[11px] text-amber-700 dark:text-amber-300">
                      {activeStage.pendingHumanApprovals.map((item, i) => (
                        <li key={i}>&bull; {item}</li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3">
                  <div className="text-[10px] font-mono uppercase text-slate-500">Documented Limitations</div>
                  {activeStage.limitations.length === 0 ? (
                    <div className="mt-1 text-slate-500">None recorded.</div>
                  ) : (
                    <ul className="mt-1 space-y-0.5 text-[11px] text-slate-600 dark:text-slate-400">
                      {activeStage.limitations.map((lim, i) => (
                        <li key={i}>&bull; {lim}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              {/* Stage 1 Embedded Summary: Scope & Rules Gate */}
              {activeStage.id === "scope_and_rules" && (
                <div
                  data-testid="stage1-scope-summary"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-2 text-xs"
                >
                  <div className="font-semibold text-slate-900 dark:text-white">
                    Stage 1 — Bound Engagement Policy Snapshot
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                    <div>
                      Authorized Assets: <span className="text-slate-900 dark:text-white">{activeEngagement.inScopeAssets.length}</span>
                    </div>
                    <div>
                      Exclusions (Fail-Closed): <span className="text-slate-900 dark:text-white">{activeEngagement.outOfScopeExclusions.length}</span>
                    </div>
                    <div>
                      Permitted Ports:{" "}
                      <span className="text-slate-900 dark:text-white">
                        {(activeEngagement.allowedPorts || [80, 443, 3000, 3001, 8080, 8443]).join(", ")}
                      </span>
                    </div>
                  </div>
                  <p className="text-slate-500 dark:text-slate-400">
                    Use the Editable Scope &amp; Engagement Manager above to modify assets, exclusions, ports, validity dates, or revoke authorization immediately.
                  </p>
                </div>
              )}

              {/* Stage 2 Embedded Workspace: Asset Inventory & Explicit Approval Queue */}
              {activeStage.id === "asset_inventory" && (
                <div
                  data-testid="stage2-asset-inventory"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-4"
                >
                  <div className="flex items-center gap-2">
                    <Compass className="h-4 w-4 text-blue-500" aria-hidden="true" />
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                      Stage 2 — Asset Inventory &amp; Recon Approval Queue ({discoveredAssets.length})
                    </h4>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Discovered hosts always enter as{" "}
                    <span className="font-mono font-semibold text-amber-600 dark:text-amber-400">UNAPPROVED</span> and never override an active exclusion rule.
                  </p>

                  <form onSubmit={handleAddAsset} className="grid grid-cols-1 gap-2 sm:grid-cols-12 items-end">
                    <div className="sm:col-span-5">
                      <label htmlFor="s2-asset" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Candidate Host / Subdomain / URL
                      </label>
                      <input
                        id="s2-asset"
                        type="text"
                        value={newAssetValue}
                        onChange={(e) => setNewAssetValue(e.target.value)}
                        placeholder="e.g., api-beta.staging.acme-lab.local"
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <div className="sm:col-span-3">
                      <label htmlFor="s2-type" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Asset Type
                      </label>
                      <select
                        id="s2-type"
                        value={newAssetType}
                        onChange={(e) => setNewAssetType(e.target.value as EngagementAssetRecord["assetType"])}
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                      >
                        <option value="subdomain">Subdomain</option>
                        <option value="domain">Domain</option>
                        <option value="api">API Endpoint</option>
                        <option value="url">Web URL</option>
                        <option value="ip">IP Address</option>
                        <option value="repo">Repository</option>
                        <option value="mobile">Mobile App</option>
                      </select>
                    </div>
                    <div className="sm:col-span-2">
                      <label htmlFor="s2-prov" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Provenance
                      </label>
                      <input
                        id="s2-prov"
                        type="text"
                        value={newAssetProvenance}
                        onChange={(e) => setNewAssetProvenance(e.target.value)}
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={busyWorkspace}
                      className="sm:col-span-2 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                    >
                      Add Candidate
                    </button>
                  </form>

                  <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] p-3">
                    <label
                      htmlFor="s2-asset-auth-note"
                      className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1"
                    >
                      Documented Authorization Note (required to promote an UNAPPROVED asset into in-scope scope)
                    </label>
                    <input
                      id="s2-asset-auth-note"
                      data-testid="s2-asset-auth-note"
                      type="text"
                      value={assetAuthorizationNote}
                      onChange={(e) => setAssetAuthorizationNote(e.target.value)}
                      placeholder="e.g., Confirmed in program scope addendum #2026-12 by program owner"
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                    />
                  </div>

                  {discoveredAssets.length === 0 ? (
                    <div className="rounded border border-dashed border-slate-200 dark:border-slate-800 py-5 text-center text-xs text-slate-500">
                      No discovered candidate assets yet. Import a Subfinder/Nmap/httpx report in Security Tools or add a candidate above.
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                            <th className="py-2 pr-3">Asset</th>
                            <th className="py-2 px-2">Type</th>
                            <th className="py-2 px-2">Provenance</th>
                            <th className="py-2 px-2">Approval State</th>
                            <th className="py-2 pl-2 text-right">Operator Review</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono">
                          {discoveredAssets.map((a) => (
                            <tr key={a.id}>
                              <td className="py-2 pr-3 text-slate-900 dark:text-slate-100 break-all">{a.asset}</td>
                              <td className="py-2 px-2 text-slate-500">{a.assetType}</td>
                              <td className="py-2 px-2 text-slate-500 truncate max-w-[180px]">{a.provenance}</td>
                              <td className="py-2 px-2 uppercase">
                                <span
                                  className={
                                    a.approvalStatus === "approved"
                                      ? "text-emerald-600 dark:text-emerald-400 font-semibold"
                                      : a.approvalStatus === "excluded"
                                        ? "text-red-600 dark:text-red-400"
                                        : "text-amber-600 dark:text-amber-400 font-semibold"
                                  }
                                >
                                  {a.approvalStatus}
                                </span>
                              </td>
                              <td className="py-2 pl-2 text-right whitespace-nowrap space-x-1.5 font-sans">
                                {a.approvalStatus !== "approved" && (
                                  <button
                                    type="button"
                                    disabled={busyWorkspace}
                                    onClick={() => void handleReviewAsset(a, "approved")}
                                    className="rounded bg-emerald-600 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-emerald-700"
                                  >
                                    Approve to Scope
                                  </button>
                                )}
                                {a.approvalStatus !== "excluded" && (
                                  <button
                                    type="button"
                                    disabled={busyWorkspace}
                                    onClick={() => void handleReviewAsset(a, "excluded")}
                                    className="rounded border border-slate-300 dark:border-slate-700 px-2 py-0.5 text-[11px] font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                                  >
                                    Exclude
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* Stage 3 Embedded Workspace: Application Mapping & Coverage Unknowns */}
              {activeStage.id === "application_mapping" && (
                <div
                  data-testid="stage3-application-map"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Layers className="h-4 w-4 text-blue-500" aria-hidden="true" />
                      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                        Stage 3 — Application Mapping &amp; Coverage Unknowns ({applicationMap.length} routes)
                      </h4>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setMapInput(SAMPLE_OPENAPI_MAP);
                        setMapSourceLabel("openapi-sample.json");
                      }}
                      className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] font-mono text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      Load Sample OpenAPI JSON
                    </button>
                  </div>

                  <form onSubmit={handleIngestMap} className="space-y-3">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
                      <div className="sm:col-span-3">
                        <label htmlFor="s3-map-input" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                          Paste OpenAPI 3.x / Swagger 2.0 JSON, GraphQL SDL, or <code>METHOD /path</code> Routes
                        </label>
                        <textarea
                          id="s3-map-input"
                          rows={4}
                          value={mapInput}
                          onChange={(e) => setMapInput(e.target.value)}
                          placeholder={"GET /api/v1/profile\nPOST /api/v1/orders\n...or paste OpenAPI JSON / GraphQL schema"}
                          className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] p-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                        />
                      </div>
                      <div className="space-y-2">
                        <label htmlFor="s3-source" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300">
                          Source Label
                        </label>
                        <input
                          id="s3-source"
                          type="text"
                          value={mapSourceLabel}
                          onChange={(e) => setMapSourceLabel(e.target.value)}
                          className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                        />
                        <button
                          type="submit"
                          disabled={busyWorkspace}
                          className="w-full rounded-md bg-blue-600 px-3 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                        >
                          Parse &amp; Map Endpoints
                        </button>
                      </div>
                    </div>
                  </form>

                  {applicationMap.length > 0 && (
                    <div className="overflow-x-auto max-h-60 overflow-y-auto custom-scroll">
                      <table className="w-full text-left text-xs font-mono">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                            <th className="py-1.5 pr-2">Method</th>
                            <th className="py-1.5 px-2">Host</th>
                            <th className="py-1.5 px-2">Path</th>
                            <th className="py-1.5 px-2">Auth Posture</th>
                            <th className="py-1.5 px-2">Parameters</th>
                            <th className="py-1.5 pl-2">Source</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                          {applicationMap.map((entry) => (
                            <tr key={entry.id}>
                              <td className="py-1.5 pr-2 font-semibold text-blue-600 dark:text-blue-400">
                                {entry.method}
                              </td>
                              <td className="py-1.5 px-2 text-slate-500">{entry.host}</td>
                              <td className="py-1.5 px-2 text-slate-900 dark:text-slate-100">{entry.path}</td>
                              <td className="py-1.5 px-2 text-slate-600 dark:text-slate-300">{entry.authRequirement}</td>
                              <td className="py-1.5 px-2 text-slate-500">
                                {entry.parameters.length > 0 ? entry.parameters.join(", ") : "—"}
                              </td>
                              <td className="py-1.5 pl-2 text-slate-500">{entry.source}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {mappingUnknowns.length > 0 && (
                    <div className="rounded border border-amber-300/70 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/20 p-3 text-xs text-amber-800 dark:text-amber-300 space-y-1">
                      <div className="font-mono text-[10px] uppercase font-semibold">
                        Explicit Coverage Unknowns ({mappingUnknowns.length})
                      </div>
                      {mappingUnknowns.map((u, i) => (
                        <div key={i}>&bull; {u}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Stage 4 Embedded Workspace: Live GAP-1 Evidence-Based Prioritization */}
              {activeStage.id === "prioritization" && (
                <div
                  data-testid="stage4-gap1-prioritization"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Target className="h-4 w-4 text-blue-500" aria-hidden="true" />
                      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                        Stage 4 — Live GAP-1 Prioritized Candidates ({engagementGap1Candidates.length})
                      </h4>
                    </div>
                    {onStartAssessmentWithEngagement && activeEngagement.status === "approved" && (
                      <button
                        type="button"
                        onClick={() => onStartAssessmentWithEngagement(activeEngagement.id)}
                        className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/30"
                      >
                        Run New Assessment for GAP-1 Queue
                      </button>
                    )}
                  </div>

                  {engagementGap1Candidates.length === 0 ? (
                    <div className="rounded border border-dashed border-slate-200 dark:border-slate-800 py-5 text-center text-xs text-slate-500">
                      No GAP-1 ranked candidates recorded yet for this engagement. Launch an assessment or import scan reports bound to this engagement to populate live GAP-1 prioritization.
                    </div>
                  ) : (
                    <div className="overflow-x-auto max-h-64 overflow-y-auto custom-scroll">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                            <th className="py-1.5 pr-2">Rank</th>
                            <th className="py-1.5 px-2">Candidate</th>
                            <th className="py-1.5 px-2">Algorithm / Run</th>
                            <th className="py-1.5 px-2 text-right">Score</th>
                            <th className="py-1.5 pl-2 text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                          {engagementGap1Candidates.slice(0, 15).map(({ runId, runName, candidate }, idx) => (
                            <tr key={`${runId}-${candidate.findingId}-${idx}`}>
                              <td className="py-1.5 pr-2 font-mono text-slate-500">#{idx + 1}</td>
                              <td className="py-1.5 px-2">
                                <div className="font-medium text-slate-900 dark:text-white">{candidate.title}</div>
                                <div className="font-mono text-[10px] text-slate-500">
                                  {candidate.severity.toUpperCase()} · {candidate.location}
                                </div>
                              </td>
                              <td className="py-1.5 px-2 font-mono text-[11px] text-slate-500">
                                <div>{candidate.algorithm}</div>
                                <div className="text-[10px] truncate max-w-[160px]">{runName}</div>
                              </td>
                              <td className="py-1.5 px-2 text-right font-mono font-semibold text-slate-900 dark:text-white">
                                {candidate.compositeScore !== null && candidate.compositeScore !== undefined
                                  ? candidate.compositeScore.toFixed(3)
                                  : "—"}
                              </td>
                              <td className="py-1.5 pl-2 text-right whitespace-nowrap">
                                {onOpenLiveRun && (
                                  <button
                                    type="button"
                                    onClick={() => onOpenLiveRun(runId)}
                                    className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                                  >
                                    Inspect Live
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* Stage 5 Embedded Workspace: Linked Security Assessments & Tool Imports */}
              {activeStage.id === "security_assessment" && (
                <div
                  data-testid="stage5-security-assessment"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Activity className="h-4 w-4 text-blue-500" aria-hidden="true" />
                      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                        Stage 5 — Linked Security Assessments ({engagementRuns.length})
                      </h4>
                    </div>
                    <div className="flex items-center gap-2">
                      {onOpenTools && (
                        <button
                          type="button"
                          onClick={onOpenTools}
                          className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Wrench className="h-3 w-3" aria-hidden="true" />
                          Import External Tool Report
                        </button>
                      )}
                      {onStartAssessmentWithEngagement && (
                        <button
                          type="button"
                          disabled={activeEngagement.status !== "approved"}
                          onClick={() => onStartAssessmentWithEngagement(activeEngagement.id)}
                          className="inline-flex items-center gap-1 rounded bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                        >
                          <Play className="h-3 w-3" aria-hidden="true" />
                          Launch Assessment
                        </button>
                      )}
                    </div>
                  </div>

                  {engagementRuns.length === 0 ? (
                    <div className="rounded border border-dashed border-slate-200 dark:border-slate-800 py-5 text-center text-xs text-slate-500">
                      No assessment runs are bound to &ldquo;{activeEngagement.name}&rdquo; yet. Launch an authorized assessment or import a tool report to link real execution evidence.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {engagementRuns.map((run) => (
                        <div key={run.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                          <div className="min-w-0">
                            <div className="font-semibold text-slate-900 dark:text-white">{run.projectName}</div>
                            <div className="font-mono text-[11px] text-slate-500">
                              {run.id} · {domainLabel(run.domain)} · {run.status.toUpperCase()} ·{" "}
                              {run.findings.length} finding(s) · {run.executionKind}
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            {onOpenLiveRun && (
                              <button
                                type="button"
                                onClick={() => onOpenLiveRun(run.id)}
                                className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                              >
                                Live Ops
                              </button>
                            )}
                            {onInspectRun && (
                              <button
                                type="button"
                                onClick={() => onInspectRun(run.id)}
                                className="inline-flex items-center gap-1 rounded bg-blue-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
                              >
                                Findings
                                <ArrowRight className="h-3 w-3" aria-hidden="true" />
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Stage 6 Embedded Workspace: SHA-256 Evidence & Impact Validation */}
              {activeStage.id === "evidence_validation" && (
                <div
                  data-testid="stage6-evidence-validation"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ShieldCheck className="h-4 w-4 text-emerald-500" aria-hidden="true" />
                      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                        Stage 6 — Evidence SHA-256 Integrity &amp; Verification ({engagementFindings.length} findings)
                      </h4>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">
                      Confirmed: {engagementFindings.filter((f) => f.finding.verificationStatus === "confirmed").length} ·{" "}
                      Potential: {engagementFindings.filter((f) => f.finding.verificationStatus === "potential").length}
                    </span>
                  </div>

                  {engagementFindings.length === 0 ? (
                    <div className="rounded border border-dashed border-slate-200 dark:border-slate-800 py-5 text-center text-xs text-slate-500">
                      No captured findings with SHA-256 evidence envelopes exist for this engagement yet.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-64 overflow-y-auto custom-scroll">
                      {engagementFindings.slice(0, 15).map(({ runId, finding }) => {
                        const verified = verifiedFindingMap[finding.id];
                        return (
                          <div key={`${runId}-${finding.id}`} className="py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                            <div className="min-w-0">
                              <div className="font-medium text-slate-900 dark:text-white truncate">
                                [{finding.severity.toUpperCase()}] {finding.title}
                              </div>
                              <div className="font-mono text-[11px] text-slate-500">
                                {finding.verificationStatus} · SHA-256: {finding.evidence.sha256.slice(0, 14)}
                                {verified && (
                                  <span
                                    className={
                                      verified.valid
                                        ? " text-emerald-600 dark:text-emerald-400 font-semibold"
                                        : " text-red-600 dark:text-red-400 font-semibold"
                                    }
                                  >
                                    {" "}· {verified.valid ? "VERIFIED VALID" : "INTEGRITY MISMATCH"}
                                  </span>
                                )}
                              </div>
                            </div>
                            <div className="flex items-center gap-2 shrink-0">
                              <button
                                type="button"
                                disabled={busyWorkspace}
                                onClick={() => void handleVerifyEvidence(runId, finding.id)}
                                className="rounded border border-slate-300 dark:border-slate-700 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                              >
                                Verify SHA-256
                              </button>
                              {onInspectRun && (
                                <button
                                  type="button"
                                  onClick={() => onInspectRun(runId)}
                                  className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                                >
                                  Workbench
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {/* Stage 7 Embedded Hint linking to Disclosure Queue below */}
              {activeStage.id === "reporting" && (
                <div
                  data-testid="stage7-disclosure-summary"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 flex flex-wrap items-center justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-white">
                      Stage 7 — Responsible Disclosure Drafts for {activeEngagement.name} ({engagementDisclosures.length})
                    </div>
                    <p className="text-slate-500 dark:text-slate-400">
                      Review and explicitly approve queued disclosure drafts in the Human Review Queue below. Automated third-party submission is permanently disabled.
                    </p>
                  </div>
                  <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                    Approved: {engagementDisclosures.filter((d) => d.humanApproved).length}/{engagementDisclosures.length}
                  </span>
                </div>
              )}

              {/* Stage 8 Embedded Workspace: Triage & Retest Tracking */}
              {activeStage.id === "triage_and_retest" && (
                <div
                  data-testid="stage8-triage-retest"
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-4"
                >
                  <div className="flex items-center gap-2">
                    <ClipboardList className="h-4 w-4 text-blue-500" aria-hidden="true" />
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                      Stage 8 — Triage &amp; Retest Lifecycle ({triageRecords.length})
                    </h4>
                  </div>

                  <form onSubmit={handleCreateTriage} className="grid grid-cols-1 gap-3 sm:grid-cols-12 items-end">
                    <div className="sm:col-span-4">
                      <label htmlFor="s8-title" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Finding / Report Title
                      </label>
                      <input
                        id="s8-title"
                        type="text"
                        value={triageTitle}
                        onChange={(e) => setTriageTitle(e.target.value)}
                        placeholder="e.g., Broken object authorization on /api/v1/accounts"
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <label htmlFor="s8-status" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Triage Status
                      </label>
                      <select
                        id="s8-status"
                        value={triageStatus}
                        onChange={(e) => setTriageStatus(e.target.value as TriageRetestStatus)}
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                      >
                        {TRIAGE_STATUS_OPTIONS.map((st) => (
                          <option key={st} value={st}>
                            {st}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="sm:col-span-2">
                      <label htmlFor="s8-ticket" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Program Ticket Ref
                      </label>
                      <input
                        id="s8-ticket"
                        type="text"
                        value={triageTicketRef}
                        onChange={(e) => setTriageTicketRef(e.target.value)}
                        placeholder="e.g., H1-294182"
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <label htmlFor="s8-notes" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Retest / Triage Notes
                      </label>
                      <input
                        id="s8-notes"
                        type="text"
                        value={triageNotes}
                        onChange={(e) => setTriageNotes(e.target.value)}
                        placeholder="Vendor patch commit..."
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={busyWorkspace}
                      className="sm:col-span-2 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                    >
                      Log Triage Item
                    </button>
                  </form>

                  {triageRecords.length === 0 ? (
                    <div className="rounded border border-dashed border-slate-200 dark:border-slate-800 py-4 text-center text-xs text-slate-500">
                      No triage or retest items logged for this engagement yet.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {triageRecords.map((rec) => (
                        <div key={rec.id} className="py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                          <div className="min-w-0">
                            <div className="font-semibold text-slate-900 dark:text-white">{rec.title}</div>
                            <div className="font-mono text-[11px] text-slate-500">
                              {rec.id}
                              {rec.programTicketRef ? ` · Ticket: ${rec.programTicketRef}` : ""}
                              {rec.notes ? ` · ${rec.notes}` : ""}
                            </div>
                          </div>
                          <select
                            aria-label={`Update status for ${rec.title}`}
                            value={rec.status}
                            disabled={busyWorkspace}
                            onChange={(e) =>
                              void handleUpdateTriageStatus(rec.id, e.target.value as TriageRetestStatus)
                            }
                            className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
                          >
                            {TRIAGE_STATUS_OPTIONS.map((st) => (
                              <option key={st} value={st}>
                                {st}
                              </option>
                            ))}
                          </select>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Split: Fail-Closed Scope Preflight Check + Stage 7 Responsible Disclosure Queue */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <form
          onSubmit={handleScopeCheck}
          className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Fail-Closed Scope, Port &amp; SSRF Preflight Check
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Test whether a candidate URL, port, or host is permitted under the selected engagement policy, or blocked by exclusions, validity dates, port limits, or cloud metadata SSRF guards.
            </p>
          </div>

          <div>
            <label htmlFor="scope-eng" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Engagement Policy
            </label>
            <select
              id="scope-eng"
              value={checkEngagementId}
              onChange={(e) => setCheckEngagementId(e.target.value)}
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              {engagements.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name} ({e.status})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="scope-target" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Target URL or Hostname
            </label>
            <input
              id="scope-target"
              type="text"
              value={checkTarget}
              onChange={(e) => setCheckTarget(e.target.value)}
              placeholder="e.g., http://127.0.0.1:3001/ or http://169.254.169.254/"
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={checkAutomated}
              onChange={(e) => setCheckAutomated(e.target.checked)}
            />
            Simulate automated scanner dispatch (enforces automation policy)
          </label>

          <button
            type="submit"
            className="w-full rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
          >
            Validate Target Authorization
          </button>

          {scopeResult && (
            <div
              role="status"
              className={`rounded-md border p-3 text-xs flex items-start gap-2 ${
                scopeResult.allowed
                  ? "border-emerald-300 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-300"
                  : "border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-red-800 dark:text-red-300"
              }`}
            >
              {scopeResult.allowed ? (
                <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <XCircle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div>
                <div className="font-semibold">
                  {scopeResult.allowed ? "AUTHORIZED IN SCOPE" : "BLOCKED BY FAIL-CLOSED GUARD"}
                </div>
                <div className="mt-0.5">{scopeResult.reason}</div>
              </div>
            </div>
          )}
        </form>

        {/* Stage 7 — Responsible Disclosure Human-Review Queue */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-4">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Stage 7 — Responsible Disclosure Human Review Queue ({visibleDisclosures.length})
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Third-party disclosure drafts remain locked until explicitly reviewed and approved by a human operator.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setShowAllDisclosures((v) => !v)}
                className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] font-mono text-slate-600 dark:text-slate-300"
              >
                {showAllDisclosures ? `All (${disclosures.length})` : `Active Scope (${engagementDisclosures.length})`}
              </button>
              <input
                id="disc-approver"
                aria-label="Disclosure human approver name"
                type="text"
                value={approverName}
                onChange={(e) => setApproverName(e.target.value)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1 text-xs text-slate-900 dark:text-slate-100 w-44"
              />
            </div>
          </div>

          {discFeedback && (
            <div className="text-xs text-emerald-600 dark:text-emerald-400" role="status">
              {discFeedback}
            </div>
          )}

          {visibleDisclosures.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded">
              No disclosure drafts queued for this scope yet. Open any confirmed finding in the Findings Workbench and click &ldquo;Draft Disclosure&rdquo;.
            </div>
          ) : (
            <div className="space-y-4">
              {visibleDisclosures.map((d) => (
                <div
                  key={d.id}
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="text-sm font-semibold text-slate-900 dark:text-white">
                        {d.title}
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {d.id} &middot; {d.platform} &middot; {d.severity.toUpperCase()} &middot; Status: {d.status}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {!d.humanApproved ? (
                        <button
                          type="button"
                          onClick={() => void handleApproveDisclosure(d)}
                          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 whitespace-nowrap"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Approve Human Review
                        </button>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          Approved by {d.approvedBy}
                        </span>
                      )}
                    </div>
                  </div>
                  <pre className="max-h-52 overflow-auto custom-scroll rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3 text-xs font-mono text-slate-700 dark:text-slate-300 whitespace-pre-wrap">
                    {d.draftMarkdown}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
