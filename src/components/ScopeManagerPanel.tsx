import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Archive,
  Ban,
  CheckCircle2,
  Copy,
  Download,
  Edit3,
  History,
  Play,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type {
  AssessmentDomain,
  AutomationPolicy,
  BugBountyPlatform,
  EngagementEffectiveScopePreview,
  EngagementMode,
  EngagementRecord,
  EngagementStatus,
} from "../types/platform";
import { api, DOMAIN_CATALOG } from "../lib/api";

interface ScopeManagerPanelProps {
  engagements: EngagementRecord[];
  selectedEngagementId: string;
  onSelectEngagementId: (id: string) => void;
  onStartAssessmentWithEngagement?: (engagementId: string, domain?: AssessmentDomain) => void;
  onRefresh: () => void | Promise<void>;
}

const STATUS_BADGE_CLS: Record<EngagementStatus, string> = {
  approved: "text-emerald-600 dark:text-emerald-400 font-semibold",
  draft: "text-amber-600 dark:text-amber-400 font-semibold",
  revoked: "text-red-600 dark:text-red-400 font-semibold",
  expired: "text-orange-600 dark:text-orange-400 font-semibold",
  archived: "text-slate-500 dark:text-slate-400 font-semibold",
};

const MODE_LABELS: Record<EngagementMode, string> = {
  controlled_local_lab: "Controlled Local Lab",
  artifact_only: "Artifact-Only / Static",
  manual: "Manual Operator",
};

function toDateInputValue(iso: string | undefined): string {
  if (!iso) return "";
  const match = String(iso).match(/^(\d{4}-\d{2}-\d{2})/);
  return match ? match[1] : "";
}

function dateInputToIso(dateStr: string, endOfDay = false): string {
  if (!dateStr.trim()) return "";
  if (dateStr.includes("T")) return dateStr.trim();
  return `${dateStr.trim()}T${endOfDay ? "23:59:59.000Z" : "00:00:00.000Z"}`;
}

function parsePortString(raw: string): number[] {
  const parts = raw
    .split(/[\s,;]+/)
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  return Array.from(new Set(parts)).sort((a, b) => a - b);
}

interface ScopeFormState {
  id?: string;
  name: string;
  organization: string;
  platform: BugBountyPlatform;
  authorizationRef: string;
  authorizedBy: string;
  status: EngagementStatus;
  engagementMode: EngagementMode;
  validFromDate: string;
  validUntilDate: string;
  inScopeAssets: string[];
  outOfScopeExclusions: string[];
  allowedPortsRaw: string;
  permittedDomains: AssessmentDomain[];
  automationPolicy: AutomationPolicy;
  maxRequestsPerSecond: number;
  requireHumanDisclosureApproval: boolean;
  testRestrictionsRaw: string;
  dataHandlingRulesRaw: string;
  policyNotes: string;
  authorizationNote: string;
  actor: string;
}

function createEmptyFormState(): ScopeFormState {
  const now = new Date();
  const future = new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000);
  return {
    name: "",
    organization: "",
    platform: "HackerOne",
    authorizationRef: "",
    authorizedBy: "Workspace Operator",
    status: "approved",
    engagementMode: "artifact_only",
    validFromDate: now.toISOString().slice(0, 10),
    validUntilDate: future.toISOString().slice(0, 10),
    inScopeAssets: [],
    outOfScopeExclusions: [],
    allowedPortsRaw: "80, 443, 3000, 3001, 8080, 8443",
    permittedDomains: ["api_security", "bug_bounty", "source_code", "web_vapt", "mobile_app"],
    automationPolicy: "rate_limited_only",
    maxRequestsPerSecond: 2,
    requireHumanDisclosureApproval: true,
    testRestrictionsRaw: "No denial-of-service, social engineering, or out-of-scope lateral movement.",
    dataHandlingRulesRaw: "Minimize sensitive data capture and keep findings local.",
    policyNotes: "",
    authorizationNote: "",
    actor: "Workspace Operator",
  };
}

function engagementToFormState(eng: EngagementRecord): ScopeFormState {
  return {
    id: eng.id,
    name: eng.name,
    organization: eng.organization,
    platform: eng.platform,
    authorizationRef: eng.authorizationRef,
    authorizedBy: eng.authorizedBy || "Workspace Operator",
    status: eng.status,
    engagementMode: eng.engagementMode || "artifact_only",
    validFromDate: toDateInputValue(eng.validFrom),
    validUntilDate: toDateInputValue(eng.validUntil),
    inScopeAssets: [...eng.inScopeAssets],
    outOfScopeExclusions: [...eng.outOfScopeExclusions],
    allowedPortsRaw: (eng.allowedPorts && eng.allowedPorts.length > 0
      ? eng.allowedPorts
      : [80, 443, 3000, 3001, 8080, 8443]
    ).join(", "),
    permittedDomains: [...eng.permittedDomains],
    automationPolicy: eng.automationPolicy,
    maxRequestsPerSecond: eng.maxRequestsPerSecond,
    requireHumanDisclosureApproval: eng.requireHumanDisclosureApproval !== false,
    testRestrictionsRaw: (eng.testRestrictions || []).join("\n"),
    dataHandlingRulesRaw: eng.dataHandlingRules || "",
    policyNotes: eng.policyNotes || "",
    authorizationNote: "",
    actor: "Workspace Operator",
  };
}

export function ScopeManagerPanel({
  engagements,
  selectedEngagementId,
  onSelectEngagementId,
  onStartAssessmentWithEngagement,
  onRefresh,
}: ScopeManagerPanelProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<EngagementStatus | "all">("all");
  const [modeFilter, setModeFilter] = useState<EngagementMode | "all">("all");

  // Editor modal/panel state
  const [editorMode, setEditorMode] = useState<"closed" | "create" | "edit">("closed");
  const [form, setForm] = useState<ScopeFormState>(createEmptyFormState);
  const [editingOriginal, setEditingOriginal] = useState<EngagementRecord | null>(null);
  const [newInScopeInput, setNewInScopeInput] = useState("");
  const [newExclusionInput, setNewExclusionInput] = useState("");
  const [editingAssetIdx, setEditingAssetIdx] = useState<number | null>(null);
  const [editingAssetDraft, setEditingAssetDraft] = useState("");
  const [editingExclIdx, setEditingExclIdx] = useState<number | null>(null);
  const [editingExclDraft, setEditingExclDraft] = useState("");

  // Import panel state
  const [showImport, setShowImport] = useState(false);
  const [importText, setImportText] = useState("");

  // Revoke / Delete inline confirmations
  const [revokeTargetId, setRevokeTargetId] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState("Operator revoked scope authorization.");
  const [deleteConfirmId, setDeleteConfirmId] = useState<string | null>(null);

  // Preview + feedback
  const [preview, setPreview] = useState<EngagementEffectiveScopePreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);

  const selectedEngagement = useMemo(
    () => engagements.find((e) => e.id === selectedEngagementId) || engagements[0] || null,
    [engagements, selectedEngagementId]
  );

  // Load authoritative effective scope preview from backend whenever selected engagement changes
  useEffect(() => {
    if (!selectedEngagement?.id) {
      setPreview(null);
      return;
    }
    let cancelled = false;
    setPreviewLoading(true);
    api
      .getEngagementPreview(selectedEngagement.id)
      .then((res) => {
        if (!cancelled) setPreview(res.preview);
      })
      .catch(() => {
        if (!cancelled) setPreview(null);
      })
      .finally(() => {
        if (!cancelled) setPreviewLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [
    selectedEngagement?.id,
    selectedEngagement?.updatedAt,
    selectedEngagement?.status,
    selectedEngagement?.inScopeAssets.length,
    selectedEngagement?.outOfScopeExclusions.length,
    selectedEngagement?.validUntil,
    selectedEngagement?.allowedPorts?.length,
  ]);

  const filteredEngagements = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return engagements.filter((e) => {
      if (statusFilter !== "all" && e.status !== statusFilter) return false;
      if (modeFilter !== "all" && (e.engagementMode || "artifact_only") !== modeFilter) return false;
      if (!q) return true;
      const haystack = [
        e.id,
        e.name,
        e.organization,
        e.platform,
        e.authorizationRef,
        e.policyNotes,
        ...e.inScopeAssets,
        ...e.outOfScopeExclusions,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [engagements, searchQuery, statusFilter, modeFilter]);

  // Detect if current edit form expands scope compared to editingOriginal
  const editExpandsScope = useMemo(() => {
    if (editorMode !== "edit" || !editingOriginal) return false;
    const origIn = new Set(editingOriginal.inScopeAssets.map((a) => a.trim().toLowerCase()));
    const origOut = new Set(editingOriginal.outOfScopeExclusions.map((a) => a.trim().toLowerCase()));
    const nextOut = new Set(form.outOfScopeExclusions.map((a) => a.trim().toLowerCase()));
    const addedAssets = form.inScopeAssets.some((a) => !origIn.has(a.trim().toLowerCase()));
    const removedExclusions = Array.from(origOut).some((x) => !nextOut.has(x));
    const origPorts = new Set(editingOriginal.allowedPorts || [80, 443, 3000, 3001, 8080, 8443]);
    const nextPorts = parsePortString(form.allowedPortsRaw);
    const addedPorts = nextPorts.some((p) => !origPorts.has(p));
    const origDomains = new Set(editingOriginal.permittedDomains);
    const addedDomains = form.permittedDomains.some((d) => !origDomains.has(d));
    const policyRank = (p: AutomationPolicy) =>
      p === "prohibited" ? 0 : p === "rate_limited_only" ? 1 : 2;
    const modeRank = (m: EngagementMode | undefined) =>
      m === "artifact_only" ? 0 : m === "manual" ? 1 : 2;
    const loosenedAutomation = policyRank(form.automationPolicy) > policyRank(editingOriginal.automationPolicy);
    const expandedMode = modeRank(form.engagementMode) > modeRank(editingOriginal.engagementMode || "artifact_only");
    const raisedRate = form.maxRequestsPerSecond > editingOriginal.maxRequestsPerSecond;
    const nextFromMs = Date.parse(dateInputToIso(form.validFromDate, false));
    const origFromMs = Date.parse(editingOriginal.validFrom || "");
    const nextUntilMs = Date.parse(dateInputToIso(form.validUntilDate, true));
    const origUntilMs = Date.parse(editingOriginal.validUntil || "");
    const extendedValidity =
      (Number.isFinite(nextFromMs) && Number.isFinite(origFromMs) && nextFromMs < origFromMs) ||
      (Number.isFinite(nextUntilMs) && Number.isFinite(origUntilMs) && nextUntilMs > origUntilMs);
    const nextRestr = new Set(
      form.testRestrictionsRaw
        .split(/\n/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    );
    const removedRestrictions = (editingOriginal.testRestrictions || []).some(
      (r) => r.trim() && !nextRestr.has(r.trim().toLowerCase())
    );
    const relaxedDisclosure =
      editingOriginal.requireHumanDisclosureApproval !== false && !form.requireHumanDisclosureApproval;
    const reApproved = editingOriginal.status !== "approved" && form.status === "approved";
    return (
      addedAssets ||
      removedExclusions ||
      addedPorts ||
      addedDomains ||
      loosenedAutomation ||
      expandedMode ||
      raisedRate ||
      extendedValidity ||
      removedRestrictions ||
      relaxedDisclosure ||
      reApproved
    );
  }, [editorMode, editingOriginal, form]);

  function openCreateEditor() {
    setErrorMsg(null);
    setFeedback(null);
    setEditingOriginal(null);
    setForm(createEmptyFormState());
    setNewInScopeInput("");
    setNewExclusionInput("");
    setEditorMode("create");
    setShowImport(false);
  }

  function openEditEditor(eng: EngagementRecord) {
    setErrorMsg(null);
    setFeedback(null);
    onSelectEngagementId(eng.id);
    setEditingOriginal(eng);
    setForm(engagementToFormState(eng));
    setNewInScopeInput("");
    setNewExclusionInput("");
    setEditingAssetIdx(null);
    setEditingExclIdx(null);
    setEditorMode("edit");
    setShowImport(false);
  }

  function addInScopeAssetsFromInput() {
    const items = newInScopeInput
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (items.length === 0) return;
    setForm((prev) => ({
      ...prev,
      inScopeAssets: Array.from(new Set([...prev.inScopeAssets, ...items])),
    }));
    setNewInScopeInput("");
  }

  function addExclusionsFromInput() {
    const items = newExclusionInput
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (items.length === 0) return;
    setForm((prev) => ({
      ...prev,
      outOfScopeExclusions: Array.from(new Set([...prev.outOfScopeExclusions, ...items])),
    }));
    setNewExclusionInput("");
  }

  function togglePermittedDomain(domain: AssessmentDomain) {
    setForm((prev) => {
      const exists = prev.permittedDomains.includes(domain);
      return {
        ...prev,
        permittedDomains: exists
          ? prev.permittedDomains.filter((d) => d !== domain)
          : [...prev.permittedDomains, domain],
      };
    });
  }

  async function handleSaveScope(e: FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setFeedback(null);

    const pendingInScope = newInScopeInput
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const pendingExclusions = newExclusionInput
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const inScopeAssets = Array.from(new Set([...form.inScopeAssets, ...pendingInScope]));
    const outOfScopeExclusions = Array.from(new Set([...form.outOfScopeExclusions, ...pendingExclusions]));
    const allowedPorts = parsePortString(form.allowedPortsRaw);

    if (!form.name.trim() || !form.organization.trim() || !form.authorizationRef.trim()) {
      setErrorMsg("Program name, organization, and documented authorization reference are required.");
      return;
    }
    if (inScopeAssets.length === 0) {
      setErrorMsg("At least one explicit authorized in-scope asset is required.");
      return;
    }
    if (!form.validFromDate || !form.validUntilDate) {
      setErrorMsg("Both validFrom and validUntil dates are required (fail-closed policy).");
      return;
    }
    const validFrom = dateInputToIso(form.validFromDate, false);
    const validUntil = dateInputToIso(form.validUntilDate, true);
    if (Date.parse(validUntil) <= Date.parse(validFrom)) {
      setErrorMsg("Validity end date must be after the validity start date.");
      return;
    }
    if (form.permittedDomains.length === 0) {
      setErrorMsg("Select at least one permitted assessment domain.");
      return;
    }
    if (allowedPorts.length === 0) {
      setErrorMsg("Specify at least one valid permitted port (1-65535).");
      return;
    }
    if (editorMode === "edit" && editExpandsScope && form.authorizationNote.trim().length < 6) {
      setErrorMsg(
        "Scope expansion, exclusion removal, or policy loosening requires a documented Authorization Note (min 6 chars)."
      );
      return;
    }

    const testRestrictions = form.testRestrictionsRaw
      .split(/\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const dataHandlingRules = form.dataHandlingRulesRaw.trim() || undefined;

    setBusy(true);
    try {
      if (editorMode === "create") {
        const res = await api.createEngagement({
          name: form.name.trim(),
          organization: form.organization.trim(),
          platform: form.platform,
          authorizationRef: form.authorizationRef.trim(),
          authorizedBy: form.authorizedBy.trim() || "Workspace Operator",
          status: form.status,
          engagementMode: form.engagementMode,
          validFrom,
          validUntil,
          inScopeAssets,
          outOfScopeExclusions,
          allowedPorts,
          permittedDomains: form.permittedDomains,
          automationPolicy: form.automationPolicy,
          maxRequestsPerSecond: form.maxRequestsPerSecond,
          requireHumanDisclosureApproval: form.requireHumanDisclosureApproval,
          testRestrictions,
          dataHandlingRules,
          policyNotes: form.policyNotes.trim(),
        });
        await onRefresh();
        onSelectEngagementId(res.engagement.id);
        setEditorMode("closed");
        setFeedback(`Created engagement "${res.engagement.name}" (${res.engagement.id}).`);
      } else if (editorMode === "edit" && form.id) {
        const res = await api.updateEngagement(form.id, {
          name: form.name.trim(),
          organization: form.organization.trim(),
          platform: form.platform,
          authorizationRef: form.authorizationRef.trim(),
          authorizedBy: form.authorizedBy.trim() || "Workspace Operator",
          status: form.status,
          engagementMode: form.engagementMode,
          validFrom,
          validUntil,
          inScopeAssets,
          outOfScopeExclusions,
          allowedPorts,
          permittedDomains: form.permittedDomains,
          automationPolicy: form.automationPolicy,
          maxRequestsPerSecond: form.maxRequestsPerSecond,
          requireHumanDisclosureApproval: form.requireHumanDisclosureApproval,
          testRestrictions,
          dataHandlingRules,
          policyNotes: form.policyNotes.trim(),
          authorizationNote: form.authorizationNote.trim() || undefined,
          actor: form.actor.trim() || "Workspace Operator",
        });
        const cancelledNote =
          res.cancelledRunIds && res.cancelledRunIds.length > 0
            ? ` Cancelled active run(s): ${res.cancelledRunIds.join(", ")}.`
            : "";
        await onRefresh();
        onSelectEngagementId(res.engagement.id);
        setEditorMode("closed");
        setFeedback(`Saved scope changes for "${res.engagement.name}".${cancelledNote}`);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to save engagement scope.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDuplicate(eng: EngagementRecord) {
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await api.duplicateEngagement(eng.id, {
        name: `${eng.name} (Copy)`,
        actor: "Workspace Operator",
      });
      await onRefresh();
      onSelectEngagementId(res.engagement.id);
      setFeedback(`Duplicated "${eng.name}" as draft "${res.engagement.name}" (${res.engagement.id}).`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to duplicate engagement.");
    } finally {
      setBusy(false);
    }
  }

  async function handleExport(eng: EngagementRecord) {
    setErrorMsg(null);
    try {
      const exported = await api.exportEngagement(eng.id);
      const blob = new Blob([JSON.stringify(exported, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${eng.id}-scope-profile.json`;
      a.click();
      URL.revokeObjectURL(url);
      setFeedback(`Exported scope profile JSON for "${eng.name}".`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to export engagement.");
    }
  }

  async function handleImportSubmit(e: FormEvent) {
    e.preventDefault();
    if (!importText.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const parsed = JSON.parse(importText);
      const res = await api.importEngagement(parsed, "Workspace Operator");
      setImportText("");
      setShowImport(false);
      await onRefresh();
      onSelectEngagementId(res.engagement.id);
      setFeedback(
        `Imported scope profile "${res.engagement.name}" as DRAFT (${res.engagement.id}) pending explicit operator approval.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Invalid JSON scope profile.");
    } finally {
      setBusy(false);
    }
  }

  async function handleArchiveToggle(eng: EngagementRecord) {
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const nextStatus: EngagementStatus = eng.status === "archived" ? "draft" : "archived";
      const res = await api.updateEngagement(eng.id, {
        status: nextStatus,
        authorizationNote:
          nextStatus === "archived"
            ? "Operator archived engagement profile."
            : "Operator restored engagement to draft status.",
        actor: "Workspace Operator",
      });
      const cancelled =
        res.cancelledRunIds && res.cancelledRunIds.length > 0
          ? ` Cancelled runs: ${res.cancelledRunIds.join(", ")}.`
          : "";
      setFeedback(
        `${nextStatus === "archived" ? "Archived" : "Restored to draft"} "${eng.name}".${cancelled}`
      );
      onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Archive action failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeConfirm(engId: string) {
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await api.revokeEngagement(engId, {
        reason: revokeReason.trim() || "Immediate operator scope revocation.",
        actor: "Workspace Operator",
      });
      const cancelled =
        res.cancelledRunIds && res.cancelledRunIds.length > 0
          ? ` Immediately cancelled active run(s): ${res.cancelledRunIds.join(", ")}.`
          : "";
      setRevokeTargetId(null);
      setFeedback(`Revoked "${res.engagement.name}" immediately.${cancelled}`);
      onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Revocation failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteConfirm(engId: string) {
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await api.deleteEngagement(engId);
      setDeleteConfirmId(null);
      if (selectedEngagementId === engId) {
        const fallback = engagements.find((e) => e.id !== engId);
        if (fallback) onSelectEngagementId(fallback.id);
      }
      setFeedback(`Deleted engagement ${res.deletedEngagementId}.`);
      onRefresh();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Delete failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      data-testid="scope-manager-panel"
      className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-5"
    >
      {/* Header + Primary Actions */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Editable Scope &amp; Engagement Manager ({engagements.length})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Create, edit, duplicate, import/export, archive, or immediately revoke authorized scopes. Exclusions always override assets and scope expansions require documented authorization.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            data-testid="scope-import-toggle"
            onClick={() => {
              setShowImport((v) => !v);
              setEditorMode("closed");
              setErrorMsg(null);
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            Import JSON
          </button>
          <button
            type="button"
            data-testid="scope-create-btn"
            onClick={() => (editorMode === "create" ? setEditorMode("closed") : openCreateEditor())}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            {editorMode === "create" ? "Close Editor" : "New Scope Profile"}
          </button>
        </div>
      </div>

      {/* Feedback & Errors */}
      {feedback && (
        <div
          role="status"
          className="rounded-md border border-emerald-300/70 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 px-3 py-2 text-xs font-mono text-emerald-800 dark:text-emerald-300"
        >
          {feedback}
        </div>
      )}
      {errorMsg && (
        <div
          role="alert"
          className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-xs text-red-700 dark:text-red-300 flex items-start gap-2"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Import Scope Profile JSON Drawer */}
      {showImport && (
        <form
          onSubmit={handleImportSubmit}
          data-testid="scope-import-form"
          className="rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-[#0B0E14] p-4 space-y-3"
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                Import Scope Profile (JSON)
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Imported profiles always enter as <span className="font-mono font-semibold">DRAFT</span> and must be reviewed and approved before scanning.
              </p>
            </div>
            <label className="cursor-pointer rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800">
              Load .json File
              <input
                type="file"
                accept=".json,application/json"
                className="sr-only"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  file.text().then((txt) => setImportText(txt)).catch(() => {});
                }}
              />
            </label>
          </div>
          <textarea
            aria-label="Scope profile JSON payload"
            rows={5}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            placeholder='{"name":"Partner VDP","organization":"Partner Corp","authorizationRef":"VDP-2026","inScopeAssets":["staging.partner.local"],"outOfScopeExclusions":["prod.partner.local"]}'
            className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] p-2.5 text-xs font-mono text-slate-900 dark:text-slate-100"
          />
          <div className="flex items-center gap-2">
            <button
              type="submit"
              disabled={busy || !importText.trim()}
              className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              Import as Draft Profile
            </button>
            <button
              type="button"
              onClick={() => setShowImport(false)}
              className="rounded-md border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* Full Create / Edit Scope Form */}
      {editorMode !== "closed" && (
        <form
          onSubmit={handleSaveScope}
          data-testid="scope-editor-form"
          className="rounded-md border border-blue-500/40 bg-slate-50/70 dark:bg-[#0B0E14] p-5 space-y-4"
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                {editorMode === "create"
                  ? "Create Authorized Engagement & Scope Profile"
                  : `Edit Scope Profile: ${editingOriginal?.name || form.name}`}
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                All scope edits are validated server-side (fail-closed dates, exclusion precedence, port validation) and synced to the local Python Strix gateway.
              </p>
            </div>
            <button
              type="button"
              aria-label="Close scope editor"
              onClick={() => setEditorMode("closed")}
              className="rounded p-1 text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          {/* Core identity & status */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <div>
              <label htmlFor="sm-name" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Program / Engagement Name
              </label>
              <input
                id="sm-name"
                type="text"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="e.g., Acme Staging VDP"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sm-org" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Organization
              </label>
              <input
                id="sm-org"
                type="text"
                value={form.organization}
                onChange={(e) => setForm({ ...form, organization: e.target.value })}
                placeholder="e.g., Acme Security"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sm-platform" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Platform
              </label>
              <select
                id="sm-platform"
                value={form.platform}
                onChange={(e) => setForm({ ...form, platform: e.target.value as BugBountyPlatform })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
              >
                <option value="HackerOne">HackerOne</option>
                <option value="Bugcrowd">Bugcrowd</option>
                <option value="Intigriti">Intigriti</option>
                <option value="YesWeHack">YesWeHack</option>
                <option value="Independent VDP">Independent VDP</option>
                <option value="Internal Authorized">Internal Authorized</option>
              </select>
            </div>
            <div>
              <label htmlFor="sm-status" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Authorization Status
              </label>
              <select
                id="sm-status"
                value={form.status}
                disabled={form.id === "default-local"}
                onChange={(e) => setForm({ ...form, status: e.target.value as EngagementStatus })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100 disabled:opacity-60"
              >
                <option value="approved">approved</option>
                <option value="draft">draft</option>
                <option value="expired">expired</option>
                <option value="archived">archived</option>
                <option value="revoked">revoked</option>
              </select>
            </div>
          </div>

          {/* Authorization ref, mode, validity dates */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
            <div>
              <label htmlFor="sm-auth-ref" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Authorization Ref
              </label>
              <input
                id="sm-auth-ref"
                type="text"
                value={form.authorizationRef}
                onChange={(e) => setForm({ ...form, authorizationRef: e.target.value })}
                placeholder="SOW-2026-01"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sm-auth-by" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Authorized By
              </label>
              <input
                id="sm-auth-by"
                type="text"
                value={form.authorizedBy}
                onChange={(e) => setForm({ ...form, authorizedBy: e.target.value })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sm-mode" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Engagement Mode
              </label>
              <select
                id="sm-mode"
                value={form.engagementMode}
                onChange={(e) => setForm({ ...form, engagementMode: e.target.value as EngagementMode })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
              >
                <option value="artifact_only">Artifact-Only / Static</option>
                <option value="manual">Manual Operator</option>
                <option value="controlled_local_lab">Controlled Local Lab</option>
              </select>
            </div>
            <div>
              <label htmlFor="sm-valid-from" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Valid From (UTC)
              </label>
              <input
                id="sm-valid-from"
                type="date"
                value={form.validFromDate}
                onChange={(e) => setForm({ ...form, validFromDate: e.target.value })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sm-valid-until" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Valid Until (UTC)
              </label>
              <input
                id="sm-valid-until"
                type="date"
                value={form.validUntilDate}
                onChange={(e) => setForm({ ...form, validUntilDate: e.target.value })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          {/* Interactive In-Scope Assets & Exclusions Editors */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {/* Authorized In-Scope Assets */}
            <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                  Authorized In-Scope Assets ({form.inScopeAssets.length})
                </span>
                <span className="text-[10px] font-mono text-slate-500">Hosts, wildcards, URLs, repos</span>
              </div>
              <div className="flex gap-1.5">
                <input
                  id="sm-add-inscope"
                  aria-label="Add authorized in-scope asset"
                  type="text"
                  value={newInScopeInput}
                  onChange={(e) => setNewInScopeInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addInScopeAssetsFromInput();
                    }
                  }}
                  placeholder="e.g., staging.acme.local or *.lab.internal"
                  className="flex-1 rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] px-2.5 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
                <button
                  type="button"
                  onClick={addInScopeAssetsFromInput}
                  className="rounded bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700 whitespace-nowrap"
                >
                  Add Asset
                </button>
              </div>
              <div className="max-h-36 overflow-y-auto space-y-1 custom-scroll">
                {form.inScopeAssets.length === 0 ? (
                  <div className="text-[11px] text-slate-500 py-2">No authorized assets listed yet.</div>
                ) : (
                  form.inScopeAssets.map((asset, idx) => (
                    <div
                      key={`${asset}-${idx}`}
                      className="flex items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] px-2.5 py-1 text-xs font-mono"
                    >
                      {editingAssetIdx === idx ? (
                        <div className="flex flex-1 items-center gap-1.5">
                          <input
                            type="text"
                            value={editingAssetDraft}
                            onChange={(e) => setEditingAssetDraft(e.target.value)}
                            className="flex-1 rounded border border-blue-500 bg-white dark:bg-[#111622] px-1.5 py-0.5 text-xs font-mono"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              const cleaned = editingAssetDraft.trim();
                              if (cleaned) {
                                setForm((prev) => ({
                                  ...prev,
                                  inScopeAssets: prev.inScopeAssets.map((v, i) => (i === idx ? cleaned : v)),
                                }));
                              }
                              setEditingAssetIdx(null);
                            }}
                            className="text-emerald-600 dark:text-emerald-400 font-sans text-[11px] font-medium"
                          >
                            Save
                          </button>
                        </div>
                      ) : (
                        <>
                          <span className="truncate text-slate-900 dark:text-slate-100">{asset}</span>
                          <div className="flex items-center gap-1.5 shrink-0 font-sans">
                            <button
                              type="button"
                              onClick={() => {
                                setEditingAssetIdx(idx);
                                setEditingAssetDraft(asset);
                              }}
                              className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline"
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setForm((prev) => ({
                                  ...prev,
                                  inScopeAssets: prev.inScopeAssets.filter((_, i) => i !== idx),
                                }))
                              }
                              className="text-[11px] text-red-600 dark:text-red-400 hover:underline"
                            >
                              Remove
                            </button>
                          </div>
                        </>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Out-of-Scope Exclusions */}
            <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-red-600 dark:text-red-400">
                  Out-of-Scope Exclusions ({form.outOfScopeExclusions.length})
                </span>
                <span className="text-[10px] font-mono text-slate-500">Always takes precedence</span>
              </div>
              <div className="flex gap-1.5">
                <input
                  id="sm-add-exclusion"
                  aria-label="Add out-of-scope exclusion"
                  type="text"
                  value={newExclusionInput}
                  onChange={(e) => setNewExclusionInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addExclusionsFromInput();
                    }
                  }}
                  placeholder="e.g., prod.acme.local or payments.acme.local"
                  className="flex-1 rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] px-2.5 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
                <button
                  type="button"
                  onClick={addExclusionsFromInput}
                  className="rounded bg-red-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-red-700 whitespace-nowrap"
                >
                  Add Exclusion
                </button>
              </div>
              <div className="max-h-36 overflow-y-auto space-y-1 custom-scroll">
                {form.outOfScopeExclusions.length === 0 ? (
                  <div className="text-[11px] text-slate-500 py-2">No explicit exclusions listed.</div>
                ) : (
                  form.outOfScopeExclusions.map((excl, idx) => (
                    <div
                      key={`${excl}-${idx}`}
                      className="flex items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] px-2.5 py-1 text-xs font-mono"
                    >
                      {editingExclIdx === idx ? (
                        <div className="flex flex-1 items-center gap-1.5">
                          <input
                            type="text"
                            value={editingExclDraft}
                            onChange={(e) => setEditingExclDraft(e.target.value)}
                            className="flex-1 rounded border border-blue-500 bg-white dark:bg-[#111622] px-1.5 py-0.5 text-xs font-mono"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              const cleaned = editingExclDraft.trim();
                              if (cleaned) {
                                setForm((prev) => ({
                                  ...prev,
                                  outOfScopeExclusions: prev.outOfScopeExclusions.map((v, i) =>
                                    i === idx ? cleaned : v
                                  ),
                                }));
                              }
                              setEditingExclIdx(null);
                            }}
                            className="text-emerald-600 dark:text-emerald-400 font-sans text-[11px] font-medium"
                          >
                            Save
                          </button>
                        </div>
                      ) : (
                        <>
                          <span className="truncate text-slate-900 dark:text-slate-100">{excl}</span>
                          <div className="flex items-center gap-1.5 shrink-0 font-sans">
                            <button
                              type="button"
                              onClick={() => {
                                setEditingExclIdx(idx);
                                setEditingExclDraft(excl);
                              }}
                              className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline"
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setForm((prev) => ({
                                  ...prev,
                                  outOfScopeExclusions: prev.outOfScopeExclusions.filter((_, i) => i !== idx),
                                }))
                              }
                              className="text-[11px] text-red-600 dark:text-red-400 hover:underline"
                            >
                              Remove
                            </button>
                          </div>
                        </>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Ports, Rate Limits, Automation Policy & Domains */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label htmlFor="sm-ports" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Permitted Ports (comma separated)
              </label>
              <input
                id="sm-ports"
                type="text"
                value={form.allowedPortsRaw}
                onChange={(e) => setForm({ ...form, allowedPortsRaw: e.target.value })}
                placeholder="80, 443, 3000, 3001, 8080, 8443"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sm-auto" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Automation Policy
              </label>
              <select
                id="sm-auto"
                value={form.automationPolicy}
                onChange={(e) => setForm({ ...form, automationPolicy: e.target.value as AutomationPolicy })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
              >
                <option value="prohibited">Prohibited (Static / Manual Only)</option>
                <option value="rate_limited_only">Rate-Limited Only</option>
                <option value="permitted_within_scope">Permitted Within Explicit Scope</option>
              </select>
            </div>
            <div>
              <label htmlFor="sm-rps" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Max Requests / Second
              </label>
              <input
                id="sm-rps"
                type="number"
                min={1}
                max={100}
                value={form.maxRequestsPerSecond}
                onChange={(e) => setForm({ ...form, maxRequestsPerSecond: Number(e.target.value) })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          {/* Permitted Assessment Domains */}
          <div className="space-y-1.5">
            <div className="text-[11px] font-medium text-slate-700 dark:text-slate-300">
              Permitted Assessment Methods &amp; Domains ({form.permittedDomains.length}/{DOMAIN_CATALOG.length})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {DOMAIN_CATALOG.map((dom) => {
                const checked = form.permittedDomains.includes(dom.id);
                return (
                  <label
                    key={dom.id}
                    className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 text-[11px] cursor-pointer ${
                      checked
                        ? "border-blue-500 bg-blue-50/70 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300 font-medium"
                        : "border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => togglePermittedDomain(dom.id)}
                      className="rounded border-slate-400"
                    />
                    {dom.shortLabel}
                  </label>
                );
              })}
            </div>
          </div>

          {/* Restrictions, Data Handling & Policy Notes */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="sm-restrictions" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Testing Restrictions (one per line)
              </label>
              <textarea
                id="sm-restrictions"
                rows={2}
                value={form.testRestrictionsRaw}
                onChange={(e) => setForm({ ...form, testRestrictionsRaw: e.target.value })}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] p-2 text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sm-data-rules" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Data Handling &amp; Disclosure Notes
              </label>
              <textarea
                id="sm-data-rules"
                rows={2}
                value={form.policyNotes}
                onChange={(e) => setForm({ ...form, policyNotes: e.target.value })}
                placeholder="Safe harbor, disclosure channel, redaction notes..."
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] p-2 text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          {/* Documented Authorization Note for Auditable Scope Changes */}
          {editorMode === "edit" && (
            <div
              className={`rounded-md border p-3 space-y-1.5 ${
                editExpandsScope
                  ? "border-amber-400 dark:border-amber-700 bg-amber-50/70 dark:bg-amber-950/20"
                  : "border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622]"
              }`}
            >
              <label
                htmlFor="sm-auth-note"
                className="block text-xs font-semibold text-slate-900 dark:text-white"
              >
                Documented Authorization / Audit Note{" "}
                {editExpandsScope && (
                  <span className="text-amber-700 dark:text-amber-300 font-mono">
                    (REQUIRED — Scope Expansion / Policy Loosening Detected)
                  </span>
                )}
              </label>
              <input
                id="sm-auth-note"
                type="text"
                value={form.authorizationNote}
                onChange={(e) => setForm({ ...form, authorizationNote: e.target.value })}
                placeholder="e.g., Approved via SOW addendum #2026-04 to add staging-api host"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={form.requireHumanDisclosureApproval}
                onChange={(e) =>
                  setForm({ ...form, requireHumanDisclosureApproval: e.target.checked })
                }
              />
              Require explicit human approval before external disclosure
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setEditorMode("closed")}
                className="rounded-md border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busy}
                data-testid="scope-save-btn"
                className="rounded-md bg-blue-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                {busy ? "Saving..." : editorMode === "create" ? "Create Scope Profile" : "Save Scope Changes"}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* Search & Filter Controls */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
        <div className="sm:col-span-6 relative">
          <Search
            className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search engagements by name, asset, org, or authorization ref"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by program, host, exclusion, org, or auth ref..."
            className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
          />
        </div>
        <div className="sm:col-span-3">
          <select
            aria-label="Filter engagements by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as EngagementStatus | "all")}
            className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
          >
            <option value="all">All Statuses</option>
            <option value="approved">Approved</option>
            <option value="draft">Draft</option>
            <option value="revoked">Revoked</option>
            <option value="expired">Expired</option>
            <option value="archived">Archived</option>
          </select>
        </div>
        <div className="sm:col-span-3">
          <select
            aria-label="Filter engagements by execution mode"
            value={modeFilter}
            onChange={(e) => setModeFilter(e.target.value as EngagementMode | "all")}
            className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
          >
            <option value="all">All Execution Modes</option>
            <option value="controlled_local_lab">Controlled Local Lab</option>
            <option value="artifact_only">Artifact-Only / Static</option>
            <option value="manual">Manual Operator</option>
          </select>
        </div>
      </div>

      {/* Split: Filtered Engagements List + Effective Scope Preview & Audit History */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12 items-start">
        <div className="lg:col-span-7 space-y-2.5">
          {filteredEngagements.length === 0 ? (
            <div className="rounded border border-dashed border-slate-200 dark:border-slate-800 py-8 text-center text-xs text-slate-500">
              No engagements match the current search and filter criteria.
            </div>
          ) : (
            filteredEngagements.map((eng) => {
              const isSelected = eng.id === selectedEngagement?.id;
              return (
                <div
                  key={eng.id}
                  data-testid={`scope-card-${eng.id}`}
                  className={`rounded-md border p-4 space-y-2.5 transition-colors ${
                    isSelected
                      ? "border-blue-500 bg-blue-50/40 dark:bg-blue-950/20"
                      : "border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-[#0B0E14]"
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => onSelectEngagementId(eng.id)}
                        className="text-left text-sm font-semibold text-slate-900 dark:text-white hover:text-blue-600 dark:hover:text-blue-400"
                      >
                        {eng.name}
                      </button>
                      <div className="mt-0.5 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        <span className={STATUS_BADGE_CLS[eng.status]}>{eng.status.toUpperCase()}</span>
                        {" · "}
                        {eng.platform} · {eng.organization} · Ref: {eng.authorizationRef}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => openEditEditor(eng)}
                        className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Edit3 className="h-3 w-3" aria-hidden="true" />
                        Edit
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleDuplicate(eng)}
                        className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        Duplicate
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleExport(eng)}
                        className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Download className="h-3 w-3" aria-hidden="true" />
                        Export
                      </button>
                      {onStartAssessmentWithEngagement && eng.status === "approved" && (
                        <button
                          type="button"
                          onClick={() => onStartAssessmentWithEngagement(eng.id)}
                          className="inline-flex items-center gap-1 rounded bg-blue-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-blue-700"
                        >
                          <Play className="h-3 w-3" aria-hidden="true" />
                          Assess
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-[11px] font-mono">
                    <div className="min-w-0">
                      <span className="text-slate-500">In-Scope ({eng.inScopeAssets.length}): </span>
                      <span className="text-slate-800 dark:text-slate-200 break-words">
                        {eng.inScopeAssets.slice(0, 4).join(", ")}
                        {eng.inScopeAssets.length > 4 ? ` +${eng.inScopeAssets.length - 4}` : ""}
                      </span>
                    </div>
                    <div className="min-w-0">
                      <span className="text-slate-500">Exclusions ({eng.outOfScopeExclusions.length}): </span>
                      <span className="text-slate-800 dark:text-slate-200 break-words">
                        {eng.outOfScopeExclusions.length > 0
                          ? eng.outOfScopeExclusions.slice(0, 3).join(", ")
                          : "None"}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-200/80 dark:border-slate-800 text-[11px] font-mono text-slate-500">
                    <span>
                      {MODE_LABELS[eng.engagementMode || "artifact_only"]} · Ports:{" "}
                      {(eng.allowedPorts || [80, 443, 3000, 3001, 8080, 8443]).join(",")} ·{" "}
                      {toDateInputValue(eng.validFrom)} → {toDateInputValue(eng.validUntil)}
                    </span>
                    {eng.id !== "default-local" && (
                      <div className="flex items-center gap-2 font-sans">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleArchiveToggle(eng)}
                          className="inline-flex items-center gap-1 text-[11px] text-slate-600 dark:text-slate-300 hover:underline"
                        >
                          <Archive className="h-3 w-3" aria-hidden="true" />
                          {eng.status === "archived" ? "Restore" : "Archive"}
                        </button>
                        {eng.status !== "revoked" && (
                          <button
                            type="button"
                            onClick={() => {
                              setRevokeTargetId(eng.id);
                              setDeleteConfirmId(null);
                            }}
                            className="inline-flex items-center gap-1 text-[11px] text-amber-700 dark:text-amber-400 hover:underline"
                          >
                            <Ban className="h-3 w-3" aria-hidden="true" />
                            Revoke
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => {
                            setDeleteConfirmId(eng.id);
                            setRevokeTargetId(null);
                          }}
                          className="inline-flex items-center gap-1 text-[11px] text-red-600 dark:text-red-400 hover:underline"
                        >
                          <Trash2 className="h-3 w-3" aria-hidden="true" />
                          Delete
                        </button>
                      </div>
                    )}
                  </div>

                  {/* Inline Immediate Revocation Confirmation */}
                  {revokeTargetId === eng.id && (
                    <div className="rounded border border-amber-400/70 bg-amber-50/70 dark:bg-amber-950/30 p-3 space-y-2 text-xs">
                      <div className="font-semibold text-amber-800 dark:text-amber-300">
                        Immediate Scope Revocation — Cancels any running assessments for {eng.name}
                      </div>
                      <input
                        type="text"
                        aria-label="Revocation reason"
                        value={revokeReason}
                        onChange={(e) => setRevokeReason(e.target.value)}
                        className="w-full rounded border border-amber-400/70 bg-white dark:bg-[#0B0E14] px-2 py-1 text-xs"
                      />
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleRevokeConfirm(eng.id)}
                          className="rounded bg-red-600 px-3 py-1 text-xs font-medium text-white hover:bg-red-700"
                        >
                          Confirm Immediate Revoke
                        </button>
                        <button
                          type="button"
                          onClick={() => setRevokeTargetId(null)}
                          className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Inline Delete Confirmation */}
                  {deleteConfirmId === eng.id && (
                    <div className="rounded border border-red-400/70 bg-red-50/70 dark:bg-red-950/30 p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="text-red-700 dark:text-red-300">
                        Permanently remove &ldquo;{eng.name}&rdquo; and cancel any active runs?
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDeleteConfirm(eng.id)}
                          className="rounded bg-red-600 px-3 py-1 text-xs font-medium text-white hover:bg-red-700"
                        >
                          Delete Permanently
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteConfirmId(null)}
                          className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Right: Effective Scope & Restrictions Preview + Audit History */}
        <div className="lg:col-span-5 space-y-4">
          {selectedEngagement && (
            <div
              data-testid="effective-scope-preview"
              className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] p-4 space-y-3"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-blue-500" aria-hidden="true" />
                  <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-900 dark:text-white">
                    Effective Scope &amp; Policy Preview
                  </h3>
                </div>
                <span className="text-[11px] font-mono text-slate-500">
                  {previewLoading ? "Checking..." : selectedEngagement.id}
                </span>
              </div>

              {preview ? (
                <div className="space-y-2.5 text-xs">
                  <div
                    className={`rounded border px-3 py-2 flex items-start gap-2 ${
                      preview.policyAllowed
                        ? "border-emerald-300 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 text-emerald-800 dark:text-emerald-300"
                        : "border-red-300 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-red-700 dark:text-red-300"
                    }`}
                  >
                    {preview.policyAllowed ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                    )}
                    <div>
                      <div className="font-semibold">
                        {preview.policyAllowed
                          ? "Policy Gate PASSED — Authorized for Scoped Assessment"
                          : "Policy Gate BLOCKED (Fail-Closed)"}
                      </div>
                      {preview.policyReasons.length > 0 && (
                        <ul className="mt-1 space-y-0.5 list-disc pl-4">
                          {preview.policyReasons.map((r, i) => (
                            <li key={i}>{r}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                    <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-2">
                      <div className="text-[10px] text-slate-500">Validity Status</div>
                      <div className="text-slate-900 dark:text-slate-100 uppercase">
                        {!preview.validityWindow.isValidFormat
                          ? "INVALID"
                          : preview.validityWindow.isActiveNow
                            ? "ACTIVE"
                            : "OUTSIDE WINDOW"}
                        {typeof preview.validityWindow.daysRemaining === "number"
                          ? ` (${preview.validityWindow.daysRemaining}d)`
                          : ""}
                      </div>
                    </div>
                    <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-2">
                      <div className="text-[10px] text-slate-500">Rate / Automation</div>
                      <div className="text-slate-900 dark:text-slate-100 truncate">
                        {preview.maxRequestsPerSecond} rps · {preview.automationPolicy}
                      </div>
                    </div>
                    <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-2">
                      <div className="text-[10px] text-slate-500">Permitted Ports</div>
                      <div className="text-slate-900 dark:text-slate-100 truncate">
                        {preview.allowedPorts.join(", ")}
                      </div>
                    </div>
                    <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-2">
                      <div className="text-[10px] text-slate-500">Active Scope</div>
                      <div className="text-slate-900 dark:text-slate-100">
                        {preview.authorizedAssetCount} assets / {preview.exclusionCount} excl.
                      </div>
                    </div>
                  </div>

                  {preview.policyWarnings.length > 0 && (
                    <div className="rounded border border-amber-300/70 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/20 p-2.5 text-[11px] text-amber-800 dark:text-amber-300 space-y-0.5">
                      <div className="font-mono uppercase text-[10px] font-semibold">Scope Warnings</div>
                      {preview.policyWarnings.map((w, i) => (
                        <div key={i}>&bull; {w}</div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <div className="text-xs text-slate-500">Select an engagement to compute effective scope preview.</div>
              )}

              {/* Auditable Scope Modification History Toggle */}
              <div className="border-t border-slate-200 dark:border-slate-800 pt-3 space-y-2">
                <button
                  type="button"
                  data-testid="toggle-scope-history"
                  onClick={() => setShowHistory((v) => !v)}
                  className="w-full flex items-center justify-between text-xs font-semibold text-slate-700 dark:text-slate-200 hover:text-blue-600 dark:hover:text-blue-400"
                >
                  <span className="inline-flex items-center gap-1.5">
                    <History className="h-3.5 w-3.5 text-blue-500" aria-hidden="true" />
                    Auditable Scope Modification History ({selectedEngagement.scopeHistory?.length || 0})
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">
                    {showHistory ? "Hide" : "Show"}
                  </span>
                </button>

                {showHistory && (
                  <div
                    data-testid="scope-audit-history"
                    className="max-h-56 overflow-y-auto space-y-1.5 custom-scroll font-mono text-[11px]"
                  >
                    {(selectedEngagement.scopeHistory || []).length === 0 ? (
                      <div className="text-slate-500">No scope modification entries recorded yet.</div>
                    ) : (
                      (selectedEngagement.scopeHistory || []).map((entry) => (
                        <div
                          key={entry.id}
                          className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-2 space-y-0.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="uppercase font-semibold text-blue-600 dark:text-blue-400">
                              {entry.action}
                            </span>
                            <span className="text-[10px] text-slate-400 tabular-nums">
                              {new Date(entry.timestamp).toLocaleString()}
                            </span>
                          </div>
                          <div className="font-sans text-slate-700 dark:text-slate-300">{entry.summary}</div>
                          <div className="text-[10px] text-slate-500">
                            Actor: {entry.actor}
                            {entry.authorizationNote ? ` · Auth: ${entry.authorizationNote}` : ""}
                            {entry.changedFields && entry.changedFields.length > 0
                              ? ` · Fields: ${entry.changedFields.join(", ")}`
                              : ""}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
