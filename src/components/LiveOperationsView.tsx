import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Clock,
  Cpu,
  Download,
  GitBranch,
  Globe,
  Layers,
  Package,
  Play,
  RefreshCw,
  ShieldAlert,
  Square,
  Terminal,
  Trash2,
  Wrench,
} from "lucide-react";
import type { AiProviderConfig, AssessmentRun, Severity } from "../types/platform";
import { api, domainLabel, openRunTelemetryStream } from "../lib/api";
import { Gap2DecisionDag } from "./Gap2DecisionDag";

interface LiveOperationsViewProps {
  runs: AssessmentRun[];
  providers?: AiProviderConfig[];
  selectedRunId: string | null;
  onSelectRunId: (id: string | null) => void;
  onRunUpdated: () => void;
  onInspectFindings: (runId: string) => void;
  onStartNewAssessment: () => void;
}

const EXECUTION_KIND_LABELS: Record<AssessmentRun["executionKind"], string> = {
  static_analysis: "Static Artifact Analysis",
  lab_fixture_evaluation: "Controlled Lab Fixture",
  strix_dynamic_web: "Strix Dynamic Web VAPT",
  strix_lightweight_web: "Strix Lightweight Web Scan",
};

const DYNAMIC_STATUS_LABELS: Record<AssessmentRun["dynamicVerificationStatus"], { label: string; style: string }> = {
  verified_dynamic: {
    label: "Dynamic Execution Verified",
    style: "text-emerald-600 dark:text-emerald-400",
  },
  static_review_only: {
    label: "Static Review Only (Not Dynamic Testing)",
    style: "text-amber-600 dark:text-amber-400",
  },
  gateway_unavailable: {
    label: "Dynamic Runtime Unavailable",
    style: "text-red-600 dark:text-red-400",
  },
  failed_dynamic: {
    label: "Dynamic Verification Failed (Target Unreachable)",
    style: "text-red-600 dark:text-red-400",
  },
  partial_dynamic: {
    label: "Partial Dynamic Evaluation (Incomplete)",
    style: "text-amber-600 dark:text-amber-400",
  },
  partially_verified_dynamic: {
    label: "Partial Dynamic Evaluation (Incomplete)",
    style: "text-amber-600 dark:text-amber-400",
  },
  cancelled_dynamic: {
    label: "Dynamic Evaluation Cancelled",
    style: "text-red-600 dark:text-red-400",
  },
  not_applicable: {
    label: "Static / Multi-Domain Scope",
    style: "text-slate-500 dark:text-slate-400",
  },
};

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "text-red-600 dark:text-red-400 font-semibold",
  high: "text-orange-600 dark:text-orange-400 font-semibold",
  medium: "text-amber-600 dark:text-amber-400 font-semibold",
  low: "text-blue-600 dark:text-blue-400 font-medium",
  info: "text-slate-500 dark:text-slate-400 font-medium",
};

const VERIFICATION_STATE_META: Array<{ key: string; label: string; color: string }> = [
  { key: "verified", label: "Verified", color: "text-emerald-600 dark:text-emerald-400" },
  { key: "exploitation_attempted", label: "Exploit Attempted", color: "text-blue-600 dark:text-blue-400" },
  { key: "under_investigation", label: "Under Investigation", color: "text-sky-600 dark:text-sky-400" },
  { key: "candidate", label: "Candidate", color: "text-indigo-600 dark:text-indigo-400" },
  { key: "discovered", label: "Discovered", color: "text-slate-700 dark:text-slate-300" },
  { key: "unconfirmed", label: "Unconfirmed", color: "text-amber-600 dark:text-amber-400" },
  { key: "inconclusive", label: "Inconclusive", color: "text-amber-500 dark:text-amber-300" },
  { key: "blocked", label: "Blocked", color: "text-orange-600 dark:text-orange-400" },
  { key: "false_positive", label: "False Positive", color: "text-slate-500 dark:text-slate-400" },
];

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  const secs = Math.floor(ms / 1000);
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  if (mins === 0) return `${secs}s`;
  return `${mins}m ${String(rem).padStart(2, "0")}s`;
}

function formatClockHhMmSs(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  return `${String(hrs).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export function LiveOperationsView({
  runs,
  providers = [],
  selectedRunId,
  onSelectRunId,
  onRunUpdated,
  onInspectFindings,
  onStartNewAssessment,
}: LiveOperationsViewProps) {
  const fallbackRun = useMemo(() => {
    const running = runs.find((r) => r.status === "running" || r.status === "queued");
    return running || runs[0] || null;
  }, [runs]);

  const activeRunId = selectedRunId || fallbackRun?.id || null;
  const storeRun = runs.find((r) => r.id === activeRunId) || fallbackRun;

  const [liveRun, setLiveRun] = useState<AssessmentRun | null>(storeRun);
  const [streamConnected, setStreamConnected] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [nowTick, setNowTick] = useState(Date.now());
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState(false);
  const [selectedDagNodeId, setSelectedDagNodeId] = useState<string | null>(null);
  const [eventFilter, setEventFilter] = useState<"all" | "tools" | "gap" | "errors">("all");

  // Resume override controls (v1.7.1 parity)
  const [resumeProviderId, setResumeProviderId] = useState<string>("");
  const [resumeModelOverride, setResumeModelOverride] = useState<string>("");
  const [resumeExtraTurns, setResumeExtraTurns] = useState<number>(25);

  // Keep local liveRun synchronized with store selection
  useEffect(() => {
    if (storeRun) {
      setLiveRun(storeRun);
    } else {
      setLiveRun(null);
    }
    setSelectedDagNodeId(null);
  }, [storeRun?.id, storeRun?.status, storeRun?.completedAt]);

  // Connect live SSE telemetry stream for selected run (restores full state on browser reload)
  useEffect(() => {
    if (!activeRunId) {
      setStreamConnected(false);
      return;
    }

    setStreamError(null);
    const close = openRunTelemetryStream(activeRunId, {
      onSnapshot: (snap) => {
        setLiveRun(snap);
        setStreamConnected(snap.status === "running" || snap.status === "queued");
      },
      onTelemetry: (payload) => {
        setStreamConnected(payload.runStatus === "running" || payload.runStatus === "queued");
        if (payload.run) {
          setLiveRun(payload.run);
        } else {
          setLiveRun((prev) =>
            prev
              ? {
                  ...prev,
                  status: payload.runStatus,
                  telemetry: payload.telemetry,
                }
              : prev
          );
        }
      },
      onDone: () => {
        setStreamConnected(false);
        onRunUpdated();
      },
      onError: (err) => {
        setStreamConnected(false);
        setStreamError(err.message);
      },
    });

    return () => {
      close();
      setStreamConnected(false);
    };
  }, [activeRunId, onRunUpdated]);

  // Real elapsed wall-clock timer strictly while a run is actively executing
  const isActivelyRunning = liveRun?.status === "running" || liveRun?.status === "queued";
  useEffect(() => {
    if (!isActivelyRunning) return;
    const id = setInterval(() => setNowTick(Date.now()), 500);
    return () => clearInterval(id);
  }, [isActivelyRunning]);

  async function handleStopRun() {
    if (!liveRun) return;
    setBusyAction(true);
    setActionMsg(null);
    try {
      await api.cancelRun(liveRun.id);
      setActionMsg(`Cancellation requested for ${liveRun.id}.`);
      onRunUpdated();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Failed to stop run.");
    } finally {
      setBusyAction(false);
    }
  }

  async function handleResumeRun() {
    if (!liveRun || isActivelyRunning) return;
    setBusyAction(true);
    setActionMsg(null);
    try {
      const res = await api.resumeRun(liveRun.id, {
        providerId: resumeProviderId || undefined,
        modelOverride: resumeModelOverride.trim() || undefined,
        extraTurns: resumeExtraTurns > 0 ? resumeExtraTurns : undefined,
      });
      if (res.run) {
        setLiveRun(res.run);
      }
      setActionMsg(`Resumed bridged Strix run ${liveRun.id}.`);
      onRunUpdated();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Failed to resume run.");
    } finally {
      setBusyAction(false);
    }
  }

  async function handleDeleteRun() {
    if (!liveRun || isActivelyRunning) return;
    setBusyAction(true);
    setActionMsg(null);
    try {
      const deletedId = liveRun.id;
      await api.deleteRun(deletedId);
      const next = runs.find((r) => r.id !== deletedId);
      onSelectRunId(next ? next.id : null);
      setActionMsg(`Removed historical run ${deletedId}.`);
      onRunUpdated();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Failed to delete run.");
    } finally {
      setBusyAction(false);
    }
  }

  async function handleExport(format: "sarif" | "markdown" | "html") {
    if (!liveRun) return;
    try {
      const text = await api.fetchExportText(liveRun.id, format);
      const ext = format === "sarif" ? "sarif.json" : format === "markdown" ? "md" : "html";
      const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${liveRun.id}.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Export failed.");
    }
  }

  const elapsedMs = liveRun
    ? isActivelyRunning
      ? Math.max(liveRun.durationMs, nowTick - Date.parse(liveRun.createdAt))
      : liveRun.durationMs
    : 0;

  if (!liveRun) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Live Assessment Operations Center
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Real-time backend execution stream, worker activity, GAP-1 prioritization queue, interactive GAP-2 decision DAG, and resource/AI telemetry.
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-10 text-center space-y-4">
          <Activity className="mx-auto h-7 w-7 text-slate-400" aria-hidden="true" />
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Clean Workspace — No Assessment Runs Recorded Yet
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 max-w-xl mx-auto">
              AI-VAPT 3.0 never prepopulates fabricated findings or artificial execution progress. Launch an authorized static review, controlled lab fixture, report import, or local Strix dynamic Web VAPT run to observe genuine live telemetry here.
            </p>
          </div>
          <button
            type="button"
            onClick={onStartNewAssessment}
            className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            Launch Assessment
          </button>
        </div>
      </div>
    );
  }

  const dynMeta = DYNAMIC_STATUS_LABELS[liveRun.dynamicVerificationStatus];
  const tel = liveRun.telemetry;

  const filteredEvents = tel.events.filter((ev) => {
    if (eventFilter === "all") return true;
    if (eventFilter === "tools") return ev.type === "tool_started" || ev.type === "tool_completed";
    if (eventFilter === "gap") return ev.type === "gap1_ranked" || ev.type === "gap2_event";
    return ev.type === "error" || ev.type === "warning";
  });

  const hasReconCards =
    (tel.scanMatrix && tel.scanMatrix.length > 0) ||
    Boolean(tel.spiderStats) ||
    (tel.openPorts && tel.openPorts.length > 0) ||
    (tel.liveComponents && tel.liveComponents.length > 0);

  return (
    <div className="space-y-6">
      {/* Header + Run Selector */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Live Assessment Operations Center
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Authoritative backend execution state with browser-refresh reconnect, GAP-1/GAP-2 research visualization, and real execution controls.
          </p>
        </div>

        <div className="flex flex-wrap lg:flex-nowrap items-center gap-2 shrink-0">
          <select
            aria-label="Select assessment run to monitor"
            value={liveRun.id}
            onChange={(e) => onSelectRunId(e.target.value)}
            className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 max-w-[230px]"
          >
            {runs.map((r) => (
              <option key={r.id} value={r.id}>
                [{r.status.toUpperCase()}] {r.projectName} ({r.id})
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => onRunUpdated()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Sync
          </button>

          {isActivelyRunning ? (
            <button
              type="button"
              disabled={busyAction}
              onClick={handleStopRun}
              className="inline-flex items-center gap-1.5 rounded-md bg-red-600 px-3 py-2 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-50 whitespace-nowrap"
            >
              <Square className="h-3.5 w-3.5" aria-hidden="true" />
              Stop Run
            </button>
          ) : (
            <>
              {tel.resumable && (
                <button
                  type="button"
                  disabled={busyAction}
                  onClick={handleResumeRun}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50 whitespace-nowrap"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  Resume Run
                </button>
              )}
              <button
                type="button"
                disabled={busyAction}
                onClick={handleDeleteRun}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 disabled:opacity-50 whitespace-nowrap"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Delete Record
              </button>
            </>
          )}
        </div>
      </div>

      {/* Live Execution Status & Progress Bar */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono">
              {isActivelyRunning && streamConnected && (
                <span className="inline-flex items-center gap-1.5 text-blue-600 dark:text-blue-400 font-semibold">
                  <span className="h-2 w-2 rounded-full bg-blue-500 animate-pulse" aria-hidden="true" />
                  LIVE STREAM
                </span>
              )}
              <span
                className={`uppercase font-semibold ${
                  liveRun.status === "completed"
                    ? "text-emerald-600 dark:text-emerald-400"
                    : liveRun.status === "running" || liveRun.status === "queued"
                      ? "text-blue-600 dark:text-blue-400"
                      : liveRun.status === "blocked" || liveRun.status === "cancelled"
                        ? "text-amber-600 dark:text-amber-400"
                        : "text-red-600 dark:text-red-400"
                }`}
              >
                {liveRun.status}
              </span>
              <span className="text-slate-400">&middot;</span>
              <span className="text-slate-600 dark:text-slate-300">{liveRun.id}</span>
              <span className="text-slate-400">&middot;</span>
              <span className="text-slate-600 dark:text-slate-300">{domainLabel(liveRun.domain)}</span>
              <span className="text-slate-400">&middot;</span>
              <span className="text-slate-600 dark:text-slate-300">
                {EXECUTION_KIND_LABELS[liveRun.executionKind]}
              </span>
              {liveRun.isLabFixture && (
                <>
                  <span className="text-slate-400">&middot;</span>
                  <span className="text-amber-600 dark:text-amber-400 font-semibold">LAB FIXTURE</span>
                </>
              )}
            </div>
            <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
              {liveRun.projectName}
            </h2>
            <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
              Target: {liveRun.targetSummary} &middot; Stage: {tel.currentStage} &middot;{" "}
              <span className={dynMeta.style}>{dynMeta.label}</span>
              {tel.strixRawStatus && (
                <>
                  {" "}&middot; Strix State: <span className="text-slate-700 dark:text-slate-300">{tel.strixRawStatus}</span>
                </>
              )}
              {typeof tel.turnsConsumed === "number" && (
                <>
                  {" "}&middot; Turns: {tel.turnsConsumed}
                  {tel.maxTurns ? `/${tel.maxTurns}` : ""}
                </>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onInspectFindings(liveRun.id)}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
            >
              Findings ({liveRun.findings.length})
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={() => handleExport("sarif")}
              className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              SARIF
            </button>
            <button
              type="button"
              onClick={() => handleExport("markdown")}
              className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Report (.md)
            </button>
          </div>
        </div>

        {/* Run Facts Strip (v1.7.1 parity: Started UTC, Elapsed Clock, Active Agent/Task, Exit/Completeness) */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] p-3 text-xs font-mono">
          <div>
            <div className="text-[10px] uppercase text-slate-500">Started (UTC)</div>
            <div className="text-slate-900 dark:text-slate-100 tabular-nums truncate">
              {new Date(liveRun.createdAt).toISOString().replace("T", " ").slice(0, 19)}Z
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-slate-500 flex items-center gap-1">
              <Clock className="h-3 w-3" aria-hidden="true" />
              Elapsed Clock
            </div>
            <div className="text-slate-900 dark:text-slate-100 tabular-nums font-semibold">
              {formatClockHhMmSs(elapsedMs)} ({formatDuration(elapsedMs)})
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-slate-500">Active Agent / Task</div>
            <div className="text-slate-900 dark:text-slate-100 truncate">
              {tel.activeAgent || (isActivelyRunning ? "Coordinator" : "Idle")}
              {tel.activeTask ? ` · ${tel.activeTask}` : ""}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-slate-500">Execution Proof / Exit</div>
            <div className="text-slate-900 dark:text-slate-100 truncate">
              {tel.executionEvidence
                ? `${tel.executionEvidence.llmCalls} LLM · ${tel.executionEvidence.securityToolCalls} tools`
                : `${tel.toolSummaries.length} tool invocation(s)`}
              {tel.processExitCode !== null && tel.processExitCode !== undefined
                ? ` · exit ${tel.processExitCode}`
                : ""}
            </div>
          </div>
        </div>

        {/* Progress Bar (honest measurement flag) */}
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            <span>Stage: {tel.currentStage}</span>
            <span>
              {tel.progressMeasured === false
                ? "Progress: Unmeasured by backend"
                : `Progress: ${tel.progressPercent}%`}
              {tel.candidateCompletionPercent !== null && tel.candidateCompletionPercent !== undefined
                ? ` · Candidates ${Math.round(tel.candidateCompletionPercent)}%`
                : ""}
              {tel.categoryCoveragePercent !== null && tel.categoryCoveragePercent !== undefined
                ? ` · Categories ${Math.round(tel.categoryCoveragePercent)}%`
                : ""}
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded bg-slate-100 dark:bg-slate-800">
            <div
              className={`h-full transition-all duration-300 ${
                liveRun.status === "failed" || liveRun.status === "blocked"
                  ? "bg-amber-500"
                  : liveRun.status === "cancelled"
                    ? "bg-slate-500"
                    : "bg-blue-600"
              }`}
              style={{
                width: `${tel.progressMeasured === false ? 15 : Math.min(100, Math.max(0, tel.progressPercent))}%`,
              }}
            />
          </div>
        </div>

        {/* 9-State Findings by Verification State Breakdown (v1.7.1 parity) */}
        {tel.verificationStates && (
          <div className="space-y-1.5 pt-1 border-t border-slate-100 dark:border-slate-800/80">
            <div className="text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400">
              Findings by Verification State
            </div>
            <div className="grid grid-cols-3 gap-2 sm:grid-cols-5 lg:grid-cols-9">
              {VERIFICATION_STATE_META.map((st) => {
                const count = tel.verificationStates?.[st.key] ?? 0;
                return (
                  <div
                    key={st.key}
                    className="rounded border border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] px-2 py-1.5 text-center"
                  >
                    <div className={`text-sm font-bold font-mono tabular-nums ${count > 0 ? st.color : "text-slate-400"}`}>
                      {count}
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate" title={st.label}>
                      {st.label}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Actionable Resume Card with Provider / Model / Turns Override (v1.7.1 parity) */}
        {!isActivelyRunning && tel.resumable && (
          <div className="rounded-md border border-emerald-500/40 bg-emerald-50/50 dark:bg-emerald-950/20 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wide text-emerald-700 dark:text-emerald-300">
                  Interrupted / Paused Strix Run — Ready to Resume
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-300">
                  Switch AI provider or model if the previous run hit a provider quota/rate limit, optionally extend turns, and resume from persisted checkpoint state.
                </p>
              </div>
              <span className="text-[11px] font-mono text-slate-500">
                Reason: {tel.terminationReason || tel.strixRawStatus || liveRun.status}
              </span>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-4 items-end">
              <div>
                <label htmlFor="resume-provider" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Resume AI Provider
                </label>
                <select
                  id="resume-provider"
                  value={resumeProviderId}
                  onChange={(e) => setResumeProviderId(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                >
                  <option value="">Use Coordinator Active Provider</option>
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.model})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="resume-model" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Model Override (Optional)
                </label>
                <input
                  id="resume-model"
                  type="text"
                  value={resumeModelOverride}
                  onChange={(e) => setResumeModelOverride(e.target.value)}
                  placeholder="Default provider model"
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="resume-turns" className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Additional Turns
                </label>
                <input
                  id="resume-turns"
                  type="number"
                  min={5}
                  max={500}
                  value={resumeExtraTurns}
                  onChange={(e) => setResumeExtraTurns(Number(e.target.value))}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
                />
              </div>
              <button
                type="button"
                disabled={busyAction}
                onClick={handleResumeRun}
                className="inline-flex items-center justify-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                Confirm &amp; Resume
              </button>
            </div>
          </div>
        )}

        {(actionMsg || streamError) && (
          <div className="text-xs font-mono text-blue-600 dark:text-blue-400" role="status">
            {actionMsg || streamError}
          </div>
        )}

        {(tel.errors.length > 0 || liveRun.limitations.length > 0) && (
          <div className="rounded-md border border-amber-300/70 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/20 p-3 text-xs text-amber-800 dark:text-amber-300 space-y-1">
            {tel.errors.map((err, idx) => (
              <div key={`err-${idx}`} className="flex items-start gap-2">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{err}</span>
              </div>
            ))}
            {liveRun.limitations
              .filter((lim) => !tel.errors.includes(lim))
              .map((lim, idx) => (
                <div key={`lim-${idx}`} className="text-amber-700 dark:text-amber-300/90">
                  Policy / Limitation: {lim}
                </div>
              ))}
          </div>
        )}
      </div>

      {/* 4-Column Operational Telemetry Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Findings Detected</span>
            <ShieldAlert className="h-4 w-4 text-red-500" aria-hidden="true" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
            {liveRun.findings.length}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {liveRun.summaryCounts.critical} Crit &middot; {liveRun.summaryCounts.high} High &middot;{" "}
            {liveRun.summaryCounts.medium} Med
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>GAP-2 Executed Pivots</span>
            <GitBranch className="h-4 w-4 text-blue-500" aria-hidden="true" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
            {tel.gap2ExecutedPivots}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
            Threshold k={liveRun.gap2PivotThreshold} &middot; {tel.gap2AttemptedProbes} probes recorded
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>AI Usage &amp; Redactions</span>
            <Activity className="h-4 w-4 text-emerald-500" aria-hidden="true" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
            {tel.aiUsage.usageMeasured === false
              ? "Unmeasured"
              : `${(tel.aiUsage.promptTokens + tel.aiUsage.completionTokens).toLocaleString()} tok`}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 truncate">
            {tel.aiUsage.usageMeasured === false
              ? `Not reported by backend · ${tel.aiUsage.confidentialityRedactions} redacted`
              : `$${tel.aiUsage.estimatedCostUsd.toFixed(4)} · ${tel.aiUsage.confidentialityRedactions} redacted`}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Process &amp; Host Resources</span>
            <Cpu className="h-4 w-4 text-slate-400" aria-hidden="true" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
            {tel.systemMetrics && typeof tel.systemMetrics.cpuUtilizationPercent === "number"
              ? `${tel.systemMetrics.cpuUtilizationPercent.toFixed(1)}% CPU`
              : `${tel.resourceUsage.rssMb} MB`}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
            {tel.systemMetrics && typeof tel.systemMetrics.memoryUtilizationPercent === "number"
              ? `RAM ${tel.systemMetrics.memoryUtilizationPercent.toFixed(1)}% (${tel.systemMetrics.memoryUsedMb ?? "—"}/${tel.systemMetrics.memoryTotalMb ?? "—"} MB) · RSS ${tel.resourceUsage.rssMb} MB`
              : `Free RAM: ${tel.resourceUsage.hostFreeMemGb}/${tel.resourceUsage.hostTotalMemGb} GB · Load ${tel.resourceUsage.cpuLoad1m}`}
          </div>
        </div>
      </div>

      {/* Interactive GAP-2 Decision-Pivoting Graph (SVG DAG + Clickable Inspector Drawer) */}
      <Gap2DecisionDag
        candidates={tel.gap1Candidates}
        trace={liveRun.gap2Trace}
        pivotThreshold={liveRun.gap2PivotThreshold}
        algorithmLabel={tel.gap1AlgorithmUsed}
        selectedCandidateId={selectedDagNodeId}
        onSelectCandidateId={setSelectedDagNodeId}
      />

      {/* Research Telemetry Split: GAP-1 Ranked Queue + GAP-2 Decision Log */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        {/* GAP-1 Candidate Prioritization */}
        <div className="xl:col-span-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                GAP-1 Exploit Quality &amp; Prioritization Queue
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {tel.gap1AlgorithmUsed === "GAP-1-validated"
                  ? "Validated Python Strix GAP-1 ranking (preserved original research algorithm)"
                  : "AI-VAPT v2 generalized static scoring (distinct from validated Strix dynamic GAP-1)"}
              </p>
            </div>
            <span
              className={`text-xs font-mono whitespace-nowrap ${
                tel.gap1AlgorithmUsed === "GAP-1-validated"
                  ? "text-emerald-600 dark:text-emerald-400 font-semibold"
                  : "text-blue-600 dark:text-blue-400"
              }`}
            >
              {tel.gap1AlgorithmUsed}
            </span>
          </div>

          {tel.gap1Candidates.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded">
              No prioritized candidates recorded for this run (0 candidates — no artificial scores generated).
            </div>
          ) : (
            <div className="overflow-x-auto max-h-80 overflow-y-auto custom-scroll">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-2">#</th>
                    <th className="py-2 px-2">Candidate Vector</th>
                    <th className="py-2 px-2">Usability / State</th>
                    <th className="py-2 pl-2 text-right">Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {tel.gap1Candidates.map((c, idx) => {
                    const isSelected = selectedDagNodeId === c.findingId;
                    return (
                      <tr
                        key={c.findingId || `gap1-${idx}`}
                        onClick={() => setSelectedDagNodeId(isSelected ? null : c.findingId)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? "bg-blue-50/70 dark:bg-blue-950/30"
                            : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                        }`}
                      >
                        <td className="py-2 pr-2 font-mono tabular-nums text-slate-500">{c.rank ?? idx + 1}</td>
                        <td className="py-2 px-2">
                          <div className="font-medium text-slate-900 dark:text-slate-100 line-clamp-1">
                            {c.title}
                          </div>
                          <div className="text-[11px] font-mono text-slate-500">
                            <span className={`uppercase ${SEVERITY_COLORS[c.severity] || ""}`}>{c.severity}</span> &middot;{" "}
                            {c.cvssScore !== null && c.cvssScore !== undefined ? `CVSS ${c.cvssScore}` : "CVSS —"}{" "}
                            {c.cweId ? `· ${c.cweId} ` : ""}
                            &middot; {c.location}
                          </div>
                          {c.reasoning && (
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 line-clamp-1 mt-0.5">
                              {c.reasoning}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-2 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          <div>
                            {c.usabilityRank ? `Usability: ${c.usabilityRank}` : c.algorithm}
                          </div>
                          <div className="text-[10px] text-slate-500">
                            {c.state || "PENDING"}
                            {typeof c.attempts === "number"
                              ? ` · ${c.attempts}/${c.maxAttempts ?? liveRun.gap2PivotThreshold}`
                              : ""}
                          </div>
                        </td>
                        <td className="py-2 pl-2 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-white">
                          {c.compositeScore !== null && c.compositeScore !== undefined ? c.compositeScore.toFixed(3) : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* GAP-2 Bounded Pivot State Machine Log */}
        <div className="xl:col-span-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                GAP-2 Decision History &amp; Pivot Audit Trail
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Pivots are counted ONLY after verified fallback tool execution (never fabricated)
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
              {liveRun.gap2Trace.length} transitions
            </span>
          </div>

          {liveRun.gap2Trace.length === 0 ? (
            <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded">
              No GAP-2 state transitions recorded yet.
            </div>
          ) : (
            <div className="space-y-1.5 max-h-80 overflow-y-auto custom-scroll font-mono text-[11px]">
              {liveRun.gap2Trace.map((ev, idx) => (
                <div
                  key={`${ev.timestamp || "na"}-${idx}`}
                  className="rounded border border-slate-100 dark:border-slate-800/80 bg-slate-50/70 dark:bg-[#0B0E14] px-3 py-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`font-semibold ${
                        ev.eventType === "PIVOT_VERIFIED" || ev.eventType === "GAP2_PIVOT"
                          ? "text-amber-600 dark:text-amber-400"
                          : ev.eventType === "FAILURE" || ev.eventType === "SCOPE_BLOCKED" || ev.eventType === "ABANDON"
                            ? "text-red-600 dark:text-red-400"
                            : "text-blue-600 dark:text-blue-400"
                      }`}
                    >
                      [{ev.eventType}]
                    </span>
                    <span className="text-slate-400 tabular-nums">
                      {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : "—"}
                    </span>
                  </div>
                  <div className="mt-0.5 text-slate-700 dark:text-slate-300">{ev.detail}</div>
                  {ev.toolInvocationId && (
                    <div className="mt-0.5 text-[10px] text-slate-500">
                      Tool Invocation: {ev.toolInvocationId}
                      {ev.pivotExecuted ? " · Pivot Verified" : ""}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Authoritative Reconnaissance & Surface Panels (shown strictly when supplied by backend) */}
      {hasReconCards && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
          {tel.scanMatrix && tel.scanMatrix.length > 0 && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Layers className="h-4 w-4 text-blue-500" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">Scan Matrix</h3>
                </div>
                {tel.spiderStats && (
                  <span className="text-[11px] font-mono text-slate-500">
                    Spider: {tel.spiderStats.routesDiscovered ?? 0} routes / {tel.spiderStats.formsFound ?? 0} forms
                  </span>
                )}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                      <th className="py-1.5 pr-2">Category</th>
                      <th className="py-1.5 px-2 text-right">Rules</th>
                      <th className="py-1.5 pl-2 text-right">Hits</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {tel.scanMatrix.map((row, i) => (
                      <tr key={i}>
                        <td className="py-1.5 pr-2 font-sans text-slate-800 dark:text-slate-200">{row.category}</td>
                        <td className="py-1.5 px-2 text-right tabular-nums text-slate-500">{row.rules}</td>
                        <td className="py-1.5 pl-2 text-right tabular-nums font-semibold text-slate-900 dark:text-white">
                          {row.identified}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tel.openPorts && tel.openPorts.length > 0 && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Globe className="h-4 w-4 text-blue-500" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Network Surface &amp; Open Ports
                </h3>
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800/70 text-xs font-mono">
                {tel.openPorts.map((p, i) => (
                  <div key={`${p.port}-${i}`} className="py-1.5 flex items-center justify-between gap-2">
                    <span className="text-slate-900 dark:text-slate-100">
                      :{p.port} ({p.service})
                    </span>
                    <span className="uppercase text-emerald-600 dark:text-emerald-400">{p.state}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tel.liveComponents && tel.liveComponents.length > 0 && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Package className="h-4 w-4 text-blue-500" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Live SCA Component Inventory
                </h3>
              </div>
              <div className="divide-y divide-slate-100 dark:divide-slate-800/70 text-xs font-mono max-h-48 overflow-y-auto custom-scroll">
                {tel.liveComponents.map((comp, i) => (
                  <div key={`${comp.name}-${i}`} className="py-1.5 flex items-center justify-between gap-2">
                    <span className="truncate text-slate-900 dark:text-slate-100">
                      {comp.name}@{comp.version}
                    </span>
                    <span className="text-slate-500 shrink-0">{comp.status}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Authoritative Agent Hierarchy & Subagent Tree (never fabricated) */}
      <div
        data-testid="agent-hierarchy-panel"
        className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Authoritative Agent Hierarchy &amp; Subagent Activity
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Populated strictly from Strix gateway agent records when present; subagents are never synthesized for static or single-coordinator runs.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500">
            {tel.agentHierarchy && tel.agentHierarchy.length > 0
              ? `${tel.agentHierarchy.length} recorded node(s)${tel.agentHierarchySource ? ` · ${tel.agentHierarchySource}` : ""}`
              : `Single coordinator / no subagents recorded${tel.agentHierarchySource ? ` · ${tel.agentHierarchySource}` : ""}`}
          </span>
        </div>

        {tel.agentHierarchy && tel.agentHierarchy.length > 0 ? (
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 lg:grid-cols-3">
            {tel.agentHierarchy.map((agent) => (
              <div
                key={agent.agentId}
                className={`rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B0E14] p-3 text-xs space-y-1 ${
                  agent.parentId ? "border-l-2 border-l-blue-500" : ""
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900 dark:text-white truncate">
                    {agent.parentId ? "↳ " : ""}
                    {agent.name}
                  </span>
                  <span
                    className={`font-mono text-[10px] uppercase shrink-0 ${
                      agent.status === "running"
                        ? "text-blue-600 dark:text-blue-400"
                        : agent.status === "completed"
                          ? "text-emerald-600 dark:text-emerald-400"
                          : agent.status === "failed"
                            ? "text-red-600 dark:text-red-400"
                            : "text-slate-500"
                    }`}
                  >
                    {agent.status}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-slate-500">
                  {agent.role}
                  {agent.model ? ` · ${agent.model}` : ""}
                  {typeof agent.turnsUsed === "number" ? ` · ${agent.turnsUsed} turns` : ""}
                  {typeof agent.findingsCount === "number" ? ` · ${agent.findingsCount} findings` : ""}
                </div>
                {agent.currentTask && (
                  <div className="text-[11px] text-slate-600 dark:text-slate-300 line-clamp-2">
                    {agent.currentTask}
                  </div>
                )}
                <div className="font-mono text-[10px] text-slate-400">
                  Source: {agent.source}
                  {agent.parentId ? ` · parent: ${agent.parentId}` : " · root"}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="rounded border border-dashed border-slate-200 dark:border-slate-800 px-4 py-3 text-xs text-slate-500 dark:text-slate-400 font-mono">
            {tel.activeAgent
              ? `Single recorded coordinator: ${tel.activeAgent}${tel.activeTask ? ` — ${tel.activeTask}` : ""} (no child subagent tree reported by backend).`
              : "No multi-agent hierarchy reported for this run (local static/parser or unstarted dynamic run)."}
          </div>
        )}
      </div>

      {/* Workers + Tool Executions Split */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        <div className="xl:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">Worker Activity</h3>
            <span className="text-xs font-mono tabular-nums text-slate-500">
              {tel.activeWorkerCount} active / {tel.workers.length} total
            </span>
          </div>
          {tel.workers.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">No worker threads were spawned.</p>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {tel.workers.map((w) => (
                <div key={w.workerId} className="py-2.5 flex items-start justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 dark:text-slate-100">{w.name}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">{w.currentTask}</div>
                  </div>
                  <span className="font-mono text-[11px] uppercase text-slate-600 dark:text-slate-300 shrink-0">
                    {w.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="xl:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-blue-500" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Tool Execution Summaries
            </h3>
          </div>
          {tel.toolSummaries.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No tool invocations recorded for this run.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3">Tool</th>
                    <th className="py-2 px-2">Status</th>
                    <th className="py-2 px-2 text-right">Items</th>
                    <th className="py-2 px-2 text-right">Findings</th>
                    <th className="py-2 pl-2 text-right">Duration</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono">
                  {tel.toolSummaries.map((t) => (
                    <tr key={t.invocationId}>
                      <td className="py-2 pr-3 font-sans">
                        <div className="font-medium text-slate-900 dark:text-slate-100">{t.toolName}</div>
                        <div className="text-[11px] font-mono text-slate-500">{t.invocationId}</div>
                      </td>
                      <td className="py-2 px-2 uppercase text-[11px]">{t.status}</td>
                      <td className="py-2 px-2 text-right tabular-nums">{t.itemsProcessed}</td>
                      <td className="py-2 px-2 text-right tabular-nums">{t.findingsProduced}</td>
                      <td className="py-2 pl-2 text-right tabular-nums">{formatDuration(t.durationMs)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Live Findings & Cryptographic Evidence Preview */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Live Findings &amp; Evidence Integrity Preview
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Captured findings with SHA-256 digests, verification states, and reproduction excerpts (full triage in Findings Workbench)
            </p>
          </div>
          <button
            type="button"
            onClick={() => onInspectFindings(liveRun.id)}
            className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
          >
            Open Findings Workbench ({liveRun.findings.length})
          </button>
        </div>

        {liveRun.findings.length === 0 ? (
          <div className="py-5 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded">
            No findings captured for this run yet.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-72 overflow-y-auto custom-scroll">
            {liveRun.findings.slice(0, 8).map((f) => (
              <div key={f.id} className="py-3 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span className={`uppercase font-mono ${SEVERITY_COLORS[f.severity]}`}>{f.severity}</span>
                    <span className="font-semibold text-slate-900 dark:text-white truncate">{f.title}</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500 whitespace-nowrap">
                    {f.verificationStatus} &middot; SHA-256: {f.evidence.sha256.slice(0, 12)}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  {f.evidence.location}
                  {f.evidence.parameter ? ` · param: ${f.evidence.parameter}` : ""}
                  {f.cweId ? ` · ${f.cweId}` : ""}
                </div>
                <pre className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] px-2.5 py-1.5 text-[11px] font-mono text-slate-700 dark:text-slate-300 overflow-x-auto whitespace-pre-wrap line-clamp-2">
                  {f.evidence.reproducibleRequest || f.evidence.excerpt}
                </pre>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Live Telemetry Event Log with Category Filter */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-slate-500" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Authoritative Execution Event Log
            </h3>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] p-0.5 text-[11px]">
              {(
                [
                  ["all", "All"],
                  ["tools", "Tools"],
                  ["gap", "GAP-1/2"],
                  ["errors", "Warnings/Errors"],
                ] as const
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={eventFilter === mode}
                  onClick={() => setEventFilter(mode)}
                  className={`rounded px-2 py-0.5 transition-colors ${
                    eventFilter === mode
                      ? "bg-blue-600 text-white"
                      : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500">
              {filteredEvents.length}/{tel.events.length} event(s) &middot; {tel.aiUsage.providerLabel}
            </span>
          </div>
        </div>

        <div className="max-h-60 overflow-y-auto custom-scroll rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3 font-mono text-[11px] space-y-1">
          {filteredEvents.length === 0 ? (
            <div className="text-slate-500">No telemetry events match the selected filter.</div>
          ) : (
            filteredEvents.map((ev, idx) => (
              <div key={`${ev.seq}-${idx}`} className="flex gap-2.5 text-slate-700 dark:text-slate-300">
                <span className="text-slate-400 tabular-nums shrink-0">
                  {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : "—"}
                </span>
                <span className="text-blue-600 dark:text-blue-400 shrink-0 uppercase">[{ev.type}]</span>
                <span className="break-words">{ev.message}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
