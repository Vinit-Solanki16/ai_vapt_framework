import { useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  BarChart3,
  Clock,
  Layers,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type {
  AssessmentDomain,
  AssessmentRun,
  EngagementRecord,
  ReadinessResponse,
} from "../types/platform";
import type { NavTab } from "../App";
import { DOMAIN_CATALOG, domainLabel } from "../lib/api";

interface OverviewViewProps {
  runs: AssessmentRun[];
  engagements: EngagementRecord[];
  readiness: ReadinessResponse | null;
  onStartDomain: (domain: AssessmentDomain) => void;
  onInspectRun: (runId: string) => void;
  onOpenLiveRun: (runId: string) => void;
  onNavigate: (tab: NavTab) => void;
}

const SEVERITY_BAR_COLORS: Record<string, string> = {
  Critical: "#DC2626",
  High: "#EA580C",
  Medium: "#D97706",
  Low: "#2563EB",
  Info: "#64748B",
};

export function OverviewView({
  runs,
  engagements,
  readiness,
  onStartDomain,
  onInspectRun,
  onOpenLiveRun,
  onNavigate,
}: OverviewViewProps) {
  const [scopeMode, setScopeMode] = useState<"all" | "real" | "lab">("all");

  const realRunsCount = useMemo(() => runs.filter((r) => !r.isLabFixture).length, [runs]);
  const labRunsCount = useMemo(() => runs.filter((r) => r.isLabFixture).length, [runs]);

  const scopedRuns = useMemo(() => {
    if (scopeMode === "real") return runs.filter((r) => !r.isLabFixture);
    if (scopeMode === "lab") return runs.filter((r) => r.isLabFixture);
    return runs;
  }, [runs, scopeMode]);

  const allFindings = scopedRuns.flatMap((r) => r.findings);
  const openCriticalHigh = allFindings.filter(
    (f) =>
      (f.severity === "critical" || f.severity === "high") &&
      f.verificationStatus !== "false_positive" &&
      f.remediationStatus !== "fixed" &&
      f.remediationStatus !== "verified"
  ).length;
  const confirmedCount = allFindings.filter((f) => f.verificationStatus === "confirmed").length;
  const approvedEngagements = engagements.filter((e) => e.status === "approved").length;
  const totalSbom = scopedRuns.reduce((acc, r) => acc + r.sbomComponents.length, 0);

  const severityData = [
    {
      name: "Critical",
      count: scopedRuns.reduce((acc, r) => acc + (r.summaryCounts.critical || 0), 0),
    },
    {
      name: "High",
      count: scopedRuns.reduce((acc, r) => acc + (r.summaryCounts.high || 0), 0),
    },
    {
      name: "Medium",
      count: scopedRuns.reduce((acc, r) => acc + (r.summaryCounts.medium || 0), 0),
    },
    {
      name: "Low",
      count: scopedRuns.reduce((acc, r) => acc + (r.summaryCounts.low || 0), 0),
    },
    {
      name: "Info",
      count: scopedRuns.reduce((acc, r) => acc + (r.summaryCounts.info || 0), 0),
    },
  ];

  const verifiedCaps =
    readiness?.capabilityMatrix.filter((c) => c.status === "implemented_verified").length ?? 0;
  const totalCaps = readiness?.capabilityMatrix.length ?? 0;
  const activeRun = runs.find((r) => r.status === "running" || r.status === "queued");

  return (
    <div className="space-y-8">
      {/* Section Header + Real vs Lab Filter */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Security Posture Overview
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Unified view across authorized assessments, verified evidence, software supply-chain inventory, and live GAP-1/GAP-2 telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 rounded-md bg-slate-100 dark:bg-[#111622] border border-slate-200 dark:border-slate-800 p-1 text-xs">
            {(
              [
                ["all", `All (${runs.length})`],
                ["real", `Assessments (${realRunsCount})`],
                ["lab", `Lab Fixtures (${labRunsCount})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setScopeMode(key)}
                className={`rounded px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                  scopeMode === key
                    ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums whitespace-nowrap">
            {verifiedCaps}/{totalCaps} verified
          </div>
        </div>
      </div>

      {/* Active Execution Callout OR Honest Dynamic Runtime Summary */}
      {activeRun ? (
        <div className="rounded-lg border border-blue-500/50 bg-blue-50/70 dark:bg-blue-950/20 px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 text-xs">
            <span className="h-2 w-2 rounded-full bg-blue-500 animate-pulse shrink-0" aria-hidden="true" />
            <div>
              <span className="font-semibold text-slate-900 dark:text-white">
                Active Assessment: {activeRun.projectName}
              </span>
              <span className="ml-2 font-mono text-slate-600 dark:text-slate-300">
                {activeRun.telemetry.currentStage} ({activeRun.telemetry.progressPercent}%)
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onOpenLiveRun(activeRun.id)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
          >
            <Activity className="h-3.5 w-3.5" aria-hidden="true" />
            Monitor in Live Operations
          </button>
        </div>
      ) : readiness ? (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-slate-600 dark:text-slate-400">
            <span className="font-semibold text-slate-900 dark:text-slate-200">
              Runtime: {readiness.subsystems.environmentKind}
            </span>
            <span aria-hidden="true">&middot;</span>
            <span>
              Dynamic Web VAPT:{" "}
              <strong
                className={
                  readiness.subsystems.autonomousWebVaptReady
                    ? "text-emerald-600 dark:text-emerald-400"
                    : readiness.subsystems.lightweightWebVaptReady
                      ? "text-blue-600 dark:text-blue-400"
                      : "text-amber-600 dark:text-amber-400"
                }
              >
                {readiness.subsystems.autonomousWebVaptReady
                  ? "Ready (Local Strix Gateway + Docker Sandbox)"
                  : readiness.subsystems.lightweightWebVaptReady
                    ? "Lightweight Active Ready (Local Gateway Online · Docker Offline)"
                    : "Static Review Only (Local Strix Gateway Offline)"}
              </strong>
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("ai")}
            className="font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
          >
            Inspect Runtime Diagnostics
          </button>
        </div>
      ) : null}

      {/* 4-Column Flat KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Open Critical &amp; High</span>
            <ShieldAlert className="h-4 w-4 text-red-600 dark:text-red-500" aria-hidden="true" />
          </div>
          <div className="mt-3 text-3xl font-bold tracking-tight text-slate-900 dark:text-white font-mono tabular-nums">
            {openCriticalHigh}
          </div>
          <button
            type="button"
            onClick={() => onNavigate("findings")}
            className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
          >
            Review in Findings Workbench
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Evidence-Verified Findings</span>
            <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-500" aria-hidden="true" />
          </div>
          <div className="mt-3 text-3xl font-bold tracking-tight text-slate-900 dark:text-white font-mono tabular-nums">
            {confirmedCount}
          </div>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Backed by SHA-256 tamper-evident digests
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Approved Engagements</span>
            <Layers className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
          </div>
          <div className="mt-3 text-3xl font-bold tracking-tight text-slate-900 dark:text-white font-mono tabular-nums">
            {approvedEngagements}
          </div>
          <button
            type="button"
            onClick={() => onNavigate("engagements")}
            className="mt-3 inline-flex items-center gap-1 text-left text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
          >
            Manage Scope &amp; Policies
            <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          </button>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>SBOM Components Tracked</span>
            <BarChart3 className="h-4 w-4 text-slate-500 dark:text-slate-400" aria-hidden="true" />
          </div>
          <div className="mt-3 text-3xl font-bold tracking-tight text-slate-900 dark:text-white font-mono tabular-nums">
            {totalSbom}
          </div>
          <button
            type="button"
            onClick={() => onNavigate("reports")}
            className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
          >
            Export CycloneDX 1.5 / SARIF
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Main Split: Severity Chart + Recent Runs Table */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
        <div className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 flex flex-col">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Findings by Severity
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Aggregated from {scopeMode === "real" ? "genuine assessments only" : scopeMode === "lab" ? "controlled lab fixtures only" : "all recorded runs"}
            </p>
          </div>
          <div className="h-56 w-full flex-1">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.16)" vertical={false} />
                <XAxis
                  dataKey="name"
                  tick={{ fill: "#94a3b8", fontSize: 12 }}
                  axisLine={{ stroke: "rgba(148,163,184,0.2)" }}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: "#94a3b8", fontSize: 12 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: "rgba(59,130,246,0.08)" }}
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#334155",
                    borderRadius: "6px",
                    fontSize: "12px",
                    color: "#f8fafc",
                  }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={42} isAnimationActive={false}>
                  {severityData.map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_BAR_COLORS[entry.name] || "#3B82F6"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 flex flex-col">
          <div className="mb-4 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Recent Assessment Runs
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Open Live Ops for GAP-1/GAP-2 telemetry or Findings for SHA-256 evidence review
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("reports")}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              Compare Runs
            </button>
          </div>

          {scopedRuns.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center py-10 text-center">
              <Clock className="h-6 w-6 text-slate-400" aria-hidden="true" />
              <p className="mt-2 text-sm font-medium text-slate-700 dark:text-slate-200">
                {scopeMode === "real"
                  ? "No genuine assessments recorded yet."
                  : scopeMode === "lab"
                    ? "No controlled lab fixture runs recorded yet."
                    : "Clean Workspace — No assessments executed yet."}
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-sm">
                Demo runs are never auto-seeded into your assessment history. Upload an artifact or run an explicit lab fixture in Assessments.
              </p>
              <button
                type="button"
                onClick={() => onStartDomain("source_code")}
                className="mt-4 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
              >
                Launch First Assessment
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[540px] table-fixed text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 pr-2 w-[31%]">Project</th>
                    <th className="py-2.5 px-2 w-[19%]">Domain</th>
                    <th className="py-2.5 px-2 w-[14%]">Status</th>
                    <th className="py-2.5 px-2 w-[13%] text-right">Findings</th>
                    <th className="py-2.5 pl-2 w-[23%] text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {scopedRuns.slice(0, 6).map((run) => (
                    <tr
                      key={run.id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-2.5 pr-2">
                        <div
                          className="font-medium text-slate-900 dark:text-slate-100 truncate"
                          title={run.projectName}
                        >
                          {run.projectName}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono truncate">
                          {run.isLabFixture ? "LAB" : "REAL"} &middot; {run.filesAnalyzed}f &middot; {run.id}
                        </div>
                      </td>
                      <td
                        className="py-2.5 px-2 text-xs text-slate-600 dark:text-slate-300 truncate"
                        title={domainLabel(run.domain)}
                      >
                        {domainLabel(run.domain)}
                      </td>
                      <td className="py-2.5 px-2 text-xs font-mono whitespace-nowrap">
                        <span
                          className={
                            run.status === "completed"
                              ? "text-emerald-600 dark:text-emerald-400"
                              : run.status === "running"
                                ? "text-blue-600 dark:text-blue-400"
                                : run.status === "blocked" || run.status === "cancelled"
                                  ? "text-amber-600 dark:text-amber-400"
                                  : "text-red-600 dark:text-red-400"
                          }
                        >
                          {run.status}
                        </span>
                      </td>
                      <td className="py-2.5 px-2 text-right font-mono tabular-nums text-xs whitespace-nowrap">
                        <span className="font-semibold text-slate-900 dark:text-white">
                          {run.findings.length}
                        </span>
                        {run.summaryCounts.critical > 0 && (
                          <span className="ml-1 text-red-600 dark:text-red-400">
                            ({run.summaryCounts.critical}C)
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pl-2 text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => onOpenLiveRun(run.id)}
                            className="text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400 hover:underline"
                          >
                            Live Ops
                          </button>
                          <button
                            type="button"
                            onClick={() => onInspectRun(run.id)}
                            className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                          >
                            Findings
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* 10-Domain Unified Assessment Matrix */}
      <div>
        <div className="mb-4 flex items-end justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
              Assessment Domains
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Select an assessment category to upload artifacts, load a controlled laboratory fixture, or configure scope.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {DOMAIN_CATALOG.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onStartDomain(item.id)}
              className="group text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 transition-colors hover:border-blue-500/60 dark:hover:border-blue-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
            >
              <div className="flex items-start justify-between gap-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white group-hover:text-blue-600 dark:group-hover:text-blue-400 transition-colors">
                  {item.title}
                </h3>
                <ArrowRight
                  className="h-4 w-4 shrink-0 text-slate-400 group-hover:text-blue-500 transition-transform group-hover:translate-x-0.5"
                  aria-hidden="true"
                />
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {item.description}
              </p>
              <div className="mt-3 pt-3 border-t border-slate-100 dark:border-slate-800/70 text-[11px] text-slate-500 dark:text-slate-400 font-mono truncate">
                {item.executionMode}
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
