import { useMemo, useState } from "react";
import {
  CheckCircle2,
  FileWarning,
  Fingerprint,
  Search,
  Send,
  ShieldCheck,
} from "lucide-react";
import type {
  AssessmentRun,
  RemediationStatus,
  Severity,
  UnifiedFinding,
  VerificationStatus,
} from "../types/platform";
import { api, domainLabel } from "../lib/api";

interface FindingsWorkbenchViewProps {
  runs: AssessmentRun[];
  selectedRunId: string | "all";
  onSelectRunId: (id: string | "all") => void;
  onFindingUpdated: () => void;
  onDisclosureCreated: () => void;
}

const SEVERITY_TEXT_STYLES: Record<Severity, string> = {
  critical: "text-red-600 dark:text-red-400 font-semibold",
  high: "text-orange-600 dark:text-orange-400 font-semibold",
  medium: "text-amber-600 dark:text-amber-400 font-semibold",
  low: "text-blue-600 dark:text-blue-400 font-medium",
  info: "text-slate-500 dark:text-slate-400 font-medium",
};

export function FindingsWorkbenchView({
  runs,
  selectedRunId,
  onSelectRunId,
  onFindingUpdated,
  onDisclosureCreated,
}: FindingsWorkbenchViewProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [runOriginFilter, setRunOriginFilter] = useState<"all" | "real" | "lab">("all");
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [verificationFilter, setVerificationFilter] = useState<VerificationStatus | "all">("all");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [reviewerName, setReviewerName] = useState("Security Lead");
  const [digestCheckResult, setDigestCheckResult] = useState<{
    findingId: string;
    valid: boolean;
    sha256: string;
    originalHashPreserved?: boolean;
    originalEvidenceHash?: string;
    originalEvidenceHashType?: string;
  } | null>(null);
  const [statusFeedback, setStatusFeedback] = useState<string | null>(null);
  const [isMutating, setIsMutating] = useState(false);

  const runMap = useMemo(() => new Map(runs.map((r) => [r.id, r])), [runs]);

  const scopedFindings = useMemo(() => {
    let sourceRuns =
      selectedRunId === "all" ? runs : runs.filter((r) => r.id === selectedRunId);
    if (runOriginFilter === "real") sourceRuns = sourceRuns.filter((r) => !r.isLabFixture);
    if (runOriginFilter === "lab") sourceRuns = sourceRuns.filter((r) => r.isLabFixture);

    const list: UnifiedFinding[] = sourceRuns.flatMap((r) => r.findings);

    return list.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (verificationFilter !== "all" && f.verificationStatus !== verificationFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const hay = `${f.id} ${f.title} ${f.affectedComponent} ${f.cweId || ""} ${f.domain}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [runs, selectedRunId, runOriginFilter, severityFilter, verificationFilter, searchQuery]);

  const activeFinding =
    scopedFindings.find((f) => f.id === selectedFindingId) || scopedFindings[0] || null;
  const activeRun = activeFinding ? runMap.get(activeFinding.runId) : undefined;

  async function handleUpdateFinding(
    finding: UnifiedFinding,
    patch: {
      verificationStatus?: VerificationStatus;
      remediationStatus?: RemediationStatus;
      humanReviewedBy?: string;
    }
  ) {
    setIsMutating(true);
    setStatusFeedback(null);
    try {
      await api.updateFinding(finding.runId, finding.id, patch);
      setStatusFeedback(`Updated ${finding.id} successfully.`);
      onFindingUpdated();
    } catch (err) {
      setStatusFeedback(err instanceof Error ? err.message : "Failed to update finding.");
    } finally {
      setIsMutating(false);
    }
  }

  async function handleVerifyDigest(finding: UnifiedFinding) {
    try {
      const res = await api.verifyEvidence(finding.runId, finding.id);
      setDigestCheckResult({
        findingId: res.findingId,
        valid: res.valid,
        sha256: res.sha256,
        originalHashPreserved: res.originalHashPreserved,
        originalEvidenceHash: res.originalEvidenceHash,
        originalEvidenceHashType: res.originalEvidenceHashType,
      });
    } catch {
      setDigestCheckResult(null);
    }
  }

  async function handlePrepareDisclosure(finding: UnifiedFinding) {
    setIsMutating(true);
    setStatusFeedback(null);
    try {
      await api.createDisclosure({ runId: finding.runId, findingId: finding.id });
      setStatusFeedback(
        `Created responsible disclosure draft for ${finding.id} (Human Review Required).`
      );
      onDisclosureCreated();
    } catch (err) {
      setStatusFeedback(err instanceof Error ? err.message : "Failed to create disclosure draft.");
    } finally {
      setIsMutating(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Unified Findings &amp; Evidence Workbench
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Triage findings across all domains with SHA-256 evidence verification, GAP-1 prioritization, and remediation lifecycle tracking.
          </p>
        </div>
        <div className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
          Showing {scopedFindings.length} finding(s)
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            aria-label="Search findings"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by ID, title, CWE, or affected component..."
            className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] pl-9 pr-3 py-1.5 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by run origin"
          value={runOriginFilter}
          onChange={(e) => setRunOriginFilter(e.target.value as "all" | "real" | "lab")}
          className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
        >
          <option value="all">Real + Lab Runs</option>
          <option value="real">Real Assessments Only</option>
          <option value="lab">Lab Fixtures Only</option>
        </select>

        <select
          aria-label="Filter by assessment run"
          value={selectedRunId}
          onChange={(e) => onSelectRunId(e.target.value)}
          className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
        >
          <option value="all">All Assessment Runs ({runs.length})</option>
          {runs.map((r) => (
            <option key={r.id} value={r.id}>
              {r.isLabFixture ? "[LAB] " : ""}{r.projectName} ({r.findings.length})
            </option>
          ))}
        </select>

        <div className="flex items-center gap-1 rounded-md bg-slate-100 dark:bg-[#0B0E14] p-1">
          {(["all", "critical", "high", "medium", "low"] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`rounded px-2.5 py-1 text-xs font-medium capitalize transition-colors whitespace-nowrap ${
                severityFilter === sev
                  ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm"
                  : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        <select
          aria-label="Filter by verification status"
          value={verificationFilter}
          onChange={(e) => setVerificationFilter(e.target.value as VerificationStatus | "all")}
          className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
        >
          <option value="all">All Verification States</option>
          <option value="confirmed">Confirmed</option>
          <option value="potential">Potential</option>
          <option value="unverified">Unverified</option>
          <option value="informational">Informational</option>
          <option value="false_positive">False Positive</option>
        </select>
      </div>

      {/* Main Split: High-Density Table + Right Inspector */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        <div className="xl:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] overflow-hidden">
          {scopedFindings.length === 0 ? (
            <div className="p-10 text-center">
              <FileWarning className="mx-auto h-6 w-6 text-slate-400" aria-hidden="true" />
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                No findings match the current filter criteria.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4 whitespace-nowrap">Severity</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Finding</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">Verification</th>
                    <th className="py-2.5 px-3 text-right whitespace-nowrap">GAP-1</th>
                    <th className="py-2.5 px-4 text-right whitespace-nowrap">Remediation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {scopedFindings.map((f) => {
                    const isSelected = activeFinding?.id === f.id;
                    const parentRun = runMap.get(f.runId);
                    return (
                      <tr
                        key={f.id}
                        className={`transition-colors ${
                          isSelected
                            ? "bg-blue-50/80 dark:bg-blue-950/30"
                            : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                        }`}
                      >
                        <td className="py-2.5 px-4 font-mono text-xs uppercase whitespace-nowrap">
                          <span className={SEVERITY_TEXT_STYLES[f.severity]}>{f.severity}</span>
                        </td>
                        <td className="py-2.5 px-3">
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedFindingId(f.id);
                              setDigestCheckResult(null);
                              setStatusFeedback(null);
                            }}
                            className="text-left focus-visible:outline-none focus-visible:underline"
                          >
                            <div className="font-medium text-slate-900 dark:text-slate-100 line-clamp-1">
                              {f.title}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                              {f.id} &middot; {domainLabel(f.domain)} &middot; {f.cweId || "Unclassified"}
                              {parentRun?.isLabFixture ? " · LAB FIXTURE" : ""}
                            </div>
                          </button>
                        </td>
                        <td className="py-2.5 px-3 text-xs text-slate-700 dark:text-slate-300 font-mono whitespace-nowrap">
                          {f.verificationStatus}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                          {f.gap1Score !== undefined ? f.gap1Score.toFixed(2) : "—"}
                        </td>
                        <td className="py-2.5 px-4 text-right text-xs font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {f.remediationStatus}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Detail Inspector */}
        <div className="xl:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5">
          {!activeFinding ? (
            <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
              Select a finding from the table to inspect supporting evidence and remediation controls.
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-500 dark:text-slate-400">
                  <span className={`uppercase ${SEVERITY_TEXT_STYLES[activeFinding.severity]}`}>
                    {activeFinding.severity} (
                    {activeFinding.cvssScore !== null && activeFinding.cvssScore !== undefined
                      ? `CVSS ${activeFinding.cvssScore}`
                      : "CVSS Unmeasured"}
                    )
                  </span>
                  <span aria-hidden="true">&middot;</span>
                  <span>{activeFinding.id}</span>
                  <span aria-hidden="true">&middot;</span>
                  <span>{activeFinding.cweId || "No CWE"}</span>
                  {activeRun?.isLabFixture && (
                    <>
                      <span aria-hidden="true">&middot;</span>
                      <span className="text-amber-600 dark:text-amber-400 font-semibold">LAB FIXTURE</span>
                    </>
                  )}
                </div>
                <h2 className="mt-1.5 text-base font-semibold text-slate-900 dark:text-white">
                  {activeFinding.title}
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  {activeFinding.description}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-3 border-y border-slate-100 dark:border-slate-800 py-3 text-xs">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Affected Component</div>
                  <div className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 break-all">
                    {activeFinding.affectedComponent}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">GAP-1 Priority</div>
                  <div className="mt-0.5 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {activeFinding.gap1Score?.toFixed(4) ?? "—"} ({activeFinding.gap1Algorithm})
                  </div>
                </div>
              </div>

              {(activeFinding.correlationSummary || (activeFinding.correlatedFindingIds && activeFinding.correlatedFindingIds.length > 0)) && (
                <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50/70 dark:bg-blue-950/25 p-3 space-y-2">
                  <div className="text-xs font-semibold text-blue-900 dark:text-blue-200">
                    Cross-Domain Vulnerability Correlation ({activeFinding.correlatedFindingIds?.length ?? 0} linked)
                  </div>
                  {activeFinding.correlationSummary && (
                    <p className="text-xs leading-relaxed text-blue-800 dark:text-blue-300">
                      {activeFinding.correlationSummary}
                    </p>
                  )}
                  {activeFinding.correlatedFindingIds && activeFinding.correlatedFindingIds.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {activeFinding.correlatedFindingIds.map((linkedId) => (
                        <button
                          key={linkedId}
                          type="button"
                          onClick={() => {
                            setSelectedFindingId(linkedId);
                            setDigestCheckResult(null);
                            setStatusFeedback(null);
                          }}
                          className="rounded border border-blue-300 dark:border-blue-800 bg-white dark:bg-[#0B0E14] px-2 py-0.5 font-mono text-[11px] text-blue-700 dark:text-blue-300 hover:bg-blue-100 dark:hover:bg-blue-900/40"
                        >
                          {linkedId}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Evidence & SHA-256 Integrity */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    Supporting Evidence ({activeFinding.evidence.location})
                  </span>
                  <button
                    type="button"
                    onClick={() => handleVerifyDigest(activeFinding)}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    <Fingerprint className="h-3.5 w-3.5" aria-hidden="true" />
                    Verify SHA-256
                  </button>
                </div>
                {activeFinding.evidence.parameter && (
                  <div className="text-[11px] font-mono text-slate-600 dark:text-slate-300">
                    Parameter: <span className="text-slate-900 dark:text-white">{activeFinding.evidence.parameter}</span>
                  </div>
                )}
                {activeFinding.evidence.demonstratedImpact && (
                  <div className="text-xs text-slate-700 dark:text-slate-300">
                    <span className="font-semibold">Demonstrated Impact:</span> {activeFinding.evidence.demonstratedImpact}
                  </div>
                )}
                <pre className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3 text-xs font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
                  {activeFinding.evidence.excerpt}
                </pre>
                {activeFinding.evidence.reproducibleRequest && (
                  <div className="space-y-1">
                    <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                      Reproducible Request / Proof
                    </div>
                    <pre className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3 text-[11px] font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
                      {activeFinding.evidence.reproducibleRequest}
                    </pre>
                  </div>
                )}
                <div className="space-y-1 text-[11px] font-mono text-slate-500 dark:text-slate-400 break-all">
                  <div>Local Envelope SHA-256: {activeFinding.evidence.sha256}</div>
                  {activeFinding.evidence.originalEvidenceHash && (
                    <div className="text-slate-700 dark:text-slate-300">
                      Original Engine Hash ({activeFinding.evidence.originalEvidenceHashType || "unverified"}):{" "}
                      {activeFinding.evidence.originalEvidenceHash}
                    </div>
                  )}
                </div>
                {digestCheckResult && digestCheckResult.findingId === activeFinding.id && (
                  <div
                    className={`flex items-center gap-1.5 text-xs font-medium ${
                      digestCheckResult.valid
                        ? "text-emerald-600 dark:text-emerald-400"
                        : "text-red-600 dark:text-red-400"
                    }`}
                  >
                    <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>
                      {digestCheckResult.valid
                        ? digestCheckResult.originalHashPreserved
                          ? `Local envelope SHA-256 verified intact; original engine hash preserved (${digestCheckResult.originalEvidenceHashType || "unverified"}).`
                          : "Local envelope SHA-256 verified intact."
                        : "Evidence digest mismatch detected."}
                    </span>
                  </div>
                )}
              </div>

              {/* Remediation Guidance */}
              <div className="space-y-1">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Recommended Remediation
                </div>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {activeFinding.remediation}
                </p>
                {activeFinding.notes && (
                  <p className="mt-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-2.5 text-xs text-slate-600 dark:text-slate-300">
                    {activeFinding.notes}
                  </p>
                )}
              </div>

              {/* Triage & Remediation Mutation Controls */}
              <div className="space-y-3 border-t border-slate-100 dark:border-slate-800 pt-4">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="inspector-verification"
                      className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1"
                    >
                      Verification Status
                    </label>
                    <select
                      id="inspector-verification"
                      disabled={isMutating}
                      value={activeFinding.verificationStatus}
                      onChange={(e) =>
                        handleUpdateFinding(activeFinding, {
                          verificationStatus: e.target.value as VerificationStatus,
                        })
                      }
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                    >
                      <option value="confirmed">Confirmed</option>
                      <option value="potential">Potential</option>
                      <option value="unverified">Unverified</option>
                      <option value="informational">Informational</option>
                      <option value="inconclusive">Inconclusive</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="inspector-remediation"
                      className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1"
                    >
                      Remediation Status
                    </label>
                    <select
                      id="inspector-remediation"
                      disabled={isMutating}
                      value={activeFinding.remediationStatus}
                      onChange={(e) =>
                        handleUpdateFinding(activeFinding, {
                          remediationStatus: e.target.value as RemediationStatus,
                        })
                      }
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                    >
                      <option value="open">Open</option>
                      <option value="in_progress">In Progress</option>
                      <option value="fixed">Fixed</option>
                      <option value="verified">Verified Fixed</option>
                      <option value="accepted_risk">Accepted Risk</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <input
                    aria-label="Human reviewer name"
                    type="text"
                    value={reviewerName}
                    onChange={(e) => setReviewerName(e.target.value)}
                    className="w-36 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                  />
                  <button
                    type="button"
                    disabled={isMutating}
                    onClick={() =>
                      handleUpdateFinding(activeFinding, {
                        humanReviewedBy: reviewerName || "Authorized Operator",
                      })
                    }
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 whitespace-nowrap"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
                    Sign Off Human Review
                  </button>

                  <button
                    type="button"
                    disabled={isMutating}
                    onClick={() => handlePrepareDisclosure(activeFinding)}
                    className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
                  >
                    <Send className="h-3.5 w-3.5" aria-hidden="true" />
                    Draft Disclosure
                  </button>
                </div>

                {activeFinding.humanReviewedBy && (
                  <div className="text-xs text-emerald-600 dark:text-emerald-400">
                    Human reviewed by {activeFinding.humanReviewedBy}
                  </div>
                )}

                {statusFeedback && (
                  <div className="text-xs text-blue-600 dark:text-blue-400" role="status">
                    {statusFeedback}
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
