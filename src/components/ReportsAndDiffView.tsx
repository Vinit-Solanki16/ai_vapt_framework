import { useEffect, useState } from "react";
import { Download, FileText, GitCompare, Package } from "lucide-react";
import type { AssessmentRun, RunComparisonResult } from "../types/platform";
import { api, domainLabel } from "../lib/api";

interface ReportsAndDiffViewProps {
  runs: AssessmentRun[];
}

export function ReportsAndDiffView({ runs }: ReportsAndDiffViewProps) {
  const [selectedRunId, setSelectedRunId] = useState<string>(runs[0]?.id || "");
  const [previewFormat, setPreviewFormat] = useState<"markdown" | "sarif" | "sbom" | "csv">("markdown");
  const [previewText, setPreviewText] = useState<string>("");
  const [loadingPreview, setLoadingPreview] = useState<boolean>(false);

  const [baselineId, setBaselineId] = useState<string>(runs[1]?.id || runs[0]?.id || "");
  const [targetId, setTargetId] = useState<string>(runs[0]?.id || "");
  const [comparison, setComparison] = useState<RunComparisonResult | null>(null);
  const [comparing, setComparing] = useState<boolean>(false);

  useEffect(() => {
    if (!selectedRunId && runs[0]) {
      setSelectedRunId(runs[0].id);
    }
  }, [runs, selectedRunId]);

  useEffect(() => {
    if (!selectedRunId) return;
    setLoadingPreview(true);
    api
      .fetchExportText(selectedRunId, previewFormat)
      .then((txt) => setPreviewText(txt))
      .catch((err) => setPreviewText(`Could not load report preview: ${err instanceof Error ? err.message : "error"}`))
      .finally(() => setLoadingPreview(false));
  }, [selectedRunId, previewFormat]);

  const activeRun = runs.find((r) => r.id === selectedRunId) || runs[0];

  async function handleCompare() {
    if (!baselineId || !targetId) return;
    setComparing(true);
    try {
      const res = await api.compareRuns(baselineId, targetId);
      setComparison(res);
    } finally {
      setComparing(false);
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Reports, CycloneDX SBOM &amp; Run Comparison
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Generate executive, technical, and machine-readable exports reflecting actual verified results and scope limitations, or diff historical runs.
        </p>
      </div>

      {/* Export & Report Preview */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="flex-1 max-w-md">
            <label
              htmlFor="report-run-select"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Assessment Run
            </label>
            <select
              id="report-run-select"
              value={selectedRunId}
              onChange={(e) => setSelectedRunId(e.target.value)}
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.projectName} ({domainLabel(r.domain)} · {r.findings.length} findings)
                </option>
              ))}
            </select>
          </div>

          {activeRun && (
            <div className="flex flex-wrap items-center gap-2">
              {[
                { id: "html", label: "HTML Report" },
                { id: "markdown", label: "Markdown" },
                { id: "sarif", label: "SARIF 2.1.0" },
                { id: "sbom", label: "CycloneDX SBOM" },
                { id: "csv", label: "CSV Matrix" },
                { id: "json", label: "Raw JSON" },
              ].map((fmt) => (
                <a
                  key={fmt.id}
                  href={`/api/v2/runs/${activeRun.id}/export/${fmt.id}`}
                  download
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  {fmt.label}
                </a>
              ))}
            </div>
          )}
        </div>

        {/* Preview Format Switcher */}
        <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-3">
          <div className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
            <FileText className="h-4 w-4 text-slate-400" aria-hidden="true" />
            Live Export Preview
          </div>
          <div className="flex items-center gap-1 rounded-md bg-slate-100 dark:bg-[#0B0E14] p-1">
            {(
              [
                { id: "markdown", label: "Markdown" },
                { id: "sarif", label: "SARIF 2.1.0" },
                { id: "sbom", label: "CycloneDX SBOM" },
                { id: "csv", label: "CSV" },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setPreviewFormat(tab.id)}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  previewFormat === tab.id
                    ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <pre className="max-h-96 overflow-auto custom-scroll rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-4 text-xs font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
          {loadingPreview ? "Generating report export..." : previewText || "Select a run to preview exports."}
        </pre>

        {/* Extracted SBOM Component Inventory */}
        {activeRun && activeRun.sbomComponents.length > 0 && (
          <div className="pt-2 space-y-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <Package className="h-4 w-4 text-blue-500" aria-hidden="true" />
              Software Bill of Materials ({activeRun.sbomComponents.length} Components)
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3">Package</th>
                    <th className="py-2 px-3">Version</th>
                    <th className="py-2 px-3">Ecosystem</th>
                    <th className="py-2 px-3">PURL</th>
                    <th className="py-2 pl-3 text-right">Known Advisories</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70 font-mono">
                  {activeRun.sbomComponents.map((c) => (
                    <tr key={`${c.purl}-${c.sourceFile}`}>
                      <td className="py-2 pr-3 text-slate-900 dark:text-slate-100 font-medium">{c.name}</td>
                      <td className="py-2 px-3 tabular-nums text-slate-600 dark:text-slate-400">{c.version}</td>
                      <td className="py-2 px-3 text-slate-600 dark:text-slate-400">{c.ecosystem}</td>
                      <td className="py-2 px-3 text-slate-500 truncate max-w-xs">{c.purl}</td>
                      <td className="py-2 pl-3 text-right">
                        {c.knownAdvisories.length > 0 ? (
                          <span className="text-red-600 dark:text-red-400 font-semibold">
                            {c.knownAdvisories.map((a) => a.id).join(", ")}
                          </span>
                        ) : (
                          <span className="text-emerald-600 dark:text-emerald-400">None matched</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Historical Run Comparison */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-4">
        <div className="flex items-center gap-2">
          <GitCompare className="h-4 w-4 text-blue-500" aria-hidden="true" />
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Historical Run Comparison &amp; Regression Diff
          </h2>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3 items-end">
          <div>
            <label htmlFor="diff-baseline" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Baseline Run
            </label>
            <select
              id="diff-baseline"
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.projectName} ({r.id})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="diff-target" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Target / Comparison Run
            </label>
            <select
              id="diff-target"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.projectName} ({r.id})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            disabled={comparing || runs.length === 0}
            onClick={handleCompare}
            className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            {comparing ? "Comparing..." : "Compare Runs by Fingerprint"}
          </button>
        </div>

        {comparison && (
          <div className="space-y-4 pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 font-mono tabular-nums text-sm">
              <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3">
                <div className="text-xs text-slate-500">New Findings</div>
                <div className="mt-1 text-xl font-bold text-red-600 dark:text-red-400">
                  +{comparison.deltaSummary.newCount}
                </div>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3">
                <div className="text-xs text-slate-500">Resolved</div>
                <div className="mt-1 text-xl font-bold text-emerald-600 dark:text-emerald-400">
                  -{comparison.deltaSummary.resolvedCount}
                </div>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3">
                <div className="text-xs text-slate-500">Persisting</div>
                <div className="mt-1 text-xl font-bold text-slate-800 dark:text-slate-200">
                  {comparison.deltaSummary.persistingCount}
                </div>
              </div>
              <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3">
                <div className="text-xs text-slate-500">Net Delta</div>
                <div className="mt-1 text-xl font-bold text-slate-900 dark:text-white">
                  {comparison.deltaSummary.netChange > 0
                    ? `+${comparison.deltaSummary.netChange}`
                    : comparison.deltaSummary.netChange}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
