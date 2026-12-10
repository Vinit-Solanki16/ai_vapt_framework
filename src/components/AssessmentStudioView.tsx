import { useEffect, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  FileCode2,
  FlaskConical,
  Play,
  ShieldCheck,
  Upload,
} from "lucide-react";
import type {
  AssessmentDomain,
  AssessmentRun,
  EngagementRecord,
  ReadinessResponse,
} from "../types/platform";
import { api, DOMAIN_CATALOG, domainLabel } from "../lib/api";

interface AssessmentStudioViewProps {
  initialDomain: AssessmentDomain;
  initialEngagementId?: string;
  engagements: EngagementRecord[];
  readiness: ReadinessResponse | null;
  onRunStarted: (run: AssessmentRun) => void;
  onInspectRunFindings: (runId: string) => void;
  onManageScopes?: () => void;
}

export function AssessmentStudioView({
  initialDomain,
  initialEngagementId,
  engagements,
  readiness,
  onRunStarted,
  onManageScopes,
}: AssessmentStudioViewProps) {
  const [domain, setDomain] = useState<AssessmentDomain>(initialDomain);
  const [projectName, setProjectName] = useState("");
  const [engagementId, setEngagementId] = useState<string>(
    initialEngagementId ||
      engagements.find((e) => e.status === "approved")?.id ||
      engagements[0]?.id ||
      "default-local"
  );
  const [targetSummary, setTargetSummary] = useState("");
  const [webVaptMode, setWebVaptMode] = useState<"strix_dynamic" | "strix_lightweight" | "static_review_only">(
    "static_review_only"
  );
  const [scanMode, setScanMode] = useState<"quick" | "standard" | "deep">("standard");
  const [gap2Threshold, setGap2Threshold] = useState<number>(2);
  const [enableAiTriage, setEnableAiTriage] = useState<boolean>(false);
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [inlineFileName, setInlineFileName] = useState("service.py");
  const [inlineContent, setInlineContent] = useState("");
  const [fixtureInfo, setFixtureInfo] = useState<{
    label: string;
    description: string;
    targetSummary: string;
    fileNames: string[];
  } | null>(null);
  const [authConfirmed, setAuthConfirmed] = useState<boolean>(true);
  const [isLaunching, setIsLaunching] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setDomain(initialDomain);
  }, [initialDomain]);

  useEffect(() => {
    if (initialEngagementId && engagements.some((e) => e.id === initialEngagementId)) {
      setEngagementId(initialEngagementId);
    }
  }, [initialEngagementId, engagements]);

  useEffect(() => {
    const meta = DOMAIN_CATALOG.find((d) => d.id === domain);
    if (meta) {
      setInlineFileName(meta.defaultFileName);
    }
    api
      .getFixtureMeta(domain)
      .then((info) => setFixtureInfo(info))
      .catch(() => setFixtureInfo(null));
  }, [domain]);

  const activeEngagement = engagements.find((e) => e.id === engagementId);
  const activeDomainMeta = DOMAIN_CATALOG.find((d) => d.id === domain)!;
  const dynamicReady = Boolean(readiness?.subsystems.autonomousWebVaptReady);
  const lightweightReady = Boolean(readiness?.subsystems.lightweightWebVaptReady);

  async function handleRunSubmit(e: FormEvent, forceFixture = false) {
    e.preventDefault();
    setErrorMsg(null);

    if (!authConfirmed) {
      setErrorMsg("You must confirm documented authorization before initiating an assessment.");
      return;
    }

    const willUseFixture = forceFixture;
    const effectiveWebMode =
      domain === "web_vapt" ? (willUseFixture ? "static_review_only" : webVaptMode) : undefined;

    if (
      !willUseFixture &&
      selectedFiles.length === 0 &&
      !inlineContent.trim() &&
      !targetSummary.trim()
    ) {
      setErrorMsg(
        "Provide at least one uploaded artifact, inline source/manifest content, authorized target URL, or launch the controlled lab fixture."
      );
      return;
    }

    setIsLaunching(true);
    try {
      const fd = new FormData();
      fd.append("domain", domain);
      fd.append(
        "projectName",
        projectName.trim() ||
          (willUseFixture && fixtureInfo
            ? `${fixtureInfo.label} (Lab Fixture)`
            : `${domainLabel(domain)} Assessment`)
      );
      fd.append("engagementId", engagementId);
      fd.append("targetSummary", targetSummary.trim());
      fd.append("gap2PivotThreshold", String(gap2Threshold));
      fd.append("enableAiTriage", String(enableAiTriage));
      fd.append("useLabFixture", String(willUseFixture));
      if (effectiveWebMode) {
        fd.append("webVaptMode", effectiveWebMode);
        fd.append("scanMode", scanMode);
      }
      if (inlineContent.trim()) {
        fd.append("inlineFileName", inlineFileName.trim() || activeDomainMeta.defaultFileName);
        fd.append("inlineContent", inlineContent);
      }
      for (const f of selectedFiles) {
        fd.append("files", f);
      }

      const res = await api.startAssessment(fd);
      onRunStarted(res.run);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Assessment launch failed.");
    } finally {
      setIsLaunching(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          New Security Assessment
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Launch an authorized assessment across all 10 domains. Runs open immediately in the Live Assessment Operations Center with SSE telemetry.
        </p>
      </div>

      {/* Domain Selector Strip */}
      <div
        className="flex flex-wrap gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-4"
        role="tablist"
        aria-label="Assessment Domains"
      >
        {DOMAIN_CATALOG.map((item) => {
          const active = item.id === domain;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => {
                setDomain(item.id);
                setErrorMsg(null);
              }}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                active
                  ? "bg-blue-600 text-white"
                  : "bg-slate-100 dark:bg-slate-800/80 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700"
              }`}
            >
              {item.shortLabel}
            </button>
          );
        })}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: Configuration Form */}
        <form
          onSubmit={(e) => handleRunSubmit(e, false)}
          className="lg:col-span-7 space-y-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {activeDomainMeta.title}
            </h2>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              {activeDomainMeta.description}
            </p>
            <div className="mt-2 text-xs text-slate-500 dark:text-slate-400 font-mono">
              Accepted inputs: {activeDomainMeta.acceptedInputs}
            </div>
          </div>

          {/* Explicit Web VAPT Execution Mode Selector (Honest Static vs Dynamic Distinction) */}
          {domain === "web_vapt" && (
            <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="web-vapt-mode" className="text-xs font-semibold text-slate-900 dark:text-white">
                  Web VAPT Execution Mode
                </label>
                <span
                  className={`text-xs font-mono ${
                    dynamicReady
                      ? "text-emerald-600 dark:text-emerald-400"
                      : lightweightReady
                        ? "text-blue-600 dark:text-blue-400"
                        : "text-amber-600 dark:text-amber-400"
                  }`}
                >
                  {dynamicReady
                    ? "Autonomous + Lightweight Ready"
                    : lightweightReady
                      ? "Lightweight Gateway Ready (Docker Offline)"
                      : "Local Gateway Offline"}
                </span>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <select
                  id="web-vapt-mode"
                  value={webVaptMode}
                  onChange={(e) =>
                    setWebVaptMode(
                      e.target.value as "strix_dynamic" | "strix_lightweight" | "static_review_only"
                    )
                  }
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                >
                  <option value="static_review_only">Static Web &amp; Config Review Only (Local)</option>
                  <option value="strix_dynamic">
                    Strix Autonomous Multi-Agent (Docker Sandbox){!dynamicReady ? " — Requires Gateway + Docker" : ""}
                  </option>
                  <option value="strix_lightweight">
                    Strix Lightweight Active Scan (Local Python Gateway){!lightweightReady ? " — Gateway Offline" : " — Ready"}
                  </option>
                </select>

                {webVaptMode !== "static_review_only" && (
                  <select
                    aria-label="Strix scan depth mode"
                    value={scanMode}
                    onChange={(e) => setScanMode(e.target.value as "quick" | "standard" | "deep")}
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                  >
                    <option value="quick">Scan Mode: Quick</option>
                    <option value="standard">Scan Mode: Standard</option>
                    <option value="deep">Scan Mode: Deep</option>
                  </select>
                )}
              </div>

              {webVaptMode === "static_review_only" ? (
                <p className="text-[11px] text-amber-700 dark:text-amber-300">
                  Static Review Only inspects uploaded server configs, bundles, and API specs. It is explicitly tagged as <code>static_review_only</code> and never reported as completed dynamic testing.
                </p>
              ) : webVaptMode === "strix_lightweight" && !lightweightReady ? (
                <p className="text-[11px] text-amber-700 dark:text-amber-300">
                  Local Python Strix Gateway is currently offline. Start the local stack via <code>./ai-vapt.sh start</code> (no Docker needed for lightweight mode).
                </p>
              ) : webVaptMode === "strix_dynamic" && !dynamicReady ? (
                <p className="text-[11px] text-amber-700 dark:text-amber-300">
                  Local Python Strix Gateway or Docker sandbox is currently unavailable. Submitting this mode will honestly record a preflight-blocked run explaining the exact missing runtime requirements.
                </p>
              ) : null}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="assess-project-name"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Project / Assessment Name
              </label>
              <input
                id="assess-project-name"
                type="text"
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder={`e.g., Q4 ${activeDomainMeta.shortLabel} Audit`}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <label
                  htmlFor="assess-engagement"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Authorized Engagement Profile
                </label>
                {onManageScopes && (
                  <button
                    type="button"
                    onClick={onManageScopes}
                    className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Manage Scopes
                  </button>
                )}
              </div>
              <select
                id="assess-engagement"
                value={engagementId}
                onChange={(e) => setEngagementId(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
              >
                {engagements.map((eng) => (
                  <option key={eng.id} value={eng.id}>
                    {eng.name} ({eng.status})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {activeEngagement && (
            <div className="space-y-2">
              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] px-4 py-3 text-xs text-slate-600 dark:text-slate-400 flex flex-wrap gap-x-3 gap-y-1 font-mono">
                <span>Ref: {activeEngagement.authorizationRef}</span>
                <span aria-hidden="true">&middot;</span>
                <span>Automation: {activeEngagement.automationPolicy}</span>
                <span aria-hidden="true">&middot;</span>
                <span>Rate cap: {activeEngagement.maxRequestsPerSecond} req/s</span>
                <span aria-hidden="true">&middot;</span>
                <span>Ports: {(activeEngagement.allowedPorts || [80, 443, 3000, 3001, 8080, 8443]).join(",")}</span>
                <span aria-hidden="true">&middot;</span>
                <span>{activeEngagement.outOfScopeExclusions.length} exclusions</span>
              </div>
              {activeEngagement.status !== "approved" && (
                <div
                  role="alert"
                  className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-xs text-red-700 dark:text-red-300 flex items-center gap-2"
                >
                  <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>
                    Selected engagement status is <strong className="uppercase">{activeEngagement.status}</strong>. Fail-closed authorization will block launch until an approved engagement is selected.
                  </span>
                </div>
              )}
            </div>
          )}

          <div>
            <label
              htmlFor="assess-target"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Target URL, Repository Identifier, or Artifact Label
            </label>
            <input
              id="assess-target"
              type="text"
              value={targetSummary}
              onChange={(e) => setTargetSummary(e.target.value)}
              placeholder={fixtureInfo?.targetSummary || "http://127.0.0.1:3001/ or repo://internal/service"}
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 font-mono focus:border-blue-500 focus:outline-none"
            />
          </div>

          {/* File Upload Dropzone */}
          <div>
            <label
              htmlFor="assess-file-upload"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Upload Artifacts (ZIP, APK, IPA, ELF/PE/Mach-O, Source, IaC, Dockerfile, OpenAPI)
            </label>
            <div className="flex items-center justify-between gap-4 rounded-md border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-[#0B0E14] px-4 py-3">
              <div className="flex items-center gap-3 min-w-0">
                <Upload className="h-4 w-4 text-slate-500 shrink-0" aria-hidden="true" />
                <span className="text-xs text-slate-600 dark:text-slate-400 truncate">
                  {selectedFiles.length > 0
                    ? `${selectedFiles.length} file(s) staged: ${selectedFiles.map((f) => f.name).join(", ")}`
                    : "Max 25 MiB per upload · Zip-Slip & Zip-Bomb protected · Binaries never executed"}
                </span>
              </div>
              <input
                id="assess-file-upload"
                type="file"
                multiple
                onChange={(e) => {
                  setSelectedFiles(Array.from(e.target.files || []));
                }}
                className="text-xs text-slate-600 dark:text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-200 dark:file:bg-slate-800 file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-slate-800 dark:file:text-slate-200"
              />
            </div>
          </div>

          {/* Inline Artifact Editor */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-3">
              <label
                htmlFor="assess-inline-content"
                className="text-xs font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5"
              >
                <FileCode2 className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                Inline Artifact / Manifest Input (Optional)
              </label>
              <input
                aria-label="Inline artifact filename"
                type="text"
                value={inlineFileName}
                onChange={(e) => setInlineFileName(e.target.value)}
                className="w-44 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2 py-1 text-xs font-mono text-slate-800 dark:text-slate-200"
              />
            </div>
            <textarea
              id="assess-inline-content"
              rows={5}
              value={inlineContent}
              onChange={(e) => setInlineContent(e.target.value)}
              placeholder="Paste source code, Dockerfile, Terraform .tf, Kubernetes YAML, OpenAPI YAML, AndroidManifest.xml, Info.plist, or GitHub Actions YAML..."
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] p-3 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>

          {/* Execution & Research Parameters */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 pt-2 border-t border-slate-100 dark:border-slate-800">
            <div>
              <label
                htmlFor="assess-gap2-k"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                GAP-2 Bounded Pivot Threshold (k)
              </label>
              <select
                id="assess-gap2-k"
                value={gap2Threshold}
                onChange={(e) => setGap2Threshold(Number(e.target.value))}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              >
                <option value={1}>k = 1 (Immediate pivot on failure)</option>
                <option value={2}>k = 2 (Validated research default)</option>
                <option value={3}>k = 3 (Allow 3 bounded retries)</option>
              </select>
            </div>

            <div className="flex flex-col justify-end">
              <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableAiTriage}
                  onChange={(e) => setEnableAiTriage(e.target.checked)}
                  className="mt-0.5 rounded border-slate-400"
                />
                <span>
                  Enable AI-Assisted Remediation Triage
                  <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                    Enforces pre-egress redaction, local-only policy &amp; monthly USD budget caps
                  </span>
                </span>
              </label>
            </div>
          </div>

          <label className="flex items-start gap-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={authConfirmed}
              onChange={(e) => setAuthConfirmed(e.target.checked)}
              className="mt-0.5 rounded border-slate-400"
            />
            <span>
              I confirm documented authorization for this target and engagement profile. Program exclusions and fail-closed scope rules override automated decisions.
            </span>
          </label>

          {errorMsg && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-3 text-xs text-red-700 dark:text-red-300"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{errorMsg}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="submit"
              disabled={isLaunching}
              className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              {isLaunching ? "Launching..." : "Launch Live Assessment"}
            </button>

            <button
              type="button"
              disabled={isLaunching}
              onClick={(e) => void handleRunSubmit(e, true)}
              className="inline-flex items-center gap-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-4 py-2 text-sm font-medium text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 disabled:opacity-50 whitespace-nowrap"
            >
              <FlaskConical className="h-4 w-4" aria-hidden="true" />
              Run Controlled Lab Fixture
            </button>
          </div>
        </form>

        {/* Right: Controlled Lab Fixture Info + Safeguards */}
        <div className="lg:col-span-5 space-y-5">
          {fixtureInfo && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-2">
              <div className="text-xs font-mono text-amber-600 dark:text-amber-400">
                Controlled Laboratory Evaluation Fixture (Tagged Separately from Production Runs)
              </div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                {fixtureInfo.label}
              </h3>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {fixtureInfo.description}
              </p>
              <div className="pt-1 text-xs font-mono text-slate-500 dark:text-slate-400">
                Files: {fixtureInfo.fileNames.join(" · ")}
              </div>
            </div>
          )}

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <ShieldCheck className="h-4 w-4 text-emerald-500" aria-hidden="true" />
              AI-VAPT 3.0 Local-First Safeguards
            </div>
            <ul className="space-y-2 text-xs text-slate-600 dark:text-slate-400 list-disc pl-4">
              <li>Fail-closed engagement authorization, domain allowlists, and exclusion rules execute before any worker starts.</li>
              <li>Local Python Strix Gateway runs without commercial Strix accounts; autonomous Docker mode and lightweight active mode are gated honestly on verified readiness.</li>
              <li>Uploaded ZIP/APK/IPA archives enforce Zip-Slip traversal blocking and a 25 MiB expansion cap; binaries are strictly parsed statically.</li>
              <li>Runs stream real progress, active agent/turn metrics, GAP-1 ranked candidates, and verified GAP-2 pivots directly to the Live Operations Center.</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}
