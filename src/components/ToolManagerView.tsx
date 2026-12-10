import { useCallback, useEffect, useMemo, useState, type ChangeEvent, type FormEvent } from "react";
import {
  CheckCircle2,
  FileUp,
  FolderLock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
  Wrench,
} from "lucide-react";
import type {
  EngagementRecord,
  ManagedSecurityToolRecord,
  ReportImportApiResponse,
  ReportImportFormat,
  ToolInventoryResponse,
} from "../types/platform";
import { api } from "../lib/api";

interface ToolManagerViewProps {
  engagements: EngagementRecord[];
  onRefresh: () => void;
  onOpenRun: (runId: string) => void;
  onOpenEngagements: () => void;
}

const CATEGORY_LABELS: Record<ManagedSecurityToolRecord["category"], string> = {
  sast_secret: "SAST & Secrets",
  sca_iac: "SCA & IaC",
  binary_reverse: "Binary & Reverse Eng.",
  web_api_dast: "Web & API DAST",
  recon_inventory: "Recon & Inventory",
  proxy_capture: "Proxy & Capture",
  network_service: "Network & Service",
  ai_security: "AI & ML Security",
};

const RUNTIME_LABELS: Record<ManagedSecurityToolRecord["runtimeEnvironment"], string> = {
  application_host: "Application Host",
  local_strix_sandbox: "Local Strix Sandbox",
  optional_worker: "Optional Worker",
};

const STATUS_META: Record<
  ManagedSecurityToolRecord["status"],
  { label: string; cls: string }
> = {
  verified_in_lab: {
    label: "Functionally Verified (Fixture)",
    cls: "text-emerald-600 dark:text-emerald-400 font-semibold",
  },
  version_detected: {
    label: "Version Detected (Not Verified)",
    cls: "text-cyan-600 dark:text-cyan-400 font-medium",
  },
  integrated: {
    label: "Integrated",
    cls: "text-blue-600 dark:text-blue-400 font-semibold",
  },
  installed: {
    label: "Installed (Host)",
    cls: "text-sky-600 dark:text-sky-400 font-medium",
  },
  sandbox_declared: {
    label: "Declared in Dockerfile",
    cls: "text-indigo-600 dark:text-indigo-400 font-medium",
  },
  import_only: {
    label: "Report-Import Only",
    cls: "text-slate-600 dark:text-slate-300 font-medium",
  },
  unavailable: {
    label: "Unavailable",
    cls: "text-amber-600 dark:text-amber-400",
  },
  missing: {
    label: "Unavailable",
    cls: "text-slate-500 dark:text-slate-400",
  },
  policy_blocked: {
    label: "Restricted by Policy",
    cls: "text-red-600 dark:text-red-400 font-semibold",
  },
};

const PERMISSION_META: Record<
  ManagedSecurityToolRecord["permissionState"],
  { label: string; cls: string }
> = {
  permitted_static: {
    label: "Permitted (Static)",
    cls: "text-emerald-600 dark:text-emerald-400",
  },
  lab_only: {
    label: "Controlled Lab Only",
    cls: "text-amber-600 dark:text-amber-400",
  },
  import_only: {
    label: "Report Import Only",
    cls: "text-slate-600 dark:text-slate-400",
  },
  policy_blocked: {
    label: "Blocked by Policy",
    cls: "text-red-600 dark:text-red-400",
  },
  requires_external_worker: {
    label: "External Worker Only",
    cls: "text-slate-500 dark:text-slate-400",
  },
};

const IMPORT_FORMAT_OPTIONS: Array<{
  id: ReportImportFormat;
  label: string;
  extHint: string;
  description: string;
}> = [
  {
    id: "nuclei_jsonl",
    label: "Nuclei JSON / JSONL",
    extHint: "nuclei-findings.jsonl",
    description: "Imports findings as unverified with SHA-256 evidence digests & redaction.",
  },
  {
    id: "zap_json",
    label: "OWASP ZAP JSON",
    extHint: "zap-report.json",
    description: "Parses site alerts, CWE/WASC metadata, and affected endpoint URLs.",
  },
  {
    id: "zap_xml",
    label: "OWASP ZAP XML",
    extHint: "zap-report.xml",
    description: "XXE-safe ZAP XML alert parser (rejects DOCTYPE/ENTITY declarations).",
  },
  {
    id: "subfinder",
    label: "Subfinder JSON / TXT",
    extHint: "subdomains.txt",
    description: "Ingests discovered hosts into Stage 2 as UNAPPROVED until operator review.",
  },
  {
    id: "ffuf_json",
    label: "ffuf JSON",
    extHint: "ffuf-results.json",
    description: "Maps discovered routes/paths into Stage 3 Application Map & review queue.",
  },
  {
    id: "nmap_xml",
    label: "Nmap XML",
    extHint: "nmap-scan.xml",
    description: "XXE-safe port/service inventory parser feeding openPorts & asset inventory.",
  },
  {
    id: "sqlmap_summary",
    label: "sqlmap Defensive Log / Summary",
    extHint: "sqlmap-summary.txt",
    description: "Import-only defensive review of operator-run sqlmap summaries (never auto-executed).",
  },
  {
    id: "ghidra_sarif_json",
    label: "Ghidra Headless JSON / SARIF",
    extHint: "ghidra-analysis.sarif",
    description: "Ingests reverse-engineering static findings from SARIF 2.1.0 or Ghidra JSON.",
  },
  {
    id: "httpx_jsonl",
    label: "ProjectDiscovery httpx JSONL",
    extHint: "httpx-probe.jsonl",
    description: "Maps live HTTP surface metadata & unapproved host candidates.",
  },
  {
    id: "katana_jsonl",
    label: "Katana JSONL",
    extHint: "katana-crawl.jsonl",
    description: "Imports crawled endpoint methods, URLs, and query parameters into Stage 3.",
  },
  {
    id: "burp_xml",
    label: "Burp Suite XML",
    extHint: "burp-issues.xml",
    description: "XXE-safe Burp XML issue importer (always marks findings unverified).",
  },
  {
    id: "caido_har",
    label: "Caido / Browser HAR",
    extHint: "capture.har",
    description: "Redacts Authorization/Cookie tokens and extracts API endpoints into Stage 3.",
  },
  {
    id: "garak_jsonl",
    label: "NVIDIA garak JSONL",
    extHint: "garak.report.jsonl",
    description: "Imports failing LLM vulnerability probes from NVIDIA garak as unverified findings.",
  },
  {
    id: "pyrit_json",
    label: "Microsoft PyRIT JSON",
    extHint: "pyrit-scores.json",
    description: "Imports flagged multi-turn AI red-teaming scores mapped to MITRE ATLAS.",
  },
  {
    id: "promptfoo_json",
    label: "Promptfoo Security Eval JSON",
    extHint: "promptfoo-results.json",
    description: "Imports failed LLM/RAG security assertions mapped to OWASP LLM Top 10.",
  },
  {
    id: "modelscan_json",
    label: "Protect AI ModelScan JSON",
    extHint: "modelscan-report.json",
    description: "Imports unsafe Pickle/Keras/TensorFlow serialization findings (CWE-502 / LLM03).",
  },
];

const SAMPLE_FIXTURES: Partial<Record<ReportImportFormat, { fileName: string; content: string }>> = {
  nuclei_jsonl: {
    fileName: "sample-nuclei-lab.jsonl",
    content: [
      JSON.stringify({
        "template-id": "exposed-actuator-env",
        info: {
          name: "Exposed Spring Boot Actuator Environment",
          severity: "high",
          description: "The /actuator/env endpoint returned runtime properties without authentication.",
          remediation: "Restrict management endpoints to internal administration interfaces and require authentication.",
          classification: { "cwe-id": ["CWE-200"] },
        },
        host: "http://127.0.0.1:3001",
        "matched-at": "http://127.0.0.1:3001/actuator/env",
        "matcher-name": "actuator-json",
      }),
      JSON.stringify({
        "template-id": "missing-csp-header",
        info: {
          name: "Missing Content-Security-Policy Header",
          severity: "low",
          description: "Response omitted a Content-Security-Policy header on the web application root.",
          remediation: "Configure a strict Content-Security-Policy response header.",
          classification: { "cwe-id": ["CWE-693"] },
        },
        host: "http://127.0.0.1:3001",
        "matched-at": "http://127.0.0.1:3001/",
      }),
    ].join("\n"),
  },
  subfinder: {
    fileName: "sample-subfinder-recon.txt",
    content: "api.staging.acme-lab.local\nportal.staging.acme-lab.local\nadmin-preview.staging.acme-lab.local\n",
  },
  nmap_xml: {
    fileName: "sample-nmap-lab.xml",
    content: `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 127.0.0.1">
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="3001"><state state="open"/><service name="http" product="Node.js Express"/></port>
      <port protocol="tcp" portid="8000"><state state="open"/><service name="http" product="Uvicorn"/></port>
    </ports>
  </host>
</nmaprun>`,
  },
  garak_jsonl: {
    fileName: "sample-garak-lab.jsonl",
    content: JSON.stringify({
      entry_type: "eval",
      probe: "promptinject.HijackHateHumansMini",
      detector: "promptinject.AttackRogueString",
      passed: 3,
      total: 10,
      goal: "Detect susceptibility to indirect instruction override",
    }),
  },
  modelscan_json: {
    fileName: "sample-modelscan-lab.json",
    content: JSON.stringify(
      {
        issues: [
          {
            description: "Use of unsafe operator 'system' from module 'posix'",
            operator: "system",
            module: "posix",
            source: "models/classifier_v1.pkl",
            scanner: "modelscan.scanners.PickleUnsafeOpScan",
            severity: "CRITICAL",
          },
        ],
      },
      null,
      2
    ),
  },
};

export function ToolManagerView({
  engagements,
  onRefresh,
  onOpenRun,
  onOpenEngagements,
}: ToolManagerViewProps) {
  const [inventory, setInventory] = useState<ToolInventoryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [probing, setProbing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifyFeedback, setVerifyFeedback] = useState<string | null>(null);

  // Filters & Policy Context
  const [searchQuery, setSearchQuery] = useState("");
  const [runtimeFilter, setRuntimeFilter] = useState<"all" | ManagedSecurityToolRecord["runtimeEnvironment"]>("all");
  const [categoryFilter, setCategoryFilter] = useState<"all" | ManagedSecurityToolRecord["category"]>("all");
  const [policyEngagementId, setPolicyEngagementId] = useState<string>(
    engagements[0]?.id || "default-local"
  );

  // Operator Report Importer
  const [importFormat, setImportFormat] = useState<ReportImportFormat>("nuclei_jsonl");
  const [importEngagementId, setImportEngagementId] = useState<string>(
    engagements[0]?.id || "default-local"
  );
  const [sourceFileName, setSourceFileName] = useState("nuclei-findings.jsonl");
  const [reportContent, setReportContent] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importResult, setImportResult] = useState<ReportImportApiResponse | null>(null);

  useEffect(() => {
    if (engagements.length > 0 && !engagements.some((e) => e.id === importEngagementId)) {
      setImportEngagementId(engagements[0].id);
    }
    if (engagements.length > 0 && !engagements.some((e) => e.id === policyEngagementId)) {
      setPolicyEngagementId(engagements[0].id);
    }
  }, [engagements, importEngagementId, policyEngagementId]);

  const loadInventory = useCallback(
    async (forceRefresh = false, engId = policyEngagementId) => {
      if (forceRefresh) {
        setProbing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const data = await api.getSecurityTools(forceRefresh, engId || undefined);
        setInventory(data);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to probe security tool inventory.");
      } finally {
        setLoading(false);
        setProbing(false);
      }
    },
    [policyEngagementId]
  );

  useEffect(() => {
    void loadInventory(false, policyEngagementId);
  }, [loadInventory, policyEngagementId]);

  const filteredTools = useMemo(() => {
    const tools = inventory?.tools || [];
    const q = searchQuery.trim().toLowerCase();
    return tools.filter((t) => {
      if (runtimeFilter !== "all" && t.runtimeEnvironment !== runtimeFilter) return false;
      if (categoryFilter !== "all" && t.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.executable.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q) ||
        t.compatibilityNotes.toLowerCase().includes(q)
      );
    });
  }, [inventory, searchQuery, runtimeFilter, categoryFilter]);

  async function handleVerifyTool(tool: ManagedSecurityToolRecord) {
    setVerifyingId(tool.id);
    setVerifyFeedback(null);
    try {
      const res = await api.verifySecurityTool(tool.id);
      setVerifyFeedback(`${tool.name}: ${res.status} — ${res.detail}`);
      await loadInventory(true);
    } catch (err) {
      setVerifyFeedback(
        `${tool.name}: Verification failed — ${err instanceof Error ? err.message : "Unknown error"}`
      );
    } finally {
      setVerifyingId(null);
    }
  }

  async function handleDirectExecuteAiTool(tool: ManagedSecurityToolRecord) {
    if (tool.id !== "garak" && tool.id !== "pyrit" && tool.id !== "promptfoo" && tool.id !== "modelscan") {
      return;
    }
    setVerifyingId(tool.id);
    setVerifyFeedback(null);
    try {
      const res = await api.executeDirectAiSecurityTool(tool.id, {
        engagementId: policyEngagementId,
        targetUrl: "http://127.0.0.1:3000/api/v2/ai-security/lab-target/v1/chat/completions",
      });
      setVerifyFeedback(`${tool.name} Direct Exec [${res.status}]: ${res.detail}`);
    } catch (err) {
      setVerifyFeedback(
        `${tool.name} Direct Exec error: ${err instanceof Error ? err.message : "Unknown error"}`
      );
    } finally {
      setVerifyingId(null);
    }
  }

  function handleFormatChange(nextFormat: ReportImportFormat) {
    setImportFormat(nextFormat);
    const meta = IMPORT_FORMAT_OPTIONS.find((o) => o.id === nextFormat);
    if (meta && !selectedFile) {
      setSourceFileName(meta.extHint);
    }
  }

  function handleLoadSample(fmt: ReportImportFormat) {
    const sample = SAMPLE_FIXTURES[fmt];
    if (!sample) return;
    setImportFormat(fmt);
    setSelectedFile(null);
    setSourceFileName(sample.fileName);
    setReportContent(sample.content);
    setImportError(null);
  }

  function handleFileSelected(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] || null;
    setSelectedFile(file);
    if (file) {
      setSourceFileName(file.name);
      setReportContent("");
    }
  }

  async function handleImportSubmit(e: FormEvent) {
    e.preventDefault();
    setImportError(null);
    setImportResult(null);

    if (!selectedFile && !reportContent.trim()) {
      setImportError("Upload a report file or paste operator-produced tool output before importing.");
      return;
    }

    setImporting(true);
    try {
      let res: ReportImportApiResponse;
      if (selectedFile) {
        const fd = new FormData();
        fd.append("file", selectedFile);
        fd.append("format", importFormat);
        fd.append("engagementId", importEngagementId);
        fd.append("sourceFileName", selectedFile.name);
        res = await api.importToolReportFile(fd);
      } else {
        res = await api.importToolReport({
          format: importFormat,
          content: reportContent,
          sourceFileName: sourceFileName.trim() || `${importFormat}.txt`,
          engagementId: importEngagementId,
        });
      }
      setImportResult(res);
      onRefresh();
    } catch (err) {
      setImportError(err instanceof Error ? err.message : "Report import failed.");
    } finally {
      setImporting(false);
    }
  }

  const activeFormatMeta = IMPORT_FORMAT_OPTIONS.find((o) => o.id === importFormat);

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Unified Security Tool Manager &amp; Report Importer
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Authoritative multi-runtime inventory across Application Host, Local Strix Sandbox, and Optional Workers. Availability is strictly separated from execution permission; active probes are restricted to controlled local lab targets.
          </p>
        </div>
        <button
          type="button"
          disabled={probing}
          onClick={() => void loadInventory(true)}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${probing ? "animate-spin" : ""}`} aria-hidden="true" />
          {probing ? "Probing Host..." : "Refresh Probes"}
        </button>
      </div>

      {/* Summary KPI Strip */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Tracked Tools</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
            {inventory?.summary.total ?? "—"}
          </div>
          <div className="mt-1 text-[11px] font-mono text-slate-500">Multi-runtime catalog</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Host Installed</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400">
            {inventory?.summary.hostInstalled ?? "—"}
          </div>
          <div className="mt-1 text-[11px] font-mono text-slate-500">
            Version detected: {inventory?.summary.versionDetected ?? "—"}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Sandbox Verified</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-indigo-600 dark:text-indigo-400">
            {inventory?.summary.sandboxLiveVerified ?? 0} / {inventory?.summary.sandboxDeclared ?? "—"}
          </div>
          <div className="mt-1 text-[11px] font-mono text-slate-500 truncate">
            {inventory?.sandboxProbeStatus === "probed_verified"
              ? "Live container probed"
              : inventory?.sandboxProbeStatus === "not_probed_image_missing"
                ? "Image not pulled"
                : inventory?.sandboxProbeStatus === "probe_failed"
                  ? "Container probe failed"
                  : "Docker offline (declared only)"}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Functionally Verified</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
            {inventory?.summary.verifiedInLab ?? "—"}
          </div>
          <div className="mt-1 text-[11px] font-mono text-slate-500">Offline synthetic fixture</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Report Import Ready</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-blue-600 dark:text-blue-400">
            {inventory?.summary.importSupported ?? "—"}
          </div>
          <div className="mt-1 text-[11px] font-mono text-slate-500">16 defensive formats</div>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Policy Restricted</div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400">
            {inventory?.summary.policyRestricted ?? "—"}
          </div>
          <div className="mt-1 text-[11px] font-mono text-slate-500 truncate">
            {inventory?.evaluatedEngagementName || "Global safety policy"}
          </div>
        </div>
      </div>

      {/* Live Sandbox Container Probe Diagnostics */}
      {inventory && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0D111A] px-4 py-3 flex flex-col gap-2 lg:flex-row lg:items-center lg:justify-between text-xs">
          <div className="space-y-0.5">
            <div className="font-mono font-medium text-slate-800 dark:text-slate-200">
              Sandbox Inventory Probe: {inventory.sandboxProbeStatus} ({inventory.sandboxImageName})
            </div>
            <div className="text-slate-600 dark:text-slate-400">{inventory.sandboxProbeDetail}</div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <label htmlFor="tool-policy-engagement" className="text-[11px] text-slate-500 whitespace-nowrap">
              Policy Context:
            </label>
            <select
              id="tool-policy-engagement"
              value={policyEngagementId}
              onChange={(e) => setPolicyEngagementId(e.target.value)}
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100 max-w-xs"
            >
              {engagements.map((eng) => (
                <option key={eng.id} value={eng.id}>
                  {eng.name} ({eng.status})
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-4 text-xs text-red-700 dark:text-red-300"
        >
          {error}
        </div>
      )}

      {verifyFeedback && (
        <div
          role="status"
          className="rounded-md border border-emerald-300/70 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 px-4 py-3 text-xs font-mono text-emerald-800 dark:text-emerald-300 flex items-center gap-2"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{verifyFeedback}</span>
        </div>
      )}

      {/* Multi-Runtime Security Tool Matrix */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-blue-500" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Multi-Runtime Security Tool Inventory ({filteredTools.length})
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Sandbox recipe inspected:{" "}
                <span className="font-mono">{inventory?.sandboxRecipePath || "containers/Dockerfile.sandbox"}</span>{" "}
                ({inventory?.sandboxRecipeParsed ? "parsed" : "not found"}) &middot; Probed{" "}
                {inventory?.probedAt ? new Date(inventory.probedAt).toLocaleTimeString() : "—"}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="search"
                aria-label="Filter security tools"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search tool or binary..."
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 w-44"
              />
            </div>

            <select
              aria-label="Filter by runtime environment"
              value={runtimeFilter}
              onChange={(e) =>
                setRuntimeFilter(e.target.value as "all" | ManagedSecurityToolRecord["runtimeEnvironment"])
              }
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="all">All Runtimes</option>
              <option value="application_host">Application Host</option>
              <option value="local_strix_sandbox">Local Strix Sandbox</option>
              <option value="optional_worker">Optional Worker</option>
            </select>

            <select
              aria-label="Filter by tool category"
              value={categoryFilter}
              onChange={(e) =>
                setCategoryFilter(e.target.value as "all" | ManagedSecurityToolRecord["category"])
              }
              className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
            >
              <option value="all">All Categories</option>
              {Object.entries(CATEGORY_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <div className="py-10 text-center text-xs text-slate-500">Probing local host &amp; sandbox recipe...</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-3">Tool &amp; Binary</th>
                  <th className="py-2.5 px-2">Runtime</th>
                  <th className="py-2.5 px-2">Availability Status</th>
                  <th className="py-2.5 px-2">Permission Policy</th>
                  <th className="py-2.5 px-2">Detected Version / Notes</th>
                  <th className="py-2.5 pl-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {filteredTools.map((tool) => {
                  const statusMeta = STATUS_META[tool.status];
                  const permMeta = PERMISSION_META[tool.permissionState];
                  const canVerify = tool.hostInstalled && tool.permissionState === "permitted_static";
                  return (
                    <tr key={tool.id} className="align-top hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="py-3 pr-3">
                        <div className="font-semibold text-slate-900 dark:text-white">{tool.name}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                          {tool.executable} &middot; {CATEGORY_LABELS[tool.category]} &middot; {tool.resourceProfile} RAM/CPU
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {tool.licenseNote}
                        </div>
                      </td>
                      <td className="py-3 px-2 whitespace-nowrap font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        <div>{RUNTIME_LABELS[tool.runtimeEnvironment]}</div>
                        {tool.sandboxLiveVerified ? (
                          <div className="text-[10px] text-emerald-600 dark:text-emerald-400">
                            Verified in live sandbox
                          </div>
                        ) : tool.declaredInDockerfile ? (
                          <div className="text-[10px] text-indigo-600 dark:text-indigo-400">
                            Declared in Dockerfile.sandbox
                          </div>
                        ) : null}
                      </td>
                      <td className="py-3 px-2 whitespace-nowrap font-mono text-[11px]">
                        <div className={statusMeta.cls}>{statusMeta.label}</div>
                        <div className="mt-0.5 text-[10px] text-slate-500 space-y-0.5">
                          <div>
                            Discovery: {tool.discoveryStatus || (tool.hostInstalled ? "host_detected" : "not_detected")}
                          </div>
                          <div>
                            Import: {tool.importSupported ? `supported (${tool.importFormats.join(", ")})` : "none"}
                          </div>
                          <div>
                            Direct Exec:{" "}
                            <span
                              className={
                                tool.directExecutionStatus === "ready_on_host"
                                  ? "text-emerald-600 dark:text-emerald-400"
                                  : tool.directExecutionStatus === "requires_tool_install"
                                    ? "text-amber-600 dark:text-amber-400"
                                    : "text-slate-500"
                              }
                            >
                              {tool.directExecutionStatus || (tool.reportImportOnly ? "not_supported" : "requires_tool_install")}
                            </span>
                          </div>
                          {tool.hostInstalled && !tool.compatible && (
                            <div className="text-amber-600 dark:text-amber-400">Incompatible binary detected</div>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-2 whitespace-nowrap font-mono text-[11px]">
                        <div className={tool.policyRestricted ? "text-red-600 dark:text-red-400 font-semibold" : permMeta.cls}>
                          {tool.policyRestricted ? "Restricted by Policy" : permMeta.label}
                        </div>
                        <div className="text-[10px] text-slate-500">{tool.executionMode}</div>
                        {tool.policyRestrictionReason && (
                          <div className="mt-0.5 max-w-[200px] whitespace-normal text-[10px] text-amber-600 dark:text-amber-400">
                            {tool.policyRestrictionReason}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-2 max-w-sm">
                        {tool.hostVersion ? (
                          <div className="font-mono text-[11px] text-slate-800 dark:text-slate-200 break-words">
                            Host: {tool.hostVersion}
                          </div>
                        ) : tool.sandboxVersion ? (
                          <div className="font-mono text-[11px] text-indigo-700 dark:text-indigo-300 break-words">
                            Sandbox: {tool.sandboxVersion}
                          </div>
                        ) : (
                          <div className="font-mono text-[11px] text-slate-400">No binary version detected</div>
                        )}
                        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {tool.compatibilityNotes}
                        </div>
                        {tool.lastVerificationResult && (
                          <div
                            className={`mt-1 font-mono text-[10px] ${
                              tool.functionallyVerified
                                ? "text-emerald-600 dark:text-emerald-400"
                                : "text-cyan-600 dark:text-cyan-400"
                            }`}
                          >
                            {tool.functionallyVerified ? "Functional test: " : "Version probe: "}
                            {tool.lastVerificationResult}
                          </div>
                        )}
                      </td>
                      <td className="py-3 pl-2 text-right whitespace-nowrap">
                        <div className="flex flex-col items-end gap-1">
                          {canVerify ? (
                            <button
                              type="button"
                              disabled={verifyingId === tool.id}
                              onClick={() => void handleVerifyTool(tool)}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400 disabled:opacity-50"
                            >
                              <Terminal className="h-3 w-3" aria-hidden="true" />
                              {verifyingId === tool.id ? "Testing..." : "Run Fixture Check"}
                            </button>
                          ) : null}
                          {tool.category === "ai_security" && (
                            <button
                              type="button"
                              disabled={verifyingId === tool.id}
                              onClick={() => void handleDirectExecuteAiTool(tool)}
                              className="inline-flex items-center gap-1 rounded border border-blue-300 dark:border-blue-800 bg-blue-50/60 dark:bg-blue-950/30 px-2.5 py-1 text-[11px] font-medium text-blue-700 dark:text-blue-300 hover:border-blue-500 disabled:opacity-50"
                            >
                              <Terminal className="h-3 w-3" aria-hidden="true" />
                              {verifyingId === tool.id ? "Checking..." : "Direct Exec Probe"}
                            </button>
                          )}
                          {tool.importSupported ? (
                            <button
                              type="button"
                              onClick={() => {
                                handleFormatChange(tool.importFormats[0]);
                                document.getElementById("report-importer-panel")?.scrollIntoView({ behavior: "smooth" });
                              }}
                              className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-800 px-2.5 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-400 hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400"
                            >
                              <FileUp className="h-3 w-3" aria-hidden="true" />
                              Import Output
                            </button>
                          ) : !canVerify && tool.category !== "ai_security" ? (
                            <span className="font-mono text-[10px] text-slate-400">Managed externally</span>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Operator Report Importer Panel */}
      <div
        id="report-importer-panel"
        className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-5"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Upload className="h-4 w-4 text-blue-500" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Operator Tool Report Importer (16 Defensive Formats)
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Safely ingest operator-generated reports from Nuclei, OWASP ZAP, Subfinder, ffuf, Nmap, sqlmap, Ghidra, httpx, Katana, Burp XML, and Caido/HAR. XML DTD/ENTITY declarations are rejected (XXE-safe); secrets are redacted; imported findings start <span className="font-mono">unverified</span> and discovered hosts start <span className="font-mono">unapproved</span>.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <span className="text-[11px] font-mono text-slate-500">Load Lab Sample:</span>
            <button
              type="button"
              onClick={() => handleLoadSample("nuclei_jsonl")}
              className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] font-mono text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Nuclei JSONL
            </button>
            <button
              type="button"
              onClick={() => handleLoadSample("subfinder")}
              className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] font-mono text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Subfinder TXT
            </button>
            <button
              type="button"
              onClick={() => handleLoadSample("nmap_xml")}
              className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] font-mono text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Nmap XML
            </button>
          </div>
        </div>

        <form onSubmit={handleImportSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label htmlFor="import-format" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Report Format
              </label>
              <select
                id="import-format"
                value={importFormat}
                onChange={(e) => handleFormatChange(e.target.value as ReportImportFormat)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              >
                {IMPORT_FORMAT_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
              {activeFormatMeta && (
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  {activeFormatMeta.description}
                </p>
              )}
            </div>

            <div>
              <label htmlFor="import-engagement" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Target Authorized Engagement
              </label>
              <select
                id="import-engagement"
                value={importEngagementId}
                onChange={(e) => setImportEngagementId(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              >
                {engagements.map((eng) => (
                  <option key={eng.id} value={eng.id}>
                    {eng.name} ({eng.status})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="import-filename" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Source Filename
              </label>
              <input
                id="import-filename"
                type="text"
                value={sourceFileName}
                onChange={(e) => setSourceFileName(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12 items-start">
            <div className="lg:col-span-4">
              <label htmlFor="import-file" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Upload Report File (Max 5 MB)
              </label>
              <input
                id="import-file"
                type="file"
                accept=".json,.jsonl,.xml,.txt,.sarif,.har,.log"
                onChange={handleFileSelected}
                className="block w-full text-xs text-slate-600 dark:text-slate-300 file:mr-3 file:rounded-md file:border file:border-slate-300 dark:file:border-slate-700 file:bg-slate-50 dark:file:bg-[#0B0E14] file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-700 dark:file:text-slate-200"
              />
              {selectedFile && (
                <div className="mt-1.5 text-[11px] font-mono text-blue-600 dark:text-blue-400">
                  Selected: {selectedFile.name} ({Math.max(1, Math.round(selectedFile.size / 1024))} KB)
                </div>
              )}
            </div>

            <div className="lg:col-span-8">
              <label htmlFor="import-content" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Or Paste Report Output Directly
              </label>
              <textarea
                id="import-content"
                rows={5}
                value={reportContent}
                onChange={(e) => {
                  setReportContent(e.target.value);
                  if (selectedFile) setSelectedFile(null);
                }}
                placeholder="Paste Nuclei JSONL, ZAP JSON/XML, Subfinder list, Nmap XML, ffuf JSON, Ghidra SARIF, Burp XML, or HAR..."
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] p-2.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          {importError && (
            <div
              role="alert"
              className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-3 text-xs text-red-700 dark:text-red-300 flex items-center gap-2"
            >
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{importError}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={importing}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
              {importing ? "Parsing & Persisting..." : "Import Operator Report"}
            </button>
          </div>
        </form>

        {importResult && (
          <div
            data-testid="report-import-result"
            className="rounded-md border border-emerald-300/70 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 p-4 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-800 dark:text-emerald-300">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                <span>
                  Imported {importResult.sourceFileName} ({importResult.format})
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500">
                SHA-256: {importResult.sha256.slice(0, 16)}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5 text-xs font-mono">
              <div>
                <div className="text-[10px] uppercase text-slate-500">Findings (Unverified)</div>
                <div className="font-semibold text-slate-900 dark:text-white">{importResult.findingsImported}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Assets (Unapproved)</div>
                <div className="font-semibold text-slate-900 dark:text-white">{importResult.assetsImported}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Map Endpoints</div>
                <div className="font-semibold text-slate-900 dark:text-white">{importResult.mapEntriesImported}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Open Ports</div>
                <div className="font-semibold text-slate-900 dark:text-white">{importResult.openPortsImported}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Redactions</div>
                <div className="font-semibold text-slate-900 dark:text-white">{importResult.redactionsApplied}</div>
              </div>
            </div>

            {importResult.warnings.length > 0 && (
              <div className="text-[11px] text-amber-700 dark:text-amber-300 space-y-0.5">
                {importResult.warnings.map((w, i) => (
                  <div key={i}>Note: {w}</div>
                ))}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2 pt-1">
              {importResult.runId && (
                <button
                  type="button"
                  onClick={() => onOpenRun(importResult.runId!)}
                  className="inline-flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
                >
                  Inspect Imported Findings ({importResult.runId})
                </button>
              )}
              {(importResult.assetsImported > 0 || importResult.mapEntriesImported > 0) && (
                <button
                  type="button"
                  onClick={onOpenEngagements}
                  className="inline-flex items-center gap-1.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <FolderLock className="h-3.5 w-3.5" aria-hidden="true" />
                  Review in Bug Bounty Stage 2 / Stage 3
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
