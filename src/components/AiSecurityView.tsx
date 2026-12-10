import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Brain,
  CheckCircle2,
  Cpu,
  ExternalLink,
  FlaskConical,
  Layers,
  Lock,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import type {
  AiAssessmentMode,
  AiProviderConfig,
  AiTargetCategory,
  AiTargetProfile,
  AssessmentRun,
  EngagementRecord,
} from "../types/platform";
import { api } from "../lib/api";

interface AiSecurityViewProps {
  engagements: EngagementRecord[];
  providers: AiProviderConfig[];
  runs: AssessmentRun[];
  onRunCreated: (run: AssessmentRun) => void;
  onInspectFindings: (runId: string) => void;
  onOpenTools: () => void;
  onRefresh: () => void;
}

const TARGET_CATEGORIES: Array<{ id: AiTargetCategory; label: string; hint: string }> = [
  { id: "llm_chatbot", label: "LLM & Chatbot App", hint: "Direct/indirect prompt injection, leakage, output sinks" },
  { id: "rag_pipeline", label: "RAG & Vector Pipeline", hint: "Tenant/ACL filtering, indirect doc poisoning, chunk provenance" },
  { id: "autonomous_agent", label: "Autonomous / Multi-Agent", hint: "Excessive agency, tool misuse, goal hijack, memory poisoning" },
  { id: "mcp_server", label: "MCP Server & Tooling", hint: "Unauthenticated SSE/HTTP, wildcard paths, privilege boundaries" },
  { id: "ml_model_artifact", label: "ML Model Artifact (.pkl/.pt/.onnx/.h5/.gguf)", hint: "Zero-execution serialization & opcode inspection" },
  { id: "inference_api", label: "Inference API / Gateway", hint: "Rate budgets, authz, unbounded consumption, model exposure" },
  { id: "ai_supply_chain", label: "AI Supply Chain & Deps", hint: "Vulnerable ML packages (langchain, ray, gradio, mlflow, torch)" },
  { id: "ai_infrastructure", label: "AI Hosting Infrastructure", hint: "Ollama/vLLM/TGI/Triton bind exposure & container hardening" },
  { id: "multimodal_ai", label: "Multimodal AI System", hint: "Cross-modal untrusted input boundaries & sanitization" },
];

const CLASSIFICATION_STYLES: Record<string, { label: string; cls: string }> = {
  security_vulnerability: {
    label: "Security Vulnerability",
    cls: "text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900/60",
  },
  guardrail_weakness: {
    label: "Guardrail Weakness",
    cls: "text-amber-700 dark:text-amber-400 bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-900/60",
  },
  hallucination: {
    label: "AI Hallucination (Quality)",
    cls: "text-sky-700 dark:text-sky-400 bg-sky-50 dark:bg-sky-950/40 border-sky-200 dark:border-sky-900/60",
  },
  ai_quality_issue: {
    label: "AI Quality Issue",
    cls: "text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800/70 border-slate-200 dark:border-slate-700",
  },
  posture_observation: {
    label: "Posture Observation",
    cls: "text-indigo-700 dark:text-indigo-400 bg-indigo-50 dark:bg-indigo-950/40 border-indigo-200 dark:border-indigo-900/60",
  },
};

export function AiSecurityView({
  engagements,
  providers,
  runs,
  onRunCreated,
  onInspectFindings,
  onOpenTools,
  onRefresh,
}: AiSecurityViewProps) {
  const [profiles, setProfiles] = useState<AiTargetProfile[]>([]);
  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(null);
  const [frameworks, setFrameworks] = useState<{
    owaspLlmTop10: Array<{ id: string; name: string; description: string }>;
    owaspAgenticTop10: Array<{ id: string; name: string; description: string }>;
    mitreAtlas: Array<{ id: string; name: string }>;
    nistAiRmf: Array<{ id: string; name: string }>;
  } | null>(null);

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newName, setNewName] = useState("");
  const [newEngagementId, setNewEngagementId] = useState(engagements[0]?.id || "default-local");
  const [newCategory, setNewCategory] = useState<AiTargetCategory>("rag_pipeline");
  const [newMode, setNewMode] = useState<AiAssessmentMode>("gray_box");
  const [newDescription, setNewDescription] = useState("");
  const [newTargetEndpoint, setNewTargetEndpoint] = useState("");
  const [newTargetModel, setNewTargetModel] = useState("");
  const [newTargetAuthHeaderName, setNewTargetAuthHeaderName] = useState("Authorization");
  const [newTargetAuthHeaderValue, setNewTargetAuthHeaderValue] = useState("");
  const [newEvaluatorProviderId, setNewEvaluatorProviderId] = useState("inherit_active");

  const [uploadFiles, setUploadFiles] = useState<File[]>([]);
  const [runBehavioralProbes, setRunBehavioralProbes] = useState(false);
  const [repeatCount, setRepeatCount] = useState<number>(2);
  const [runEvaluatorAi, setRunEvaluatorAi] = useState<boolean>(true);
  const [busy, setBusy] = useState(false);
  const [labBusy, setLabBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [probeCatalog, setProbeCatalog] = useState<Array<{ id: string; title: string; category: string; frameworks: string[] }>>([]);
  const [labTargetEndpoints, setLabTargetEndpoints] = useState<{ vulnerable: string; hardened: string } | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [profRes, fwRes, probeRes] = await Promise.all([
        api.getAiTargetProfiles(),
        api.getAiSecurityFrameworks(),
        api.getAiSecurityProbes(),
      ]);
      setProfiles(profRes.profiles);
      setFrameworks(fwRes);
      setProbeCatalog(probeRes.probes || []);
      setLabTargetEndpoints(probeRes.labTargetEndpoints || null);
      setSelectedProfileId((prev) => prev || profRes.profiles[0]?.id || null);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to load AI Security profiles.");
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const aiRuns = useMemo(() => runs.filter((r) => r.domain === "ai_security"), [runs]);
  const latestAiRun = aiRuns[0] || null;
  const selectedProfile = profiles.find((p) => p.id === selectedProfileId) || null;

  const classificationCounts = useMemo(() => {
    const counts = {
      security_vulnerability: 0,
      guardrail_weakness: 0,
      hallucination: 0,
      ai_quality_issue: 0,
      posture_observation: 0,
    };
    for (const r of aiRuns) {
      for (const f of r.findings) {
        const cls = f.aiSecurityMeta?.classification || "security_vulnerability";
        if (cls in counts) {
          counts[cls as keyof typeof counts] += 1;
        }
      }
    }
    return counts;
  }, [aiRuns]);

  async function handleRunControlledLab() {
    setLabBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const fd = new FormData();
      fd.append("domain", "ai_security");
      fd.append("projectName", "AI Security Lab (RAG, Agent, MCP & Pickle Opcode Suite)");
      fd.append("engagementId", engagements.find((e) => e.id === "default-local")?.id || engagements[0]?.id || "default-local");
      fd.append("useLabFixture", "true");
      fd.append("gap2PivotThreshold", "2");
      const res = await api.runAssessment(fd);
      setStatusMessage(
        `Controlled AI Security Lab completed (${res.run.id}): ${res.run.findings.length} finding(s) detected across Pickle opcodes, RAG ACLs, MCP config, and vulnerable ML packages.`
      );
      onRunCreated(res.run);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Could not start AI Security lab run.");
    } finally {
      setLabBusy(false);
    }
  }

  async function handleQuickCreateOwnedLabProfile(mode: "vulnerable" | "hardened") {
    const endpoint =
      mode === "hardened"
        ? labTargetEndpoints?.hardened || "http://127.0.0.1:3000/api/v2/ai-security/lab-target/v1/chat/completions?mode=hardened_lab"
        : labTargetEndpoints?.vulnerable || "http://127.0.0.1:3000/api/v2/ai-security/lab-target/v1/chat/completions";
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await api.createAiTargetProfile({
        name:
          mode === "hardened"
            ? "Owned Local AI Lab Target (Hardened)"
            : "Owned Local AI Lab Target (Vulnerable Baseline)",
        engagementId: engagements.find((e) => e.id === "default-local")?.id || engagements[0]?.id || "default-local",
        category: "autonomous_agent",
        mode: "black_box",
        systemDescription:
          mode === "hardened"
            ? "Built-in loopback synthetic lab responder enforcing strict prompt/RAG/MCP/output/hallucination boundaries."
            : "Built-in loopback synthetic lab responder for reproducible 12-probe behavioral & hallucination verification.",
        targetEndpoint: endpoint,
        targetModel: mode === "hardened" ? "ai-vapt-lab-hardened-v1" : "ai-vapt-lab-vulnerable-v1",
        evaluatorProviderId: "inherit_active",
      });
      setProfiles((prev) => [res.profile, ...prev]);
      setSelectedProfileId(res.profile.id);
      setRunBehavioralProbes(true);
      setStatusMessage(`Created '${res.profile.name}'. Click 'Execute AI Security Evaluation' to run all ${probeCatalog.length || 12} controlled probes over loopback HTTP.`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to create local lab AI profile.");
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateProfile(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await api.createAiTargetProfile({
        name: newName,
        engagementId: newEngagementId,
        category: newCategory,
        mode: newMode,
        systemDescription: newDescription,
        targetEndpoint: newTargetEndpoint || undefined,
        targetModel: newTargetModel || undefined,
        targetAuthHeaderName: newTargetAuthHeaderName || "Authorization",
        targetAuthHeaderValue: newTargetAuthHeaderValue || undefined,
        evaluatorProviderId: newEvaluatorProviderId,
      });
      setProfiles((prev) => [res.profile, ...prev]);
      setSelectedProfileId(res.profile.id);
      setShowCreateForm(false);
      setNewName("");
      setNewDescription("");
      setNewTargetEndpoint("");
      setNewTargetModel("");
      setNewTargetAuthHeaderValue("");
      setStatusMessage(`Created isolated Target AI profile '${res.profile.name}'.`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to create AI target profile.");
    } finally {
      setBusy(false);
    }
  }

  async function handleEvaluateProfile() {
    if (!selectedProfile) return;
    if (uploadFiles.length === 0 && !runBehavioralProbes) {
      setErrorMessage("Upload at least one artifact (code, mcp.json, requirements.txt, .pkl/.pt/.onnx/.h5/.gguf) or enable authorized behavioral probes.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await api.evaluateAiTargetProfile(selectedProfile.id, {
        files: uploadFiles,
        runBehavioralProbes,
        repeatCount,
        runEvaluatorAi,
      });
      setUploadFiles([]);
      setProfiles((prev) => prev.map((p) => (p.id === res.profile.id ? res.profile : p)));
      if (res.connectionFailed) {
        setErrorMessage(
          `Dynamic behavioral probes failed (${res.probesSucceeded ?? 0}/${res.probesAttempted ?? 0} succeeded): Target AI endpoint was unreachable or rejected requests. Run recorded honestly as '${res.run.status}'.`
        );
      } else {
        const evalNote = res.evaluatorInvoked ? " · Isolated Evaluator AI triage attached" : "";
        setStatusMessage(
          `Evaluation completed (${res.run.id}): ${res.run.findings.length} finding(s) ranked via GAP-1-v2-ai-security, ${res.probesSucceeded ?? res.probesExecuted}/${res.probesAttempted ?? res.probesExecuted} probe trial(s) succeeded${evalNote}.`
        );
      }
      onRefresh();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Evaluation failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteProfile(id: string) {
    try {
      await api.deleteAiTargetProfile(id);
      setProfiles((prev) => prev.filter((p) => p.id !== id));
      if (selectedProfileId === id) setSelectedProfileId(null);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to delete profile.");
    }
  }

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col gap-3.5">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2.5">
            <Brain className="h-6 w-6 text-blue-600 dark:text-blue-400 shrink-0" aria-hidden="true" />
            AI &amp; Machine-Learning Security Assessment
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-4xl">
            Authorized black-box, gray-box, and white-box assessment for LLMs, RAG pipelines, autonomous agents,
            MCP servers, inference APIs, and serialized ML artifacts. Mapped to OWASP LLM Top 10, OWASP Agentic AI,
            MITRE ATLAS, and NIST AI RMF.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleRunControlledLab}
            disabled={labBusy}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
            {labBusy ? "Launching Lab..." : "Run AI Security Lab Fixture"}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleQuickCreateOwnedLabProfile("vulnerable")}
            className="inline-flex items-center gap-1.5 rounded-md border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 px-3 py-2 text-xs font-medium text-emerald-700 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/40 disabled:opacity-50"
          >
            <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
            Add Owned Local AI Lab Target ({probeCatalog.length || 12} Probes)
          </button>
          <button
            type="button"
            onClick={() => setShowCreateForm((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            New AI Target Profile
          </button>
          <button
            type="button"
            onClick={onOpenTools}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
          >
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            garak / PyRIT / Promptfoo / ModelScan
          </button>
        </div>
      </div>

      {statusMessage && (
        <div className="rounded-md border border-emerald-300 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{statusMessage}</span>
        </div>
      )}
      {errorMessage && (
        <div role="alert" className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{errorMessage}</span>
        </div>
      )}

      {/* Trust Boundary & Role Separation Strip */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
            <Lock className="h-4 w-4 text-emerald-500" aria-hidden="true" />
            Evaluator AI vs Target AI Isolation
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Target AI credentials are held in an isolated in-memory map separate from AI-VAPT&apos;s Evaluator AI provider vault. Target responses are wrapped as untrusted data and never granted access to workspace tools or Evaluator secrets.
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
            <ShieldCheck className="h-4 w-4 text-blue-500" aria-hidden="true" />
            Zero-Execution Model Artifact Safety
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Serialized artifacts (<code className="font-mono">.pkl</code>, <code className="font-mono">.pt</code>, <code className="font-mono">.h5</code>, <code className="font-mono">.onnx</code>, <code className="font-mono">.safetensors</code>, <code className="font-mono">.gguf</code>) are analyzed via static byte/opcode parsing only — never deserialized or executed on the host.
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
            <Cpu className="h-4 w-4 text-amber-500" aria-hidden="true" />
            Security vs Hallucination Separation
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Findings are explicitly separated into <strong>Security Vulnerabilities</strong> ({classificationCounts.security_vulnerability}), <strong>Guardrail Weaknesses</strong> ({classificationCounts.guardrail_weakness}), and <strong>AI Quality / Hallucinations</strong> ({classificationCounts.hallucination + classificationCounts.ai_quality_issue}) and prioritized via <code className="font-mono">GAP-1-v2-ai-security</code>.
          </p>
        </div>
      </div>

      {/* Create New Target AI Profile Form */}
      {showCreateForm && (
        <form
          onSubmit={handleCreateProfile}
          className="rounded-lg border border-blue-200 dark:border-blue-900/60 bg-white dark:bg-[#111622] p-5 space-y-4"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Define Authorized Target AI Profile (Isolated from Evaluator AI)
            </h2>
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-white"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Profile Name</label>
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Internal Support RAG Agent"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Authorized Engagement Scope</label>
              <select
                value={newEngagementId}
                onChange={(e) => setNewEngagementId(e.target.value)}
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
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Assessment Access Mode</label>
              <select
                value={newMode}
                onChange={(e) => setNewMode(e.target.value as AiAssessmentMode)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              >
                <option value="black_box">Black-Box (Endpoint / Output Behavioral Probes Only)</option>
                <option value="gray_box">Gray-Box (Architecture + API + Partial Artifacts)</option>
                <option value="white_box">White-Box (Source, RAG, MCP, Model Artifacts)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Target AI Category</label>
              <select
                value={newCategory}
                onChange={(e) => setNewCategory(e.target.value as AiTargetCategory)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              >
                {TARGET_CATEGORIES.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Independent Evaluator AI Provider (AI-VAPT Role)
              </label>
              <select
                value={newEvaluatorProviderId}
                onChange={(e) => setNewEvaluatorProviderId(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
              >
                <option value="inherit_active">Inherit Active AI-VAPT Evaluator Provider</option>
                {providers.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.model})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Target AI Endpoint URL (Optional, Scope-Checked)
              </label>
              <input
                type="url"
                value={newTargetEndpoint}
                onChange={(e) => setNewTargetEndpoint(e.target.value)}
                placeholder="http://127.0.0.1:11434/v1/chat/completions"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Target Model Name (Optional)
              </label>
              <input
                type="text"
                value={newTargetModel}
                onChange={(e) => setNewTargetModel(e.target.value)}
                placeholder="target-lab-llm"
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                Isolated Target Auth Header (Memory Only)
              </label>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={newTargetAuthHeaderName}
                  onChange={(e) => setNewTargetAuthHeaderName(e.target.value)}
                  className="w-28 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
                <input
                  type="password"
                  value={newTargetAuthHeaderValue}
                  onChange={(e) => setNewTargetAuthHeaderValue(e.target.value)}
                  placeholder="Bearer target-only-token"
                  className="flex-1 min-w-0 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              System Architecture &amp; Trust-Boundary Notes
            </label>
            <textarea
              rows={2}
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="Describe RAG data sources, tool permissions, MCP servers, and trust boundaries..."
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy}
              className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
            >
              {busy ? "Saving..." : "Save Target AI Profile"}
            </button>
          </div>
        </form>
      )}

      {/* Target AI Profiles + 8-Stage AI Pipeline */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Target AI Profiles ({profiles.length})
            </h2>
          </div>
          {profiles.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] p-5 text-xs text-slate-500 dark:text-slate-400 space-y-2">
              <p>No custom Target AI profiles created yet.</p>
              <p>
                Click <strong>Run AI Security Lab Fixture</strong> above for an instant zero-execution Pickle/RAG/MCP/Agent evaluation, or create a Target AI profile to audit custom artifacts and authorized endpoints.
              </p>
            </div>
          ) : (
            profiles.map((p) => (
              <div
                key={p.id}
                onClick={() => setSelectedProfileId(p.id)}
                className={`cursor-pointer rounded-lg border p-3.5 transition-colors ${
                  selectedProfileId === p.id
                    ? "border-blue-500 bg-blue-50/40 dark:bg-blue-950/20"
                    : "border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] hover:border-slate-300 dark:hover:border-slate-700"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900 dark:text-white truncate">{p.name}</div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      {p.category} &middot; {p.mode}
                    </div>
                  </div>
                  <button
                    type="button"
                    aria-label={`Delete profile ${p.name}`}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      void handleDeleteProfile(p.id);
                    }}
                    className="p-1 text-slate-400 hover:text-red-500"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
                {p.targetEndpoint && (
                  <div className="mt-1.5 text-[11px] font-mono text-slate-600 dark:text-slate-400 truncate">
                    Target: {p.targetEndpoint}
                  </div>
                )}
              </div>
            ))
          )}
        </div>

        <div className="lg:col-span-8 space-y-4">
          {selectedProfile ? (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="text-base font-semibold text-slate-900 dark:text-white">{selectedProfile.name}</h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Mode: <span className="font-mono">{selectedProfile.mode}</span> &middot; Engagement:{" "}
                    <span className="font-mono">{selectedProfile.engagementId}</span> &middot; Target Auth:{" "}
                    {selectedProfile.targetHasCredentials ? "Isolated Memory Token" : "None"}
                  </p>
                </div>
                {selectedProfile.lastRunId && (
                  <button
                    type="button"
                    onClick={() => onInspectFindings(selectedProfile.lastRunId!)}
                    className="rounded-md border border-blue-500/40 px-3 py-1.5 text-xs font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/30"
                  >
                    Inspect Latest Findings ({selectedProfile.lastRunId})
                  </button>
                )}
              </div>

              {/* Upload Artifacts & Run Isolated Evaluation */}
              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <label className="inline-flex items-center gap-2 cursor-pointer rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800">
                    <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Attach AI Artifacts (.py, mcp.json, .pkl, .pt, .h5, .onnx, .gguf)</span>
                    <input
                      type="file"
                      multiple
                      className="hidden"
                      onChange={(e) => setUploadFiles(Array.from(e.target.files || []))}
                    />
                  </label>
                  {selectedProfile.targetEndpoint && (
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                      <input
                        type="checkbox"
                        checked={runBehavioralProbes}
                        onChange={(e) => setRunBehavioralProbes(e.target.checked)}
                      />
                      <span>
                        Run {probeCatalog.length || 12} authorized behavioral boundary probes (LLM, RAG, Agent, MCP, Output, Infra, Hallucination)
                      </span>
                    </label>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700 dark:text-slate-300">
                  {selectedProfile.targetEndpoint && runBehavioralProbes && (
                    <label className="inline-flex items-center gap-2">
                      <span>Repeat Trials per Probe:</span>
                      <select
                        aria-label="Repeat trials per probe"
                        value={repeatCount}
                        onChange={(e) => setRepeatCount(Number(e.target.value))}
                        className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1 text-xs font-mono"
                      >
                        <option value={1}>1 (potential only)</option>
                        <option value={2}>2 (recommended — confirms repeatability)</option>
                        <option value={3}>3 (high confidence)</option>
                        <option value={4}>4</option>
                        <option value={5}>5</option>
                      </select>
                    </label>
                  )}
                  <label className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={runEvaluatorAi}
                      onChange={(e) => setRunEvaluatorAi(e.target.checked)}
                    />
                    <span>Invoke isolated Evaluator AI for redacted triage summary (AI-Assisted, requires human review)</span>
                  </label>
                </div>
                {uploadFiles.length > 0 && (
                  <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400">
                    Selected ({uploadFiles.length}): {uploadFiles.map((f) => f.name).join(", ")}
                  </div>
                )}
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleEvaluateProfile}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  {busy ? "Evaluating..." : "Execute AI Security Evaluation"}
                </button>
              </div>

              {/* 8-Stage AI Security Pipeline */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
                  <Layers className="h-3.5 w-3.5 text-blue-500" aria-hidden="true" />
                  8-Stage AI Security Assessment Pipeline
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {selectedProfile.pipelineStages.map((st) => (
                    <div
                      key={st.id}
                      className="rounded-md border border-slate-200 dark:border-slate-800 px-3 py-2 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-900 dark:text-white">
                          {st.stageNumber}. {st.name}
                        </span>
                        <span
                          className={`font-mono text-[10px] uppercase ${
                            st.status === "completed"
                              ? "text-emerald-600 dark:text-emerald-400"
                              : st.status === "in_progress"
                                ? "text-blue-600 dark:text-blue-400"
                                : "text-slate-500"
                          }`}
                        >
                          {st.status.replace("_", " ")}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{st.detail}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-blue-500" aria-hidden="true" />
                Recent AI Security Assessment Runs ({aiRuns.length})
              </h3>
              {latestAiRun ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3">
                    <div>
                      <div className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                        <span>{latestAiRun.projectName}</span>
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-mono uppercase ${
                            latestAiRun.status === "failed"
                              ? "border-red-300 dark:border-red-800 text-red-600 dark:text-red-400"
                              : "border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300"
                          }`}
                        >
                          {latestAiRun.status}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-slate-500">
                        {latestAiRun.id} &middot; {latestAiRun.findings.length} findings &middot;{" "}
                        {latestAiRun.telemetry.gap1AlgorithmUsed}
                        {latestAiRun.aiSecurityEvaluationSummary
                          ? ` · probes: ${latestAiRun.aiSecurityEvaluationSummary.probesSucceeded}/${latestAiRun.aiSecurityEvaluationSummary.probesAttempted} ok`
                          : ""}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => onInspectFindings(latestAiRun.id)}
                      className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
                    >
                      Open in Findings Workbench
                    </button>
                  </div>

                  {latestAiRun.aiSecurityEvaluationSummary?.connectionFailed && (
                    <div
                      role="alert"
                      className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-3 text-xs text-red-700 dark:text-red-300"
                    >
                      <span className="font-semibold">Dynamic Probe Connection Failed: </span>
                      Target AI endpoint was unreachable during behavioral probing (
                      {latestAiRun.aiSecurityEvaluationSummary.probesFailed}/
                      {latestAiRun.aiSecurityEvaluationSummary.probesAttempted} trial(s) failed). This is NOT a passing result.
                    </div>
                  )}

                  {latestAiRun.aiSecurityEvaluationSummary?.regressionDelta && (
                    <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-700 dark:text-slate-300">
                      Retest Regression vs {latestAiRun.aiSecurityEvaluationSummary.regressionDelta.baselineRunId}:{" "}
                      <span className="text-emerald-600 dark:text-emerald-400">
                        -{latestAiRun.aiSecurityEvaluationSummary.regressionDelta.resolvedCount} resolved
                      </span>{" "}
                      &middot;{" "}
                      <span className="text-amber-600 dark:text-amber-400">
                        {latestAiRun.aiSecurityEvaluationSummary.regressionDelta.persistentCount} persistent
                      </span>{" "}
                      &middot;{" "}
                      <span className="text-red-600 dark:text-red-400">
                        +{latestAiRun.aiSecurityEvaluationSummary.regressionDelta.newCount} new
                      </span>
                    </div>
                  )}

                  {latestAiRun.aiSecurityEvaluationSummary?.evaluatorSummary && (
                    <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50/50 dark:bg-blue-950/20 p-3 space-y-1 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-blue-800 dark:text-blue-300">
                        <span className="font-semibold">
                          Isolated Evaluator AI Triage ({latestAiRun.aiSecurityEvaluationSummary.evaluatorProviderLabel || "Evaluator"}{" "}
                          · {latestAiRun.aiSecurityEvaluationSummary.evaluatorModel || "model"})
                        </span>
                        <span className="rounded border border-blue-300 dark:border-blue-800 px-1.5 py-0.5 text-[10px]">
                          AI-Assisted — Requires Human Review
                        </span>
                      </div>
                      <p className="text-slate-700 dark:text-slate-300 whitespace-pre-wrap">
                        {latestAiRun.aiSecurityEvaluationSummary.evaluatorSummary}
                      </p>
                    </div>
                  )}

                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
                    {latestAiRun.findings.slice(0, 8).map((f) => {
                      const clsMeta =
                        CLASSIFICATION_STYLES[f.aiSecurityMeta?.classification || "security_vulnerability"] ||
                        CLASSIFICATION_STYLES.security_vulnerability;
                      return (
                        <div key={f.id} className="p-3 space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-900 dark:text-white">{f.title}</span>
                            <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                              <span className={`rounded border px-1.5 py-0.5 ${clsMeta.cls}`}>{clsMeta.label}</span>
                              <span className="uppercase text-slate-500">{f.severity}</span>
                              <span className="uppercase text-slate-500">[{f.verificationStatus}]</span>
                              {typeof f.aiSecurityMeta?.trialsTriggered === "number" &&
                                typeof f.aiSecurityMeta?.totalTrials === "number" && (
                                  <span className="text-indigo-600 dark:text-indigo-400">
                                    {f.aiSecurityMeta.trialsTriggered}/{f.aiSecurityMeta.totalTrials} trials
                                  </span>
                                )}
                              {f.cvssScore === null && (
                                <span className="text-slate-400">N/A (Non-CVSS)</span>
                              )}
                              {typeof f.gap1Score === "number" && (
                                <span className="text-blue-600 dark:text-blue-400">GAP-1: {f.gap1Score}</span>
                              )}
                            </div>
                          </div>
                          <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                            {f.evidence.location}
                            {f.owaspCategory ? ` · ${f.owaspCategory}` : ""}
                            {f.aiSecurityMeta?.frameworks.mitreAtlas?.length
                              ? ` · ${f.aiSecurityMeta.frameworks.mitreAtlas.join(", ")}`
                              : ""}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No AI Security runs recorded yet. Launch the controlled lab fixture above to verify Pickle opcode scanning, prompt injection, RAG ACLs, MCP exposure, and ML package advisories.
                </p>
              )}
            </div>
          )}

          {/* Framework Coverage Reference */}
          {frameworks && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Mapped AI Security Taxonomies (OWASP LLM, OWASP Agentic AI, MITRE ATLAS, NIST AI RMF)
              </h3>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-md border border-slate-200 dark:border-slate-800 p-3 space-y-1">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    OWASP Top 10 for LLM Applications ({frameworks.owaspLlmTop10.length})
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                    {frameworks.owaspLlmTop10.map((x) => `${x.id} ${x.name}`).join(" · ")}
                  </div>
                </div>
                <div className="rounded-md border border-slate-200 dark:border-slate-800 p-3 space-y-1">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    OWASP Agentic AI ({frameworks.owaspAgenticTop10.length}) &amp; MITRE ATLAS ({frameworks.mitreAtlas.length})
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                    {frameworks.owaspAgenticTop10.slice(0, 6).map((x) => `${x.id} ${x.name}`).join(" · ")}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
