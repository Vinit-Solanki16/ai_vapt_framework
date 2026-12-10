import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Bot,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileCode2,
  GitCompare,
  Play,
  Plus,
  RotateCcw,
  Search,
  Send,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import type {
  AiProviderConfig,
  AntigravityReasoningLevel,
  AssistantContextRef,
  AssistantDiagnosticId,
  AssistantDiagnosticResult,
  AssistantPendingChange,
  AssistantPendingOperation,
  AssistantSession,
  AssistantToolCallRecord,
} from "../types/platform";
import { api } from "../lib/api";

interface AssistantViewProps {
  compactDrawer?: boolean;
  context: AssistantContextRef;
  providers: AiProviderConfig[];
  onCloseDrawer?: () => void;
}

export function AssistantView({
  compactDrawer = false,
  context,
  providers,
  onCloseDrawer,
}: AssistantViewProps) {
  const [sessions, setSessions] = useState<AssistantSession[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [sessionSearch, setSessionSearch] = useState("");
  const [viewMode, setViewMode] = useState<"chat" | "changes" | "diagnostics">("chat");

  const [inputText, setInputText] = useState("");
  const [selectedProviderId, setSelectedProviderId] = useState<string>("provider-google-antigravity");
  const [reasoningOverride, setReasoningOverride] = useState<"" | AntigravityReasoningLevel>("");
  const [attachContext, setAttachContext] = useState(true);
  const [streaming, setStreaming] = useState(false);
  const [streamText, setStreamText] = useState("");
  const [liveTools, setLiveTools] = useState<AssistantToolCallRecord[]>([]);
  const [liveMeta, setLiveMeta] = useState<{
    providerLabel: string;
    model: string;
    reasoningLevel?: AntigravityReasoningLevel;
    escalated?: boolean;
    rationale?: string;
    authPath?: string;
  } | null>(null);

  const [changes, setChanges] = useState<AssistantPendingChange[]>([]);
  const [operations, setOperations] = useState<AssistantPendingOperation[]>([]);
  const [showProposeForm, setShowProposeForm] = useState(false);
  const [proposePath, setProposePath] = useState("");
  const [proposeRationale, setProposeRationale] = useState("");
  const [proposeContent, setProposeContent] = useState("");
  const [diagnostics, setDiagnostics] = useState<
    Array<{ id: AssistantDiagnosticId; label: string; commandSummary: string }>
  >([]);
  const [diagResult, setDiagResult] = useState<AssistantDiagnosticResult | null>(null);
  const [diagBusyId, setDiagBusyId] = useState<AssistantDiagnosticId | null>(null);

  const [expandedToolsMsgId, setExpandedToolsMsgId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const feedEndRef = useRef<HTMLDivElement | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [sessRes, chgRes, opRes, diagRes] = await Promise.all([
        api.getAssistantSessions(),
        api.getAssistantChanges(),
        api.getAssistantOperations(),
        api.getAssistantDiagnostics(),
      ]);
      setSessions(sessRes.sessions);
      setChanges(chgRes.changes);
      setOperations(opRes.operations || []);
      setDiagnostics(diagRes.diagnostics);
      setActiveSessionId((prev) => prev || sessRes.sessions[0]?.id || null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Assistant state.");
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    feedEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [streamText, activeSessionId, sessions.length]);

  const activeSession = useMemo(
    () => sessions.find((s) => s.id === activeSessionId) || null,
    [sessions, activeSessionId]
  );

  const filteredSessions = useMemo(() => {
    const q = sessionSearch.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(
      (s) =>
        s.title.toLowerCase().includes(q) ||
        s.messages.some((m) => m.content.toLowerCase().includes(q))
    );
  }, [sessions, sessionSearch]);

  const pendingChangesCount = useMemo(
    () =>
      changes.filter((c) => c.status === "pending_approval").length +
      operations.filter((o) => o.status === "pending_approval").length,
    [changes, operations]
  );

  async function ensureSession(): Promise<string> {
    if (activeSessionId) return activeSessionId;
    const created = await api.createAssistantSession({
      title: "AI-VAPT Assistant Session",
      providerId: selectedProviderId,
      reasoningLevelOverride: reasoningOverride || undefined,
    });
    setSessions((prev) => [created.session, ...prev]);
    setActiveSessionId(created.session.id);
    return created.session.id;
  }

  async function handleNewSession() {
    setError(null);
    const created = await api.createAssistantSession({
      title: "AI-VAPT Assistant Session",
      providerId: selectedProviderId,
      reasoningLevelOverride: reasoningOverride || undefined,
    });
    setSessions((prev) => [created.session, ...prev]);
    setActiveSessionId(created.session.id);
    setViewMode("chat");
  }

  async function handleDeleteSession(id: string) {
    await api.deleteAssistantSession(id);
    setSessions((prev) => prev.filter((s) => s.id !== id));
    if (activeSessionId === id) setActiveSessionId(null);
  }

  async function handleSend(e?: FormEvent, presetPrompt?: string) {
    if (e) e.preventDefault();
    const prompt = (presetPrompt ?? inputText).trim();
    if (!prompt || streaming) return;

    setError(null);
    setNotice(null);
    setInputText("");
    setStreaming(true);
    setStreamText("");
    setLiveTools([]);
    setLiveMeta(null);

    try {
      const sid = await ensureSession();
      // Optimistically show user message
      const optimisticUser = {
        id: `local-${Date.now()}`,
        role: "user" as const,
        content: prompt,
        createdAt: new Date().toISOString(),
      };
      setSessions((prev) =>
        prev.map((s) =>
          s.id === sid ? { ...s, messages: [...s.messages, optimisticUser] } : s
        )
      );

      const ctrl = new AbortController();
      abortRef.current = ctrl;

      await api.streamAssistantMessage(
        sid,
        {
          message: prompt,
          context: attachContext ? context : undefined,
          providerId: selectedProviderId,
          reasoningLevelOverride: reasoningOverride || undefined,
        },
        {
          onToolStart: (tool) => {
            setLiveTools((prev) => [...prev, tool]);
          },
          onToolDone: (tool) => {
            setLiveTools((prev) => prev.map((t) => (t.id === tool.id ? tool : t)));
          },
          onReasoningMeta: (meta) => setLiveMeta(meta),
          onToken: (chunk) => setStreamText((prev) => prev + chunk),
          onChangeProposed: (change) => {
            setChanges((prev) => [change, ...prev.filter((c) => c.id !== change.id)]);
            setNotice(
              `Assistant proposed a diff (${change.id}) for ${change.affectedFiles.join(", ")}. Review and approve before any write occurs.`
            );
          },
          onOperationProposed: (op) => {
            setOperations((prev) => [op, ...prev.filter((o) => o.id !== op.id)]);
            setNotice(
              `Assistant proposed an approval-gated operation (${op.id}: ${op.operationType}). Review and click Approve & Execute to run it.`
            );
          },
          onDone: ({ message, sessionTitle }) => {
            setSessions((prev) =>
              prev.map((s) =>
                s.id === sid
                  ? {
                      ...s,
                      title: sessionTitle || s.title,
                      messages: [...s.messages, message],
                    }
                  : s
              )
            );
            setStreamText("");
            setLiveTools([]);
          },
          onError: (msg) => setError(msg),
        },
        ctrl.signal
      );
    } catch (err) {
      if ((err as Error).name !== "AbortError") {
        setError(err instanceof Error ? err.message : "Assistant request failed.");
      }
    } finally {
      setStreaming(false);
      abortRef.current = null;
    }
  }

  async function handleCancelStream() {
    abortRef.current?.abort();
    if (activeSessionId) {
      await api.cancelAssistantStream(activeSessionId).catch(() => undefined);
    }
    setStreaming(false);
  }

  async function handleProposeChange(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const sid = activeSessionId || "manual";
      const res = await api.proposeAssistantChange({
        sessionId: sid,
        filePath: proposePath,
        proposedContent: proposeContent,
        rationale: proposeRationale,
      });
      setChanges((prev) => [res.change, ...prev]);
      setShowProposeForm(false);
      setProposePath("");
      setProposeRationale("");
      setProposeContent("");
      setNotice(`Proposed unified diff (${res.change.id}) for '${res.change.filePath}'. Review and approve before any file write occurs.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not propose change.");
    }
  }

  async function handleChangeAction(id: string, action: "approve" | "reject" | "rollback") {
    setError(null);
    setNotice(null);
    try {
      const res =
        action === "approve"
          ? await api.approveAssistantChange(id)
          : action === "reject"
            ? await api.rejectAssistantChange(id)
            : await api.rollbackAssistantChange(id);
      setChanges((prev) => prev.map((c) => (c.id === id ? res.change : c)));
      setNotice(
        action === "approve"
          ? `Approved and applied change to '${res.change.filePath}'. Rollback snapshot preserved.`
          : action === "rollback"
            ? `Rolled back '${res.change.filePath}' to exact pre-change snapshot.`
            : `Rejected change proposal '${res.change.id}'.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} change.`);
    }
  }

  async function handleOperationAction(id: string, action: "approve" | "reject") {
    setError(null);
    setNotice(null);
    try {
      const res =
        action === "approve"
          ? await api.approveAssistantOperation(id)
          : await api.rejectAssistantOperation(id);
      setOperations((prev) => prev.map((o) => (o.id === id ? res.operation : o)));
      setNotice(
        action === "approve"
          ? res.operation.resultSummary || `Executed approved operation '${res.operation.title}'.`
          : `Rejected operation '${res.operation.title}'.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} operation.`);
    }
  }

  async function handleRunDiagnostic(id: AssistantDiagnosticId) {
    setDiagBusyId(id);
    setError(null);
    try {
      const res = await api.runAssistantDiagnostic(id);
      setDiagResult(res.result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Diagnostic run failed.");
    } finally {
      setDiagBusyId(null);
    }
  }

  const quickPrompts = [
    "Inspect live AI-VAPT runtime readiness and Google Antigravity Google Auth status",
    "Summarize recent assessment runs, findings, and GAP-1/GAP-2 telemetry",
    "Inspect Security Tool Manager AI security tools and authorized engagements",
  ];

  return (
    <div className={`flex flex-col ${compactDrawer ? "h-full" : "min-h-[75vh]"} gap-4`}>
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="min-w-0">
          <h2 className={`${compactDrawer ? "text-base" : "text-xl"} font-bold text-slate-900 dark:text-white flex items-center gap-2`}>
            <Bot className="h-5 w-5 text-blue-600 dark:text-blue-400 shrink-0" aria-hidden="true" />
            <span>AI-VAPT Application Assistant</span>
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Workspace-aware inspector · Read-only by default · Approval-gated unified diffs &amp; rollback
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setViewMode("chat")}
            className={`rounded-md px-2.5 py-1.5 text-xs font-medium ${
              viewMode === "chat"
                ? "bg-blue-600 text-white"
                : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            }`}
          >
            Chat
          </button>
          <button
            type="button"
            onClick={() => setViewMode("changes")}
            className={`rounded-md px-2.5 py-1.5 text-xs font-medium inline-flex items-center gap-1 ${
              viewMode === "changes"
                ? "bg-blue-600 text-white"
                : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            }`}
          >
            <GitCompare className="h-3.5 w-3.5" aria-hidden="true" />
            Changes{pendingChangesCount > 0 ? ` (${pendingChangesCount})` : ""}
          </button>
          <button
            type="button"
            onClick={() => setViewMode("diagnostics")}
            className={`rounded-md px-2.5 py-1.5 text-xs font-medium inline-flex items-center gap-1 ${
              viewMode === "diagnostics"
                ? "bg-blue-600 text-white"
                : "text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            }`}
          >
            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
            Diagnostics
          </button>
          {compactDrawer && onCloseDrawer && (
            <button
              type="button"
              aria-label="Close Assistant drawer"
              onClick={onCloseDrawer}
              className="ml-1 rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="rounded-md border border-emerald-300 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-300">
          {notice}
        </div>
      )}
      {error && (
        <div role="alert" className="rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {/* CHAT MODE */}
      {viewMode === "chat" && (
        <div className={`flex-1 grid grid-cols-1 ${compactDrawer ? "" : "lg:grid-cols-12"} gap-4 min-h-0`}>
          {/* Sessions Sidebar (Full Workspace Mode) */}
          {!compactDrawer && (
            <div className="lg:col-span-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3 flex flex-col gap-2.5">
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-2.5" aria-hidden="true" />
                  <input
                    type="text"
                    value={sessionSearch}
                    onChange={(e) => setSessionSearch(e.target.value)}
                    placeholder="Search sessions..."
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] pl-8 pr-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                  />
                </div>
                <button
                  type="button"
                  onClick={handleNewSession}
                  aria-label="New Assistant session"
                  className="rounded-md bg-blue-600 p-1.5 text-white hover:bg-blue-700"
                >
                  <Plus className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
              <div className="flex-1 overflow-y-auto space-y-1 max-h-[520px]">
                {filteredSessions.length === 0 ? (
                  <p className="text-xs text-slate-500 p-2">No sessions yet. Ask a question to begin.</p>
                ) : (
                  filteredSessions.map((s) => (
                    <div
                      key={s.id}
                      onClick={() => setActiveSessionId(s.id)}
                      className={`group flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-xs cursor-pointer ${
                        s.id === activeSessionId
                          ? "bg-blue-50 dark:bg-blue-950/30 text-blue-700 dark:text-blue-300 font-medium"
                          : "text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60"
                      }`}
                    >
                      <span className="truncate">{s.title}</span>
                      <button
                        type="button"
                        aria-label={`Delete session ${s.title}`}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          void handleDeleteSession(s.id);
                        }}
                        className="opacity-0 group-hover:opacity-100 text-slate-400 hover:text-red-500"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* Conversation Panel */}
          <div
            className={`${
              compactDrawer ? "" : "lg:col-span-9"
            } rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] flex flex-col min-h-[420px] overflow-hidden`}
          >
            {/* Routing & Context Controls */}
            <div className="border-b border-slate-200 dark:border-slate-800 px-3 py-2 flex flex-wrap items-center justify-between gap-2 bg-slate-50 dark:bg-[#0B0E14] text-xs">
              <div className="flex flex-wrap items-center gap-2 min-w-0 max-w-full">
                <select
                  aria-label="Assistant AI Provider"
                  value={selectedProviderId}
                  onChange={(e) => setSelectedProviderId(e.target.value)}
                  className="max-w-full min-w-0 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1 text-[11px] font-mono text-slate-800 dark:text-slate-200"
                >
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.model})
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Hydrogen Reasoning Level"
                  value={reasoningOverride}
                  onChange={(e) => setReasoningOverride(e.target.value as "" | AntigravityReasoningLevel)}
                  className="max-w-full min-w-0 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-2 py-1 text-[11px] font-mono text-slate-800 dark:text-slate-200"
                >
                  <option value="">Reasoning: Auto (Low default)</option>
                  <option value="low">Reasoning: Low</option>
                  <option value="medium">Reasoning: Medium</option>
                  <option value="high">Reasoning: High</option>
                  <option value="xhigh">Reasoning: XHigh</option>
                </select>
              </div>
              <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400">
                <input
                  type="checkbox"
                  checked={attachContext}
                  onChange={(e) => setAttachContext(e.target.checked)}
                />
                <span>
                  Attach context ({context.activeTab || "workspace"}
                  {context.selectedRunId ? ` · ${context.selectedRunId}` : ""})
                </span>
              </label>
            </div>

            {/* Messages Feed */}
            <div className="flex-1 overflow-y-auto p-4 space-y-4 max-h-[520px]">
              {(!activeSession || activeSession.messages.length === 0) && !streaming && (
                <div className="space-y-3 py-4">
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Ask anything about AI-VAPT&apos;s codebase, live runtime diagnostics, GAP-1/GAP-2 telemetry,
                    findings, AI Security assessments, or Google Antigravity Google Authentication.
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {quickPrompts.map((qp) => (
                      <button
                        key={qp}
                        type="button"
                        onClick={() => void handleSend(undefined, qp)}
                        className="rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] px-3 py-1.5 text-left text-xs text-slate-700 dark:text-slate-300 hover:border-blue-500"
                      >
                        {qp}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {activeSession?.messages.map((m) => (
                <div
                  key={m.id}
                  className={`rounded-lg p-3.5 text-xs space-y-2 ${
                    m.role === "user"
                      ? "bg-blue-600 text-white ml-8"
                      : "border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] text-slate-800 dark:text-slate-200 mr-4"
                  }`}
                >
                  {m.role === "assistant" && (
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800 pb-1.5">
                      <span className="inline-flex items-center gap-1.5">
                        <Cpu className="h-3 w-3 text-blue-500" aria-hidden="true" />
                        {m.providerLabel || "Assistant"} &middot; {m.model || "workspace"}
                        {m.reasoningLevel ? ` · reasoning:${m.reasoningLevel}` : ""}
                        {m.escalatedReasoning ? " (escalated)" : ""}
                        {m.streamMode ? ` · ${m.streamMode}` : ""}
                        {m.agenticRounds && m.agenticRounds > 1 ? ` · ${m.agenticRounds} rounds` : ""}
                      </span>
                      <span>
                        {(m.promptTokens || 0) + (m.completionTokens || 0) > 0
                          ? `${((m.promptTokens || 0) + (m.completionTokens || 0)).toLocaleString()} tok`
                          : `${m.toolCalls?.length || 0} tools`}
                        {m.redactionsApplied ? ` · ${m.redactionsApplied} redacted` : ""}
                      </span>
                    </div>
                  )}

                  {m.role === "assistant" && m.toolCalls && m.toolCalls.length > 0 && (
                    <div>
                      <button
                        type="button"
                        onClick={() => setExpandedToolsMsgId(expandedToolsMsgId === m.id ? null : m.id)}
                        className="inline-flex items-center gap-1 text-[11px] font-mono text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        {expandedToolsMsgId === m.id ? (
                          <ChevronDown className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="h-3 w-3" aria-hidden="true" />
                        )}
                        Inspect {m.toolCalls.length} workspace tool call(s)
                      </button>
                      {expandedToolsMsgId === m.id && (
                        <div className="mt-1.5 space-y-1 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-2 font-mono text-[11px]">
                          {m.toolCalls.map((tc) => (
                            <div key={tc.id} className="text-slate-600 dark:text-slate-400">
                              {tc.round ? <span className="text-blue-600 dark:text-blue-400">[R{tc.round}] </span> : null}
                              <span className="text-emerald-600 dark:text-emerald-400">[{tc.status}]</span>{" "}
                              <span className="text-slate-900 dark:text-slate-200">{tc.toolName}</span> (
                              {tc.inputSummary}) — {tc.durationMs}ms
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  <div className="whitespace-pre-wrap leading-relaxed">{m.content}</div>

                  {m.role === "assistant" && m.referencedFiles && m.referencedFiles.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[10px] font-mono text-slate-500">
                      <FileCode2 className="h-3 w-3" aria-hidden="true" />
                      {m.referencedFiles.map((rf) => (
                        <span
                          key={rf}
                          className="rounded border border-slate-200 dark:border-slate-700 px-1.5 py-0.5 bg-white dark:bg-[#111622]"
                        >
                          {rf}
                        </span>
                      ))}
                    </div>
                  )}

                  {m.role === "assistant" && m.proposedChangeIds && m.proposedChangeIds.length > 0 && (
                    <div className="pt-2 space-y-2">
                      {m.proposedChangeIds.map((cid) => {
                        const ch = changes.find((item) => item.id === cid);
                        if (!ch) return null;
                        return (
                          <div
                            key={ch.id}
                            className="rounded-md border border-blue-300 dark:border-blue-900/70 bg-white dark:bg-[#111622] p-3 space-y-2"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="min-w-0">
                                <span className="font-mono text-[11px] font-semibold text-slate-900 dark:text-white">
                                  Proposed Diff: {ch.affectedFiles.join(", ")}
                                </span>
                                <span className="ml-2 text-[10px] font-mono uppercase text-blue-600 dark:text-blue-400">
                                  [{ch.status.replace("_", " ")}]
                                </span>
                                {ch.staleConflict && (
                                  <span className="ml-1.5 rounded border border-red-300 dark:border-red-800 px-1.5 py-0.5 text-[10px] font-mono text-red-600 dark:text-red-400">
                                    STALE CONFLICT
                                  </span>
                                )}
                              </div>
                              <div className="flex items-center gap-1.5">
                                {ch.status === "pending_approval" && (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() => void handleChangeAction(ch.id, "approve")}
                                      className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                                    >
                                      <Check className="h-3 w-3" aria-hidden="true" />
                                      Approve &amp; Apply
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => void handleChangeAction(ch.id, "reject")}
                                      className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                                    >
                                      Reject
                                    </button>
                                  </>
                                )}
                                {ch.status === "applied" && (
                                  <button
                                    type="button"
                                    onClick={() => void handleChangeAction(ch.id, "rollback")}
                                    className="inline-flex items-center gap-1 rounded border border-amber-500/60 px-2 py-1 text-[11px] font-medium text-amber-700 dark:text-amber-400 hover:bg-amber-50 dark:hover:bg-amber-950/30"
                                  >
                                    <RotateCcw className="h-3 w-3" aria-hidden="true" />
                                    Rollback
                                  </button>
                                )}
                              </div>
                            </div>
                            <p className="text-[11px] text-slate-500 dark:text-slate-400">{ch.rationale}</p>
                            <pre className="overflow-x-auto rounded border border-slate-200 dark:border-slate-800 bg-slate-950 p-2.5 text-[10px] font-mono text-slate-200 max-h-40">
                              {ch.unifiedDiff}
                            </pre>
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {m.role === "assistant" && m.proposedOperationIds && m.proposedOperationIds.length > 0 && (
                    <div className="pt-2 space-y-2">
                      {m.proposedOperationIds.map((oid) => {
                        const op = operations.find((item) => item.id === oid);
                        if (!op) return null;
                        return (
                          <div
                            key={op.id}
                            className="rounded-md border border-emerald-300 dark:border-emerald-900/70 bg-white dark:bg-[#111622] p-3 space-y-2"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div>
                                <span className="font-mono text-[11px] font-semibold text-slate-900 dark:text-white">
                                  Operation ({op.operationType}): {op.title}
                                </span>
                                <span className="ml-2 text-[10px] font-mono uppercase text-blue-600 dark:text-blue-400">
                                  [{op.status.replace("_", " ")}]
                                </span>
                              </div>
                              {op.status === "pending_approval" && (
                                <div className="flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => void handleOperationAction(op.id, "approve")}
                                    className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                                  >
                                    <Check className="h-3 w-3" aria-hidden="true" />
                                    Approve &amp; Execute
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => void handleOperationAction(op.id, "reject")}
                                    className="rounded border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                                  >
                                    Reject
                                  </button>
                                </div>
                              )}
                            </div>
                            <p className="text-[11px] text-slate-500 dark:text-slate-400">{op.rationale}</p>
                            {op.resultSummary && (
                              <div className="text-[11px] font-mono text-emerald-700 dark:text-emerald-300">
                                {op.resultSummary}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              ))}

              {/* Live Streaming Proof-of-Work Trace */}
              {streaming && (
                <div className="rounded-lg border border-blue-300 dark:border-blue-900/60 bg-blue-50/40 dark:bg-blue-950/20 p-3.5 text-xs space-y-2">
                  <div className="flex items-center justify-between text-[11px] font-mono text-blue-700 dark:text-blue-300">
                    <span>
                      {liveMeta
                        ? `${liveMeta.providerLabel} · ${liveMeta.model} (reasoning: ${liveMeta.reasoningLevel || "low"})`
                        : "Inspecting workspace & runtime..."}
                    </span>
                    <button
                      type="button"
                      onClick={handleCancelStream}
                      className="inline-flex items-center gap-1 rounded border border-red-400/50 px-2 py-0.5 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                    >
                      <Square className="h-2.5 w-2.5" aria-hidden="true" />
                      Stop
                    </button>
                  </div>
                  {liveTools.length > 0 && (
                    <div className="space-y-1 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      {liveTools.map((t) => (
                        <div key={t.id}>
                          [{t.status}] {t.toolName} ({t.inputSummary})
                        </div>
                      ))}
                    </div>
                  )}
                  {streamText && (
                    <div className="whitespace-pre-wrap text-slate-900 dark:text-slate-100 leading-relaxed">
                      {streamText}
                    </div>
                  )}
                </div>
              )}
              <div ref={feedEndRef} />
            </div>

            {/* Composer */}
            <form
              onSubmit={handleSend}
              className="border-t border-slate-200 dark:border-slate-800 p-3 flex items-center gap-2 bg-white dark:bg-[#111622]"
            >
              <input
                type="text"
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder="Ask AI-VAPT Assistant about code, findings, readiness, or Antigravity..."
                className="flex-1 min-w-0 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={streaming || !inputText.trim()}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                Send
              </button>
            </form>
          </div>
        </div>
      )}

      {/* PENDING CHANGES & ROLLBACK MODE */}
      {viewMode === "changes" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-600 dark:text-slate-400">
              All workspace modifications require an explicit unified diff proposal, operator approval, and retain a pre-change rollback snapshot. Secret files (<code className="font-mono">.env</code>, vaults, tokens) are permanently blocked.
            </p>
            <button
              type="button"
              onClick={() => setShowProposeForm((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              Propose File Change
            </button>
          </div>

          {showProposeForm && (
            <form
              onSubmit={handleProposeChange}
              className="rounded-lg border border-blue-200 dark:border-blue-900/60 bg-white dark:bg-[#111622] p-4 space-y-3"
            >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Workspace-Relative File Path
                  </label>
                  <input
                    type="text"
                    required
                    value={proposePath}
                    onChange={(e) => setProposePath(e.target.value)}
                    placeholder="docs/ai-vapt-note.md"
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] px-3 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Rationale
                  </label>
                  <input
                    type="text"
                    required
                    value={proposeRationale}
                    onChange={(e) => setProposeRationale(e.target.value)}
                    placeholder="Document verified engagement policy update"
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Proposed File Content
                </label>
                <textarea
                  rows={5}
                  required
                  value={proposeContent}
                  onChange={(e) => setProposeContent(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowProposeForm(false)}
                  className="rounded-md border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-600 dark:text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
                >
                  Compute Unified Diff &amp; Queue for Approval
                </button>
              </div>
            </form>
          )}

          {changes.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 p-6 text-center text-xs text-slate-500">
              No pending or historical workspace change proposals.
            </div>
          ) : (
            <div className="space-y-3">
              {changes.map((c) => (
                <div
                  key={c.id}
                  className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                        {c.affectedFiles.length > 1
                          ? `${c.filePath} (+${c.affectedFiles.length - 1} more)`
                          : c.filePath}
                      </span>
                      <span className="ml-2 text-[11px] font-mono uppercase text-blue-600 dark:text-blue-400">
                        [{c.status.replace("_", " ")}]
                      </span>
                      {c.staleConflict && (
                        <span className="ml-2 rounded border border-red-300 dark:border-red-800 px-1.5 py-0.5 text-[10px] font-mono text-red-600 dark:text-red-400">
                          STALE CONFLICT (409)
                        </span>
                      )}
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{c.rationale}</p>
                      <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                        Files: {c.affectedFiles.join(", ")}
                        {c.originalSha256 ? ` · base sha256: ${c.originalSha256.slice(0, 12)}` : ""}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {c.status === "pending_approval" && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleChangeAction(c.id, "approve")}
                            className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-700"
                          >
                            <Check className="h-3.5 w-3.5" aria-hidden="true" />
                            Approve &amp; Apply
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleChangeAction(c.id, "reject")}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            Reject
                          </button>
                        </>
                      )}
                      {c.status === "applied" && (
                        <button
                          type="button"
                          onClick={() => void handleChangeAction(c.id, "rollback")}
                          className="inline-flex items-center gap-1 rounded-md border border-amber-500/60 px-2.5 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 hover:bg-amber-50 dark:hover:bg-amber-950/30"
                        >
                          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                          Rollback Snapshot
                        </button>
                      )}
                    </div>
                  </div>
                  {c.staleConflict && (
                    <div className="rounded border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-2.5 py-1.5 text-[11px] text-red-700 dark:text-red-300">
                      Target file changed on disk since this proposal was generated. Re-propose against the current file content before applying.
                    </div>
                  )}
                  {c.protectedPathWarning && (
                    <div className="rounded border border-amber-300 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-300">
                      {c.protectedPathWarning}
                    </div>
                  )}
                  <pre className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-slate-200 max-h-56">
                    {c.unifiedDiff}
                  </pre>
                </div>
              ))}
            </div>
          )}

          {/* Approval-Gated Application Operations Queue */}
          <div className="pt-2 space-y-3 border-t border-slate-200 dark:border-slate-800">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
              Approval-Gated Application Operations ({operations.length})
            </h3>
            {operations.length === 0 ? (
              <p className="text-xs text-slate-500">
                No application operations queued yet. The Assistant can propose creating/updating engagements, running offline lab fixtures, or running allowlisted diagnostics — all require your explicit approval before execution.
              </p>
            ) : (
              <div className="space-y-2.5">
                {operations.map((op) => (
                  <div
                    key={op.id}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3.5 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                          {op.title}
                        </span>
                        <span className="ml-2 font-mono text-[10px] text-slate-500">
                          {op.operationType} &middot; [{op.status}]
                        </span>
                      </div>
                      {op.status === "pending_approval" && (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => void handleOperationAction(op.id, "approve")}
                            className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700"
                          >
                            <Check className="h-3.5 w-3.5" aria-hidden="true" />
                            Approve &amp; Execute
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleOperationAction(op.id, "reject")}
                            className="rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400">{op.rationale}</p>
                    <pre className="overflow-x-auto rounded bg-slate-950 p-2 text-[10px] font-mono text-slate-300 max-h-28">
                      {JSON.stringify(op.payload, null, 2)}
                    </pre>
                    {op.resultSummary && (
                      <div className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400">
                        Result: {op.resultSummary}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ALLOWLISTED DIAGNOSTICS MODE */}
      {viewMode === "diagnostics" && (
        <div className="space-y-4">
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Strictly allowlisted, non-destructive local verification commands (zero arbitrary shell execution).
          </p>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {diagnostics.map((d) => (
              <div
                key={d.id}
                className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-3.5 flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900 dark:text-white">{d.label}</div>
                  <div className="text-[11px] font-mono text-slate-500 truncate">{d.commandSummary}</div>
                </div>
                <button
                  type="button"
                  disabled={diagBusyId !== null}
                  onClick={() => void handleRunDiagnostic(d.id)}
                  className="inline-flex items-center gap-1 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50 shrink-0"
                >
                  <Play className="h-3 w-3" aria-hidden="true" />
                  {diagBusyId === d.id ? "Running..." : "Run"}
                </button>
              </div>
            ))}
          </div>
          {diagResult && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-4 space-y-2">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="font-semibold text-slate-900 dark:text-white">{diagResult.label}</span>
                <span className={diagResult.ok ? "text-emerald-600 dark:text-emerald-400" : "text-red-500"}>
                  {diagResult.ok ? "PASSED" : `FAILED (exit ${diagResult.exitCode})`} &middot; {diagResult.durationMs}ms
                </span>
              </div>
              <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 text-[11px] font-mono text-slate-200 max-h-64 whitespace-pre-wrap">
                {diagResult.stdout || diagResult.stderr || "(no output)"}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
