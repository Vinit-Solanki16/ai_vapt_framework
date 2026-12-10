import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Activity,
  Bot,
  Brain,
  FileBarChart2,
  FolderLock,
  LayoutDashboard,
  Lock,
  Menu,
  Moon,
  Plus,
  ScanSearch,
  Shield,
  SlidersHorizontal,
  Sun,
  Wrench,
  X,
} from "lucide-react";
import type {
  AgentRoleConfig,
  AiProviderConfig,
  AssessmentDomain,
  AssessmentRun,
  AuthSessionInfo,
  ConfidentialityConfig,
  DisclosureSubmission,
  EngagementRecord,
  ReadinessResponse,
} from "./types/platform";
import { api, setSessionBearerToken } from "./lib/api";
import { OverviewView } from "./components/OverviewView";
import { LiveOperationsView } from "./components/LiveOperationsView";
import { AssessmentStudioView } from "./components/AssessmentStudioView";
import { FindingsWorkbenchView } from "./components/FindingsWorkbenchView";
import { BugBountyView } from "./components/BugBountyView";
import { ReportsAndDiffView } from "./components/ReportsAndDiffView";
import { AiAndReadinessView } from "./components/AiAndReadinessView";
import { ToolManagerView } from "./components/ToolManagerView";
import { AiSecurityView } from "./components/AiSecurityView";
import { AssistantView } from "./components/AssistantView";

export type NavTab =
  | "overview"
  | "live"
  | "assess"
  | "ai_security"
  | "tools"
  | "findings"
  | "engagements"
  | "reports"
  | "assistant"
  | "ai";

const NAV_ITEMS: Array<{ id: NavTab; label: string; breadcrumb: string }> = [
  { id: "overview", label: "Overview", breadcrumb: "Security Posture Overview" },
  { id: "live", label: "Live Operations", breadcrumb: "Live Assessment Operations Center" },
  { id: "assess", label: "Assessments", breadcrumb: "New Security Assessment" },
  { id: "ai_security", label: "AI Security", breadcrumb: "AI & Machine-Learning Security Assessment" },
  { id: "tools", label: "Security Tools", breadcrumb: "Security Tool Manager & Report Import" },
  { id: "findings", label: "Findings", breadcrumb: "Findings & Evidence Workbench" },
  { id: "engagements", label: "Engagements", breadcrumb: "Engagements & 8-Stage Bug Bounty" },
  { id: "reports", label: "Reports & SBOM", breadcrumb: "Reports, SBOM & Run Diff" },
  { id: "assistant", label: "Assistant", breadcrumb: "AI-VAPT Application Assistant" },
  { id: "ai", label: "AI & Readiness", breadcrumb: "AI Providers, Auth & Readiness" },
];

function parseInitialNavigation(): { tab: NavTab; runId: string | null } {
  const params = new URLSearchParams(window.location.search);
  const rawTab = params.get("tab") as NavTab | null;
  const runId = params.get("run");
  const validTabs = new Set<NavTab>([
    "overview",
    "live",
    "assess",
    "ai_security",
    "tools",
    "findings",
    "engagements",
    "reports",
    "assistant",
    "ai",
  ]);
  if (rawTab && validTabs.has(rawTab)) {
    return { tab: rawTab, runId };
  }
  if (runId) {
    return { tab: "live", runId };
  }
  return { tab: "overview", runId: null };
}

function NavIcon({ id }: { id: NavTab }) {
  switch (id) {
    case "overview":
      return <LayoutDashboard className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "live":
      return <Activity className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "assess":
      return <ScanSearch className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "ai_security":
      return <Brain className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "tools":
      return <Wrench className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "findings":
      return <Shield className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "engagements":
      return <FolderLock className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "reports":
      return <FileBarChart2 className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "assistant":
      return <Bot className="h-4 w-4 shrink-0" aria-hidden="true" />;
    case "ai":
      return <SlidersHorizontal className="h-4 w-4 shrink-0" aria-hidden="true" />;
  }
}

export default function App() {
  const initialNav = parseInitialNavigation();
  const [activeTab, setActiveTab] = useState<NavTab>(initialNav.tab);
  const [selectedDomain, setSelectedDomain] = useState<AssessmentDomain>("source_code");
  const [selectedEngagementId, setSelectedEngagementId] = useState<string>("default-local");
  const [selectedRunFilter, setSelectedRunFilter] = useState<string | "all">("all");
  const [selectedLiveRunId, setSelectedLiveRunId] = useState<string | null>(initialNav.runId);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [assistantDrawerOpen, setAssistantDrawerOpen] = useState(false);
  const [isDark, setIsDark] = useState(true);

  const [authStatus, setAuthStatus] = useState<AuthSessionInfo | null>(null);
  const [authPasscode, setAuthPasscode] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authSubmitting, setAuthSubmitting] = useState(false);

  const [runs, setRuns] = useState<AssessmentRun[]>([]);
  const [engagements, setEngagements] = useState<EngagementRecord[]>([]);
  const [disclosures, setDisclosures] = useState<DisclosureSubmission[]>([]);
  const [providers, setProviders] = useState<AiProviderConfig[]>([]);
  const [agentRoles, setAgentRoles] = useState<AgentRoleConfig[]>([]);
  const [confidentiality, setConfidentiality] = useState<ConfidentialityConfig | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
  }, [isDark]);

  // Persist active tab and monitored run ID in URL query params so page refresh reconnects cleanly
  useEffect(() => {
    const url = new URL(window.location.href);
    url.searchParams.set("tab", activeTab);
    if (activeTab === "live" && selectedLiveRunId) {
      url.searchParams.set("run", selectedLiveRunId);
    } else {
      url.searchParams.delete("run");
    }
    window.history.replaceState({}, "", url.toString());
  }, [activeTab, selectedLiveRunId]);

  const refreshAll = useCallback(async () => {
    try {
      const auth = await api.getAuthStatus();
      setAuthStatus(auth);

      if (auth.authEnforced && !auth.authenticated) {
        setLoading(false);
        return;
      }

      const [runsRes, engRes, discRes, aiRes, readyRes] = await Promise.all([
        api.getRuns(),
        api.getEngagements(),
        api.getDisclosures(),
        api.getAiProviders(),
        api.getReadiness(),
      ]);
      setRuns(runsRes.runs);
      setEngagements(engRes.engagements);
      setDisclosures(discRes.disclosures);
      setProviders(aiRes.providers);
      setAgentRoles(aiRes.agentRoles || []);
      setConfidentiality(aiRes.confidentiality);
      setReadiness(readyRes);
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Could not connect to AI-VAPT API.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  async function handleOperatorLogin(e: FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthSubmitting(true);
    try {
      if (authStatus?.bootstrapRequired) {
        const res = await api.bootstrapAdmin(authPasscode, true);
        setSessionBearerToken(res.token);
      } else {
        const res = await api.loginOperator(authPasscode);
        setSessionBearerToken(res.token);
      }
      setAuthPasscode("");
      setLoading(true);
      await refreshAll();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setAuthSubmitting(false);
    }
  }

  const activeRunsCount = runs.filter((r) => r.status === "running" || r.status === "queued").length;
  const activeNavMeta = NAV_ITEMS.find((n) => n.id === activeTab)!;

  if (authStatus?.authEnforced && !authStatus.authenticated) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#0B0E14] text-slate-900 dark:text-slate-100 flex items-center justify-center p-6">
        <form
          onSubmit={handleOperatorLogin}
          className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-5"
        >
          <div className="flex items-center gap-2.5">
            <Lock className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            <div>
              <h1 className="text-lg font-bold text-slate-900 dark:text-white">
                AI-VAPT 3.0 Operator Access
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {authStatus.bootstrapRequired
                  ? "Claim the initial administrator passcode for this server (min 10 characters)."
                  : "Enter your operator passcode to start an in-memory authenticated session."}
              </p>
            </div>
          </div>

          <div>
            <label htmlFor="operator-passcode" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {authStatus.bootstrapRequired ? "New Administrator Passcode" : "Operator Passcode"}
            </label>
            <input
              id="operator-passcode"
              type="password"
              required
              minLength={authStatus.bootstrapRequired ? 10 : 1}
              value={authPasscode}
              onChange={(e) => setAuthPasscode(e.target.value)}
              className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>

          {authError && (
            <div role="alert" className="text-xs text-red-600 dark:text-red-400">
              {authError}
            </div>
          )}

          <button
            type="submit"
            disabled={authSubmitting}
            className="w-full rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            {authSubmitting
              ? "Verifying..."
              : authStatus.bootstrapRequired
                ? "Claim Admin & Sign In"
                : "Sign In"}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0B0E14] text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Left Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0F131D]">
        <div className="flex h-16 items-center px-6 border-b border-slate-200 dark:border-slate-800/90">
          <button
            type="button"
            onClick={() => setActiveTab("overview")}
            className="text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
          >
            AI-VAPT 3.0
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                aria-current={active ? "page" : undefined}
                className={`w-full flex items-center justify-between gap-2 rounded-md px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? "bg-blue-600 text-white"
                    : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-white"
                }`}
              >
                <span className="flex items-center gap-3 min-w-0">
                  <NavIcon id={item.id} />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.id === "live" && activeRunsCount > 0 && (
                  <span className="font-mono text-xs tabular-nums">{activeRunsCount}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 dark:border-slate-800/90 p-4 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <span className="font-mono">GAP-1 / GAP-2</span>
          <button
            type="button"
            onClick={() => setIsDark((d) => !d)}
            aria-label={isDark ? "Switch to light theme" : "Switch to dark theme"}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            {isDark ? <Sun className="h-3.5 w-3.5" aria-hidden="true" /> : <Moon className="h-3.5 w-3.5" aria-hidden="true" />}
            <span>{isDark ? "Light" : "Dark"}</span>
          </button>
        </div>
      </aside>

      {/* Mobile Drawer Overlay */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-64 max-w-[80vw] bg-white dark:bg-[#0F131D] border-r border-slate-200 dark:border-slate-800 flex flex-col">
            <div className="flex h-14 items-center justify-between px-4 border-b border-slate-200 dark:border-slate-800">
              <span className="text-base font-bold text-slate-900 dark:text-white">AI-VAPT 3.0</span>
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileNavOpen(false)}
                className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-white"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <nav className="flex-1 px-3 py-4 space-y-1">
              {NAV_ITEMS.map((item) => {
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`w-full flex items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium ${
                      active
                        ? "bg-blue-600 text-white"
                        : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                    }`}
                  >
                    <NavIcon id={item.id} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Workspace Column */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb Left, Single Primary Action Right */}
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-6 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#0B0E14]/95 backdrop-blur px-4 sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden rounded-md p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-500 dark:text-slate-400 hidden sm:inline">Workspace</span>
              <span className="text-slate-400 hidden sm:inline" aria-hidden="true">/</span>
              <span className="font-medium text-slate-900 dark:text-white truncate">
                {activeNavMeta.breadcrumb}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setAssistantDrawerOpen((open) => !open)}
              aria-expanded={assistantDrawerOpen}
              aria-label="Toggle AI-VAPT Assistant drawer"
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                assistantDrawerOpen
                  ? "border-blue-500 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300"
                  : "border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              }`}
            >
              <Bot className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Assistant</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("assess")}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              New Assessment
            </button>
          </div>
        </header>

        {/* Main Content Viewport */}
        <main className="flex-1 px-4 py-6 sm:px-8 sm:py-8 max-w-[1440px] w-full mx-auto">
          {loadError && (
            <div
              role="alert"
              className="mb-6 rounded-md border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-4 text-sm text-red-700 dark:text-red-300"
            >
              {loadError}
            </div>
          )}

          {loading ? (
            <div className="space-y-4 animate-pulse">
              <div className="h-8 w-64 rounded bg-slate-200 dark:bg-slate-800" />
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
                {[1, 2, 3, 4].map((n) => (
                  <div key={n} className="h-28 rounded-lg bg-slate-200 dark:bg-slate-800" />
                ))}
              </div>
            </div>
          ) : (
            <>
              {activeTab === "overview" && (
                <OverviewView
                  runs={runs}
                  engagements={engagements}
                  readiness={readiness}
                  onStartDomain={(dom) => {
                    setSelectedDomain(dom);
                    setActiveTab("assess");
                  }}
                  onInspectRun={(runId) => {
                    setSelectedRunFilter(runId);
                    setActiveTab("findings");
                  }}
                  onOpenLiveRun={(runId) => {
                    setSelectedLiveRunId(runId);
                    setActiveTab("live");
                  }}
                  onNavigate={(tab) => setActiveTab(tab)}
                />
              )}

              {activeTab === "live" && (
                <LiveOperationsView
                  runs={runs}
                  providers={providers}
                  selectedRunId={selectedLiveRunId}
                  onSelectRunId={setSelectedLiveRunId}
                  onRunUpdated={() => {
                    void refreshAll();
                  }}
                  onInspectFindings={(runId) => {
                    setSelectedRunFilter(runId);
                    setActiveTab("findings");
                  }}
                  onStartNewAssessment={() => setActiveTab("assess")}
                />
              )}

              {activeTab === "assess" && (
                <AssessmentStudioView
                  initialDomain={selectedDomain}
                  initialEngagementId={selectedEngagementId}
                  engagements={engagements}
                  readiness={readiness}
                  onRunStarted={(run) => {
                    setSelectedLiveRunId(run.id);
                    void refreshAll();
                    setActiveTab("live");
                  }}
                  onInspectRunFindings={(runId) => {
                    setSelectedRunFilter(runId);
                    setActiveTab("findings");
                  }}
                  onManageScopes={() => setActiveTab("engagements")}
                />
              )}

              {activeTab === "tools" && (
                <ToolManagerView
                  engagements={engagements}
                  onRefresh={() => {
                    void refreshAll();
                  }}
                  onOpenRun={(runId) => {
                    setSelectedRunFilter(runId);
                    setActiveTab("findings");
                  }}
                  onOpenEngagements={() => setActiveTab("engagements")}
                />
              )}

              {activeTab === "findings" && (
                <FindingsWorkbenchView
                  runs={runs}
                  selectedRunId={selectedRunFilter}
                  onSelectRunId={setSelectedRunFilter}
                  onFindingUpdated={() => {
                    void refreshAll();
                  }}
                  onDisclosureCreated={() => {
                    void refreshAll();
                    setActiveTab("engagements");
                  }}
                />
              )}

              {activeTab === "engagements" && (
                <BugBountyView
                  engagements={engagements}
                  disclosures={disclosures}
                  runs={runs}
                  selectedEngagementId={selectedEngagementId}
                  onSelectEngagementId={setSelectedEngagementId}
                  onStartAssessmentWithEngagement={(engId, dom) => {
                    setSelectedEngagementId(engId);
                    if (dom) setSelectedDomain(dom);
                    setActiveTab("assess");
                  }}
                  onInspectRun={(runId) => {
                    setSelectedRunFilter(runId);
                    setActiveTab("findings");
                  }}
                  onOpenLiveRun={(runId) => {
                    setSelectedLiveRunId(runId);
                    setActiveTab("live");
                  }}
                  onOpenTools={() => setActiveTab("tools")}
                  onRefresh={refreshAll}
                />
              )}

              {activeTab === "reports" && <ReportsAndDiffView runs={runs} />}

              {activeTab === "ai_security" && (
                <AiSecurityView
                  engagements={engagements}
                  providers={providers}
                  runs={runs}
                  onRunCreated={(run) => {
                    setSelectedLiveRunId(run.id);
                    void refreshAll();
                  }}
                  onInspectFindings={(runId) => {
                    setSelectedRunFilter(runId);
                    setActiveTab("findings");
                  }}
                  onOpenTools={() => setActiveTab("tools")}
                  onRefresh={() => {
                    void refreshAll();
                  }}
                />
              )}

              {activeTab === "assistant" && (
                <AssistantView
                  context={{
                    activeTab,
                    selectedRunId:
                      selectedLiveRunId || (selectedRunFilter !== "all" ? selectedRunFilter : undefined),
                    selectedEngagementId,
                  }}
                  providers={providers}
                />
              )}

              {activeTab === "ai" && (
                <AiAndReadinessView
                  providers={providers}
                  agentRoles={agentRoles}
                  confidentiality={confidentiality}
                  readiness={readiness}
                  authStatus={authStatus}
                  onRefresh={() => {
                    void refreshAll();
                  }}
                />
              )}
            </>
          )}
        </main>
      </div>

      {/* Persistent Slide-Over AI-VAPT Assistant Drawer */}
      {assistantDrawerOpen && (
        <div className="fixed inset-0 z-40 flex justify-end">
          <div
            className="fixed inset-0 bg-black/40"
            onClick={() => setAssistantDrawerOpen(false)}
            aria-hidden="true"
          />
          <aside
            aria-label="AI-VAPT Assistant Drawer"
            className="relative z-50 w-full max-w-xl h-full bg-white dark:bg-[#0F131D] border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col p-4 overflow-hidden"
          >
            <AssistantView
              compactDrawer
              context={{
                activeTab,
                selectedRunId:
                  selectedLiveRunId || (selectedRunFilter !== "all" ? selectedRunFilter : undefined),
                selectedEngagementId,
              }}
              providers={providers}
              onCloseDrawer={() => setAssistantDrawerOpen(false)}
            />
          </aside>
        </div>
      )}
    </div>
  );
}
