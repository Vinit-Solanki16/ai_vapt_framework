import { useState, type FormEvent } from "react";
import {
  CheckCircle2,
  Cpu,
  EyeOff,
  KeyRound,
  Lock,
  PlugZap,
  RefreshCw,
  Server,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import type {
  AgentRoleConfig,
  AgentRoleId,
  AiProviderConfig,
  AuthSessionInfo,
  ConfidentialityConfig,
  ReadinessResponse,
} from "../types/platform";
import { api, domainLabel, setSessionBearerToken } from "../lib/api";

interface AiAndReadinessViewProps {
  providers: AiProviderConfig[];
  agentRoles: AgentRoleConfig[];
  confidentiality: ConfidentialityConfig | null;
  readiness: ReadinessResponse | null;
  authStatus: AuthSessionInfo | null;
  onRefresh: () => void;
}

const CAPABILITY_LABELS: Record<string, { label: string; style: string }> = {
  implemented_verified: {
    label: "Implemented & Verified",
    style: "text-emerald-600 dark:text-emerald-400 font-semibold",
  },
  implemented_unverified: {
    label: "Implemented (Unverified)",
    style: "text-blue-600 dark:text-blue-400 font-medium",
  },
  partially_implemented: {
    label: "Partially Implemented",
    style: "text-amber-600 dark:text-amber-400 font-medium",
  },
  requires_external_infra: {
    label: "Requires External Infra",
    style: "text-amber-600 dark:text-amber-400 font-medium",
  },
  not_implemented: {
    label: "Not Implemented",
    style: "text-red-600 dark:text-red-400 font-medium",
  },
};

export function AiAndReadinessView({
  providers,
  agentRoles,
  confidentiality,
  readiness,
  authStatus,
  onRefresh,
}: AiAndReadinessViewProps) {
  const [selectedProviderId, setSelectedProviderId] = useState<string>(
    providers.find((p) => p.isActive)?.id || providers[0]?.id || "provider-openrouter"
  );
  const selected = providers.find((p) => p.id === selectedProviderId) || providers[0];

  const [editBaseUrl, setEditBaseUrl] = useState(selected?.baseUrl || "");
  const [editModel, setEditModel] = useState(selected?.model || "");
  const [editContext, setEditContext] = useState(selected?.contextWindow || 131072);
  const [editBudget, setEditBudget] = useState(selected?.monthlyBudgetUsd || 25);
  const [sessionApiKey, setSessionApiKey] = useState("");
  const [persistEncrypted, setPersistEncrypted] = useState(false);
  const [providerFeedback, setProviderFeedback] = useState<{ text: string; isError?: boolean } | null>(null);
  const [testingMode, setTestingMode] = useState<"connectivity" | "inference" | "models" | "tools" | null>(null);
  const [discoveredModels, setDiscoveredModels] = useState<
    Array<{ id: string; name?: string; free?: boolean; contextLength?: number }>
  >([]);
  const [freeModelsOnly, setFreeModelsOnly] = useState(false);

  const [selectedRoleId, setSelectedRoleId] = useState<AgentRoleId>(agentRoles[0]?.id || "coordinator");
  const selectedRole = agentRoles.find((r) => r.id === selectedRoleId) || agentRoles[0];
  const [roleEnabled, setRoleEnabled] = useState(selectedRole?.enabled ?? true);
  const [roleProviderId, setRoleProviderId] = useState(selectedRole?.providerId || "inherit_active");
  const [roleModelOverride, setRoleModelOverride] = useState(selectedRole?.modelOverride || "");
  const [roleEffort, setRoleEffort] = useState<"low" | "medium" | "high">(selectedRole?.reasoningEffort || "medium");
  const [roleMaxTokens, setRoleMaxTokens] = useState(selectedRole?.maxTokensPerCall || 700);
  const [roleMaxTurns, setRoleMaxTurns] = useState(selectedRole?.maxTurns || 30);
  const [roleDirective, setRoleDirective] = useState(selectedRole?.systemDirective || "");
  const [roleFeedback, setRoleFeedback] = useState<{ text: string; isError?: boolean } | null>(null);
  const [savingRole, setSavingRole] = useState(false);

  const [newAdminPasscode, setNewAdminPasscode] = useState("");
  const [authFeedback, setAuthFeedback] = useState<string | null>(null);

  const [redactSample, setRedactSample] = useState(
    'AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"\ncontact = "secops@corp-internal.example"\ndb_url = "postgres://admin:S3cr3tPass!@10.24.10.15:5432/prod"'
  );
  const [redactPreview, setRedactPreview] = useState<{
    redactedText: string;
    redactionCount: number;
    categoriesTriggered: string[];
  } | null>(null);

  function selectProvider(p: AiProviderConfig) {
    setSelectedProviderId(p.id);
    setEditBaseUrl(p.baseUrl);
    setEditModel(p.model);
    setEditContext(p.contextWindow);
    setEditBudget(p.monthlyBudgetUsd);
    setSessionApiKey("");
    setPersistEncrypted(false);
    setDiscoveredModels([]);
    setFreeModelsOnly(false);
    setProviderFeedback(null);
  }

  function selectRole(role: AgentRoleConfig) {
    setSelectedRoleId(role.id);
    setRoleEnabled(role.enabled);
    setRoleProviderId(role.providerId || "inherit_active");
    setRoleModelOverride(role.modelOverride || "");
    setRoleEffort(role.reasoningEffort);
    setRoleMaxTokens(role.maxTokensPerCall);
    setRoleMaxTurns(role.maxTurns || 30);
    setRoleDirective(role.systemDirective);
    setRoleFeedback(null);
  }

  async function handleSaveRole() {
    if (!selectedRole) return;
    setSavingRole(true);
    setRoleFeedback(null);
    try {
      const res = await api.updateAgentRole(selectedRole.id, {
        enabled: roleEnabled,
        providerId: roleProviderId,
        modelOverride: roleModelOverride,
        reasoningEffort: roleEffort,
        maxTokensPerCall: Number(roleMaxTokens),
        maxTurns: selectedRole.id === "coordinator" ? Number(roleMaxTurns) : undefined,
        systemDirective: roleDirective,
      });
      const syncNote = res.gatewaySync ? ` (${res.gatewaySync.detail})` : "";
      setRoleFeedback({
        text: `Saved role "${res.role.name}".${syncNote}`,
      });
      onRefresh();
    } catch (err) {
      setRoleFeedback({
        text: err instanceof Error ? err.message : "Failed to save defensive agent role.",
        isError: true,
      });
    } finally {
      setSavingRole(false);
    }
  }

  async function handleSaveProvider(setActive: boolean) {
    if (!selected) return;
    setProviderFeedback(null);
    try {
      const res = await api.updateProvider(selected.id, {
        baseUrl: editBaseUrl,
        model: editModel,
        contextWindow: Number(editContext),
        monthlyBudgetUsd: Number(editBudget),
        isActive: setActive || selected.isActive,
        apiKey: sessionApiKey.trim() || undefined,
        persistEncrypted,
      });
      setSessionApiKey("");
      const baseText = res.warning
        ? `Saved ${selected.name}. Note: ${res.warning}`
        : setActive
          ? `Saved and activated ${selected.name}.`
          : `Saved settings for ${selected.name}.`;
      const syncText = res.gatewaySync ? ` · ${res.gatewaySync.detail}` : "";
      setProviderFeedback({
        text: `${baseText}${syncText}`,
      });
      onRefresh();
    } catch (err) {
      setProviderFeedback({
        text: err instanceof Error ? err.message : "Failed to save provider settings.",
        isError: true,
      });
    }
  }

  async function handleProviderAction(payload: { clearApiKey?: boolean; resetSpend?: boolean }) {
    if (!selected) return;
    setProviderFeedback(null);
    try {
      await api.updateProvider(selected.id, payload);
      setProviderFeedback({
        text: payload.clearApiKey
          ? `Cleared session/vault credential for ${selected.name}.`
          : `Reset tracked spend counter for ${selected.name}.`,
      });
      onRefresh();
    } catch (err) {
      setProviderFeedback({
        text: err instanceof Error ? err.message : "Provider update failed.",
        isError: true,
      });
    }
  }

  async function handleTestProvider(mode: "connectivity" | "inference") {
    if (!selected) return;
    setTestingMode(mode);
    setProviderFeedback(null);
    try {
      const res = await api.testProvider(selected.id, mode);
      setProviderFeedback({
        text: res.message,
        isError: !res.reachable,
      });
      onRefresh();
    } catch (err) {
      setProviderFeedback({
        text: err instanceof Error ? err.message : "Provider verification failed.",
        isError: true,
      });
    } finally {
      setTestingMode(null);
    }
  }

  async function handleDiscoverModels() {
    if (!selected) return;
    setTestingMode("models");
    setProviderFeedback(null);
    try {
      const res = await api.discoverProviderModels(selected.id);
      setDiscoveredModels(res.models || []);
      setProviderFeedback({
        text: res.message,
        isError: !res.ok,
      });
    } catch (err) {
      setProviderFeedback({
        text: err instanceof Error ? err.message : "Model discovery failed.",
        isError: true,
      });
    } finally {
      setTestingMode(null);
    }
  }

  async function handleVerifyToolCalling() {
    if (!selected) return;
    setTestingMode("tools");
    setProviderFeedback(null);
    try {
      const res = await api.verifyProviderTools(selected.id);
      setProviderFeedback({
        text: res.message,
        isError: !res.ok || !res.supported,
      });
      onRefresh();
    } catch (err) {
      setProviderFeedback({
        text: err instanceof Error ? err.message : "Tool-calling verification failed.",
        isError: true,
      });
    } finally {
      setTestingMode(null);
    }
  }

  async function handleToggleConfidentiality(key: keyof ConfidentialityConfig, val: boolean) {
    await api.updateConfidentiality({ [key]: val });
    onRefresh();
  }

  async function handlePreviewRedaction() {
    const res = await api.previewRedaction(redactSample);
    setRedactPreview(res);
  }

  async function handleClaimAdmin(e: FormEvent) {
    e.preventDefault();
    setAuthFeedback(null);
    try {
      const res = await api.bootstrapAdmin(newAdminPasscode, true);
      setSessionBearerToken(res.token);
      setNewAdminPasscode("");
      setAuthFeedback("Admin passcode claimed and strict operator authentication is enforced.");
      onRefresh();
    } catch (err) {
      setAuthFeedback(err instanceof Error ? err.message : "Could not claim admin passcode.");
    }
  }

  async function handleToggleAuthPolicy(enforce: boolean) {
    setAuthFeedback(null);
    try {
      await api.updateAuthPolicy(enforce);
      setAuthFeedback(
        enforce
          ? "Strict operator authentication is now enforced."
          : "Local workspace mode enabled (no passcode required on loopback/preview)."
      );
      onRefresh();
    } catch (err) {
      setAuthFeedback(err instanceof Error ? err.message : "Could not update auth policy.");
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          AI Providers, Security &amp; System Readiness
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Manage all 6 AI providers with live inference verification and budget caps, enforce confidentiality &amp; RBAC controls, and inspect deep host diagnostics.
        </p>
      </div>

      {/* AI Provider Configuration */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <div className="lg:col-span-5 space-y-2">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white mb-2">
            AI Provider Profiles (6 Adapters)
          </h2>
          {providers.map((p) => {
            const isSel = p.id === selected?.id;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => selectProvider(p)}
                className={`w-full text-left rounded-lg border p-4 transition-colors ${
                  isSel
                    ? "border-blue-500 bg-blue-50/50 dark:bg-blue-950/20"
                    : "border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] hover:border-slate-300 dark:hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-white">
                    {p.name}
                  </span>
                  <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                    {p.isActive ? "ACTIVE" : p.tier}
                  </span>
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
                  {p.model} &middot; {p.hasApiKey ? `Key (${p.credentialSource})` : "No Key"} &middot;{" "}
                  {p.lastInferenceStatus === "verified" ? "Inference Verified" : p.lastStatus || "unconfigured"}
                </div>
              </button>
            );
          })}
        </div>

        {selected && (
          <div className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-4">
            <div className="flex flex-wrap sm:flex-nowrap items-start justify-between gap-4">
              <div className="min-w-0 flex-1">
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  {selected.name}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Endpoints are validated against private/metadata targets before saving. Provider failures degrade safely to deterministic engines.
                </p>
              </div>
              <div className="shrink-0 text-right text-xs font-mono tabular-nums text-slate-500">
                <div>Status: {selected.lastStatus || "unconfigured"}</div>
                <div>Inference: {selected.lastInferenceStatus || "untested"}</div>
                <div>Tool Calling: {selected.lastToolCallingStatus || "untested"}</div>
              </div>
            </div>

            {/* Real Usage & Budget Telemetry Strip */}
            <div className="grid grid-cols-3 gap-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3 text-xs font-mono tabular-nums">
              <div>
                <div className="text-[11px] text-slate-500">Requests</div>
                <div className="font-semibold text-slate-900 dark:text-white">{selected.totalRequests}</div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Total Tokens</div>
                <div className="font-semibold text-slate-900 dark:text-white">
                  {(selected.totalPromptTokens + selected.totalCompletionTokens).toLocaleString()}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500">Est. Spend / Cap</div>
                <div className="font-semibold text-slate-900 dark:text-white">
                  ${selected.estimatedSpendUsd.toFixed(4)} / ${selected.monthlyBudgetUsd}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="prov-baseurl" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Provider Base URL
                </label>
                <input
                  id="prov-baseurl"
                  type="text"
                  value={editBaseUrl}
                  onChange={(e) => setEditBaseUrl(e.target.value)}
                  placeholder="https://openrouter.ai/api/v1"
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="prov-model" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Model Identifier
                </label>
                <input
                  id="prov-model"
                  type="text"
                  value={editModel}
                  onChange={(e) => setEditModel(e.target.value)}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            {discoveredModels.length > 0 && (
              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    Discovered Models ({discoveredModels.filter((m) => (!freeModelsOnly || m.free)).length})
                  </span>
                  {discoveredModels.some((m) => m.free) && (
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={freeModelsOnly}
                        onChange={(e) => setFreeModelsOnly(e.target.checked)}
                      />
                      <span>Free tier only</span>
                    </label>
                  )}
                </div>
                <select
                  aria-label="Select discovered model"
                  value={discoveredModels.some((m) => m.id === editModel) ? editModel : ""}
                  onChange={(e) => {
                    if (e.target.value) setEditModel(e.target.value);
                  }}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                >
                  <option value="">Choose a discovered model to apply...</option>
                  {discoveredModels
                    .filter((m) => !freeModelsOnly || m.free)
                    .map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.id}
                        {m.free ? " [FREE]" : ""}
                        {m.contextLength ? ` (${Math.round(m.contextLength / 1024)}k ctx)` : ""}
                      </option>
                    ))}
                </select>
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="prov-ctx" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Context Window (Tokens)
                </label>
                <input
                  id="prov-ctx"
                  type="number"
                  value={editContext}
                  onChange={(e) => setEditContext(Number(e.target.value))}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="prov-budget" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Monthly Budget Cap (USD, 0 = Unlimited)
                </label>
                <input
                  id="prov-budget"
                  type="number"
                  min={0}
                  value={editBudget}
                  onChange={(e) => setEditBudget(Number(e.target.value))}
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            {selected.provider !== "ollama" && (
              <div className="space-y-2">
                <label htmlFor="prov-key" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Server-Side API Key Override (Source: {selected.credentialSource})
                </label>
                <input
                  id="prov-key"
                  type="password"
                  value={sessionApiKey}
                  onChange={(e) => setSessionApiKey(e.target.value)}
                  placeholder={
                    selected.hasApiKey
                      ? `Loaded from ${selected.credentialSource} — enter new key to replace`
                      : "Enter session key or configure server .env variable"
                  }
                  className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
                <label className="flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                  <input
                    type="checkbox"
                    disabled={!readiness?.subsystems.vaultPersistenceAvailable}
                    checked={persistEncrypted}
                    onChange={(e) => setPersistEncrypted(e.target.checked)}
                  />
                  <span>
                    Persist in AES-256-GCM encrypted server vault{" "}
                    {readiness?.subsystems.vaultMode === "env_secret"
                      ? "(AI_VAPT_VAULT_SECRET configured)"
                      : readiness?.subsystems.vaultMode === "local_keyfile"
                        ? "(auto-managed 0600 local vault keyfile)"
                        : "(disabled — kept strictly in server RAM)"}
                  </span>
                </label>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                onClick={() => handleSaveProvider(true)}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
              >
                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                Save &amp; Set Active
              </button>
              <button
                type="button"
                onClick={() => handleSaveProvider(false)}
                className="rounded-md border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                Save Settings
              </button>
              <button
                type="button"
                disabled={testingMode !== null}
                onClick={() => handleTestProvider("connectivity")}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <PlugZap className="h-3.5 w-3.5" aria-hidden="true" />
                {testingMode === "connectivity" ? "Testing..." : "Test Connectivity"}
              </button>
              <button
                type="button"
                disabled={testingMode !== null}
                onClick={() => handleTestProvider("inference")}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                {testingMode === "inference" ? "Verifying..." : "Verify Inference"}
              </button>
              <button
                type="button"
                disabled={testingMode !== null}
                onClick={handleDiscoverModels}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                {testingMode === "models" ? "Discovering..." : "Discover Models"}
              </button>
              <button
                type="button"
                disabled={testingMode !== null}
                onClick={handleVerifyToolCalling}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                {testingMode === "tools" ? "Probing Tools..." : "Verify Tool Calling"}
              </button>
              {selected.estimatedSpendUsd > 0 && (
                <button
                  type="button"
                  onClick={() => handleProviderAction({ resetSpend: true })}
                  className="text-xs font-medium text-slate-500 hover:text-slate-900 dark:hover:text-white underline ml-auto"
                >
                  Reset Spend
                </button>
              )}
              {selected.provider !== "ollama" && selected.credentialSource !== "none" && selected.credentialSource !== "env" && (
                <button
                  type="button"
                  onClick={() => handleProviderAction({ clearApiKey: true })}
                  className="text-xs font-medium text-red-600 dark:text-red-400 hover:underline"
                >
                  Clear Session Key
                </button>
              )}
            </div>

            {providerFeedback && (
              <div
                role="status"
                className={`text-xs ${
                  providerFeedback.isError
                    ? "text-red-600 dark:text-red-400"
                    : "text-blue-600 dark:text-blue-400"
                }`}
              >
                {providerFeedback.text}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Configurable Defensive Agent Roles */}
      {agentRoles.length > 0 && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Configurable Defensive Agent Roles
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Configure provider routing, model overrides, prompt directives, and deterministic stage toggles. Note: roles configure prompt/provider routing and pipeline stages — they do not spawn separate autonomous worker containers.
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
              {agentRoles.filter((r) => r.enabled).length}/{agentRoles.length} Roles Enabled
            </span>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
            <div className="lg:col-span-5 space-y-2">
              {agentRoles.map((role) => {
                const isSel = role.id === selectedRole?.id;
                const assignedName =
                  role.providerId === "inherit_active" || role.providerId === "active"
                    ? "Inherit Active Provider"
                    : providers.find((p) => p.id === role.providerId)?.name || role.providerId;
                const bindingLabel =
                  role.executionBinding === "strix_gateway_dispatch"
                    ? "Strix Dispatch"
                    : role.executionBinding === "strix_review_directive"
                      ? "Strix Directive"
                      : role.executionBinding === "evidence_verification_stage"
                        ? "Stage 3 Verifier"
                        : role.executionBinding === "ai_remediation_triage"
                          ? "AI Triage Stage"
                          : role.executionBinding === "report_disclosure_stage"
                            ? "Disclosure Framing"
                            : "Config Binding";
                return (
                  <button
                    key={role.id}
                    type="button"
                    onClick={() => selectRole(role)}
                    className={`w-full text-left rounded-md border p-3.5 transition-colors ${
                      isSel
                        ? "border-blue-500 bg-blue-50/50 dark:bg-blue-950/20"
                        : "border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-[#0B0E14] hover:border-slate-300 dark:hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-900 dark:text-white">{role.name}</span>
                      <span
                        className={`text-[11px] font-mono ${
                          role.enabled ? "text-emerald-600 dark:text-emerald-400" : "text-slate-400"
                        }`}
                      >
                        {role.enabled ? "ENABLED" : "DISABLED"}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                      {bindingLabel} &middot; {assignedName}
                      {role.modelOverride ? ` · ${role.modelOverride}` : ""}
                    </div>
                  </button>
                );
              })}
            </div>

            {selectedRole && (
              <div className="lg:col-span-7 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-[#0B0E14] p-5 space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">{selectedRole.name}</h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{selectedRole.description}</p>
                  </div>
                  <label className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 shrink-0 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={roleEnabled}
                      onChange={(e) => setRoleEnabled(e.target.checked)}
                    />
                    <span>Enabled</span>
                  </label>
                </div>

                {selectedRole.executionSummary && (
                  <div className="rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] px-3 py-2 text-[11px] text-slate-600 dark:text-slate-300">
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                      Actual Execution Binding ({selectedRole.executesIndependentWorker ? "Independent Worker" : "Config / Stage Binding"}):{" "}
                    </span>
                    {selectedRole.executionSummary}
                  </div>
                )}

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="role-provider" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Assigned AI Provider
                    </label>
                    <select
                      id="role-provider"
                      value={roleProviderId === "active" ? "inherit_active" : roleProviderId}
                      onChange={(e) => setRoleProviderId(e.target.value)}
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                    >
                      <option value="inherit_active">Inherit Active Provider</option>
                      {providers.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.model})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="role-model" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Model Override (Optional)
                    </label>
                    <input
                      id="role-model"
                      type="text"
                      value={roleModelOverride}
                      onChange={(e) => setRoleModelOverride(e.target.value)}
                      placeholder="Leave blank to use provider default"
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div>
                    <label htmlFor="role-effort" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Reasoning Effort
                    </label>
                    <select
                      id="role-effort"
                      value={roleEffort}
                      onChange={(e) => setRoleEffort(e.target.value as "low" | "medium" | "high")}
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                    >
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="role-tokens" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Max Tokens / Call
                    </label>
                    <input
                      id="role-tokens"
                      type="number"
                      min={128}
                      max={4096}
                      value={roleMaxTokens}
                      onChange={(e) => setRoleMaxTokens(Number(e.target.value))}
                      className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  {selectedRole.id === "coordinator" && (
                    <div>
                      <label htmlFor="role-turns" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Max Agent Turns
                      </label>
                      <input
                        id="role-turns"
                        type="number"
                        min={5}
                        max={100}
                        value={roleMaxTurns}
                        onChange={(e) => setRoleMaxTurns(Number(e.target.value))}
                        className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] px-3 py-2 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100"
                      />
                    </div>
                  )}
                </div>

                <div>
                  <label htmlFor="role-directive" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Defensive Role Directive
                  </label>
                  <textarea
                    id="role-directive"
                    rows={3}
                    value={roleDirective}
                    onChange={(e) => setRoleDirective(e.target.value)}
                    className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#111622] p-2.5 text-xs text-slate-900 dark:text-slate-100"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-slate-200 dark:border-slate-800">
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    Inherited Policies (Locked): Scope &middot; Redaction &middot; Budget Cap &middot; Human Disclosure Approval
                  </div>
                  <button
                    type="button"
                    disabled={savingRole}
                    onClick={handleSaveRole}
                    className="rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
                  >
                    {savingRole ? "Saving..." : "Save Role Configuration"}
                  </button>
                </div>

                {roleFeedback && (
                  <div
                    role="status"
                    className={`text-xs ${
                      roleFeedback.isError ? "text-red-600 dark:text-red-400" : "text-blue-600 dark:text-blue-400"
                    }`}
                  >
                    {roleFeedback.text}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Confidentiality & Pre-Egress Secret Redaction */}
      {confidentiality && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-5">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-blue-500" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Confidentiality &amp; External AI Data-Leakage Guard
            </h2>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="lg:col-span-5 space-y-3 text-xs text-slate-700 dark:text-slate-300">
              {(
                [
                  ["redactSecretsBeforeExternalAi", "Redact API keys, private keys, JWTs, and DB credentials before external LLM calls"],
                  ["redactEmailsAndPii", "Redact email addresses and SSN patterns before external LLM calls"],
                  ["redactInternalIps", "Redact RFC 1918 private/internal IPv4 addresses"],
                  ["blockSourceUploadToPaidCloud", "Block transmitting source excerpts to paid external cloud AI providers"],
                  ["localOnlyForSensitiveArtifacts", "Local-Only Mode: block ALL external cloud AI providers (require Local Ollama only)"],
                ] as const
              ).map(([key, label]) => (
                <label key={key} className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={confidentiality[key]}
                    onChange={(e) => handleToggleConfidentiality(key, e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>

            <div className="lg:col-span-7 space-y-3">
              <div className="flex items-center justify-between">
                <label htmlFor="redact-sample" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Live Confidentiality Redaction Tester
                </label>
                <button
                  type="button"
                  onClick={handlePreviewRedaction}
                  className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:hover:bg-slate-700"
                >
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                  Test Redaction Filter
                </button>
              </div>
              <textarea
                id="redact-sample"
                rows={3}
                value={redactSample}
                onChange={(e) => setRedactSample(e.target.value)}
                className="w-full rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] p-2.5 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
              {redactPreview && (
                <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] p-3 space-y-1.5">
                  <div className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
                    Redacted {redactPreview.redactionCount} sensitive item(s):{" "}
                    {redactPreview.categoriesTriggered.join(", ") || "None"}
                  </div>
                  <pre className="text-xs font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
                    {redactPreview.redactedText}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Operator Access & Optional Authentication */}
      {authStatus && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-blue-500" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Optional Operator Authentication
              </h2>
            </div>
            <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
              Role: {authStatus.role || "anonymous"} &middot; Method: {authStatus.authMethod || "none"} &middot;{" "}
              {authStatus.authEnforced ? "Login Enforced" : "Disabled (Trusted Local Mode)"}
            </div>
          </div>

          <p className="text-xs text-slate-600 dark:text-slate-400">
            Application login is disabled by default for trusted local single-user operation (bound to{" "}
            <span className="font-mono">{readiness?.subsystems.bindHost || "127.0.0.1"}</span>). Internal Console-to-Strix IPC authentication, target authorization, and scope enforcement remain active at all times. Enable optional login below whenever required.
          </p>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {authStatus.bootstrapRequired ? (
              <form onSubmit={handleClaimAdmin} className="space-y-2.5">
                <label htmlFor="claim-admin-passcode" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Enable Optional Passcode Login (min 10 characters, scrypt-hashed locally)
                </label>
                <div className="flex gap-2">
                  <input
                    id="claim-admin-passcode"
                    type="password"
                    minLength={10}
                    required
                    value={newAdminPasscode}
                    onChange={(e) => setNewAdminPasscode(e.target.value)}
                    placeholder="Enter strong operator passcode"
                    className="flex-1 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B0E14] px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                  />
                  <button
                    type="submit"
                    className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
                  >
                    Enable Login
                  </button>
                </div>
              </form>
            ) : (
              <div className="flex items-center gap-2 text-xs text-emerald-600 dark:text-emerald-400">
                <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>
                  Operator passcode configured (
                  {authStatus.envPasscodeConfigured ? "managed via AI_VAPT_ADMIN_PASSCODE env" : "scrypt hash stored locally"}).
                </span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2">
              {!authStatus.envPasscodeConfigured && !authStatus.bootstrapRequired && (
                <button
                  type="button"
                  onClick={() => handleToggleAuthPolicy(!authStatus.authEnforced)}
                  className="rounded-md border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  {authStatus.authEnforced ? "Disable Login (Trusted Local Mode)" : "Enable Optional Passcode Login"}
                </button>
              )}
              {authStatus.authMethod === "bearer" && (
                <button
                  type="button"
                  onClick={async () => {
                    await api.logoutOperator();
                    setSessionBearerToken(null);
                    onRefresh();
                  }}
                  className="rounded-md border border-red-300 dark:border-red-900/60 px-3 py-1.5 text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 whitespace-nowrap"
                >
                  Sign Out Session
                </button>
              )}
            </div>
          </div>

          {authFeedback && (
            <div role="status" className="text-xs text-blue-600 dark:text-blue-400">
              {authFeedback}
            </div>
          )}
        </div>
      )}

      {/* Host Readiness & Honest Capability Matrix */}
      {readiness && (
        <div className="space-y-6">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-blue-500" aria-hidden="true" />
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Deep Runtime Diagnostics &amp; Tool Readiness
                </h2>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{readiness.subsystems.environmentKind}</span>
                <span aria-hidden="true">&middot;</span>
                <span>
                  Readiness:{" "}
                  {readiness.subsystems.readinessSource === "python_gateway_authoritative"
                    ? "Python Gateway Authoritative"
                    : "Local Host Probe"}
                </span>
                <span aria-hidden="true">&middot;</span>
                <span>Bind: {readiness.subsystems.bindHost}</span>
                <span aria-hidden="true">&middot;</span>
                <span>{readiness.host.cpus} vCPUs</span>
                <span aria-hidden="true">&middot;</span>
                <span>{readiness.host.freeMemoryGb}/{readiness.host.totalMemoryGb} GB Free RAM</span>
                <span aria-hidden="true">&middot;</span>
                <span>IPC Auth: {readiness.subsystems.internalBridgeAuthSource}</span>
                <span aria-hidden="true">&middot;</span>
                <span>Max Concurrency: {readiness.subsystems.maxConcurrentRuns}</span>
              </div>
            </div>

            {readiness.subsystems.strixGatewayRecommendations.length > 0 && (
              <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0E14] px-3.5 py-2.5 text-xs text-slate-600 dark:text-slate-300 space-y-1">
                <div className="font-semibold text-slate-800 dark:text-slate-200">Local Runtime Recommendations</div>
                {readiness.subsystems.strixGatewayRecommendations.map((rec, i) => (
                  <div key={i} className="font-mono text-[11px]">
                    &bull; {rec}
                  </div>
                ))}
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3">Subsystem / Tool</th>
                    <th className="py-2 px-3">Verified Status</th>
                    <th className="py-2 px-3">Version</th>
                    <th className="py-2 pl-3">Role</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {readiness.tools.map((t) => (
                    <tr key={t.name}>
                      <td className="py-2 pr-3 font-medium text-slate-900 dark:text-slate-100">{t.name}</td>
                      <td className="py-2 px-3 font-mono">
                        <span
                          className={
                            t.available
                              ? "text-emerald-600 dark:text-emerald-400"
                              : "text-amber-600 dark:text-amber-400"
                          }
                        >
                          {t.statusDetail}
                        </span>
                      </td>
                      <td className="py-2 px-3 font-mono text-slate-500">{t.version || "—"}</td>
                      <td className="py-2 pl-3 text-slate-600 dark:text-slate-400">{t.purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111622] p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Transparent Platform Capability Matrix
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Explicit distinction between verified local engines and dynamic/OS capabilities requiring external Docker or Python 3.12 Strix Gateway infrastructure.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3">Domain</th>
                    <th className="py-2 px-3">Capability</th>
                    <th className="py-2 px-3">Classification</th>
                    <th className="py-2 pl-3">Notes / External Requirement</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {readiness.capabilityMatrix.map((c) => {
                    const meta = CAPABILITY_LABELS[c.status] || { label: c.status, style: "" };
                    return (
                      <tr key={c.id}>
                        <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {domainLabel(c.domain)}
                        </td>
                        <td className="py-2.5 px-3 font-medium text-slate-900 dark:text-slate-100">
                          {c.capability}
                        </td>
                        <td className={`py-2.5 px-3 whitespace-nowrap ${meta.style}`}>{meta.label}</td>
                        <td className="py-2.5 pl-3 text-slate-600 dark:text-slate-400">
                          {c.notes}
                          {c.externalRequirement && (
                            <span className="block mt-0.5 font-mono text-[11px] text-amber-600 dark:text-amber-400">
                              Requires: {c.externalRequirement}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
