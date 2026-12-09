import type { AiProviderConfig, ConfidentialityConfig } from "../types.ts";
import { validateProviderBaseUrl } from "./confidentiality.ts";
import { getProviderCredentialWithSource } from "./credentialVault.ts";

export interface ProviderTestResult {
  reachable: boolean;
  inferenceVerified: boolean;
  status: "reachable" | "unconfigured" | "error" | "budget_exceeded";
  httpStatus?: number;
  latencyMs?: number;
  modelConfirmed?: string;
  usage?: { promptTokens: number; completionTokens: number; estimatedCostUsd: number };
  message: string;
}

export interface ProviderChatResult {
  ok: boolean;
  content?: string;
  promptTokens: number;
  completionTokens: number;
  estimatedCostUsd: number;
  budgetBlocked?: boolean;
  confidentialityBlocked?: boolean;
  httpStatus?: number;
  error?: string;
}

export interface DiscoveredModel {
  id: string;
  name?: string;
  free?: boolean;
  contextLength?: number;
}

export interface ModelDiscoveryResult {
  ok: boolean;
  models: DiscoveredModel[];
  httpStatus?: number;
  latencyMs?: number;
  message: string;
}

export interface ToolCallingVerificationResult {
  ok: boolean;
  supported: boolean;
  httpStatus?: number;
  latencyMs?: number;
  toolCallObserved: boolean;
  usage?: { promptTokens: number; completionTokens: number; estimatedCostUsd: number };
  message: string;
}

// Conservative fallback pricing per 1M tokens (USD) when provider doesn't return exact cost
const COST_PER_MILLION_TOKENS: Record<string, { inUsd: number; outUsd: number }> = {
  openrouter: { inUsd: 0.2, outUsd: 0.6 },
  openai: { inUsd: 0.15, outUsd: 0.6 },
  anthropic: { inUsd: 3.0, outUsd: 15.0 },
  google: { inUsd: 0.1, outUsd: 0.4 },
  ollama: { inUsd: 0, outUsd: 0 },
  cloud_hosted: { inUsd: 0, outUsd: 0 },
};

export function estimateTokenCostUsd(
  providerKind: string,
  tier: AiProviderConfig["tier"],
  promptTokens: number,
  completionTokens: number
): number {
  if (tier === "free" || tier === "local") return 0;
  const rates = COST_PER_MILLION_TOKENS[providerKind] ?? { inUsd: 0.5, outUsd: 1.5 };
  const cost = (promptTokens / 1_000_000) * rates.inUsd + (completionTokens / 1_000_000) * rates.outUsd;
  return Number(cost.toFixed(6));
}

export function checkProviderPolicyAndBudget(
  provider: AiProviderConfig,
  confidentiality: ConfidentialityConfig
): { allowed: boolean; reason?: string; budgetBlocked?: boolean; confidentialityBlocked?: boolean } {
  if (confidentiality.localOnlyForSensitiveArtifacts && provider.tier !== "local") {
    return {
      allowed: false,
      confidentialityBlocked: true,
      reason: `Confidentiality policy "Local-Only for Sensitive Artifacts" blocked external provider "${provider.name}". Switch to Local Ollama or adjust confidentiality settings.`,
    };
  }

  if (confidentiality.blockSourceUploadToPaidCloud && provider.tier === "paid") {
    return {
      allowed: false,
      confidentialityBlocked: true,
      reason: `Confidentiality policy blocked sending excerpts to paid cloud provider "${provider.name}".`,
    };
  }

  if (provider.monthlyBudgetUsd > 0 && provider.estimatedSpendUsd >= provider.monthlyBudgetUsd) {
    return {
      allowed: false,
      budgetBlocked: true,
      reason: `Monthly budget cap ($${provider.monthlyBudgetUsd.toFixed(2)}) reached for "${provider.name}" (current spend: $${provider.estimatedSpendUsd.toFixed(4)}).`,
    };
  }

  return { allowed: true };
}

function buildAuthHeaders(provider: AiProviderConfig, apiKey?: string): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (provider.provider === "anthropic") {
    if (apiKey) headers["x-api-key"] = apiKey;
    headers["anthropic-version"] = "2023-06-01";
    return headers;
  }
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }
  if (provider.provider === "openrouter") {
    headers["HTTP-Referer"] = "https://ai-vapt.local";
    headers["X-Title"] = "AI-VAPT 2.0";
  }
  return headers;
}

function formatHttpError(providerName: string, status: number, bodySnippet: string): string {
  if (status === 401 || status === 403) {
    return `${providerName} rejected credentials (HTTP ${status}). Verify your API key and account permissions.`;
  }
  if (status === 402 || status === 429) {
    return `${providerName} reported quota exhaustion or rate limiting (HTTP ${status}).`;
  }
  if (status === 404) {
    return `${providerName} returned HTTP 404. Verify the base URL and model identifier.`;
  }
  const clean = bodySnippet.replace(/\s+/g, " ").slice(0, 140);
  return `${providerName} returned HTTP ${status}${clean ? `: ${clean}` : ""}.`;
}

/**
 * Executes either a lightweight connectivity check (GET /models) or a live
 * minimal inference verification probe across all 6 provider protocols.
 */
export async function verifyProviderConnection(
  provider: AiProviderConfig,
  mode: "connectivity" | "inference" = "connectivity"
): Promise<ProviderTestResult> {
  const cred = getProviderCredentialWithSource(provider.id);
  const apiKey = cred.apiKey;

  if (provider.provider !== "ollama" && !apiKey) {
    return {
      reachable: false,
      inferenceVerified: false,
      status: "unconfigured",
      message: `No API key configured for ${provider.name}. Set the server environment variable or enter a session key.`,
    };
  }

  const endpointCheck = validateProviderBaseUrl(provider.baseUrl, provider.provider);
  if (!endpointCheck.allowed || !endpointCheck.normalizedUrl) {
    return {
      reachable: false,
      inferenceVerified: false,
      status: "error",
      message: endpointCheck.reason,
    };
  }

  if (
    mode === "inference" &&
    provider.monthlyBudgetUsd > 0 &&
    provider.estimatedSpendUsd >= provider.monthlyBudgetUsd
  ) {
    return {
      reachable: false,
      inferenceVerified: false,
      status: "budget_exceeded",
      message: `Monthly budget cap ($${provider.monthlyBudgetUsd.toFixed(2)}) reached for ${provider.name}. Increase cap or reset spend before running inference checks.`,
    };
  }

  const baseUrl = endpointCheck.normalizedUrl;
  const headers = buildAuthHeaders(provider, apiKey);
  const start = Date.now();

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), mode === "inference" ? 12000 : 6000);

    if (mode === "connectivity") {
      const modelsUrl = `${baseUrl}/models`;
      const resp = await fetch(modelsUrl, { method: "GET", headers, signal: controller.signal });
      clearTimeout(timer);
      const latencyMs = Date.now() - start;
      if (!resp.ok) {
        const text = await resp.text().catch(() => "");
        return {
          reachable: false,
          inferenceVerified: false,
          status: "error",
          httpStatus: resp.status,
          latencyMs,
          message: formatHttpError(provider.name, resp.status, text),
        };
      }
      return {
        reachable: true,
        inferenceVerified: false,
        status: "reachable",
        httpStatus: resp.status,
        latencyMs,
        message: `Connected to ${provider.name} (/models) in ${latencyMs}ms. Run "Verify Inference" to test live model completion.`,
      };
    }

    // Live minimal inference probe (max 16 tokens)
    const chatRes = await invokeProviderChat(provider, [
      { role: "system", content: "Reply with the single word OK." },
      { role: "user", content: "Health check." },
    ], { maxTokens: 16, timeoutMs: 12000, skipPolicyCheck: true });
    clearTimeout(timer);
    const latencyMs = Date.now() - start;

    if (!chatRes.ok) {
      return {
        reachable: false,
        inferenceVerified: false,
        status: chatRes.budgetBlocked ? "budget_exceeded" : "error",
        httpStatus: chatRes.httpStatus,
        latencyMs,
        message: chatRes.error || `Inference probe failed for ${provider.name}.`,
      };
    }

    return {
      reachable: true,
      inferenceVerified: true,
      status: "reachable",
      httpStatus: chatRes.httpStatus || 200,
      latencyMs,
      modelConfirmed: provider.model,
      usage: {
        promptTokens: chatRes.promptTokens,
        completionTokens: chatRes.completionTokens,
        estimatedCostUsd: chatRes.estimatedCostUsd,
      },
      message: `Live inference verified on ${provider.name} (${provider.model}) in ${latencyMs}ms (${chatRes.promptTokens + chatRes.completionTokens} tokens).`,
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    const msg = err instanceof Error ? err.message : "network error";
    return {
      reachable: false,
      inferenceVerified: false,
      status: "error",
      latencyMs,
      message: `${provider.name} request failed (${msg}).`,
    };
  }
}

export async function invokeProviderChat(
  provider: AiProviderConfig,
  messages: Array<{ role: "system" | "user"; content: string }>,
  options?: {
    maxTokens?: number;
    timeoutMs?: number;
    confidentiality?: ConfidentialityConfig;
    skipPolicyCheck?: boolean;
  }
): Promise<ProviderChatResult> {
  if (!options?.skipPolicyCheck && options?.confidentiality) {
    const gate = checkProviderPolicyAndBudget(provider, options.confidentiality);
    if (!gate.allowed) {
      return {
        ok: false,
        promptTokens: 0,
        completionTokens: 0,
        estimatedCostUsd: 0,
        budgetBlocked: gate.budgetBlocked,
        confidentialityBlocked: gate.confidentialityBlocked,
        error: gate.reason,
      };
    }
  }

  const cred = getProviderCredentialWithSource(provider.id);
  const apiKey = cred.apiKey;
  if (provider.provider !== "ollama" && !apiKey) {
    return {
      ok: false,
      promptTokens: 0,
      completionTokens: 0,
      estimatedCostUsd: 0,
      error: `No API key configured for ${provider.name}.`,
    };
  }

  const endpointCheck = validateProviderBaseUrl(provider.baseUrl, provider.provider);
  if (!endpointCheck.allowed || !endpointCheck.normalizedUrl) {
    return {
      ok: false,
      promptTokens: 0,
      completionTokens: 0,
      estimatedCostUsd: 0,
      error: endpointCheck.reason,
    };
  }

  const baseUrl = endpointCheck.normalizedUrl;
  const headers = buildAuthHeaders(provider, apiKey);
  const maxTokens = options?.maxTokens ?? 400;
  const timeoutMs = options?.timeoutMs ?? 10000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    if (provider.provider === "anthropic") {
      const systemPrompt = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n");
      const userMessages = messages.filter((m) => m.role === "user").map((m) => ({
        role: "user",
        content: m.content,
      }));
      const resp = await fetch(`${baseUrl}/messages`, {
        method: "POST",
        headers,
        signal: controller.signal,
        body: JSON.stringify({
          model: provider.model,
          max_tokens: maxTokens,
          system: systemPrompt || undefined,
          messages: userMessages,
        }),
      });
      clearTimeout(timer);
      if (!resp.ok) {
        const text = await resp.text().catch(() => "");
        return {
          ok: false,
          promptTokens: 0,
          completionTokens: 0,
          estimatedCostUsd: 0,
          httpStatus: resp.status,
          error: formatHttpError(provider.name, resp.status, text),
        };
      }
      const data = (await resp.json()) as {
        content?: Array<{ type?: string; text?: string }>;
        usage?: { input_tokens?: number; output_tokens?: number };
      };
      const promptTokens = data.usage?.input_tokens ?? 0;
      const completionTokens = data.usage?.output_tokens ?? 0;
      const estimatedCostUsd = estimateTokenCostUsd(
        provider.provider,
        provider.tier,
        promptTokens,
        completionTokens
      );
      const textContent = data.content?.map((c) => c.text || "").join("\n").trim() || "";
      return {
        ok: true,
        content: textContent,
        promptTokens,
        completionTokens,
        estimatedCostUsd,
        httpStatus: resp.status,
      };
    }

    // OpenAI-compatible protocol (OpenRouter, OpenAI, Gemini OpenAI endpoint, Ollama, Cloud Hosted)
    const resp = await fetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        model: provider.model,
        temperature: 0.1,
        max_tokens: maxTokens,
        messages,
      }),
    });
    clearTimeout(timer);
    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      return {
        ok: false,
        promptTokens: 0,
        completionTokens: 0,
        estimatedCostUsd: 0,
        httpStatus: resp.status,
        error: formatHttpError(provider.name, resp.status, text),
      };
    }

    const data = (await resp.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const promptTokens = data.usage?.prompt_tokens ?? 0;
    const completionTokens = data.usage?.completion_tokens ?? 0;
    const estimatedCostUsd = estimateTokenCostUsd(
      provider.provider,
      provider.tier,
      promptTokens,
      completionTokens
    );
    const content = data.choices?.[0]?.message?.content?.trim() || "";
    return {
      ok: true,
      content,
      promptTokens,
      completionTokens,
      estimatedCostUsd,
      httpStatus: resp.status,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      promptTokens: 0,
      completionTokens: 0,
      estimatedCostUsd: 0,
      error: `${provider.name} request failed: ${err instanceof Error ? err.message : "network error"}`,
    };
  }
}

/**
 * Discovers available models from the configured provider endpoint.
 * Enforces SSRF fail-closed endpoint validation and never fabricates model lists.
 */
export async function discoverProviderModels(
  provider: AiProviderConfig
): Promise<ModelDiscoveryResult> {
  const cred = getProviderCredentialWithSource(provider.id);
  const apiKey = cred.apiKey;

  if (provider.provider !== "ollama" && !apiKey) {
    return {
      ok: false,
      models: [],
      message: `No API key configured for ${provider.name}. Configure a key before discovering models.`,
    };
  }

  const endpointCheck = validateProviderBaseUrl(provider.baseUrl, provider.provider);
  if (!endpointCheck.allowed || !endpointCheck.normalizedUrl) {
    return {
      ok: false,
      models: [],
      message: endpointCheck.reason,
    };
  }

  const baseUrl = endpointCheck.normalizedUrl;
  const headers = buildAuthHeaders(provider, apiKey);
  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    // Ollama native /api/tags endpoint first, with fallback to OpenAI-compatible /v1/models
    if (provider.provider === "ollama") {
      const ollamaRoot = baseUrl.replace(/\/v1\/?$/, "");
      try {
        const tagResp = await fetch(`${ollamaRoot}/api/tags`, {
          method: "GET",
          signal: controller.signal,
        });
        if (tagResp.ok) {
          clearTimeout(timer);
          const payload = (await tagResp.json()) as {
            models?: Array<{ name?: string; model?: string }>;
          };
          const models: DiscoveredModel[] = (payload.models || [])
            .map((m): DiscoveredModel | null => {
              const id = String(m.name || m.model || "").trim();
              return id ? { id, name: id, free: true } : null;
            })
            .filter((m): m is DiscoveredModel => m !== null)
            .slice(0, 80);
          return {
            ok: true,
            models,
            httpStatus: tagResp.status,
            latencyMs: Date.now() - start,
            message: `Discovered ${models.length} local Ollama model(s) in ${Date.now() - start}ms.`,
          };
        }
      } catch {
        // Fall through to OpenAI-compatible /models probe
      }
    }

    const resp = await fetch(`${baseUrl}/models`, {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    clearTimeout(timer);
    const latencyMs = Date.now() - start;

    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      return {
        ok: false,
        models: [],
        httpStatus: resp.status,
        latencyMs,
        message: formatHttpError(provider.name, resp.status, text),
      };
    }

    const payload = (await resp.json()) as {
      data?: Array<{
        id?: string;
        name?: string;
        display_name?: string;
        context_length?: number;
        pricing?: { prompt?: string | number; completion?: string | number };
      }>;
      models?: Array<{
        id?: string;
        name?: string;
        displayName?: string;
        inputTokenLimit?: number;
      }>;
    };

    const rawItems = Array.isArray(payload.data)
      ? payload.data
      : Array.isArray(payload.models)
        ? payload.models
        : [];

    const parsed: DiscoveredModel[] = [];
    for (const item of rawItems) {
      const id = String(item.id || item.name || "").trim();
      if (!id) continue;
      const pricing = "pricing" in item ? item.pricing : undefined;
      const promptPrice = pricing?.prompt !== undefined ? Number(pricing.prompt) : NaN;
      const compPrice = pricing?.completion !== undefined ? Number(pricing.completion) : NaN;
      const isFree =
        provider.provider === "ollama" ||
        id.endsWith(":free") ||
        (Number.isFinite(promptPrice) && promptPrice === 0 && Number.isFinite(compPrice) && compPrice === 0);
      const contextLength =
        "context_length" in item && typeof item.context_length === "number"
          ? item.context_length
          : "inputTokenLimit" in item && typeof item.inputTokenLimit === "number"
            ? item.inputTokenLimit
            : undefined;
      const displayName =
        ("display_name" in item && item.display_name) ||
        ("displayName" in item && item.displayName) ||
        ("name" in item && item.name) ||
        id;
      parsed.push({
        id,
        name: String(displayName),
        free: isFree,
        contextLength,
      });
    }

    // Prioritize currently configured model, then free models (useful on OpenRouter), then alphabetical
    parsed.sort((a, b) => {
      if (a.id === provider.model) return -1;
      if (b.id === provider.model) return 1;
      if (Boolean(a.free) !== Boolean(b.free)) return a.free ? -1 : 1;
      return a.id.localeCompare(b.id);
    });

    const models = parsed.slice(0, 80);
    return {
      ok: true,
      models,
      httpStatus: resp.status,
      latencyMs,
      message: `Discovered ${models.length} model(s) from ${provider.name} (of ${parsed.length} returned) in ${latencyMs}ms.`,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      models: [],
      latencyMs: Date.now() - start,
      message: `${provider.name} model discovery failed: ${err instanceof Error ? err.message : "network error"}`,
    };
  }
}

/**
 * Verifies whether the configured provider and model support structured function/tool calling,
 * which is required by autonomous Strix security assessment agents.
 */
export async function verifyProviderToolCalling(
  provider: AiProviderConfig
): Promise<ToolCallingVerificationResult> {
  const cred = getProviderCredentialWithSource(provider.id);
  const apiKey = cred.apiKey;

  if (provider.provider !== "ollama" && !apiKey) {
    return {
      ok: false,
      supported: false,
      toolCallObserved: false,
      message: `No API key configured for ${provider.name}.`,
    };
  }

  const endpointCheck = validateProviderBaseUrl(provider.baseUrl, provider.provider);
  if (!endpointCheck.allowed || !endpointCheck.normalizedUrl) {
    return {
      ok: false,
      supported: false,
      toolCallObserved: false,
      message: endpointCheck.reason,
    };
  }

  if (provider.monthlyBudgetUsd > 0 && provider.estimatedSpendUsd >= provider.monthlyBudgetUsd) {
    return {
      ok: false,
      supported: false,
      toolCallObserved: false,
      message: `Monthly budget cap ($${provider.monthlyBudgetUsd.toFixed(2)}) reached for ${provider.name}.`,
    };
  }

  const baseUrl = endpointCheck.normalizedUrl;
  const headers = buildAuthHeaders(provider, apiKey);
  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 14000);

  try {
    if (provider.provider === "anthropic") {
      const resp = await fetch(`${baseUrl}/messages`, {
        method: "POST",
        headers,
        signal: controller.signal,
        body: JSON.stringify({
          model: provider.model,
          max_tokens: 64,
          tools: [
            {
              name: "ping_security_check",
              description: "Verify structured security tool invocation support.",
              input_schema: {
                type: "object",
                properties: {
                  status: { type: "string", description: "Set to ready." },
                },
                required: ["status"],
              },
            },
          ],
          tool_choice: { type: "tool", name: "ping_security_check" },
          messages: [
            {
              role: "user",
              content: "Invoke ping_security_check with status='ready'.",
            },
          ],
        }),
      });
      clearTimeout(timer);
      const latencyMs = Date.now() - start;
      if (!resp.ok) {
        const text = await resp.text().catch(() => "");
        return {
          ok: false,
          supported: false,
          httpStatus: resp.status,
          latencyMs,
          toolCallObserved: false,
          message: formatHttpError(provider.name, resp.status, text),
        };
      }
      const data = (await resp.json()) as {
        content?: Array<{ type?: string; name?: string }>;
        usage?: { input_tokens?: number; output_tokens?: number };
      };
      const promptTokens = data.usage?.input_tokens ?? 0;
      const completionTokens = data.usage?.output_tokens ?? 0;
      const estimatedCostUsd = estimateTokenCostUsd(
        provider.provider,
        provider.tier,
        promptTokens,
        completionTokens
      );
      const toolCallObserved = Boolean(
        data.content?.some((b) => b.type === "tool_use" && b.name === "ping_security_check")
      );
      return {
        ok: true,
        supported: toolCallObserved,
        httpStatus: resp.status,
        latencyMs,
        toolCallObserved,
        usage: { promptTokens, completionTokens, estimatedCostUsd },
        message: toolCallObserved
          ? `Structured tool calling verified on ${provider.name} (${provider.model}) in ${latencyMs}ms.`
          : `${provider.name} (${provider.model}) responded without invoking the requested tool.`,
      };
    }

    // OpenAI-compatible structured function calling probe
    const resp = await fetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        model: provider.model,
        temperature: 0,
        max_tokens: 64,
        tools: [
          {
            type: "function",
            function: {
              name: "ping_security_check",
              description: "Verify structured security tool invocation support.",
              parameters: {
                type: "object",
                properties: {
                  status: { type: "string", description: "Set to ready." },
                },
                required: ["status"],
              },
            },
          },
        ],
        tool_choice: "auto",
        messages: [
          {
            role: "system",
            content: "You must call the ping_security_check function with status='ready'.",
          },
          {
            role: "user",
            content: "Run ping_security_check now.",
          },
        ],
      }),
    });
    clearTimeout(timer);
    const latencyMs = Date.now() - start;

    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      return {
        ok: false,
        supported: false,
        httpStatus: resp.status,
        latencyMs,
        toolCallObserved: false,
        message: formatHttpError(provider.name, resp.status, text),
      };
    }

    const data = (await resp.json()) as {
      choices?: Array<{
        finish_reason?: string;
        message?: {
          tool_calls?: Array<{ function?: { name?: string } }>;
          function_call?: { name?: string };
        };
      }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const promptTokens = data.usage?.prompt_tokens ?? 0;
    const completionTokens = data.usage?.completion_tokens ?? 0;
    const estimatedCostUsd = estimateTokenCostUsd(
      provider.provider,
      provider.tier,
      promptTokens,
      completionTokens
    );
    const firstMsg = data.choices?.[0]?.message;
    const toolCallObserved = Boolean(
      (firstMsg?.tool_calls && firstMsg.tool_calls.length > 0) ||
        Boolean(firstMsg?.function_call?.name)
    );

    return {
      ok: true,
      supported: toolCallObserved,
      httpStatus: resp.status,
      latencyMs,
      toolCallObserved,
      usage: { promptTokens, completionTokens, estimatedCostUsd },
      message: toolCallObserved
        ? `Structured tool calling verified on ${provider.name} (${provider.model}) in ${latencyMs}ms.`
        : `${provider.name} (${provider.model}) completed without emitting a structured tool call; autonomous Strix agents may fail on this model.`,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      supported: false,
      latencyMs: Date.now() - start,
      toolCallObserved: false,
      message: `${provider.name} tool-calling probe failed: ${err instanceof Error ? err.message : "network error"}`,
    };
  }
}
