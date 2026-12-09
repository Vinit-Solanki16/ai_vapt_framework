import net from "node:net";
import type { ConfidentialityConfig, EngagementRecord } from "../types.ts";

export interface RedactionResult {
  redactedText: string;
  redactionCount: number;
  categoriesTriggered: string[];
}

const SECRET_REDACTION_PATTERNS: Array<{ category: string; regex: RegExp; replacement: string }> = [
  {
    category: "PEM Private Key",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED_PRIVATE_KEY]",
  },
  {
    category: "AWS Access Key",
    regex: /\b(AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
    replacement: "[REDACTED_AWS_KEY]",
  },
  {
    category: "GitHub Token",
    regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g,
    replacement: "[REDACTED_GITHUB_TOKEN]",
  },
  {
    category: "AI / API Provider Key",
    regex: /\b(sk-or-v1-[A-Za-z0-9]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b/g,
    replacement: "[REDACTED_API_KEY]",
  },
  {
    category: "JWT / Bearer Token",
    regex: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: "Bearer [REDACTED_TOKEN]",
  },
  {
    category: "JWT Compact Token",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: "[REDACTED_JWT]",
  },
  {
    category: "Database Connection Credential",
    regex: /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/]+:[^@\s/]+@/gi,
    replacement: "$1://[REDACTED_CREDENTIALS]@",
  },
  {
    category: "Inline Secret Assignment",
    regex: /((?:password|passwd|secret|api_key|apikey|access_token|private_key|client_secret)\s*[:=]\s*["'])([^"'\n]{6,})(["'])/gi,
    replacement: "$1[REDACTED_SECRET]$3",
  },
];

const PII_PATTERNS: Array<{ category: string; regex: RegExp; replacement: string }> = [
  {
    category: "Email Address",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[REDACTED_EMAIL]",
  },
  {
    category: "US SSN Pattern",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: "[REDACTED_SSN]",
  },
];

const INTERNAL_IP_PATTERN = {
  category: "Private/Internal IPv4",
  regex: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b/g,
  replacement: "[REDACTED_INTERNAL_IP]",
};

/**
 * Redacts credentials, tokens, PII, and internal IP addresses prior to
 * transmitting excerpts to external AI inference providers.
 */
export function redactForExternalAi(
  text: string,
  config: ConfidentialityConfig
): RedactionResult {
  let output = text;
  let redactionCount = 0;
  const triggered = new Set<string>();

  const applyPattern = (category: string, regex: RegExp, replacement: string) => {
    const matches = output.match(regex);
    if (matches && matches.length > 0) {
      redactionCount += matches.length;
      triggered.add(category);
      output = output.replace(regex, replacement);
    }
  };

  if (config.redactSecretsBeforeExternalAi) {
    for (const rule of SECRET_REDACTION_PATTERNS) {
      applyPattern(rule.category, rule.regex, rule.replacement);
    }
  }
  if (config.redactEmailsAndPii) {
    for (const rule of PII_PATTERNS) {
      applyPattern(rule.category, rule.regex, rule.replacement);
    }
  }
  if (config.redactInternalIps) {
    applyPattern(INTERNAL_IP_PATTERN.category, INTERNAL_IP_PATTERN.regex, INTERNAL_IP_PATTERN.replacement);
  }

  return {
    redactedText: output,
    redactionCount,
    categoriesTriggered: Array.from(triggered),
  };
}

export interface ScopeValidationResult {
  allowed: boolean;
  reason: string;
  normalizedHost?: string;
  matchedAsset?: string;
  excludedBy?: string;
  automationRestriction?: string;
  ssrfBlocked?: boolean;
}

const METADATA_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "169.254.170.2",
  "fd00:ec2::254",
]);

function isMetadataOrLinkLocal(host: string): boolean {
  const lower = host.toLowerCase().trim();
  if (METADATA_HOSTS.has(lower)) return true;
  if (lower.startsWith("169.254.") || lower.startsWith("fe80:")) return true;
  if (lower === "0.0.0.0" || lower === "::") return true;
  return false;
}

function isLoopbackHost(host: string): boolean {
  const lower = host.toLowerCase().trim();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "host.docker.internal";
}

function matchAssetPattern(candidate: string, pattern: string): boolean {
  const c = candidate.toLowerCase().trim();
  const p = pattern.toLowerCase().trim();
  if (!p) return false;
  if (c === p) return true;
  // Wildcard subdomain support only when explicitly declared in approved engagement scope (e.g., *.example.com)
  if (p.startsWith("*.")) {
    const root = p.slice(2);
    return c === root || c.endsWith(`.${root}`);
  }
  if (p.endsWith("/*")) {
    const prefix = p.slice(0, -1);
    return c.startsWith(prefix);
  }
  return false;
}

/**
 * Fail-closed target scope and authorization gatekeeper.
 * Program exclusions and SSRF/metadata safeguards ALWAYS take precedence over AI decisions.
 */
export function validateTargetAgainstEngagement(
  targetInput: string,
  engagement: EngagementRecord | undefined,
  options?: { isAutomatedScan?: boolean }
): ScopeValidationResult {
  const raw = targetInput.trim();
  if (!raw) {
    return { allowed: false, reason: "Target specification cannot be empty." };
  }

  let normalizedHost = raw;
  let fullUrlLower = raw.toLowerCase();
  if (/^https?:\/\//i.test(raw)) {
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { allowed: false, reason: `Unsupported URL scheme: ${parsed.protocol}` };
      }
      normalizedHost = parsed.hostname.toLowerCase();
      fullUrlLower = `${parsed.hostname.toLowerCase()}${parsed.pathname.toLowerCase()}`;
    } catch {
      return { allowed: false, reason: "Malformed target URL." };
    }
  } else if (raw.includes("://")) {
    return { allowed: false, reason: "Only http:// and https:// network schemes are accepted for web/API targets." };
  }

  // Always block cloud metadata and link-local addresses regardless of engagement
  if (isMetadataOrLinkLocal(normalizedHost)) {
    return {
      allowed: false,
      ssrfBlocked: true,
      normalizedHost,
      reason: `Fail-closed SSRF guard blocked cloud metadata / link-local target (${normalizedHost}).`,
    };
  }

  if (!engagement) {
    return {
      allowed: false,
      normalizedHost,
      reason: "No authorized engagement profile selected. Fail-closed authorization requires an approved engagement.",
    };
  }

  if (engagement.status !== "approved") {
    return {
      allowed: false,
      normalizedHost,
      reason: `Engagement "${engagement.name}" is currently "${engagement.status}" and not approved for assessment.`,
    };
  }

  if (!String(engagement.authorizationRef || "").trim()) {
    return {
      allowed: false,
      normalizedHost,
      reason: `Engagement "${engagement.name}" is missing a documented authorization reference; failing closed.`,
    };
  }

  if (!Array.isArray(engagement.inScopeAssets) || engagement.inScopeAssets.filter((a) => a.trim()).length === 0) {
    return {
      allowed: false,
      normalizedHost,
      reason: `Engagement "${engagement.name}" has no explicit authorized in-scope assets; failing closed.`,
    };
  }

  const now = Date.now();
  const validFromMs = engagement.validFrom ? Date.parse(engagement.validFrom) : Number.NaN;
  const validUntilMs = engagement.validUntil ? Date.parse(engagement.validUntil) : Number.NaN;
  if (!Number.isFinite(validFromMs) || !Number.isFinite(validUntilMs)) {
    return {
      allowed: false,
      normalizedHost,
      reason: `Engagement "${engagement.name}" has missing or malformed authorization validity dates; failing closed.`,
    };
  }
  if (validUntilMs <= validFromMs) {
    return {
      allowed: false,
      normalizedHost,
      reason: `Engagement "${engagement.name}" has an invalid authorization window (validUntil <= validFrom); failing closed.`,
    };
  }
  if (now < validFromMs) {
    return {
      allowed: false,
      normalizedHost,
      reason: `Engagement "${engagement.name}" authorization window has not started yet (${engagement.validFrom}).`,
    };
  }
  if (now > validUntilMs) {
    return {
      allowed: false,
      normalizedHost,
      reason: `Engagement "${engagement.name}" authorization expired on ${engagement.validUntil}.`,
    };
  }

  // Enforce allowedPorts when target specifies a URL and engagement restricts ports (fail closed on explicit empty list)
  if (/^https?:\/\//i.test(raw) && Array.isArray(engagement.allowedPorts)) {
    if (engagement.allowedPorts.length === 0) {
      return {
        allowed: false,
        normalizedHost,
        reason: `Engagement "${engagement.name}" specifies an empty allowedPorts list; failing closed.`,
      };
    }
    try {
      const parsed = new URL(raw);
      const effectivePort = parsed.port
        ? Number(parsed.port)
        : parsed.protocol === "https:"
          ? 443
          : 80;
      if (!engagement.allowedPorts.includes(effectivePort)) {
        return {
          allowed: false,
          normalizedHost,
          reason: `Target port ${effectivePort} is not permitted by engagement "${engagement.name}" (allowed ports: ${engagement.allowedPorts.join(", ")}).`,
        };
      }
    } catch {
      // handled earlier
    }
  }

  // Check explicit out-of-scope exclusions FIRST (exclusions always win)
  for (const excl of engagement.outOfScopeExclusions) {
    if (matchAssetPattern(normalizedHost, excl) || matchAssetPattern(fullUrlLower, excl) || fullUrlLower.includes(excl.toLowerCase())) {
      return {
        allowed: false,
        normalizedHost,
        excludedBy: excl,
        reason: `Target "${raw}" matches explicit out-of-scope exclusion "${excl}" under "${engagement.name}".`,
      };
    }
  }

  // Check bug bounty automation restriction
  if (options?.isAutomatedScan && engagement.automationPolicy === "prohibited") {
    return {
      allowed: false,
      normalizedHost,
      automationRestriction: engagement.automationPolicy,
      reason: `Program "${engagement.name}" prohibits automated scanning. Only passive/manual review or static artifact inspection is permitted.`,
    };
  }

  // Check explicit in-scope allowlist
  for (const asset of engagement.inScopeAssets) {
    let assetHost = asset.trim();
    if (/^https?:\/\//i.test(assetHost)) {
      try {
        assetHost = new URL(assetHost).hostname.toLowerCase();
      } catch {
        // fallback to raw comparison
      }
    }
    if (matchAssetPattern(normalizedHost, assetHost) || matchAssetPattern(fullUrlLower, asset)) {
      return {
        allowed: true,
        normalizedHost,
        matchedAsset: asset,
        automationRestriction: engagement.automationPolicy,
        reason: `Authorized under "${engagement.name}" (matched in-scope asset: ${asset}; max ${engagement.maxRequestsPerSecond} req/s).`,
      };
    }
  }

  // Special check: block raw private RFC1918 IP unless explicitly listed in engagement.inScopeAssets
  if (net.isIPv4(normalizedHost) && !isLoopbackHost(normalizedHost)) {
    return {
      allowed: false,
      ssrfBlocked: true,
      normalizedHost,
      reason: `IP address ${normalizedHost} is not explicitly listed in authorized engagement "${engagement.name}".`,
    };
  }

  return {
    allowed: false,
    normalizedHost,
    reason: `Target "${normalizedHost}" is outside the authorized scope of "${engagement.name}".`,
  };
}

export interface ProviderEndpointValidation {
  allowed: boolean;
  normalizedUrl?: string;
  reason: string;
}

function isPrivateIpv4(host: string): boolean {
  if (!net.isIPv4(host)) return false;
  const parts = host.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 127) return true;
  if (parts[0] === 0) return true;
  if (parts[0] === 169 && parts[1] === 254) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
  return false;
}

function isPrivateIpv6(host: string): boolean {
  const clean = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (!net.isIPv6(clean)) return false;
  return (
    clean === "::1" ||
    clean === "::" ||
    clean.startsWith("fe80:") ||
    clean.startsWith("fc") ||
    clean.startsWith("fd") ||
    clean.startsWith("::ffff:127.") ||
    clean.startsWith("::ffff:169.254.") ||
    clean.startsWith("::ffff:10.") ||
    clean.startsWith("::ffff:192.168.")
  );
}

/**
 * Fail-closed SSRF validation for AI provider endpoints.
 * Prevents cloud metadata access, non-HTTP(S) schemes, and unauthorized internal pivoting.
 */
export function validateProviderBaseUrl(
  rawUrl: string,
  providerKind: string
): ProviderEndpointValidation {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { allowed: false, reason: "Provider base URL cannot be empty." };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, reason: "Malformed provider base URL." };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { allowed: false, reason: `Unsupported protocol "${parsed.protocol}". Use https:// (or http:// for local Ollama).` };
  }

  const host = parsed.hostname.toLowerCase();
  if (isMetadataOrLinkLocal(host) || host.endsWith(".internal")) {
    return {
      allowed: false,
      reason: `SSRF guard blocked metadata or internal host "${host}" as an AI provider endpoint.`,
    };
  }

  if (providerKind === "ollama") {
    const allowedOllamaHosts = new Set([
      "127.0.0.1",
      "localhost",
      "::1",
      "host.docker.internal",
      ...(process.env.AI_VAPT_ALLOWED_OLLAMA_HOSTS || "")
        .split(",")
        .map((h) => h.trim().toLowerCase())
        .filter(Boolean),
    ]);
    if (!allowedOllamaHosts.has(host)) {
      return {
        allowed: false,
        reason: `Local Ollama endpoint host "${host}" is not in the local loopback allowlist (set AI_VAPT_ALLOWED_OLLAMA_HOSTS to explicitly permit a remote Ollama host).`,
      };
    }
    return { allowed: true, normalizedUrl: trimmed.replace(/\/+$/, ""), reason: "Validated local Ollama endpoint." };
  }

  // Cloud and custom providers must use HTTPS and cannot target loopback or private RFC1918 networks
  if (parsed.protocol !== "https:") {
    return {
      allowed: false,
      reason: `Provider "${providerKind}" requires an https:// endpoint to protect credentials and payloads in transit.`,
    };
  }

  if (isLoopbackHost(host) || isPrivateIpv4(host) || isPrivateIpv6(host)) {
    return {
      allowed: false,
      reason: `SSRF guard blocked loopback/private network host "${host}" for external provider "${providerKind}". Use Local Ollama for local inference.`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      reason: "Embedded credentials inside provider URLs are disallowed. Configure credentials via server env or in-memory key.",
    };
  }

  return {
    allowed: true,
    normalizedUrl: trimmed.replace(/\/+$/, ""),
    reason: "Validated HTTPS AI provider endpoint.",
  };
}

