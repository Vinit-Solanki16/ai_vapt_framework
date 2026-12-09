import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { NextFunction, Request, Response } from "express";
import type { AuthSessionInfo, OperatorRole } from "../types.ts";

const STATE_DIR = path.resolve(process.cwd(), ".ai_vapt_state");
const AUTH_STORE_FILE = path.join(STATE_DIR, "operator_auth.json");
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

interface PersistedAuthRecord {
  adminHash: string;
  salt: string;
  claimedAt: string;
  requireAuth: boolean;
}

interface SessionRecord {
  token: string;
  userId: string;
  role: OperatorRole;
  authMethod: "bearer" | "loopback_session";
  createdAt: number;
  lastActiveAt: number;
}

export interface AuthenticatedRequest extends Request {
  operator?: {
    userId: string;
    role: OperatorRole;
    authMethod: "bearer" | "api_key" | "loopback_session";
  };
}

const sessions = new Map<string, SessionRecord>();

function hashSecret(secret: string, salt: string): string {
  return crypto.scryptSync(secret, salt, 64).toString("hex");
}

function safeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function loadAuthRecord(): PersistedAuthRecord | null {
  try {
    if (!fs.existsSync(AUTH_STORE_FILE)) return null;
    const raw = fs.readFileSync(AUTH_STORE_FILE, "utf8");
    const parsed = JSON.parse(raw) as Partial<PersistedAuthRecord>;
    if (parsed.adminHash && parsed.salt) {
      return {
        adminHash: parsed.adminHash,
        salt: parsed.salt,
        claimedAt: parsed.claimedAt || new Date().toISOString(),
        requireAuth: Boolean(parsed.requireAuth),
      };
    }
  } catch {
    // ignore corrupted file
  }
  return null;
}

function saveAuthRecord(record: PersistedAuthRecord): void {
  fs.mkdirSync(STATE_DIR, { recursive: true });
  const tmp = `${AUTH_STORE_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(record, null, 2), { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmp, AUTH_STORE_FILE);
}

export function resolveConfiguredBindHost(): string {
  const configured = (process.env.AI_VAPT_HOST || process.env.HOST || "").trim();
  if (configured) return configured;
  // Cloud Run preview requires 0.0.0.0; local / Codespaces default strictly to loopback 127.0.0.1
  if (process.env.K_SERVICE) return "0.0.0.0";
  return "127.0.0.1";
}

export function isLoopbackBindHost(host: string = resolveConfiguredBindHost()): boolean {
  const h = host.trim().toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}

/**
 * Trusted local-first authentication policy (AI-VAPT 2.3):
 * - Application login is DISABLED by default for trusted local, single-user operation
 *   (loopback 127.0.0.1 / private Codespaces / isolated container loopback publish).
 * - Optional authentication can be enabled at any time in Settings (AI & Readiness),
 *   or via AI_VAPT_REQUIRE_AUTH=1 / AI_VAPT_ADMIN_PASSCODE.
 * - Non-loopback network binds (e.g., AI_VAPT_HOST=0.0.0.0 outside preview/explicit opt-out)
 *   enforce authentication automatically to protect shared network interfaces.
 * - Internal service IPC authentication (internal_bridge.token), target authorization,
 *   and engagement scope enforcement are ALWAYS active regardless of operator login mode.
 */
export function isAuthStrictlyEnforced(): boolean {
  if (process.env.AI_VAPT_REQUIRE_AUTH === "1" || process.env.AI_VAPT_REQUIRE_AUTH === "true") {
    return true;
  }
  if (process.env.AI_VAPT_ADMIN_PASSCODE && process.env.AI_VAPT_ADMIN_PASSCODE.trim().length > 0) {
    return true;
  }
  const rec = loadAuthRecord();
  if (rec?.requireAuth) {
    return true;
  }
  const explicitOptOut =
    process.env.AI_VAPT_REQUIRE_AUTH === "0" || process.env.AI_VAPT_REQUIRE_AUTH === "false";
  if (isLoopbackBindHost()) {
    return false;
  }
  // Cloud Run preview or explicit local container loopback-published opt-out
  if (process.env.K_SERVICE || explicitOptOut) {
    return false;
  }
  // Exposed non-loopback host (e.g. 0.0.0.0 on LAN): require auth by default
  return true;
}

export function isBootstrapRequired(): boolean {
  if (process.env.AI_VAPT_ADMIN_PASSCODE && process.env.AI_VAPT_ADMIN_PASSCODE.trim().length > 0) {
    return false;
  }
  return loadAuthRecord() === null;
}

export function claimFirstRunAdminPasscode(passcode: string, enforceImmediately = true): { ok: boolean; error?: string } {
  if (process.env.AI_VAPT_ADMIN_PASSCODE && process.env.AI_VAPT_ADMIN_PASSCODE.trim().length > 0) {
    return { ok: false, error: "Admin passcode is already managed by server environment variable AI_VAPT_ADMIN_PASSCODE." };
  }
  if (loadAuthRecord() !== null) {
    return { ok: false, error: "Admin credential has already been claimed on this server." };
  }
  const trimmed = passcode.trim();
  if (trimmed.length < 10) {
    return { ok: false, error: "Admin passcode must be at least 10 characters long." };
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const adminHash = hashSecret(trimmed, salt);
  saveAuthRecord({
    adminHash,
    salt,
    claimedAt: new Date().toISOString(),
    requireAuth: enforceImmediately,
  });
  return { ok: true };
}

export function verifyPasscode(candidate: string): { valid: boolean; role: OperatorRole; userId: string } {
  const trimmed = candidate.trim();
  if (!trimmed) return { valid: false, role: "viewer", userId: "anonymous" };

  // Environment variable passcode always overrides claimed fallback hash
  const envAdmin = (process.env.AI_VAPT_ADMIN_PASSCODE || "").trim();
  if (envAdmin) {
    if (safeEqualHex(trimmed, envAdmin)) {
      return { valid: true, role: "admin", userId: "admin_env" };
    }
    return { valid: false, role: "viewer", userId: "anonymous" };
  }

  const rec = loadAuthRecord();
  if (!rec) return { valid: false, role: "viewer", userId: "anonymous" };
  const candidateHash = hashSecret(trimmed, rec.salt);
  if (safeEqualHex(candidateHash, rec.adminHash)) {
    return { valid: true, role: "admin", userId: "admin_local" };
  }
  return { valid: false, role: "viewer", userId: "anonymous" };
}

export function createOperatorSession(
  userId: string,
  role: OperatorRole,
  authMethod: "bearer" | "loopback_session" = "bearer"
): SessionRecord {
  const token = `aivapt_${crypto.randomBytes(24).toString("hex")}`;
  const now = Date.now();
  const session: SessionRecord = {
    token,
    userId,
    role,
    authMethod,
    createdAt: now,
    lastActiveAt: now,
  };
  sessions.set(token, session);
  return session;
}

export function getOperatorSession(token: string | undefined): SessionRecord | null {
  if (!token) return null;
  const s = sessions.get(token.trim());
  if (!s) return null;
  if (Date.now() - s.createdAt > SESSION_TTL_MS) {
    sessions.delete(token.trim());
    return null;
  }
  s.lastActiveAt = Date.now();
  return s;
}

export function revokeOperatorSession(token: string | undefined): void {
  if (!token) return;
  sessions.delete(token.trim());
}

export function setAuthEnforcementPolicy(requireAuth: boolean): { ok: boolean; error?: string } {
  const envAdmin = (process.env.AI_VAPT_ADMIN_PASSCODE || "").trim();
  const envForcedOn =
    process.env.AI_VAPT_REQUIRE_AUTH === "1" || process.env.AI_VAPT_REQUIRE_AUTH === "true";
  const rec = loadAuthRecord();
  if (!requireAuth) {
    if (envForcedOn || envAdmin) {
      return {
        ok: false,
        error: "Authentication is enforced via server environment variables (AI_VAPT_REQUIRE_AUTH=1 or AI_VAPT_ADMIN_PASSCODE). Update environment configuration to disable.",
      };
    }
    const explicitOptOut =
      process.env.AI_VAPT_REQUIRE_AUTH === "0" || process.env.AI_VAPT_REQUIRE_AUTH === "false";
    if (!isLoopbackBindHost() && !process.env.K_SERVICE && !explicitOptOut) {
      return {
        ok: false,
        error: `Authentication cannot be disabled while bound to non-loopback host "${resolveConfiguredBindHost()}".`,
      };
    }
  }
  if (requireAuth && !envAdmin && !rec) {
    return { ok: false, error: "Claim an admin passcode or set AI_VAPT_ADMIN_PASSCODE before enforcing strict authentication." };
  }
  if (rec) {
    rec.requireAuth = requireAuth;
    saveAuthRecord(rec);
  }
  return { ok: true };
}

function isLoopbackIp(ip: string | undefined): boolean {
  if (!ip) return false;
  const norm = ip.replace(/^::ffff:/, "");
  return norm === "127.0.0.1" || norm === "::1" || norm === "localhost";
}

function extractToken(req: Request): { token?: string; source?: "bearer" | "api_key" } {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
    const t = authHeader.slice(7).trim();
    if (t) return { token: t, source: "bearer" };
  }
  const apiKeyHeader = req.headers["x-api-key"];
  if (typeof apiKeyHeader === "string" && apiKeyHeader.trim()) {
    return { token: apiKeyHeader.trim(), source: "api_key" };
  }
  return {};
}

export function resolveOperatorFromRequest(req: Request): AuthenticatedRequest["operator"] | null {
  const { token, source } = extractToken(req);

  if (token) {
    // 1. Check active in-memory session tokens
    const session = getOperatorSession(token);
    if (session) {
      return {
        userId: session.userId,
        role: session.role,
        authMethod: session.authMethod,
      };
    }

    // 2. Check static server-side API keys (aligned with strix/interface/auth.py)
    const envAdminKey = (process.env.AI_VAPT_ADMIN_KEY || process.env.STRIX_ADMIN_KEY || "").trim();
    const envOperatorKey = (process.env.AI_VAPT_API_KEY || process.env.STRIX_API_KEY || "").trim();
    const envViewerKey = (process.env.AI_VAPT_VIEWER_KEY || "").trim();

    if (envAdminKey && safeEqualHex(token, envAdminKey)) {
      return { userId: "admin_key", role: "admin", authMethod: source === "api_key" ? "api_key" : "bearer" };
    }
    if (envOperatorKey && safeEqualHex(token, envOperatorKey)) {
      return { userId: "operator_key", role: "operator", authMethod: source === "api_key" ? "api_key" : "bearer" };
    }
    if (envViewerKey && safeEqualHex(token, envViewerKey)) {
      return { userId: "viewer_key", role: "viewer", authMethod: source === "api_key" ? "api_key" : "bearer" };
    }
    return null;
  }

  // 3. Trusted local / single-user access when optional authentication is disabled.
  // Permits direct loopback (127.0.0.1/::1/localhost), private GitHub Codespaces forwarded
  // preview (*.app.github.dev), Cloud Run preview (*.run.app when K_SERVICE is set), or
  // explicit Docker loopback-published local container (AI_VAPT_REQUIRE_AUTH=0).
  if (!isAuthStrictlyEnforced()) {
    const ip = req.socket?.remoteAddress || req.ip;
    const rawHost = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim().toLowerCase();
    const isDirectLoopbackHost =
      rawHost.startsWith("localhost") || rawHost.startsWith("127.0.0.1") || rawHost.startsWith("[::1]");
    const isCodespacesPreview = rawHost.endsWith(".app.github.dev") || rawHost.endsWith(".preview.app.github.dev");
    const isCloudRunPreview = Boolean(process.env.K_SERVICE) && (rawHost.endsWith(".run.app") || isDirectLoopbackHost);
    const isLocalDockerOptOut =
      (process.env.AI_VAPT_REQUIRE_AUTH === "0" || process.env.AI_VAPT_REQUIRE_AUTH === "false") &&
      isDirectLoopbackHost;
    const forwardedFor = req.headers["x-forwarded-for"];

    if (
      (isLoopbackIp(ip) && isDirectLoopbackHost && !forwardedFor) ||
      isCodespacesPreview ||
      isCloudRunPreview ||
      isLocalDockerOptOut
    ) {
      return {
        userId: "local_operator",
        role: "admin",
        authMethod: "loopback_session",
      };
    }
  }

  return null;
}

export function getAuthStatusForRequest(req: Request): AuthSessionInfo {
  const op = resolveOperatorFromRequest(req);
  return {
    authenticated: Boolean(op),
    authEnforced: isAuthStrictlyEnforced(),
    bootstrapRequired: isBootstrapRequired(),
    envPasscodeConfigured: Boolean((process.env.AI_VAPT_ADMIN_PASSCODE || "").trim()),
    userId: op?.userId,
    role: op?.role,
    authMethod: op?.authMethod,
  };
}

/**
 * RBAC enforcement middleware for Express routes.
 * Enforces role boundaries AND cross-site request origin safety on mutations.
 */
export function requireOperatorRole(allowedRoles: OperatorRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const op = resolveOperatorFromRequest(req);
    if (!op) {
      res.status(401).json({
        error: "Authentication required. Sign in via Operator Access or provide a valid Authorization: Bearer token.",
      });
      return;
    }

    if (!allowedRoles.includes(op.role)) {
      res.status(403).json({
        error: `Forbidden: role "${op.role}" cannot perform this action (required: ${allowedRoles.join(" or ")}).`,
      });
      return;
    }

    // Cross-site request guard for mutating methods when using ambient loopback session
    if (
      ["POST", "PUT", "PATCH", "DELETE"].includes(req.method) &&
      op.authMethod === "loopback_session"
    ) {
      const origin = req.headers.origin;
      const host = req.headers["x-forwarded-host"] || req.headers.host;
      if (origin && host) {
        try {
          const originHost = new URL(origin).host;
          const expectedHost = String(Array.isArray(host) ? host[0] : host).split(",")[0].trim();
          const hasCustomHeader = Boolean(req.headers["x-requested-with"]);
          if (originHost !== expectedHost && !hasCustomHeader) {
            res.status(403).json({
              error: "Cross-origin state mutation blocked. Include matching Origin or X-Requested-With header.",
            });
            return;
          }
        } catch {
          res.status(403).json({ error: "Invalid Origin header on mutating request." });
          return;
        }
      }
    }

    req.operator = op;
    next();
  };
}
