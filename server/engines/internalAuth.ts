import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const STATE_DIR = path.resolve(process.cwd(), ".ai_vapt_state");
const INTERNAL_TOKEN_FILE = path.join(STATE_DIR, "internal_bridge.token");
const STRIX_HOME_TOKEN_FILE = path.join(os.homedir(), ".strix", "api_token");

let cachedInternalToken: string | null = null;

function readTokenFile(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf8").trim();
    return raw.length >= 16 ? raw : null;
  } catch {
    return null;
  }
}

/**
 * Resolves or automatically provisions a local-first, high-entropy 0600 shared token
 * for authenticated Node <-> Python Strix Gateway IPC.
 *
 * Resolution order:
 * 1. Explicit environment token (AI_VAPT_INTERNAL_TOKEN / AI_VAPT_ADMIN_KEY / AI_VAPT_API_KEY)
 * 2. Local Python Strix operator token (~/.strix/api_token, auto-created by strix/interface/auth.py)
 * 3. Shared workspace bridge token (.ai_vapt_state/internal_bridge.token, auto-provisioned 0600)
 *
 * Never requires a commercial subscription or manual API key entry.
 */
export function resolveInternalBridgeToken(): {
  token: string;
  source: "env" | "strix_home" | "workspace_auto" | "memory_ephemeral";
} {
  const envToken = (
    process.env.AI_VAPT_INTERNAL_TOKEN ||
    process.env.AI_VAPT_ADMIN_KEY ||
    process.env.AI_VAPT_API_KEY ||
    process.env.STRIX_ADMIN_KEY ||
    process.env.STRIX_API_KEY ||
    ""
  ).trim();
  if (envToken) {
    return { token: envToken, source: "env" };
  }

  const strixHomeToken = readTokenFile(STRIX_HOME_TOKEN_FILE);
  if (strixHomeToken) {
    return { token: strixHomeToken, source: "strix_home" };
  }

  const workspaceToken = readTokenFile(INTERNAL_TOKEN_FILE);
  if (workspaceToken) {
    return { token: workspaceToken, source: "workspace_auto" };
  }

  if (cachedInternalToken) {
    return { token: cachedInternalToken, source: "memory_ephemeral" };
  }

  const generated = `aivapt_int_${crypto.randomBytes(24).toString("hex")}`;
  cachedInternalToken = generated;
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    const tmp = `${INTERNAL_TOKEN_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${generated}\n`, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, INTERNAL_TOKEN_FILE);
    return { token: generated, source: "workspace_auto" };
  } catch {
    return { token: generated, source: "memory_ephemeral" };
  }
}

export function getInternalBridgeTokenPath(): string {
  return INTERNAL_TOKEN_FILE;
}
