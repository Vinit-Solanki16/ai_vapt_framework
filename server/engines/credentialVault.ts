import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const STATE_DIR = path.resolve(process.cwd(), ".ai_vapt_state");
const VAULT_FILE = path.join(STATE_DIR, "provider_vault.enc.json");
const LOCAL_KEY_FILE = path.join(STATE_DIR, ".vault.key");

interface EncryptedVaultPayload {
  version: 1;
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
  updatedAt: string;
}

// Ephemeral in-memory credentials (default, zero plaintext persistence)
const memoryKeys = new Map<string, string>();

const ENV_KEY_MAP: Record<string, string> = {
  "provider-openrouter": "OPENROUTER_API_KEY",
  "provider-openai": "OPENAI_API_KEY",
  "provider-anthropic": "ANTHROPIC_API_KEY",
  "provider-google": "GEMINI_API_KEY",
  "provider-google-antigravity": "GEMINI_API_KEY",
  "provider-cloud-hosted": "LLM_API_KEY",
};

function readLocalKeyFile(): string | null {
  try {
    if (!fs.existsSync(LOCAL_KEY_FILE)) return null;
    const raw = fs.readFileSync(LOCAL_KEY_FILE, "utf8").trim();
    return raw.length >= 32 ? raw : null;
  } catch {
    return null;
  }
}

function ensureLocalKeyFile(): string | null {
  const existing = readLocalKeyFile();
  if (existing) return existing;
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    const generated = crypto.randomBytes(32).toString("hex");
    const tmp = `${LOCAL_KEY_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${generated}\n`, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, LOCAL_KEY_FILE);
    return generated;
  } catch {
    return null;
  }
}

function getVaultMasterSecret(createLocalIfMissing = false): string | null {
  const envSecret = (process.env.AI_VAPT_VAULT_SECRET || "").trim();
  if (envSecret.length >= 16) return envSecret;
  if (process.env.AI_VAPT_DISABLE_LOCAL_VAULT_KEY === "1") return null;
  return createLocalIfMissing ? ensureLocalKeyFile() : readLocalKeyFile();
}

export function getVaultMode(): "env_secret" | "local_keyfile" | "memory_only" {
  const envSecret = (process.env.AI_VAPT_VAULT_SECRET || "").trim();
  if (envSecret.length >= 16) return "env_secret";
  if (process.env.AI_VAPT_DISABLE_LOCAL_VAULT_KEY === "1") return "memory_only";
  return "local_keyfile";
}

export function isEncryptedVaultAvailable(): boolean {
  return getVaultMode() !== "memory_only";
}

function readVaultRecords(): Record<string, string> {
  const secret = getVaultMasterSecret(false);
  if (!secret || !fs.existsSync(VAULT_FILE)) return {};
  try {
    const raw = fs.readFileSync(VAULT_FILE, "utf8");
    const parsed = JSON.parse(raw) as EncryptedVaultPayload;
    if (parsed.version !== 1 || !parsed.salt || !parsed.iv || !parsed.authTag || !parsed.ciphertext) {
      return {};
    }
    const key = crypto.scryptSync(secret, Buffer.from(parsed.salt, "hex"), 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(parsed.iv, "hex"));
    decipher.setAuthTag(Buffer.from(parsed.authTag, "hex"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(parsed.ciphertext, "hex")),
      decipher.final(),
    ]).toString("utf8");
    const obj = JSON.parse(plaintext) as Record<string, string>;
    return obj && typeof obj === "object" ? obj : {};
  } catch {
    return {};
  }
}

function writeVaultRecords(records: Record<string, string>): boolean {
  const secret = getVaultMasterSecret(true);
  if (!secret) return false;
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(secret, salt, 32);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const encrypted = Buffer.concat([
      cipher.update(JSON.stringify(records), "utf8"),
      cipher.final(),
    ]);
    const payload: EncryptedVaultPayload = {
      version: 1,
      salt: salt.toString("hex"),
      iv: iv.toString("hex"),
      authTag: cipher.getAuthTag().toString("hex"),
      ciphertext: encrypted.toString("hex"),
      updatedAt: new Date().toISOString(),
    };
    const tmp = `${VAULT_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, VAULT_FILE);
    return true;
  } catch {
    return false;
  }
}

export function setProviderCredential(
  providerId: string,
  apiKey: string,
  options?: { persistEncrypted?: boolean }
): { source: "none" | "memory" | "encrypted_vault"; warning?: string } {
  const trimmed = apiKey.trim();
  if (!trimmed) {
    memoryKeys.delete(providerId);
    if (isEncryptedVaultAvailable() && fs.existsSync(VAULT_FILE)) {
      const existing = readVaultRecords();
      if (providerId in existing) {
        delete existing[providerId];
        writeVaultRecords(existing);
      }
    }
    return { source: "none" };
  }

  memoryKeys.set(providerId, trimmed);

  if (options?.persistEncrypted) {
    if (!isEncryptedVaultAvailable()) {
      return {
        source: "memory",
        warning:
          "Key stored in server memory only because local vault persistence is disabled by AI_VAPT_DISABLE_LOCAL_VAULT_KEY=1.",
      };
    }
    const existing = readVaultRecords();
    existing[providerId] = trimmed;
    const saved = writeVaultRecords(existing);
    return saved
      ? { source: "encrypted_vault" }
      : { source: "memory", warning: "Encrypted vault write failed; credential kept in server memory." };
  }

  return { source: "memory" };
}

export function getProviderCredentialWithSource(providerId: string): {
  apiKey?: string;
  source: "none" | "env" | "memory" | "encrypted_vault";
} {
  const inMem = memoryKeys.get(providerId);
  if (inMem) {
    const vault = readVaultRecords();
    if (vault[providerId] === inMem) {
      return { apiKey: inMem, source: "encrypted_vault" };
    }
    return { apiKey: inMem, source: "memory" };
  }

  const vault = readVaultRecords();
  if (vault[providerId]) {
    memoryKeys.set(providerId, vault[providerId]);
    return { apiKey: vault[providerId], source: "encrypted_vault" };
  }

  const envName = ENV_KEY_MAP[providerId];
  if (envName) {
    const fromEnv = (process.env[envName] || "").trim();
    if (fromEnv) {
      return { apiKey: fromEnv, source: "env" };
    }
  }

  return { source: "none" };
}

export function clearProviderCredential(providerId: string): void {
  memoryKeys.delete(providerId);
  if (isEncryptedVaultAvailable() && fs.existsSync(VAULT_FILE)) {
    const existing = readVaultRecords();
    if (providerId in existing) {
      delete existing[providerId];
      writeVaultRecords(existing);
    }
  }
}
