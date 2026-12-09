import AdmZip from "adm-zip";
import path from "node:path";
import type { ArtifactInputFile, SbomComponent, Severity, UnifiedFinding } from "../types.ts";
import { buildUnifiedFinding } from "./evidenceAndGap.ts";
import { cleanSemver, matchOfflineAdvisories } from "./advisoryDatabase.ts";

const MAX_ARCHIVE_FILES = 500;
const MAX_EXPANDED_BYTES = 25 * 1024 * 1024; // 25 MiB Zip-Bomb protection
const MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB per text file

interface SastRule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  cvss: number;
  confidence: number;
  cweId: string;
  owaspCategory: string;
  extensions: string[];
  regex: RegExp;
  remediation: string;
}

const SAST_RULES: SastRule[] = [
  {
    id: "SAST-SQLI-001",
    title: "Dynamic SQL Query Construction via String Interpolation",
    description: "User-influenced variables appear to be interpolated directly into a SQL statement without parameterized placeholders.",
    severity: "critical",
    cvss: 9.1,
    confidence: 86,
    cweId: "CWE-89",
    owaspCategory: "A03:2021 Injection",
    extensions: [".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php", ".go", ".rb", ".cs"],
    regex: /\b(?:execute|query|rawQuery|exec|cursor\.execute)\s*\(\s*(?:f["']|`[^`]*\$\{|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+)/i,
    remediation: "Use parameterized queries or prepared statements (e.g., cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))) instead of string concatenation.",
  },
  {
    id: "SAST-CMDI-001",
    title: "OS Command Execution with Shell Interpretation Enabled",
    description: "Invoking system shells with dynamic input can permit arbitrary command execution.",
    severity: "critical",
    cvss: 9.4,
    confidence: 88,
    cweId: "CWE-78",
    owaspCategory: "A03:2021 Injection",
    extensions: [".py", ".js", ".ts", ".php", ".rb"],
    regex: /(?:subprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True|os\.system\s*\(|child_process\.exec\s*\(|execSync\s*\([^)]*\$\{)/i,
    remediation: "Pass command arguments as an array with shell=False (Python) or execFile/spawn without shell interpolation (Node.js), and validate inputs against an allowlist.",
  },
  {
    id: "SAST-DESER-001",
    title: "Unsafe Deserialization of Untrusted Data",
    description: "Deserializing arbitrary input using unsafe loaders (pickle, yaml.load without SafeLoader, Java ObjectInputStream) can lead to arbitrary code execution.",
    severity: "critical",
    cvss: 9.0,
    confidence: 90,
    cweId: "CWE-502",
    owaspCategory: "A08:2021 Software and Data Integrity Failures",
    extensions: [".py", ".java", ".php", ".rb", ".js", ".ts"],
    regex: /\b(?:pickle\.loads?|marshal\.loads?|yaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)|unserialize\s*\(|ObjectInputStream\s*\()/i,
    remediation: "Replace unsafe deserializers with strict JSON schemas or yaml.safe_load(), and verify cryptographic integrity before parsing external payloads.",
  },
  {
    id: "SAST-EVAL-001",
    title: "Dynamic Code Evaluation (eval / exec / Function constructor)",
    description: "Evaluating strings as executable code exposes the application to code injection if any part of the input is externally controlled.",
    severity: "high",
    cvss: 8.2,
    confidence: 82,
    cweId: "CWE-95",
    owaspCategory: "A03:2021 Injection",
    extensions: [".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb"],
    regex: /\b(?:eval\s*\(|new\s+Function\s*\(|exec\s*\([^)]*input|ast\.literal_eval\s*\(\s*\))/i,
    remediation: "Avoid eval()/exec() entirely. Use structured parsers (JSON.parse, ast.literal_eval for safe Python literals) or explicit dispatch tables.",
  },
  {
    id: "SAST-XSS-001",
    title: "Unsafe Raw HTML Injection Sink",
    description: "Writing unescaped data directly to DOM HTML sinks enables cross-site scripting (XSS).",
    severity: "high",
    cvss: 7.5,
    confidence: 80,
    cweId: "CWE-79",
    owaspCategory: "A03:2021 Injection",
    extensions: [".js", ".ts", ".jsx", ".tsx", ".html", ".vue", ".svelte"],
    regex: /(?:dangerouslySetInnerHTML\s*=|\.innerHTML\s*=|document\.write\s*\(|v-html\s*=)/i,
    remediation: "Use safe text bindings (textContent, React JSX text nodes) or sanitize untrusted HTML strictly with DOMPurify before rendering.",
  },
  {
    id: "SAST-CRYPTO-001",
    title: "Weak Cryptographic Hash or Legacy Cipher Usage",
    description: "MD5, SHA-1, DES, or ECB mode are cryptographically broken and unsuitable for passwords, tokens, or integrity checks.",
    severity: "medium",
    cvss: 5.9,
    confidence: 85,
    cweId: "CWE-327",
    owaspCategory: "A02:2021 Cryptographic Failures",
    extensions: [".py", ".js", ".ts", ".java", ".go", ".php", ".cs", ".rb"],
    regex: /(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)|Cipher\.getInstance\s*\(\s*["'](?:DES|AES\/ECB)|MODE_ECB)/i,
    remediation: "Use SHA-256/SHA-3 for digests, Argon2id/bcrypt/scrypt for password hashing, and AES-GCM or ChaCha20-Poly1305 for authenticated encryption.",
  },
  {
    id: "SAST-TLS-001",
    title: "TLS Certificate Verification Disabled",
    description: "Disabling SSL/TLS verification permits man-in-the-middle interception of credentials and data.",
    severity: "high",
    cvss: 7.4,
    confidence: 92,
    cweId: "CWE-295",
    owaspCategory: "A02:2021 Cryptographic Failures",
    extensions: [".py", ".js", ".ts", ".go", ".java", ".rb", ".php"],
    regex: /(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0)/i,
    remediation: "Enable strict TLS certificate verification and pin or trust only organizational CA bundles rather than disabling verification.",
  },
  {
    id: "SAST-JWT-001",
    title: "Insecure JWT Verification or Weak Signing Algorithm",
    description: "Decoding JWTs without signature verification or allowing algorithm 'none' allows token forgery.",
    severity: "critical",
    cvss: 9.1,
    confidence: 88,
    cweId: "CWE-347",
    owaspCategory: "A07:2021 Identification and Authentication Failures",
    extensions: [".py", ".js", ".ts", ".java", ".go", ".php"],
    regex: /(?:verify_signature["']?\s*:\s*False|algorithms\s*=\s*\[[^\]]*["']none["']|jwt\.decode\s*\([^)]*verify\s*=\s*False)/i,
    remediation: "Always verify JWT signatures using an explicit algorithm allowlist (e.g., RS256 or ES256) and never use decode() without signature checks for auth decisions.",
  },
  {
    id: "SAST-PATH-001",
    title: "Potential Path Traversal in File System Access",
    description: "Constructing file paths directly from request inputs without canonical containment checks can expose arbitrary host files.",
    severity: "high",
    cvss: 7.8,
    confidence: 74,
    cweId: "CWE-22",
    owaspCategory: "A01:2021 Broken Access Control",
    extensions: [".py", ".js", ".ts", ".java", ".go", ".php"],
    regex: /(?:sendFile|readFileSync|open|os\.path\.join)\s*\([^)]*(?:req\.(?:query|params|body)|request\.(?:args|form)|\$_GET|\$_POST)/i,
    remediation: "Normalize paths with path.resolve()/Path.resolve() and assert that the canonical path starts with the intended base directory plus path separator.",
  },
  {
    id: "SAST-CORS-001",
    title: "Overly Permissive CORS Policy with Credentials",
    description: "Combining wildcard origins or reflected origins with credentials exposes authenticated API responses to untrusted origins.",
    severity: "medium",
    cvss: 6.5,
    confidence: 82,
    cweId: "CWE-942",
    owaspCategory: "A05:2021 Security Misconfiguration",
    extensions: [".py", ".js", ".ts", ".java", ".go", ".yaml", ".yml", ".json"],
    regex: /(?:Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']\s*\])/i,
    remediation: "Restrict CORS Access-Control-Allow-Origin to an explicit allowlist of trusted origins, especially on authenticated endpoints.",
  },
  {
    id: "SAST-DEBUG-001",
    title: "Production Debug Mode Enabled",
    description: "Running web frameworks with DEBUG=True exposes stack traces, environment variables, and interactive debuggers.",
    severity: "medium",
    cvss: 6.1,
    confidence: 84,
    cweId: "CWE-489",
    owaspCategory: "A05:2021 Security Misconfiguration",
    extensions: [".py", ".js", ".ts", ".env", ".yml", ".yaml", ".properties", ".toml"],
    regex: /(?:^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|FLASK_DEBUG\s*=\s*1)/i,
    remediation: "Disable debug mode in production configurations and drive environment-specific behavior from deployment secrets/variables.",
  },
  {
    id: "SAST-SSRF-001",
    title: "Potential Server-Side Request Forgery (SSRF) Sink",
    description: "Outbound HTTP requests constructed directly from user-supplied URLs or query parameters can reach internal services or cloud metadata endpoints.",
    severity: "high",
    cvss: 8.6,
    confidence: 78,
    cweId: "CWE-918",
    owaspCategory: "A10:2021 Server-Side Request Forgery (SSRF)",
    extensions: [".py", ".js", ".ts", ".go", ".java", ".php", ".rb"],
    regex: /(?:requests\.(?:get|post|put|request)|urllib\.request\.urlopen|fetch|axios\.(?:get|post)|http\.Get)\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:args|form|values|json)|r\.URL\.Query\(\)|\$_GET|\$_POST)/i,
    remediation: "Validate target URLs against an explicit hostname/scheme allowlist, resolve DNS before connecting, and block loopback, RFC1918 private, and link-local metadata IP ranges.",
  },
  {
    id: "SAST-XXE-001",
    title: "XML External Entity (XXE) Processing Risk",
    description: "Parsing untrusted XML with default entity resolution enabled can disclose local files or trigger SSRF.",
    severity: "high",
    cvss: 8.2,
    confidence: 80,
    cweId: "CWE-611",
    owaspCategory: "A05:2021 Security Misconfiguration",
    extensions: [".py", ".java", ".php", ".cs", ".js", ".ts"],
    regex: /(?:xml\.etree\.ElementTree\.fromstring|lxml\.etree\.XMLParser\([^)]*resolve_entities\s*=\s*True|DocumentBuilderFactory\.newInstance\(|SAXParserFactory\.newInstance\(|LIBXML_NOENT)/i,
    remediation: "Use defusedxml in Python or explicitly disable DOCTYPE declarations and external entities (disallow-doctype-decl=true) on XML parsers.",
  },
  {
    id: "SAST-SSTI-001",
    title: "Server-Side Template Injection (SSTI) Sink",
    description: "Rendering dynamically constructed template strings with request data allows arbitrary code execution within the template engine.",
    severity: "critical",
    cvss: 9.3,
    confidence: 86,
    cweId: "CWE-1336",
    owaspCategory: "A03:2021 Injection",
    extensions: [".py", ".js", ".ts", ".java", ".php", ".rb"],
    regex: /(?:render_template_string\s*\(|jinja2\.Template\s*\(|ejs\.render\s*\([^)]*(?:req\.|request\.)|pug\.render\s*\()/i,
    remediation: "Render static template files and pass user input strictly as template context variables rather than concatenating input into template source.",
  },
  {
    id: "SAST-NOSQL-001",
    title: "Potential NoSQL Injection via Unvalidated Query Operators",
    description: "Passing raw request body/query objects or $where expressions into NoSQL queries allows operator injection and authentication bypass.",
    severity: "high",
    cvss: 8.4,
    confidence: 80,
    cweId: "CWE-943",
    owaspCategory: "A03:2021 Injection",
    extensions: [".js", ".ts", ".py", ".php", ".java"],
    regex: /(?:\$where\s*:|\.(?:find|findOne|updateOne|deleteOne)\s*\(\s*req\.(?:body|query)\b)/i,
    remediation: "Validate and coerce input fields to expected primitive types (e.g., String(req.body.username)) with a schema validator before constructing NoSQL filters, and avoid $where.",
  },
  {
    id: "SAST-PROTO-001",
    title: "Potential Prototype Pollution via Unsafe Deep Merge",
    description: "Merging untrusted request payloads into plain JavaScript objects without blocking __proto__, constructor, or prototype keys can alter global prototypes.",
    severity: "high",
    cvss: 7.5,
    confidence: 74,
    cweId: "CWE-1321",
    owaspCategory: "A08:2021 Software and Data Integrity Failures",
    extensions: [".js", ".ts", ".jsx", ".tsx"],
    regex: /(?:_\.(?:merge|defaultsDeep|set)\s*\([^)]*req\.(?:body|query)|Object\.assign\s*\(\s*[A-Za-z0-9_$.]+\s*,\s*req\.body\b|\[\s*["']__proto__["']\s*\])/i,
    remediation: "Validate input schemas with strict allowlists (e.g., Zod/AJV), use Object.create(null) or Map for dynamic keys, and explicitly reject __proto__/constructor/prototype keys.",
  },
  {
    id: "SAST-REDIR-001",
    title: "Unvalidated Open Redirect",
    description: "Redirecting users directly to URLs supplied in query or body parameters facilitates phishing and OAuth token leakage.",
    severity: "medium",
    cvss: 6.1,
    confidence: 80,
    cweId: "CWE-601",
    owaspCategory: "A01:2021 Broken Access Control",
    extensions: [".py", ".js", ".ts", ".java", ".go", ".php", ".rb"],
    regex: /(?:res\.redirect\s*\(\s*req\.(?:query|body|params)|redirect\s*\(\s*request\.(?:args|form)\.get|http\.Redirect\s*\([^)]*r\.URL\.Query)/i,
    remediation: "Restrict redirect destinations to relative paths verified against an explicit allowlist of trusted routes or hostnames.",
  },
  {
    id: "SAST-MASSASSIGN-001",
    title: "Potential Mass Assignment from Unfiltered Request Body",
    description: "Passing req.body or request.json directly into ORM model creation/updates may let attackers overwrite privileged fields such as role or isAdmin.",
    severity: "high",
    cvss: 7.6,
    confidence: 75,
    cweId: "CWE-915",
    owaspCategory: "A01:2021 Broken Access Control",
    extensions: [".js", ".ts", ".py", ".rb", ".java", ".php"],
    regex: /\.(?:create|update|findByIdAndUpdate|save)\s*\(\s*(?:req\.body|request\.(?:json|get_json\(\)))\s*[),]/i,
    remediation: "Explicitly pick only permitted user-editable fields into a DTO before persisting changes to database models.",
  },
  {
    id: "SAST-PRNG-001",
    title: "Non-Cryptographic Random Generator Used for Security Token",
    description: "Math.random() and Python random.* are predictable and unsuitable for session tokens, CSRF nonces, reset codes, or cryptographic keys.",
    severity: "medium",
    cvss: 6.5,
    confidence: 82,
    cweId: "CWE-338",
    owaspCategory: "A02:2021 Cryptographic Failures",
    extensions: [".py", ".js", ".ts", ".java", ".go", ".php"],
    regex: /(?:(?:token|secret|nonce|csrf|session|apikey|reset|otp|key)[A-Za-z0-9_]*\s*[:=].*(?:Math\.random\(|random\.(?:random|randint|choice)\())/i,
    remediation: "Use a CSPRNG: crypto.randomBytes()/crypto.randomUUID() in Node.js or secrets.token_urlsafe() in Python.",
  },
  {
    id: "SAST-COOKIE-001",
    title: "Insecure Session Cookie Configuration",
    description: "Disabling HttpOnly or Secure flags on cookies exposes session tokens to XSS theft or cleartext network interception.",
    severity: "medium",
    cvss: 6.1,
    confidence: 85,
    cweId: "CWE-614",
    owaspCategory: "A05:2021 Security Misconfiguration",
    extensions: [".py", ".js", ".ts", ".java", ".go", ".php"],
    regex: /(?:httpOnly\s*:\s*false|httponly\s*=\s*False|secure\s*:\s*false|SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False)/i,
    remediation: "Set HttpOnly=true, Secure=true, and SameSite=Lax or Strict on all authentication and session cookies.",
  },
  {
    id: "SAST-TIMING-001",
    title: "Timing-Unsafe Secret or Signature Comparison",
    description: "Comparing HMAC signatures, API keys, or reset tokens with standard equality operators can leak byte-by-byte timing differences.",
    severity: "low",
    cvss: 4.8,
    confidence: 74,
    cweId: "CWE-208",
    owaspCategory: "A02:2021 Cryptographic Failures",
    extensions: [".py", ".js", ".ts", ".go", ".java", ".php"],
    regex: /\b(?:hmac|signature|webhook_?sig|api_?key|expected_?token)[A-Za-z0-9_]*\s*(?:===|==|!==|!=)\s*[A-Za-z0-9_$.]+/i,
    remediation: "Use constant-time comparison helpers: crypto.timingSafeEqual() (Node.js), hmac.compare_digest() (Python), or subtle.ConstantTimeCompare() (Go).",
  },
  {
    id: "SAST-CBUF-001",
    title: "Unsafe C/C++ Memory or Format-String Function Usage",
    description: "Unbounded C string copy or uncontrolled format-string calls can cause stack/heap buffer overflows or memory corruption.",
    severity: "high",
    cvss: 8.8,
    confidence: 88,
    cweId: "CWE-120",
    owaspCategory: "A06:2021 Vulnerable and Outdated Components",
    extensions: [".c", ".cpp", ".cc", ".h", ".hpp"],
    regex: /\b(?:gets\s*\(|strcpy\s*\(|strcat\s*\(|sprintf\s*\(|vsprintf\s*\(|scanf\s*\(\s*["']%s["']|printf\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\))/i,
    remediation: "Replace unbounded functions with length-checked alternatives (fgets, snprintf, strlcpy/strncpy with explicit null-termination) and always pass constant format strings.",
  },
  {
    id: "SAST-LOG-001",
    title: "Potential Log Injection / Sensitive Header Logging",
    description: "Logging raw request Authorization headers or unsanitized newline-bearing user inputs risks credential leakage into logs or log forging.",
    severity: "low",
    cvss: 4.3,
    confidence: 76,
    cweId: "CWE-117",
    owaspCategory: "A09:2021 Security Logging and Monitoring Failures",
    extensions: [".py", ".js", ".ts", ".java", ".go"],
    regex: /(?:console\.log|logger\.(?:info|debug|warn|error)|logging\.(?:info|debug|warning|error))\s*\([^)]*(?:req\.headers\.authorization|request\.headers\.get\(["']Authorization|password\s*=)/i,
    remediation: "Never log Authorization tokens, cookies, or passwords, and strip control characters (CR/LF) from user-supplied log fields.",
  },
];

interface SecretRule {
  id: string;
  title: string;
  severity: Severity;
  cvss: number;
  regex: RegExp;
}

const SECRET_RULES: SecretRule[] = [
  {
    id: "SEC-AWS-001",
    title: "Hardcoded AWS Access Key Identifier",
    severity: "critical",
    cvss: 9.3,
    regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: "SEC-PRIVKEY-001",
    title: "Embedded Cryptographic Private Key Material",
    severity: "critical",
    cvss: 9.6,
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
  },
  {
    id: "SEC-GITHUB-001",
    title: "Hardcoded GitHub Personal Access Token",
    severity: "critical",
    cvss: 9.1,
    regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{24,}\b/,
  },
  {
    id: "SEC-STRIPE-001",
    title: "Hardcoded Stripe Live API Secret Key",
    severity: "critical",
    cvss: 9.4,
    regex: /\b(?:sk_live_|rk_live_)[0-9a-zA-Z]{20,}\b/,
  },
  {
    id: "SEC-SLACK-001",
    title: "Hardcoded Slack API / Webhook Token",
    severity: "high",
    cvss: 8.2,
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/,
  },
  {
    id: "SEC-SENDGRID-001",
    title: "Hardcoded SendGrid API Key",
    severity: "high",
    cvss: 8.1,
    regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{24,}\b/,
  },
  {
    id: "SEC-OPENAI-001",
    title: "Hardcoded AI Provider or Cloud API Key",
    severity: "high",
    cvss: 8.4,
    regex: /\b(?:sk-or-v1-[A-Za-z0-9]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}|AIza[0-9A-Za-z_-]{35})\b/,
  },
  {
    id: "SEC-DBURI-001",
    title: "Hardcoded Database Connection String with Password",
    severity: "high",
    cvss: 8.6,
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/]+:[^@\s/]{4,}@[^\s"']+/,
  },
  {
    id: "SEC-JWT-001",
    title: "Hardcoded Signed JWT Bearer Credential",
    severity: "high",
    cvss: 7.8,
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b/,
  },
  {
    id: "SEC-HARDCODED-001",
    title: "Hardcoded Secret or Password Literal",
    severity: "high",
    cvss: 7.9,
    regex: /\b(?:JWT_SECRET|SECRET_KEY|API_SECRET|DB_PASSWORD|ADMIN_PASSWORD|AWS_SECRET_ACCESS_KEY|PRIVATE_KEY_ID|CLIENT_SECRET)\s*[:=]\s*["'][^"'\s]{8,}["']/i,
  },
];

function computeStringShannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const GENERIC_ENTROPY_SECRET_ASSIGNMENT =
  /\b([A-Za-z0-9_]*(?:secret|token|apikey|api_key|passwd|password|credential|auth_key|signing_key|private_key)[A-Za-z0-9_]*)\s*[:=]\s*["']([A-Za-z0-9+/=_!@#$%^&*~.-]{20,128})["']/i;

// Advisory matching & SemVer comparison are provided by ./advisoryDatabase.ts (65+ curated CVEs across 8 ecosystems).
function cleanVersion(raw: string): string {
  return cleanSemver(raw);
}

/**
 * Safely unpacks uploaded ZIP archives with strict Zip-Slip and Zip-Bomb guards.
 */
export function safelyExpandArtifacts(inputs: ArtifactInputFile[]): {
  files: ArtifactInputFile[];
  warnings: string[];
} {
  const expanded: ArtifactInputFile[] = [];
  const warnings: string[] = [];
  let totalBytes = 0;

  for (const input of inputs) {
    const ext = path.extname(input.name).toLowerCase();
    if (ext === ".zip" || ext === ".apk" || ext === ".ipa") {
      try {
        const zip = new AdmZip(input.content);
        const entries = zip.getEntries();
        if (entries.length > MAX_ARCHIVE_FILES) {
          warnings.push(
            `Archive "${input.name}" contains ${entries.length} entries; capped inspection at ${MAX_ARCHIVE_FILES} files to protect resources.`
          );
        }
        for (const entry of entries.slice(0, MAX_ARCHIVE_FILES)) {
          if (entry.isDirectory) continue;
          const rawName = entry.rawEntryName ? entry.rawEntryName.toString("utf8") : entry.entryName;
          const normalized = path.posix.normalize(rawName.replace(/\\/g, "/"));
          if (
            rawName.includes("..") ||
            normalized.startsWith("..") ||
            normalized.startsWith("/") ||
            normalized.includes("/../")
          ) {
            warnings.push(`Blocked potential Zip-Slip path traversal entry: ${rawName}`);
            continue;
          }
          const uncompressedSize = entry.header.size || 0;
          if (totalBytes + uncompressedSize > MAX_EXPANDED_BYTES) {
            warnings.push(`Reached 25 MiB expanded archive safety cap while inspecting "${input.name}".`);
            break;
          }
          const data = entry.getData();
          totalBytes += data.length;
          expanded.push({ name: normalized, content: data });
        }
      } catch (err) {
        warnings.push(
          `Could not expand archive "${input.name}" as ZIP (${err instanceof Error ? err.message : "invalid archive"}); inspecting raw bytes.`
        );
        expanded.push(input);
      }
    } else {
      expanded.push(input);
    }
  }

  return { files: expanded, warnings };
}

function isLikelyText(buf: Buffer): boolean {
  const sample = buf.subarray(0, Math.min(buf.length, 1024));
  let nullBytes = 0;
  for (let i = 0; i < sample.length; i++) {
    if (sample[i] === 0) nullBytes++;
  }
  return nullBytes === 0;
}

function parseManifestForSbom(fileName: string, text: string): SbomComponent[] {
  const base = path.posix.basename(fileName).toLowerCase();
  const components: SbomComponent[] = [];
  const seenPurls = new Set<string>();

  const pushComponent = (comp: SbomComponent) => {
    if (seenPurls.has(comp.purl)) return;
    seenPurls.add(comp.purl);
    components.push(comp);
  };

  if (base === "package.json") {
    try {
      const pkg = JSON.parse(text) as Record<string, unknown>;
      const deps = {
        ...((pkg.dependencies as Record<string, string>) || {}),
        ...((pkg.devDependencies as Record<string, string>) || {}),
      };
      for (const [name, rawVer] of Object.entries(deps)) {
        const version = cleanVersion(String(rawVer));
        pushComponent({
          name,
          version,
          ecosystem: "npm",
          purl: `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`,
          sourceFile: fileName,
          knownAdvisories: [],
        });
      }
    } catch {
      // Ignore malformed JSON
    }
  } else if (base === "package-lock.json") {
    try {
      const lock = JSON.parse(text) as {
        packages?: Record<string, { version?: string; name?: string }>;
        dependencies?: Record<string, { version?: string }>;
      };
      if (lock.packages && typeof lock.packages === "object") {
        for (const [pkgPath, meta] of Object.entries(lock.packages)) {
          if (!pkgPath || !meta?.version) continue;
          const idx = pkgPath.lastIndexOf("node_modules/");
          const name = meta.name || (idx >= 0 ? pkgPath.slice(idx + "node_modules/".length) : pkgPath);
          const version = cleanVersion(String(meta.version));
          pushComponent({
            name,
            version,
            ecosystem: "npm",
            purl: `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`,
            sourceFile: fileName,
            knownAdvisories: [],
          });
        }
      } else if (lock.dependencies && typeof lock.dependencies === "object") {
        for (const [name, meta] of Object.entries(lock.dependencies)) {
          if (!meta?.version) continue;
          const version = cleanVersion(String(meta.version));
          pushComponent({
            name,
            version,
            ecosystem: "npm",
            purl: `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`,
            sourceFile: fileName,
            knownAdvisories: [],
          });
        }
      }
    } catch {
      // Ignore malformed JSON
    }
  } else if (base === "requirements.txt" || base.endsWith("requirements.txt")) {
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("-")) continue;
      const m = trimmed.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)\s*([0-9][A-Za-z0-9_.-]*)/);
      if (m) {
        const name = m[1].toLowerCase();
        const version = m[2];
        pushComponent({
          name,
          version,
          ecosystem: "pypi",
          purl: `pkg:pypi/${name}@${version}`,
          sourceFile: fileName,
          knownAdvisories: [],
        });
      }
    }
  } else if (base === "pyproject.toml") {
    // Parse PEP 621 dependencies = ["pkg>=1.2.3", ...] and poetry [tool.poetry.dependencies]
    const pepMatches = text.matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)\s*([0-9][A-Za-z0-9_.-]*)["']/g);
    for (const m of pepMatches) {
      const name = m[1].toLowerCase();
      const version = m[2];
      pushComponent({
        name,
        version,
        ecosystem: "pypi",
        purl: `pkg:pypi/${name}@${version}`,
        sourceFile: fileName,
        knownAdvisories: [],
      });
    }
    const poetryMatches = text.matchAll(/^\s*([A-Za-z0-9_.-]+)\s*=\s*["'][\^~>=<]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)["']/gm);
    for (const m of poetryMatches) {
      const name = m[1].toLowerCase();
      if (["python", "version", "requires-python"].includes(name)) continue;
      const version = m[2];
      pushComponent({
        name,
        version,
        ecosystem: "pypi",
        purl: `pkg:pypi/${name}@${version}`,
        sourceFile: fileName,
        knownAdvisories: [],
      });
    }
  } else if (base === "go.mod") {
    for (const line of text.split(/\r?\n/)) {
      const m = line.trim().match(/^([a-zA-Z0-9.\-_/]+)\s+v([0-9]+\.[0-9]+\.[0-9][^\s]*)/);
      if (m) {
        pushComponent({
          name: m[1],
          version: m[2],
          ecosystem: "golang",
          purl: `pkg:golang/${m[1]}@v${m[2]}`,
          sourceFile: fileName,
          knownAdvisories: [],
        });
      }
    }
  } else if (base === "pom.xml") {
    const depMatches = text.matchAll(
      /<dependency>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?<version>([^<]+)<\/version>[\s\S]*?<\/dependency>/g
    );
    for (const m of depMatches) {
      const name = m[1].trim();
      const version = m[2].trim();
      pushComponent({
        name,
        version,
        ecosystem: "maven",
        purl: `pkg:maven/${name}@${version}`,
        sourceFile: fileName,
        knownAdvisories: [],
      });
    }
  } else if (base === "gemfile.lock") {
    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s{4}([a-zA-Z0-9_.-]+)\s+\(([0-9]+\.[0-9]+(?:\.[0-9]+)?)\)/);
      if (m) {
        const name = m[1].toLowerCase();
        const version = m[2];
        pushComponent({
          name,
          version,
          ecosystem: "gem",
          purl: `pkg:gem/${name}@${version}`,
          sourceFile: fileName,
          knownAdvisories: [],
        });
      }
    }
  } else if (base === "yarn.lock") {
    const blocks = text.split(/\r?\n\r?\n/);
    for (const block of blocks) {
      const nameMatch = block.match(/^["']?(@?[^@"\s:]+)@/m);
      const verMatch = block.match(/^\s+version(?:\s+"([^"]+)"|:\s*"?([0-9][^"\s]+)"?)/m);
      if (nameMatch && verMatch) {
        const name = nameMatch[1];
        const version = cleanVersion(verMatch[1] || verMatch[2]);
        pushComponent({
          name,
          version,
          ecosystem: "npm",
          purl: `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`,
          sourceFile: fileName,
          knownAdvisories: [],
        });
      }
    }
  } else if (base === "poetry.lock" || base === "cargo.lock") {
    const eco = base === "poetry.lock" ? "pypi" : "cargo";
    const blocks = text.split(/\[\[package\]\]/);
    for (const block of blocks.slice(1)) {
      const nm = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
      const vm = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
      if (nm && vm) {
        const name = nm[1].toLowerCase();
        const version = cleanVersion(vm[1]);
        pushComponent({
          name,
          version,
          ecosystem: eco,
          purl: `pkg:${eco}/${name}@${version}`,
          sourceFile: fileName,
          knownAdvisories: [],
        });
      }
    }
  } else if (base === "cargo.toml") {
    const matches = text.matchAll(/^\s*([a-zA-Z0-9_-]+)\s*=\s*(?:"([\^~>=<]*[0-9]+\.[0-9]+(?:\.[0-9]+)?)"|\{[^}]*version\s*=\s*"([\^~>=<]*[0-9]+\.[0-9]+(?:\.[0-9]+)?)"[^}]*\})/gm);
    for (const m of matches) {
      const name = m[1].toLowerCase();
      if (["version", "edition", "rust-version"].includes(name)) continue;
      const version = cleanVersion(m[2] || m[3]);
      pushComponent({
        name,
        version,
        ecosystem: "cargo",
        purl: `pkg:cargo/${name}@${version}`,
        sourceFile: fileName,
        knownAdvisories: [],
      });
    }
  } else if (base === "pipfile.lock") {
    try {
      const lock = JSON.parse(text) as {
        default?: Record<string, { version?: string }>;
        develop?: Record<string, { version?: string }>;
      };
      const all = { ...(lock.default || {}), ...(lock.develop || {}) };
      for (const [name, meta] of Object.entries(all)) {
        if (!meta?.version) continue;
        const version = cleanVersion(meta.version);
        pushComponent({
          name: name.toLowerCase(),
          version,
          ecosystem: "pypi",
          purl: `pkg:pypi/${name.toLowerCase()}@${version}`,
          sourceFile: fileName,
          knownAdvisories: [],
        });
      }
    } catch {
      // Ignore malformed JSON
    }
  } else if (base === "composer.json" || base === "composer.lock") {
    try {
      const parsed = JSON.parse(text) as {
        require?: Record<string, string>;
        "require-dev"?: Record<string, string>;
        packages?: Array<{ name?: string; version?: string }>;
        "packages-dev"?: Array<{ name?: string; version?: string }>;
      };
      if (base === "composer.lock") {
        for (const p of [...(parsed.packages || []), ...(parsed["packages-dev"] || [])]) {
          if (!p.name || !p.version) continue;
          const version = cleanVersion(p.version);
          pushComponent({
            name: p.name.toLowerCase(),
            version,
            ecosystem: "composer",
            purl: `pkg:composer/${p.name.toLowerCase()}@${version}`,
            sourceFile: fileName,
            knownAdvisories: [],
          });
        }
      } else {
        const deps = { ...(parsed.require || {}), ...(parsed["require-dev"] || {}) };
        for (const [name, rawVer] of Object.entries(deps)) {
          if (name === "php" || name.startsWith("ext-")) continue;
          const version = cleanVersion(String(rawVer));
          pushComponent({
            name: name.toLowerCase(),
            version,
            ecosystem: "composer",
            purl: `pkg:composer/${name.toLowerCase()}@${version}`,
            sourceFile: fileName,
            knownAdvisories: [],
          });
        }
      }
    } catch {
      // Ignore malformed JSON
    }
  } else if (base === "build.gradle" || base === "build.gradle.kts") {
    const depMatches = text.matchAll(/(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*["']([^:"']+):([^:"']+):([0-9][^"']+)["']\s*\)?/g);
    for (const m of depMatches) {
      const name = m[2].trim();
      const version = cleanVersion(m[3].trim());
      pushComponent({
        name,
        version,
        ecosystem: "maven",
        purl: `pkg:maven/${m[1].trim()}/${name}@${version}`,
        sourceFile: fileName,
        knownAdvisories: [],
      });
    }
  } else if (base.endsWith(".csproj")) {
    const depMatches = text.matchAll(/<PackageReference\s+[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"/gi);
    for (const m of depMatches) {
      const name = m[1].trim();
      const version = cleanVersion(m[2].trim());
      pushComponent({
        name,
        version,
        ecosystem: "nuget",
        purl: `pkg:nuget/${name}@${version}`,
        sourceFile: fileName,
        knownAdvisories: [],
      });
    }
  }

  // Match against expanded offline SemVer advisory DB (65+ advisories across 8 ecosystems)
  for (const comp of components) {
    comp.knownAdvisories.push(...matchOfflineAdvisories(comp));
  }

  return components;
}

function isPureCommentLine(trimmed: string): boolean {
  return (
    trimmed.startsWith("//") ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("<!--")
  );
}

/**
 * Multi-line intra-file taint & structural security analyzer.
 * Tracks untrusted request variables across lines into SQL, OS command, path, SSRF, and redirect sinks,
 * plus multi-line unsafe CORS blocks and unauthenticated privileged admin routes.
 */
function runStructuralSourceAnalysis(
  runId: string,
  fileName: string,
  ext: string,
  text: string,
  lines: string[]
): UnifiedFinding[] {
  const findings: UnifiedFinding[] = [];
  if (![".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".php", ".rb"].includes(ext)) {
    return findings;
  }

  // 1. Track tainted variables assigned from HTTP request inputs across lines
  const taintedVars = new Map<string, { line: number; source: string }>();
  const taintAssignRegex =
    /(?:(?:const|let|var|final\s+\w+)\s+)?([A-Za-z_][A-Za-z0-9_]{1,32})\s*(?::=?|=)\s*([^\n;]*(?:req\.(?:query|body|params|headers)|request\.(?:args|form|values|json|GET|POST|get_json)|\$_(?:GET|POST|REQUEST)|r\.URL\.Query\(\)|c\.Query\()[^\n;]*)/;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || isPureCommentLine(trimmed)) continue;
    const m = trimmed.match(taintAssignRegex);
    if (m) {
      taintedVars.set(m[1], { line: i + 1, source: m[2].trim().slice(0, 80) });
    }
  }

  if (taintedVars.size > 0) {
    const sinkDefs: Array<{
      id: string;
      title: string;
      severity: Severity;
      cvss: number;
      cweId: string;
      owasp: string;
      sinkRegex: (varName: string) => RegExp;
      remediation: string;
    }> = [
      {
        id: "TAINT-SQLI-001",
        title: "Multi-Line Tainted Input Flowing into Dynamic SQL Sink",
        severity: "critical",
        cvss: 9.2,
        cweId: "CWE-89",
        owasp: "A03:2021 Injection",
        sinkRegex: (v) =>
          new RegExp(
            `(?:execute|query|rawQuery)\\s*\\([^\\n]*(?:\\+\\s*${v}\\b|\\$\\{${v}\\}|\\{${v}\\}|%\\s*\\(?${v}\\b)`
          ),
        remediation: "Bind tainted request variables via parameterized query placeholders instead of interpolating them into SQL strings.",
      },
      {
        id: "TAINT-CMDI-001",
        title: "Multi-Line Tainted Input Flowing into OS Command Execution",
        severity: "critical",
        cvss: 9.5,
        cweId: "CWE-78",
        owasp: "A03:2021 Injection",
        sinkRegex: (v) =>
          new RegExp(`(?:exec|execSync|os\\.system|subprocess\\.(?:run|Popen|call))\\s*\\([^\\n]*\\b${v}\\b`),
        remediation: "Avoid passing user-controlled variables to OS command invocations; use execFile/spawn with shell=false and strict allowlist validation.",
      },
      {
        id: "TAINT-SSRF-001",
        title: "Multi-Line Tainted URL Variable Flowing into Outbound HTTP Request (SSRF)",
        severity: "high",
        cvss: 8.6,
        cweId: "CWE-918",
        owasp: "A10:2021 Server-Side Request Forgery (SSRF)",
        sinkRegex: (v) =>
          new RegExp(`(?:fetch|axios\\.(?:get|post|request)|requests\\.(?:get|post|request)|http\\.Get)\\s*\\(\\s*${v}\\b`),
        remediation: "Validate user-controlled URLs against a strict scheme/host allowlist and block loopback, private RFC1918, and cloud metadata IPs.",
      },
      {
        id: "TAINT-PATH-001",
        title: "Multi-Line Tainted Path Variable Flowing into Filesystem Read/Send",
        severity: "high",
        cvss: 7.8,
        cweId: "CWE-22",
        owasp: "A01:2021 Broken Access Control",
        sinkRegex: (v) =>
          new RegExp(`(?:readFileSync|readFile|sendFile|open|os\\.path\\.join)\\s*\\([^\\n]*\\b${v}\\b`),
        remediation: "Canonicalize paths with path.resolve()/Path.resolve() and assert containment within the intended base directory before accessing files.",
      },
    ];

    const emittedSinks = new Set<string>();
    for (const [varName, originInfo] of taintedVars.entries()) {
      for (const sink of sinkDefs) {
        if (emittedSinks.has(sink.id)) continue;
        const rx = sink.sinkRegex(varName);
        for (let i = originInfo.line; i < lines.length; i++) {
          const trimmed = lines[i].trim();
          if (!trimmed || isPureCommentLine(trimmed)) continue;
          if (rx.test(trimmed)) {
            emittedSinks.add(sink.id);
            findings.push(
              buildUnifiedFinding({
                runId,
                domain: "source_code",
                title: sink.title,
                description: `Variable "${varName}" receives untrusted request input at line ${originInfo.line} and flows into a sensitive sink at line ${i + 1} without visible sanitization.`,
                severity: sink.severity,
                cvssScore: sink.cvss,
                confidence: 84,
                verificationStatus: "confirmed",
                origin: "static_rule",
                cweId: sink.cweId,
                owaspCategory: sink.owasp,
                affectedComponent: fileName,
                remediation: sink.remediation,
                references: [`Structural Taint: ${sink.id}`, sink.cweId],
                location: `${fileName}:${i + 1}`,
                lineNumber: i + 1,
                excerpt: `L${originInfo.line}: ${varName} = ${originInfo.source}  -->  L${i + 1}: ${trimmed}`,
              })
            );
            break;
          }
        }
      }
    }
  }

  // 2. Multi-line unsafe CORS combination: wildcard origin + credentials enabled
  if (
    /(?:origin\s*:\s*(?:true|["']\*["'])|allow_origins\s*=\s*\[\s*["']\*["']\s*\])/i.test(text) &&
    /(?:credentials\s*:\s*true|allow_credentials\s*=\s*True)/i.test(text)
  ) {
    const lineIdx = lines.findIndex((l) => /credentials\s*[:=]\s*true/i.test(l));
    findings.push(
      buildUnifiedFinding({
        runId,
        domain: "source_code",
        title: "Cross-Line Unsafe CORS Configuration (Wildcard/Reflected Origin + Credentials)",
        description:
          "CORS configuration enables credentialed cross-origin requests alongside wildcard or reflected origins, enabling cross-origin session hijacking.",
        severity: "high",
        cvssScore: 7.5,
        confidence: 88,
        verificationStatus: "confirmed",
        origin: "static_rule",
        cweId: "CWE-942",
        owaspCategory: "A05:2021 Security Misconfiguration",
        affectedComponent: fileName,
        remediation:
          "Replace wildcard or reflected CORS origins with an explicit static allowlist of trusted origins whenever credentials are enabled.",
        references: ["Structural Rule: STRUCT-CORS-CRED-001", "CWE-942"],
        location: lineIdx >= 0 ? `${fileName}:${lineIdx + 1}` : fileName,
        lineNumber: lineIdx >= 0 ? lineIdx + 1 : undefined,
        excerpt: lineIdx >= 0 ? lines[lineIdx].trim() : "CORS origin='*' combined with credentials=true",
      })
    );
  }

  // 3. Privileged /admin state-changing route declared without visible auth middleware
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || isPureCommentLine(trimmed)) continue;
    const expressAdmin = trimmed.match(
      /\b(?:app|router)\.(post|put|patch|delete)\s*\(\s*["']([^"']*\/admin[^"']*)["']\s*,\s*(?:async\s*)?\(\s*req\b/i
    );
    if (expressAdmin) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain: "source_code",
          title: `Privileged Route Without Inline Auth Middleware (${expressAdmin[1].toUpperCase()} ${expressAdmin[2]})`,
          description: `State-changing administrative endpoint "${expressAdmin[2]}" attaches directly to a route handler without an inline authentication/authorization middleware argument.`,
          severity: "high",
          cvssScore: 8.1,
          confidence: 74,
          verificationStatus: "potential",
          origin: "static_rule",
          cweId: "CWE-306",
          owaspCategory: "A01:2021 Broken Access Control",
          affectedComponent: fileName,
          remediation:
            "Attach explicit authentication and role-based authorization middleware (e.g., requireAdmin) to every administrative endpoint.",
          references: ["Structural Rule: STRUCT-ADMIN-AUTH-001", "CWE-306"],
          location: `${fileName}:${i + 1}`,
          lineNumber: i + 1,
          excerpt: trimmed,
        })
      );
      break;
    }
  }

  return findings;
}

export function analyzeSourceCodeArtifacts(
  runId: string,
  rawFiles: ArtifactInputFile[]
): {
  findings: UnifiedFinding[];
  sbomComponents: SbomComponent[];
  filesAnalyzed: number;
  bytesAnalyzed: number;
  warnings: string[];
} {
  const { files, warnings } = safelyExpandArtifacts(rawFiles);
  const findings: UnifiedFinding[] = [];
  const sbomComponents: SbomComponent[] = [];
  let filesAnalyzed = 0;
  let bytesAnalyzed = 0;

  for (const file of files) {
    bytesAnalyzed += file.content.length;
    if (file.content.length > MAX_SINGLE_FILE_BYTES || !isLikelyText(file.content)) {
      continue;
    }
    filesAnalyzed += 1;
    const text = file.content.toString("utf8");
    const ext = path.extname(file.name).toLowerCase() || ".txt";
    const lines = text.split(/\r?\n/);

    // 1. SAST rules (skip pure comment lines to reduce false positives)
    for (const rule of SAST_RULES) {
      if (!rule.extensions.includes(ext) && ext !== ".txt") continue;
      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx];
        const trimmedLine = line.trim();
        if (!trimmedLine || isPureCommentLine(trimmedLine)) continue;
        if (rule.regex.test(line)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "source_code",
              title: rule.title,
              description: rule.description,
              severity: rule.severity,
              cvssScore: rule.cvss,
              confidence: rule.confidence,
              verificationStatus: "confirmed",
              origin: "static_rule",
              cweId: rule.cweId,
              owaspCategory: rule.owaspCategory,
              affectedComponent: file.name,
              remediation: rule.remediation,
              references: [`Rule: ${rule.id}`, `https://cwe.mitre.org/data/definitions/${rule.cweId.replace("CWE-", "")}.html`],
              location: `${file.name}:${idx + 1}`,
              lineNumber: idx + 1,
              excerpt: trimmedLine,
            })
          );
          break; // Avoid flooding duplicate matches of the exact same rule in one file
        }
      }
    }

    // 1b. Multi-line structural taint, CORS+credentials & admin route checks
    findings.push(...runStructuralSourceAnalysis(runId, file.name, ext, text, lines));

    // 2. Secret detection (explicit provider patterns + Shannon-entropy high-entropy literals)
    const secretLinesMatched = new Set<number>();
    for (const rule of SECRET_RULES) {
      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx];
        if (/example|placeholder|changeme|dummy|redacted|your[-_]?key/i.test(line)) continue;
        if (rule.regex.test(line)) {
          secretLinesMatched.add(idx);
          const maskedLine = line.replace(/([A-Za-z0-9+/=_-]{8})[A-Za-z0-9+/=_-]{8,}/g, "$1***[MASKED]");
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "source_code",
              title: rule.title,
              description:
                "Sensitive credential or private key material was detected directly in source code or configuration.",
              severity: rule.severity,
              cvssScore: rule.cvss,
              confidence: 92,
              verificationStatus: "confirmed",
              origin: "secret_scanner",
              cweId: "CWE-798",
              owaspCategory: "A02:2021 Cryptographic Failures",
              affectedComponent: file.name,
              remediation:
                "Revoke and rotate the exposed credential immediately, remove it from repository history, and inject secrets via a secret manager or environment variables.",
              references: [`Secret Rule: ${rule.id}`, "CWE-798"],
              location: `${file.name}:${idx + 1}`,
              lineNumber: idx + 1,
              excerpt: maskedLine.trim(),
            })
          );
          break;
        }
      }
    }

    // 2b. Shannon-entropy-assisted generic secret detection (skips lockfiles, UUIDs, placeholders)
    const baseNameLower = path.posix.basename(file.name).toLowerCase();
    if (baseNameLower !== "package-lock.json" && baseNameLower !== "yarn.lock") {
      for (let idx = 0; idx < lines.length; idx++) {
        if (secretLinesMatched.has(idx)) continue;
        const line = lines[idx];
        if (/example|placeholder|changeme|dummy|redacted|integrity|sha512-|sha256-/i.test(line)) continue;
        const m = line.match(GENERIC_ENTROPY_SECRET_ASSIGNMENT);
        if (m) {
          const varName = m[1];
          const candidateVal = m[2];
          // Skip UUIDs and pure-lowercase words
          if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(candidateVal)) continue;
          const entropy = computeStringShannonEntropy(candidateVal);
          if (entropy >= 4.1) {
            const maskedLine = line.replace(candidateVal, `${candidateVal.slice(0, 6)}***[MASKED:H=${entropy.toFixed(2)}]`);
            findings.push(
              buildUnifiedFinding({
                runId,
                domain: "source_code",
                title: `High-Entropy Hardcoded Secret Assignment (${varName})`,
                description: `Assigned literal for "${varName}" has high Shannon entropy (${entropy.toFixed(2)} bits/char), strongly indicating an embedded API key, signing secret, or credential.`,
                severity: "high",
                cvssScore: 7.8,
                confidence: 80,
                verificationStatus: "potential",
                origin: "secret_scanner",
                cweId: "CWE-798",
                owaspCategory: "A02:2021 Cryptographic Failures",
                affectedComponent: file.name,
                remediation:
                  "Verify whether this high-entropy value is a live secret; if so, rotate it immediately and load it from a runtime secret store or environment variable.",
                references: ["Secret Rule: SEC-ENTROPY-001", "CWE-798"],
                location: `${file.name}:${idx + 1}`,
                lineNumber: idx + 1,
                excerpt: maskedLine.trim(),
              })
            );
            break;
          }
        }
      }
    }

    // 3. SCA & SBOM extraction
    const parsedComponents = parseManifestForSbom(file.name, text);
    for (const comp of parsedComponents) {
      sbomComponents.push(comp);
      for (const adv of comp.knownAdvisories) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "source_code",
            title: `Vulnerable Dependency: ${comp.name}@${comp.version} (${adv.id})`,
            description: adv.summary,
            severity: adv.severity,
            cvssScore: adv.severity === "critical" ? 9.6 : adv.severity === "high" ? 7.5 : 6.0,
            confidence: 95,
            verificationStatus: "confirmed",
            origin: "sca_engine",
            cweId: "CWE-1395",
            owaspCategory: "A06:2021 Vulnerable and Outdated Components",
            affectedComponent: `${comp.name}@${comp.version}`,
            remediation: adv.fixedVersion
              ? `Upgrade ${comp.name} to version ${adv.fixedVersion} or later and regenerate lockfiles.`
              : `Upgrade ${comp.name} to a patched release.`,
            references: [adv.id, comp.purl],
            location: file.name,
            excerpt: `${comp.purl} -> ${adv.id}: ${adv.summary}`,
          })
        );
      }
    }
  }

  return { findings, sbomComponents, filesAnalyzed, bytesAnalyzed, warnings };
}
