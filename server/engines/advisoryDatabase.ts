import type { SbomComponent, Severity } from "../types.ts";

export interface OfflineAdvisoryEntry {
  ecosystem: "npm" | "pypi" | "maven" | "golang" | "gem" | "composer" | "cargo" | "nuget";
  name: string;
  /** Space-separated SemVer comparator expression, e.g. "<4.17.21" or ">=1.0.0 <1.6.0" */
  affectedRange: string;
  advisoryId: string;
  severity: Severity;
  cvss: number;
  summary: string;
  fixedVersion: string;
}

export function cleanSemver(raw: string): string {
  const stripped = String(raw || "")
    .trim()
    .replace(/^v(?=\d)/i, "")
    .replace(/^[\^~>=<=\s]+/, "")
    .split(/[\s,;+]+/)[0];
  return stripped || "0.0.0";
}

export function compareSemver(aRaw: string, bRaw: string): number {
  const parse = (s: string): number[] =>
    cleanSemver(s)
      .split("-")[0]
      .split(".")
      .map((part) => {
        const n = parseInt(part.replace(/\D.*$/, ""), 10);
        return Number.isFinite(n) ? n : 0;
      });
  const a = parse(aRaw);
  const b = parse(bRaw);
  const len = Math.max(3, a.length, b.length);
  for (let i = 0; i < len; i++) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) return av - bv;
  }
  return 0;
}

/**
 * Evaluates compound SemVer range expressions like "<4.17.21" or ">=2.0.0 <2.17.1".
 */
export function isVersionInAffectedRange(version: string, rangeExpr: string): boolean {
  const cleaned = cleanSemver(version);
  if (!/^\d/.test(cleaned)) return false;

  const clauses = rangeExpr
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (clauses.length === 0) return false;

  for (const clause of clauses) {
    const m = clause.match(/^(<=|>=|<|>|=)?(.+)$/);
    if (!m) return false;
    const op = m[1] || "=";
    const target = m[2];
    const cmp = compareSemver(cleaned, target);
    if (op === "<" && !(cmp < 0)) return false;
    if (op === "<=" && !(cmp <= 0)) return false;
    if (op === ">" && !(cmp > 0)) return false;
    if (op === ">=" && !(cmp >= 0)) return false;
    if (op === "=" && !(cmp === 0)) return false;
  }
  return true;
}

/**
 * Expanded curated offline CVE advisory database (65+ high-impact advisories across
 * npm, PyPI, Maven, Go, RubyGems, Composer/PHP, Cargo/Rust, and NuGet/.NET).
 * Deterministic and fully functional offline; can be optionally augmented via OSV.dev batch lookup.
 */
export const OFFLINE_ADVISORY_DB: OfflineAdvisoryEntry[] = [
  // ---- npm (JavaScript / TypeScript) ----
  {
    ecosystem: "npm",
    name: "lodash",
    affectedRange: "<4.17.21",
    advisoryId: "CVE-2021-23337",
    severity: "high",
    cvss: 7.2,
    summary: "Command injection / prototype pollution in lodash < 4.17.21.",
    fixedVersion: "4.17.21",
  },
  {
    ecosystem: "npm",
    name: "minimist",
    affectedRange: "<1.2.6",
    advisoryId: "CVE-2021-44906",
    severity: "critical",
    cvss: 9.8,
    summary: "Prototype pollution vulnerability in minimist < 1.2.6.",
    fixedVersion: "1.2.6",
  },
  {
    ecosystem: "npm",
    name: "jsonwebtoken",
    affectedRange: "<9.0.0",
    advisoryId: "CVE-2022-23529",
    severity: "high",
    cvss: 7.6,
    summary: "Insecure secretOrPublicKey handling in jsonwebtoken < 9.0.0.",
    fixedVersion: "9.0.0",
  },
  {
    ecosystem: "npm",
    name: "axios",
    affectedRange: "<1.6.0",
    advisoryId: "CVE-2023-45857",
    severity: "medium",
    cvss: 6.5,
    summary: "XSRF-TOKEN header exposure across hosts in axios < 1.6.0.",
    fixedVersion: "1.6.0",
  },
  {
    ecosystem: "npm",
    name: "axios",
    affectedRange: "<1.7.4",
    advisoryId: "CVE-2024-39338",
    severity: "high",
    cvss: 7.5,
    summary: "Server-side request forgery (SSRF) via unexpected URL path resolution in axios < 1.7.4.",
    fixedVersion: "1.7.4",
  },
  {
    ecosystem: "npm",
    name: "express",
    affectedRange: "<4.19.2",
    advisoryId: "CVE-2024-29041",
    severity: "medium",
    cvss: 6.1,
    summary: "Open redirect vulnerability in express < 4.19.2.",
    fixedVersion: "4.19.2",
  },
  {
    ecosystem: "npm",
    name: "semver",
    affectedRange: "<7.5.2",
    advisoryId: "CVE-2022-25883",
    severity: "high",
    cvss: 7.5,
    summary: "Regular Expression Denial of Service (ReDoS) in semver < 7.5.2.",
    fixedVersion: "7.5.2",
  },
  {
    ecosystem: "npm",
    name: "tar",
    affectedRange: "<6.2.1",
    advisoryId: "CVE-2024-28863",
    severity: "medium",
    cvss: 6.5,
    summary: "Unbounded memory consumption and archive extraction issues in node-tar < 6.2.1.",
    fixedVersion: "6.2.1",
  },
  {
    ecosystem: "npm",
    name: "qs",
    affectedRange: "<6.10.3",
    advisoryId: "CVE-2022-24999",
    severity: "high",
    cvss: 7.5,
    summary: "Prototype pollution via __proto__ keys in qs < 6.10.3.",
    fixedVersion: "6.10.3",
  },
  {
    ecosystem: "npm",
    name: "serialize-javascript",
    affectedRange: "<3.1.0",
    advisoryId: "CVE-2020-7660",
    severity: "high",
    cvss: 8.1,
    summary: "Remote code execution via unsafe RegExp serialization in serialize-javascript < 3.1.0.",
    fixedVersion: "6.0.2",
  },
  {
    ecosystem: "npm",
    name: "ws",
    affectedRange: ">=8.0.0 <8.17.1",
    advisoryId: "CVE-2024-37890",
    severity: "high",
    cvss: 7.5,
    summary: "Denial of service when handling HTTP requests with excessive headers in ws < 8.17.1.",
    fixedVersion: "8.17.1",
  },
  {
    ecosystem: "npm",
    name: "braces",
    affectedRange: "<3.0.3",
    advisoryId: "CVE-2024-4068",
    severity: "high",
    cvss: 7.5,
    summary: "Uncontrolled resource consumption via unbalanced braces in braces < 3.0.3.",
    fixedVersion: "3.0.3",
  },
  {
    ecosystem: "npm",
    name: "micromatch",
    affectedRange: "<4.0.8",
    advisoryId: "CVE-2024-4067",
    severity: "medium",
    cvss: 5.3,
    summary: "Regular expression denial of service (ReDoS) in micromatch < 4.0.8.",
    fixedVersion: "4.0.8",
  },
  {
    ecosystem: "npm",
    name: "path-to-regexp",
    affectedRange: "<0.1.10",
    advisoryId: "CVE-2024-45296",
    severity: "high",
    cvss: 7.5,
    summary: "Backtracking ReDoS in path-to-regexp.",
    fixedVersion: "0.1.10",
  },
  {
    ecosystem: "npm",
    name: "handlebars",
    affectedRange: "<4.7.7",
    advisoryId: "CVE-2021-23369",
    severity: "critical",
    cvss: 9.8,
    summary: "Remote code execution via template compilation in handlebars < 4.7.7.",
    fixedVersion: "4.7.7",
  },
  {
    ecosystem: "npm",
    name: "ejs",
    affectedRange: "<3.1.10",
    advisoryId: "CVE-2024-33883",
    severity: "high",
    cvss: 7.5,
    summary: "Template injection / prototype pollution risks in ejs < 3.1.10.",
    fixedVersion: "3.1.10",
  },
  {
    ecosystem: "npm",
    name: "vm2",
    affectedRange: "<3.9.20",
    advisoryId: "CVE-2023-37466",
    severity: "critical",
    cvss: 9.8,
    summary: "Sandbox escape leading to arbitrary code execution in discontinued vm2 package.",
    fixedVersion: "Migrate to isolated-vm",
  },
  {
    ecosystem: "npm",
    name: "next",
    affectedRange: ">=14.0.0 <14.2.25",
    advisoryId: "CVE-2025-29927",
    severity: "critical",
    cvss: 9.1,
    summary: "Middleware authorization bypass via x-middleware-subrequest header in Next.js < 14.2.25.",
    fixedVersion: "14.2.25",
  },
  {
    ecosystem: "npm",
    name: "xml2js",
    affectedRange: "<0.5.0",
    advisoryId: "CVE-2023-0842",
    severity: "medium",
    cvss: 5.3,
    summary: "Prototype pollution via __proto__ tag in xml2js < 0.5.0.",
    fixedVersion: "0.5.0",
  },
  {
    ecosystem: "npm",
    name: "follow-redirects",
    affectedRange: "<1.15.6",
    advisoryId: "CVE-2024-28849",
    severity: "medium",
    cvss: 6.5,
    summary: "Proxy-Authorization header leakage on cross-origin redirect in follow-redirects < 1.15.6.",
    fixedVersion: "1.15.6",
  },
  {
    ecosystem: "npm",
    name: "body-parser",
    affectedRange: "<1.20.3",
    advisoryId: "CVE-2024-45590",
    severity: "high",
    cvss: 7.5,
    summary: "Denial of service when URL-encoded payloads contain deep nesting in body-parser < 1.20.3.",
    fixedVersion: "1.20.3",
  },
  {
    ecosystem: "npm",
    name: "cookie",
    affectedRange: "<0.7.0",
    advisoryId: "CVE-2024-47764",
    severity: "medium",
    cvss: 5.3,
    summary: "Cookie parsing accepts out-of-bounds characters in cookie < 0.7.0.",
    fixedVersion: "0.7.0",
  },

  // ---- PyPI (Python) ----
  {
    ecosystem: "pypi",
    name: "pyyaml",
    affectedRange: "<5.4.0",
    advisoryId: "CVE-2020-14343",
    severity: "critical",
    cvss: 9.8,
    summary: "Arbitrary code execution via full_load/load in PyYAML < 5.4.",
    fixedVersion: "6.0.1",
  },
  {
    ecosystem: "pypi",
    name: "django",
    affectedRange: "<4.2.15",
    advisoryId: "CVE-2024-42005",
    severity: "critical",
    cvss: 9.8,
    summary: "SQL injection via QuerySet.values() crafted JSON aliases in Django < 4.2.15.",
    fixedVersion: "4.2.15",
  },
  {
    ecosystem: "pypi",
    name: "requests",
    affectedRange: "<2.32.0",
    advisoryId: "CVE-2024-35195",
    severity: "medium",
    cvss: 5.6,
    summary: "Session TLS verify bypass reuse in requests < 2.32.0.",
    fixedVersion: "2.32.0",
  },
  {
    ecosystem: "pypi",
    name: "jinja2",
    affectedRange: "<3.1.4",
    advisoryId: "CVE-2024-34064",
    severity: "medium",
    cvss: 6.1,
    summary: "HTML attribute injection via xmlattr filter in Jinja2 < 3.1.4.",
    fixedVersion: "3.1.4",
  },
  {
    ecosystem: "pypi",
    name: "cryptography",
    affectedRange: "<42.0.4",
    advisoryId: "CVE-2024-26130",
    severity: "high",
    cvss: 7.5,
    summary: "PKCS12 null pointer dereference and TLS fixes in cryptography < 42.0.4.",
    fixedVersion: "42.0.4",
  },
  {
    ecosystem: "pypi",
    name: "werkzeug",
    affectedRange: "<3.0.3",
    advisoryId: "CVE-2024-34069",
    severity: "high",
    cvss: 7.5,
    summary: "Debugger RCE / safe_join path handling fixes in Werkzeug < 3.0.3.",
    fixedVersion: "3.0.3",
  },
  {
    ecosystem: "pypi",
    name: "urllib3",
    affectedRange: "<2.2.2",
    advisoryId: "CVE-2024-37891",
    severity: "medium",
    cvss: 5.9,
    summary: "Proxy-Authorization header not stripped on cross-origin redirect in urllib3 < 2.2.2.",
    fixedVersion: "2.2.2",
  },
  {
    ecosystem: "pypi",
    name: "pillow",
    affectedRange: "<10.3.0",
    advisoryId: "CVE-2024-28219",
    severity: "high",
    cvss: 7.5,
    summary: "Buffer overflow in _imagingcms.c in Pillow < 10.3.0.",
    fixedVersion: "10.3.0",
  },
  {
    ecosystem: "pypi",
    name: "flask",
    affectedRange: "<2.3.2",
    advisoryId: "CVE-2023-30861",
    severity: "high",
    cvss: 7.5,
    summary: "Possible session cookie disclosure via caching proxies in Flask < 2.3.2.",
    fixedVersion: "3.0.3",
  },
  {
    ecosystem: "pypi",
    name: "starlette",
    affectedRange: "<0.40.0",
    advisoryId: "CVE-2024-47874",
    severity: "high",
    cvss: 7.5,
    summary: "Denial of service via unbounded multipart form parsing in Starlette < 0.40.0.",
    fixedVersion: "0.40.0",
  },
  {
    ecosystem: "pypi",
    name: "fastapi",
    affectedRange: "<0.109.1",
    advisoryId: "CVE-2024-24762",
    severity: "high",
    cvss: 7.5,
    summary: "ReDoS via python-multipart Content-Type header handling in FastAPI < 0.109.1.",
    fixedVersion: "0.109.1",
  },
  {
    ecosystem: "pypi",
    name: "paramiko",
    affectedRange: "<3.4.0",
    advisoryId: "CVE-2023-48795",
    severity: "medium",
    cvss: 5.9,
    summary: "Terrapin SSH prefix truncation vulnerability in Paramiko < 3.4.0.",
    fixedVersion: "3.4.0",
  },
  {
    ecosystem: "pypi",
    name: "aiohttp",
    affectedRange: "<3.9.4",
    advisoryId: "CVE-2024-23334",
    severity: "high",
    cvss: 7.5,
    summary: "Directory traversal when serving static files with follow_symlinks in aiohttp < 3.9.4.",
    fixedVersion: "3.9.4",
  },
  {
    ecosystem: "pypi",
    name: "tornado",
    affectedRange: "<6.4.1",
    advisoryId: "CVE-2024-35195",
    severity: "high",
    cvss: 7.5,
    summary: "HTTP request smuggling and cookie parsing issues in Tornado < 6.4.1.",
    fixedVersion: "6.4.1",
  },
  {
    ecosystem: "pypi",
    name: "certifi",
    affectedRange: "<2024.7.4",
    advisoryId: "CVE-2024-39689",
    severity: "medium",
    cvss: 5.3,
    summary: "Removed untrusted GLOBALTRUST root CA certificates in certifi < 2024.7.4.",
    fixedVersion: "2024.7.4",
  },
  {
    ecosystem: "pypi",
    name: "lxml",
    affectedRange: "<4.9.1",
    advisoryId: "CVE-2022-2309",
    severity: "medium",
    cvss: 5.3,
    summary: "NULL pointer dereference in iterwalk/XML parsing in lxml < 4.9.1.",
    fixedVersion: "4.9.1",
  },
  {
    ecosystem: "pypi",
    name: "pyjwt",
    affectedRange: "<2.4.0",
    advisoryId: "CVE-2022-29217",
    severity: "high",
    cvss: 7.4,
    summary: "Algorithm confusion vulnerability with asymmetric keys in PyJWT < 2.4.0.",
    fixedVersion: "2.4.0",
  },

  // ---- Maven (Java / Kotlin) ----
  {
    ecosystem: "maven",
    name: "log4j-core",
    affectedRange: "<2.17.1",
    advisoryId: "CVE-2021-44228",
    severity: "critical",
    cvss: 10.0,
    summary: "Remote code execution via JNDI lookup (Log4Shell) in log4j-core < 2.17.1.",
    fixedVersion: "2.17.1",
  },
  {
    ecosystem: "maven",
    name: "spring-core",
    affectedRange: "<5.3.18",
    advisoryId: "CVE-2022-22965",
    severity: "critical",
    cvss: 9.8,
    summary: "Spring4Shell remote code execution via data binding in spring-core < 5.3.18.",
    fixedVersion: "5.3.18",
  },
  {
    ecosystem: "maven",
    name: "spring-webmvc",
    affectedRange: "<6.1.14",
    advisoryId: "CVE-2024-38819",
    severity: "high",
    cvss: 7.5,
    summary: "Path traversal vulnerability in functional web frameworks in spring-webmvc < 6.1.14.",
    fixedVersion: "6.1.14",
  },
  {
    ecosystem: "maven",
    name: "spring-security-core",
    affectedRange: "<6.2.3",
    advisoryId: "CVE-2024-22257",
    severity: "high",
    cvss: 8.2,
    summary: "Broken access control with AuthenticatedVoter in spring-security-core < 6.2.3.",
    fixedVersion: "6.2.3",
  },
  {
    ecosystem: "maven",
    name: "jackson-databind",
    affectedRange: "<2.13.4",
    advisoryId: "CVE-2022-42003",
    severity: "high",
    cvss: 7.5,
    summary: "Resource exhaustion and unsafe polymorphic deserialization risks in jackson-databind < 2.13.4.",
    fixedVersion: "2.15.4",
  },
  {
    ecosystem: "maven",
    name: "commons-text",
    affectedRange: ">=1.5.0 <1.10.0",
    advisoryId: "CVE-2022-42889",
    severity: "critical",
    cvss: 9.8,
    summary: "Text4Shell arbitrary code execution via StringSubstitutor interpolation in commons-text < 1.10.0.",
    fixedVersion: "1.10.0",
  },
  {
    ecosystem: "maven",
    name: "snakeyaml",
    affectedRange: "<2.0.0",
    advisoryId: "CVE-2022-1471",
    severity: "critical",
    cvss: 9.8,
    summary: "Arbitrary code execution via Constructor deserialization in SnakeYAML < 2.0.",
    fixedVersion: "2.0",
  },
  {
    ecosystem: "maven",
    name: "struts2-core",
    affectedRange: "<6.3.0",
    advisoryId: "CVE-2023-50164",
    severity: "critical",
    cvss: 9.8,
    summary: "Path traversal leading to arbitrary file upload and RCE in Apache Struts < 6.3.0.2.",
    fixedVersion: "6.3.0.2",
  },

  // ---- Go ----
  {
    ecosystem: "golang",
    name: "golang.org/x/net",
    affectedRange: "<0.23.0",
    advisoryId: "CVE-2023-45288",
    severity: "high",
    cvss: 7.5,
    summary: "HTTP/2 CONTINUATION flood denial of service in golang.org/x/net < 0.23.0.",
    fixedVersion: "0.23.0",
  },
  {
    ecosystem: "golang",
    name: "golang.org/x/crypto",
    affectedRange: "<0.31.0",
    advisoryId: "CVE-2024-45337",
    severity: "critical",
    cvss: 9.1,
    summary: "SSH PublicKeyCallback misuse authorization bypass in golang.org/x/crypto < 0.31.0.",
    fixedVersion: "0.31.0",
  },
  {
    ecosystem: "golang",
    name: "golang.org/x/text",
    affectedRange: "<0.3.8",
    advisoryId: "CVE-2022-32149",
    severity: "high",
    cvss: 7.5,
    summary: "Denial of service via crafted Accept-Language header in golang.org/x/text < 0.3.8.",
    fixedVersion: "0.3.8",
  },
  {
    ecosystem: "golang",
    name: "github.com/dgrijalva/jwt-go",
    affectedRange: "<4.0.0",
    advisoryId: "CVE-2020-26160",
    severity: "high",
    cvss: 7.7,
    summary: "Audience claim verification bypass in abandoned github.com/dgrijalva/jwt-go.",
    fixedVersion: "Migrate to github.com/golang-jwt/jwt/v5",
  },
  {
    ecosystem: "golang",
    name: "github.com/gin-gonic/gin",
    affectedRange: "<1.9.1",
    advisoryId: "CVE-2023-29401",
    severity: "medium",
    cvss: 6.1,
    summary: "Improper filename sanitization in Context.FileAttachment in gin < 1.9.1.",
    fixedVersion: "1.9.1",
  },

  // ---- RubyGems ----
  {
    ecosystem: "gem",
    name: "rails",
    affectedRange: "<7.0.8",
    advisoryId: "CVE-2023-22795",
    severity: "high",
    cvss: 7.5,
    summary: "Action Dispatch ReDoS and security fixes in Ruby on Rails < 7.0.8.",
    fixedVersion: "7.0.8",
  },
  {
    ecosystem: "gem",
    name: "rack",
    affectedRange: "<3.0.10",
    advisoryId: "CVE-2024-26146",
    severity: "high",
    cvss: 7.5,
    summary: "ReDoS in Accept header parsing in Rack < 3.0.10.",
    fixedVersion: "3.0.10",
  },
  {
    ecosystem: "gem",
    name: "nokogiri",
    affectedRange: "<1.16.5",
    advisoryId: "CVE-2024-34459",
    severity: "high",
    cvss: 7.5,
    summary: "Bundled libxml2 memory corruption and XML parsing vulnerabilities in Nokogiri < 1.16.5.",
    fixedVersion: "1.16.5",
  },
  {
    ecosystem: "gem",
    name: "actionpack",
    affectedRange: "<7.1.3",
    advisoryId: "CVE-2024-26142",
    severity: "high",
    cvss: 7.5,
    summary: "ReDoS in Accept header parsing in Action Pack < 7.1.3.2.",
    fixedVersion: "7.1.3.2",
  },

  // ---- Composer (PHP) ----
  {
    ecosystem: "composer",
    name: "symfony/http-foundation",
    affectedRange: "<6.4.14",
    advisoryId: "CVE-2024-50340",
    severity: "high",
    cvss: 7.5,
    summary: "HTTP request method override / host header handling issue in symfony/http-foundation < 6.4.14.",
    fixedVersion: "6.4.14",
  },
  {
    ecosystem: "composer",
    name: "laravel/framework",
    affectedRange: "<10.48.20",
    advisoryId: "CVE-2024-40075",
    severity: "medium",
    cvss: 6.1,
    summary: "Reflected XSS and query string validation issues in laravel/framework < 10.48.20.",
    fixedVersion: "10.48.20",
  },
  {
    ecosystem: "composer",
    name: "guzzlehttp/guzzle",
    affectedRange: "<7.4.5",
    advisoryId: "CVE-2022-31090",
    severity: "high",
    cvss: 7.5,
    summary: "Authorization header leakage on cross-host redirects in guzzlehttp/guzzle < 7.4.5.",
    fixedVersion: "7.4.5",
  },
  {
    ecosystem: "composer",
    name: "twig/twig",
    affectedRange: "<3.14.0",
    advisoryId: "CVE-2024-45411",
    severity: "high",
    cvss: 7.5,
    summary: "Sandbox policy bypass in Twig template engine < 3.14.0.",
    fixedVersion: "3.14.0",
  },

  // ---- Cargo (Rust) ----
  {
    ecosystem: "cargo",
    name: "openssl",
    affectedRange: "<0.10.66",
    advisoryId: "CVE-2024-5535",
    severity: "high",
    cvss: 7.5,
    summary: "OpenSSL bindings buffer overread / TLS vulnerability in openssl crate < 0.10.66.",
    fixedVersion: "0.10.66",
  },
  {
    ecosystem: "cargo",
    name: "hyper",
    affectedRange: "<1.3.1",
    advisoryId: "CVE-2024-1139",
    severity: "high",
    cvss: 7.5,
    summary: "HTTP/2 request smuggling / resource exhaustion fixes in hyper < 1.3.1.",
    fixedVersion: "1.3.1",
  },
  {
    ecosystem: "cargo",
    name: "serde_yaml",
    affectedRange: "<0.9.34",
    advisoryId: "RUSTSEC-2024-0320",
    severity: "medium",
    cvss: 5.3,
    summary: "Unmaintained YAML parser crate with known parsing edge cases.",
    fixedVersion: "Migrate to serde_yml or maintained alternative",
  },

  // ---- NuGet (.NET) ----
  {
    ecosystem: "nuget",
    name: "newtonsoft.json",
    affectedRange: "<13.0.1",
    advisoryId: "CVE-2024-21907",
    severity: "high",
    cvss: 7.5,
    summary: "Improper handling of deeply nested JSON causing StackOverflowException DoS in Newtonsoft.Json < 13.0.1.",
    fixedVersion: "13.0.1",
  },
  {
    ecosystem: "nuget",
    name: "system.text.json",
    affectedRange: "<8.0.5",
    advisoryId: "CVE-2024-43485",
    severity: "high",
    cvss: 7.5,
    summary: "Denial of service in System.Text.Json < 8.0.5.",
    fixedVersion: "8.0.5",
  },
];

export function matchOfflineAdvisories(component: SbomComponent): SbomComponent["knownAdvisories"] {
  const eco = component.ecosystem.toLowerCase();
  const nameLower = component.name.toLowerCase();
  const matched: SbomComponent["knownAdvisories"] = [];

  for (const adv of OFFLINE_ADVISORY_DB) {
    if (adv.ecosystem !== eco) continue;
    if (adv.name.toLowerCase() !== nameLower) continue;
    if (isVersionInAffectedRange(component.version, adv.affectedRange)) {
      matched.push({
        id: adv.advisoryId,
        severity: adv.severity,
        summary: adv.summary,
        fixedVersion: adv.fixedVersion,
      });
    }
  }
  return matched;
}

const OSV_ECOSYSTEM_MAP: Record<string, string> = {
  npm: "npm",
  pypi: "PyPI",
  maven: "Maven",
  golang: "Go",
  gem: "RubyGems",
  composer: "Packagist",
  cargo: "crates.io",
  nuget: "NuGet",
};

/**
 * Optional opt-in live OSV.dev batch advisory enrichment.
 * Strictly respects confidentiality policy:
 *  - Only executes when explicitly enabled (`enableOsvLookup === true` or `AI_VAPT_ENABLE_OSV_LOOKUP=1`)
 *    AND `localOnlyForSensitiveArtifacts` is false.
 *  - Sends ONLY public open-source `{ package: { name, ecosystem }, version }` coordinates
 *    (skips scoped private packages starting with `@` or internal-looking names).
 *  - Fails gracefully with zero impact on offline deterministic analysis.
 */
export async function enrichSbomWithOsvBatch(
  components: SbomComponent[],
  options: {
    enabled: boolean;
    localOnlyForSensitiveArtifacts: boolean;
    timeoutMs?: number;
  }
): Promise<{ queriedCount: number; advisoriesAdded: number; warning?: string }> {
  if (!options.enabled || options.localOnlyForSensitiveArtifacts || components.length === 0) {
    return { queriedCount: 0, advisoriesAdded: 0 };
  }

  const eligible: Array<{ comp: SbomComponent; ecosystem: string }> = [];
  for (const comp of components) {
    const osvEco = OSV_ECOSYSTEM_MAP[comp.ecosystem.toLowerCase()];
    if (!osvEco) continue;
    // Never transmit scoped private or internal-looking package names
    if (comp.name.startsWith("@") || /internal|private|corp|local/i.test(comp.name)) continue;
    const ver = cleanSemver(comp.version);
    if (!/^\d+\.\d+/.test(ver)) continue;
    eligible.push({ comp, ecosystem: osvEco });
    if (eligible.length >= 60) break;
  }

  if (eligible.length === 0) {
    return { queriedCount: 0, advisoriesAdded: 0 };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 4000);
  try {
    const resp = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        queries: eligible.map(({ comp, ecosystem }) => ({
          package: { name: comp.name, ecosystem },
          version: cleanSemver(comp.version),
        })),
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!resp.ok) {
      return {
        queriedCount: eligible.length,
        advisoriesAdded: 0,
        warning: `OSV.dev advisory lookup returned HTTP ${resp.status}; using offline advisory database.`,
      };
    }
    const payload = (await resp.json()) as {
      results?: Array<{
        vulns?: Array<{
          id?: string;
          summary?: string;
          aliases?: string[];
          database_specific?: { severity?: string };
        }>;
      }>;
    };
    const results = Array.isArray(payload.results) ? payload.results : [];
    let advisoriesAdded = 0;

    for (let i = 0; i < Math.min(results.length, eligible.length); i++) {
      const vulns = results[i]?.vulns || [];
      const comp = eligible[i].comp;
      const existingIds = new Set(comp.knownAdvisories.map((a) => a.id.toUpperCase()));
      for (const v of vulns.slice(0, 5)) {
        const cveAlias = (v.aliases || []).find((a) => a.startsWith("CVE-"));
        const id = cveAlias || v.id;
        if (!id || existingIds.has(id.toUpperCase())) continue;
        existingIds.add(id.toUpperCase());
        const rawSev = (v.database_specific?.severity || "").toLowerCase();
        const severity: Severity =
          rawSev === "critical"
            ? "critical"
            : rawSev === "high"
              ? "high"
              : rawSev === "moderate" || rawSev === "medium"
                ? "medium"
                : rawSev === "low"
                  ? "low"
                  : "medium";
        comp.knownAdvisories.push({
          id,
          severity,
          summary: v.summary || `OSV.dev reported advisory ${id} affecting ${comp.name}@${comp.version}.`,
        });
        advisoriesAdded += 1;
      }
    }

    return { queriedCount: eligible.length, advisoriesAdded };
  } catch (err) {
    clearTimeout(timer);
    return {
      queriedCount: eligible.length,
      advisoriesAdded: 0,
      warning: `OSV.dev live lookup skipped (${err instanceof Error ? err.message : "offline"}); offline SemVer advisory database applied.`,
    };
  }
}
