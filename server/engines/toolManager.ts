import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type {
  EngagementRecord,
  ManagedSecurityToolRecord,
  ReportImportFormat,
  ToolInventoryResponse,
  ToolLifecycleStatus,
  ToolPermissionState,
  ToolRuntimeLocation,
} from "../types.ts";
import { evaluateEngagementPolicyGate, inferEngagementMode } from "./bugBountyLifecycle.ts";

const execFileAsync = promisify(execFile);

interface ToolSpec {
  id: string;
  name: string;
  category: ManagedSecurityToolRecord["category"];
  executable: string;
  altExecutables?: string[];
  versionArgs: string[];
  sandboxTokenPatterns: RegExp[];
  importFormats: ReportImportFormat[];
  executionMode: ManagedSecurityToolRecord["executionMode"];
  defaultPermissionState: ToolPermissionState;
  licenseNote: string;
  resourceProfile: ManagedSecurityToolRecord["resourceProfile"];
  compatibilityNotes: string;
  validator?: (stdout: string, stderr: string) => { valid: boolean; version?: string; warning?: string };
}

const TOOL_CATALOG: ToolSpec[] = [
  {
    id: "readelf",
    name: "GNU readelf",
    category: "binary_reverse",
    executable: "readelf",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bbinutils\b/i],
    importFormats: [],
    executionMode: "direct_static",
    defaultPermissionState: "permitted_static",
    licenseNote: "GPL-3.0 (GNU Binutils)",
    resourceProfile: "low",
    compatibilityNotes: "Direct static ELF inspection on host; never executes uploaded binaries.",
  },
  {
    id: "strings",
    name: "GNU strings",
    category: "binary_reverse",
    executable: "strings",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bbinutils\b/i],
    importFormats: [],
    executionMode: "direct_static",
    defaultPermissionState: "permitted_static",
    licenseNote: "GPL-3.0 (GNU Binutils)",
    resourceProfile: "low",
    compatibilityNotes: "Direct static string extraction on host binaries and firmware artifacts.",
  },
  {
    id: "semgrep",
    name: "Semgrep",
    category: "sast_secret",
    executable: "semgrep",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bsemgrep\b/i],
    importFormats: [],
    executionMode: "direct_static",
    defaultPermissionState: "permitted_static",
    licenseNote: "LGPL-2.1 (OSS engine)",
    resourceProfile: "moderate",
    compatibilityNotes: "Integrated for offline SAST when installed on host; also declared in Strix sandbox.",
  },
  {
    id: "trivy",
    name: "Trivy",
    category: "sca_iac",
    executable: "trivy",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\btrivy\b/i],
    importFormats: [],
    executionMode: "direct_static",
    defaultPermissionState: "permitted_static",
    licenseNote: "Apache-2.0",
    resourceProfile: "moderate",
    compatibilityNotes: "Integrated for SCA, IaC, and secret scans when installed on host; declared in Strix sandbox.",
  },
  {
    id: "bandit",
    name: "Bandit",
    category: "sast_secret",
    executable: "bandit",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bbandit\b/i],
    importFormats: [],
    executionMode: "direct_static",
    defaultPermissionState: "permitted_static",
    licenseNote: "Apache-2.0",
    resourceProfile: "low",
    compatibilityNotes: "Integrated Python AST SAST when installed on host; declared in Strix sandbox.",
  },
  {
    id: "gitleaks",
    name: "Gitleaks",
    category: "sast_secret",
    executable: "gitleaks",
    versionArgs: ["version"],
    sandboxTokenPatterns: [/\bgitleaks\b/i],
    importFormats: [],
    executionMode: "direct_static",
    defaultPermissionState: "permitted_static",
    licenseNote: "MIT",
    resourceProfile: "low",
    compatibilityNotes: "Integrated secret detector when installed on host; declared in Strix sandbox.",
  },
  {
    id: "nuclei",
    name: "Nuclei",
    category: "web_api_dast",
    executable: "nuclei",
    versionArgs: ["-version"],
    sandboxTokenPatterns: [/\bnuclei\b/i],
    importFormats: ["nuclei_jsonl"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "MIT (ProjectDiscovery)",
    resourceProfile: "moderate",
    compatibilityNotes:
      "Declared in local Strix sandbox. Supports operator JSON/JSONL report import everywhere; active execution strictly limited to isolated owned labs.",
  },
  {
    id: "owasp_zap",
    name: "OWASP ZAP",
    category: "web_api_dast",
    executable: "zap.sh",
    altExecutables: ["zaproxy", "zap-baseline.py"],
    versionArgs: ["-version"],
    sandboxTokenPatterns: [/\bzap\.sh\b|\bzaproxy\b/i],
    importFormats: ["zap_json", "zap_xml"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "Apache-2.0 (Heavy JVM runtime)",
    resourceProfile: "heavy",
    compatibilityNotes:
      "Heavy JVM dependency — recommended as optional external/container worker or via ZAP JSON/XML report import. Active scans restricted to isolated labs.",
  },
  {
    id: "subfinder",
    name: "Subfinder",
    category: "recon_inventory",
    executable: "subfinder",
    versionArgs: ["-version"],
    sandboxTokenPatterns: [/\bsubfinder\b/i],
    importFormats: ["subfinder"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "import_only",
    licenseNote: "MIT (ProjectDiscovery)",
    resourceProfile: "low",
    compatibilityNotes:
      "Declared in local Strix sandbox. Operator JSON/TXT inventory import creates UNAPPROVED asset candidates requiring explicit human scope approval.",
  },
  {
    id: "ffuf",
    name: "ffuf",
    category: "web_api_dast",
    executable: "ffuf",
    versionArgs: ["-V"],
    sandboxTokenPatterns: [/\bffuf\b/i],
    importFormats: ["ffuf_json"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "MIT",
    resourceProfile: "low",
    compatibilityNotes:
      "Declared in local Strix sandbox. Supports ffuf JSON report import; active fuzzing strictly restricted to isolated owned labs.",
  },
  {
    id: "sqlmap",
    name: "sqlmap",
    category: "web_api_dast",
    executable: "sqlmap",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bsqlmap\b/i],
    importFormats: ["sqlmap_summary"],
    executionMode: "import_only",
    defaultPermissionState: "import_only",
    licenseNote: "GPL-2.0",
    resourceProfile: "moderate",
    compatibilityNotes:
      "Declared in local Strix sandbox for controlled lab verification. Console supports defensive summary/log import only; automated data extraction and exploitation flags are policy-blocked.",
  },
  {
    id: "nmap",
    name: "Nmap",
    category: "network_service",
    executable: "nmap",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bnmap\b/i],
    importFormats: ["nmap_xml"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "NPSL (Nmap Public Source License)",
    resourceProfile: "low",
    compatibilityNotes:
      "Declared in local Strix sandbox. Supports Nmap XML/service inventory import; active scanning restricted to owned local lab endpoints.",
  },
  {
    id: "ghidra",
    name: "Ghidra Headless",
    category: "binary_reverse",
    executable: "analyzeHeadless",
    altExecutables: ["ghidraRun"],
    versionArgs: ["-help"],
    sandboxTokenPatterns: [/\bghidra\b|\banalyzeHeadless\b/i],
    importFormats: ["ghidra_sarif_json"],
    executionMode: "import_only",
    defaultPermissionState: "requires_external_worker",
    licenseNote: "Apache-2.0 (Heavy JDK + >2 GB RAM worker)",
    resourceProfile: "heavy",
    compatibilityNotes:
      "Heavy JVM reverse-engineering suite recommended as an optional isolated worker. Supports importing Ghidra headless JSON/SARIF static binary analysis reports without executing binaries.",
  },
  {
    id: "httpx_pd",
    name: "ProjectDiscovery httpx",
    category: "recon_inventory",
    executable: "httpx",
    versionArgs: ["-version"],
    sandboxTokenPatterns: [/projectdiscovery\/httpx/i],
    importFormats: ["httpx_jsonl"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "MIT (ProjectDiscovery Go binary)",
    resourceProfile: "low",
    compatibilityNotes:
      "Declared in local Strix sandbox. Probe distinguishes Go ProjectDiscovery httpx from Python httpx CLI. Supports JSONL endpoint inventory import.",
    validator: (stdout, stderr) => {
      const combined = `${stdout}\n${stderr}`.trim();
      const lower = combined.toLowerCase();
      if (lower.includes("projectdiscovery") || /current version:\s*v?\d/i.test(combined)) {
        const firstLine = combined.split("\n").find((l) => /version/i.test(l)) || combined.split("\n")[0];
        return { valid: true, version: firstLine?.trim().slice(0, 72) };
      }
      if (lower.includes("python") || /httpx,\s*version/i.test(lower) || lower.includes("usage: httpx [options] url")) {
        return {
          valid: false,
          warning: "Detected Python httpx CLI rather than ProjectDiscovery Go httpx binary.",
        };
      }
      return { valid: false, warning: "Binary did not identify as ProjectDiscovery Go httpx." };
    },
  },
  {
    id: "katana",
    name: "Katana",
    category: "recon_inventory",
    executable: "katana",
    versionArgs: ["-version"],
    sandboxTokenPatterns: [/projectdiscovery\/katana|\bkatana\b/i],
    importFormats: ["katana_jsonl"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "MIT (ProjectDiscovery)",
    resourceProfile: "moderate",
    compatibilityNotes:
      "Declared in local Strix sandbox. Supports JSONL crawl output import into Stage 3 Application Mapping.",
  },
  {
    id: "caido",
    name: "Caido Proxy",
    category: "proxy_capture",
    executable: "caido-cli",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bcaido-cli\b/i],
    importFormats: ["caido_har"],
    executionMode: "proxy_bridge",
    defaultPermissionState: "lab_only",
    licenseNote: "Commercial / Free local CLI (existing Strix sandbox proxy integration)",
    resourceProfile: "moderate",
    compatibilityNotes:
      "Preserves existing Strix Python proxy integration (strix/tools/proxy) inside the local Strix sandbox; also accepts passive HAR/Caido JSON imports.",
  },
  {
    id: "amass",
    name: "OWASP Amass",
    category: "recon_inventory",
    executable: "amass",
    versionArgs: ["-version"],
    sandboxTokenPatterns: [/\bamass\b/i],
    importFormats: ["subfinder"],
    executionMode: "import_only",
    defaultPermissionState: "import_only",
    licenseNote: "Apache-2.0 (Optional worker)",
    resourceProfile: "moderate",
    compatibilityNotes:
      "Optional passive asset discovery tool. Import newline/JSON subdomain lists via Subfinder/asset importer; assets start unapproved.",
  },
  {
    id: "dalfox",
    name: "Dalfox",
    category: "web_api_dast",
    executable: "dalfox",
    versionArgs: ["version"],
    sandboxTokenPatterns: [/\bdalfox\b/i],
    importFormats: [],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "MIT (Optional lab worker)",
    resourceProfile: "low",
    compatibilityNotes: "Optional XSS verification tool restricted to isolated local laboratories.",
  },
  {
    id: "burp_suite",
    name: "Burp Suite (Passive Import)",
    category: "proxy_capture",
    executable: "burpsuite",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [],
    importFormats: ["burp_xml", "caido_har"],
    executionMode: "import_only",
    defaultPermissionState: "import_only",
    licenseNote: "Proprietary / Commercial (Import-only compatibility — no bundled binary)",
    resourceProfile: "heavy",
    compatibilityNotes:
      "Commercial desktop tool not bundled. Supports passive import of operator-exported Burp Suite XML issues and HAR captures.",
  },
  {
    id: "garak",
    name: "NVIDIA garak (LLM Vulnerability Scanner)",
    category: "ai_security",
    executable: "garak",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bgarak\b/i],
    importFormats: ["garak_jsonl"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "Apache-2.0 (Optional Python AI security tool / report import)",
    resourceProfile: "moderate",
    compatibilityNotes:
      "Evaluates LLM endpoints for prompt injection, leakage, and jailbreak weaknesses. Supports controlled local lab execution when installed and passive JSONL report import.",
  },
  {
    id: "pyrit",
    name: "Microsoft PyRIT (AI Red Teaming Toolkit)",
    category: "ai_security",
    executable: "pyrit",
    altExecutables: ["python3"],
    versionArgs: ["-c", "import pyrit; print(getattr(pyrit, '__version__', 'installed'))"],
    validator: (stdout, stderr) => {
      const combined = `${stdout}\n${stderr}`.trim();
      if (/ModuleNotFoundError|No module named/i.test(combined) || !combined) {
        return { valid: false, warning: "Python module 'pyrit' is not installed on this host." };
      }
      return { valid: true, version: `pyrit ${combined.split("\n")[0]}` };
    },
    sandboxTokenPatterns: [/\bpyrit\b/i],
    importFormats: ["pyrit_json"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "MIT (Optional Python AI red-teaming orchestration / report import)",
    resourceProfile: "moderate",
    compatibilityNotes:
      "Multi-turn AI red-teaming framework. Requires explicit authorized lab engagement when run live; supports passive JSON score/conversation report import.",
  },
  {
    id: "promptfoo",
    name: "Promptfoo (LLM & RAG Security Eval)",
    category: "ai_security",
    executable: "promptfoo",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bpromptfoo\b/i],
    importFormats: ["promptfoo_json"],
    executionMode: "lab_only_or_import",
    defaultPermissionState: "lab_only",
    licenseNote: "MIT (Optional Node.js AI eval CLI / report import)",
    resourceProfile: "low",
    compatibilityNotes:
      "Evaluates prompts, RAG pipelines, and agent guardrails against OWASP LLM Top 10 suites. Supports CLI probing when installed and passive JSON evaluation report import.",
  },
  {
    id: "modelscan",
    name: "Protect AI ModelScan (ML Artifact Scanner)",
    category: "ai_security",
    executable: "modelscan",
    versionArgs: ["--version"],
    sandboxTokenPatterns: [/\bmodelscan\b/i],
    importFormats: ["modelscan_json"],
    executionMode: "direct_static",
    defaultPermissionState: "permitted_static",
    licenseNote: "Apache-2.0 (Optional static ML model serialization scanner / report import)",
    resourceProfile: "low",
    compatibilityNotes:
      "Static zero-execution scanner for Pickle, PyTorch, TensorFlow, and Keras model serialization threats. Complemented by AI-VAPT's built-in static opcode scanner and JSON report importer.",
  },
];

const TOOL_INVENTORY_TTL_MS = 15_000;
let cachedInventory: { expiresAt: number; value: ToolInventoryResponse } | null = null;
const verifiedInLabMap = new Map<
  string,
  { verifiedAt: string; result: string; verificationKind: "functional_fixture" | "version_probe_only" }
>();

async function whichBinary(executable: string): Promise<string | undefined> {
  try {
    const { stdout } = await execFileAsync("which", [executable], {
      timeout: 1200,
      maxBuffer: 32 * 1024,
      encoding: "utf8",
    });
    const resolved = String(stdout || "").trim().split("\n")[0]?.trim();
    return resolved || undefined;
  } catch {
    return undefined;
  }
}

async function probeHostExecutable(
  spec: ToolSpec
): Promise<{ installed: boolean; version?: string; binaryPath?: string; warning?: string }> {
  const candidates = [spec.executable, ...(spec.altExecutables || [])];
  for (const bin of candidates) {
    const binaryPath = await whichBinary(bin);
    if (!binaryPath) continue;
    try {
      const { stdout, stderr } = await execFileAsync(bin, spec.versionArgs, {
        timeout: 1800,
        maxBuffer: 256 * 1024,
        encoding: "utf8",
      });
      const outStr = String(stdout || "");
      const errStr = String(stderr || "");
      if (spec.validator) {
        const check = spec.validator(outStr, errStr);
        if (!check.valid) {
          return { installed: false, warning: check.warning };
        }
        return { installed: true, version: check.version, binaryPath };
      }
      const firstLine = (outStr.trim() || errStr.trim()).split("\n")[0]?.trim().slice(0, 72);
      return { installed: true, version: firstLine || "detected", binaryPath };
    } catch (err) {
      // Some tools (like ProjectDiscovery -version or ghidra -help) print version to stderr and exit non-zero
      const e = err as { stdout?: string; stderr?: string };
      const outStr = String(e?.stdout || "");
      const errStr = String(e?.stderr || "");
      if (spec.validator) {
        const check = spec.validator(outStr, errStr);
        if (check.valid) {
          return { installed: true, version: check.version, binaryPath };
        }
        return { installed: false, warning: check.warning };
      }
      const combined = `${outStr}\n${errStr}`.trim();
      if (combined && /version|v?\d+\.\d+/i.test(combined)) {
        const firstLine = combined.split("\n")[0]?.trim().slice(0, 72);
        return { installed: true, version: firstLine, binaryPath };
      }
    }
  }
  return { installed: false };
}

function loadSandboxRecipeText(): { path: string; content: string; parsed: boolean } {
  const candidates = [
    path.resolve(process.cwd(), "containers/Dockerfile.sandbox"),
    path.resolve(process.cwd(), "containers/Dockerfile"),
  ];
  for (const p of candidates) {
    try {
      if (fs.existsSync(p)) {
        return { path: path.relative(process.cwd(), p), content: fs.readFileSync(p, "utf8"), parsed: true };
      }
    } catch {
      // continue
    }
  }
  return { path: "containers/Dockerfile.sandbox", content: "", parsed: false };
}

async function probeDockerAndSandboxImage(
  sandboxImageName: string
): Promise<{ dockerConnected: boolean; sandboxImagePresent: boolean }> {
  try {
    await execFileAsync("docker", ["info", "--format", "{{.ServerVersion}}"], {
      timeout: 1800,
      maxBuffer: 64 * 1024,
      encoding: "utf8",
    });
  } catch {
    return { dockerConnected: false, sandboxImagePresent: false };
  }
  try {
    await execFileAsync("docker", ["image", "inspect", sandboxImageName], {
      timeout: 1800,
      maxBuffer: 128 * 1024,
      encoding: "utf8",
    });
    return { dockerConnected: true, sandboxImagePresent: true };
  } catch {
    return { dockerConnected: true, sandboxImagePresent: false };
  }
}

interface SandboxProbeResult {
  status: ToolInventoryResponse["sandboxProbeStatus"];
  detail: string;
  found: Map<string, { installed: boolean; version?: string; warning?: string }>;
}

/**
 * Genuine live container inventory probe for the Strix sandbox image.
 * Runs a single batched, isolated (--network=none, --read-only, 256m RAM, 1 CPU)
 * shell check inside the actual pulled sandbox image when Docker is connected.
 */
async function probeLiveSandboxTools(
  sandboxImageName: string,
  dockerState: { dockerConnected: boolean; sandboxImagePresent: boolean }
): Promise<SandboxProbeResult> {
  const found = new Map<string, { installed: boolean; version?: string; warning?: string }>();
  if (!dockerState.dockerConnected) {
    return {
      status: "not_probed_docker_offline",
      detail:
        "Docker daemon is offline on this host; live sandbox container verification was not run (Dockerfile declarations are shown separately).",
      found,
    };
  }
  if (!dockerState.sandboxImagePresent) {
    return {
      status: "not_probed_image_missing",
      detail: `Docker is connected, but sandbox image '${sandboxImageName}' is not present locally; pull or build it to run live sandbox tool verification.`,
      found,
    };
  }

  // Build safe deterministic probe commands from static catalog entries (no user input)
  const checks = TOOL_CATALOG.map((spec) => {
    const bins = [spec.executable, ...(spec.altExecutables || [])]
      .filter((b) => /^[a-z0-9._-]+$/i.test(b))
      .join(" ");
    const vArgs = spec.versionArgs
      .filter((a) => /^[a-z0-9._-]+$/i.test(a))
      .join(" ");
    return `for b in ${bins}; do p=$(command -v "$b" 2>/dev/null); if [ -n "$p" ]; then v=$("$b" ${vArgs} 2>&1 | head -n 2 | tr '\\n' ' ' | cut -c1-120); printf '%s\\t%s\\t%s\\n' '${spec.id}' "$p" "$v"; break; fi; done`;
  }).join("; ");

  try {
    const { stdout } = await execFileAsync(
      "docker",
      [
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--memory=256m",
        "--cpus=1",
        "--entrypoint",
        "/bin/sh",
        sandboxImageName,
        "-c",
        checks,
      ],
      {
        timeout: 15_000,
        maxBuffer: 512 * 1024,
        encoding: "utf8",
      }
    );

    for (const line of String(stdout || "").split(/\r?\n/)) {
      const parts = line.split("\t");
      if (parts.length < 2) continue;
      const [toolId, binPath, rawVer = ""] = parts;
      const spec = TOOL_CATALOG.find((s) => s.id === toolId);
      if (!spec || !binPath.trim()) continue;
      const trimmedVer = rawVer.trim();
      if (spec.validator) {
        const check = spec.validator(trimmedVer, "");
        if (!check.valid) {
          found.set(toolId, { installed: false, warning: check.warning });
          continue;
        }
        found.set(toolId, { installed: true, version: check.version || trimmedVer || "detected" });
      } else {
        found.set(toolId, { installed: true, version: trimmedVer || "detected" });
      }
    }

    const liveCount = Array.from(found.values()).filter((v) => v.installed).length;
    return {
      status: "probed_verified",
      detail: `Live container probe executed against '${sandboxImageName}' (--network=none, --read-only): verified ${liveCount} binary tool(s) inside sandbox.`,
      found,
    };
  } catch (err) {
    return {
      status: "probe_failed",
      detail: `Live sandbox container probe failed: ${err instanceof Error ? err.message.slice(0, 160) : "container execution error"}.`,
      found,
    };
  }
}

export function applyEngagementPolicyToTool(
  tool: ManagedSecurityToolRecord,
  engagement?: EngagementRecord | null
): ManagedSecurityToolRecord {
  if (tool.id === "sqlmap") {
    return {
      ...tool,
      policyRestricted: true,
      policyRestrictionReason:
        "Automated active sqlmap execution is globally disabled; use defensive summary import or manual isolated lab review.",
      permissionState: "import_only",
    };
  }
  if (!engagement) {
    const activeBlocked = tool.permissionState === "policy_blocked";
    return {
      ...tool,
      policyRestricted: activeBlocked,
      policyRestrictionReason: activeBlocked
        ? "Active execution blocked by global safety policy."
        : undefined,
    };
  }

  const gate = evaluateEngagementPolicyGate(engagement);
  const mode = inferEngagementMode(engagement);
  const isActiveNetworkTool =
    tool.category === "web_api_dast" ||
    tool.category === "recon_inventory" ||
    tool.category === "network_service";

  if (!gate.allowed && isActiveNetworkTool) {
    return {
      ...tool,
      policyRestricted: true,
      policyRestrictionReason: `Engagement '${engagement.name}' failed policy gate: ${gate.reason}`,
      permissionState: "policy_blocked",
    };
  }
  if (engagement.automationPolicy === "prohibited" && isActiveNetworkTool) {
    return {
      ...tool,
      policyRestricted: true,
      policyRestrictionReason: `Engagement '${engagement.name}' prohibits automated active scanning (report import & static review remain permitted).`,
      permissionState: tool.importSupported ? "import_only" : "policy_blocked",
    };
  }
  if (mode !== "controlled_local_lab" && tool.executionMode === "lab_only_or_import") {
    return {
      ...tool,
      policyRestricted: true,
      policyRestrictionReason: `Active CLI execution restricted to controlled_local_lab engagements; current engagement mode is '${mode}' (report import supported).`,
      permissionState: tool.importSupported ? "import_only" : "policy_blocked",
    };
  }
  return {
    ...tool,
    policyRestricted: false,
    policyRestrictionReason: undefined,
  };
}

function finalizeInventoryWithOverlays(
  base: ToolInventoryResponse,
  engagement?: EngagementRecord | null
): ToolInventoryResponse {
  const overlaidTools = base.tools.map((t) => {
    const labRec = verifiedInLabMap.get(t.id);
    let updated: ManagedSecurityToolRecord = t;
    if (labRec && t.hostInstalled) {
      const isFunctional = labRec.verificationKind === "functional_fixture";
      updated = {
        ...t,
        status: isFunctional ? "verified_in_lab" : "version_detected",
        functionallyVerified: isFunctional,
        versionDetected: true,
        verificationKind: labRec.verificationKind,
        lastVerifiedAt: labRec.verifiedAt,
        lastVerificationResult: labRec.result,
      };
    }
    return applyEngagementPolicyToTool(updated, engagement);
  });

  return {
    ...base,
    evaluatedEngagementId: engagement?.id,
    evaluatedEngagementName: engagement?.name,
    tools: overlaidTools,
    summary: {
      total: overlaidTools.length,
      hostInstalled: overlaidTools.filter((t) => t.hostInstalled).length,
      sandboxDeclared: overlaidTools.filter((t) => t.sandboxRecipeDeclared).length,
      sandboxLiveVerified: overlaidTools.filter((t) => t.sandboxLiveVerified).length,
      versionDetected: overlaidTools.filter((t) => t.versionDetected).length,
      importSupported: overlaidTools.filter((t) => t.importSupported).length,
      verifiedInLab: overlaidTools.filter((t) => t.functionallyVerified).length,
      policyRestricted: overlaidTools.filter((t) => t.policyRestricted).length,
      unavailable: overlaidTools.filter((t) => t.unavailable).length,
    },
  };
}

export async function getSecurityToolInventory(
  forceRefresh = false,
  engagement?: EngagementRecord | null
): Promise<ToolInventoryResponse> {
  if (!forceRefresh && cachedInventory && Date.now() < cachedInventory.expiresAt) {
    return finalizeInventoryWithOverlays(cachedInventory.value, engagement);
  }

  const sandboxImageName = process.env.STRIX_IMAGE || "ghcr.io/usestrix/strix-sandbox:1.3.0";
  const recipe = loadSandboxRecipeText();
  const [dockerState, hostProbes] = await Promise.all([
    probeDockerAndSandboxImage(sandboxImageName),
    Promise.all(TOOL_CATALOG.map((spec) => probeHostExecutable(spec))),
  ]);
  const sandboxProbe = await probeLiveSandboxTools(sandboxImageName, dockerState);

  const tools: ManagedSecurityToolRecord[] = TOOL_CATALOG.map((spec, idx) => {
    const probe = hostProbes[idx];
    const sandboxEntry = sandboxProbe.found.get(spec.id);
    const sandboxRecipeDeclared =
      recipe.parsed && spec.sandboxTokenPatterns.some((re) => re.test(recipe.content));
    const sandboxLiveVerified = Boolean(sandboxEntry?.installed);
    const sandboxVersion = sandboxEntry?.version;
    const labRec = verifiedInLabMap.get(spec.id);

    let runtimeEnvironment: ToolRuntimeLocation = "application_host";
    if (probe.installed) {
      runtimeEnvironment = "application_host";
    } else if (sandboxLiveVerified || sandboxRecipeDeclared) {
      runtimeEnvironment = "local_strix_sandbox";
    } else {
      runtimeEnvironment = "optional_worker";
    }

    const versionDetected = Boolean(probe.version || sandboxVersion);
    const functionallyVerified = Boolean(labRec?.verificationKind === "functional_fixture" && probe.installed);
    const compatible = !probe.warning && !sandboxEntry?.warning;
    const integrated =
      (probe.installed && spec.executionMode === "direct_static") ||
      sandboxLiveVerified ||
      spec.importFormats.length > 0;
    const reportImportOnly =
      spec.executionMode === "import_only" ||
      (!probe.installed && !sandboxLiveVerified && spec.importFormats.length > 0);
    const unavailable =
      !probe.installed && !sandboxLiveVerified && !sandboxRecipeDeclared && spec.importFormats.length === 0;

    let status: ToolLifecycleStatus;
    if (functionallyVerified) {
      status = "verified_in_lab";
    } else if (probe.installed && spec.executionMode === "direct_static") {
      status = "integrated";
    } else if (probe.installed && versionDetected) {
      status = "version_detected";
    } else if (probe.installed) {
      status = "installed";
    } else if (sandboxLiveVerified) {
      status = "integrated";
    } else if (sandboxRecipeDeclared) {
      status = "sandbox_declared";
    } else if (spec.importFormats.length > 0) {
      status = "import_only";
    } else {
      status = "unavailable";
    }

    const warningNote = probe.warning || sandboxEntry?.warning;
    const compatibilityNotes = warningNote
      ? `${warningNote} ${spec.compatibilityNotes}`
      : spec.compatibilityNotes;

    const verificationKind: ManagedSecurityToolRecord["verificationKind"] = functionallyVerified
      ? "functional_fixture"
      : versionDetected
        ? "version_probe_only"
        : "none";

    const discoveryStatus: ManagedSecurityToolRecord["discoveryStatus"] = probe.installed
      ? "installed_on_host"
      : sandboxLiveVerified
        ? "verified_in_sandbox"
        : sandboxRecipeDeclared
          ? "sandbox_declared_only"
          : "not_installed_on_host";

    const directExecutionSupported = spec.executionMode !== "import_only";
    const directExecutionStatus: ManagedSecurityToolRecord["directExecutionStatus"] =
      spec.executionMode === "import_only"
        ? "import_only_by_policy"
        : probe.installed
          ? "ready_on_host"
          : "requires_tool_install";

    return {
      id: spec.id,
      name: spec.name,
      category: spec.category,
      executable: spec.executable,
      runtimeEnvironment,
      status,
      permissionState: spec.defaultPermissionState,
      hostInstalled: probe.installed,
      hostVersion: probe.version,
      hostBinaryPath: probe.binaryPath,
      sandboxRecipeDeclared,
      sandboxLiveVerified,
      sandboxVersion,
      declaredInDockerfile: sandboxRecipeDeclared,
      versionDetected,
      compatible,
      integrated,
      functionallyVerified,
      reportImportOnly,
      policyRestricted: spec.defaultPermissionState === "policy_blocked",
      policyRestrictionReason:
        spec.defaultPermissionState === "policy_blocked"
          ? "Active execution blocked by safety policy."
          : undefined,
      unavailable,
      discoveryStatus,
      directExecutionSupported,
      directExecutionStatus,
      verificationKind,
      importSupported: spec.importFormats.length > 0,
      importFormats: spec.importFormats,
      executionMode: spec.executionMode,
      licenseNote: spec.licenseNote,
      resourceProfile: spec.resourceProfile,
      compatibilityNotes,
      lastVerifiedAt: labRec?.verifiedAt,
      lastVerificationResult: labRec?.result,
    };
  });

  const baseValue: ToolInventoryResponse = {
    probedAt: new Date().toISOString(),
    sandboxImageName,
    sandboxRecipePath: recipe.path,
    sandboxRecipeParsed: recipe.parsed,
    dockerConnected: dockerState.dockerConnected,
    sandboxImagePresent: dockerState.sandboxImagePresent,
    sandboxProbeStatus: sandboxProbe.status,
    sandboxProbeDetail: sandboxProbe.detail,
    tools,
    summary: {
      total: tools.length,
      hostInstalled: tools.filter((t) => t.hostInstalled).length,
      sandboxDeclared: tools.filter((t) => t.sandboxRecipeDeclared).length,
      sandboxLiveVerified: tools.filter((t) => t.sandboxLiveVerified).length,
      versionDetected: tools.filter((t) => t.versionDetected).length,
      importSupported: tools.filter((t) => t.importSupported).length,
      verifiedInLab: tools.filter((t) => t.functionallyVerified).length,
      policyRestricted: tools.filter((t) => t.policyRestricted).length,
      unavailable: tools.filter((t) => t.unavailable).length,
    },
  };

  cachedInventory = { expiresAt: Date.now() + TOOL_INVENTORY_TTL_MS, value: baseValue };
  return finalizeInventoryWithOverlays(baseValue, engagement);
}

const PROHIBITED_ACTIVE_FLAGS = [
  "--dump",
  "--dump-all",
  "--passwords",
  "--os-shell",
  "--os-pwn",
  "--os-bof",
  "--sql-shell",
  "--file-write",
  "--file-read",
  "--priv-esc",
  "--reg-read",
  "--reg-add",
  "--reg-del",
  "--tamper",
];

/**
 * Fail-closed guard for any active network security tool execution.
 * Strictly permits ONLY owned isolated local laboratory targets and rejects
 * data-extraction, exploitation, or evasion flags.
 */
export function validateLabOnlyToolExecution(params: {
  toolId: string;
  targetUrl: string;
  flags?: string[];
  engagementMode?: string;
}): { allowed: boolean; reason: string } {
  if (params.toolId === "sqlmap") {
    return {
      allowed: false,
      reason:
        "Policy blocked: automated sqlmap active execution is disabled in the Console. Use operator-controlled defensive summary import or manual isolated lab review.",
    };
  }
  if (params.engagementMode && params.engagementMode !== "controlled_local_lab") {
    return {
      allowed: false,
      reason: `Policy blocked: active tool execution requires engagementMode='controlled_local_lab' (current: '${params.engagementMode}').`,
    };
  }
  for (const flag of params.flags || []) {
    const clean = String(flag || "").trim().toLowerCase();
    if (PROHIBITED_ACTIVE_FLAGS.some((bad) => clean === bad || clean.startsWith(`${bad}=`))) {
      return {
        allowed: false,
        reason: `Policy blocked: prohibited offensive/extraction flag '${flag}' is not permitted.`,
      };
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(params.targetUrl);
  } catch {
    return { allowed: false, reason: "Invalid target URL; active lab execution failed closed." };
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { allowed: false, reason: `Unsupported protocol '${parsed.protocol}'.` };
  }
  const host = parsed.hostname.toLowerCase();
  const allowedLabHosts = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "host.docker.internal"]);
  if (!allowedLabHosts.has(host)) {
    return {
      allowed: false,
      reason: `Policy blocked: '${host}' is not an isolated local laboratory host (only localhost / 127.0.0.1 / ::1 permitted for active CLI tools).`,
    };
  }
  return { allowed: true, reason: `Permitted isolated local lab target (${host}).` };
}

/**
 * Runs a safe, zero-network controlled-fixture functional test for host-installed
 * defensive binary/static tools (readelf, strings, semgrep, trivy, bandit, gitleaks).
 * For other host-installed tools where only a non-targeted version check is safe,
 * returns status='version_detected' and verificationKind='version_probe_only' —
 * NEVER mislabeling a version probe as complete functional verification.
 */
export async function verifyToolOnControlledLabFixture(toolId: string): Promise<{
  ok: boolean;
  toolId: string;
  status: ToolLifecycleStatus;
  verificationKind: "functional_fixture" | "version_probe_only" | "none";
  functionallyVerified: boolean;
  detail: string;
  verifiedAt: string;
}> {
  const inventory = await getSecurityToolInventory(false);
  const tool = inventory.tools.find((t) => t.id === toolId);
  const now = new Date().toISOString();

  if (!tool) {
    return {
      ok: false,
      toolId,
      status: "unavailable",
      verificationKind: "none",
      functionallyVerified: false,
      detail: `Unknown tool ID '${toolId}'.`,
      verifiedAt: now,
    };
  }
  if (!tool.hostInstalled) {
    return {
      ok: false,
      toolId,
      status: tool.status,
      verificationKind: "none",
      functionallyVerified: false,
      detail: `${tool.name} is not installed on the Application Host (${tool.sandboxLiveVerified ? "verified inside Strix sandbox container only" : tool.sandboxRecipeDeclared ? "declared in Strix sandbox recipe only" : "not present locally"}).`,
      verifiedAt: now,
    };
  }

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "ai-vapt-tool-verify-"));
  try {
    if (toolId === "strings") {
      const fixturePath = path.join(tmpDir, "fixture.bin");
      await fsp.writeFile(fixturePath, Buffer.from("\x00\x01AI_VAPT_LAB_FIXTURE_TOKEN_OK\x00\x02", "binary"));
      const { stdout } = await execFileAsync("strings", ["-n", "8", fixturePath], {
        timeout: 3000,
        encoding: "utf8",
      });
      if (String(stdout || "").includes("AI_VAPT_LAB_FIXTURE_TOKEN_OK")) {
        const result = "Functionally verified on local synthetic binary fixture (extracted expected marker string; zero network calls).";
        verifiedInLabMap.set(toolId, { verifiedAt: now, result, verificationKind: "functional_fixture" });
        return {
          ok: true,
          toolId,
          status: "verified_in_lab",
          verificationKind: "functional_fixture",
          functionallyVerified: true,
          detail: result,
          verifiedAt: now,
        };
      }
      return {
        ok: false,
        toolId,
        status: "installed",
        verificationKind: "none",
        functionallyVerified: false,
        detail: "GNU strings did not return expected fixture marker.",
        verifiedAt: now,
      };
    }

    if (toolId === "readelf") {
      const elf = Buffer.alloc(64, 0);
      elf[0] = 0x7f;
      elf[1] = 0x45;
      elf[2] = 0x4c;
      elf[3] = 0x46;
      elf[4] = 2; // 64-bit
      elf[5] = 1; // little endian
      elf[6] = 1; // ELF version
      elf.writeUInt16LE(2, 16); // ET_EXEC
      elf.writeUInt16LE(62, 18); // EM_X86_64
      elf.writeUInt32LE(1, 20);
      elf.writeUInt16LE(64, 52); // ehsize
      const fixturePath = path.join(tmpDir, "fixture.elf");
      await fsp.writeFile(fixturePath, elf);
      const { stdout } = await execFileAsync("readelf", ["-h", fixturePath], {
        timeout: 3000,
        encoding: "utf8",
      });
      if (/ELF64/i.test(String(stdout || "")) && /X86-64/i.test(String(stdout || ""))) {
        const result = "Functionally verified on local synthetic ELF64 header fixture (parsed ELF64/X86-64 without execution).";
        verifiedInLabMap.set(toolId, { verifiedAt: now, result, verificationKind: "functional_fixture" });
        return {
          ok: true,
          toolId,
          status: "verified_in_lab",
          verificationKind: "functional_fixture",
          functionallyVerified: true,
          detail: result,
          verifiedAt: now,
        };
      }
      return {
        ok: false,
        toolId,
        status: "installed",
        verificationKind: "none",
        functionallyVerified: false,
        detail: "GNU readelf output did not match ELF64 fixture.",
        verifiedAt: now,
      };
    }

    if (toolId === "bandit") {
      const pyPath = path.join(tmpDir, "fixture.py");
      await fsp.writeFile(pyPath, "import subprocess\nsubprocess.call('echo test', shell=True)\n", "utf8");
      const out = await execFileAsync("bandit", ["-f", "json", "-q", pyPath], {
        timeout: 6000,
        encoding: "utf8",
      }).catch((e: { stdout?: string }) => ({ stdout: e?.stdout || "" }));
      if (String(out.stdout || "").includes("B602")) {
        const result = "Functionally verified on local synthetic Python fixture (detected Bandit B602 shell=True; zero network calls).";
        verifiedInLabMap.set(toolId, { verifiedAt: now, result, verificationKind: "functional_fixture" });
        return {
          ok: true,
          toolId,
          status: "verified_in_lab",
          verificationKind: "functional_fixture",
          functionallyVerified: true,
          detail: result,
          verifiedAt: now,
        };
      }
    }

    if (toolId === "semgrep") {
      const pyPath = path.join(tmpDir, "fixture.py");
      await fsp.writeFile(pyPath, "def f(x):\n    return eval(x)\n", "utf8");
      const out = await execFileAsync(
        "semgrep",
        ["--pattern", "eval($X)", "--lang", "python", "--metrics=off", "--no-git-ignore", "--json", pyPath],
        { timeout: 10_000, encoding: "utf8" }
      ).catch((e: { stdout?: string }) => ({ stdout: e?.stdout || "" }));
      if (String(out.stdout || "").includes("eval(x)")) {
        const result = "Functionally verified on local synthetic Python fixture (Semgrep AST pattern matched eval(x); zero network calls).";
        verifiedInLabMap.set(toolId, { verifiedAt: now, result, verificationKind: "functional_fixture" });
        return {
          ok: true,
          toolId,
          status: "verified_in_lab",
          verificationKind: "functional_fixture",
          functionallyVerified: true,
          detail: result,
          verifiedAt: now,
        };
      }
    }

    if (toolId === "gitleaks") {
      const secretPath = path.join(tmpDir, "fixture.env");
      const reportPath = path.join(tmpDir, "report.json");
      await fsp.writeFile(secretPath, "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", "utf8");
      await execFileAsync(
        "gitleaks",
        ["detect", "--no-git", "--source", tmpDir, "--report-format", "json", "--report-path", reportPath, "--exit-code", "0"],
        { timeout: 6000, encoding: "utf8" }
      );
      const reportText = await fsp.readFile(reportPath, "utf8").catch(() => "");
      if (reportText.includes("AKIAIOSFODNN7EXAMPLE") || reportText.trim().startsWith("[")) {
        const result = "Functionally verified on local synthetic secret fixture (Gitleaks offline JSON report generated; zero network calls).";
        verifiedInLabMap.set(toolId, { verifiedAt: now, result, verificationKind: "functional_fixture" });
        return {
          ok: true,
          toolId,
          status: "verified_in_lab",
          verificationKind: "functional_fixture",
          functionallyVerified: true,
          detail: result,
          verifiedAt: now,
        };
      }
    }

    if (toolId === "trivy") {
      const secretPath = path.join(tmpDir, "fixture.env");
      await fsp.writeFile(secretPath, "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", "utf8");
      const out = await execFileAsync(
        "trivy",
        ["fs", "--scanners", "secret", "--offline-scan", "--skip-db-update", "--format", "json", tmpDir],
        { timeout: 10_000, encoding: "utf8" }
      );
      if (String(out.stdout || "").includes("Results")) {
        const result = "Functionally verified on local synthetic offline fixture (Trivy fs --scanners secret --offline-scan succeeded).";
        verifiedInLabMap.set(toolId, { verifiedAt: now, result, verificationKind: "functional_fixture" });
        return {
          ok: true,
          toolId,
          status: "verified_in_lab",
          verificationKind: "functional_fixture",
          functionallyVerified: true,
          detail: result,
          verifiedAt: now,
        };
      }
    }

    // For active/network tools without an offline synthetic functional fixture, run a non-targeted version check
    // and report it HONESTLY as 'version_detected' (NOT 'verified_in_lab' / NOT functionally verified).
    const spec = TOOL_CATALOG.find((s) => s.id === toolId)!;
    const probe = await probeHostExecutable(spec);
    if (probe.installed) {
      const result = `Version detected only (NOT complete functional verification): ${probe.version || "detected"}. Run against an isolated owned laboratory target or import a tool report to validate full execution.`;
      verifiedInLabMap.set(toolId, { verifiedAt: now, result, verificationKind: "version_probe_only" });
      return {
        ok: true,
        toolId,
        status: "version_detected",
        verificationKind: "version_probe_only",
        functionallyVerified: false,
        detail: result,
        verifiedAt: now,
      };
    }
    return {
      ok: false,
      toolId,
      status: "unavailable",
      verificationKind: "none",
      functionallyVerified: false,
      detail: `${tool.name} health probe failed.`,
      verifiedAt: now,
    };
  } catch (err) {
    return {
      ok: false,
      toolId,
      status: "unavailable",
      verificationKind: "none",
      functionallyVerified: false,
      detail: err instanceof Error ? err.message.slice(0, 180) : "Controlled fixture verification failed.",
      verifiedAt: now,
    };
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}
