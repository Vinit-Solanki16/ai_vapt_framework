import fs from "node:fs";
import os from "node:os";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { CapabilityMatrixEntry, RuntimeSubsystemsStatus } from "../types.ts";
import { getVaultMode, isEncryptedVaultAvailable } from "./credentialVault.ts";
import { resolveInternalBridgeToken } from "./internalAuth.ts";
import { buildStrixGatewayHeaders, getStrixGatewayBaseUrl } from "./strixBridge.ts";
import { resolveConfiguredBindHost } from "./auth.ts";
import { detectIntegratedSecurityToolsAsync, type ExternalToolAvailability } from "./externalToolRunner.ts";

const execFileAsync = promisify(execFile);

interface HostProbeCache {
  expiresAt: number;
  python: { available: boolean; version?: string };
  dockerCli: { available: boolean; version?: string };
  dockerDaemonConnected: boolean;
  dockerServerVersion?: string;
  sandboxImageAvailable: boolean;
  git: { available: boolean; version?: string };
  uv: { available: boolean; version?: string };
  extTools: ExternalToolAvailability;
}

const HOST_PROBE_TTL_MS = 5_000;
let cachedHostProbes: HostProbeCache | null = null;

async function checkBinaryAvailableAsync(
  cmd: string,
  args: string[] = ["--version"]
): Promise<{ available: boolean; version?: string }> {
  try {
    const { stdout } = await execFileAsync(cmd, args, {
      timeout: 1800,
      maxBuffer: 256 * 1024,
      encoding: "utf8",
    });
    return { available: true, version: String(stdout || "").trim().split("\n")[0]?.slice(0, 72) };
  } catch {
    return { available: false };
  }
}

function parsePython312Ready(versionStr?: string): boolean {
  if (!versionStr) return false;
  const m = versionStr.match(/Python\s+(\d+)\.(\d+)/i);
  if (!m) return false;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  return major > 3 || (major === 3 && minor >= 12);
}

function detectEnvironmentKind(): RuntimeSubsystemsStatus["environmentKind"] {
  if (process.env.CODESPACES === "true" || fs.existsSync("/workspaces")) {
    return "GitHub Codespaces";
  }
  if (process.env.WSL_DISTRO_NAME) {
    return "Windows WSL2";
  }
  try {
    if (fs.existsSync("/proc/version")) {
      const v = fs.readFileSync("/proc/version", "utf8");
      if (/microsoft/i.test(v)) return "Windows WSL2";
    }
  } catch {
    // ignore
  }
  if (os.platform() === "darwin") return "macOS";
  if (fs.existsSync("/.dockerenv")) return "Container";
  return "Linux";
}

export function getStrixGatewayUrl(): string {
  return getStrixGatewayBaseUrl();
}

export interface StrixGatewayHealthProbe {
  reachable: boolean;
  hasAuthoritativeReadiness: boolean;
  autonomousReady: boolean;
  lightweightReady: boolean;
  detail?: string;
  recommendations: string[];
  dockerReadyFromGateway?: boolean;
  dockerDaemonConnectedFromGateway?: boolean;
  sandboxImageAvailableFromGateway?: boolean;
  pythonReadyFromGateway?: boolean;
  llmReadyFromGateway?: boolean;
}

export async function probeStrixGatewayHealth(): Promise<StrixGatewayHealthProbe> {
  const baseUrl = getStrixGatewayUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1800);
  try {
    const resp = await fetch(`${baseUrl}/system/readiness`, {
      method: "GET",
      headers: buildStrixGatewayHeaders(),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (resp.ok) {
      const data = (await resp.json().catch(() => ({}))) as {
        autonomous_ready?: boolean;
        lightweight_ready?: boolean;
        overall_status?: string;
        actionable_recommendations?: string[];
        components?: Record<
          string,
          {
            available?: boolean;
            status?: string;
            details?: Record<string, unknown>;
          }
        >;
      };
      if (typeof data.overall_status === "string" || (data.components && typeof data.components === "object")) {
        const dockerComp = data.components?.docker_runtime;
        const dockerDetails = dockerComp?.details || {};
        const daemonConnected =
          typeof dockerDetails.daemon_connected === "boolean"
            ? dockerDetails.daemon_connected
            : typeof dockerComp?.available === "boolean"
              ? dockerComp.available
              : undefined;
        const imageAvailable =
          typeof dockerDetails.image_available === "boolean"
            ? dockerDetails.image_available
            : typeof dockerDetails.sandbox_image_available === "boolean"
              ? dockerDetails.sandbox_image_available
              : undefined;
        return {
          reachable: true,
          hasAuthoritativeReadiness: true,
          autonomousReady: Boolean(data.autonomous_ready),
          lightweightReady: Boolean(data.lightweight_ready),
          detail: data.overall_status || "connected",
          recommendations: Array.isArray(data.actionable_recommendations)
            ? data.actionable_recommendations.slice(0, 6)
            : [],
          dockerReadyFromGateway: dockerComp?.available,
          dockerDaemonConnectedFromGateway: daemonConnected,
          sandboxImageAvailableFromGateway: imageAvailable,
          pythonReadyFromGateway: data.components?.python_environment?.available,
          llmReadyFromGateway: data.components?.llm_provider?.available,
        };
      }
    }
    if (resp.status === 401 || resp.status === 403) {
      // Confirm /health actually belongs to the Python Strix FastAPI Gateway before flagging an IPC mismatch
      const serverHdr = (resp.headers.get("server") || "").toLowerCase();
      let isStrixService = serverHdr.includes("uvicorn") || serverHdr.includes("fastapi");
      if (!isStrixService) {
        try {
          const cCheck = new AbortController();
          const tCheck = setTimeout(() => cCheck.abort(), 1000);
          const rCheck = await fetch(`${baseUrl}/health`, { method: "GET", signal: cCheck.signal });
          clearTimeout(tCheck);
          const hText = (await rCheck.text()).toLowerCase();
          isStrixService =
            hText.includes("strix") || hText.includes("ai-vapt") || hText.includes("gateway") || hText.includes("api_version");
        } catch {
          isStrixService = false;
        }
      }
      if (isStrixService) {
        return {
          reachable: true,
          hasAuthoritativeReadiness: false,
          autonomousReady: false,
          lightweightReady: false,
          detail: `Internal bridge auth mismatch (HTTP ${resp.status})`,
          recommendations: [
            "Restart via './ai-vapt.sh restart' so Node Console and Python Strix Gateway share the same local internal bridge token.",
          ],
        };
      }
      return {
        reachable: false,
        hasAuthoritativeReadiness: false,
        autonomousReady: false,
        lightweightReady: false,
        detail: `Not running (port busy with non-Strix service at ${baseUrl})`,
        recommendations: [
          "Start the local Python Strix Gateway with './ai-vapt.sh start' (or set AI_VAPT_PYTHON_GATEWAY_URL to an open port).",
        ],
      };
    }
  } catch {
    clearTimeout(timer);
  }

  // Fallback probe /health (only accept explicit Strix / AI-VAPT Gateway responses)
  try {
    const c2 = new AbortController();
    const t2 = setTimeout(() => c2.abort(), 1200);
    const r2 = await fetch(`${baseUrl}/health`, { method: "GET", signal: c2.signal });
    clearTimeout(t2);
    if (r2.ok) {
      const serverHdr = (r2.headers.get("server") || "").toLowerCase();
      const bodyText = (await r2.text()).toLowerCase();
      const isStrixHealth =
        serverHdr.includes("uvicorn") ||
        bodyText.includes("strix") ||
        bodyText.includes("ai-vapt") ||
        bodyText.includes("gateway");
      if (isStrixHealth) {
        return {
          reachable: true,
          hasAuthoritativeReadiness: false,
          autonomousReady: false,
          lightweightReady: false,
          detail: "Gateway reachable (/health), readiness endpoint unavailable",
          recommendations: [],
        };
      }
    }
  } catch {
    // unreachable
  }

  return {
    reachable: false,
    hasAuthoritativeReadiness: false,
    autonomousReady: false,
    lightweightReady: false,
    recommendations: [],
  };
}

export async function inspectDeepRuntimeReadiness(options?: {
  activeRunsCount?: number;
  maxConcurrentRuns?: number;
  forceRefresh?: boolean;
}): Promise<{
  host: {
    platform: string;
    arch: string;
    cpus: number;
    totalMemoryGb: number;
    freeMemoryGb: number;
    nodeVersion: string;
  };
  subsystems: RuntimeSubsystemsStatus;
  tools: Array<{ name: string; available: boolean; statusDetail: string; version?: string; purpose: string }>;
  capabilityMatrix: CapabilityMatrixEntry[];
}> {
  const sandboxImageName = process.env.STRIX_IMAGE || "ghcr.io/usestrix/strix-sandbox:1.3.0";

  let hostProbes = cachedHostProbes;
  if (options?.forceRefresh || !hostProbes || Date.now() >= hostProbes.expiresAt) {
    const [python, dockerCli, git, uv, extTools] = await Promise.all([
      checkBinaryAvailableAsync("python3"),
      checkBinaryAvailableAsync("docker"),
      checkBinaryAvailableAsync("git"),
      checkBinaryAvailableAsync("uv"),
      detectIntegratedSecurityToolsAsync(Boolean(options?.forceRefresh)),
    ]);

    // CRITICAL: Never infer Docker readiness from CLI presence alone.
    // Verify actual Docker daemon connectivity and sandbox image availability.
    let dockerDaemonConnected = false;
    let dockerServerVersion: string | undefined;
    let sandboxImageAvailable = false;

    if (dockerCli.available) {
      const daemonProbe = await checkBinaryAvailableAsync("docker", ["info", "--format", "{{.ServerVersion}}"]);
      if (daemonProbe.available && daemonProbe.version) {
        dockerDaemonConnected = true;
        dockerServerVersion = daemonProbe.version;
        const imageProbe = await checkBinaryAvailableAsync("docker", ["image", "inspect", sandboxImageName]);
        sandboxImageAvailable = imageProbe.available;
      }
    }

    hostProbes = {
      expiresAt: Date.now() + HOST_PROBE_TTL_MS,
      python,
      dockerCli,
      dockerDaemonConnected,
      dockerServerVersion,
      sandboxImageAvailable,
      git,
      uv,
      extTools,
    };
    cachedHostProbes = hostProbes;
  }

  const { python, dockerCli, dockerDaemonConnected, dockerServerVersion, sandboxImageAvailable, git, uv, extTools } =
    hostProbes;
  const python312Ready = parsePython312Ready(python.version);

  const gateway = await probeStrixGatewayHealth();
  const bridgeAuth = resolveInternalBridgeToken();

  // Authoritative readiness agreement (AI-VAPT 2.8):
  // When the Python Strix Gateway responds on /system/readiness, its autonomous_ready,
  // lightweight_ready, docker_runtime daemon_connected, and image_available flags are
  // authoritative. Never override Python's `autonomous_ready: false` to true via local probes.
  const useGatewayAuthoritative = Boolean(gateway.reachable && gateway.hasAuthoritativeReadiness);
  const autonomousWebVaptReady = useGatewayAuthoritative ? Boolean(gateway.autonomousReady) : false;
  const lightweightWebVaptReady = useGatewayAuthoritative ? Boolean(gateway.lightweightReady) : false;
  const effectiveDockerDaemonConnected = useGatewayAuthoritative
    ? typeof gateway.dockerDaemonConnectedFromGateway === "boolean"
      ? gateway.dockerDaemonConnectedFromGateway
      : Boolean(gateway.dockerReadyFromGateway)
    : dockerDaemonConnected;
  const effectiveSandboxImageAvailable = useGatewayAuthoritative
    ? typeof gateway.sandboxImageAvailableFromGateway === "boolean"
      ? gateway.sandboxImageAvailableFromGateway
      : Boolean(gateway.dockerReadyFromGateway && gateway.autonomousReady)
    : sandboxImageAvailable;

  const subsystems: RuntimeSubsystemsStatus = {
    environmentKind: detectEnvironmentKind(),
    readinessSource: useGatewayAuthoritative ? "python_gateway_authoritative" : "local_host_probe",
    bindHost: resolveConfiguredBindHost(),
    dockerCliAvailable: dockerCli.available,
    dockerDaemonConnected: effectiveDockerDaemonConnected,
    dockerServerVersion,
    sandboxImageName,
    sandboxImageAvailable: effectiveSandboxImageAvailable,
    pythonAvailable: python.available,
    pythonVersion: python.version,
    python312Ready: useGatewayAuthoritative && typeof gateway.pythonReadyFromGateway === "boolean"
      ? gateway.pythonReadyFromGateway
      : python312Ready,
    strixGatewayUrl: getStrixGatewayUrl(),
    strixGatewayReachable: gateway.reachable,
    strixGatewayAutonomousReady: gateway.autonomousReady,
    strixGatewayLightweightReady: gateway.lightweightReady,
    strixGatewayRecommendations: gateway.recommendations,
    internalBridgeAuthSource: bridgeAuth.source,
    autonomousWebVaptReady,
    lightweightWebVaptReady,
    maxConcurrentRuns: options?.maxConcurrentRuns ?? Number(process.env.AI_VAPT_MAX_CONCURRENT_RUNS || 2),
    activeRunsCount: options?.activeRunsCount ?? 0,
    vaultPersistenceAvailable: isEncryptedVaultAvailable(),
    vaultMode: getVaultMode(),
  };

  const tools = [
    {
      name: "Node.js Runtime",
      available: true,
      statusDetail: `Running on ${subsystems.bindHost}`,
      version: process.version,
      purpose: "AI-VAPT 3.0 Unified Operations API, Security Tool Manager, SSE Telemetry & Static Security Engines",
    },
    {
      name: "Local Python Strix Gateway",
      available: gateway.reachable,
      statusDetail: gateway.reachable
        ? autonomousWebVaptReady
          ? `Connected & Autonomous Ready (IPC: ${bridgeAuth.source})`
          : lightweightWebVaptReady
            ? `Connected — Lightweight Active Ready (${gateway.detail || "Docker/LLM pending"})`
            : `Connected (${gateway.detail || "Degraded"})`
        : `Offline (${subsystems.strixGatewayUrl})`,
      version: gateway.reachable ? "HTTP 200" : undefined,
      purpose: "Local-first FastAPI bridge for Strix autonomous Docker scans, lightweight HTTP probes & GAP-1/GAP-2",
    },
    {
      name: "Python 3.12+ Runtime (Local Host)",
      available: python312Ready,
      statusDetail: python312Ready
        ? "Compatible (>=3.12)"
        : python.available
          ? "Version < 3.12 (Strix requires >=3.12)"
          : "Not Installed",
      version: python.version,
      purpose: "Original Strix Multi-Agent Engine, GAP-1/GAP-2 & FastAPI Autonomous Gateway",
    },
    {
      name: "Docker Daemon & Sandbox",
      available: subsystems.dockerDaemonConnected && subsystems.sandboxImageAvailable,
      statusDetail: subsystems.dockerDaemonConnected
        ? subsystems.sandboxImageAvailable
          ? `Connected · Sandbox Image Ready`
          : `Connected · Missing ${sandboxImageName}`
        : dockerCli.available
          ? "CLI Present · Daemon Unreachable"
          : "Not Installed / Unreachable",
      version: dockerServerVersion || dockerCli.version,
      purpose: "Isolated container runtime for autonomous Web VAPT and OWASP Juice Shop lab (port 3001)",
    },
    {
      name: "Encrypted Credential Vault",
      available: subsystems.vaultPersistenceAvailable,
      statusDetail:
        subsystems.vaultMode === "env_secret"
          ? "AES-256-GCM (AI_VAPT_VAULT_SECRET)"
          : subsystems.vaultMode === "local_keyfile"
            ? "AES-256-GCM (Local 0600 Keyfile)"
            : "Memory-Only (Local Vault Disabled)",
      purpose: "Optional local encrypted persistence for cloud AI provider keys (default: server memory only)",
    },
    {
      name: "uv Package Manager",
      available: uv.available,
      statusDetail: uv.available ? "Available" : "Auto-installed by ./setup.sh",
      version: uv.version,
      purpose: "Fast reproducible Python 3.12 dependency installation in Codespaces / Linux / WSL2",
    },
    {
      name: "Git CLI",
      available: git.available,
      statusDetail: git.available ? "Available" : "Not Installed",
      version: git.version,
      purpose: "Repository inspection and CI/CD diff context",
    },
    {
      name: "GNU Binutils (readelf / strings)",
      available: extTools.readelf.available || extTools.strings.available,
      statusDetail:
        extTools.readelf.available && extTools.strings.available
          ? "Active & Integrated (ELF/Firmware Verification)"
          : extTools.readelf.available
            ? "readelf Integrated"
            : extTools.strings.available
              ? "strings Integrated"
              : "Unavailable — Pure Static JS Parser Active",
      version: extTools.readelf.version || extTools.strings.version,
      purpose: "Integrated static ELF dynamic-loader, NX/RELRO/RPATH, and binary string extraction",
    },
    {
      name: "Semgrep / Trivy / Bandit / Gitleaks",
      available:
        extTools.semgrep.available ||
        extTools.trivy.available ||
        extTools.bandit.available ||
        extTools.gitleaks.available,
      statusDetail: (() => {
        const active: string[] = [];
        if (extTools.semgrep.available) active.push("Semgrep");
        if (extTools.trivy.available) active.push("Trivy");
        if (extTools.bandit.available) active.push("Bandit");
        if (extTools.gitleaks.available) active.push("Gitleaks");
        return active.length > 0
          ? `Integrated & Auto-Executed: ${active.join(", ")}`
          : "Optional — Built-in Structural SAST, 65+ CVE SCA & Entropy Scanner Active";
      })(),
      purpose: "Integrated external CLI security scanners executed automatically in isolated temp dirs when installed",
    },
  ];

  const capabilityMatrix: CapabilityMatrixEntry[] = [
    {
      id: "cap-web-dynamic",
      domain: "web_vapt",
      capability: "Autonomous Dynamic Web VAPT (Local Docker-Isolated Strix Multi-Agent)",
      status: autonomousWebVaptReady ? "implemented_verified" : "requires_external_infra",
      engine: "Original Python Strix Core + GAP-1/GAP-2 + Local Auto-Auth Bridge",
      notes: autonomousWebVaptReady
        ? "Local Python Strix Gateway, Docker daemon, sandbox image, and AI provider are verified ready for authorized targets."
        : "Strictly gated on local Python 3.12 Strix Gateway, connected Docker daemon, sandbox image, and configured AI provider. Never substitutes simulation or static review.",
      externalRequirement: autonomousWebVaptReady
        ? undefined
        : "Local Python 3.12+ Strix Gateway (./ai-vapt.sh start) + Docker Daemon + ghcr.io/usestrix/strix-sandbox:1.3.0 + AI Provider",
    },
    {
      id: "cap-web-lightweight",
      domain: "web_vapt",
      capability: "Lightweight Active Web Scanner (Local Python In-Process Probes, No Docker)",
      status: lightweightWebVaptReady ? "implemented_verified" : "requires_external_infra",
      engine: "Original Python Strix In-Process Active Probe Runner (mode=lightweight)",
      notes: lightweightWebVaptReady
        ? "Python Strix Gateway is online and ready for benign, non-destructive authorized HTTP checks without requiring Docker."
        : "Requires the local Python Strix Gateway running on port 8000 (./ai-vapt.sh start).",
      externalRequirement: lightweightWebVaptReady ? undefined : "Local Python 3.12+ Strix Gateway (port 8000)",
    },
    {
      id: "cap-web-static",
      domain: "web_vapt",
      capability: "Static Web Configuration, Client Bundle & Passive Posture Review",
      status: "implemented_verified",
      engine: "Built-in Static Web & API Configuration Analyzer + Fail-Closed Scope Guard",
      notes: "Analyzes uploaded web configs, routes, headers, and OpenAPI/GraphQL specs with SHA-256 evidence digests. Explicitly tagged as static_review_only.",
    },
    {
      id: "cap-api",
      domain: "api_security",
      capability: "REST OpenAPI 3.x / Swagger 2.0 & GraphQL SDL Security Analysis",
      status: "implemented_verified",
      engine: "Built-in OpenAPI & GraphQL Posture Engine (GAP-1 Validated Scoring)",
      notes: "Audits missing security schemes, cleartext HTTP servers, sensitive query parameters, missing rate limits, and GraphQL authorization/PII exposure.",
    },
    {
      id: "cap-bb",
      domain: "bug_bounty",
      capability: "8-Stage Authorized Bug Bounty Lifecycle, Tool Report Import & Responsible Disclosure",
      status: "implemented_verified",
      engine: "Fail-Closed Scope Gatekeeper + 8-Stage Lifecycle + 12-Format Tool Importers + Human-Approved Disclosure Queue",
      notes: "Enforces documented authorization, explicit asset approval (imported assets stay unapproved), application mapping, GAP-1 prioritization, SHA-256 evidence validation, mandatory human disclosure approval (403 gate), and triage/retest tracking.",
    },
    {
      id: "cap-sast",
      domain: "source_code",
      capability: "Multi-Language Structural SAST, Secret Detection, SCA & CycloneDX 1.5 SBOM",
      status: "implemented_verified",
      engine: "Built-in Structural Taint SAST + Shannon-Entropy Secrets + 65+ CVE SemVer SCA (13 Lockfiles) + Integrated CLI Scanners",
      notes: "Inspects uploaded ZIP archives and source files across Python, JS/TS, Java, Go, PHP, Ruby, Rust, C/C++, and C#. Automatically invokes Semgrep/Trivy/Bandit/Gitleaks when installed and supports optional opt-in OSV.dev batch enrichment.",
    },
    {
      id: "cap-desktop-static",
      domain: "desktop_software",
      capability: "Desktop Software Static Inspection (Windows PE, Linux ELF, macOS Mach-O)",
      status: "implemented_verified",
      engine: "Pure Static Binary Header & Source Hardening Analyzer",
      notes: "Parses PE/ELF/Mach-O headers for ASLR/PIE, NX/DEP, RELRO, stack canaries, code signing, and unsafe C API symbols without executing untrusted binaries.",
    },
    {
      id: "cap-desktop-runtime",
      domain: "desktop_software",
      capability: "OS-Native Desktop Runtime Sandboxing (Windows / macOS VM)",
      status: "requires_external_infra",
      engine: "External Isolated OS Worker Interface",
      notes: "Dynamic execution of Windows .exe or macOS .app binaries is intentionally disabled on Linux hosts to prevent host compromise.",
      externalRequirement: "Dedicated isolated Windows or macOS sandbox worker",
    },
    {
      id: "cap-mobile-static",
      domain: "mobile_app",
      capability: "Android (APK/Manifest) & iOS (IPA/Info.plist/Entitlements) Static Analysis",
      status: "implemented_verified",
      engine: "Built-in Mobile Manifest, ATS & Storage Analyzer",
      notes: "Inspects debuggable flags, cleartext traffic, backups, exported components, dangerous permissions, iOS ATS, entitlements, and storage patterns.",
    },
    {
      id: "cap-mobile-runtime",
      domain: "mobile_app",
      capability: "Mobile Runtime Instrumentation (Android Emulator / iOS Simulator)",
      status: "requires_external_infra",
      engine: "External Mobile Lab Integration",
      notes: "Dynamic SSL pinning and runtime behavioral testing require an Android Emulator, macOS Xcode Simulator, or authorized hardware device.",
      externalRequirement: "Android Emulator / macOS Host with Xcode Simulator",
    },
    {
      id: "cap-binary",
      domain: "binary_firmware",
      capability: "Binary & Firmware Static Hardening, Entropy & Integrity Verification",
      status: "implemented_verified",
      engine: "ELF/PE/Mach-O/SquashFS/U-Boot Static Parser + Shannon Entropy + SHA-256/SHA-512",
      notes: "Computes cryptographic hashes, Shannon entropy, compiler mitigations, and dangerous C API symbols strictly statically.",
    },
    {
      id: "cap-container",
      domain: "container_supply_chain",
      capability: "Dockerfile, Docker Compose & Software Supply-Chain SBOM Security",
      status: "implemented_verified",
      engine: "Built-in Container Hardening & Supply-Chain Engine",
      notes: "Detects root execution, unpinned base images, baked secrets, privileged containers, host socket mounts, and vulnerable dependency manifests.",
    },
    {
      id: "cap-cloud",
      domain: "cloud_iac",
      capability: "Read-Only Cloud & IaC Auditing (Terraform, Kubernetes, AWS IAM)",
      status: "implemented_verified",
      engine: "Built-in Read-Only IaC Policy Engine",
      notes: "Audits 0.0.0.0/0 ingress, public buckets, unencrypted storage, wildcard IAM policies, privileged pods, hostNetwork, and cluster-admin bindings.",
    },
    {
      id: "cap-devsecops",
      domain: "devsecops",
      capability: "CI/CD Workflow Auditing, Remediation Lifecycle & Historical Run Diff",
      status: "implemented_verified",
      engine: "GitHub Actions Security Linter + Fingerprint Regression Diff Engine",
      notes: "Detects write-all permissions, unpinned actions, pull_request_target misuse, script injection, and compares findings across runs.",
    },
    {
      id: "cap-ai-security-static",
      domain: "ai_security",
      capability: "AI & ML Security Assessment (LLM, RAG, Agents, MCP, Zero-Exec Pickle/Keras/ONNX/GGUF & Behavioral Lab Probes)",
      status: "implemented_verified",
      engine: "AI Security Static & Behavioral Evaluator + OWASP LLM/Agentic/ATLAS/NIST AI RMF Mapper + garak/PyRIT/Promptfoo/ModelScan Importers",
      notes: "Zero-execution serialized model inspection, prompt/RAG/MCP/inference static auditing, isolated Target vs Evaluator behavioral lab probes, and GAP-1-v2-ai-security prioritization.",
    },
    {
      id: "cap-ai-security-gpu",
      domain: "ai_security",
      capability: "White-Box Gradient Adversarial Testing & Large Local Model Inference",
      status: "requires_external_infra",
      engine: "External GPU / Isolated ML Lab Worker",
      notes: "Gradient-based adversarial example generation and local multi-billion-parameter model hosting require dedicated GPU acceleration outside this CPU-only container.",
      externalRequirement: "Isolated GPU workstation or ML testing host",
    },
  ];

  return {
    host: {
      platform: `${os.platform()} (${os.release()})`,
      arch: os.arch(),
      cpus: os.cpus().length,
      totalMemoryGb: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
      freeMemoryGb: Number((os.freemem() / 1024 ** 3).toFixed(1)),
      nodeVersion: process.version,
    },
    subsystems,
    tools,
    capabilityMatrix,
  };
}
