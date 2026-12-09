import path from "node:path";
import type { ArtifactInputFile, SbomComponent, UnifiedFinding } from "../types.ts";
import { buildUnifiedFinding } from "./evidenceAndGap.ts";
import { analyzeSourceCodeArtifacts, safelyExpandArtifacts } from "./sourceAnalyzer.ts";

/**
 * Container & Software Supply-Chain Security Engine:
 * Inspects Dockerfiles, docker-compose manifests, and dependency lockfiles/manifests.
 */
export function analyzeContainerArtifacts(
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
  let bytesAnalyzed = 0;

  for (const file of files) {
    bytesAnalyzed += file.content.length;
    const base = path.posix.basename(file.name).toLowerCase();
    const text = file.content.toString("utf8");
    const lines = text.split(/\r?\n/);

    // Dockerfile analysis
    if (base === "dockerfile" || base.startsWith("dockerfile.") || base.endsWith(".dockerfile")) {
      let hasUserInstruction = false;
      let runsAsRoot = false;
      let hasHealthcheck = false;

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line || line.startsWith("#")) continue;

        if (/^FROM\s+/i.test(line)) {
          // Track final stage USER accurately for multi-stage Dockerfiles
          hasUserInstruction = false;
          runsAsRoot = false;
        }

        if (/^FROM\s+[^\s]+:latest\b/i.test(line) || (/^FROM\s+[a-z0-9._/-]+$/i.test(line) && !line.includes("@sha256:") && !line.includes(":"))) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "container_supply_chain",
              title: "Unpinned Container Base Image (:latest or Floating Tag)",
              description:
                "Using floating or :latest tags breaks build reproducibility and risks pulling compromised or breaking upstream layers.",
              severity: "medium",
              cvssScore: 5.8,
              confidence: 95,
              verificationStatus: "confirmed",
              origin: "config_auditor",
              cweId: "CWE-829",
              owaspCategory: "Supply-Chain Integrity",
              affectedComponent: file.name,
              remediation: "Pin base images to an explicit version tag and immutable SHA-256 digest (e.g., FROM python:3.12-slim@sha256:...).",
              location: `${file.name}:${i + 1}`,
              lineNumber: i + 1,
              excerpt: line,
            })
          );
        }

        if (/^USER\s+/i.test(line)) {
          hasUserInstruction = true;
          runsAsRoot = /^USER\s+(?:root|0)(?::|\s|$)/i.test(line);
        }

        if (/^HEALTHCHECK\s+/i.test(line)) {
          hasHealthcheck = true;
        }

        if (/chmod\s+(?:-R\s+)?(?:777|a\+rwx|4755|u\+s|\+s)\b/i.test(line)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "container_supply_chain",
              title: "Overly Permissive File Mode or SUID Bit Set in Container Image",
              description: "Granting world-writable (777) permissions or setting SUID bits inside container layers creates privilege escalation vectors.",
              severity: "medium",
              cvssScore: 6.4,
              confidence: 92,
              verificationStatus: "confirmed",
              origin: "config_auditor",
              cweId: "CWE-732",
              owaspCategory: "Container Hardening",
              affectedComponent: file.name,
              remediation: "Apply least-privilege file modes (e.g., 0750/0640) owned by the dedicated runtime user and avoid SUID binaries.",
              location: `${file.name}:${i + 1}`,
              lineNumber: i + 1,
              excerpt: line,
            })
          );
        }

        if (/^EXPOSE\s+.*\b(?:22|23|3389)\b/i.test(line)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "container_supply_chain",
              title: "Remote Management Port (SSH/Telnet/RDP) Exposed in Container Image",
              description: "Exposing SSH, Telnet, or RDP inside an application container widens attack surface and violates immutable container best practices.",
              severity: "medium",
              cvssScore: 6.1,
              confidence: 90,
              verificationStatus: "confirmed",
              origin: "config_auditor",
              cweId: "CWE-284",
              owaspCategory: "Container Hardening",
              affectedComponent: file.name,
              remediation: "Remove SSH/Telnet daemons from container images and use orchestrator exec/logging tooling for diagnostics.",
              location: `${file.name}:${i + 1}`,
              lineNumber: i + 1,
              excerpt: line,
            })
          );
        }

        if (/^ADD\s+https?:\/\//i.test(line)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "container_supply_chain",
              title: "Remote URL Fetched via Dockerfile ADD Instruction",
              description: "ADD fetches remote URLs without checksum verification and implicitly extracts archives.",
              severity: "medium",
              cvssScore: 6.2,
              confidence: 92,
              verificationStatus: "confirmed",
              origin: "config_auditor",
              cweId: "CWE-494",
              owaspCategory: "Supply-Chain Integrity",
              affectedComponent: file.name,
              remediation: "Use curl/wget inside RUN with explicit SHA-256 verification and COPY for local build context files.",
              location: `${file.name}:${i + 1}`,
              lineNumber: i + 1,
              excerpt: line,
            })
          );
        }

        if (/^(?:ENV|ARG)\s+.*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)\s*[=\s]+\S+/i.test(line)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "container_supply_chain",
              title: "Sensitive Secret Baked into Container Image Layer (ENV/ARG)",
              description:
                "Secrets placed in Dockerfile ENV or ARG instructions persist in image history and metadata layers.",
              severity: "high",
              cvssScore: 8.1,
              confidence: 93,
              verificationStatus: "confirmed",
              origin: "secret_scanner",
              cweId: "CWE-798",
              owaspCategory: "Container Security",
              affectedComponent: file.name,
              remediation: "Pass build-time secrets via BuildKit --mount=type=secret and runtime secrets via orchestrator secret stores.",
              location: `${file.name}:${i + 1}`,
              lineNumber: i + 1,
              excerpt: line.replace(/([=\s]+)([^\s"']+)$/, "$1[MASKED]"),
            })
          );
        }

        if (/(?:curl|wget)[^|\n]+\|\s*(?:sh|bash)\b/i.test(line)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "container_supply_chain",
              title: "Unverified Remote Script Piped Directly to Shell in Dockerfile",
              description: "Piping downloaded scripts directly to sh/bash without signature or checksum verification creates supply-chain exposure.",
              severity: "high",
              cvssScore: 7.5,
              confidence: 90,
              verificationStatus: "confirmed",
              origin: "config_auditor",
              cweId: "CWE-494",
              owaspCategory: "Supply-Chain Integrity",
              affectedComponent: file.name,
              remediation: "Download installer scripts, verify their SHA-256 hash or GPG signature, and inspect before execution.",
              location: `${file.name}:${i + 1}`,
              lineNumber: i + 1,
              excerpt: line,
            })
          );
        }
      }

      if (!hasUserInstruction || runsAsRoot) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "container_supply_chain",
            title: "Container Configured to Execute as Root User",
            description:
              "No non-root USER instruction was set at the end of the Dockerfile, increasing container breakout impact.",
            severity: "high",
            cvssScore: 7.3,
            confidence: 95,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-250",
            owaspCategory: "Container Hardening",
            affectedComponent: file.name,
            remediation: "Create a dedicated unprivileged user and end the Dockerfile with USER <non-root-uid>.",
            location: file.name,
            excerpt: hasUserInstruction ? "Final USER is root/0" : "Missing USER instruction in Dockerfile",
          })
        );
      }

      if (!hasHealthcheck) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "container_supply_chain",
            title: "Missing Container HEALTHCHECK Definition",
            description: "Without a HEALTHCHECK instruction, orchestrators cannot reliably detect wedged container instances.",
            severity: "low",
            cvssScore: 3.1,
            confidence: 90,
            verificationStatus: "informational",
            origin: "config_auditor",
            cweId: "CWE-693",
            owaspCategory: "Container Reliability",
            affectedComponent: file.name,
            remediation: "Add a lightweight HEALTHCHECK CMD verifying application readiness.",
            location: file.name,
            excerpt: "No HEALTHCHECK directive found",
          })
        );
      }
    }

    // docker-compose analysis
    if (base.includes("compose") && (base.endsWith(".yml") || base.endsWith(".yaml"))) {
      if (/privileged\s*:\s*true/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "container_supply_chain",
            title: "Privileged Container Enabled in Docker Compose",
            description: "Running containers with privileged: true grants nearly full host kernel capabilities.",
            severity: "critical",
            cvssScore: 9.0,
            confidence: 96,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-250",
            owaspCategory: "Container Hardening",
            affectedComponent: file.name,
            remediation: "Remove privileged: true, drop ALL capabilities (cap_drop: [ALL]), and grant only specific minimal capabilities if required.",
            location: file.name,
            excerpt: "privileged: true",
          })
        );
      }
      if (/\/var\/run\/docker\.sock/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "container_supply_chain",
            title: "Host Docker Socket Mounted Inside Container",
            description: "Mounting /var/run/docker.sock gives any process in the container root-equivalent control over the host Docker daemon.",
            severity: "critical",
            cvssScore: 9.3,
            confidence: 96,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-269",
            owaspCategory: "Container Isolation",
            affectedComponent: file.name,
            remediation: "Remove the Docker socket mount or isolate daemon access behind a strictly scoped, read-only socket proxy.",
            location: file.name,
            excerpt: "/var/run/docker.sock mounted in container volumes",
          })
        );
      }
      if (/network_mode\s*:\s*["']?host|pid\s*:\s*["']?host/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "container_supply_chain",
            title: "Host Network or PID Namespace Shared with Container",
            description: "Sharing host network or PID namespaces weakens isolation between container workloads and host services.",
            severity: "high",
            cvssScore: 7.4,
            confidence: 92,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-284",
            owaspCategory: "Container Isolation",
            affectedComponent: file.name,
            remediation: "Use isolated user-defined bridge networks and publish only required container ports explicitly.",
            location: file.name,
            excerpt: "network_mode: host or pid: host detected",
          })
        );
      }
      if (/["']?(?:0\.0\.0\.0:)?(?:5432|3306|6379|27017):(?:5432|3306|6379|27017)["']?/.test(text) && !/127\.0\.0\.1:(?:5432|3306|6379|27017)/.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "container_supply_chain",
            title: "Database Port Published on All Interfaces in Docker Compose",
            description: "Publishing PostgreSQL/MySQL/Redis/MongoDB without a 127.0.0.1 bind prefix exposes the database on all host network interfaces.",
            severity: "high",
            cvssScore: 7.5,
            confidence: 88,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-284",
            owaspCategory: "Container Network Security",
            affectedComponent: file.name,
            remediation: "Bind database ports strictly to loopback (127.0.0.1:5432:5432) or keep databases on an internal Compose network without publishing ports.",
            location: file.name,
            excerpt: "Database port published without 127.0.0.1 bind address",
          })
        );
      }
    }
  }

  // Also extract SBOM & vulnerable packages from any included manifests
  const sca = analyzeSourceCodeArtifacts(runId, files);
  for (const c of sca.sbomComponents) sbomComponents.push(c);
  for (const f of sca.findings) {
    if (f.origin === "sca_engine") {
      findings.push({ ...f, domain: "container_supply_chain" });
    }
  }

  return {
    findings,
    sbomComponents,
    filesAnalyzed: files.length,
    bytesAnalyzed,
    warnings,
  };
}

/**
 * Cloud & Infrastructure-as-Code (IaC) Read-Only Security Auditor:
 * Terraform (.tf), Kubernetes manifests (.yml/.yaml), AWS IAM JSON policies, CloudFormation.
 */
export function analyzeCloudIacArtifacts(
  runId: string,
  rawFiles: ArtifactInputFile[]
): {
  findings: UnifiedFinding[];
  filesAnalyzed: number;
  bytesAnalyzed: number;
  warnings: string[];
} {
  const { files, warnings } = safelyExpandArtifacts(rawFiles);
  const findings: UnifiedFinding[] = [];
  let bytesAnalyzed = 0;

  for (const file of files) {
    bytesAnalyzed += file.content.length;
    const text = file.content.toString("utf8");
    const ext = path.extname(file.name).toLowerCase();

    // 1. Terraform (.tf) checks
    if (ext === ".tf" || ext === ".hcl" || /resource\s+"(?:aws|azurerm|google)_/.test(text)) {
      if (/cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0\/0"/i.test(text) && /(?:from_port\s*=\s*(?:22|3389|5432|3306|6379|27017|0)|to_port\s*=\s*(?:22|3389|5432|3306|6379|27017|65535))/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Unrestricted Internet Ingress (0.0.0.0/0) on Sensitive Management/DB Port",
            description: "Security group rule exposes SSH, RDP, database, or all ports directly to the public internet (0.0.0.0/0).",
            severity: "critical",
            cvssScore: 9.1,
            confidence: 94,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-284",
            owaspCategory: "Cloud Network Security",
            affectedComponent: file.name,
            remediation: "Restrict ingress CIDR blocks to VPN/bastion ranges or private VPC subnets rather than 0.0.0.0/0.",
            location: file.name,
            excerpt: "cidr_blocks = [\"0.0.0.0/0\"] on sensitive port",
          })
        );
      }

      if (/acl\s*=\s*"public-read(?:-write)?"|block_public_acls\s*=\s*false|publicly_accessible\s*=\s*true|public_network_access_enabled\s*=\s*true|member\s*=\s*"allUsers"/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Publicly Accessible Cloud Storage Bucket or Database Resource",
            description: "IaC configuration explicitly permits public read/write access (AWS S3/RDS, Azure public network access, or GCP allUsers).",
            severity: "critical",
            cvssScore: 9.0,
            confidence: 95,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-732",
            owaspCategory: "Cloud Data Exposure",
            affectedComponent: file.name,
            remediation: "Enable public access blocks, set private ACLs, remove allUsers bindings, and keep databases inside private VPC subnets.",
            location: file.name,
            excerpt: "Public ACL / publicly_accessible / allUsers detected",
          })
        );
      }

      if (/(?:encrypted|storage_encrypted)\s*=\s*false/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Cloud Storage / Volume Encryption at Rest Disabled",
            description: "Storage resource explicitly disables encryption at rest.",
            severity: "high",
            cvssScore: 7.2,
            confidence: 94,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-311",
            owaspCategory: "Cloud Cryptographic Controls",
            affectedComponent: file.name,
            remediation: "Enable encryption at rest using KMS-managed keys (encrypted = true / storage_encrypted = true).",
            location: file.name,
            excerpt: "encrypted = false / storage_encrypted = false",
          })
        );
      }
    }

    // 2. AWS IAM Policy / JSON checks
    if (ext === ".json" || /"Effect"\s*:\s*"Allow"/.test(text)) {
      if (/"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(text) && /"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Overly Permissive IAM Policy (Action: * on Resource: *)",
            description: "IAM policy grants unrestricted administrative permissions across all cloud resources, violating least privilege.",
            severity: "critical",
            cvssScore: 9.4,
            confidence: 97,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-269",
            owaspCategory: "Cloud IAM & Least Privilege",
            affectedComponent: file.name,
            remediation: "Scope IAM statements to the exact required API actions and specific resource ARNs with condition keys.",
            location: file.name,
            excerpt: "\"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"*\"",
          })
        );
      }
    }

    // 3. Kubernetes YAML manifests
    if (/apiVersion\s*:/.test(text) && /kind\s*:\s*(?:Deployment|Pod|DaemonSet|StatefulSet|Job|ClusterRole|ClusterRoleBinding|Role)/i.test(text)) {
      if (/privileged\s*:\s*true/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Kubernetes Pod Security Context Allows Privileged Execution",
            description: "Container runs with securityContext.privileged: true, enabling host takeover from a compromised pod.",
            severity: "critical",
            cvssScore: 9.1,
            confidence: 96,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-250",
            owaspCategory: "Kubernetes Hardening",
            affectedComponent: file.name,
            remediation: "Set privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true, and readOnlyRootFilesystem: true.",
            location: file.name,
            excerpt: "securityContext.privileged: true",
          })
        );
      }
      if (/runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Kubernetes Workload Configured to Run as Root (UID 0)",
            description: "Pod or container explicitly runs as root (UID 0) or disables runAsNonRoot.",
            severity: "high",
            cvssScore: 7.5,
            confidence: 94,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-250",
            owaspCategory: "Kubernetes Hardening",
            affectedComponent: file.name,
            remediation: "Set runAsNonRoot: true and assign an unprivileged UID (e.g., runAsUser: 10001).",
            location: file.name,
            excerpt: "runAsUser: 0 / runAsNonRoot: false",
          })
        );
      }
      if (/hostNetwork\s*:\s*true|hostPID\s*:\s*true|hostPath\s*:/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Kubernetes Host Namespace or HostPath Mount Exposure",
            description: "Pod enables hostNetwork, hostPID, or mounts hostPath volumes directly from the worker node.",
            severity: "high",
            cvssScore: 7.8,
            confidence: 92,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-284",
            owaspCategory: "Kubernetes Isolation",
            affectedComponent: file.name,
            remediation: "Disable hostNetwork/hostPID and replace hostPath volumes with scoped PersistentVolumeClaims.",
            location: file.name,
            excerpt: "hostNetwork / hostPID / hostPath configured",
          })
        );
      }
      if (/cluster-admin/i.test(text) || (/verbs\s*:\s*\[[^\]]*["']\*["']/.test(text) && /resources\s*:\s*\[[^\]]*["']\*["']/.test(text))) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Kubernetes RBAC Grants Wildcard or cluster-admin Privileges",
            description: "RBAC manifest assigns unrestricted cluster-admin or wildcard (* verbs / * resources) permissions.",
            severity: "high",
            cvssScore: 8.4,
            confidence: 92,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-269",
            owaspCategory: "Kubernetes RBAC",
            affectedComponent: file.name,
            remediation: "Create a least-privilege Role or ClusterRole scoped to the exact namespaces, resources, and verbs required.",
            location: file.name,
            excerpt: "cluster-admin or wildcard RBAC permissions detected",
          })
        );
      }
      if (/kind\s*:\s*(?:Deployment|Pod|DaemonSet|StatefulSet)/i.test(text) && !/readOnlyRootFilesystem\s*:\s*true/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "cloud_iac",
            title: "Kubernetes Container Missing Read-Only Root Filesystem Hardening",
            description: "Container securityContext does not set readOnlyRootFilesystem: true, allowing runtime binary/script tampering after compromise.",
            severity: "medium",
            cvssScore: 5.5,
            confidence: 84,
            verificationStatus: "potential",
            origin: "config_auditor",
            cweId: "CWE-732",
            owaspCategory: "Kubernetes Hardening",
            affectedComponent: file.name,
            remediation: "Set securityContext.readOnlyRootFilesystem: true and allowPrivilegeEscalation: false, using emptyDir mounts for temporary scratch paths.",
            location: file.name,
            excerpt: "readOnlyRootFilesystem: true not configured",
          })
        );
      }
    }
  }

  return {
    findings,
    filesAnalyzed: files.length,
    bytesAnalyzed,
    warnings,
  };
}
