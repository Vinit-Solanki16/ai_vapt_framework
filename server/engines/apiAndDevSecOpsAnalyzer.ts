import yaml from "js-yaml";
import type { ArtifactInputFile, AssessmentRun, UnifiedFinding } from "../types.ts";
import { buildUnifiedFinding } from "./evidenceAndGap.ts";
import { safelyExpandArtifacts } from "./sourceAnalyzer.ts";

/**
 * Dedicated API Security Static Posture Analyzer for OpenAPI 3.x / Swagger 2.0
 * specifications and GraphQL Schema Definition Language (SDL) files.
 */
export function analyzeApiSpecifications(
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
    const lowerName = file.name.toLowerCase();

    // 1. GraphQL SDL check
    if (lowerName.endsWith(".graphql") || lowerName.endsWith(".gql") || /\btype\s+(?:Query|Mutation)\s*\{/.test(text)) {
      const hasAuthDirective = /@(?:auth|requiresAuth|authenticated|hasRole|authorize)\b/i.test(text);
      if (/\btype\s+Mutation\s*\{/.test(text) && !hasAuthDirective) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "api_security",
            title: "GraphQL Mutation Schema Lacks Declarative Authorization Directives",
            description:
              "GraphQL mutations modify server state, yet no declarative authorization directive (@auth / @hasRole) was observed in the schema.",
            severity: "high",
            cvssScore: 7.5,
            confidence: 78,
            verificationStatus: "potential",
            origin: "config_auditor",
            cweId: "CWE-862",
            owaspCategory: "API5:2023 Broken Function Level Authorization",
            affectedComponent: file.name,
            remediation: "Enforce explicit authorization directives or resolver-level policy checks on every Mutation and sensitive Query field.",
            location: file.name,
            excerpt: "type Mutation { ... } without declarative auth directive",
          })
        );
      }

      if (/(?:password|passwordHash|secretKey|ssn|creditCard|apiKey)\s*:\s*String/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "api_security",
            title: "Sensitive Fields Exposed in GraphQL Object Type Definition",
            description: "GraphQL schema defines sensitive credential or PII fields directly on queryable types.",
            severity: "high",
            cvssScore: 7.8,
            confidence: 88,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-200",
            owaspCategory: "API3:2023 Broken Object Property Level Authorization",
            affectedComponent: file.name,
            remediation: "Remove sensitive credential fields (passwordHash, secretKey, apiKey) from GraphQL output types.",
            location: file.name,
            excerpt: "Sensitive field name declared on GraphQL schema type",
          })
        );
      }
      continue;
    }

    // 2. OpenAPI / Swagger JSON or YAML
    let spec: Record<string, unknown> | null = null;
    try {
      const parsed = lowerName.endsWith(".json") ? JSON.parse(text) : yaml.load(text);
      if (parsed && typeof parsed === "object") {
        spec = parsed as Record<string, unknown>;
      }
    } catch {
      // Not valid JSON/YAML
    }

    if (spec && (spec.openapi || spec.swagger)) {
      // Cleartext HTTP servers (OpenAPI 3.x servers & Swagger 2.0 schemes)
      const servers = Array.isArray(spec.servers) ? (spec.servers as Array<{ url?: string }>) : [];
      for (const srv of servers) {
        if (srv.url && /^http:\/\/(?!localhost|127\.0\.0\.1)/i.test(srv.url)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "api_security",
              title: "API Specification Defines Unencrypted HTTP Server Endpoint",
              description: `OpenAPI server URL "${srv.url}" uses cleartext HTTP instead of HTTPS.`,
              severity: "high",
              cvssScore: 7.4,
              confidence: 96,
              verificationStatus: "confirmed",
              origin: "config_auditor",
              cweId: "CWE-319",
              owaspCategory: "API8:2023 Security Misconfiguration",
              affectedComponent: srv.url,
              remediation: "Enforce HTTPS with TLS 1.2+ across all production API server endpoints and configure HSTS.",
              location: file.name,
              excerpt: `servers[].url = ${srv.url}`,
            })
          );
        }
      }
      if (Array.isArray(spec.schemes) && (spec.schemes as unknown[]).includes("http")) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "api_security",
            title: "Swagger 2.0 Specification Permits Cleartext HTTP Scheme",
            description: "The Swagger 2.0 'schemes' array includes 'http', permitting unencrypted API traffic.",
            severity: "high",
            cvssScore: 7.4,
            confidence: 96,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-319",
            owaspCategory: "API8:2023 Security Misconfiguration",
            affectedComponent: file.name,
            remediation: "Restrict schemes to ['https'] and redirect or reject cleartext HTTP at the gateway.",
            location: file.name,
            excerpt: "schemes: [..., 'http']",
          })
        );
      }

      // Global security scheme presence
      const globalSecurity = Array.isArray(spec.security) ? spec.security : [];
      const paths = (spec.paths && typeof spec.paths === "object" ? spec.paths : {}) as Record<
        string,
        Record<string, Record<string, unknown>>
      >;

      let unprotectedStateOps = 0;
      const sampleOps: string[] = [];
      const bolaCandidates: string[] = [];
      const massAssignRoutes: string[] = [];

      for (const [routePath, methods] of Object.entries(paths)) {
        if (!methods || typeof methods !== "object") continue;
        const hasObjectIdParam = /\{(?:[a-zA-Z0-9_]*id|uuid|account|user|order|invoice|profile)\}/i.test(routePath);

        for (const [method, op] of Object.entries(methods)) {
          const m = method.toLowerCase();
          if (!["get", "post", "put", "patch", "delete"].includes(m) || !op || typeof op !== "object") continue;

          const opSecurity = Array.isArray(op.security) ? op.security : globalSecurity;
          const explicitlyOpen = Array.isArray(op.security) && op.security.length === 0;
          if ((["post", "put", "patch", "delete"].includes(m) || /admin|users|account|billing|token/i.test(routePath)) && (opSecurity.length === 0 || explicitlyOpen)) {
            unprotectedStateOps += 1;
            if (sampleOps.length < 4) sampleOps.push(`${m.toUpperCase()} ${routePath}`);
          }

          // BOLA / IDOR object-ID routes lacking auth or fine-grained scopes
          if (hasObjectIdParam && (opSecurity.length === 0 || explicitlyOpen)) {
            if (bolaCandidates.length < 5) bolaCandidates.push(`${m.toUpperCase()} ${routePath}`);
          }

          // Mass-assignment / permissive requestBody schema check
          if (["post", "put", "patch"].includes(m) && op.requestBody && typeof op.requestBody === "object") {
            const bodyJson = JSON.stringify(op.requestBody);
            if (/"additionalProperties"\s*:\s*true/i.test(bodyJson) || (/"type"\s*:\s*"object"/i.test(bodyJson) && !/"additionalProperties"\s*:\s*false/i.test(bodyJson) && /user|account|profile|role|admin/i.test(routePath))) {
              if (massAssignRoutes.length < 4) massAssignRoutes.push(`${m.toUpperCase()} ${routePath}`);
            }
          }

          // Sensitive query params
          const params = Array.isArray(op.parameters) ? (op.parameters as Array<{ in?: string; name?: string }>) : [];
          for (const p of params) {
            if (p.in === "query" && p.name && /(?:password|token|secret|api_key|apikey|ssn)/i.test(p.name)) {
              findings.push(
                buildUnifiedFinding({
                  runId,
                  domain: "api_security",
                  title: `Sensitive Parameter Passed in URL Query String (${m.toUpperCase()} ${routePath})`,
                  description: `Query parameter "${p.name}" transmits sensitive data in URLs, which are routinely captured in proxy, CDN, and browser logs.`,
                  severity: "high",
                  cvssScore: 7.5,
                  confidence: 95,
                  verificationStatus: "confirmed",
                  origin: "config_auditor",
                  cweId: "CWE-598",
                  owaspCategory: "API2:2023 Broken Authentication",
                  affectedComponent: `${m.toUpperCase()} ${routePath}`,
                  remediation: "Transmit credentials and tokens exclusively in Authorization headers or encrypted POST request bodies.",
                  location: `${file.name} (${m.toUpperCase()} ${routePath})`,
                  excerpt: `parameter in=query name=${p.name}`,
                })
              );
            }
          }
        }
      }

      if (unprotectedStateOps > 0) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "api_security",
            title: `API Operations Missing Declared Authentication Requirements (${unprotectedStateOps})`,
            description: `State-changing or sensitive OpenAPI endpoints (${sampleOps.join(", ")}) declare no global or operation-level security scheme.`,
            severity: "high",
            cvssScore: 8.2,
            confidence: 90,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-306",
            owaspCategory: "API2:2023 Broken Authentication",
            affectedComponent: sampleOps[0] || file.name,
            remediation: "Define components.securitySchemes (OAuth2/OIDC or JWT Bearer) and enforce security requirements on all sensitive routes.",
            location: file.name,
            excerpt: `Unauthenticated operations: ${sampleOps.join(", ")}`,
          })
        );
      }

      if (bolaCandidates.length > 0) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "api_security",
            title: `High-Risk BOLA / IDOR Candidate Object-ID Routes (${bolaCandidates.length})`,
            description: `Object-identifier endpoints (${bolaCandidates.join(", ")}) lack declared authentication/authorization requirements in the API contract, warranting strict object-level ownership validation.`,
            severity: "high",
            cvssScore: 8.1,
            confidence: 86,
            verificationStatus: "potential",
            origin: "config_auditor",
            cweId: "CWE-639",
            owaspCategory: "API1:2023 Broken Object Level Authorization",
            affectedComponent: bolaCandidates[0],
            remediation: "Require authentication on all object-ID routes and enforce server-side subject ownership checks on every object lookup.",
            location: file.name,
            excerpt: `BOLA candidate routes: ${bolaCandidates.join(", ")}`,
          })
        );
      }

      if (massAssignRoutes.length > 0) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "api_security",
            title: `Permissive Request Body Schema / Mass Assignment Risk (${massAssignRoutes.length})`,
            description: `Mutable account/resource endpoints (${massAssignRoutes.join(", ")}) allow additional undeclared properties in OpenAPI request bodies.`,
            severity: "medium",
            cvssScore: 6.5,
            confidence: 80,
            verificationStatus: "potential",
            origin: "config_auditor",
            cweId: "CWE-915",
            owaspCategory: "API3:2023 Broken Object Property Level Authorization",
            affectedComponent: massAssignRoutes[0],
            remediation: "Set additionalProperties: false on request schemas and whitelist allowed writable fields explicitly in server DTOs.",
            location: file.name,
            excerpt: `Permissive schemas on: ${massAssignRoutes.join(", ")}`,
          })
        );
      }

      // Check for rate limiting headers / annotations
      if (!/x-ratelimit|ratelimit|429/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "api_security",
            title: "No Rate-Limiting Contract Documented in API Specification",
            description: "The API specification does not document 429 Too Many Requests responses or rate-limit headers.",
            severity: "medium",
            cvssScore: 5.3,
            confidence: 80,
            verificationStatus: "potential",
            origin: "config_auditor",
            cweId: "CWE-770",
            owaspCategory: "API4:2023 Unrestricted Resource Consumption",
            affectedComponent: file.name,
            remediation: "Enforce per-identity rate limits and document 429 responses and Retry-After / RateLimit headers in the OpenAPI contract.",
            location: file.name,
            excerpt: "No 429 or RateLimit specification entries found",
          })
        );
      }
    }
  }

  return { findings, filesAnalyzed: files.length, bytesAnalyzed, warnings };
}

/**
 * DevSecOps & CI/CD Pipeline Security Analyzer:
 * Inspects GitHub Actions (.github/workflows/*.yml), GitLab CI (.gitlab-ci.yml), and PR diffs.
 */
export function analyzeDevSecOpsArtifacts(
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
    const lines = text.split(/\r?\n/);

    // GitHub Actions workflow checks
    if (/jobs\s*:/i.test(text) && /(?:runs-on|uses\s*:|on\s*:)/i.test(text)) {
      if (/permissions\s*:\s*write-all/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "devsecops",
            title: "CI/CD Workflow Grants Excessive GITHUB_TOKEN Permissions (write-all)",
            description: "Workflow requests write-all permissions on GITHUB_TOKEN, allowing compromised steps to push code, releases, or packages.",
            severity: "high",
            cvssScore: 8.1,
            confidence: 96,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-250",
            owaspCategory: "CI/CD-SEC-2 Inadequate Identity and Access Management",
            affectedComponent: file.name,
            remediation: "Set top-level permissions: contents: read and grant narrowly scoped write permissions only to the specific job requiring them.",
            location: file.name,
            excerpt: "permissions: write-all",
          })
        );
      }

      if (/pull_request_target/i.test(text) && /github\.event\.pull_request\.head\.(?:sha|ref)/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "devsecops",
            title: "Unsafe Checkout of Untrusted Fork Code in pull_request_target Workflow",
            description: "Checking out untrusted PR head refs inside pull_request_target executes untrusted code with repository secrets and write token access.",
            severity: "critical",
            cvssScore: 9.3,
            confidence: 94,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-829",
            owaspCategory: "CI/CD-SEC-4 Poisoned Pipeline Execution",
            affectedComponent: file.name,
            remediation: "Use the unprivileged pull_request trigger for building/testing untrusted PR code, or strictly separate artifact generation from privileged comment/label workflows.",
            location: file.name,
            excerpt: "pull_request_target combined with pull_request.head checkout",
          })
        );
      }

      let flaggedUnpinned = false;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        // Unpinned third-party action
        const usesMatch = !flaggedUnpinned
          ? line.match(/uses\s*:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s#]+)/)
          : null;
        if (usesMatch) {
          const ref = usesMatch[2];
          if (!/^[a-f0-9]{40}$/i.test(ref)) {
            flaggedUnpinned = true;
            findings.push(
              buildUnifiedFinding({
                runId,
                domain: "devsecops",
                title: `Unpinned Third-Party CI Action (${usesMatch[1]}@${ref})`,
                description:
                  "Referencing GitHub Actions by mutable branch or version tags risks supply-chain compromise if an upstream tag is force-pushed.",
                severity: "medium",
                cvssScore: 6.1,
                confidence: 92,
                verificationStatus: "confirmed",
                origin: "config_auditor",
                cweId: "CWE-829",
                owaspCategory: "CI/CD-SEC-8 Ungoverned Usage of 3rd Party Services",
                affectedComponent: `${usesMatch[1]}@${ref}`,
                remediation: "Pin external GitHub Actions to their full 40-character immutable commit SHA and keep updated via Dependabot/Renovate.",
                location: `${file.name}:${i + 1}`,
                lineNumber: i + 1,
                excerpt: line.trim(),
              })
            );
          }
        }

        // Script injection via untrusted GitHub context expressions inside run blocks
        if (/\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)\s*\}\}/.test(line)) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "devsecops",
              title: "CI/CD Script Injection via Untrusted GitHub Event Expression",
              description:
                "Directly interpolating untrusted PR/issue fields inside shell run blocks allows arbitrary command execution in the runner.",
              severity: "critical",
              cvssScore: 9.0,
              confidence: 95,
              verificationStatus: "confirmed",
              origin: "static_rule",
              cweId: "CWE-78",
              owaspCategory: "CI/CD-SEC-4 Poisoned Pipeline Execution",
              affectedComponent: file.name,
              remediation: "Bind untrusted GitHub context values to intermediate env: variables and quote them cleanly in shell scripts.",
              location: `${file.name}:${i + 1}`,
              lineNumber: i + 1,
              excerpt: line.trim(),
            })
          );
        }
      }

      if (/runs-on\s*:\s*.*self-hosted/i.test(text) && /pull_request/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "devsecops",
            title: "Self-Hosted GitHub Actions Runner Triggered on Pull Requests",
            description:
              "Executing pull_request workflows on persistent self-hosted runners allows untrusted contributors to pivot into internal networks or tamper with cached credentials.",
            severity: "high",
            cvssScore: 8.2,
            confidence: 88,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-284",
            owaspCategory: "CI/CD-SEC-4 Poisoned Pipeline Execution",
            affectedComponent: file.name,
            remediation: "Use ephemeral GitHub-hosted runners for public/PR workflows and restrict self-hosted runners to protected internal branches.",
            location: file.name,
            excerpt: "runs-on: self-hosted with pull_request trigger",
          })
        );
      }
    }

    // GitLab CI (.gitlab-ci.yml) checks
    if (file.name.toLowerCase().includes("gitlab-ci") || (/stages\s*:/i.test(text) && /script\s*:/i.test(text))) {
      if (/(?:curl|wget)[^|\n]+\|\s*(?:sh|bash)\b/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "devsecops",
            title: "GitLab CI Pipeline Pipes Unverified Remote Script to Shell",
            description: "Downloading and executing remote scripts via curl|sh inside CI jobs introduces supply-chain execution risk.",
            severity: "high",
            cvssScore: 7.8,
            confidence: 92,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-494",
            owaspCategory: "CI/CD-SEC-8 Ungoverned Usage of 3rd Party Services",
            affectedComponent: file.name,
            remediation: "Vendor pinned tools inside signed container images or verify SHA-256 digests before executing scripts.",
            location: file.name,
            excerpt: "curl/wget piped directly to sh/bash in GitLab CI script",
          })
        );
      }
      if (/docker:dind/i.test(text) && /DOCKER_TLS_CERTDIR\s*:\s*["']?["']?\s*$/m.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "devsecops",
            title: "GitLab CI Docker-in-Docker Runs with TLS Disabled",
            description: "Setting DOCKER_TLS_CERTDIR to empty exposes the DinD daemon over unencrypted TCP inside the job network.",
            severity: "high",
            cvssScore: 7.4,
            confidence: 92,
            verificationStatus: "confirmed",
            origin: "config_auditor",
            cweId: "CWE-319",
            owaspCategory: "CI/CD-SEC-7 Improper System Configuration",
            affectedComponent: file.name,
            remediation: "Enable TLS for docker:dind (DOCKER_TLS_CERTDIR: '/certs') or use rootless Kaniko/Buildah builds.",
            location: file.name,
            excerpt: "docker:dind with DOCKER_TLS_CERTDIR disabled",
          })
        );
      }
      if (/allow_failure\s*:\s*true/i.test(text) && /(?:sast|security|trivy|semgrep|secret|audit|gitleaks)/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "devsecops",
            title: "Security Scanning Job Configured with allow_failure: true",
            description: "Security checks that allow failure will not block vulnerable code or leaked secrets from merging to main.",
            severity: "medium",
            cvssScore: 5.8,
            confidence: 84,
            verificationStatus: "potential",
            origin: "config_auditor",
            cweId: "CWE-693",
            owaspCategory: "CI/CD-SEC-1 Insufficient Flow Control Mechanisms",
            affectedComponent: file.name,
            remediation: "Remove allow_failure: true on high/critical security gates or enforce branch protection rules requiring passing security checks.",
            location: file.name,
            excerpt: "allow_failure: true near security scanning job",
          })
        );
      }
    }
  }

  return { findings, filesAnalyzed: files.length, bytesAnalyzed, warnings };
}

export interface RunComparisonResult {
  baselineRunId: string;
  targetRunId: string;
  newFindings: UnifiedFinding[];
  resolvedFindings: UnifiedFinding[];
  persistingFindings: UnifiedFinding[];
  deltaSummary: {
    newCount: number;
    resolvedCount: number;
    persistingCount: number;
    netChange: number;
  };
}

/**
 * Deterministic historical regression diff between two assessment runs
 * keyed by canonical finding fingerprint.
 */
export function compareAssessmentRuns(
  baseline: AssessmentRun,
  target: AssessmentRun
): RunComparisonResult {
  const baselineMap = new Map<string, UnifiedFinding>();
  for (const f of baseline.findings) {
    baselineMap.set(f.fingerprint, f);
  }
  const targetMap = new Map<string, UnifiedFinding>();
  for (const f of target.findings) {
    targetMap.set(f.fingerprint, f);
  }

  const newFindings: UnifiedFinding[] = [];
  const persistingFindings: UnifiedFinding[] = [];
  const resolvedFindings: UnifiedFinding[] = [];

  for (const [fp, f] of targetMap.entries()) {
    if (baselineMap.has(fp)) {
      persistingFindings.push(f);
    } else {
      newFindings.push(f);
    }
  }
  for (const [fp, f] of baselineMap.entries()) {
    if (!targetMap.has(fp)) {
      resolvedFindings.push(f);
    }
  }

  return {
    baselineRunId: baseline.id,
    targetRunId: target.id,
    newFindings,
    resolvedFindings,
    persistingFindings,
    deltaSummary: {
      newCount: newFindings.length,
      resolvedCount: resolvedFindings.length,
      persistingCount: persistingFindings.length,
      netChange: newFindings.length - resolvedFindings.length,
    },
  };
}
