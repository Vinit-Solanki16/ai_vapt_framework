import type { ArtifactInputFile, SbomComponent, UnifiedFinding } from "../types.ts";

export interface CorrelationResult {
  findings: UnifiedFinding[];
  duplicatesMerged: number;
  correlationClusters: number;
}

function addCorrelation(a: UnifiedFinding, b: UnifiedFinding, reason: string): boolean {
  if (a.id === b.id) return false;
  a.correlatedFindingIds = a.correlatedFindingIds || [];
  b.correlatedFindingIds = b.correlatedFindingIds || [];
  let added = false;
  if (!a.correlatedFindingIds.includes(b.id)) {
    a.correlatedFindingIds.push(b.id);
    added = true;
  }
  if (!b.correlatedFindingIds.includes(a.id)) {
    b.correlatedFindingIds.push(a.id);
    added = true;
  }
  if (added) {
    const appendReason = (current: string | undefined): string => {
      if (!current) return reason;
      if (current.includes(reason)) return current;
      const parts = current.split(" | ");
      if (parts.length >= 2) return current;
      return `${current} | ${reason}`;
    };
    a.correlationSummary = appendReason(a.correlationSummary);
    b.correlationSummary = appendReason(b.correlationSummary);
  }
  return added;
}

const PACKAGE_TO_SOURCE_PATTERNS: Record<string, RegExp> = {
  pyyaml: /\byaml\.(?:load|unsafe_load|full_load)\b/i,
  lodash: /\b(?:lodash|_\.(?:merge|defaultsDeep|set|template))\b/i,
  jsonwebtoken: /\bjwt\.(?:decode|verify|sign)\b/i,
  express: /\b(?:res\.redirect|express\(|app\.(?:get|post|use))\b/i,
  jinja2: /\b(?:jinja2|render_template_string|Template\()\b/i,
  "log4j-core": /\b(?:log4j|Logger\.getLogger)\b/i,
  "jackson-databind": /\bObjectMapper\b/i,
  requests: /\brequests\.(?:get|post|put|delete|request)\b/i,
  urllib3: /\burllib3\b/i,
  axios: /\baxios\b/i,
  django: /\bdjango\b/i,
  flask: /\bflask\b/i,
};

/**
 * Deterministic deduplication and cross-domain vulnerability correlation engine.
 * - Merges exact fingerprint or same (cweId + affectedComponent + lineNumber) duplicates while
 *   preserving original evidence hashes and higher verification status.
 * - Links related vulnerabilities across SCA, SAST, Secrets, API, Mobile, Binary, Container & IaC
 *   without fabricating findings, CVSS scores, or confidence values.
 */
export function correlateAndDeduplicateFindings(
  rawFindings: UnifiedFinding[],
  sbomComponents: SbomComponent[] = [],
  rawFiles: ArtifactInputFile[] = []
): CorrelationResult {
  const byFingerprint = new Map<string, UnifiedFinding>();
  const bySemanticKey = new Map<string, UnifiedFinding>();
  let duplicatesMerged = 0;

  for (const finding of rawFindings) {
    const existingFp = byFingerprint.get(finding.fingerprint);
    const semanticKey =
      finding.cweId && finding.evidence.lineNumber
        ? `${finding.cweId}|${finding.affectedComponent}|${finding.evidence.lineNumber}|${finding.origin}`
        : null;
    const existingSem = semanticKey ? bySemanticKey.get(semanticKey) : undefined;
    const existing = existingFp || existingSem;

    if (existing) {
      duplicatesMerged += 1;
      for (const ref of finding.references) {
        if (!existing.references.includes(ref)) {
          existing.references.push(ref);
        }
      }
      if (
        existing.verificationStatus !== "confirmed" &&
        finding.verificationStatus === "confirmed"
      ) {
        existing.verificationStatus = "confirmed";
      }
      if (!existing.evidence.originalEvidenceHash && finding.evidence.originalEvidenceHash) {
        existing.evidence.originalEvidenceHash = finding.evidence.originalEvidenceHash;
        existing.evidence.originalEvidenceHashType = finding.evidence.originalEvidenceHashType;
      }
      continue;
    }

    const cloned: UnifiedFinding = {
      ...finding,
      references: [...finding.references],
      evidence: { ...finding.evidence },
      correlatedFindingIds: finding.correlatedFindingIds ? [...finding.correlatedFindingIds] : undefined,
    };
    byFingerprint.set(cloned.fingerprint, cloned);
    if (semanticKey) bySemanticKey.set(semanticKey, cloned);
  }

  const findings = Array.from(byFingerprint.values()).sort(
    (a, b) => (b.gap1Score ?? 0) - (a.gap1Score ?? 0)
  );

  let correlationLinks = 0;

  // Prepare text index of source files for SCA <-> source usage checks
  const textSnippets = rawFiles
    .filter((f) => f.content.length < 512 * 1024)
    .map((f) => ({ name: f.name, text: f.content.toString("utf8") }));

  const scaFindings = findings.filter((f) => f.origin === "sca_engine");
  const sastFindings = findings.filter((f) => f.origin === "static_rule");
  const secretFindings = findings.filter((f) => f.origin === "secret_scanner");
  const configFindings = findings.filter((f) => f.origin === "config_auditor");
  const manifestFindings = findings.filter((f) => f.origin === "manifest_parser");
  const binaryFindings = findings.filter((f) => f.origin === "binary_parser");

  // 1. SCA <-> SAST/Source Correlation (vulnerable dependency actively used near SAST weakness)
  for (const sca of scaFindings) {
    const pkgName = sca.affectedComponent.split("@")[0].toLowerCase();
    const pattern = PACKAGE_TO_SOURCE_PATTERNS[pkgName];
    for (const sast of sastFindings) {
      const excerptMatch = pattern ? pattern.test(sast.evidence.excerpt) : false;
      const fileText = textSnippets.find((s) => s.name === sast.affectedComponent)?.text || "";
      const fileImportsPkg =
        pattern ? pattern.test(fileText) : fileText.toLowerCase().includes(pkgName);

      if (excerptMatch || (fileImportsPkg && (sca.severity === "critical" || sca.severity === "high"))) {
        const added = addCorrelation(
          sca,
          sast,
          `Supply-chain + code correlation: vulnerable dependency "${sca.affectedComponent}" is referenced alongside "${sast.title}" in ${sast.affectedComponent}.`
        );
        if (added) correlationLinks += 1;
      }
    }
  }

  // 2. Secret Exposure <-> Container / IaC / DevSecOps Configuration Correlation
  for (const sec of secretFindings) {
    for (const cfg of configFindings) {
      const sameFile = sec.affectedComponent === cfg.affectedComponent;
      const amplifiesExposure =
        /public|0\.0\.0\.0|privileged|write-all|pull_request_target|root|debug|env/i.test(
          `${cfg.title} ${cfg.description}`
        );
      if (sameFile || amplifiesExposure) {
        const added = addCorrelation(
          sec,
          cfg,
          `Credential exposure amplification: exposed secret in ${sec.affectedComponent} coincides with configuration weakness "${cfg.title}" (${cfg.affectedComponent}).`
        );
        if (added) correlationLinks += 1;
      }
    }
  }

  // 3. API Auth/BOLA Gaps <-> Source Auth/JWT/CORS/SQLi Correlation
  const apiAuthFindings = findings.filter(
    (f) =>
      f.domain === "api_security" ||
      /missing auth|bola|idor|unauthenticated|cleartext http|mass assignment/i.test(f.title)
  );
  for (const apiF of apiAuthFindings) {
    for (const other of findings) {
      if (apiF.id === other.id) continue;
      if (
        other.origin === "static_rule" &&
        ["CWE-89", "CWE-347", "CWE-942", "CWE-915", "CWE-918", "CWE-639"].includes(other.cweId || "")
      ) {
        const added = addCorrelation(
          apiF,
          other,
          `API attack-surface correlation: "${apiF.title}" combines with "${other.title}" (${other.cweId}) to increase unauthorized data-access risk.`
        );
        if (added) correlationLinks += 1;
      }
    }
  }

  // 4. Container / Cloud Privilege Escalation Amplification (e.g., Privileged + Docker Socket or Root + No ReadOnlyFS)
  for (let i = 0; i < configFindings.length; i++) {
    for (let j = i + 1; j < configFindings.length; j++) {
      const a = configFindings[i];
      const b = configFindings[j];
      const comboText = `${a.title} ${b.title}`.toLowerCase();
      if (
        (comboText.includes("privileged") && comboText.includes("docker socket")) ||
        (comboText.includes("root") && comboText.includes("privileged")) ||
        (comboText.includes("wildcard") && comboText.includes("public")) ||
        (comboText.includes("pull_request_target") && comboText.includes("script injection"))
      ) {
        const added = addCorrelation(
          a,
          b,
          `Compounding infrastructure risk: "${a.title}" and "${b.title}" together substantially increase host/cluster compromise blast radius.`
        );
        if (added) correlationLinks += 1;
      }
    }
  }

  // 5. Mobile Manifest <-> Embedded Native Binary Hardening Correlation
  for (const mob of manifestFindings) {
    for (const bin of binaryFindings) {
      const added = addCorrelation(
        mob,
        bin,
        `Mobile app + native library correlation: "${mob.title}" combines with native binary hardening gap "${bin.title}" in ${bin.affectedComponent}.`
      );
      if (added) correlationLinks += 1;
    }
    for (const mob2 of manifestFindings) {
      if (mob.id >= mob2.id) continue;
      const pair = `${mob.title} ${mob2.title}`.toLowerCase();
      if (
        (pair.includes("debuggable") && (pair.includes("backup") || pair.includes("cleartext"))) ||
        (pair.includes("cleartext") && pair.includes("ssl"))
      ) {
        const added = addCorrelation(
          mob,
          mob2,
          `Mobile defense-in-depth gap: "${mob.title}" paired with "${mob2.title}" eases local/network inspection of sensitive app data.`
        );
        if (added) correlationLinks += 1;
      }
    }
  }

  // 6. Debug Mode + High/Critical Injection or Secret
  const debugFindings = findings.filter((f) => f.cweId === "CWE-489");
  for (const dbg of debugFindings) {
    for (const highF of findings) {
      if (highF.id === dbg.id) continue;
      if (highF.severity === "critical" && (highF.origin === "static_rule" || highF.origin === "secret_scanner")) {
        const added = addCorrelation(
          dbg,
          highF,
          `Debug exposure amplification: debug mode in ${dbg.affectedComponent} increases exploitability and information leakage around "${highF.title}".`
        );
        if (added) correlationLinks += 1;
      }
    }
  }

  // Note SBOM coverage context if any SBOM components had advisories
  void sbomComponents;

  const correlationClusters = findings.filter(
    (f) => f.correlatedFindingIds && f.correlatedFindingIds.length > 0
  ).length;

  return {
    findings,
    duplicatesMerged,
    correlationClusters: correlationLinks > 0 ? correlationClusters : 0,
  };
}
