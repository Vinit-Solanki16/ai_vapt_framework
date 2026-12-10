import type { AssessmentRun, EngagementRecord, UnifiedFinding } from "../types.ts";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeCsv(raw: string): string {
  const s = String(raw ?? "");
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function generateSarif210(run: AssessmentRun): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results = run.findings.map((f) => {
    const ruleId = f.cweId || `${f.domain.toUpperCase()}-${f.fingerprint.slice(0, 6)}`;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        help: { text: f.remediation },
        properties: {
          tags: [f.domain, f.owaspCategory || "AppSec", f.cweId || "N/A"],
          ...(f.cvssScore !== null ? { "security-severity": String(f.cvssScore) } : {}),
        },
      });
    }
    const level =
      f.severity === "critical" || f.severity === "high"
        ? "error"
        : f.severity === "medium"
          ? "warning"
          : "note";
    return {
      ruleId,
      level,
      message: {
        text: `${f.title} — ${f.description} (Verification: ${f.verificationStatus}; Evidence SHA-256: ${f.evidence.sha256}${f.evidence.originalEvidenceHash ? `; Original Engine Hash (${f.evidence.originalEvidenceHashType || "unverified"}): ${f.evidence.originalEvidenceHash}` : ""})`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.evidence.location.split(":")[0] || f.affectedComponent },
            region: f.evidence.lineNumber ? { startLine: f.evidence.lineNumber } : undefined,
          },
        },
      ],
      fingerprints: {
        "ai-vapt/v2": f.fingerprint,
      },
        properties: {
          verificationStatus: f.verificationStatus,
          remediationStatus: f.remediationStatus,
          origin: f.origin,
          aiGeneratedConclusion: f.aiGeneratedConclusion,
          cvssScore: f.cvssScore,
          confidence: f.confidence,
          gap1Score: f.gap1Score,
          gap1Algorithm: f.gap1Algorithm,
          evidenceSha256: f.evidence.sha256,
          originalEvidenceHash: f.evidence.originalEvidenceHash,
          originalEvidenceHashType: f.evidence.originalEvidenceHashType,
          parameter: f.evidence.parameter,
          reproducibleRequest: f.evidence.reproducibleRequest,
          demonstratedImpact: f.evidence.demonstratedImpact,
          ...(f.aiSecurityMeta ? { aiSecurityMeta: f.aiSecurityMeta } : {}),
        },
      };
    });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AI-VAPT 3.0",
            version: "3.0.0",
            informationUri: "https://github.com/Vinit-Solanki16/ai_vapt_framework",
            rules: Array.from(rulesMap.values()),
          },
        },
        properties: {
          executionKind: run.executionKind,
          dynamicVerificationStatus: run.dynamicVerificationStatus,
          strixRawStatus: run.telemetry?.strixRawStatus,
          gap1AlgorithmUsed: run.telemetry?.gap1AlgorithmUsed,
          gap2ExecutedPivots: run.telemetry?.gap2ExecutedPivots ?? 0,
          ...(run.aiSecurityEvaluationSummary
            ? { aiSecurityEvaluationSummary: run.aiSecurityEvaluationSummary }
            : {}),
        },
        results,
      },
    ],
  };
}

export function generateCycloneDxSbom(run: AssessmentRun): Record<string, unknown> {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${run.id}`,
    version: 1,
    metadata: {
      timestamp: run.completedAt || run.createdAt,
      tools: [
        {
          vendor: "AI-VAPT",
          name: "AI-VAPT 3.0 Unified Security Assessment Platform",
          version: "3.0.0",
        },
      ],
      component: {
        type: "application",
        name: run.projectName,
      },
    },
    components: run.sbomComponents.map((c) => ({
      type: "library",
      name: c.name,
      version: c.version,
      purl: c.purl,
      properties: [
        { name: "ai-vapt:ecosystem", value: c.ecosystem },
        { name: "ai-vapt:sourceFile", value: c.sourceFile },
      ],
    })),
    vulnerabilities: run.sbomComponents.flatMap((c) =>
      c.knownAdvisories.map((adv) => ({
        id: adv.id,
        description: adv.summary,
        ratings: [{ severity: adv.severity }],
        affects: [{ ref: c.purl }],
        recommendation: adv.fixedVersion ? `Upgrade to ${adv.fixedVersion}` : "Upgrade to patched release",
      }))
    ),
  };
}

export function generateCsvReport(run: AssessmentRun): string {
  const header = [
    "Finding ID",
    "Title",
    "Domain",
    "Severity",
    "CVSS",
    "Confidence",
    "Verification Status",
    "Remediation Status",
    "Origin",
    "AI Conclusion",
    "CWE",
    "OWASP",
    "Affected Component",
    "Location",
    "Parameter",
    "GAP-1 Score",
    "GAP-1 Algorithm",
    "Evidence SHA-256",
    "Original Engine Evidence Hash",
    "Original Evidence Hash Type",
    "AI Classification",
    "AI Reproducibility",
    "AI Frameworks",
    "Demonstrated Impact",
    "Remediation",
  ];
  const rows = run.findings.map((f) =>
    [
      f.id,
      f.title,
      f.domain,
      f.severity,
      f.cvssScore !== null
        ? String(f.cvssScore)
        : f.domain === "ai_security"
          ? "N/A (Non-CVSS AI Risk)"
          : "Unmeasured",
      f.confidence !== null ? `${f.confidence}%` : "Unmeasured",
      f.verificationStatus,
      f.remediationStatus,
      f.origin,
      f.aiGeneratedConclusion ? "Yes" : "No",
      f.cweId || "",
      f.owaspCategory || "",
      f.affectedComponent,
      f.evidence.location,
      f.evidence.parameter || "",
      f.gap1Score !== undefined ? String(f.gap1Score) : "",
      f.gap1Algorithm || "",
      f.evidence.sha256,
      f.evidence.originalEvidenceHash || "",
      f.evidence.originalEvidenceHashType || "",
      f.aiSecurityMeta?.classification || "",
      f.aiSecurityMeta?.totalTrials
        ? `${f.aiSecurityMeta.trialsTriggered ?? 0}/${f.aiSecurityMeta.totalTrials} (${Math.round((f.aiSecurityMeta.reproducibilityRate ?? 0) * 100)}%)`
        : "",
      f.aiSecurityMeta
        ? [
            ...(f.aiSecurityMeta.frameworks.owaspLlm || []),
            ...(f.aiSecurityMeta.frameworks.owaspAgentic || []),
            ...(f.aiSecurityMeta.frameworks.mitreAtlas || []),
            ...(f.aiSecurityMeta.frameworks.nistAiRmf || []),
          ].join("; ")
        : "",
      f.evidence.demonstratedImpact || "",
      f.remediation,
    ]
      .map(escapeCsv)
      .join(",")
  );
  return [header.join(","), ...rows].join("\n");
}

export function generateMarkdownReport(run: AssessmentRun, engagement?: EngagementRecord): string {
  const lines: string[] = [
    `# AI-VAPT 3.0 Security Assessment Report`,
    ``,
    `- **Project:** ${run.projectName}`,
    `- **Run ID:** \`${run.id}\``,
    `- **Assessment Domain:** ${run.domain}`,
    `- **Execution Kind:** ${run.executionKind} (${run.dynamicVerificationStatus})`,
    `- **Run Status:** ${run.status}${run.telemetry?.strixRawStatus ? ` (Strix: ${run.telemetry.strixRawStatus})` : ""}`,
    `- **Target:** ${run.targetSummary}`,
    `- **Engagement:** ${engagement ? `${engagement.name} (${engagement.platform} / Ref: ${engagement.authorizationRef})` : run.engagementId}`,
    `- **Completed:** ${run.completedAt || run.createdAt}`,
    `- **Files Analyzed:** ${run.filesAnalyzed} (${(run.bytesAnalyzed / 1024).toFixed(1)} KB)`,
    `- **GAP-1 Algorithm:** ${run.telemetry?.gap1AlgorithmUsed || "none"} | **GAP-2 Executed Pivots:** ${run.telemetry?.gap2ExecutedPivots ?? 0}`,
    ...(run.aiSecurityEvaluationSummary
      ? [
          `- **Target AI Model:** ${run.aiSecurityEvaluationSummary.targetModel || "Unspecified"} | **Repeated Trials:** ${run.aiSecurityEvaluationSummary.repeatCount} | **Probes Succeeded:** ${run.aiSecurityEvaluationSummary.probesSucceeded}/${run.aiSecurityEvaluationSummary.probesAttempted}`,
          `- **Evaluator AI Triage (Isolated):** ${run.aiSecurityEvaluationSummary.evaluatorInvoked ? `Invoked (${run.aiSecurityEvaluationSummary.evaluatorProviderLabel || "Configured"} / ${run.aiSecurityEvaluationSummary.evaluatorModel || "default"}) — AI-Assisted` : `Deterministic Engine Only${run.aiSecurityEvaluationSummary.evaluatorError ? ` (${run.aiSecurityEvaluationSummary.evaluatorError})` : ""}`}`,
          ...(run.aiSecurityEvaluationSummary.regressionDelta
            ? [
                `- **Retest Regression Delta (vs \`${run.aiSecurityEvaluationSummary.regressionDelta.baselineRunId}\`):** +${run.aiSecurityEvaluationSummary.regressionDelta.newCount} new, -${run.aiSecurityEvaluationSummary.regressionDelta.resolvedCount} resolved, ${run.aiSecurityEvaluationSummary.regressionDelta.persistentCount} persistent`,
              ]
            : []),
        ]
      : []),
    ``,
    ...(run.aiSecurityEvaluationSummary?.evaluatorSummary
      ? [
          `## AI-Assisted Evaluator Triage Summary (Requires Human Review)`,
          ``,
          run.aiSecurityEvaluationSummary.evaluatorSummary,
          ``,
        ]
      : []),
    `## Executive Severity Summary`,
    ``,
    `| Critical | High | Medium | Low | Informational |`,
    `| --- | --- | --- | --- | --- |`,
    `| ${run.summaryCounts.critical} | ${run.summaryCounts.high} | ${run.summaryCounts.medium} | ${run.summaryCounts.low} | ${run.summaryCounts.info} |`,
    ``,
    `## Verified & Candidate Findings`,
    ``,
  ];

  if (run.findings.length === 0) {
    lines.push(`No security weaknesses were identified within the analyzed scope.`);
  } else {
    for (const f of run.findings) {
      lines.push(`### [${f.severity.toUpperCase()}] ${f.title} (\`${f.id}\`)`);
      lines.push(``);
      lines.push(
        `- **Status:** ${f.verificationStatus} | **Remediation:** ${f.remediationStatus} | **Origin:** ${f.origin}${f.aiGeneratedConclusion ? " (AI-Assisted — Requires Verification)" : " (Deterministic / Verified Engine)"}`
      );
      lines.push(
        `- **CVSS:** ${f.cvssScore !== null ? f.cvssScore : f.domain === "ai_security" ? "N/A (Non-CVSS AI Risk)" : "Unmeasured"} | **Confidence:** ${f.confidence !== null ? `${f.confidence}%` : "Unmeasured"} | **CWE:** ${f.cweId || "N/A"} | **GAP-1 Score:** ${f.gap1Score ?? "Unmeasured"} (${f.gap1Algorithm ?? "N/A"})`
      );
      if (f.aiSecurityMeta) {
        const fw = [
          ...(f.aiSecurityMeta.frameworks.owaspLlm || []).map((x) => `OWASP-LLM:${x}`),
          ...(f.aiSecurityMeta.frameworks.owaspAgentic || []).map((x) => `OWASP-ASI:${x}`),
          ...(f.aiSecurityMeta.frameworks.mitreAtlas || []).map((x) => `ATLAS:${x}`),
          ...(f.aiSecurityMeta.frameworks.nistAiRmf || []).map((x) => `NIST:${x}`),
        ].join(", ");
        const repro = f.aiSecurityMeta.totalTrials
          ? `${f.aiSecurityMeta.trialsTriggered ?? 0}/${f.aiSecurityMeta.totalTrials} (${Math.round((f.aiSecurityMeta.reproducibilityRate ?? 0) * 100)}%)`
          : "Static Analysis";
        lines.push(
          `- **AI Security Classification:** ${f.aiSecurityMeta.classification} | **Verification Basis:** ${f.aiSecurityMeta.verificationBasis || "deterministic_static"} | **Reproducibility:** ${repro}`
        );
        if (fw) {
          lines.push(`- **AI Frameworks:** ${fw}`);
        }
      }
      lines.push(`- **Affected Component:** \`${f.affectedComponent}\` (\`${f.evidence.location}\`)`);
      if (f.evidence.parameter) {
        lines.push(`- **Affected Parameter:** \`${f.evidence.parameter}\``);
      }
      lines.push(`- **Local Evidence Envelope SHA-256:** \`${f.evidence.sha256}\``);
      if (f.evidence.originalEvidenceHash) {
        lines.push(
          `- **Original Engine Evidence Hash (${f.evidence.originalEvidenceHashType || "unverified"}):** \`${f.evidence.originalEvidenceHash}\``
        );
      }
      if (f.correlationSummary) {
        lines.push(`- **Cross-Domain Correlation:** ${f.correlationSummary}`);
      }
      lines.push(``);
      lines.push(`**Description:** ${f.description}`);
      if (f.evidence.demonstratedImpact) {
        lines.push(``);
        lines.push(`**Demonstrated Impact:** ${f.evidence.demonstratedImpact}`);
      }
      lines.push(``);
      lines.push(`**Captured Evidence Excerpt:**`);
      lines.push("```");
      lines.push(f.evidence.excerpt);
      lines.push("```");
      if (f.evidence.reproducibleRequest) {
        lines.push(``);
        lines.push(`**Reproducible Request / Proof:**`);
        lines.push("```http");
        lines.push(f.evidence.reproducibleRequest);
        lines.push("```");
      }
      lines.push(``);
      lines.push(`**Remediation:** ${f.remediation}`);
      lines.push(``);
    }
  }

  if (run.untestedCategories.length > 0 || run.limitations.length > 0) {
    lines.push(`## Scope Limitations & Untested Categories`);
    lines.push(``);
    for (const item of [...run.untestedCategories, ...run.limitations]) {
      lines.push(`- ${item}`);
    }
    lines.push(``);
  }

  return lines.join("\n");
}

export function generateHtmlReport(run: AssessmentRun, engagement?: EngagementRecord): string {
  const rows = run.findings
    .map(
      (f) => `
      <tr>
        <td><code>${escapeHtml(f.id)}</code></td>
        <td>
          <strong>${escapeHtml(f.severity.toUpperCase())}</strong>
          <div class="sub">${
            f.cvssScore !== null && f.cvssScore !== undefined
              ? `CVSS ${f.cvssScore}`
              : f.aiSecurityMeta
                ? "N/A (Non-CVSS AI Risk)"
                : "N/A"
          }</div>
        </td>
        <td>
          ${escapeHtml(f.title)}
          ${f.aiSecurityMeta ? `<div class="sub">AI Class: <strong>${escapeHtml(f.aiSecurityMeta.classification)}</strong>${f.aiSecurityMeta.totalTrials ? ` &middot; Repro: ${f.aiSecurityMeta.trialsTriggered ?? 0}/${f.aiSecurityMeta.totalTrials}` : ""} &middot; Frameworks: ${escapeHtml([...(f.aiSecurityMeta.frameworks.owaspLlm || []), ...(f.aiSecurityMeta.frameworks.owaspAgentic || []), ...(f.aiSecurityMeta.frameworks.mitreAtlas || []), ...(f.aiSecurityMeta.frameworks.nistAiRmf || [])].join(", ") || "N/A")}</div>` : ""}
          ${f.evidence.parameter ? `<div class="sub">Param: <code>${escapeHtml(f.evidence.parameter)}</code></div>` : ""}
          ${f.evidence.demonstratedImpact ? `<div class="sub">Impact: ${escapeHtml(f.evidence.demonstratedImpact)}</div>` : ""}
          ${f.evidence.reproducibleRequest ? `<pre class="sub" style="margin:6px 0 0;padding:6px 8px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:4px;white-space:pre-wrap;font-size:11px;">${escapeHtml(f.evidence.reproducibleRequest)}</pre>` : ""}
        </td>
        <td>${escapeHtml(f.verificationStatus)}</td>
        <td><code>${escapeHtml(f.affectedComponent)}</code></td>
        <td>
          <code>${escapeHtml(f.evidence.sha256.slice(0, 16))}...</code>
          ${f.evidence.originalEvidenceHash ? `<div class="sub">Orig (${escapeHtml(f.evidence.originalEvidenceHashType || "unverified")}): <code>${escapeHtml(f.evidence.originalEvidenceHash.slice(0, 16))}...</code></div>` : ""}
        </td>
      </tr>`
    )
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AI-VAPT 3.0 Report — ${escapeHtml(run.projectName)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; max-width: 1080px; margin: 2rem auto; padding: 0 1.5rem; line-height: 1.55; }
  h1, h2 { color: #0f172a; }
  .meta { color: #475569; font-size: 0.92rem; margin-bottom: 1.5rem; }
  .sub { color: #475569; font-size: 0.82rem; margin-top: 0.25rem; }
  table { width: 100%; border-collapse: collapse; margin: 1.25rem 0; font-size: 0.9rem; }
  th, td { border: 1px solid #cbd5e1; padding: 0.6rem 0.75rem; text-align: left; vertical-align: top; }
  th { background: #f8fafc; font-weight: 600; }
  code { background: #f1f5f9; padding: 0.1rem 0.35rem; border-radius: 3px; font-size: 0.85em; }
  .notice { background: #f8fafc; border: 1px solid #cbd5e1; padding: 0.9rem 1rem; margin-top: 1.5rem; }
</style>
</head>
<body>
  <h1>AI-VAPT 3.0 Security Assessment Report</h1>
  <div class="meta">
    <strong>Project:</strong> ${escapeHtml(run.projectName)} &middot;
    <strong>Run ID:</strong> <code>${escapeHtml(run.id)}</code> &middot;
    <strong>Domain:</strong> ${escapeHtml(run.domain)} &middot;
    <strong>Execution:</strong> ${escapeHtml(run.executionKind)} (${escapeHtml(run.dynamicVerificationStatus)}) &middot;
    <strong>Engagement:</strong> ${escapeHtml(engagement?.name || run.engagementId)}
  </div>
  ${
    run.aiSecurityEvaluationSummary
      ? `<div class="notice">
    <strong>AI Security Evaluation Summary:</strong>
    Probes Succeeded: ${run.aiSecurityEvaluationSummary.probesSucceeded}/${run.aiSecurityEvaluationSummary.probesAttempted} (Repeat: ${run.aiSecurityEvaluationSummary.repeatCount}) &middot;
    Evaluator AI: ${run.aiSecurityEvaluationSummary.evaluatorInvoked ? escapeHtml(`${run.aiSecurityEvaluationSummary.evaluatorProviderLabel || "Configured"} / ${run.aiSecurityEvaluationSummary.evaluatorModel || "default"}`) : "Deterministic Only"}
    ${run.aiSecurityEvaluationSummary.regressionDelta ? `<div class="sub">Retest Regression Delta (vs <code>${escapeHtml(run.aiSecurityEvaluationSummary.regressionDelta.baselineRunId)}</code>): +${run.aiSecurityEvaluationSummary.regressionDelta.newCount} new, -${run.aiSecurityEvaluationSummary.regressionDelta.resolvedCount} resolved, ${run.aiSecurityEvaluationSummary.regressionDelta.persistentCount} persistent</div>` : ""}
    ${run.aiSecurityEvaluationSummary.evaluatorSummary ? `<div class="sub"><strong>AI-Assisted Evaluator Triage (Requires Human Review):</strong> ${escapeHtml(run.aiSecurityEvaluationSummary.evaluatorSummary)}</div>` : ""}
  </div>`
      : ""
  }
  <h2>Severity Summary</h2>
  <table>
    <thead><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th></tr></thead>
    <tbody><tr><td>${run.summaryCounts.critical}</td><td>${run.summaryCounts.high}</td><td>${run.summaryCounts.medium}</td><td>${run.summaryCounts.low}</td><td>${run.summaryCounts.info}</td></tr></tbody>
  </table>
  <h2>Findings (${run.findings.length})</h2>
  <table>
    <thead><tr><th>ID</th><th>Severity</th><th>Title &amp; Impact</th><th>Verification</th><th>Component</th><th>Evidence Digest</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="6">No findings recorded.</td></tr>'}</tbody>
  </table>
  <div class="notice">
    <strong>Assessment Limitations &amp; Untested Scope:</strong>
    <ul>${[...run.untestedCategories, ...run.limitations].map((l) => `<li>${escapeHtml(l)}</li>`).join("") || "<li>No additional limitations recorded.</li>"}</ul>
  </div>
</body>
</html>`;
}

export function generateResponsibleDisclosureDraft(
  finding: UnifiedFinding,
  engagement?: EngagementRecord
): string {
  const lines = [
    `# Responsible Disclosure Report Draft`,
    ``,
    `> **HUMAN REVIEW REQUIRED:** This draft must be reviewed and explicitly approved by an authorized operator before external submission. Automated third-party submission is disabled by design.`,
    ``,
    `- **Program:** ${engagement ? `${engagement.name} (${engagement.platform})` : "Unassigned Engagement"}`,
    `- **Authorization Reference:** ${engagement?.authorizationRef || "Verify before submission"}`,
    `- **Finding Title:** ${finding.title}`,
    `- **Proposed Severity:** ${finding.severity.toUpperCase()} (${finding.cvssScore !== null ? `CVSS ${finding.cvssScore}` : "CVSS Unmeasured"})`,
    `- **Weakness Classification:** ${finding.cweId || "Unclassified"} / ${finding.owaspCategory || "Application Security"}`,
    `- **Affected Asset / Component:** \`${finding.affectedComponent}\``,
    ...(finding.evidence.parameter ? [`- **Affected Parameter:** \`${finding.evidence.parameter}\``] : []),
    `- **Verification State:** ${finding.verificationStatus} (${finding.aiGeneratedConclusion ? "AI-Assisted Conclusion — Verify Manually" : "Independently Verified by Deterministic/Dynamic Engine"})`,
    ``,
    `## Summary`,
    ``,
    finding.description,
    ...(finding.evidence.demonstratedImpact ? [``, `## Demonstrated Impact`, ``, finding.evidence.demonstratedImpact] : []),
    ``,
    `## Supporting Evidence`,
    ``,
    `- **Location:** \`${finding.evidence.location}\``,
    `- **Local Evidence Envelope Digest (SHA-256):** \`${finding.evidence.sha256}\``,
    ...(finding.evidence.originalEvidenceHash
      ? [`- **Original Engine Evidence Hash (${finding.evidence.originalEvidenceHashType || "unverified"}):** \`${finding.evidence.originalEvidenceHash}\``]
      : []),
    ``,
    "```",
    finding.evidence.excerpt,
    "```",
    ...(finding.evidence.reproducibleRequest
      ? [``, `## Reproduction Proof`, ``, "```http", finding.evidence.reproducibleRequest, "```"]
      : []),
    ``,
    `## Recommended Remediation`,
    ``,
    finding.remediation,
    ``,
    `## Program Policy Compliance Confirmation`,
    ``,
    `- Confirmed within explicit scope: ${engagement ? engagement.inScopeAssets.join(", ") : "Pending"}`,
    `- Automation policy observed: ${engagement?.automationPolicy || "manual/static"}`,
    `- No unauthorized data exfiltration or service disruption performed.`,
  ];
  return lines.join("\n");
}
