import crypto from "node:crypto";
import type {
  AssessmentDomain,
  EvidenceRecord,
  Gap1CandidateRecord,
  Gap2TraceEvent,
  Severity,
  UnifiedFinding,
  VerificationStatus,
} from "../types.ts";

export type UsabilityRank = "HIGH" | "MEDIUM" | "LOW";

/**
 * Generates a tamper-evident SHA-256 digest over finding evidence so reports
 * and UI inspectors can independently verify evidence integrity.
 */
export function computeEvidenceSha256(
  location: string,
  excerpt: string,
  affectedComponent: string
): string {
  const payload = JSON.stringify({
    location: location.trim(),
    excerpt: excerpt.trim(),
    affectedComponent: affectedComponent.trim(),
  });
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

export function verifyEvidenceDigest(finding: UnifiedFinding): boolean {
  const recomputed = computeEvidenceSha256(
    finding.evidence.location,
    finding.evidence.excerpt,
    finding.affectedComponent
  );
  return recomputed === finding.evidence.sha256;
}

export function verifyEvidenceIntegrity(finding: UnifiedFinding): {
  valid: boolean;
  localEnvelopeValid: boolean;
  originalHashPreserved: boolean;
  originalEvidenceHash?: string;
  originalEvidenceHashType?: EvidenceRecord["originalEvidenceHashType"];
} {
  const localEnvelopeValid = verifyEvidenceDigest(finding);
  const originalHashPreserved = Boolean(finding.evidence.originalEvidenceHash);
  return {
    valid: localEnvelopeValid,
    localEnvelopeValid,
    originalHashPreserved,
    originalEvidenceHash: finding.evidence.originalEvidenceHash,
    originalEvidenceHashType: finding.evidence.originalEvidenceHashType,
  };
}

/**
 * Deterministic deduplication fingerprint used across runs and bug bounty workspaces.
 */
export function computeFindingFingerprint(
  domain: AssessmentDomain,
  title: string,
  affectedComponent: string,
  location: string,
  cweId?: string
): string {
  const normalized = [
    domain,
    title.toLowerCase().trim(),
    affectedComponent.toLowerCase().trim(),
    location.toLowerCase().replace(/:\d+$/, "").trim(),
    (cweId ?? "").toUpperCase().trim(),
  ].join("|");
  return crypto.createHash("sha256").update(normalized, "utf8").digest("hex").slice(0, 16);
}

/**
 * Preserved GAP-1 validated scoring formula from strix/core/triage/scoring.py:
 *   FinalScore = effective_prob * (0.5 + 0.5 * quality_weight)
 *   where quality_weight: HIGH=1.0, MEDIUM=0.6, LOW=0.3
 */
export function calculateGap1ValidatedScore(params: {
  cvssScore: number;
  exposure?: number;
  usabilityRank: UsabilityRank;
}): number {
  const baseProb = Math.min(1.0, Math.max(0.05, params.cvssScore / 10.0));
  const exposure = params.exposure ?? 1.0;
  const effectiveProb = Math.min(1.0, Math.max(0.05, baseProb * exposure));
  const qualityWeight =
    params.usabilityRank === "HIGH" ? 1.0 : params.usabilityRank === "MEDIUM" ? 0.6 : 0.3;
  return Number((effectiveProb * (0.5 + 0.5 * qualityWeight)).toFixed(4));
}

/**
 * Generalized AI-VAPT 2.x GAP-1 scoring extension for multi-domain static,
 * supply-chain, mobile, binary, and cloud findings. Clearly tagged separately
 * from the original validated GAP-1 research algorithm.
 */
export function calculateGap1GeneralizedV2Score(params: {
  cvssScore: number | null;
  confidence: number | null;
  verificationStatus: VerificationStatus;
  domain: AssessmentDomain;
}): {
  score: number | undefined;
  algorithm: "GAP-1-validated" | "GAP-1-v2-generalized" | "GAP-1-v2-ai-security";
  usabilityRank: UsabilityRank | undefined;
} {
  const algo: "GAP-1-validated" | "GAP-1-v2-generalized" | "GAP-1-v2-ai-security" =
    params.domain === "web_vapt" || params.domain === "api_security"
      ? "GAP-1-validated"
      : params.domain === "ai_security"
        ? "GAP-1-v2-ai-security"
        : "GAP-1-v2-generalized";

  if (params.cvssScore === null || !Number.isFinite(params.cvssScore)) {
    return { score: undefined, algorithm: algo, usabilityRank: undefined };
  }

  const rank: UsabilityRank =
    params.verificationStatus === "confirmed" && (params.confidence ?? 0) >= 80
      ? "HIGH"
      : (params.confidence ?? 0) >= 55
        ? "MEDIUM"
        : "LOW";

  if (algo === "GAP-1-validated") {
    return {
      score: calculateGap1ValidatedScore({ cvssScore: params.cvssScore, usabilityRank: rank }),
      algorithm: "GAP-1-validated",
      usabilityRank: rank,
    };
  }

  const baseProb = Math.min(1.0, Math.max(0.05, params.cvssScore / 10.0));
  const confidenceFactor =
    params.confidence !== null && Number.isFinite(params.confidence)
      ? Math.min(1.0, Math.max(0.15, params.confidence / 100.0))
      : 0.5;
  const verificationMultiplier =
    params.verificationStatus === "confirmed"
      ? 1.0
      : params.verificationStatus === "potential"
        ? 0.78
        : params.verificationStatus === "unverified"
          ? 0.55
          : 0.2;
  const score = Number((baseProb * (0.4 + 0.6 * confidenceFactor * verificationMultiplier)).toFixed(4));
  return { score, algorithm: algo, usabilityRank: rank };
}

/**
 * Converts genuinely detected findings into ranked GAP-1 candidate telemetry records.
 * Never fabricates candidates or unmeasured scores when no findings exist.
 */
export function buildGap1CandidateRecords(findings: UnifiedFinding[]): Gap1CandidateRecord[] {
  const ordered = [...findings].sort((a, b) => (b.gap1Score ?? -1) - (a.gap1Score ?? -1));
  return ordered.map((f, idx) => {
    const rank: UsabilityRank | undefined =
      f.confidence === null
        ? undefined
        : f.verificationStatus === "confirmed" && f.confidence >= 80
          ? "HIGH"
          : f.confidence >= 55
            ? "MEDIUM"
            : "LOW";
    const state: Gap1CandidateRecord["state"] =
      f.verificationStatus === "confirmed"
        ? "VALIDATED"
        : f.verificationStatus === "false_positive"
          ? "ABANDONED"
          : "ATTEMPTING";
    return {
      rank: idx + 1,
      findingId: f.id,
      title: f.title,
      domain: f.domain,
      severity: f.severity,
      location: f.evidence.location,
      cvssScore: f.cvssScore,
      confidence: f.confidence,
      usabilityRank: rank,
      exploitViable: f.verificationStatus === "confirmed" ? true : f.verificationStatus === "false_positive" ? false : null,
      reasoning: f.description,
      cweId: f.cweId,
      owaspCategory: f.owaspCategory,
      toolSelected: f.origin,
      verificationState: f.verificationStatus,
      compositeScore: f.gap1Score ?? null,
      algorithm: f.gap1Algorithm ?? "GAP-1-v2-generalized",
      state,
      attempts: 1,
    };
  });
}

export interface Gap2Candidate {
  id: string;
  label: string;
  target: string;
  attempts: number;
  state: "PENDING" | "ATTEMPTING" | "COMPLETED" | "ABANDONED" | "BLOCKED";
}

/**
 * GAP-2 Bounded Dynamic Decision-Pivoting State Machine (TypeScript mirror of
 * strix/core/decision_engine/engine.py). Bounds retries to k attempts before
 * deterministically pivoting to the next authorized candidate and tracks
 * genuine attempted probes vs verified executed pivots.
 */
export class Gap2DecisionEngine {
  readonly pivotThreshold: number;
  readonly candidates: Gap2Candidate[] = [];
  readonly trace: Gap2TraceEvent[] = [];
  private currentIndex = 0;
  private _executedPivots = 0;
  private _attemptedProbes = 0;

  constructor(pivotThreshold = 2) {
    this.pivotThreshold = Math.max(1, Math.min(5, Math.floor(pivotThreshold)));
  }

  get executedPivots(): number {
    return this._executedPivots;
  }

  get attemptedProbes(): number {
    return this._attemptedProbes;
  }

  private log(
    eventType: Gap2TraceEvent["eventType"],
    detail: string,
    extra?: Partial<Omit<Gap2TraceEvent, "timestamp" | "eventType" | "detail">>
  ): Gap2TraceEvent {
    const ev: Gap2TraceEvent = {
      timestamp: new Date().toISOString(),
      eventType,
      detail,
      ...extra,
    };
    this.trace.push(ev);
    return ev;
  }

  initialize(items: Array<{ id: string; label: string; target: string; allowed?: boolean }>): void {
    this.candidates.length = 0;
    this.currentIndex = 0;
    for (const item of items) {
      this.candidates.push({
        id: item.id,
        label: item.label,
        target: item.target,
        attempts: 0,
        state: item.allowed === false ? "BLOCKED" : "PENDING",
      });
    }
    this.log(
      "INIT",
      `Initialized GAP-2 queue with ${this.candidates.length} execution stage(s) (pivot threshold k=${this.pivotThreshold})`,
      { maxAttempts: this.pivotThreshold }
    );
    const first = this.nextAvailable();
    if (first) {
      first.state = "ATTEMPTING";
      this.log("DISPATCH", `Dispatched stage: ${first.label}`, { candidateId: first.id });
    }
  }

  get current(): Gap2Candidate | null {
    return this.candidates[this.currentIndex] ?? null;
  }

  private nextAvailable(): Gap2Candidate | null {
    for (let i = this.currentIndex; i < this.candidates.length; i++) {
      const c = this.candidates[i];
      if (c.state === "PENDING" && c.attempts < this.pivotThreshold) {
        this.currentIndex = i;
        return c;
      }
      if (c.state === "BLOCKED") {
        this.log("SCOPE_BLOCKED", `Stage ${c.label} blocked by policy/scope gate`, { candidateId: c.id });
      }
    }
    return null;
  }

  recordSuccess(detail: string, toolInvocationId?: string): Gap2Candidate | null {
    const cur = this.current;
    if (cur) {
      cur.attempts += 1;
      this._attemptedProbes += 1;
      cur.state = "COMPLETED";
      this.log("COMPLETED", `${cur.label}: ${detail}`, {
        candidateId: cur.id,
        attempt: cur.attempts,
        maxAttempts: this.pivotThreshold,
        toolInvocationId,
      });
      this.currentIndex += 1;
    }
    const next = this.nextAvailable();
    if (next) {
      next.state = "ATTEMPTING";
      this.log("DISPATCH", `Dispatched stage: ${next.label}`, { candidateId: next.id });
    }
    return next;
  }

  recordFailure(
    reason: string,
    toolInvocationId?: string
  ): { pivoted: boolean; nextCandidate: Gap2Candidate | null; abandonedCandidateId?: string } {
    const cur = this.current;
    if (!cur) return { pivoted: false, nextCandidate: null };
    cur.attempts += 1;
    this._attemptedProbes += 1;
    this.log("FAILURE", `${cur.label} attempt ${cur.attempts}/${this.pivotThreshold}: ${reason}`, {
      candidateId: cur.id,
      attempt: cur.attempts,
      maxAttempts: this.pivotThreshold,
      toolInvocationId,
    });

    if (cur.attempts >= this.pivotThreshold) {
      cur.state = "ABANDONED";
      this.log("ABANDON", `${cur.label} reached threshold k=${this.pivotThreshold}; abandoning stage`, {
        candidateId: cur.id,
        attempt: cur.attempts,
        maxAttempts: this.pivotThreshold,
      });
      this.currentIndex += 1;
      const next = this.nextAvailable();
      this.log(
        "GAP2_PIVOT",
        `Threshold k=${this.pivotThreshold} reached for ${cur.label}; pivot decided to ${next ? next.label : "completion"}`,
        {
          candidateId: cur.id,
          toCandidateId: next?.id,
          attempt: cur.attempts,
          maxAttempts: this.pivotThreshold,
          pivotExecuted: false,
        }
      );
      if (next) {
        next.state = "ATTEMPTING";
        this.log("DISPATCH", `Dispatched alternative stage: ${next.label}`, { candidateId: next.id });
      }
      return { pivoted: true, nextCandidate: next, abandonedCandidateId: cur.id };
    }

    this.log("RETRY", `Scheduling bounded retry ${cur.attempts}/${this.pivotThreshold} for ${cur.label}`, {
      candidateId: cur.id,
      attempt: cur.attempts,
      maxAttempts: this.pivotThreshold,
    });
    return { pivoted: false, nextCandidate: cur };
  }

  /**
   * Mirrors strix/core/decision_engine/engine.py `record_pivot_verified`.
   * Increments `executedPivots` ONLY when backed by a real toolInvocationId.
   */
  recordPivotVerified(
    fromCandidateId: string,
    toCandidateId: string,
    toolInvocationId: string,
    detail: string
  ): Gap2TraceEvent {
    if (!toolInvocationId.trim()) {
      throw new Error("PIVOT_VERIFIED requires a non-empty toolInvocationId.");
    }
    this._executedPivots += 1;
    return this.log("PIVOT_VERIFIED", detail, {
      candidateId: fromCandidateId,
      toCandidateId,
      toolInvocationId: toolInvocationId.trim(),
      pivotExecuted: true,
    });
  }
}

export function buildUnifiedFinding(input: {
  runId: string;
  domain: AssessmentDomain;
  title: string;
  description: string;
  severity: Severity;
  cvssScore: number | null;
  confidence: number | null;
  verificationStatus: VerificationStatus;
  origin: UnifiedFinding["origin"];
  aiGeneratedConclusion?: boolean;
  cweId?: string;
  owaspCategory?: string;
  affectedComponent: string;
  remediation: string;
  references?: string[];
  location: string;
  lineNumber?: number;
  excerpt: string;
  originalEvidenceHash?: string;
  originalEvidenceHashType?: EvidenceRecord["originalEvidenceHashType"];
  reproducibleRequest?: string;
  parameter?: string;
  demonstratedImpact?: string;
  humanReviewRequired?: boolean;
}): UnifiedFinding {
  const sha256 = computeEvidenceSha256(input.location, input.excerpt, input.affectedComponent);
  const evidence: EvidenceRecord = {
    excerpt: input.excerpt.slice(0, 600),
    location: input.location,
    lineNumber: input.lineNumber,
    sha256,
    originalEvidenceHash: input.originalEvidenceHash?.trim() || undefined,
    originalEvidenceHashType: input.originalEvidenceHash
      ? input.originalEvidenceHashType || "unverified"
      : "local_computed",
    collectedAt: new Date().toISOString(),
    redactedForExternalAi: false,
    reproducibleRequest: input.reproducibleRequest?.slice(0, 1200),
    parameter: input.parameter?.slice(0, 120),
    demonstratedImpact: input.demonstratedImpact?.slice(0, 400),
  };
  const { score, algorithm } = calculateGap1GeneralizedV2Score({
    cvssScore: input.cvssScore,
    confidence: input.confidence,
    verificationStatus: input.verificationStatus,
    domain: input.domain,
  });
  const fingerprint = computeFindingFingerprint(
    input.domain,
    input.title,
    input.affectedComponent,
    input.location,
    input.cweId
  );

  return {
    id: `FND-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    fingerprint,
    runId: input.runId,
    domain: input.domain,
    title: input.title,
    description: input.description,
    severity: input.severity,
    cvssScore: input.cvssScore,
    confidence: input.confidence,
    verificationStatus: input.verificationStatus,
    remediationStatus: "open",
    origin: input.origin,
    aiGeneratedConclusion: Boolean(input.aiGeneratedConclusion),
    cweId: input.cweId,
    owaspCategory: input.owaspCategory,
    affectedComponent: input.affectedComponent,
    remediation: input.remediation,
    references: input.references ?? [],
    evidence,
    gap1Score: score,
    gap1Algorithm: algorithm,
    humanReviewRequired:
      input.humanReviewRequired ?? (input.severity === "critical" || Boolean(input.aiGeneratedConclusion)),
  };
}

export function summarizeSeverityCounts(findings: UnifiedFinding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    if (f.verificationStatus === "false_positive") continue;
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  return counts;
}
