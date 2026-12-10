export type AssessmentDomain =
  | "web_vapt"
  | "api_security"
  | "bug_bounty"
  | "source_code"
  | "desktop_software"
  | "mobile_app"
  | "binary_firmware"
  | "container_supply_chain"
  | "cloud_iac"
  | "devsecops"
  | "ai_security";

export type ExecutionKind =
  | "static_analysis"
  | "strix_dynamic_web"
  | "strix_lightweight_web"
  | "lab_fixture_evaluation";

export type DynamicVerificationStatus =
  | "not_applicable"
  | "partial_dynamic"
  | "verified_dynamic"
  | "partially_verified_dynamic"
  | "cancelled_dynamic"
  | "static_review_only"
  | "gateway_unavailable"
  | "failed_dynamic";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type VerificationStatus =
  | "confirmed"
  | "potential"
  | "unverified"
  | "false_positive"
  | "informational"
  | "inconclusive";

export type RemediationStatus =
  | "open"
  | "in_progress"
  | "fixed"
  | "verified"
  | "accepted_risk"
  | "false_positive";

export type FindingOrigin =
  | "static_rule"
  | "sca_engine"
  | "secret_scanner"
  | "binary_parser"
  | "manifest_parser"
  | "config_auditor"
  | "ai_triage"
  | "hybrid_verified"
  | "strix_dynamic_agent"
  | "imported_tool_report"
  | "ai_security_analyzer"
  | "ai_behavioral_probe";

export interface EvidenceRecord {
  excerpt: string;
  location: string;
  lineNumber?: number;
  sha256: string;
  originalEvidenceHash?: string;
  originalEvidenceHashType?:
    | "authentic_sha256"
    | "modified"
    | "unverified"
    | "synthetic_legacy"
    | "local_computed";
  collectedAt: string;
  redactedForExternalAi: boolean;
  reproducibleRequest?: string;
  parameter?: string;
  demonstratedImpact?: string;
}
export interface UnifiedFinding {
  id: string;
  fingerprint: string;
  runId: string;
  domain: AssessmentDomain;
  title: string;
  description: string;
  severity: Severity;
  cvssScore: number | null;
  confidence: number | null; // 0-100 when measured, null when unreported by engine
  verificationStatus: VerificationStatus;
  remediationStatus: RemediationStatus;
  origin: FindingOrigin;
  aiGeneratedConclusion: boolean;
  cweId?: string;
  owaspCategory?: string;
  affectedComponent: string;
  remediation: string;
  references: string[];
  evidence: EvidenceRecord;
  gap1Score?: number;
  gap1Algorithm?: "GAP-1-validated" | "GAP-1-v2-generalized" | "GAP-1-v2-ai-security";
  humanReviewRequired: boolean;
  humanReviewedBy?: string;
  humanReviewedAt?: string;
  correlatedFindingIds?: string[];
  correlationSummary?: string;
  notes?: string;
  aiSecurityMeta?: AiSecurityFindingMeta;
}

export interface SbomComponent {
  name: string;
  version: string;
  ecosystem: string;
  purl: string;
  sourceFile: string;
  license?: string;
  knownAdvisories: {
    id: string;
    severity: Severity;
    summary: string;
    fixedVersion?: string;
  }[];
}

export interface BinaryHardeningSummary {
  fileName: string;
  format: "ELF" | "PE" | "Mach-O" | "Firmware/Archive" | "Unknown";
  architecture: string;
  bitness: "32-bit" | "64-bit" | "Unknown";
  endianness: "Little Endian" | "Big Endian" | "Unknown";
  sizeBytes: number;
  sha256: string;
  sha512: string;
  shannonEntropy: number;
  entropyAssessment: "Normal" | "Elevated (Compressed/Obfuscated)" | "High (Likely Packed/Encrypted)";
  hardening: {
    pieOrAslr: "enabled" | "disabled" | "unknown";
    nxOrDep: "enabled" | "disabled" | "unknown";
    relro: "full" | "partial" | "none" | "n/a";
    stackCanary: "detected" | "not_detected" | "unknown";
    codeSignature: "present" | "absent" | "unknown";
    stripped: "yes" | "no" | "unknown";
  };
  dangerousImports: string[];
  embeddedStringsCount: number;
}

export interface Gap2TraceEvent {
  timestamp?: string;
  eventType:
    | "INIT"
    | "DISPATCH"
    | "FAILURE"
    | "RETRY"
    | "ABANDON"
    | "GAP2_PIVOT"
    | "PIVOT_VERIFIED"
    | "SCOPE_BLOCKED"
    | "COMPLETED"
    | "POLICY_GATE";
  candidateId?: string;
  toCandidateId?: string;
  attempt?: number;
  maxAttempts?: number;
  pivotExecuted?: boolean;
  toolInvocationId?: string;
  detail: string;
}

export interface Gap1CandidateRecord {
  rank: number;
  findingId: string;
  title: string;
  domain: AssessmentDomain;
  severity: Severity;
  location: string;
  cvssScore: number | null;
  confidence: number | null;
  usabilityRank?: "HIGH" | "MEDIUM" | "LOW";
  exploitViable?: boolean | null;
  reasoning?: string;
  cweId?: string;
  owaspCategory?: string;
  toolSelected?: string;
  toolInvocationId?: string;
  httpStatus?: number | null;
  verificationState?: string;
  verificationResult?: string;
  stateTransitionReason?: string;
  agentAssignment?: string;
  compositeScore: number | null;
  algorithm: "GAP-1-validated" | "GAP-1-v2-generalized" | "GAP-1-v2-ai-security";
  state: "PENDING" | "ATTEMPTING" | "VALIDATED" | "ABANDONED" | "BLOCKED";
  attempts: number;
  maxAttempts?: number;
}

export interface WorkerActivityRecord {
  workerId: string;
  name: string;
  role: string;
  status: "idle" | "running" | "completed" | "failed" | "cancelled";
  currentTask: string;
  startedAt: string;
  updatedAt: string;
  completedAt?: string;
}

export interface ToolExecutionSummary {
  invocationId: string;
  toolName: string;
  stage: string;
  status: "running" | "succeeded" | "failed" | "skipped" | "cancelled";
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  itemsProcessed: number;
  findingsProduced: number;
  errorMessage?: string;
}

export interface ResourceUsageSnapshot {
  capturedAt: string;
  rssMb: number;
  heapUsedMb: number;
  hostFreeMemGb: number;
  hostTotalMemGb: number;
  cpuLoad1m: number;
}

export interface AiRunUsage {
  providerId?: string;
  providerLabel: string;
  model?: string;
  requests: number;
  promptTokens: number;
  completionTokens: number;
  estimatedCostUsd: number;
  usageMeasured?: boolean;
  budgetBlocked: boolean;
  confidentialityRedactions: number;
}

export interface LiveTelemetryEvent {
  seq: number;
  eventId?: string;
  timestamp?: string;
  type:
    | "run_started"
    | "stage_changed"
    | "worker_activity"
    | "tool_started"
    | "tool_completed"
    | "gap1_ranked"
    | "gap2_event"
    | "finding_detected"
    | "ai_usage"
    | "resource_sample"
    | "warning"
    | "error"
    | "run_completed"
    | "run_stopped";
  stage?: string;
  message: string;
  data?: Record<string, unknown>;
}

export interface AgentHierarchyNode {
  agentId: string;
  parentId?: string | null;
  name: string;
  role: string;
  status: "running" | "completed" | "idle" | "failed" | "stopped" | "unknown";
  currentTask?: string;
  model?: string;
  turnsUsed?: number;
  findingsCount?: number;
  source: "strix_authoritative" | "local_orchestrator";
}

export interface RunLiveTelemetry {
  currentStage: string;
  progressPercent: number;
  progressMeasured?: boolean;
  activeWorkerCount: number;
  workers: WorkerActivityRecord[];
  toolSummaries: ToolExecutionSummary[];
  gap1Candidates: Gap1CandidateRecord[];
  gap1AlgorithmUsed:
    | "GAP-1-validated"
    | "GAP-1-v2-generalized"
    | "GAP-1-v2-ai-security"
    | "mixed"
    | "none";
  gap2ExecutedPivots: number;
  gap2AttemptedProbes: number;
  events: LiveTelemetryEvent[];
  errors: string[];
  resourceUsage: ResourceUsageSnapshot;
  aiUsage: AiRunUsage;
  strixExternalRunId?: string;
  strixRawStatus?: string;
  terminationReason?: string;
  resumable?: boolean;
  interruptedRecovered?: boolean;
  turnsConsumed?: number;
  maxTurns?: number;
  activeAgent?: string;
  activeTask?: string;
  verificationStates?: Record<string, number>;
  openPorts?: Array<{ port: number; service: string; state: string; severity?: string }>;
  scanMatrix?: Array<{ category: string; rules: number; mode: string; identified: number }>;
  spiderStats?: { routesDiscovered?: number; formsFound?: number; endpoints?: number };
  liveComponents?: Array<{ name: string; version: string; status: string; cves?: string[] }>;
  processExitCode?: number | null;
  exitCodeInterpretation?: string;
  activeDurationSeconds?: number | null;
  wallClockDurationSeconds?: number | null;
  candidateCompletionPercent?: number | null;
  categoryCoveragePercent?: number | null;
  assessmentCompletenessPercent?: number | null;
  executionEvidence?: {
    llmCalls: number;
    securityToolCalls: number;
    hasModelParticipation: boolean;
    hasSecurityExecution: boolean;
  };
  agentHierarchy?: AgentHierarchyNode[];
  agentHierarchySource?: string;
  systemMetrics?: {
    measuredAt?: string;
    cpuCount?: number;
    loadAverage1m?: number;
    cpuUtilizationPercent?: number;
    memoryTotalMb?: number;
    memoryUsedMb?: number;
    memoryUtilizationPercent?: number;
  };
}

export interface AssessmentRun {
  id: string;
  projectName: string;
  domain: AssessmentDomain;
  executionKind: ExecutionKind;
  isLabFixture: boolean;
  dynamicVerificationStatus: DynamicVerificationStatus;
  engagementId: string;
  targetSummary: string;
  status: "queued" | "running" | "completed" | "failed" | "blocked" | "cancelled";
  createdAt: string;
  completedAt?: string;
  durationMs: number;
  filesAnalyzed: number;
  bytesAnalyzed: number;
  gap2PivotThreshold: number;
  gap2Trace: Gap2TraceEvent[];
  findings: UnifiedFinding[];
  sbomComponents: SbomComponent[];
  binarySummaries: BinaryHardeningSummary[];
  untestedCategories: string[];
  limitations: string[];
  summaryCounts: Record<Severity, number>;
  aiProviderUsed?: string;
  confidentialityRedactions: number;
  telemetry: RunLiveTelemetry;
  aiSecurityProfileId?: string;
  aiSecurityEvaluationSummary?: AiSecurityEvaluationSummary;
}

export type BugBountyPlatform =
  | "HackerOne"
  | "Bugcrowd"
  | "Intigriti"
  | "YesWeHack"
  | "Independent VDP"
  | "Internal Authorized";

export type AutomationPolicy = "prohibited" | "rate_limited_only" | "permitted_within_scope";

export type EngagementMode = "manual" | "artifact_only" | "controlled_local_lab";

export type BugBountyStageId =
  | "scope_and_rules"
  | "asset_inventory"
  | "application_mapping"
  | "prioritization"
  | "security_assessment"
  | "evidence_validation"
  | "reporting"
  | "triage_and_retest";

export type BugBountyStageStatus =
  | "not_started"
  | "in_review"
  | "blocked"
  | "running"
  | "completed"
  | "skipped"
  | "failed";

export interface BugBountyStageHistoryEntry {
  timestamp: string;
  fromStatus: BugBountyStageStatus;
  toStatus: BugBountyStageStatus;
  actor: string;
  note: string;
}

export interface BugBountyStageState {
  stageNumber: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
  id: BugBountyStageId;
  name: string;
  status: BugBountyStageStatus;
  statusSource?: "policy_gate" | "manual_operator" | "linked_evidence";
  assignedRole: AgentRoleId | "operator";
  evidenceSources: string[];
  pendingHumanApprovals: string[];
  limitations: string[];
  notes: string;
  updatedAt: string;
  history: BugBountyStageHistoryEntry[];
}

export interface EngagementAssetRecord {
  id: string;
  asset: string;
  assetType: "domain" | "subdomain" | "ip" | "url" | "api" | "repo" | "mobile" | "other";
  provenance: string;
  approvalStatus: "unapproved" | "approved" | "excluded";
  reviewedBy?: string;
  reviewedAt?: string;
  notes?: string;
  createdAt: string;
}

export interface ApplicationMapEntry {
  id: string;
  method: string;
  path: string;
  host: string;
  authRequirement: "unknown" | "public" | "authenticated" | "privileged";
  parameters: string[];
  source: string;
  notes?: string;
  createdAt: string;
}

export type TriageRetestStatus =
  | "pending"
  | "duplicate"
  | "accepted"
  | "rejected"
  | "needs_info"
  | "retest_pending"
  | "retest_verified"
  | "resolved";

export interface TriageRetestRecord {
  id: string;
  findingId?: string;
  disclosureId?: string;
  title: string;
  status: TriageRetestStatus;
  programTicketRef?: string;
  retestSource?: string;
  notes: string;
  updatedAt: string;
  createdAt: string;
}

export type EngagementStatus = "approved" | "draft" | "revoked" | "expired" | "archived";

export interface ScopeAuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  action:
    | "created"
    | "scope_updated"
    | "scope_expanded"
    | "exclusion_added"
    | "exclusion_removed"
    | "status_changed"
    | "revoked"
    | "archived"
    | "duplicated"
    | "imported"
    | "asset_reviewed";
  summary: string;
  authorizationNote?: string;
  changedFields: string[];
  affectedRunsCancelled?: string[];
}

export interface EngagementRecord {
  id: string;
  name: string;
  platform: BugBountyPlatform;
  organization: string;
  authorizationRef: string;
  authorizedBy: string;
  validFrom: string;
  validUntil: string;
  status: EngagementStatus;
  inScopeAssets: string[];
  outOfScopeExclusions: string[];
  allowedPorts?: number[];
  permittedDomains: AssessmentDomain[];
  automationPolicy: AutomationPolicy;
  maxRequestsPerSecond: number;
  policyNotes: string;
  requireHumanDisclosureApproval: boolean;
  engagementMode?: EngagementMode;
  policySnapshot?: string;
  dataHandlingRules?: string;
  testRestrictions?: string[];
  discoveredAssets?: EngagementAssetRecord[];
  applicationMap?: ApplicationMapEntry[];
  mappingUnknowns?: string[];
  triageRecords?: TriageRetestRecord[];
  lifecycleStages?: BugBountyStageState[];
  scopeHistory?: ScopeAuditEntry[];
  createdAt: string;
  updatedAt?: string;
  revokedAt?: string;
  revokedReason?: string;
  archivedAt?: string;
}

export interface EngagementEffectiveScopePreview {
  engagementId: string;
  name: string;
  status: EngagementStatus;
  policyAllowed: boolean;
  policyReasons: string[];
  policyWarnings: string[];
  authorizedAssetCount: number;
  exclusionCount: number;
  allowedPorts: number[];
  permittedDomains: AssessmentDomain[];
  automationPolicy: AutomationPolicy;
  maxRequestsPerSecond: number;
  engagementMode: EngagementMode;
  validityWindow: {
    validFrom: string;
    validUntil: string;
    isValidFormat: boolean;
    isActiveNow: boolean;
    daysRemaining: number | null;
  };
  restrictions: string[];
  dataHandlingRules?: string;
  requireHumanDisclosureApproval: boolean;
}

export interface DisclosureSubmission {
  id: string;
  engagementId: string;
  findingId: string;
  runId: string;
  platform: BugBountyPlatform;
  title: string;
  severity: Severity;
  status: "draft" | "human_review_pending" | "approved_for_submission" | "submitted" | "triaged" | "resolved";
  humanApproved: boolean;
  approvedBy?: string;
  approvedAt?: string;
  draftMarkdown: string;
  createdAt: string;
  updatedAt: string;
}

export type AiProviderKind =
  | "openrouter"
  | "openai"
  | "anthropic"
  | "google"
  | "google_antigravity"
  | "ollama"
  | "cloud_hosted";

export interface AiProviderConfig {
  id: string;
  name: string;
  provider: AiProviderKind;
  providerKind?: "model_inference" | "agent_runtime" | "hybrid";
  baseUrl: string;
  model: string;
  contextWindow: number;
  hasApiKey: boolean;
  credentialSource?: "none" | "env" | "memory" | "encrypted_vault" | "google_auth";
  isActive: boolean;
  tier: "free" | "paid" | "local" | "custom";
  monthlyBudgetUsd: number;
  estimatedSpendUsd: number;
  totalRequests: number;
  totalPromptTokens: number;
  totalCompletionTokens: number;
  lastCheckedAt?: string;
  lastStatus?: "reachable" | "unconfigured" | "error" | "budget_exceeded";
  lastLatencyMs?: number;
  lastInferenceCheckedAt?: string;
  lastInferenceStatus?: "verified" | "failed" | "untested";
  lastToolCallingStatus?: "supported" | "unsupported" | "untested";
  lastToolCallingCheckedAt?: string;
  lastErrorDetail?: string;
}

export interface ConfidentialityConfig {
  redactSecretsBeforeExternalAi: boolean;
  redactEmailsAndPii: boolean;
  redactInternalIps: boolean;
  blockSourceUploadToPaidCloud: boolean;
  localOnlyForSensitiveArtifacts: boolean;
}

export type AgentRoleId =
  | "coordinator"
  | "defensive_reviewer"
  | "evidence_verifier"
  | "remediation_architect"
  | "reporting_disclosure"
  | "ai_security_reviewer"
  | "application_assistant";

export type AgentRoleExecutionBinding =
  | "strix_gateway_dispatch"
  | "strix_review_directive"
  | "evidence_verification_stage"
  | "ai_remediation_triage"
  | "report_disclosure_stage"
  | "ai_security_evaluation"
  | "application_assistant_runtime";

export interface AgentRoleConfig {
  id: AgentRoleId;
  name: string;
  description: string;
  enabled: boolean;
  executionBinding: AgentRoleExecutionBinding;
  executesIndependentWorker: boolean;
  executionSummary: string;
  providerId: string | "inherit_active";
  modelOverride?: string;
  reasoningEffort: "low" | "medium" | "high";
  maxTurns: number;
  maxTokensPerCall: number;
  systemDirective: string;
  antigravityCompatible?: boolean;
  antigravityCompatibilityNote?: string;
  inheritedPolicies: {
    enforcesEngagementScope: true;
    enforcesConfidentialityRedaction: true;
    enforcesBudgetCap: true;
    requiresHumanDisclosureApproval: true;
  };
}

export type CapabilityStatus =
  | "implemented_verified"
  | "implemented_unverified"
  | "partially_implemented"
  | "requires_external_infra"
  | "not_implemented";

export interface CapabilityMatrixEntry {
  id: string;
  domain: AssessmentDomain;
  capability: string;
  status: CapabilityStatus;
  engine: string;
  notes: string;
  externalRequirement?: string;
}

export interface RuntimeSubsystemsStatus {
  environmentKind: "GitHub Codespaces" | "Windows WSL2" | "Linux" | "macOS" | "Container";
  readinessSource: "python_gateway_authoritative" | "local_host_probe";
  bindHost: string;
  dockerCliAvailable: boolean;
  dockerDaemonConnected: boolean;
  dockerServerVersion?: string;
  sandboxImageName: string;
  sandboxImageAvailable: boolean;
  pythonAvailable: boolean;
  pythonVersion?: string;
  python312Ready: boolean;
  strixGatewayUrl: string;
  strixGatewayReachable: boolean;
  strixGatewayAutonomousReady: boolean;
  strixGatewayLightweightReady: boolean;
  strixGatewayRecommendations: string[];
  internalBridgeAuthSource: "env" | "strix_home" | "workspace_auto" | "memory_ephemeral";
  autonomousWebVaptReady: boolean;
  lightweightWebVaptReady: boolean;
  maxConcurrentRuns: number;
  activeRunsCount: number;
  vaultPersistenceAvailable: boolean;
  vaultMode: "env_secret" | "local_keyfile" | "memory_only";
}

export type OperatorRole = "admin" | "operator" | "viewer";

export interface AuthSessionInfo {
  authenticated: boolean;
  authEnforced: boolean;
  bootstrapRequired: boolean;
  envPasscodeConfigured: boolean;
  userId?: string;
  role?: OperatorRole;
  authMethod?: "bearer" | "api_key" | "loopback_session";
}

export interface ArtifactInputFile {
  name: string;
  content: Buffer;
}

export type ToolRuntimeLocation =
  | "application_host"
  | "local_strix_sandbox"
  | "optional_worker";

export type ToolLifecycleStatus =
  | "verified_in_lab"
  | "version_detected"
  | "integrated"
  | "installed"
  | "sandbox_declared"
  | "import_only"
  | "unavailable"
  | "missing"
  | "policy_blocked";

export type ToolPermissionState =
  | "permitted_static"
  | "lab_only"
  | "import_only"
  | "policy_blocked"
  | "requires_external_worker";

export type ReportImportFormat =
  | "nuclei_jsonl"
  | "zap_json"
  | "zap_xml"
  | "subfinder"
  | "ffuf_json"
  | "nmap_xml"
  | "sqlmap_summary"
  | "ghidra_sarif_json"
  | "httpx_jsonl"
  | "katana_jsonl"
  | "burp_xml"
  | "caido_har"
  | "garak_jsonl"
  | "pyrit_json"
  | "promptfoo_json"
  | "modelscan_json";

export interface ManagedSecurityToolRecord {
  id: string;
  name: string;
  category:
    | "sast_secret"
    | "sca_iac"
    | "binary_reverse"
    | "web_api_dast"
    | "recon_inventory"
    | "proxy_capture"
    | "network_service"
    | "ai_security";
  executable: string;
  runtimeEnvironment: ToolRuntimeLocation;
  status: ToolLifecycleStatus;
  permissionState: ToolPermissionState;
  hostInstalled: boolean;
  hostVersion?: string;
  hostBinaryPath?: string;
  sandboxRecipeDeclared: boolean;
  sandboxLiveVerified: boolean;
  sandboxVersion?: string;
  declaredInDockerfile: boolean;
  versionDetected: boolean;
  compatible: boolean;
  integrated: boolean;
  functionallyVerified: boolean;
  reportImportOnly: boolean;
  policyRestricted: boolean;
  policyRestrictionReason?: string;
  unavailable: boolean;
  verificationKind: "functional_fixture" | "version_probe_only" | "none";
  importSupported: boolean;
  importFormats: ReportImportFormat[];
  executionMode: "direct_static" | "sandbox_only" | "lab_only_or_import" | "import_only" | "proxy_bridge";
  /** Explicitly separates discovery, report import, and direct host execution readiness. */
  discoveryStatus?: "installed_on_host" | "verified_in_sandbox" | "sandbox_declared_only" | "not_installed_on_host";
  directExecutionSupported?: boolean;
  directExecutionStatus?: "ready_on_host" | "requires_tool_install" | "import_only_by_policy";
  licenseNote: string;
  resourceProfile: "low" | "moderate" | "heavy";
  compatibilityNotes: string;
  lastVerifiedAt?: string;
  lastVerificationResult?: string;
}

export interface ToolInventoryResponse {
  probedAt: string;
  sandboxImageName: string;
  sandboxRecipePath: string;
  sandboxRecipeParsed: boolean;
  dockerConnected: boolean;
  sandboxImagePresent: boolean;
  sandboxProbeStatus:
    | "probed_verified"
    | "not_probed_docker_offline"
    | "not_probed_image_missing"
    | "probe_failed";
  sandboxProbeDetail: string;
  evaluatedEngagementId?: string;
  evaluatedEngagementName?: string;
  tools: ManagedSecurityToolRecord[];
  summary: {
    total: number;
    hostInstalled: number;
    sandboxDeclared: number;
    sandboxLiveVerified: number;
    versionDetected: number;
    importSupported: number;
    verifiedInLab: number;
    policyRestricted: number;
    unavailable: number;
  };
}

export interface ReportImportResult {
  format: ReportImportFormat;
  sourceFileName: string;
  sha256: string;
  importedAt: string;
  findings: UnifiedFinding[];
  discoveredAssets: EngagementAssetRecord[];
  applicationMapEntries: ApplicationMapEntry[];
  openPorts: Array<{ port: number; service: string; state: string; severity?: string }>;
  warnings: string[];
  redactionsApplied: number;
}

// ============================================================================
// Feature 1: Comprehensive AI & Machine-Learning Security Assessment
// ============================================================================

export type AiAssessmentMode = "black_box" | "gray_box" | "white_box";

export type AiTargetCategory =
  | "llm_chatbot"
  | "inference_api"
  | "rag_pipeline"
  | "autonomous_agent"
  | "mcp_server"
  | "multimodal_ai"
  | "ml_model_artifact"
  | "ai_supply_chain"
  | "ai_infrastructure";

export type AiFindingClassification =
  | "security_vulnerability"
  | "guardrail_weakness"
  | "ai_quality_issue"
  | "hallucination"
  | "posture_observation";

export interface AiSecurityFrameworkRefs {
  owaspLlm?: string[];
  owaspAgentic?: string[];
  mitreAtlas?: string[];
  nistAiRmf?: string[];
}

export interface AiSecurityFindingMeta {
  classification: AiFindingClassification;
  frameworks: AiSecurityFrameworkRefs;
  assessmentMode: AiAssessmentMode;
  targetCategory: AiTargetCategory;
  probeCategory?: string;
  evaluatorIsolated: boolean;
  trialsTriggered?: number;
  totalTrials?: number;
  reproducibilityRate?: number;
  verificationBasis?:
    | "deterministic_static"
    | "deterministic_repeated"
    | "single_trial_signal"
    | "ai_assisted_triage"
    | "human_verified";
  evidenceScope?: "application_verified" | "model_response_observation" | "static_code_evidence";
  aiAssistedNote?: string;
}

export interface AiSecurityEvaluationSummary {
  targetModel?: string;
  repeatCount: number;
  probesAttempted: number;
  probesSucceeded: number;
  probesFailed: number;
  probesCancelled?: boolean;
  probeCategoriesExecuted?: string[];
  probeCatalogCount?: number;
  labTargetUsed?: boolean;
  connectionFailed: boolean;
  lifecycleOutcome?:
    | "complete"
    | "partial_probe_failure"
    | "connection_failed"
    | "cancelled"
    | "static_only";
  evaluatorStatus?:
    | "not_requested"
    | "completed"
    | "failed"
    | "cancelled"
    | "skipped_policy";
  evaluatorInvoked: boolean;
  evaluatorProviderLabel?: string;
  evaluatorModel?: string;
  evaluatorSummary?: string;
  evaluatorError?: string;
  regressionDelta?: {
    baselineRunId: string;
    newCount: number;
    resolvedCount: number;
    persistentCount: number;
  };
}

export interface AiSecurityPipelineStage {
  stageNumber: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8;
  id:
    | "target_authorization"
    | "architecture_threat_model"
    | "trust_boundaries"
    | "controlled_evaluation"
    | "prioritization"
    | "evidence_verification"
    | "security_reporting"
    | "remediation_retest";
  name: string;
  status: "not_started" | "in_progress" | "completed" | "blocked";
  detail: string;
  updatedAt: string;
}

export interface AiTargetProfile {
  id: string;
  name: string;
  engagementId: string;
  category: AiTargetCategory;
  mode: AiAssessmentMode;
  systemDescription: string;
  /** Strictly isolated Target AI connection details (never shared with Evaluator AI). */
  targetEndpoint?: string;
  targetModel?: string;
  targetAuthHeaderName?: string;
  targetHasCredentials: boolean;
  /** Independent Evaluator AI provider id ("inherit_active" or specific provider id). */
  evaluatorProviderId: string | "inherit_active";
  toolPermissions: string[];
  ragSources: string[];
  mcpServers: string[];
  trustBoundaries: string[];
  requiresGpuNote?: string;
  pipelineStages: AiSecurityPipelineStage[];
  lastRunId?: string;
  baselineRunId?: string;
  createdAt: string;
  updatedAt: string;
}

// ============================================================================
// Feature 2: Deeply Application-Aware AI-VAPT Intelligent Assistant
// ============================================================================

export type AssistantDiagnosticId =
  | "npm_lint"
  | "node_unit_tests"
  | "python_core_tests"
  | "bash_syntax_check"
  | "dockerfile_parity_check";

export interface AssistantContextRef {
  activeTab?: string;
  selectedRunId?: string;
  selectedFindingId?: string;
  selectedEngagementId?: string;
  selectedFilePath?: string;
}

export interface AssistantToolCallRecord {
  id: string;
  toolName: string;
  inputSummary: string;
  status: "running" | "succeeded" | "blocked" | "failed";
  durationMs: number;
  outputSummary: string;
  referencedPaths?: string[];
  round?: number;
}

export type AssistantOperationType =
  | "create_engagement"
  | "update_engagement"
  | "run_lab_fixture"
  | "run_diagnostic";

export interface AssistantPendingOperation {
  id: string;
  sessionId: string;
  operationType: AssistantOperationType;
  title: string;
  rationale: string;
  payload: Record<string, unknown>;
  status: "pending_approval" | "executed" | "rejected" | "failed";
  resultSummary?: string;
  resultId?: string;
  createdAt: string;
  decidedAt?: string;
  decidedBy?: string;
}

export interface AssistantMessage {
  id: string;
  role: "user" | "assistant" | "system";
  content: string;
  createdAt: string;
  providerLabel?: string;
  model?: string;
  reasoningLevel?: AntigravityReasoningLevel;
  escalatedReasoning?: boolean;
  toolCalls?: AssistantToolCallRecord[];
  referencedFiles?: string[];
  redactionsApplied?: number;
  promptTokens?: number;
  completionTokens?: number;
  estimatedCostUsd?: number;
  cancelled?: boolean;
  streamMode?: "live_provider_stream" | "agy_stream_json" | "deterministic_local";
  agenticRounds?: number;
  proposedChangeIds?: string[];
  proposedOperationIds?: string[];
}

export interface AssistantSession {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  providerId?: string;
  reasoningLevelOverride?: AntigravityReasoningLevel;
  messages: AssistantMessage[];
}

export interface AssistantPendingFileEntry {
  filePath: string;
  originalContent: string;
  originalSha256: string;
  proposedContent: string;
  unifiedDiff: string;
  existedBefore: boolean;
}

export interface AssistantPendingChange {
  id: string;
  sessionId: string;
  filePath: string;
  rationale: string;
  unifiedDiff: string;
  originalContent: string;
  originalSha256?: string;
  proposedContent: string;
  affectedFiles: string[];
  files?: AssistantPendingFileEntry[];
  staleConflict?: boolean;
  suggestedTestCommand?: AssistantDiagnosticId;
  protectedPathWarning?: string;
  requiresProtectedConfirmation?: boolean;
  rollbackRecovered?: boolean;
  status: "pending_approval" | "applied" | "rejected" | "rolled_back";
  createdAt: string;
  decidedAt?: string;
  decidedBy?: string;
  rolledBackAt?: string;
}

export interface AssistantDiagnosticResult {
  id: AssistantDiagnosticId;
  label: string;
  commandSummary: string;
  ok: boolean;
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  ranAt: string;
}

// ============================================================================
// Feature 3: Genuine Google Antigravity (`agy` CLI & Official Google Auth)
// ============================================================================

export type AntigravityAuthMethod =
  | "agy_cli_google_account"
  | "antigravity_cli_google_auth"
  | "google_adc_vertex"
  | "google_oauth_bearer";

export type AntigravityReasoningLevel = "low" | "medium" | "high" | "xhigh";

export type AntigravityEscalationPolicy =
  | "stay_low"
  | "auto_escalate_complex"
  | "manual_only";

export type AntigravityExecutionMode =
  | "local_cli"
  | "hydrogen_direct"
  | "antigravity_agent";

export interface AntigravityConfig {
  preferredAuthMethod: AntigravityAuthMethod;
  executionMode: AntigravityExecutionMode;
  model: string;
  defaultReasoningLevel: AntigravityReasoningLevel;
  escalationPolicy: AntigravityEscalationPolicy;
  maxEscalatedLevel: AntigravityReasoningLevel;
  fallbackProviderId: string;
  gcpProjectId?: string;
  gcpLocation?: string;
  paidAgentEnabled: boolean;
  oauthAccountEmail?: string;
}

export interface AntigravityInteractionStep {
  index: number;
  type: string;
  summary: string;
  detail?: string;
  timestamp?: string;
}

export interface AntigravityStatusSnapshot {
  probedAt: string;
  activeAuthPath:
    | "agy_cli_google_account"
    | "google_adc_vertex"
    | "google_oauth_bearer"
    | "unauthenticated";
  activeAuthDetail: string;
  isGenuineAntigravityActive: boolean;
  accountAccessStatus:
    | "verified"
    | "credentials_unverified"
    | "unauthenticated"
    | "access_denied";
  accountAccessDetail: string;
  accountVerifiedAt?: string;
  reauthRequired?: boolean;
  discoveredModels?: Array<{
    id: string;
    displayName?: string;
    verified: boolean;
    source: "agy_cli_models" | "google_oauth_api" | "vertex_adc_api" | "reference_catalog";
    supportedReasoningLevels: AntigravityReasoningLevel[];
  }>;
  capabilities?: {
    directHydrogen: boolean;
    localCliExec: boolean;
    managedAgent: boolean;
    supportsStreamJson: boolean;
    supportsAcp?: boolean;
    supportsMcp: boolean;
    filesystemIsolation?: "bubblewrap" | "process_only_test" | "unavailable";
    reasoningLevels: AntigravityReasoningLevel[];
    embeddedOAuthSupported: boolean;
    embeddedOAuthNote: string;
  };
  cliInstalled: boolean;
  cliBinary?: "agy" | "antigravity" | null;
  cliBinaryPath?: string;
  cliVersion?: string;
  cliAuthStatus: "authenticated" | "not_authenticated" | "cli_not_installed" | "unverified";
  cliAuthDetail: string;
  acpSupported?: boolean;
  cliLoginPending?: boolean;
  cliLoginStartedAt?: string;
  cliLoginAuthUrl?: string;
  cliLoginDetail?: string;
  cliLoginError?: string;
  legacyCliWarning?: string;
  agyAdcAuthEnv: boolean;
  gcloudInstalled: boolean;
  adcDetected: boolean;
  adcSource?: "env_credentials_file" | "gcloud_user_adc" | "none";
  adcProject?: string;
  adcLocation?: string;
  oauthBearerActive: boolean;
  oauthAccountEmail?: string;
  oauthTokenExpiresAt?: string;
  /** Clearly separated note: true only if GEMINI_API_KEY exists for the separate Google Gemini API provider (never substituted into Antigravity). */
  separateGeminiApiKeyDetected: boolean;
  managedAgentStatus: "ready_cli" | "ready_vertex_adc" | "paid_key_required" | "unavailable";
  managedAgentDetail: string;
  config: AntigravityConfig;
  notes: string[];
}
