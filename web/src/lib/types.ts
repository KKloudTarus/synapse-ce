// Clean front-end types. The Go API mixes PascalCase (domain structs) and
// lowercase (DTOs) JSON keys; api.ts normalizes everything to these shapes.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown'
export type Verdict = 'allow' | 'warn' | 'deny'
export type LicenseCategory =
  | 'permissive'
  | 'weak-copyleft'
  | 'copyleft'
  | 'proprietary'
  | 'unknown'

export interface ScopeTarget {
  kind: string
  value: string
}

export interface Blackout {
  from: string // RFC3339
  to: string // RFC3339
}

// RoE – rules of engagement the execution gate enforces. Empty
// allowedToolClasses means no tool-class restriction (all allowed).
export interface RoE {
  allowedToolClasses: string[]
  blackouts: Blackout[]
}

/**
 * One optional subsystem this deployment either switched on or left off.
 *
 * Wire shape: `capabilityView` in internal/adapter/httpapi/capability_handler.go.
 * `switch` is the name of the `SYNAPSE_*` variable an operator sets, never its value.
 * `requires` lists the keys of capabilities this one needs, so an enabled switch that still
 * yields a disabled subsystem can be explained.
 */
export interface Capability {
  key: string
  name: string
  enabled: boolean
  switch: string
  requires: string[]
  /** Options an enabled capability offers, e.g. the notification channel types. */
  values: string[]
  /** Not shipped in this build: always disabled, and `switch` is empty. */
  planned: boolean
  /**
   * What the server observed, separate from `enabled` (configuration). Absent on a server built
   * before readiness was reported; callers then fall back to `enabled`.
   */
  readiness?: CapabilityReadiness
  /**
   * Availability of each kind of work behind the subsystem, from the routes this server registered.
   * Empty when the server reports none (an older server, or a subsystem without operations).
   */
  operations?: CapabilityOperation[]
}

export type CapabilityOperationKey = 'history' | 'verification' | 'execution'
export type CapabilityOperationState = 'available' | 'unavailable' | 'unknown'

export interface CapabilityOperation {
  key: CapabilityOperationKey
  state: CapabilityOperationState
  /** Closed-set code from the server; empty when available. */
  reason: string
}

/** Wire shape: `readinessView` in internal/adapter/httpapi/capability_handler.go. */
export interface CapabilityReadiness {
  state: 'available' | 'unavailable' | 'unknown'
  source: 'configuration' | 'this_process' | 'none'
  reason: string
  /** RFC 3339 time of the observation; empty when there is none. */
  observedAt: string
  /** Seconds since `observedAt` when the catalog was read; null when there is no observation. */
  observedAgeSeconds: number | null
}

/** Offensive rules of engagement. riskCeiling is '' | 'low' | 'medium' | 'high' | 'prohibited'. */
export interface OffensiveRoe {
  customerContact: string
  emergencyContact: string
  riskCeiling: string
  exclusionsChecked: boolean
}

export interface Engagement {
	assessmentProjectId?: string
  id: string
  name: string
  client: string
  status: string
  inScope: ScopeTarget[]
  outOfScope: ScopeTarget[]
  authorizedFrom: string | null
  authorizedTo: string | null
  roe: RoE
  liveReconEnabled: boolean
  /** Offensive rules of engagement the governance policy requires before emulation / exploitation.
   *  Always populated by mapEngagement from the API; optional here so lightweight fixtures may omit it. */
  offensiveRoe?: OffensiveRoe
  requiresExplicitExecutionAuthorization?: boolean
  createdAt: string | null
  businessAssetId: string
  /** List-view enrichment. Absent unless the API includes it; the Engagements
   *  table and its sort fall back to createdAt / zero when missing. */
  findingsCount?: EngagementFindingsCount
  /** List-view enrichment; see findingsCount. */
  lastScanDate?: string | null
  /** Status of the latest scan job (running, succeeded, failed); present with lastScanDate. */
  lastScanStatus?: string
  /** Recorded stage of that job. A running job at stage "queued" has not been claimed by a worker. */
  lastScanStage?: string
  /** Delivery state of that job while it runs; absent on finished scans and older servers. */
  lastScanQueueState?: HostScan['queueState']
}

export interface EngagementFindingsCount {
  total: number
  critical: number
  high: number
  medium: number
  low: number
}

export interface CreateEngagementInput {
	assessmentProjectId?: string
  name: string
  client: string
  inScope: ScopeTarget[]
  outOfScope: ScopeTarget[]
  authorizedFrom?: string // RFC3339
  authorizedTo?: string // RFC3339
  timezone?: string // IANA
  assetId?: string
}

export interface UploadedSourcePackage {
  versionId?: string
  reusedFromVersionId?: string
  associatedBy?: string
  associatedAt?: string | null
  filename: string
  size: number
  sha256: string
  target: string
  uploadedBy: string
  uploadedAt: string | null
}

export type AssessmentCycleBoundaryKind = 'standalone' | 'asset' | 'project' | 'asset_project'
export type AssessmentCycleStatus = 'open' | 'completed' | 'archived'
export type AssessmentStatus = 'draft' | 'active' | 'completed' | 'archived'
export type AssessmentCycleReviewState = 'needs_review' | 'verified' | 'clear'
export type AssessmentCycleChangePresence = 'new' | 'reopened'
export type AssessmentCycleScanStaleness = 'fresh' | 'stale' | 'missing'

export interface AssessmentCycleListFilters {
  status?: AssessmentCycleStatus
  boundaryKind?: AssessmentCycleBoundaryKind
  assessmentStatus?: AssessmentStatus
  selectedHeadAssessmentId?: string
  assessmentType?: AssessmentCycleMember['assessmentType']
  producer?: string
  findingKind?: string
  reviewState?: AssessmentCycleReviewState
  changePresence?: AssessmentCycleChangePresence
  changeSeverity?: Extract<Severity, 'critical' | 'high'>
  scanStaleness?: AssessmentCycleScanStaleness
  search?: string
  cursor?: string
  limit?: number
}

export interface AssessmentCycleMember {
  plannedDate?: string
	assessmentStatus?: Engagement['status']
  assessmentId: string
  assessmentType: 'initial' | 'retest'
  predecessorAssessmentId: string
  retestNumber: number
  relationshipVersion: number
  createdAt: string
  createdBy: string
  archivedAt: string | null
}

export interface AssessmentCycle {
  id: string
  name: string
  boundaryKind: AssessmentCycleBoundaryKind
  businessAssetId: string
  projectId: string
  status: AssessmentCycleStatus
  rootAssessmentId: string
  selectedHeadAssessmentId: string
  activeClosureManifestId?: string
  activeClosureCycleVersion?: number
  nextRetestNumber: number
  version: number
  createdAt: string
  updatedAt: string
  createdBy: string
  updatedBy: string
}

export interface AssessmentCycleDetail {
  cycle: AssessmentCycle
  members: AssessmentCycleMember[]
  branchHeads: AssessmentCycleMember[]
}

export interface AssessmentLifecycle extends AssessmentCycleDetail {
  assessmentId: string
}

export type AssessmentRelationshipChangeCommand = 'reparent_within_cycle' | 'select_head'

export interface AssessmentRelationshipChangeRequest {
  command: AssessmentRelationshipChangeCommand
  assessmentId?: string
  newPredecessorAssessmentId?: string
  selectedHeadAssessmentId?: string
}

export interface AssessmentRelationshipImpact {
  memberIds: string[]
  snapshotIds: string[]
  identityIds: string[]
  comparisonIds: string[]
  projectionIds: string[]
}

export interface AssessmentRelationshipPreview {
  cycleId: string
  command: AssessmentRelationshipChangeCommand
  assessmentId: string
  oldPredecessorAssessmentId: string
  newPredecessorAssessmentId: string
  oldSelectedHeadAssessmentId: string
  newSelectedHeadAssessmentId: string
  descendantAssessmentIds: string[]
  impact: AssessmentRelationshipImpact
  locks: string[]
  reasonRequired: boolean
  commitAllowed: boolean
  cycleVersion: number
  expiresAt: string
  previewToken: string
}

export interface AssessmentRelationshipCommitResult {
  cycle: AssessmentCycle
  replacedComparisonIds: string[]
  replacementComparisonIds: string[]
}

export type AssessmentClosureLifecycle = 'building' | 'active' | 'superseded'

export interface AssessmentClosureBlocker {
  id: string
  code: string
  message: string
  overrideable: boolean
  overridden: boolean
}

export interface AssessmentClosureWarning {
  code: string
  message: string
}

export interface AssessmentClosureCoverageDecision {
  snapshotId: string
  dimensionId: string
  state: AssessmentSnapshotCoverageState
  reasonCode: string
  waived: boolean
}

export interface AssessmentClosureCoverageDecisions {
  initial: AssessmentClosureCoverageDecision[]
  final: AssessmentClosureCoverageDecision[]
}

export interface AssessmentClosurePathMember {
  pathPosition: number
  assessmentId: string
  assessmentType: AssessmentCycleMember['assessmentType']
  retestNumber: number
  relationshipVersion: number
  snapshotId: string
}

export interface AssessmentClosureReference {
  kind: string
  id: string
  version: number
  contentHash: string
  expiresAt: string | null
  metadata: unknown
}

export interface AssessmentClosureBranchState {
  assessmentId: string
  relationshipVersion: number
  archived: boolean
}

export interface AssessmentClosureScopeProfileChange {
  assessmentId: string
  kind: string
  summary: string
}

export interface AssessmentClosurePolicyResult {
  policyVersion: string
  blockers: AssessmentClosureBlocker[]
  warnings: AssessmentClosureWarning[]
  coverageDecisions: AssessmentClosureCoverageDecisions
  commitAllowed: boolean
}

export interface AssessmentClosurePreviewInput {
  reason: string
  overrideBlockerIds: string[]
  overrideReason: string
}

export interface AssessmentClosurePreview {
  cycleId: string
  cycleVersion: number
  manifestVersion: number
  finalAssessmentId: string
  path: AssessmentClosurePathMember[]
  nonFinalBranches: AssessmentClosureBranchState[]
  initialSnapshotId: string
  finalSnapshotId: string
  comparisonId: string
  policy: AssessmentClosurePolicyResult
  references: AssessmentClosureReference[]
  scopeProfileChanges: AssessmentClosureScopeProfileChange[]
  rendererContractVersion: string
  expiresAt: string
  previewToken: string
}

export interface AssessmentClosureManifest {
  id: string
  cycleId: string
  manifestVersion: number
  lifecycle: AssessmentClosureLifecycle
  cycleVersion: number
  rootAssessmentId: string
  finalAssessmentId: string
  initialSnapshotId: string
  finalSnapshotId: string
  comparisonId: string
  initialSnapshotHash: string
  finalSnapshotHash: string
  comparisonHash: string
  canonicalInputHash: string
  contentHash: string
  policyVersion: string
  algorithmVersion: string
  fingerprintVersion: string
  riskVersion: string
  rendererContractVersion: string
  coverageDecisions: AssessmentClosureCoverageDecisions
  scopeProfileChanges: AssessmentClosureScopeProfileChange[]
  overrideBlockerIds: string[]
  nonFinalBranches: AssessmentClosureBranchState[]
  path: AssessmentClosurePathMember[]
  references: AssessmentClosureReference[]
  reason: string
  overrideReason: string
  asOfAt: string
  createdAt: string
  createdBy: string
  sealedAt: string | null
  sealedBy: string
  supersededAt: string | null
}

export interface AssessmentClosureCommitResult {
  cycle: AssessmentCycle
  manifest: AssessmentClosureManifest
  reportJobId: string
}

export interface AssessmentReopenPreview {
  cycleId: string
  cycleVersion: number
  manifest: AssessmentClosureManifest
  impact: string
  expiresAt: string
  previewToken: string
}

export interface AssessmentReopenCommitResult {
  cycle: AssessmentCycle
  supersededManifest: AssessmentClosureManifest
}

export interface AssessmentCycleSummary extends AssessmentCycle {
  memberCount: number
  activeBranchCount: number
  latestAssessmentId: string
  latestRetestNumber: number
  members: AssessmentCycleMember[]
  membersNextCursor: string
  rootSnapshotId: string
  currentSnapshotId: string
  comparisonId: string
  comparisonStatus: AssessmentComparisonStatus | ''
  comparisonSummary: AssessmentComparisonSummary | null
  activeClosureManifestId: string
  selectedHeadLastScanAt: string | null
  scanStaleness: AssessmentCycleScanStaleness
}

export interface AssessmentCyclePage {
  items: AssessmentCycleSummary[]
  nextCursor: string
  migrationPending: AssessmentCycleMigrationPending[]
  migrationPendingTotal: number
}

export interface AssessmentCycleMemberPage {
  items: AssessmentCycleMember[]
  nextCursor: string
}

export interface AssessmentCycleMigrationPending {
  assessmentId: string
  name: string
  status: string
  boundaryKind: AssessmentCycleBoundaryKind
  businessAssetId: string
  updatedAt: string
}

export type AssessmentRelationshipStatus = 'open' | 'confirmed' | 'rejected' | 'dismissed' | 'expired'
export type AssessmentRelationshipConfidence = 'medium' | 'high'
export type AssessmentRelationshipDecisionAction = 'confirm' | 'reject' | 'dismiss'
export type AssessmentRelationshipSignalKind =
  | 'exact_frozen_boundary'
  | 'explicit_imported_reference'
  | 'trusted_manifest_compatible'
  | 'deterministic_finding_overlap'

export interface AssessmentRelationshipSignal {
  kind: AssessmentRelationshipSignalKind
  evidenceHash: string
  matchCount: number
  scoreMilli: number
  schemaVersion: number
}

export interface AssessmentRelationshipDecision {
  id: string
  action: AssessmentRelationshipDecisionAction
  actor: string
  reason: string
  version: number
  createdAt: string
}

export interface AssessmentRelationshipRepairPlan {
  id: string
  inputHash: string
  planHash: string
  body: Record<string, unknown>
  createdBy: string
  createdAt: string
}

export interface AssessmentRelationshipCandidate {
  id: string
  predecessorCycleId: string
  predecessorAssessmentId: string
  predecessorRelationshipVersion: number
  predecessorSnapshotId: string
  successorCycleId: string
  successorAssessmentId: string
  successorRelationshipVersion: number
  successorSnapshotId: string
  boundaryKeyHash: string
  signals: AssessmentRelationshipSignal[]
  inputHash: string
  confidence: AssessmentRelationshipConfidence
  status: AssessmentRelationshipStatus
  version: number
  expiresAt: string
  createdBy: string
  createdAt: string
  decision?: AssessmentRelationshipDecision
  repairPlan?: AssessmentRelationshipRepairPlan
}

export interface CreateAssessmentRetestInput {
  source?: File
  sourceStrategy?: 'reuse_current' | 'upload_new'
  sourceVersionId?: string
  plannedDate?: string
  name?: string
  predecessorAssessmentId?: string
  scopeStrategy?: 'copy' | 'empty'
  profileStrategy?: 'none'
  authorizedFrom?: string
  authorizedTo?: string
  timezone?: string
  roe?: RoE
  idempotencyKey?: string
}

export interface CreateAssessmentRetestResponse {
  engagement: Engagement
  cycle: AssessmentCycle
  member: AssessmentCycleMember
  inheritanceDiff: { scope: 'copy' | 'empty'; authorization: 'explicit_only'; roe: 'explicit_only'; scannerProfile: 'none' }
  warnings: Array<'authorization_not_inherited' | 'roe_not_inherited' | 'scanner_profile_not_inherited'>
  sourceSelection?: {
    strategy: 'reuse_current' | 'upload_new'
    versionId: string
    filename: string
    size: number
    sha256: string
    reusedFromVersionId?: string
    sourceAssessmentId?: string
  }
}

export type AssessmentSnapshotLifecycle = 'finalized' | 'superseded'
export type AssessmentSnapshotProvenance = 'native' | 'legacy'
export type AssessmentSnapshotCoverageState = 'complete' | 'partial' | 'unknown'
export type AssessmentSnapshotTargetKind = 'repository' | 'oci' | 'host' | 'url' | 'cloud_resource'
export type AssessmentSnapshotVersionKind = 'tool' | 'scanner' | 'profile' | 'rule_pack' | 'advisory_database' | 'correlation' | 'schema'

export interface AssessmentSnapshotBoundary {
  boundaryKind: AssessmentCycleBoundaryKind
  businessAssetId: string
  projectId: string
}

export interface AssessmentSnapshotLaneReference {
  laneKey: string
  manifestHash: string
}

export interface AssessmentSnapshotRunReference {
  runId: string
  manifestHash: string
  laneReferences: AssessmentSnapshotLaneReference[]
}

export interface AssessmentSnapshotTarget {
  kind: AssessmentSnapshotTargetKind
  schemaVersion: number
  canonical: string
  evaluatedRevision: string
}

export interface AssessmentSnapshotVersion {
  kind: AssessmentSnapshotVersionKind
  name: string
  version: string
  digest: string
}

export interface AssessmentSnapshotDimension {
  runId: string
  laneKey: string
  laneManifestHash: string
  producer: string
  findingKind: string
  target: AssessmentSnapshotTarget
  state: AssessmentSnapshotCoverageState
  reasonCode: string
  includedScope: string[]
  excludedScope: string[]
  versions: AssessmentSnapshotVersion[]
}

export interface AssessmentSnapshot {
  id: string
  cycleId: string
  assessmentId: string
  snapshotNumber: number
  lifecycle: AssessmentSnapshotLifecycle
  provenance: AssessmentSnapshotProvenance
  boundary: AssessmentSnapshotBoundary
  runReferences: AssessmentSnapshotRunReference[]
  dimensions: AssessmentSnapshotDimension[]
  schemaVersion: number
  contentHash: string
  createdAt: string
  createdBy: string
  finalizedAt: string
  finalizedBy: string
  supersededAt: string | null
  supersededBy: string
}

export interface AssessmentSnapshotRunSelection {
  runId: string
  laneKeys?: string[]
}

export interface FinalizeAssessmentSnapshotInput {
  selectedRuns: AssessmentSnapshotRunSelection[]
  expectedDefaultVersion: number
  idempotencyKey?: string
}

export interface FinalizeAssessmentSnapshotResponse {
  snapshot: AssessmentSnapshot
  defaultVersion: number
}

export interface AssessmentSnapshotListResponse {
  items: AssessmentSnapshot[]
  nextCursor: string
  defaultSnapshotId: string
  defaultVersion: number
}

export type AssessmentComparisonMode = 'lifecycle' | 'neutral_diff'
export type AssessmentComparisonScope = 'vulnerability' | 'security' | 'all'
export type AssessmentComparisonStatus = 'queued' | 'generating' | 'complete' | 'needs_review' | 'failed' | 'superseded'
export type AssessmentComparisonPresence = 'new' | 'still_detected' | 'not_detected_under_comparable_coverage' | 'not_evaluated' | 'reopened' | 'needs_review'
export type AssessmentComparisonNeutralPresence = 'only_in_a' | 'both' | 'only_in_b' | 'needs_review'
export type AssessmentComparisonChangeFlag = 'severity_increased' | 'severity_decreased' | 'component_version_changed' | 'location_changed' | 'reachability_changed' | 'evidence_changed' | 'scanner_changed' | 'rule_profile_changed' | 'advisory_changed'
export type AssessmentComparisonCoverage = 'comparable' | 'partially_comparable' | 'not_comparable'

export interface AssessmentComparisonSeverityCounts {
  critical: number
  high: number
  medium: number
  low: number
  info: number
  unknown: number
}

export interface AssessmentComparisonRatio {
  numerator: number
  denominator: number
  naReason: string
}

export interface AssessmentComparisonSummary {
  comparisonId: string
  baselineSnapshotId: string
  currentSnapshotId: string
  riskModelVersion: number
  fixedRate: AssessmentComparisonRatio
  countReduction: AssessmentComparisonRatio
  riskReduction: AssessmentComparisonRatio
  fixedCount: number
  baselineCount: number
  currentCount: number
  baselineRisk: number
  currentRisk: number
  newCount: number
  reopenedCount: number
  stillDetectedCount: number
  notEvaluatedCount: number
  reviewCount: number
  newRisk: number
  reopenedRisk: number
  baselineSeverity: AssessmentComparisonSeverityCounts
  currentSeverity: AssessmentComparisonSeverityCounts
}

export interface AssessmentComparisonObservation {
  severity: Severity
  componentVersion: string
  location: string
  reachability: string
  evidenceDigest: string
  scanner: { scanRunId: string; laneKey: string; toolName: string; toolVersion: string; ruleId: string }
  observedAt: string
}

export interface AssessmentComparison {
  id: string
  cycleId: string
  baselineSnapshotId: string
  currentSnapshotId: string
  mode: AssessmentComparisonMode
  inputHash: string
  algorithmVersion: number
  fingerprintVersion: number
  riskModelVersion: number
  coveragePolicyVersion: number
  status: AssessmentComparisonStatus
  version: number
  attempts: number
  failureCode: string
  contentHash: string
  summary: AssessmentComparisonSummary
  createdAt: string
  updatedAt: string
  completedAt: string | null
  supersededAt: string | null
  supersededBy: string
}

export interface AssessmentComparisonItem {
  id: string
  position: number
  identityId: string
  producerKind: string
  findingKind: string
  targetCanonical: string
  baselineObservationId: string
  currentObservationId: string
  baselineObservation: AssessmentComparisonObservation | null
  currentObservation: AssessmentComparisonObservation | null
  presence?: AssessmentComparisonPresence
  neutralPresence?: AssessmentComparisonNeutralPresence
  changeFlags: AssessmentComparisonChangeFlag[]
  coverageDecision: AssessmentComparisonCoverage | ''
  matchMethods: string[]
  verificationId: string
  verificationState: string
  fixedBasis: '' | 'comparable_absence' | 'explicit_verification'
  baselineActionable: boolean
  currentActionable: boolean
  comparableBaseline: boolean
  baselineRiskMilli: number
  currentRiskMilli: number
  reviewCandidateIds: string[]
  reviewCandidates: AssessmentComparisonReviewCandidate[]
}

export interface AssessmentComparisonReviewCandidate {
  id: string
  sourceObservationIds: string[]
}

export interface AssessmentComparisonItemPage {
  items: AssessmentComparisonItem[]
  nextCursor: string
}

export interface AssessmentComparisonReviewResult {
  overrideEventId: string
  supersededComparisonId: string
  replacementComparisonId: string
  replacementStatus: AssessmentComparisonStatus
}

export type BusinessAssetType = 'product' | 'application' | 'system' | 'business_service'
export type BusinessAssetCriticality = 'critical' | 'high' | 'medium' | 'low'
export type BusinessAssetLifecycle = 'draft' | 'active' | 'decommissioning' | 'retired'
export interface BusinessAsset { id:string; key:string; name:string; description:string; type:BusinessAssetType; criticality:BusinessAssetCriticality; lifecycle:BusinessAssetLifecycle; owner:string; metadata:Record<string,string>; version:number; createdAt:string|null; updatedAt:string|null; posture?:string; postureExplanation?:string }
export interface BusinessAssetInput { key?:string; name:string; description:string; type:BusinessAssetType; criticality:BusinessAssetCriticality; lifecycle?:BusinessAssetLifecycle; owner:string; metadata?:Record<string,string>; version?:number }
/** Estate-wide Asset counts per criticality, answered by one database aggregate. */
export interface BusinessAssetCounts {
  byCriticality: { critical: number; high: number; medium: number; low: number }
  total: number
}

export interface BusinessAssetPage { items:BusinessAsset[]; total:number; limit:number; offset:number }
export interface AssetMembership { componentId:string; role:'primary'|'supporting'|'dependency'; provenance:string }
export interface TechnicalAsset { id:string; kind:string; key:string; name:string; attributes:Record<string,string> }
export type AssetCoverageVerdict = 'covered'|'stale'|'not_assessed'|'unknown'|'excluded'|'failed'|'partial'|'unauthorized'
export interface AssetCoverageRow { kind:string; componentId:string; name:string; verdict:AssetCoverageVerdict; engagementId:string; lastAssessed:string|null; freshnessTargetDays:number }
export interface AssetCoverage { rows:AssetCoverageRow[]; counts:Partial<Record<AssetCoverageVerdict,number>>; freshnessTargetDays:number }
export interface AssetPosture { rating:string; explanation:string; findingCounts:Record<string,number>; coverageCounts:Partial<Record<AssetCoverageVerdict,number>> }
export interface AssetFindingProvenance { toolName:string; toolVersion:string; ruleId:string; sourceDigest:string; ingestedBy:string; ingestedAt:string|null }
export interface AssetReachabilityEvidence { judgmentId:string; state:ReachabilityState; tier:ReachabilityTier; confidence:number; path:string[]; status:string; observedAt:string|null }
export interface AssetReachability { state:ReachabilityState; tier:ReachabilityTier; confidence:number; path:string[]; status:string; source:string; reasons?:string[]; history:AssetReachabilityEvidence[] }
export interface AssetFinding { finding:Finding; external:boolean; canSelfPromote?:boolean; suppressedByTool:boolean; provenance?:AssetFindingProvenance; reachability:AssetReachability; engagementId:string; engagementName:string }
export interface AssetHistoryItem { engagementId:string; name:string; status:string; authorizedFrom:string|null; authorizedTo:string|null; scopeCount:number; findingCount:number; retestCount:number; updatedAt:string }

export type FindingKind =
  | ''
  | 'sca'
  | 'recon'
  | 'exploitation'
  | 'manual'
  | 'sast'
  | 'secret'
  | 'misconfig'
  | 'cloud_posture'
  | 'dast'
  | 'threat'
  | 'hypothesis'
  | 'quality'
  | 'reliability'
  | 'external'
  | (string & {})

export interface Finding {
  id: string
  engagementId: string
  title: string
  description: string
  severity: Severity
  cvssVector: string
  cwe: string
  status: string
  dedupKey: string
  kev: boolean
  riskScore: number
  class: string // 'third_party' | 'first_party_historical'
  scope: string
  reachability: string
  impact: string
  priority: number
  assignee: string
  assigneeUserId?: string // null/omitted when a legacy label is ambiguous or unmatched
  version: number // optimistic-concurrency token
  kind: FindingKind // external is a reader-only origin; native writers never persist it
  evidenceScore: number // 0-100; exploitation findings need >= 75 to be reportable
  proposedBy: string // for an agent-proposed exploitation finding, e.g. "agent:<sid>"
  complianceControls: ComplianceControl[] // curated regulatory/standard controls the CWE maps to
  directBumps?: string[] // minimal set of direct dependencies to upgrade to remove a transitive vuln (D3.8)
  publicExploit?: boolean // a public exploit is known to exist for this vuln (D1.3, triage signal)
  epssPercentile?: number // EPSS score's rank among all scored CVEs, 0..1 (D1.3, triage aid)
  sources?: string[] // intelligence providers that contributed to this projected finding
  confidence?: string
  advisoryId?: string // non-empty only when projected from Vulnerability Intelligence
  occurrenceId?: string
  fixedVersion?: string
  detectionState?: string
  evaluatedAt?: string | null
  sourceLocation?: { file: string; startLine: number; origin?: string }
}

export type SLATier = 'emergency' | 'critical' | 'high' | 'medium' | 'low' | 'exception'
export type SLARemediationStatus = 'open' | 'mitigating' | 'remediated' | 'accepted_risk'

export interface SLAInputs {
  severity: Severity
  cvssScore: number
  kev: boolean
  epss: number
  publicPoC: boolean
  activeExploitation: boolean
  criticality: '' | 'low' | 'medium' | 'high'
  exposure: '' | 'internal' | 'external'
  feasibility: '' | 'patch_available' | 'change_window' | 'compensating_control' | 'no_patch'
}

export interface SLABreakdown {
  severity: number
  exploitability: number
  threatIntel: number
  exposure: number
  criticality: number
  feasibility: number
  overrides: string[]
}

export interface SLAResult {
  tier: SLATier
  score: number
  breakdown: SLABreakdown
  mitigateBy: string
  remediateBy: string
  reason: string
  computedAt: string
  configVersion: string
}

export interface SLAAssessment {
  tenantId: string
  id: string
  engagementId: string
  findingId: string
  sourceRiskAssessmentId: string
  inputs: SLAInputs
  result: SLAResult
  inputHash: string
  configHash: string
  previousAssessmentId: string
  deadlineAnchorAt: string
  assessedAt: string
  createdAt: string
}

export interface SLALifecycle {
  tenantId: string
  engagementId: string
  findingId: string
  assessmentId: string
  status: SLARemediationStatus
  version: number
  reason: string
  compensatingControl: string
  acceptedBy: string
  acceptedAt: string | null
  acceptanceExpiresAt: string | null
  updatedBy: string
  updatedAt: string
}

export interface SLAView {
  assessment: SLAAssessment
  lifecycle: SLALifecycle
  effectiveState: SLARemediationStatus
  overdue: boolean
  acceptanceExpired: boolean
}

export interface SLAEvent {
  tenantId: string
  id: string
  engagementId: string
  findingId: string
  assessmentId: string
  from: SLARemediationStatus
  to: SLARemediationStatus
  reason: string
  compensatingControl: string
  acceptanceExpiresAt: string | null
  actor: string
  beforeVersion: number
  afterVersion: number
  at: string
}

export interface SLATransitionInput {
  to: SLARemediationStatus
  reason: string
  compensatingControl?: string
  acceptanceExpiresAt?: string
  version: number
}

// ComplianceControl is one curated control a finding's CWE maps to: the framework, the
// control/category id, and its title – e.g. { OWASP-2021, A03:2021, Injection }. Deterministic
// reference data from the server's curated table (a lookup, not a model output).
export interface ComplianceControl {
  framework: string // 'OWASP-2021' | 'PCI-DSS-4.0' | 'ISO-27001-2022'
  id: string // e.g. 'A03:2021' | '6.2.4' | 'A.8.28'
  title: string
}

// --- E30: AI judgments (read-side "explain & advise"; the agent proposes, a human ratifies) ---

export type JudgmentState = 'proposed' | 'confirmed' | 'refuted'
// The state a reader is shown. 'unsupported' marks a stored confirmation whose sealed proof no longer
// supports it; the stored state stays 'confirmed'.
export type JudgmentPresentedState = JudgmentState | 'unsupported'

// RiskNarrativeClaim (ungated): explains a finding's computed priority via closed driver
// tokens (never free prose, R8) – e.g. ["kev", "epss>0.5", "reachable"].
export interface RiskNarrativeClaim {
  drivers: string[]
  priority: number // 1..5
}

export type CritiqueVerdict = 'refuted' | 'sound' | 'uncertain'

// CritiqueClaim (gated): an adversarial review of a finding – verdict + a closed driver token.
export interface CritiqueClaim {
  verdict: CritiqueVerdict
  driver: string
  confidence: number // 0..100
}

export type ReachabilityState = 'reachable' | 'conditionally_reachable' | 'not_reachable' | 'unknown'
export type ReachabilityTier = 'tier-0' | 'tier-1' | 'tier-1.5' | 'tier-2' | 'tier-runtime'

// ReachabilityClaim (gated): whether the vulnerable symbol is reachable, at what tier (a
// deterministic Tier-2 call-graph proof supersedes an LLM Tier-1.5), and the call-path proof chain.
export interface ReachabilityClaim {
  reachable: ReachabilityState
  tier: ReachabilityTier
  path: string[] // "importPath.Symbol" chain – the call path from an entrypoint to the vulnerable symbol
  confidence: number // 0..100
  entrypoints_present?: boolean
  withdrawn_ids?: string[]
  unknown_symbols?: string[]
  blind_constructs?: string[] // "<language>:unresolved_reference:<reason>" says why the verdict is unknown
}

// Judgment is one AI-proposed, human-ratified analysis over a subject (a finding, a data flow…).
// Read-only here; proposed = unverified AI output (score 0), confirmed = a distinct human verified
// (gated) or accepted (ungated) it. The UI labels the state – it never presents a proposal as fact.
export interface Judgment {
  id: string
  engagementId: string
  capability: string // 'risk_narrative' | 'critique' | 'reachability' | 'threat' | …
  subjectKind: string
  subjectId: string
  state: JudgmentState
  // presentedState is what the UI shows. It falls back to state when the server sends none.
  presentedState?: JudgmentPresentedState
  // presentationReason is the closed reason for an 'unsupported' presentation, e.g. proof_inconsistent.
  presentationReason?: string
  evidenceScore: number // 0..100
  proposedBy: string
  version: number
  claim: RiskNarrativeClaim | CritiqueClaim | ReachabilityClaim | Record<string, unknown>
}

// FindingComment is a persisted collaboration note on a finding.
export interface FindingComment {
  id: string
  findingId: string
  author: string
  body: string
  mentionUserIds?: string[]
  createdAt: string | null
}

export interface FindingQuality {
  rawFindings: number
  actionable: number
  background: number
  production: number
  development: number
  exampleTest: number
  thirdParty: number
  firstPartyHistorical: number
  versionCoveragePct: number
  pathCoveragePct: number
  confidence: string
  byPriority: Record<string, number>
}

export interface ComponentLicense {
  spdxId: string
  name: string
  category: string
  rawValue?: string
}

export interface Component {
  name: string
  version: string
  purl: string
  licenses: ComponentLicense[]
  licenseSource: string
  licenseConfidence: string
  unknownReason: string
  firstParty: boolean
  location: string
  locations?: string[]
}

export interface Detection {
  source: string
  advisoryId: string
  severity: Severity
  fixedVersion: string
  fixedVersions?: string[]
  rejectedFixedVersions?: string[]
  fixState?: string
  ecosystem?: string
  packagePurl?: string
}

export interface Vulnerability {
  id: string
  source: string
  severity: Severity
  cvssVector: string
  cvssScore: number
  component: string
  version: string
  ecosystem?: string
  packagePurl?: string
  fixedVersion: string
  alternativeFixedVersions?: string[]
  rejectedFixedVersions?: string[]
  fixStatus?: string
  upgradeType?: string
  fixConfidence?: string
  fixReason?: string
  versionStatus?: string
  description: string
  kev: boolean
  epss: number
  path: string[]
  direct: boolean
  introducers?: string[] // ALL direct deps that pull this (transitive) component in
  // Multi-source detection.
  sources: string[]
  confidence: string
  detections: Detection[]
  // Trust classification.
  firstParty: boolean
  unversioned: boolean
}

export interface Completeness {
  lockfiles: string[]
  componentsTotal: number
  componentsResolved: number
  confident: boolean
  warning: string
}

export type EngineExecution = 'completed' | 'failed' | 'timed_out' | 'cancelled' | 'not_run'
export type EngineCoverageStatus = 'complete' | 'partial' | 'unknown' | 'not_applicable'

export interface EngineOutcome {
  engine: string
  execution: EngineExecution
  coverage: EngineCoverageStatus
  reason: string
  required: boolean
  counts: Record<string, number>
}

/** A Helm chart or Kustomize overlay the scan's renderer did not process, recorded at scan time. */
export interface IaCUnprocessedInput {
  path: string
  kind: 'helm_chart' | 'kustomization' | string
  reason: string
  /** Empty for the scanned workspace; `image_filesystem` for an input inside a container image. */
  scope: string
}

export interface EngineCoverage {
  status: EngineCoverageStatus
  required: number
  completed: number
}

export interface LicenseCoverage {
  total: number
  detected: number
  unknown: number
  pct: number
}

export interface ScanManifest {
  toolVersions: Record<string, string>
  vulnDBSnapshot: string
  grypeDBVersion: string
  correlationVersion: number
  sbomSha256: string
  reproScore: number
  pinnedInputs: string[]
  unpinnedInputs: string[]
}

// One persisted scan execution: its manifest (reproducibility inputs) plus the
// finding identity keys present in the run, enough to list history and compute drift.
export interface ScanRun {
  id: string
  engagementId: string
  createdAt: string
  manifest: ScanManifest
  findingKeys: string[]
  provenance: 'native' | 'legacy' | string
  terminalStatus: string
  sealedAt: string | null
  manifestHash: string
  laneCount: number
  completeCoverage: boolean
  sourcePackage?: UploadedSourcePackage
  targetKind?: string
  target?: string
}

// The difference between two scan runs: which finding keys appeared or disappeared,
// and the manifest deltas that explain why a result legitimately changed.
export interface ScanDrift {
  runA: ScanRun
  runB: ScanRun
  added: string[]
  removed: string[]
  unchanged: number
  explanation: string[]
}

export interface LicenseFinding {
  license: string
  category: LicenseCategory
  verdict: Verdict
  // Additive industry-standard risk classification (forbidden/restricted/reciprocal/
  // notice/permissive/unencumbered → critical/high/medium/low). Empty on pre-feature scans.
  riskCategory: string
  severity: string
  components: string[]
  policyRuleId?: string
  recommendedChoice?: string
  selectionReason?: string
  options?: LicensePolicyOption[]
}

export interface LicensePolicyOption {
  license: string
  severity: string
  policyRuleId: string
}

export interface ComponentLicenseAudit {
  component: string
  version: string
  versionStatus: string
  purl: string
  scope: string
  location: string
  locations: string[]
  dependencyType: string
  evidenceStatus: string
  rawLicense: string
  license: string
  detectedExpression: string
  category: LicenseCategory
  verdict: Verdict
  optionSeverity: string
  effectiveSeverity: string
  policyRuleId: string
  recommendedChoice: string
  selectionReason: string
  source: string
  confidence: string
  unknownReason: string
}

export interface DetectedLanguage {
  name: string
  percent: number
}

export interface Dependency {
  ref: string
  dependsOn: string[]
}

export interface ScanJob {
  id: string
  engagementId: string
  target: string
  kind: string
  status: 'running' | 'succeeded' | 'failed'
  stage: string
  queueState?: HostScan['queueState']
  progress: number
  error: string
  startedAt: string | null
  finishedAt: string | null
  debugEvents: ScanDebugEvent[]
  engineOutcomes?: EngineOutcome[]
  engineCoverage?: EngineCoverage
}

export interface ScanDebugEvent {
  stage: string
  step: string
  status: 'running' | 'succeeded' | 'failed'
  message: string
  tool: string
  counts: Record<string, number>
  startedAt: string | null
  finishedAt: string | null
  durationMs: number
  error: string
}

export interface ScanResult {
  target: string
  scanMode: ScanMode
  executionMode?: string
  includesPreviousResults?: boolean
  engineOutcomes?: EngineOutcome[]
  engineCoverage?: EngineCoverage
  iacUnprocessedInputs?: IaCUnprocessedInput[]
  /** Sealed evidence link of the run that produced this result; an async scan seals under its job ID. */
  scanId?: string
  languages: DetectedLanguage[]
  components: Component[]
  dependencies: Dependency[]
  vulnerabilities: Vulnerability[]
  licenses: LicenseFinding[]
  componentLicenses?: ComponentLicenseAudit[]
  findings: Finding[]
  slas?: SLAView[]
  aiTriage?: AITriage[]
  toolVersions: Record<string, string>
  vulnDBSnapshot: string
  completeness: Completeness
  licenseCoverage: LicenseCoverage
  manifest: ScanManifest
  findingQuality: FindingQuality
  codeQuality?: CodeQualityReport
  debugEvents: ScanDebugEvent[]
}

export interface AITriage {
  findingId: string
  dedupKey: string
  verdict: string
  driver: string
  confidence: number
  suspectedFP: boolean
  proposerModel: string
  proposerProvider: string
  proposerModelFamily: string
  verifierModel: string
  verifierProvider: string
  verifierModelFamily: string
  independencePolicy: 'model_family' | 'provider' | ''
  promptVersion: string
  policyVersion: string
  policyReason: string
  shadow: boolean
  wouldGateExempt: boolean
  gateExempt: boolean
  reviewRequired: boolean
  verified: boolean
  verifierVerdict: string
  verifierDriver: string
  verifierConfidence: number
}

export type AITriageReviewState = 'pending' | 'accepted' | 'rejected'

export interface AITriageReview {
  id: string
  tenantId: string
  engagementId: string
  projectId: string
  findingId: string
  dedupKey: string
  title: string
  severity: Severity
  cwe: string
  owner: string
  state: AITriageReviewState
  verdict: string
  driver: string
  confidence: number
  suspectedFP: boolean
  proposerModel: string
  proposerProvider: string
  proposerModelFamily: string
  verifierModel: string
  verifierProvider: string
  verifierModelFamily: string
  independencePolicy: 'model_family' | 'provider' | ''
  promptVersion: string
  verified: boolean
  verifierVerdict: string
  verifierDriver: string
  verifierConfidence: number
  policyVersion: string
  policyReason: string
  shadow: boolean
  wouldGateExempt: boolean
  gateExempt: boolean
  reviewRequired: boolean
  evidenceRef: string
  decidedBy: string
  decisionRationale: string
  createdAt: string
  updatedAt: string
  decidedAt: string | null
  version: number
}

export interface AITriageReviewFilter {
  severity?: Severity
  cwe?: string
  project?: string
  state?: AITriageReviewState
}

export interface AITriageMetricRow {
  value: string
  requestCount: number
  averageLatencyMillis: number
  timeoutCount: number
  parseFailureCount: number
  providerFailureCount: number
  circuitOpenCount: number
  totalTokens: number
  estimatedCostMicroUSD: number
  comparisons: number
  disagreements: number
  gateExemptions: number
  findings: number
}

export interface AITriageAlert {
  metric: string
  observedBasisPoints: number
  baselineBasisPoints: number
  deviationBasisPoints: number
  sampleSize: number
  message: string
}

export interface AITriageDistributionSnapshot {
  schemaVersion: string
  sampleSize: number
  languageBasisPoints: Record<string, number>
  cweBasisPoints: Record<string, number>
  projectBasisPoints: Record<string, number>
}

export interface AITriageObservability {
  generatedAt: string
  totals: AITriageMetricRow
  byModel: AITriageMetricRow[]
  byPromptVersion: AITriageMetricRow[]
  byCWE: AITriageMetricRow[]
  byProject: AITriageMetricRow[]
  distribution: AITriageDistributionSnapshot
  alerts: Array<{ projectId: string; projectName: string; alert: AITriageAlert }>
}

export type ScanMode = 'full' | 'vulnerabilities' | 'licenses'

export interface ImportedSBOMMetadata {
  id: string
  engagementId: string
  filename: string
  format: string
  specVersion: string
  targetRef: string
  componentCount: number
  dependencyCount: number
  sha256: string
  createdBy: string
  createdAt: string | null
}

export interface AupStatus {
  version: string
  accepted: boolean
  text: string
}

// EvidenceItem is one link in an engagement's tamper-evident hash chain.
export interface EvidenceItem {
  id: string
  kind: string
  contentBase64: string // sealed payload; Go encodes []byte as base64 in JSON
  hash: string
  previousHash: string
  storageRef: string // blob sha256 for an artifact; '' for a sealed summary
  createdBy: string
  createdAt: string | null
  // True for a link that arrived in an imported engagement bundle instead of being sealed here.
  imported?: boolean
}

export interface EvidenceLedger {
  items: EvidenceItem[]
  // True only when the server reported an explicit boolean true.
  intact: boolean
  // False when the server sent no boolean verdict. intact is then false too.
  intactReported?: boolean
  head: string
  verified: number
  error?: string
}

// User: a real operator identity for attribution.
// The roles the server accepts (internal/domain/user/user.go). 'member' is the historical name
// for 'consultant' and is kept because existing users carry it and createUser defaults to it.
export type UserRole = 'admin' | 'consultant' | 'reviewer' | 'readonly' | 'member' | 'integration_admin'

export interface User {
  id: string
  name: string
  role: UserRole
  disabled: boolean
  createdAt: string | null
}

export interface CurrentUser {
  id: string
  name: string
  role: string
  tenantId?: string
  personId?: string
  membershipId?: string
  credentialKind?: string
  recentAuth?: boolean
  features?: {
    assessmentLifecycleRead: boolean
    assessmentLifecycleUIDefault: boolean
    enterpriseIdentity?: boolean
  }
}

// Audit: one append-only, attributable audit record.
export interface AuditEntry {
  actor: string
  action: string
  target: string
  metadata?: Record<string, string>
  at: string | null
  hash?: string
  previous_hash?: string
}

// AuditReport: the audit hash-chain verification status.
// attestation is present when the chain head is origin-signed (ed25519), at parity
// with the evidence chain.
export interface AuditReport {
  intact: boolean
  verified: number
  unchained: number
  head: string
  error?: string
  attestation?: { algorithm: string; key_id: string }
}

// Retest: one re-test verdict on a finding.
export type RetestOutcome = 'remediated' | 'still_vulnerable' | 'not_reproducible'

export interface Retest {
  id: string
  engagementId: string
  findingId: string
  outcome: RetestOutcome
  note?: string
  tester: string
  at: string | null
}

// Recon. A run is one argv-based tool execution against an in-scope target.
export type ReconStatus = 'queued' | 'running' | 'succeeded' | 'failed'

export interface ReconRun {
  id: string
  engagementId: string
  tool: string
  target: string
  status: ReconStatus
  stage: string
  error?: string
  resultCount: number
  // Results the tool reported before the scope filter. Present only on runs that succeeded after
  // the server started recording it; absent means the outcome was not recorded.
  observedCount?: number
  containment?: string // confinement posture, e.g. "sandboxed-live · egress-restricted…"
  evidenceId?: string
  startedAt: string | null
  finishedAt: string | null
}

// ReconCertificateAssessment is the certificate verdict a recorded HTTP observation supports, judged
// independently of the HTTP status. reason is a fixed code (plaintext, not_recorded, no_verdict,
// verified, or comma-joined failures: expired, revoked, self_signed, mismatched, untrusted).
export interface ReconCertificateAssessment {
  trust: 'verified' | 'failed' | 'unchecked'
  reason: string
}

export interface ReconResult {
  kind: 'subdomain' | 'url' | 'port' | 'host'
  value: string
  detail: string
  httpStatus?: number
  certificate?: ReconCertificateAssessment
}

// ReconRunResults is a run's results re-read from its sealed tool output. available=false means no
// sealed output could be read (reason says why); it is distinct from a run that found nothing.
export interface ReconRunResults {
  runId: string
  evidenceId?: string
  available: boolean
  reason?: 'no_sealed_output' | 'evidence_missing' | 'unexpected_kind' | 'tool_unavailable' | 'not_observed'
  results: ReconResult[]
}

export interface ReconTool {
  name: string
  action: string
  capabilitySensitive: boolean
  acceptedKinds: string[]
}

// Writeup is one reusable finding template from the built-in library.
export interface Writeup {
  id: string
  title: string
  category: string
  cwe: string
  severity: Severity
  cvssVector: string
  description: string
  remediation: string
  references: string[]
}

// --- AI agent orchestration ---

// AgentSession is one autonomous run against an engagement, initiated by a human.
export interface AgentSession {
  id: string
  engagementId: string
  initiatedBy: string
  goal: string
  model: string
  status: string // running | awaiting_approval | succeeded | failed | cancelled
  steps: number
  tokensUsed: number
  createdAt: string | null
  updatedAt: string | null
}

export interface AgentToolCall {
  id: string
  name: string
}

// AgentMessage is one turn in the session transcript.
export interface AgentMessage {
  role: string // system | user | assistant | tool
  content: string
  toolCalls: AgentToolCall[]
  toolCallId: string
}

// AgentDecision is one row of the structured decision log: why a tool/target was chosen,
// the outcome, the evidence-chain hashes it links to, and (for the terminal row) why it stopped.
// agent.AgentDecision HAS json tags → snake_case keys.
export interface AgentDecision {
  seq: number
  kind: string // step | stop
  outcome?: string // executed | denied | read | error (step only)
  action_id?: string
  tool?: string
  action?: string
  target?: string
  risk?: string
  decided_by?: string
  stop_reason?: string // step? no – stop only (goal_reached | max_steps | budget | wall_clock | error | plan_settled)
  reason: { why_tool?: string; why_target?: string; summary?: string }
  refs: { step_hash?: string; admission_hash?: string; intent_hash?: string }
  created_at: string | null
}

// AgentPlanNode is one step of the agent's execution plan DAG. agent.PlanNode HAS json
// tags → snake_case keys.
export interface AgentPlanNode {
  id: string
  tool: string
  target: string
  depends_on?: string[]
  status: string // pending | running | awaiting | done | denied | skipped | failed
  risk: string // read | active | intrusive
  action_id: string
  rationale?: string
  failure?: string
}

// AgentPlan is the LLM-proposed, Go-validated execution DAG for a session.
export interface AgentPlan {
  id: string
  session_id: string
  goal: string
  status: string // draft | active | complete | failed
  revision: number
  nodes: AgentPlanNode[]
}

export interface AgentReadinessItem {
  id: string
  label: string
  ok: boolean
  blocking: boolean
  detail: string
  action?: string
}

export interface AgentWorkflowReadiness {
  id: string
  label: string
  description: string
  ready: boolean
  blockers?: string[]
  suggested_goal: string
}

export interface AgentReadiness {
  overall: 'ready' | 'partial' | 'blocked'
  items: AgentReadinessItem[]
  workflows: AgentWorkflowReadiness[]
  suggested_goals: string[]
  target_kinds: string[]
}

// PendingApproval is a proposed action awaiting a human decision (the diff-before-run).
export interface PendingApproval {
  id: string
  sessionId: string
  tool: string
  action: string
  target: string
  argv: string[]
  egressPreview: string[]
  risk: string // read | active | intrusive
  rationale: string
}

// ---- architecture threat model (DFD) ----

// ThreatComponent is a DFD node (an external entity, a process, or a data store).
export interface ThreatComponent {
  id: string
  name: string
  kind: string // external_entity | process | data_store
  boundary: string // TrustBoundary.id this node sits in ('' = none)
  assets: string[] // ThreatAsset.id refs
}

// ThreatFlow is a directed data flow between two components.
export interface ThreatFlow {
  id: string
  from: string // ThreatComponent.id (source)
  to: string // ThreatComponent.id (destination)
  data: string // human label, e.g. "user auth token"
  dataAsset: string // ThreatAsset.id carried ('' = none)
}

// TrustBoundary is a trust zone; a flow crossing one is attack surface.
export interface TrustBoundary {
  id: string
  name: string
}

// ThreatAsset is a thing of value (classification drives info-disclosure reasoning).
export interface ThreatAsset {
  id: string
  name: string
  classification: string // e.g. "pii", "secret"
}

// ThreatModel is the engagement's architecture DFD.
export interface ThreatModel {
  components: ThreatComponent[]
  flows: ThreatFlow[]
  boundaries: TrustBoundary[]
  assets: ThreatAsset[]
}

// ---- Code quality (Phase 6 dashboard) ----

export type ProjectSourceKind = 'local' | 'git' | 'archive'

export interface ProjectSourceBinding {
  kind: ProjectSourceKind
  value: string
  ref: string
}

export interface Project {
  id: string
  name: string
  key: string
  sourceBinding: ProjectSourceBinding
  defaultProfileByLang: Record<string, string>
  gateId: string
  /** Opt-in to writing the gate result back to the forge PR/MR. Off by default; toggled with `setProjectDecoration`. */
  decoratePullRequests: boolean
  createdAt: string | null
  latestAnalysis: ProjectAnalysis | null
  latestJob: ScanJob | null
  /**
   * Why deleting this project would be refused, empty when it would not and on the list endpoint.
   * A project whose analyses sealed evidence is permanent, because the custody chain is
   * append-only; the Delete control states that rather than producing it from a 409 after a click.
   */
  deletionBlocked?: string
}

export interface CreateProjectInput {
  name: string
  key: string
  sourceBinding: ProjectSourceBinding
  gateId?: string
}

export interface QualityGateCondition {
  metric: string
  op: '<=' | '>=' | '==' | '<' | '>'
  threshold: number
}

export interface QualityGate {
  key: string
  name: string
  conditions: QualityGateCondition[]
  builtIn: boolean
}

export interface QualityProfile {
  key: string
  name: string
  language: string
  parent: string
  activatedRules: Record<string, { severity: string }>
  builtIn: boolean
}

export interface LanguageInventory {
  language: string
  files: number
  codeLines: number
  commentLines: number
  blankLines: number
  functions: number
  functionsKnown: boolean
}

export interface DuplicationOccurrence {
  file: string
  startLine: number
  endLine: number
}

export interface DuplicationBlock {
  tokens: number
  occurrences: DuplicationOccurrence[]
}

export interface DuplicationSummary {
  blocks: DuplicationBlock[]
  duplicatedLines: number
  totalLines: number
  files: number
}

export type Grade = 'A' | 'B' | 'C' | 'D' | 'E' | '?'

export type RatingDimension = 'security' | 'reliability' | 'maintainability'

export type RatingCheckStatus = 'completed' | 'unavailable' | 'failed' | 'not_requested'

/** One required check behind a grade that did not complete. Reason is a stable code, never provider text. */
export interface RatingCheckOutcome {
  check: string
  status: RatingCheckStatus
  reason: string
}

/** A grade that rests on checks which did not run, so it is a lower bound rather than an unqualified pass. */
export interface RatingGap {
  dimension: RatingDimension
  missing: RatingCheckOutcome[]
}

export interface CodeRating {
  security: Grade
  reliability: Grade
  maintainability: Grade
  techDebtMinutes: number
  debtRatioPct: number
  linesOfCode: number
  /** Empty when every required check ran, and for analyses recorded before check outcomes existed. */
  gaps?: RatingGap[]
}

export interface CodeQualityReport {
  inventory: LanguageInventory[]
  findings: Finding[]
  duplication?: DuplicationSummary | null
  rating: CodeRating
}

export interface CodeQualityView {
  available: boolean
  reason?: string
  report?: CodeQualityReport
}

export interface ProjectIssueCounts {
  total: number
  byKind: Record<string, number>
  bySeverity: Record<string, number>
  byStatus: Record<string, number>
}

export interface ProjectGateCondition {
  condition: { metric: string; op: string; threshold: number }
  actual: number
  passed: boolean
  unmeasured?: boolean
}

export interface ProjectGateResult {
  passed: boolean
  /** The gate could not pass because the analysis was incomplete: truncated, or a graded check did not run. */
  incomplete?: boolean
  results: ProjectGateCondition[]
}

export interface ProjectGateInfo {
  key: string
  name: string
  source: 'managed' | 'repository' | 'default' | ''
}

export type ProjectAnalysisOrigin = 'server' | 'ci'

/** What a pipeline said about the run that produced an analysis. Unverified by the server. */
export interface ProjectAnalysisCI {
  provider: string
  runUrl: string
  runId: string
  branch: string
  actor: string
  /** The forge pull/merge request number this analysis ran for, when the run was a PR/MR build. */
  pullRequest?: string
  /** The base branch the pull/merge request targets. */
  targetBranch?: string
}

export interface ProjectAnalysis {
  id: string
  createdAt: string
  /** Who produced it: the server scanning the source itself, or a pipeline that pushed the result. */
  origin: ProjectAnalysisOrigin
  ci: ProjectAnalysisCI | null
  sourceRef: string
  sourceCommit: string
  gate: ProjectGateResult
  gateInfo: ProjectGateInfo
  issues: ProjectIssueCounts
  /** Findings on each graded axis, from the project list only. Null when the analysis recorded none. */
  qualityCounts?: Record<'security' | 'reliability' | 'maintainability', number> | null
  newCode: {
    previousId: string
    counts: ProjectIssueCounts
    rating: { security: Grade; reliability: Grade; maintainability: Grade | null }
    /** Checks only this analysis completed, so existing problems they find count as new. */
    addedChecks?: string[]
    /** Checks only the baseline completed, so their issues are missing without being fixed. */
    droppedChecks?: string[]
  }
  delta: { issues: ProjectIssueCounts; measures: Record<string, number>; ratings: Record<string, number> } | null
  measures: Record<string, number>
  coverage: { coveredLines: number; totalLines: number } | null
  duplication?: DuplicationSummary | null
  /** False when no duplication report was supplied; true when it was, including a measured 0 from a report with no eligible lines. */
  duplicationAvailable?: boolean
  rating: CodeRating
  /** The pipeline kept only the findings on changed lines, so this is neither the Project's state nor a baseline. */
  changedLinesOnly?: boolean
}

export interface ProjectAnalysisCursor {
  beforeCreatedAt: string
  beforeId: string
}

export interface ProjectAnalysisPage {
  items: ProjectAnalysis[]
  next: ProjectAnalysisCursor | null
}

export interface LatestProjectAnalysis {
  analysis: ProjectAnalysis
  result: ScanResult
}

export interface ProjectDependencyLicense {
  id: string
  name: string
  category: LicenseCategory
}

export interface ProjectDependencyVulnerability {
  id: string
  source: string
  severity: Severity
  fixedVersion: string
}

export interface ProjectDependencyNode {
  id: string
  name: string
  version: string
  purl: string
  scope: string
  reachability: string
  direct: boolean
  depth: number
  synthetic?: boolean
  licenses: ProjectDependencyLicense[]
  licenseRisk: boolean
  licenseVerdict: Verdict | ''
  vulnerabilities: ProjectDependencyVulnerability[]
  vulnerabilityCount: number
  worstSeverity: Severity | ''
}

export interface ProjectDependencyEdge {
  from: string
  to: string
}

export interface ProjectDependencyGraph {
  analysisId: string
  roots: string[]
  nodes: ProjectDependencyNode[]
  edges: ProjectDependencyEdge[]
  summary: {
    components: number
    direct: number
    transitive: number
    vulnerable: number
    licenseRisk: number
    edges: number
  }
}

// --- Rules API ---

export type RuleType =
  | 'bug'
  | 'vulnerability'
  | 'code_smell'
  | 'security_hotspot'

export type RuleQuality =
  | 'security'
  | 'reliability'
  | 'maintainability'

export type RuleSeverity =
  | 'low'
  | 'medium'
  | 'high'
  | 'critical'

export type RuleDetection =
  | 'ast'
  | 'pattern'
  | 'metric'

export interface RuleSummary {
  key: string
  name: string
  language: string
  type: RuleType
  qualities: RuleQuality[]
  defaultSeverity: RuleSeverity
  tags: string[]
  cwe: string[]
  owasp: string[]
  description: string
  remediationEffort: number
  detection: RuleDetection
}

export interface RuleDetail extends RuleSummary {
  rationale: string
  remediation: string
  compliantExample: string
  noncompliantExample: string
}

export interface RuleListFilters {
  query: string
  languages: string[]
  types: RuleType[]
  severities: RuleSeverity[]
  tags: string[]
  cwe: string[]
}

export interface RuleFacets {
  languages: string[]
  types: RuleType[]
  severities: RuleSeverity[]
  tags: string[]
  cwe: string[]
}

// --- Security Hotspots ---

export type HotspotStatus = 'to_review' | 'acknowledged' | 'fixed' | 'safe'

/** The file and first line a scan recorded for a finding. */
export interface FindingPosition {
  file: string
  startLine: number
}

export interface Hotspot {
  id: string
  findingIdentity?: string
  ruleKey: string
  ruleName: string
  title: string
  description: string
  severity: Severity
  kind: string
  cwe: string
  location: string
  sourceLocation?: FindingPosition
  status: HotspotStatus
  version: number
  firstSeenAnalysisId: string
  lastSeenAnalysisId: string
  firstSeenAt: string
  lastSeenAt: string
}

export interface HotspotListFilter {
  branch?: string
  lens?: 'overall' | 'new-code'
  status?: HotspotStatus
  rule?: string
  severity?: Severity
  search?: string
  limit?: number
  before_last_seen_at?: string
  before_id?: string
}

export interface HotspotPage {
  items: Hotspot[]
  next: { beforeLastSeenAt: string; beforeId: string } | null
  facets: {
    statuses: Record<string, number>
    ruleKeys: Record<string, number>
    severities: Record<string, number>
  }
  summary: HotspotSummary
}

export function CanTransitionTo(from: HotspotStatus, to: HotspotStatus): boolean {
  if (from === to) return false;
  switch (from) {
    case 'to_review':
      return to === 'acknowledged' || to === 'fixed' || to === 'safe';
    case 'acknowledged':
      return to === 'fixed' || to === 'safe' || to === 'to_review';
    case 'fixed':
      return to === 'to_review';
    case 'safe':
      return to === 'to_review';
  }
  return false;
}

export interface HotspotSummary {
  total: number
  reviewed: number
  reviewedPct: number
  grade: Grade
}

export interface HotspotReviewEvent {
  actor: string
  status: HotspotStatus
  rationale: string
  version: number
  at: string
}

// --- Project Issues (code-quality triage) ---

export type IssueStatus = 'open' | 'accepted' | 'false_positive' | 'wont_fix'

export interface ProjectIssue {
  id: string
  findingIdentity?: string
  ruleKey: string
  ruleName: string
  type: RuleType
  title: string
  description: string
  severity: Severity
  findingKind: string
  cwe: string
  language: string
  file: string
  location: string
  sourceLocation?: FindingPosition
  status: IssueStatus
  version: number
  isNew: boolean
  firstSeenAnalysisId: string
  lastSeenAnalysisId: string
  firstSeenAt: string
  lastSeenAt: string
}

export interface IssueListFilter {
  branch?: string
  lens?: 'overall' | 'new-code'
  status?: IssueStatus
  type?: RuleType
  severity?: Severity
  rule?: string
  language?: string
  path?: string
  newCode?: boolean
  search?: string
  limit?: number
  before_last_seen_at?: string
  before_id?: string
}

export interface IssueFacets {
  types: Record<string, number>
  statuses: Record<string, number>
  severities: Record<string, number>
  ruleKeys: Record<string, number>
  languages: Record<string, number>
}

export interface IssueSummary {
  total: number
  open: number
  resolved: number
}

export interface IssuePage {
  items: ProjectIssue[]
  next: { beforeLastSeenAt: string; beforeId: string } | null
  facets: IssueFacets
  summary: IssueSummary
  /** Issues of the branch's analysis that are not stored, and so not listed. */
  untracked?: number
}

export interface IssueReviewEvent {
  from: IssueStatus
  to: IssueStatus
  actor: string
  rationale: string
  version: number
  createdAt: string
}

export const ISSUE_STATUSES: IssueStatus[] = ['open', 'accepted', 'false_positive', 'wont_fix']

// canTransitionIssue mirrors the server lifecycle graph (domain/issue/review.go).
export function canTransitionIssue(from: IssueStatus, to: IssueStatus): boolean {
  if (from === to) return false
  const resolved = (s: IssueStatus) => s === 'accepted' || s === 'false_positive' || s === 'wont_fix'
  if (from === 'open') return resolved(to)
  return to === 'open' || resolved(to)
}

export function issueStatusLabel(s: IssueStatus): string {
  switch (s) {
    case 'open': return 'Open'
    case 'accepted': return 'Accepted'
    case 'false_positive': return 'False positive'
    case 'wont_fix': return "Won't fix"
  }
}

export type ProjectCodeView = 'source' | 'unified' | 'split'
export type ProjectCodeFileStatus = 'unchanged' | 'added' | 'modified' | 'deleted' | 'renamed' | 'copied' | 'mode_only'
export type ProjectCodeCoverage = 'covered' | 'uncovered' | 'partial' | null
export type ProjectCodeDiffRowKind = 'context' | 'added' | 'removed'

export interface ProjectCodeRevision {
  ref: string
  commit: string
  artifactDigest: string
}

export interface ProjectCodeCapabilities {
  source: boolean
  unifiedDiff: boolean
  splitDiff: boolean
  lineCoverage: boolean
}

export interface ProjectCodeCapability {
  available: boolean
  reason: string | null
}

export interface ProjectCodeDiffCapabilities {
  source: ProjectCodeCapability
  comparison: ProjectCodeCapability
  unifiedDiff: ProjectCodeCapability
  splitDiff: ProjectCodeCapability
  highlighting: ProjectCodeCapability
}

export interface ProjectCodeFile {
  path: string
  oldPath: string | null
  status: ProjectCodeFileStatus
  language: string
  lines: number
  findingCount: number
  changedLineCount: number
  binary: boolean
  generated: boolean
  sourceAvailable: boolean
  sourceReason: string | null
}

export interface ProjectCodeLine {
  number: number
  content: string
  change: 'unchanged' | 'addition'
  duplicated: boolean
  coverage: ProjectCodeCoverage
}

export interface ProjectCodeLocation {
  file: string
  startLine: number
  endLine: number
  startColumn: number | null
  endColumn: number | null
}

export interface ProjectCodeFinding {
  id: string
  kind: 'issue' | 'hotspot'
  ruleKey: string
  ruleName: string
  type: RuleType | 'security_hotspot' | ''
  severity: Severity
  detectionStatus: string
  currentStatus: string | null
  message: string
  location: ProjectCodeLocation
  isNew: boolean
}

export interface ProjectCodeFileIndex {
  analysisId: string
  base: ProjectCodeRevision | null
  head: ProjectCodeRevision
  capabilities: ProjectCodeCapabilities
  files: ProjectCodeFile[]
}

export interface ProjectCodeFileView {
  analysisId: string
  base: ProjectCodeRevision | null
  head: ProjectCodeRevision
  file: ProjectCodeFile
  fromLine: number
  toLine: number
  totalLines: number
  lines: ProjectCodeLine[]
  findings: ProjectCodeFinding[]
  capabilities: ProjectCodeCapabilities
}

export interface ProjectCodeDiffRow {
  kind: ProjectCodeDiffRowKind
  oldLine: number | null
  newLine: number | null
  text: string
  noFinalNewline: boolean
}

export interface ProjectCodeDiffHunk {
  oldStart: number
  oldLines: number
  newStart: number
  newLines: number
  rows: ProjectCodeDiffRow[]
}

export interface ProjectCodeFileChange {
  oldPath: string
  newPath: string
  status: ProjectCodeFileStatus
  binary: boolean
  modeOld: string
  modeNew: string
  hunks: ProjectCodeDiffHunk[]
}

export interface ProjectCodeDiffView {
  analysisId: string
  base: ProjectCodeRevision | null
  head: ProjectCodeRevision
  path: string
  view: 'unified' | 'split'
  contextTruncated: boolean
  change: ProjectCodeFileChange
}

export interface ProjectCodeDiffResponse {
  capabilities: ProjectCodeDiffCapabilities
  diff: ProjectCodeDiffView
}

// ---- Fleet coverage & agent health (#413) ----

export type FleetAgentHealth = 'healthy' | 'stale' | 'revoked'

// The full verdict set the read model can emit. Order matters for the operator: unknown/stale/
// refused/unauthorized/agent_missing are DISTINCT states, never collapsed into "covered".
export type FleetVerdict =
  | 'unauthorized'
  | 'agent_missing'
  | 'refused'
  | 'never'
  | 'stale'
  | 'partial'
  | 'covered'

export interface FleetAgentRow {
  id: string
  name: string
  platform: string
  agentVersion: string
  state: FleetAgentHealth
  lastSeen: string
  capabilities: string[]
  currentWork: number
}

// Fleet host vulnerabilities (#820). Wire shape: hostSummaryDTO / hostVulnerabilitiesDTO in
// internal/adapter/httpapi/host_vulnerability_handler.go.
export interface HostScan {
  jobId: string
  status: 'running' | 'succeeded' | 'failed' | 'unavailable'
  queueState?: 'queued' | 'retry' | 'claimed' | 'reclaimed' | 'unavailable'
  stage: string
  error: string
  startedAt: string | null
  finishedAt: string | null
}

export interface HostVulnerabilitySummary {
  total: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  fixable: number
  kev: number
}

export interface HostRow {
  asset: TechnicalAsset
  engagementId: string // empty until the host reports packages
  packages: number
  recordedAt: string | null
  lastScan: HostScan | null
  summary: HostVulnerabilitySummary
}

export interface HostFinding extends Finding {
  cvssScore: number
  fixedVersion: string
  advisoryId: string
  sources: string[]
  confidence: string
  detectionState: string
}

export interface HostVulnerabilities extends HostRow {
  findings: HostFinding[]
}

export interface HostPackage {
  name: string
  version: string
  purl: string
}

export interface HostPackages {
  assetId: string
  engagementId: string
  recordedAt: string | null
  packages: HostPackage[]
}

export interface FleetOrderBrief {
  id: string
  capability: string
  assetId: string
  state: string
  updatedAt: string
}

export interface FleetAgentDetail {
  agent: FleetAgentRow
  recentWork: FleetOrderBrief[]
}

export interface FleetCoverageRow {
  assetId: string
  capability: string
  verdict: FleetVerdict
  detail: string
  lastRun: string
  agentId: string
}

export interface FleetCoverageSummary {
  agentsByState: Record<string, number>
  rowsByVerdict: Record<string, number>
  oldestPerCapability: Record<string, string>
  assetsWithoutAgent: number
}

// Desired-vs-observed capability reconciliation row (#633): a capability an asset SHOULD have, and
// whether the observed agent fleet covers it. Only uncovered rows (covered=false) are gaps.
export interface FleetDesiredGap {
  assetId: string
  capability: string
  covered: boolean
  agentId: string
  agentHealth: string
  gapReason: string
  detail: string
  lastSeen: string
}

// ---- EDR incidents · tri-score risk · State Timeline (#594 C1/C3/C5/C7, B7) ----
// The backend serializes incident.Incident and endpoint.TimelineEntry with Go field names
// (PascalCase, no json tags), so the api client maps those verbatim into these camelCase views.

export type IncidentState =
  | 'new'
  | 'open'
  | 'triaged'
  | 'investigating'
  | 'contained'
  | 'remediated'
  | 'resolved'
  | 'closed'
  | 'reopened'

export type IncidentDisposition =
  | 'unknown'
  | 'true_positive'
  | 'benign_positive'
  | 'false_positive'
  | 'duplicate'
  | 'test'

// Risk/Confidence/Coverage are the three independent tri-score axes (0..100). Coverage is a vector
// across the endpoint classes; a missing class lowers Coverage, never Risk (#594 C3).
export interface RiskCoverageVector {
  process: number
  network: number
  file: number
  privilege: number
  reasons: string[]
}

export interface RiskFactorContribution {
  factor: string
  points: number
  detail: string
}

export interface IncidentRisk {
  assessmentId: string
  incidentRevision: number
  scorerVersion: string
  policyVersion: string
  risk: number
  confidence: number
  coverage: number
  coverageVector: RiskCoverageVector
  factorContributions: RiskFactorContribution[]
  reasonCodes: string[]
  createdAt: string
}

export interface IncidentComment {
  at: string
  actor: string
  text: string
}

export interface IncidentResponseRef {
  actionId: string
  verified: boolean
}

export interface Incident {
  id: string
  assetId: string
  title: string
  severity: Severity
  state: IncidentState
  disposition: IncidentDisposition
  ownerId: string
  detectionIds: string[]
  risk: IncidentRisk | null
  mergedInto: string
  comments: IncidentComment[]
  responses: IncidentResponseRef[]
  revision: number
  createdAt: string
  updatedAt: string
}

export interface IncidentList {
  incidents: Incident[]
  truncated: boolean
}

// State Timeline entry — the per-asset event-time projection of accepted telemetry (#594 B7).
export interface TimelineEntry {
  occurredAt: string
  assetId: string
  entityKind: string
  entityId: string
  kind: string
  eventId: string
  summary: string
}

// One agent security detection record (#594 B/C). detection.Record + its Detection are untagged
// PascalCase; evidence event details are field-RBAC redacted server-side, so the UI shows the summary.
export type AgentDetectionClass = 'process' | 'network' | 'file' | 'privilege' | ''

/** A finding a third-party tool produced and a pipeline imported through the SARIF route. It is held
 *  apart from first-party findings on purpose: it entered under governance, it cannot promote itself,
 *  and its provenance (tool, version, digest, who imported it) is the point of showing it. */
/**
 * How a row's findingId should be read.
 *
 * `candidate` is the deduplicator's match on file and line: evidence that an external result and a
 * first-party finding may describe one issue. `approved` is a person's recorded decision that they do.
 * Treating a candidate as approved merges two remediation workflows on a coincidence of line number.
 */
export type ImportedFindingBinding = 'approved' | 'candidate' | 'none'

export interface ImportedFinding {
  id: string
  findingId: string
  binding: ImportedFindingBinding
  /** Set only when binding is 'approved'. */
  approvedFindingId: string
  /** The approved binding's version; 0 when there is no approval. */
  bindingVersion: number
  severity: Severity
  title: string
  message: string
  path: string
  startLine: number
  startColumn: number
  logicalName: string
  suppressedByTool: boolean
  fingerprint: string
  external: boolean
  canSelfPromote: boolean
  tool: string
  toolVersion: string
  rule: string
  sourceDigest: string
  ingestedBy: string
  ingestedAt: string
  /** The scanned image as the uploaded document states it. Null for any other target. */
  image: { platform: string; digest: string; indexDigest: string; indexPlatform: string } | null
}

/** One version of an approved observation-to-finding binding (#1184). */
export interface ObservationBinding {
  id: string
  scope: string
  externalIdentity: string
  findingId: string
  observationId: string
  version: number
  decidedBy: string
  reason: string
  decidedAt: string
  /** Empty while this version is the one in force. */
  supersededAt: string
  current: boolean
  /** In force, but no observation in the engagement carries its identity any more. */
  orphaned: boolean
}

export interface AgentDetectionRecord {
  id: string
  assetId: string
  agentId: string
  recordedAt: string
  ruleId: string
  ruleVersion: number
  class: AgentDetectionClass
  severity: Severity
  evidenceCount: number
  truncated: boolean
  observedCount: number
  observed: string
}

export interface CorrelateResult {
  created: Incident[]
  reassessed: number
  reassessFailed: number
}

// ---- Privacy & data governance (#635): legal hold · data export · right-to-erasure ----

// A legal hold pins an engagement's data against retention expiry / deletion. legalhold.Hold is untagged
// PascalCase; ReleasedAt zero (year <= 1) ⇒ still active.
export interface LegalHold {
  tenantId: string
  engagementId: string
  reason: string
  placedBy: string
  placedAt: string
  releasedBy: string
  releasedAt: string
}

// The subject-access / DPO export bundle for one engagement (read-only, audited).
export interface PrivacyExportBundle {
  engagementId: string
  generatedAt: string
  detectionCount: number
  legalHolds: LegalHold[]
}

export interface DashboardTrendPoint {
  date: string
  counts: Record<string, number>
}

export interface DashboardSecurityOperations {
  rangeDays: number
  generatedAt: string
  assetPosture: Record<string, number>
  assetsByCriticality: Record<string, number>
  activeFindingsBySeverity: Record<string, number>
  findingsOverTime: DashboardTrendPoint[]
  findingsWithoutTimestamp: number
  externalFindingsIncluded: boolean
}

// ---- Vulnerability intelligence (#514) ----

export type VulnerabilityAdvisoryStatus = 'active' | 'rejected' | 'withdrawn'
export type VulnerabilityRiskTrend = 'none' | 'new' | 'increased' | 'decreased' | 'unchanged'
export type VulnerabilityCoverageState = 'affected' | 'evaluated_not_affected' | 'not_evaluated' | 'unsupported_identity' | 'incomplete_inventory'
export type VulnerabilitySourceAdapter = 'osv' | 'csaf' | 'oval' | 'nvd' | 'ghsa' | 'gitlab' | 'cisa_kev' | 'first_epss' | 'public_exploit' | 'vulncheck_kev'
export type VulnerabilitySyncMode = 'incremental' | 'full'
export type VulnerabilitySyncState = 'queued' | 'running' | 'succeeded' | 'partial' | 'failed' | 'superseded'

export interface VulnerabilityEvaluationLag {
  advisoryId: string
  currentRevision: number
  evaluatedRevision: number
  changedAt: string
}

export interface VulnerabilityIntelligenceOverview {
  enabledSources: number
  staleOrFailedSources: number
  lastSuccessfulSync: string | null
  changedAdvisories24Hours: number
  newlyDisclosed24Hours: number
  newlyIngested24Hours: number
  newlyAffectedAssets24Hours: number
  oldestUnevaluatedRevision: VulnerabilityEvaluationLag | null
  openHighCriticalExposure: number
  pendingRiskActions: number
  queueDepth: number
  deadLetters: number
}

export interface VulnerabilityAdvisory {
  id: string
  aliases: string[]
  summary: string
  cvssVector: string
  cvssScore: number
  status: VulnerabilityAdvisoryStatus
  kev: boolean | null
  epss: number | null
  publicExploit: boolean | null
  activeExploitation: boolean | null
  sources: string[]
  revision: number
  changedFields: string[]
  syncRunIds: string[]
  changedAt: string
  activeAffectedCount: number
  affectedAssetCount: number
  affectedComponentCount: number
  riskPriority: number
  previousRiskPriority: number
  riskTrend: VulnerabilityRiskTrend
  riskScore: number
  riskScoreChange: number
  detectionStates: string[]
  actionStates: string[]
  lastEvaluation: string | null
  coverageState: VulnerabilityCoverageState
  coverageReason: string
}

export interface VulnerabilityAdvisoryPage {
  items: VulnerabilityAdvisory[]
  next: string
}

export interface VulnerabilityAdvisoryRevisionPage {
  items: VulnerabilityAdvisory[]
  next: number
}

export interface VulnerabilityOccurrence {
  id: string
  engagementId: string
  advisoryId: string
  advisoryRevision: number
  componentId: string
  componentFingerprint: string
  ecosystem: string
  packageName: string
  componentVersion: string
  componentCpe: string
  fixedVersion: string
  matchMethod: string
  confidence: string
  scope: string
  reachability: string
  state: string
  firstDetectedAt: string
  lastDetectedAt: string
  lastEvaluatedAt: string
  updatedAt: string
}

export interface VulnerabilityAssessment {
  id: string
  occurrenceId: string
  advisoryRevision: number
  severity: string
  cvssScore: number
  kev: boolean
  epss: number
  scope: string
  reachability: string
  impact: string
  fixedVersion: string
  occurrenceState: string
  riskScore: number
  priority: number
  reasonCodes: string[]
  assessedAt: string
}

export interface VulnerabilityTransition {
  id: string
  occurrenceId: string
  type: string
  beforeOccurrenceState: string
  afterOccurrenceState: string
  reasonCodes: string[]
  createdAt: string
}

export interface VulnerabilityAction {
  id: string
  engagementId: string
  occurrenceId: string
  findingId: string
  type: string
  status: string
  title: string
  reasonCodes: string[]
  createdAt: string
  updatedAt: string
}

export interface VulnerabilitySourceAdapterInfo {
  type: VulnerabilitySourceAdapter
  implemented: boolean
  supportsTest: boolean
  supportsCredentials: boolean
}

export interface VulnerabilitySyncCounts {
  processed: number
  inserted: number
  updated: number
  unchanged: number
  skipped: number
  quarantined: number
}

export interface VulnerabilityAffectedRevision {
  advisoryId: string
  revision: number
  changedAt: string
}

export interface VulnerabilitySyncRun {
  id: string
  sourceId: string
  adapterType: string
  mode: VulnerabilitySyncMode
  trigger: string
  actor: string
  durableJobId: string
  attempts: number
  deadLettered: boolean
  affectedRevisions: VulnerabilityAffectedRevision[]
  affectedRevisionsTruncated: boolean
  checkpoint: Record<string, unknown>
  counts: VulnerabilitySyncCounts
  errorSamples: string[]
  state: VulnerabilitySyncState
  startedAt: string | null
  finishedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface VulnerabilityCursor {
  beforeTime: string
  beforeId: string
}

export interface VulnerabilitySyncRunPage {
  items: VulnerabilitySyncRun[]
  next: VulnerabilityCursor | null
}

export interface VulnerabilitySourceHealth {
  state: string
  stale: boolean
  latestRun: VulnerabilitySyncRun | null
  lastSuccessfulAt: string | null
  freshUntil: string | null
}

export interface VulnerabilitySource {
  id: string
  key: string
  name: string
  adapterType: VulnerabilitySourceAdapter
  endpoint: string
  enabled: boolean
  archived: boolean
  cadenceSeconds: number
  staleAfterSeconds: number
  syncMode: VulnerabilitySyncMode
  adapterConfig: Record<string, unknown>
  credentialConfigured: boolean
  version: number
  createdAt: string
  updatedAt: string
  health: VulnerabilitySourceHealth
}

export interface VulnerabilitySourceInput {
  key: string
  name: string
  adapterType: VulnerabilitySourceAdapter
  endpoint: string
  enabled: boolean
  cadenceSeconds: number
  staleAfterSeconds: number
  syncMode: VulnerabilitySyncMode
  adapterConfig: Record<string, unknown>
  credentialRef?: string | null
  expectedVersion?: number
}

export interface VulnerabilitySyncAccepted {
  runId: string
  sourceId: string
  mode: VulnerabilitySyncMode
  state: VulnerabilitySyncState
  created: boolean
}

export interface VulnerabilitySyncBatchAccepted {
  runs: VulnerabilitySyncAccepted[]
  failed: Array<{ sourceId: string; error: string }>
  requested: number
}

export interface VulnerabilityReconcileAccepted {
  runId: string
  jobId: string
  scope: 'tenant' | 'advisory'
  advisoryId: string
  state: 'queued' | 'running' | 'succeeded' | 'failed'
  created: boolean
}

export type IntegrationFieldKind = 'text' | 'password' | 'boolean'
export type IntegrationCapability = 'test_connection' | 'discover_pipelines' | 'read_runs' | 'tickets' | 'documents'

export interface IntegrationFieldDescriptor {
  name: string
  label: string
  kind: IntegrationFieldKind
  required: boolean
  description: string
}

export interface IntegrationProviderDescriptor {
  provider: string
  name: string
  description: string
  capabilities: IntegrationCapability[]
  configFields: IntegrationFieldDescriptor[]
  secretFields: IntegrationFieldDescriptor[]
}

export interface Integration {
  id: string
  provider: string
  name: string
  endpoint: string
  config: Record<string, unknown>
  allowPrivateNetwork: boolean
  pollIntervalSeconds: number
  enabled: boolean
  archived: boolean
  version: number
  connectionRevision: number
  credentialRevision: number
  credentialConfigured: boolean
  createdAt: string
  updatedAt: string
}

export interface IntegrationInput {
  provider: string
  name: string
  endpoint: string
  config: Record<string, unknown>
  allowPrivateNetwork: boolean
  pollIntervalSeconds: number
}

export interface IntegrationPipeline {
  externalKey: string
  name: string
  fullName: string
  kind: string
  url: string
}

export type IntegrationOperationType = 'test' | 'discover' | 'poll'
export type IntegrationOperationState = 'queued' | 'running' | 'succeeded' | 'partial' | 'failed' | 'cancelled'

export interface IntegrationOperation {
  id: string
  integrationId: string
  /** Undefined only while connected to a server that predates operation revision responses. */
  connectionRevision?: number
  /** Undefined only while connected to a server that predates operation revision responses. */
  credentialRevision?: number
  type: IntegrationOperationType
  state: IntegrationOperationState
  checkpoint: string
  counts: { pipelines: number; runs: number; linked: number; unlinked: number; errors: number }
  errors: string[]
  pipelines: IntegrationPipeline[]
  jobId: string
  actor: string
  startedAt: string | null
  finishedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface IntegrationBinding {
  id: string
  integrationId: string
  projectId: string
  externalKey: string
  externalName: string
  version: number
  createdAt: string
  updatedAt: string
}

export type IntegrationRunLifecycle = 'queued' | 'running' | 'completed'
export type IntegrationRunResult = 'success' | 'failure' | 'unstable' | 'aborted' | 'not_built' | 'unknown'
export type IntegrationCorrelation = 'linked' | 'missing' | 'ambiguous'

export interface IntegrationExternalRun {
  id: string
  integrationId: string
  bindingId: string
  providerKey: string
  pipelineKey: string
  number: string
  url: string
  lifecycle: IntegrationRunLifecycle
  result: IntegrationRunResult
  revision: string
  branch: string
  analysisId: string
  correlation: IntegrationCorrelation
  queuedAt: string | null
  startedAt: string | null
  finishedAt: string | null
  providerUpdatedAt: string
  createdAt: string
  updatedAt: string
}
