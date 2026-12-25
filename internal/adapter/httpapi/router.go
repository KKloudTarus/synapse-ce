// Package httpapi is the HTTP driving adapter: it maps routes to use case services.
package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"path"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/aitriagereview"
	"github.com/KKloudTarus/synapse-ce/internal/domain/authz"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/offensivepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	userdom "github.com/KKloudTarus/synapse-ce/internal/domain/user"
	"github.com/KKloudTarus/synapse-ce/internal/domain/writeupdraft"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	cycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcycle"
	relationshipuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentrelationship"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	audituc "github.com/KKloudTarus/synapse-ce/internal/usecase/audit"
	aupuc "github.com/KKloudTarus/synapse-ce/internal/usecase/aup"
	credentialsuc "github.com/KKloudTarus/synapse-ce/internal/usecase/credentials"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	dastverifieruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	findingsuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findings"
	inboxuc "github.com/KKloudTarus/synapse-ce/internal/usecase/inbox"
	integrationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/integrations"
	notificationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/notification"
	ownershipuc "github.com/KKloudTarus/synapse-ce/internal/usecase/ownership"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	scmwebhookuc "github.com/KKloudTarus/synapse-ce/internal/usecase/scmwebhook"
	siemuc "github.com/KKloudTarus/synapse-ce/internal/usecase/siem"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/slauc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/teamslink"
	tenancyuc "github.com/KKloudTarus/synapse-ce/internal/usecase/tenancy"
	transferuc "github.com/KKloudTarus/synapse-ce/internal/usecase/transfer"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/usercontacts"
	usersuc "github.com/KKloudTarus/synapse-ce/internal/usecase/users"
	vexuc "github.com/KKloudTarus/synapse-ce/internal/usecase/vex"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityactionuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityinteluc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitymonitor"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityreconciliation"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitysourceuc"
)

// Router wires HTTP routes to use case services.
type Router struct {
	ownership                *ownershipuc.Service
	ownershipMode            string
	ownershipUnavailable     string
	log                      *slog.Logger
	accessLogEnabled         bool
	httpObserver             HTTPObserver
	auth                     *Authenticator
	oidc                     OIDCService
	oidcFrontendURL          string
	legacyOIDCFence          func(context.Context) error
	enterprise               *enterpriseDeps
	eng                      *enguc.Service
	sca                      *scauc.Service
	aup                      *aupuc.Service
	findings                 *findingsuc.Service
	export                   *exportuc.Service
	report                   *reportuc.Service
	evidence                 *evidenceuc.Service
	recon                    *reconuc.Service
	logs                     ports.LogStream
	transfer                 *transferuc.Service
	audit                    *audituc.Service
	vex                      *vexuc.Service
	users                    *usersuc.Service
	userContacts             *usercontacts.Service
	assigneeReview           ports.AssigneeReviewReader
	userPicker               ports.UserPickerReader
	credentials              *credentialsuc.Service
	integrations             *integrationuc.Service
	ticketing                ticketWorkflow
	documentPublishing       documentPublishing
	documentScheduling       documentScheduling
	documentScheduleIDs      ports.IDGenerator
	documentScheduleHistory  documentScheduleHistory
	dastVerifier             runtimeVerifierService
	dastWorkflow             dastWorkflowService
	dastRun                  dastRunService             // optional; nil ⇒ DAST verification runs execute synchronously in-process
	agent                    *agentDeps                 // optional; nil ⇒ agent routes are not registered
	exploitation             findingVerifier            // optional; nil ⇒ the verify route is not registered
	judgments                judgmentService            // optional; nil ⇒ judgment routes are not registered
	dastProofs               dastProofPresenter         // optional; nil ⇒ DAST findings are listed as stored
	autoVerifier             autoVerifierService        // optional; nil ⇒ the LLM auto-verify route is not registered
	threatModels             threatModelService         // optional; nil ⇒ threat-model routes are not registered
	drafts                   writeupDraftService        // optional; nil ⇒ writeup-draft sign-off routes are not registered
	aiTriageReviews          aiTriageReviewService      // optional; nil ⇒ AI-triage review queue routes are not registered
	projects                 projectService             // optional; nil ⇒ project routes are not registered
	assets                   assetService               // optional; nil ⇒ fleet asset routes are not registered
	hostVulns                hostVulnerabilityService   // optional; nil ⇒ host vulnerability routes are not registered (#820)
	findingSummaries         ports.FindingSummaryReader // optional; nil ⇒ engagement list rows carry no finding counts
	scanJobs                 ports.ScanJobStore         // optional; nil ⇒ engagement list rows carry no last scan
	queuedScans              ports.HostScanReader       // optional; nil ⇒ running scans carry no queue state
	scanRunHistory           scanRunHistoryReader       // optional; normalized provenance read side for the existing scan-runs route
	offensivePolicy          *offensivepolicy.Register  // optional; nil ⇒ the policy register route is not registered
	responses                responseService            // optional; nil ⇒ governed defensive-response routes are not registered (#425)
	responseIDs              ports.IDGenerator          // set with responses; mints the server-authoritative action id
	responseHaltStatus       responseHaltStatusReader   // set with responses when the service can read its halt state back
	connectors               connectorService           // optional; nil ⇒ source-control connector routes are not registered
	cspm                     *cspm.Service              // optional; nil ⇒ CSPM routes are not registered
	businessAssets           businessAssetService       // optional; nil ⇒ business-level Asset routes are not registered
	attackPaths              attackPathService          // optional; nil ⇒ attack-path routes are not registered
	coverage                 coverageService            // optional; nil ⇒ fleet coverage/agent-view routes are not registered
	coverageWindows          coverageWindowReader       // optional; nil ⇒ immutable telemetry coverage-window routes are not registered
	privacyPolicies          privacyPolicyService       // optional; nil ⇒ tenant source-privacy policy routes are not registered
	incidents                incidentReader             // optional; nil ⇒ incident read routes are not registered (#594 C7)
	incidentTriage           incidentTriager            // optional; nil ⇒ incident triage routes are not registered (#594 C5)
	incidentRiskReassessor   incidentRiskReassessor     // optional; nil ⇒ the tri-score reassess route is not registered (#594 C3/D/X5)
	incidentCorrelator       incidentCorrelator         // optional; nil ⇒ the correlation route is not registered (#594 C2/C3)
	endpointProcesses        endpointProcessStore       // optional; nil ⇒ the process-report routes are not registered (#594 B5)
	processLearner           processLearner             // optional; nil ⇒ reported processes are not folded into the behavior baseline (#594 D)
	behaviorRebaseliner      behaviorRebaseliner        // optional; nil ⇒ the behavior-baseline re-baseline route is not registered (#594 D)
	hostAssets               hostAssetVerifier          // optional; verifies an id is a live host asset before the operator process/rebaseline routes mutate state
	desiredCapabilities      desiredCapabilityService   // optional; nil ⇒ the desired-vs-observed routes are not registered (#633)
	legalHolds               legalHoldService           // optional; nil ⇒ the legal-hold routes are not registered (#635)
	privacyExport            privacyExporter            // optional; nil ⇒ the data-export route is not registered (#635)
	dataPurge                dataPurger                 // optional; nil ⇒ the on-demand data-deletion route is not registered (#635)
	endpointTimeline         endpointTimelineReader     // optional; nil ⇒ the State-Timeline read route is not registered (#594 B7)
	retroHunter              retroHunter                // optional; nil ⇒ the retro-hunt route is not registered (#594 B7)
	sarif                    sarifIngester              // optional; nil ⇒ the third-party SARIF import route is not registered
	importedFindings         sarifReader                // optional read side for imported findings
	observationBindings      observationBinder          // optional; nil ⇒ every imported link reads as a candidate
	fleetRolloutAdmin        fleetRolloutService        // optional; nil ⇒ the operator rollout routes are not served
	offensiveHalt            offensiveKillSwitch        // optional; nil ⇒ the red-team halt route is not served
	detections               detectionReader            // optional read side for the detection ledger (#423)
	detectionProvenance      detectionProvenanceReader  // optional read side for durable detection provenance (#610)
	riskStories              riskStoryReader            // optional read side for the unified per-asset risk story (#427)
	purpleCoverage           purpleCoverageReader       // optional read side for purple-team coverage (#426)
	purpleTeam               purpleTeamRunner           // optional producer: runs governed emulation → coverage (#426)
	accuracyRuns             accuracyRunReader          // optional read side for the engine detection-accuracy trend (#860 D8.6)
	chainRehearsal           chainRehearser             // optional: governed exploitation chain rehearsal (simulation)
	fleet                    *fleetRouter               // optional; nil ⇒ agent transport plane is not served
	inboundWebhooks          *inboundWebhookPlane       // separate header-HMAC auth plane, no human fallback
	inboundWebhookAdmin      *scmwebhookuc.Service      // tenant-authorized SCM endpoint provision/rotation
	jiraWebhookAdmin         jiraWebhookAdmin
	fleetAdmin               fleetAdminService       // optional; nil ⇒ operator agent-admin routes not registered
	fleetKeys                fleetKeyAdmin           // optional; nil ⇒ operator signing-key routes not registered (A4 #625)
	qualityGates             qualityGateService      // optional; nil ⇒ quality-gate routes are not registered
	localTargetCheck         func(path string) error // optional; the operator floor on local scan targets (#1701)
	qualityProfiles          qualityProfileService   // optional; nil ⇒ quality-profile routes are not registered
	rules                    rulesService            // optional; nil ⇒ rule catalog routes are not registered
	dastScan                 dastScanService
	vulnerabilitySources     *vulnerabilitysourceuc.Service
	vulnerabilityMonitor     *vulnerabilitymonitor.Service
	vulnerabilityReconcile   *vulnerabilityreconciliation.Service
	vulnerabilityAudit       ports.AuditLogger
	vulnerabilityRead        *vulnerabilityinteluc.Service
	vulnerabilityActions     *vulnerabilityactionuc.Service
	sla                      *slauc.Service
	capabilities             capabilityCatalog // optional; nil ⇒ the capability catalog route is not registered
	readiness                readinessConfig
	assessmentCycles         *cycleuc.APIService
	assessmentSnapshots      *snapshotuc.Service
	assessmentComparisons    *comparisonuc.Service
	assessmentRelationships  *relationshipuc.Service
	assessmentCycleAPI       bool
	assessmentCycleDualWrite func(string) bool
	assessmentLifecycleRead  func(string) bool
	assessmentLifecycleUI    func(string) bool
	incidentResponses        incidentResponseCoordinator // optional; nil ⇒ incident-scoped governed response route is not registered
	responseObservers        responseObserverAdmin       // optional; nil ⇒ response-observer assignment route is not registered
	notifications            *notificationuc.Service     // optional; nil ⇒ tenant notification management routes are not registered
	inbox                    *inboxuc.Service
	// teamsLink and teamsVerifier run Microsoft Teams personal delivery (#1420); nil leaves the bot
	// endpoint and the Teams link route unregistered.
	teamsLink      *teamslink.Service
	teamsVerifier  ports.TeamsActivityVerifier
	siem           *siemuc.Service
	tenantSettings *tenancyuc.Service // optional; nil ⇒ the tenant settings routes are not registered
}

// findingVerifier is the narrow slice of the exploitation use-case the verify endpoint needs:
// apply a distinct-verifier verdict that seals evidence + (if it passes) raises the score.
// *exploitation.Service satisfies it.
type findingVerifier interface {
	Confirm(ctx context.Context, verifier string, engagementID, findingID shared.ID, score int, rationale string, expectedVersion int) (finding.Finding, error)
}

// SetExploitation wires the evidence-gated finding-verify endpoint.
func (rt *Router) SetExploitation(v findingVerifier) { rt.exploitation = v }

// judgmentService is the narrow slice of the analysis use-case the HTTP layer needs: list
// the engagement's AI judgments (read) and apply a distinct-verifier verdict / human acceptance.
// Verify + Accept are gated by PermReview (separation of duties; never a machine role). Propose is
// NOT exposed here – judgments are proposed by the agent via the tool catalog, and the
// score-mover is off the broad read port. *analysis.Service satisfies this.
type judgmentService interface {
	List(ctx context.Context, engagementID shared.ID) ([]judgment.Judgment, error)
	Verify(ctx context.Context, verifier string, engagementID, judgmentID shared.ID, score int, rationale string, expectedVersion int) (judgment.Judgment, error)
	Accept(ctx context.Context, by string, engagementID, judgmentID shared.ID, expectedVersion int) (judgment.Judgment, error)
}

// writeupDraftService is the human sign-off slice of the writeupdraft use case: list the
// engagement's drafts, and the human-only edit/accept/reject. (Propose is NOT here – the agent reaches
// it via a separate narrow interface in the agent catalog; a human cannot propose via HTTP.)
type writeupDraftService interface {
	ListByEngagement(ctx context.Context, engagementID shared.ID) ([]writeupdraft.Draft, error)
	Edit(ctx context.Context, principal string, engagementID, id shared.ID, description, remediation string) (writeupdraft.Draft, error)
	Accept(ctx context.Context, principal string, engagementID, id shared.ID) (writeupdraft.Draft, error)
	Reject(ctx context.Context, principal string, engagementID, id shared.ID) (writeupdraft.Draft, error)
}

type aiTriageReviewService interface {
	List(ctx context.Context, tenantID shared.ID, filter ports.AITriageReviewFilter) ([]aitriagereview.Review, error)
	Claim(ctx context.Context, tenantID, id shared.ID, actor string, expectedVersion int) (aitriagereview.Review, error)
	Decide(ctx context.Context, tenantID, id shared.ID, actor string, decision aitriagereview.Decision, rationale string, expectedVersion int) (aitriagereview.Review, error)
}

// SetJudgments wires the AI judgment lifecycle endpoints. nil ⇒ routes are not registered.
func (rt *Router) SetJudgments(s judgmentService) { rt.judgments = s }

// SetAutoVerifier wires the optional automated LLM judgment-verifier (nil ⇒ the auto-verify route is
// not registered). It seals a distinct-verifier verdict on each proposed gated judgment.
func (rt *Router) SetAutoVerifier(s autoVerifierService) { rt.autoVerifier = s }

// runtimeVerifierService is the narrow HTTP slice for applying approved DAST/runtime verifier
// results. It validates the typed proof class and delegates to analysis.Verify; it is deliberately
// separate from the agent and does not run probes.
type runtimeVerifierService interface {
	Apply(ctx context.Context, engagementID shared.ID, r dastverifieruc.Result) (judgment.Judgment, error)
}

// SetRuntimeVerifier wires typed runtime-verifier result ingestion. nil means the route is absent.
func (rt *Router) SetRuntimeVerifier(s runtimeVerifierService) { rt.dastVerifier = s }

type dastWorkflowService interface {
	Propose(ctx context.Context, actor string, engagementID shared.ID, probe dastrunner.Probe) (dastworkflowuc.Proposal, error)
	Decide(ctx context.Context, human string, engagementID, actionID shared.ID, approve bool, reason string) (agent.ApprovalDecision, error)
	Run(ctx context.Context, actor string, engagementID, actionID shared.ID, probe dastrunner.Probe) (dastrunner.Result, error)
}

// SetDASTWorkflow wires the governed safe-DAST proposal/approval/run endpoints.
func (rt *Router) SetDASTWorkflow(s dastWorkflowService) { rt.dastWorkflow = s }

// dastRunService is the durable-execution slice: submit a governed DAST verification as a worker job and
// read its status. *dastrun.Service satisfies it. Left unset, a verification run executes synchronously.
type dastRunService interface {
	Submit(ctx context.Context, engagementID, actionID shared.ID, actor string, probe dastrunner.Probe) (dastrun.Run, error)
	GetRun(ctx context.Context, tenantID, runID shared.ID) (dastrun.Run, error)
	// GetRunStatus reads a run and the outcome its custody evidence supports, without side effects.
	GetRunStatus(ctx context.Context, tenantID, runID shared.ID) (dastrun.Run, dastrun.Outcome, error)
}

// SetDASTRunner wires durable DAST verification execution: the run route enqueues a job and a status
// route reads it. nil ⇒ the run route executes the probe synchronously (dev / in-memory).
func (rt *Router) SetDASTRunner(s dastRunService) { rt.dastRun = s }

type dastScanService interface {
	ProposeScan(context.Context, string, shared.ID, dastworkflowuc.ScanConfig) (dastworkflowuc.Proposal, error)
	RunScan(context.Context, string, shared.ID, shared.ID, dastworkflowuc.ScanConfig) (dastworkflowuc.ScanResult, error)
}

// SetDASTScan wires secret-free authenticated DAST scan endpoints.
func (rt *Router) SetDASTScan(s dastScanService) { rt.dastScan = s }

// SetThreatModel wires the architecture threat-model ingest/read endpoints. nil ⇒ not registered.
func (rt *Router) SetThreatModel(s threatModelService) { rt.threatModels = s }

// SetWriteupDrafts wires the human sign-off endpoints for AI-proposed write-up drafts. nil ⇒ not registered.
func (rt *Router) SetWriteupDrafts(s writeupDraftService) { rt.drafts = s }

// SetAITriageReviews wires the tenant-scoped human review queue.
func (rt *Router) SetAITriageReviews(s aiTriageReviewService) { rt.aiTriageReviews = s }

// qualityGateService is the HTTP slice for tenant-scoped gate management.
type qualityGateService interface {
	List(context.Context, shared.ID) ([]qualitygate.Gate, error)
	Get(context.Context, shared.ID, string) (qualitygate.Gate, error)
	Create(context.Context, string, shared.ID, qualitygate.Gate) (qualitygate.Gate, error)
	Update(context.Context, string, shared.ID, string, qualitygate.Gate) (qualitygate.Gate, error)
	Delete(context.Context, string, shared.ID, string) error
}

// SetQualityGates wires quality gate management endpoints.
func (rt *Router) SetQualityGates(s qualityGateService) { rt.qualityGates = s }

// SetLocalTargetCheck installs the operator's floor on local scan targets, so a scan naming a path
// the server will refuse is answered 400 at submit. The acquirer enforces the same floor at execution
// whether or not this is set.
func (rt *Router) SetLocalTargetCheck(check func(path string) error) { rt.localTargetCheck = check }

// SetRules wires the rule catalog endpoints. nil ⇒ not registered.
func (rt *Router) SetRules(s rulesService) { rt.rules = s }

// SetVulnerabilityIntelligence wires source management and durable sync routes.
func (rt *Router) SetVulnerabilityIntelligence(sources *vulnerabilitysourceuc.Service, monitor *vulnerabilitymonitor.Service) {
	rt.vulnerabilitySources = sources
	rt.vulnerabilityMonitor = monitor
}

func (rt *Router) SetVulnerabilityReconciliation(service *vulnerabilityreconciliation.Service) {
	rt.vulnerabilityReconcile = service
}

func (rt *Router) SetVulnerabilityAudit(audit ports.AuditLogger) { rt.vulnerabilityAudit = audit }

func (rt *Router) SetVulnerabilityReadModel(service *vulnerabilityinteluc.Service) {
	rt.vulnerabilityRead = service
}

func (rt *Router) SetVulnerabilityActions(actions *vulnerabilityactionuc.Service) {
	rt.vulnerabilityActions = actions
}

func (rt *Router) SetAssessmentCycles(service *cycleuc.APIService, apiEnabled bool, dualWrite func(string) bool) {
	rt.assessmentCycles = service
	rt.assessmentCycleAPI = apiEnabled
	rt.assessmentCycleDualWrite = dualWrite
}

func (rt *Router) SetAssessmentLifecycleRollout(readEnabled, uiEnabled func(string) bool) {
	rt.assessmentLifecycleRead = readEnabled
	rt.assessmentLifecycleUI = uiEnabled
}

func (rt *Router) SetAssessmentSnapshots(service *snapshotuc.Service) {
	rt.assessmentSnapshots = service
}

func (rt *Router) SetAssessmentComparisons(service *comparisonuc.Service) {
	rt.assessmentComparisons = service
}

func (rt *Router) SetAssessmentRelationships(service *relationshipuc.Service) {
	rt.assessmentRelationships = service
}

func (rt *Router) requireAssessmentLifecycleRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rt.assessmentLifecycleRead != nil && !rt.assessmentLifecycleRead(TenantFrom(r.Context())) {
			writeJSON(w, http.StatusNotFound, errorBody{Error: "assessment_lifecycle_read_disabled"})
			return
		}
		next(w, r)
	}
}

func (rt *Router) requireAssessmentLifecycleWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rt.assessmentLifecycleRead == nil || !rt.assessmentLifecycleRead(TenantFrom(r.Context())) {
			writeJSON(w, http.StatusNotFound, errorBody{Error: "assessment_lifecycle_write_disabled"})
			return
		}
		next(w, r)
	}
}

// SetSLA wires the opt-in risk-based remediation governance API.
func (rt *Router) SetSLA(service *slauc.Service) { rt.sla = service }

// SetNotifications wires tenant-managed channels, rules, and delivery history.
func (rt *Router) SetNotifications(service *notificationuc.Service) { rt.notifications = service }

// SetSIEM wires tenant SIEM sink management. Nil leaves the routes unregistered.
func (rt *Router) SetSIEM(service *siemuc.Service) { rt.siem = service }

// SetIntegrations wires the CI/CD integration API.
func (rt *Router) SetIntegrations(service *integrationuc.Service) { rt.integrations = service }

// SetInboundWebhookAdmin exposes tenant-authorized provider endpoint lifecycle.
func (rt *Router) SetInboundWebhookAdmin(service *scmwebhookuc.Service) {
	rt.inboundWebhookAdmin = service
}

// SetObservability installs the optional bounded HTTP observer and access-log policy.
// A nil observer disables metrics feed but access logging (if enabled) still runs.
func (rt *Router) SetObservability(accessLogEnabled bool, observer HTTPObserver) {
	rt.accessLogEnabled = accessLogEnabled
	rt.httpObserver = observer
}

// NewRouter builds the HTTP router.
func NewRouter(log *slog.Logger, auth *Authenticator, eng *enguc.Service, sca *scauc.Service, aup *aupuc.Service, findings *findingsuc.Service, export *exportuc.Service, report *reportuc.Service, evidence *evidenceuc.Service, recon *reconuc.Service, logs ports.LogStream, transfer *transferuc.Service, audit *audituc.Service, vex *vexuc.Service, users *usersuc.Service, credentials *credentialsuc.Service) *Router {
	return &Router{log: log, auth: auth, eng: eng, sca: sca, aup: aup, findings: findings, export: export, report: report, evidence: evidence, recon: recon, logs: logs, transfer: transfer, audit: audit, vex: vex, users: users, credentials: credentials}
}

// authz wraps a handler with an RBAC check: the request principal's role must be granted
// perm, else 403. It is the single role chokepoint – every non-public route is registered through
// it, so no handler decides its own authorization. Composed OUTSIDE withEngTenant for engagement
// child routes (role 403 is decided first and cheaply, without revealing whether a cross-tenant
// engagement exists; a role-allowed caller then hits the tenant 404). Machine (mcp/agent) and
// unknown roles are granted nothing here (user.Role.Can), so the human REST API is closed to them.
//
// It asks the same decision (authz.Decide) that handler-level checks use. A request that reaches
// it without a principal is refused with 401 authentication_required: a missing principal is never
// treated as the operator or as any role.
func (rt *Router) authz(perm userdom.Permission, h http.HandlerFunc) http.HandlerFunc {
	return rt.authorize(authz.Action{Permission: perm}, h)
}

// authenticated guards a route that needs an authenticated human principal but no role, such as
// the consent gate.
func (rt *Router) authenticated(h http.HandlerFunc) http.HandlerFunc {
	return rt.authorize(authz.Action{}, h)
}

// recoverable guards a route that is also one of the closed identity-recovery actions, so a
// recovery-only credential may reach it. perm is still required ("" means no role); the recovery
// tag never widens an ordinary credential.
func (rt *Router) recoverable(perm userdom.Permission, action authz.RecoveryAction, h http.HandlerFunc) http.HandlerFunc {
	return rt.authorize(authz.Action{Permission: perm, Recovery: action}, h)
}

// authorize is the one route-level enforcement point for authz.Decide.
func (rt *Router) authorize(action authz.Action, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		decision := decideRequest(r, action)
		if decision.Allowed {
			h(w, r)
			return
		}
		if decision.Reason == authz.ReasonUnauthenticated {
			authenticationRequired(w)
			return
		}
		message := "insufficient permissions for this action"
		if action.Permission != "" {
			message = "insufficient permissions: this action requires the " + string(action.Permission) + " capability"
		}
		writeJSON(w, http.StatusForbidden, errorBody{Error: message, Code: CodePermissionDenied})
	}
}

// withEngTenant wraps an engagement-scoped CHILD-resource handler with a tenant-isolation
// precondition. The {id} path segment is the engagement id; the wrapped
// handler runs only if that engagement exists AND belongs to the caller's tenant. A missing
// OR cross-tenant engagement yields 404 (existence is never revealed) BEFORE the child resource
// (findings, evidence, credentials, scans, recon runs, agent sessions, reports, …) is touched.
//
// This is the SINGLE chokepoint that makes every "/engagements/{id}/…" child route tenant-
// isolated, so no individual handler can forget the check. The engagement-row routes (Get + the
// five mutations) are scoped at the service layer instead, and the two body-keyed routes
// (POST /sca/scans, POST /engagements/import) check tenancy in their handlers. The decorator runs
// as the matched handler, so r.PathValue("id") is populated.
func (rt *Router) withEngTenant(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := rt.eng.RequireVisible(r.Context(), shared.ID(TenantFrom(r.Context())), shared.ID(r.PathValue("id"))); err != nil {
			writeError(w, rt.log, err)
			return
		}
		h(w, r)
	}
}

// routes registers every route on a fresh ServeMux and returns it. Split out from Handler so the
// hostile validation harness can drive the real route → authz → withEngTenant → handler
// chain directly with a context-injected principal – exercising the production authorization wiring
// without the auth/AUP middleware (which are validated separately).
func (rt *Router) routes() *http.ServeMux {
	mux := http.NewServeMux()
	if rt.ticketing != nil {
		rt.mountJiraInboundWebhook(mux)
		mux.HandleFunc("GET /api/v1/ticket-mappings", rt.authz(userdom.PermView, rt.listTicketMappings))
		mux.HandleFunc("POST /api/v1/ticket-mappings", rt.authz(userdom.PermAdminister, rt.saveTicketMapping))
		mux.HandleFunc("PUT /api/v1/ticket-mappings/{mappingID}", rt.authz(userdom.PermAdminister, rt.saveTicketMapping))
		mux.HandleFunc("DELETE /api/v1/ticket-mappings/{mappingID}", rt.authz(userdom.PermAdminister, rt.deleteTicketMapping))
		mux.HandleFunc("GET /api/v1/integrations/{integrationID}/jira-metadata", rt.authz(userdom.PermManageIntegrations, rt.jiraMetadata))
		mux.HandleFunc("GET /api/v1/integrations/{integrationID}/ticket-metadata", rt.authz(userdom.PermManageIntegrations, rt.jiraMetadata))
		mux.HandleFunc("POST /api/v1/integrations/{integrationID}/jira-breaker/reset", rt.authz(userdom.PermAdminister, rt.resetJiraBreaker))
		mux.HandleFunc("GET /api/v1/engagements/{id}/findings/{fid}/tickets", rt.authz(userdom.PermView, rt.withEngTenant(rt.findingTickets)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/findings/{fid}/ticket-observations", rt.authz(userdom.PermView, rt.withEngTenant(rt.findingTicketObservations)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/findings/{fid}/tickets", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.linkTicket)))
		mux.HandleFunc("DELETE /api/v1/engagements/{id}/findings/{fid}/tickets/{linkID}", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.unlinkTicket)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/findings/{fid}/ticket-preview", rt.authz(userdom.PermView, rt.withEngTenant(rt.previewTicket)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/findings/{fid}/ticket-submit", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.submitTicket)))
		if rt.projects != nil {
			mux.HandleFunc("GET /api/v1/projects/{key}/source-findings/{fid}/tickets", rt.authz(userdom.PermView, rt.withProjectSourceContext(rt.findingTickets)))
			mux.HandleFunc("GET /api/v1/projects/{key}/source-findings/{fid}/ticket-observations", rt.authz(userdom.PermView, rt.withProjectSourceContext(rt.findingTicketObservations)))
			mux.HandleFunc("POST /api/v1/projects/{key}/source-findings/{fid}/tickets", rt.authz(userdom.PermTriage, rt.withProjectSourceContext(rt.linkTicket)))
			mux.HandleFunc("DELETE /api/v1/projects/{key}/source-findings/{fid}/tickets/{linkID}", rt.authz(userdom.PermTriage, rt.withProjectSourceContext(rt.unlinkTicket)))
			mux.HandleFunc("POST /api/v1/projects/{key}/source-findings/{fid}/ticket-preview", rt.authz(userdom.PermView, rt.withProjectSourceContext(rt.previewTicket)))
			mux.HandleFunc("POST /api/v1/projects/{key}/source-findings/{fid}/ticket-submit", rt.authz(userdom.PermTriage, rt.withProjectSourceContext(rt.submitTicket)))
		}
		mux.HandleFunc("POST /api/v1/engagements/{id}/tickets/bulk", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.bulkSubmitTickets)))
		mux.HandleFunc("POST /api/v1/ticket-intents/{intentID}/reconcile", rt.authz(userdom.PermTriage, rt.reconcileTicket))
		mux.HandleFunc("POST /api/v1/ticket-intents/{intentID}/retry", rt.authz(userdom.PermAdminister, rt.retryTicket))
	}
	if rt.documentPublishing != nil {
		mux.HandleFunc("POST /api/v1/document-publications", rt.authz(userdom.PermReview, rt.publishDocument))
		mux.HandleFunc("GET /api/v1/document-publications/{id}", rt.authz(userdom.PermView, rt.documentIntent))
		mux.HandleFunc("POST /api/v1/document-publications/{id}/resume", rt.authz(userdom.PermReview, rt.resumePreparedDocumentPublication))
		mux.HandleFunc("GET /api/v1/document-links/{id}/snapshots", rt.authz(userdom.PermView, rt.documentSnapshots))
		mux.HandleFunc("DELETE /api/v1/document-links/{id}", rt.authz(userdom.PermReview, rt.unpublishDocument))
		mux.HandleFunc("GET /api/v1/engagements/{id}/documents", rt.authz(userdom.PermView, rt.withEngTenant(rt.engagementDocuments)))
		mux.HandleFunc("GET /api/v1/projects/{key}/documents", rt.authz(userdom.PermView, rt.projectDocuments))
	}
	if rt.documentScheduling != nil {
		mux.HandleFunc("POST /api/v1/document-schedules", rt.authz(userdom.PermReview, rt.saveDocumentSchedule))
		mux.HandleFunc("GET /api/v1/document-schedules", rt.authz(userdom.PermView, rt.listDocumentSchedules))
		mux.HandleFunc("DELETE /api/v1/document-schedules/{id}", rt.authz(userdom.PermReview, rt.disableDocumentSchedule))
		mux.HandleFunc("GET /api/v1/document-schedules/email-destinations", rt.authz(userdom.PermReview, rt.documentScheduleEmailDestinations))
	}
	if rt.documentScheduleHistory != nil {
		mux.HandleFunc("GET /api/v1/document-schedules/{id}/runs", rt.authz(userdom.PermView, rt.documentScheduleRuns))
	}
	rt.registerOwnership(mux)
	rt.registerEnterprise(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "synapse-api"})
	})
	mux.HandleFunc("GET /readyz", rt.ready)
	if rt.oidc != nil || rt.enterprise != nil {
		if rt.oidc != nil {
			mux.HandleFunc("GET /api/auth/oidc/login", rt.oidcLogin)
			mux.HandleFunc("GET /api/auth/oidc/callback", rt.oidcCallback)
		}
		mux.HandleFunc("GET /api/auth/session", rt.oidcSession)
		mux.HandleFunc("POST /api/auth/logout", rt.recoverable("", authz.RecoveryLogout, rt.oidcLogout))
	}
	// Identity/consent routes carry NO role gate (a brand-new principal must reach them): /aup,
	// /aup/accept, /me, and public probes. EVERY other route below is registered through
	// authz(perm, …) – the single RBAC chokepoint, so no handler decides its own role
	// check. Engagement child routes compose authz OUTSIDE withEngTenant: the role 403 is decided
	// first and cheaply (without revealing whether a cross-tenant engagement exists); a role-allowed
	// caller then hits the tenant 404. Machine (mcp/agent) roles are granted nothing here.
	mux.HandleFunc("GET /api/v1/aup", rt.authenticated(rt.getAUP))
	mux.HandleFunc("POST /api/v1/aup/accept", rt.authenticated(rt.acceptAUP))
	if rt.integrations != nil {
		mux.HandleFunc("GET /api/v1/integration-providers", rt.authz(userdom.PermView, rt.listIntegrationProviders))
		mux.HandleFunc("POST /api/v1/integrations", rt.authz(userdom.PermAdminister, rt.createIntegration))
		mux.HandleFunc("GET /api/v1/integrations", rt.authz(userdom.PermView, rt.listIntegrations))
		mux.HandleFunc("GET /api/v1/integrations/{id}", rt.authz(userdom.PermView, rt.getIntegration))
		mux.HandleFunc("PUT /api/v1/integrations/{id}", rt.authz(userdom.PermAdminister, rt.updateIntegration))
		mux.HandleFunc("POST /api/v1/integrations/{id}/enable", rt.authz(userdom.PermManageIntegrations, rt.enableIntegration))
		mux.HandleFunc("POST /api/v1/integrations/{id}/disable", rt.authz(userdom.PermManageIntegrations, rt.disableIntegration))
		mux.HandleFunc("POST /api/v1/integrations/{id}/archive", rt.authz(userdom.PermManageIntegrations, rt.archiveIntegration))
		mux.HandleFunc("PUT /api/v1/integrations/{id}/credentials", rt.authz(userdom.PermAdminister, rt.putIntegrationCredential))
		mux.HandleFunc("DELETE /api/v1/integrations/{id}/credentials", rt.authz(userdom.PermAdminister, rt.deleteIntegrationCredential))
		mux.HandleFunc("POST /api/v1/integrations/{id}/operations", rt.authz(userdom.PermManageIntegrations, rt.startIntegrationOperation))
		mux.HandleFunc("GET /api/v1/integrations/{id}/operations", rt.authz(userdom.PermView, rt.listIntegrationOperations))
		mux.HandleFunc("GET /api/v1/integration-operations/{operationID}", rt.authz(userdom.PermView, rt.getIntegrationOperation))
		mux.HandleFunc("POST /api/v1/integration-operations/{operationID}/cancel", rt.authz(userdom.PermManageIntegrations, rt.cancelIntegrationOperation))
		mux.HandleFunc("POST /api/v1/integrations/{id}/bindings", rt.authz(userdom.PermManageIntegrations, rt.createIntegrationBinding))
		mux.HandleFunc("GET /api/v1/integrations/{id}/bindings", rt.authz(userdom.PermView, rt.listIntegrationBindings))
		mux.HandleFunc("DELETE /api/v1/integrations/{id}/bindings/{bindingID}", rt.authz(userdom.PermManageIntegrations, rt.deleteIntegrationBinding))
		mux.HandleFunc("GET /api/v1/integrations/{id}/external-runs", rt.authz(userdom.PermView, rt.listIntegrationExternalRuns))
		if rt.inboundWebhookAdmin != nil {
			// The caller supplies a secret for vault sealing. Changing endpoint
			// authentication requires administer, never manage_integrations.
			mux.HandleFunc("POST /api/v1/integrations/{id}/inbound-webhook", rt.authz(userdom.PermAdminister, rt.configureIntegrationInboundWebhook))
		}
	}
	if rt.qualityGates != nil {
		mux.HandleFunc("GET /api/v1/quality-gates", rt.authz(userdom.PermView, rt.listQualityGates))
		mux.HandleFunc("GET /api/v1/quality-gates/{key}", rt.authz(userdom.PermView, rt.getQualityGate))
		mux.HandleFunc("POST /api/v1/quality-gates", rt.authz(userdom.PermOperate, rt.createQualityGate))
		mux.HandleFunc("PUT /api/v1/quality-gates/{key}", rt.authz(userdom.PermOperate, rt.updateQualityGate))
		mux.HandleFunc("DELETE /api/v1/quality-gates/{key}", rt.authz(userdom.PermOperate, rt.deleteQualityGate))
	}
	if rt.qualityProfiles != nil {
		mux.HandleFunc("GET /api/v1/quality-profiles", rt.authz(userdom.PermView, rt.listQualityProfiles))
		mux.HandleFunc("GET /api/v1/quality-profiles/{key}", rt.authz(userdom.PermView, rt.getQualityProfile))
		mux.HandleFunc("POST /api/v1/quality-profiles/{key}/copy", rt.authz(userdom.PermOperate, rt.copyQualityProfile))
		mux.HandleFunc("POST /api/v1/quality-profiles/{key}/activate", rt.authz(userdom.PermOperate, rt.activateProfileRule))
		mux.HandleFunc("POST /api/v1/quality-profiles/{key}/deactivate", rt.authz(userdom.PermOperate, rt.deactivateProfileRule))
		mux.HandleFunc("POST /api/v1/quality-profiles/{key}/severity", rt.authz(userdom.PermOperate, rt.setProfileRuleSeverity))
		mux.HandleFunc("DELETE /api/v1/quality-profiles/{key}", rt.authz(userdom.PermOperate, rt.deleteQualityProfile))
	}
	if rt.aiTriageReviews != nil {
		mux.HandleFunc("GET /api/v1/ai-triage/reviews", rt.authz(userdom.PermView, rt.listAITriageReviews))
		mux.HandleFunc("POST /api/v1/ai-triage/reviews/{rid}/claim", rt.authz(userdom.PermReview, rt.claimAITriageReview))
		mux.HandleFunc("POST /api/v1/ai-triage/reviews/{rid}/decision", rt.authz(userdom.PermReview, rt.decideAITriageReview))
	}
	if rt.sla != nil {
		mux.HandleFunc("GET /api/v1/sla/policies", rt.authz(userdom.PermView, rt.listSLAPolicies))
		mux.HandleFunc("POST /api/v1/sla/policies", rt.authz(userdom.PermAdminister, rt.activateSLAPolicy))
		mux.HandleFunc("GET /api/v1/engagements/{id}/slas", rt.authz(userdom.PermView, rt.withEngTenant(rt.listEngagementSLAs)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/slas/{fid}", rt.authz(userdom.PermView, rt.withEngTenant(rt.getFindingSLA)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/slas/{fid}/assessments", rt.authz(userdom.PermView, rt.withEngTenant(rt.listSLAAssessments)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/slas/{fid}/events", rt.authz(userdom.PermView, rt.withEngTenant(rt.listSLAEvents)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/slas/{fid}/transition", rt.authz(userdom.PermReview, rt.withEngTenant(rt.transitionFindingSLA)))
	}
	if rt.sca != nil {
		mux.HandleFunc("GET /api/v1/ai-triage/observability", rt.authz(userdom.PermView, rt.getAITriageObservability))
	}
	if rt.fleetAdmin != nil {
		mux.HandleFunc("POST /api/v1/agents/enrolment-tokens", rt.authz(userdom.PermAdminister, rt.mintEnrolToken))
		mux.HandleFunc("GET /api/v1/agents", rt.authz(userdom.PermView, rt.listFleetAgents))
		mux.HandleFunc("POST /api/v1/agents/{id}/revoke", rt.authz(userdom.PermAdminister, rt.revokeFleetAgent))
	}
	if rt.fleetKeys != nil {
		mux.HandleFunc("GET /api/v1/agents/{id}/keys", rt.authz(userdom.PermView, rt.listAgentKeys))
		mux.HandleFunc("POST /api/v1/agents/{id}/keys/{keyID}/revoke", rt.authz(userdom.PermAdminister, rt.revokeAgentKey))
	}
	if rt.assets != nil {
		mux.HandleFunc("POST /api/v1/assets", rt.authz(userdom.PermOperate, rt.createAsset))
		mux.HandleFunc("GET /api/v1/assets", rt.authz(userdom.PermView, rt.listAssets))
		mux.HandleFunc("POST /api/v1/assets/edges", rt.authz(userdom.PermOperate, rt.createAssetEdge))
		mux.HandleFunc("GET /api/v1/assets/edges", rt.authz(userdom.PermView, rt.listAssetEdges))
		mux.HandleFunc("GET /api/v1/fleet/workloads", rt.authz(userdom.PermView, rt.listFleetWorkloads))
	}
	if rt.hostVulns != nil {
		mux.HandleFunc("GET /api/v1/assets/hosts", rt.authz(userdom.PermView, rt.listHostVulnerabilities))
		mux.HandleFunc("GET /api/v1/assets/{assetID}/vulnerabilities", rt.authz(userdom.PermView, rt.getHostVulnerabilities))
		mux.HandleFunc("GET /api/v1/assets/{assetID}/packages", rt.authz(userdom.PermView, rt.getHostPackages))
	}
	if rt.notifications != nil {
		mux.HandleFunc("GET /api/v1/notifications/email-settings", rt.authz(userdom.PermAdminister, rt.getNotificationEmailSettings))
		mux.HandleFunc("PUT /api/v1/notifications/email-settings", rt.authz(userdom.PermAdminister, rt.putNotificationEmailSettings))
		// manage_integrations runs existing channels, rules and delivery history (#1358). Creating a
		// channel stays on administer, and so does a PATCH that changes a destination (URL, secret
		// or email recipients): the handler refuses it with 403 for a caller without administer.
		mux.HandleFunc("GET /api/v1/notifications/event-types", rt.authz(userdom.PermView, rt.listNotificationEventTypes))
		mux.HandleFunc("GET /api/v1/notifications/channels", rt.authz(userdom.PermManageIntegrations, rt.listNotificationChannels))
		mux.HandleFunc("POST /api/v1/notifications/channels", rt.authz(userdom.PermAdminister, rt.createNotificationChannel))
		mux.HandleFunc("GET /api/v1/notifications/channels/{nid}", rt.authz(userdom.PermManageIntegrations, rt.getNotificationChannel))
		mux.HandleFunc("PATCH /api/v1/notifications/channels/{nid}", rt.authz(userdom.PermManageIntegrations, rt.updateNotificationChannel))
		mux.HandleFunc("DELETE /api/v1/notifications/channels/{nid}", rt.authz(userdom.PermManageIntegrations, rt.deleteNotificationChannel))
		mux.HandleFunc("POST /api/v1/notifications/channels/{nid}/test", rt.authz(userdom.PermManageIntegrations, rt.testNotificationChannel))
		mux.HandleFunc("POST /api/v1/notifications/channels/{nid}/resume", rt.authz(userdom.PermManageIntegrations, rt.resumeNotificationChannel))
		mux.HandleFunc("POST /api/v1/notifications/slack/conversations", rt.authz(userdom.PermAdminister, rt.listSlackConversations))
		// Tenant defaults of personal delivery (#1418); they answer 404 until the inbox is configured.
		mux.HandleFunc("GET /api/v1/notifications/personal-defaults", rt.authz(userdom.PermManageIntegrations, rt.listPersonalDefaults))
		mux.HandleFunc("PUT /api/v1/notifications/personal-defaults", rt.authz(userdom.PermManageIntegrations, rt.savePersonalDefault))
		mux.HandleFunc("GET /api/v1/notifications/channels/{nid}/health-events", rt.authz(userdom.PermManageIntegrations, rt.listNotificationChannelHealthEvents))
		mux.HandleFunc("GET /api/v1/notifications/engagements/{nid}/settings", rt.authz(userdom.PermManageIntegrations, rt.getNotificationEngagementSetting))
		mux.HandleFunc("PUT /api/v1/notifications/engagements/{nid}/settings", rt.authz(userdom.PermManageIntegrations, rt.putNotificationEngagementSetting))
		mux.HandleFunc("GET /api/v1/notifications/rules", rt.authz(userdom.PermManageIntegrations, rt.listNotificationRules))
		mux.HandleFunc("POST /api/v1/notifications/rules", rt.authz(userdom.PermManageIntegrations, rt.createNotificationRule))
		mux.HandleFunc("GET /api/v1/notifications/rules/{nid}", rt.authz(userdom.PermManageIntegrations, rt.getNotificationRule))
		mux.HandleFunc("PATCH /api/v1/notifications/rules/{nid}", rt.authz(userdom.PermManageIntegrations, rt.updateNotificationRule))
		mux.HandleFunc("DELETE /api/v1/notifications/rules/{nid}", rt.authz(userdom.PermManageIntegrations, rt.deleteNotificationRule))
		mux.HandleFunc("GET /api/v1/notifications/deliveries", rt.authz(userdom.PermManageIntegrations, rt.listNotificationDeliveries))
		mux.HandleFunc("GET /api/v1/notifications/quarantined-sources", rt.authz(userdom.PermManageIntegrations, rt.listNotificationSourceFailures))
		mux.HandleFunc("GET /api/v1/notifications/deliveries/{nid}", rt.authz(userdom.PermManageIntegrations, rt.getNotificationDelivery))
		mux.HandleFunc("GET /api/v1/notifications/deliveries/{nid}/attempts", rt.authz(userdom.PermManageIntegrations, rt.listNotificationAttempts))
		if rt.notifications.TemplatesEnabled() {
			// Custom message templates (#1370): every route needs manage_integrations. The tenant
			// comes from the session; every mutation is revision-guarded and audited with a diff
			// summary that never quotes template source.
			mux.HandleFunc("GET /api/v1/notifications/templates/builtins", rt.authz(userdom.PermManageIntegrations, rt.listBuiltinNotificationTemplates))
			mux.HandleFunc("GET /api/v1/notifications/templates", rt.authz(userdom.PermManageIntegrations, rt.listNotificationTemplates))
			mux.HandleFunc("POST /api/v1/notifications/templates", rt.authz(userdom.PermManageIntegrations, rt.createNotificationTemplate))
			mux.HandleFunc("GET /api/v1/notifications/templates/{nid}", rt.authz(userdom.PermManageIntegrations, rt.getNotificationTemplate))
			mux.HandleFunc("PATCH /api/v1/notifications/templates/{nid}", rt.authz(userdom.PermManageIntegrations, rt.updateNotificationTemplate))
			mux.HandleFunc("GET /api/v1/notifications/templates/{nid}/versions", rt.authz(userdom.PermManageIntegrations, rt.listNotificationTemplateVersions))
			mux.HandleFunc("POST /api/v1/notifications/templates/{nid}/activate", rt.authz(userdom.PermManageIntegrations, rt.activateNotificationTemplate))
			mux.HandleFunc("POST /api/v1/notifications/templates/{nid}/rollback", rt.authz(userdom.PermManageIntegrations, rt.rollbackNotificationTemplate))
			mux.HandleFunc("POST /api/v1/notifications/templates/{nid}/archive", rt.authz(userdom.PermManageIntegrations, rt.archiveNotificationTemplate))
			mux.HandleFunc("GET /api/v1/notifications/channels/{nid}/template-resolution", rt.authz(userdom.PermManageIntegrations, rt.previewNotificationTemplateResolution))
			// Template preview (#1372): renders without sending, against a fixture or one of the
			// tenant's recent events. Stored events also need view.
			mux.HandleFunc("POST /api/v1/notifications/templates/preview", rt.authz(userdom.PermManageIntegrations, rt.previewNotificationTemplate))
			mux.HandleFunc("POST /api/v1/notifications/templates/preview/send-test", rt.authz(userdom.PermManageIntegrations, rt.sendNotificationTemplateTest))
			mux.HandleFunc("GET /api/v1/notifications/templates/preview/events", rt.authz(userdom.PermManageIntegrations, rt.listNotificationPreviewEvents))
		}
		mux.HandleFunc("GET /api/v1/notifications/rules/user-options", rt.authz(userdom.PermManageIntegrations, rt.listNotificationUserChoices))
		mux.HandleFunc("POST /api/v1/notifications/deliveries/{nid}/redrive", rt.authz(userdom.PermAdminister, rt.redriveNotificationDelivery))
	}
	if rt.siem != nil {
		// Reading, pausing, resuming and testing a sink need manage_integrations. Creating a
		// destination, editing it (data class, allowed hosts), rotating its secret and changing
		// its host stay on administer. Machine roles hold neither permission.
		mux.HandleFunc("GET /api/v1/siem/sinks", rt.authz(userdom.PermManageIntegrations, rt.listSIEMSinks))
		mux.HandleFunc("POST /api/v1/siem/sinks", rt.authz(userdom.PermAdminister, rt.createSIEMSink))
		mux.HandleFunc("GET /api/v1/siem/sinks/{id}", rt.authz(userdom.PermManageIntegrations, rt.getSIEMSink))
		mux.HandleFunc("PATCH /api/v1/siem/sinks/{id}", rt.authz(userdom.PermAdminister, rt.updateSIEMSink))
		mux.HandleFunc("POST /api/v1/siem/sinks/{id}/secret", rt.authz(userdom.PermAdminister, rt.rotateSIEMSecret))
		mux.HandleFunc("POST /api/v1/siem/sinks/{id}/origin", rt.authz(userdom.PermAdminister, rt.changeSIEMOrigin))
		mux.HandleFunc("POST /api/v1/siem/sinks/{id}/pause", rt.authz(userdom.PermManageIntegrations, rt.pauseSIEMSink))
		mux.HandleFunc("POST /api/v1/siem/sinks/{id}/resume", rt.authz(userdom.PermManageIntegrations, rt.resumeSIEMSink))
		mux.HandleFunc("POST /api/v1/siem/sinks/{id}/test", rt.authz(userdom.PermManageIntegrations, rt.testSIEMSink))
		mux.HandleFunc("GET /api/v1/siem/sinks/{id}/status", rt.authz(userdom.PermManageIntegrations, rt.siemSinkStatus))
	}
	if rt.inbox != nil {
		mux.HandleFunc("GET /api/v1/me/inbox", rt.authz(userdom.PermView, rt.listMyInbox))
		mux.HandleFunc("GET /api/v1/me/inbox/unread", rt.authz(userdom.PermView, rt.countMyInbox))
		mux.HandleFunc("POST /api/v1/me/inbox/read", rt.authz(userdom.PermView, rt.readAllMyInbox))
		mux.HandleFunc("POST /api/v1/me/inbox/{id}/read", rt.authz(userdom.PermView, rt.readMyInbox))
		mux.HandleFunc("GET /api/v1/me/notification-preferences", rt.authz(userdom.PermView, rt.listMyNotificationPreferences))
		mux.HandleFunc("PUT /api/v1/me/notification-preferences", rt.authz(userdom.PermView, rt.saveMyNotificationPreference))
	}
	if rt.tenantSettings != nil {
		mux.HandleFunc("GET /api/v1/tenant/settings", rt.authz(userdom.PermView, rt.getTenantSettings))
		mux.HandleFunc("PUT /api/v1/tenant/settings", rt.authz(userdom.PermAdminister, rt.putTenantSettings))
	}
	if rt.businessAssets != nil {
		if rt.eng != nil && rt.findings != nil {
			mux.HandleFunc("GET /api/v1/dashboard/security-operations", rt.authz(userdom.PermView, rt.dashboardSecurityOperations))
		}
		mux.HandleFunc("POST /api/v1/appsec/assets", rt.authz(userdom.PermOperate, rt.createBusinessAsset))
		mux.HandleFunc("GET /api/v1/appsec/assets", rt.authz(userdom.PermView, rt.listBusinessAssets))
		// Deliberately not /appsec/assets/counts: the detail route resolves a business key, so a
		// literal segment there would shadow an asset legitimately keyed "counts".
		mux.HandleFunc("GET /api/v1/appsec/asset-counts", rt.authz(userdom.PermView, rt.businessAssetCounts))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}", rt.authz(userdom.PermView, rt.getBusinessAsset))
		mux.HandleFunc("PATCH /api/v1/appsec/assets/{assetID}", rt.authz(userdom.PermOperate, rt.updateBusinessAsset))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}/projects", rt.authz(userdom.PermView, rt.getBusinessAssetProjects))
		mux.HandleFunc("PUT /api/v1/appsec/assets/{assetID}/projects", rt.authz(userdom.PermOperate, rt.putBusinessAssetProjects))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}/technical-assets", rt.authz(userdom.PermView, rt.getBusinessAssetTechnicalAssets))
		mux.HandleFunc("PUT /api/v1/appsec/assets/{assetID}/technical-assets", rt.authz(userdom.PermOperate, rt.putBusinessAssetTechnicalAssets))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}/engagements", rt.authz(userdom.PermView, rt.getBusinessAssetEngagements))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}/findings", rt.authz(userdom.PermView, rt.getBusinessAssetFindings))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}/coverage", rt.authz(userdom.PermView, rt.getBusinessAssetCoverage))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}/posture", rt.authz(userdom.PermView, rt.getBusinessAssetPosture))
		mux.HandleFunc("GET /api/v1/appsec/assets/{assetID}/history", rt.authz(userdom.PermView, rt.getBusinessAssetHistory))
		mux.HandleFunc("PUT /api/v1/engagements/{id}/asset", rt.authz(userdom.PermOperate, rt.assignEngagementBusinessAsset))
	}
	if rt.attackPaths != nil {
		mux.HandleFunc("GET /api/v1/attack-paths", rt.authz(userdom.PermView, rt.listAttackPaths))
	}
	if rt.coverageWindows != nil {
		// Immutable telemetry coverage revisions (#611) are operator reads on the human RBAC plane.
		// Tenant identity comes only from the authenticated context; query parameters are filters.
		mux.HandleFunc("GET /api/v1/fleet/coverage-windows", rt.authz(userdom.PermView, rt.listCoverageWindows))
	}
	if rt.privacyPolicies != nil {
		// Source-privacy policy history is tenant-scoped operator governance. Only administrators
		// may append or activate a policy; agents receive only the active assignment on their
		// separately authenticated transport plane.
		mux.HandleFunc("GET /api/v1/fleet/privacy-policies/active", rt.authz(userdom.PermView, rt.getActivePrivacyPolicy))
		mux.HandleFunc("GET /api/v1/fleet/privacy-policies", rt.authz(userdom.PermView, rt.listPrivacyPolicyHistory))
		mux.HandleFunc("POST /api/v1/fleet/privacy-policies", rt.authz(userdom.PermAdminister, rt.admitPrivacyPolicy))
		mux.HandleFunc("POST /api/v1/fleet/privacy-policies/activate", rt.authz(userdom.PermAdminister, rt.activatePrivacyPolicy))
	}
	if rt.coverage != nil {
		// Fleet coverage + agent-health views (#413): operator reads, RBAC PermView, tenant-scoped via
		// fleetTenant. No default-to-clean — verdicts distinguish unknown/stale/refused/unauthorized.
		mux.HandleFunc("GET /api/v1/fleet/agents", rt.authz(userdom.PermView, rt.listFleetAgentHealth))
		mux.HandleFunc("GET /api/v1/fleet/agents/{id}", rt.authz(userdom.PermView, rt.getFleetAgentHealth))
		mux.HandleFunc("GET /api/v1/fleet/coverage", rt.authz(userdom.PermView, rt.listFleetCoverage))
		mux.HandleFunc("GET /api/v1/fleet/coverage/summary", rt.authz(userdom.PermView, rt.fleetCoverageSummary))
		mux.HandleFunc("GET /api/v1/fleet/coverage/export", rt.authz(userdom.PermView, rt.exportFleetCoverage))
	}
	if rt.responseObservers != nil {
		mux.HandleFunc("PUT /api/v1/fleet/assets/{id}/response-observers/{agentID}", rt.authz(userdom.PermAdminister, rt.assignResponseObserver))
	}
	if rt.incidents != nil {
		// Phase-C incident read + analyst-triage surface (#594 C7/C5). Operator plane, tenant-scoped
		// (fleetTenant + RLS). These live under /api/v1/fleet but are NOT in fleetAgentPlaneMounts,
		// so Handler() keeps them on the HUMAN RBAC chain, not the untrusted agent plane. Reads =
		// PermView.
		mux.HandleFunc("GET /api/v1/fleet/incidents", rt.authz(userdom.PermView, rt.listIncidents))
		mux.HandleFunc("GET /api/v1/fleet/incidents/{id}", rt.authz(userdom.PermView, rt.getIncident))
		if rt.incidentResponses != nil && rt.responseIDs != nil && rt.eng != nil {
			mux.HandleFunc("POST /api/v1/fleet/incidents/{id}/response/apply", rt.authz(userdom.PermOperate, rt.applyIncidentResponse))
		}
		if rt.incidentTriage != nil {
			// Analyst-triage mutations. Owner/comment/status = PermTriage (mirrors finding-triage);
			// disposition is an analyst VERDICT so it takes PermReview. The actor is the authenticated
			// principal (PrincipalFrom), never a body field, and each mutation lands as an attributable
			// event on the append-only incident log.
			mux.HandleFunc("POST /api/v1/fleet/incidents/{id}/owner", rt.authz(userdom.PermTriage, rt.assignIncidentOwner))
			mux.HandleFunc("POST /api/v1/fleet/incidents/{id}/comments", rt.authz(userdom.PermTriage, rt.commentIncident))
			mux.HandleFunc("POST /api/v1/fleet/incidents/{id}/status", rt.authz(userdom.PermTriage, rt.changeIncidentStatus))
			mux.HandleFunc("POST /api/v1/fleet/incidents/{id}/disposition", rt.authz(userdom.PermReview, rt.setIncidentDisposition))
		}
		if rt.incidentRiskReassessor != nil {
			// Tri-score risk reassessment (#594 C3/D/X5): re-gather the incident's factors (Threat +
			// wired Exposure/Behavior + telemetry Coverage), run the deterministic Scorer, and record the
			// RiskAssessment on the append-only incident log. Operator action (writes the incident), actor
			// from the authenticated principal.
			mux.HandleFunc("POST /api/v1/fleet/incidents/{id}/risk/reassess", rt.authz(userdom.PermOperate, rt.reassessIncidentRisk))
		}
		if rt.incidentCorrelator != nil && rt.eng != nil {
			// Correlation (#594 C2/C3): fold the engagement's sealed detections into incidents (auto-scoring
			// each when tri-score is wired). Operator action (creates incidents), actor from the principal.
			mux.HandleFunc("POST /api/v1/fleet/engagements/{id}/correlate", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.correlateEngagement)))
		}
		if rt.endpointProcesses != nil {
			// B5 per-host running-process projection (#594): report the processes running on a host asset
			// (feeds Exposure's running-vs-installed refinement), and read them back. Report = PermOperate
			// (writes the projection); read = PermView. Tenant + asset are server-side, not request fields.
			mux.HandleFunc("POST /api/v1/fleet/assets/{id}/processes", rt.authz(userdom.PermOperate, rt.reportEndpointProcesses))
			mux.HandleFunc("GET /api/v1/fleet/assets/{id}/processes", rt.authz(userdom.PermView, rt.listEndpointProcesses))
		}
		if rt.behaviorRebaseliner != nil {
			// Re-baseline a drifted/poisoned behavior baseline so it re-learns instead of abstaining
			// permanently (#594 D). PermOperate: resetting a security baseline is an operating action.
			mux.HandleFunc("POST /api/v1/fleet/assets/{id}/behavior-baseline/rebaseline", rt.authz(userdom.PermOperate, rt.rebaselineBehavior))
		}
		if rt.endpointTimeline != nil {
			// B7 State Timeline (#594): read the per-host timeline projection of accepted telemetry. PermView.
			mux.HandleFunc("GET /api/v1/fleet/assets/{id}/timeline", rt.authz(userdom.PermView, rt.queryEndpointTimeline))
		}
		if rt.retroHunter != nil {
			// B7 retro-hunt (#594): re-hunt a window of the timeline around a pivot. It discloses nothing the
			// timeline read does not, but it runs a query over a caller-chosen window, so starting one is an
			// operating action like its siblings above (#1702): PermOperate, not PermView.
			mux.HandleFunc("POST /api/v1/fleet/assets/{id}/retro-hunt", rt.authz(userdom.PermOperate, rt.retroHuntEndpoint))
		}
		if rt.legalHolds != nil {
			// Legal hold (#635): place/release a hold on an engagement's data (exempts it from retention
			// expiry) and list active holds. Place/release = PermReview (a governance/compliance decision);
			// list = PermView. Actor + tenant are server-side.
			if rt.eng != nil {
				mux.HandleFunc("PUT /api/v1/fleet/engagements/{id}/legal-hold", rt.authz(userdom.PermReview, rt.withEngTenant(rt.placeLegalHold)))
				mux.HandleFunc("DELETE /api/v1/fleet/engagements/{id}/legal-hold", rt.authz(userdom.PermReview, rt.releaseLegalHold))
			}
			mux.HandleFunc("GET /api/v1/fleet/legal-holds", rt.authz(userdom.PermView, rt.listLegalHolds))
		}
		if rt.privacyExport != nil && rt.eng != nil {
			// Data-subject / DPO export (#635): the governance data the control plane holds for one
			// engagement (detections + active legal holds). Read-only + audited; a governance read → PermReview.
			mux.HandleFunc("GET /api/v1/fleet/engagements/{id}/privacy-export", rt.authz(userdom.PermReview, rt.withEngTenant(rt.exportEngagementData)))
		}
		if rt.dataPurge != nil && rt.eng != nil {
			// On-demand data deletion / right-to-erasure (#635): purge ALL of an engagement's detection
			// projection now (legal-hold-checked, audited, chain preserved). Destructive + a governance
			// decision → PermReview; a reason is required. Actor + tenant are server-side.
			mux.HandleFunc("DELETE /api/v1/fleet/engagements/{id}/detection-data", rt.authz(userdom.PermReview, rt.withEngTenant(rt.purgeEngagementData)))
		}
		if rt.desiredCapabilities != nil {
			// Desired-vs-observed (#633): declare the capabilities an asset SHOULD have (PermOperate),
			// read/clear them, and list the gaps against the observed agent fleet (PermView). Actor + tenant
			// + asset are server-side, never request fields.
			mux.HandleFunc("PUT /api/v1/fleet/assets/{id}/desired-capabilities", rt.authz(userdom.PermOperate, rt.setDesiredCapabilities))
			mux.HandleFunc("GET /api/v1/fleet/assets/{id}/desired-capabilities", rt.authz(userdom.PermView, rt.getDesiredCapabilities))
			mux.HandleFunc("DELETE /api/v1/fleet/assets/{id}/desired-capabilities", rt.authz(userdom.PermOperate, rt.clearDesiredCapabilities))
			mux.HandleFunc("GET /api/v1/fleet/desired-capabilities/gaps", rt.authz(userdom.PermView, rt.listDesiredGaps))
		}
	}
	if rt.projects != nil {
		mux.HandleFunc("POST /api/v1/projects", rt.authz(userdom.PermOperate, rt.createProject))
		mux.HandleFunc("GET /api/v1/projects", rt.authz(userdom.PermView, rt.listProjects))
		mux.HandleFunc("GET /api/v1/projects/{key}", rt.authz(userdom.PermView, rt.getProject))
		mux.HandleFunc("DELETE /api/v1/projects/{key}", rt.authz(userdom.PermOperate, rt.deleteProject))
		mux.HandleFunc("GET /api/v1/projects/{key}/overview", rt.authz(userdom.PermView, rt.projectOverview))
		mux.HandleFunc("GET /api/v1/projects/{key}/branches", rt.authz(userdom.PermView, rt.listProjectBranches))
		mux.HandleFunc("GET /api/v1/projects/{key}/dependency-graph", rt.authz(userdom.PermView, rt.projectDependencyGraph))
		mux.HandleFunc("GET /api/v1/projects/{key}/dependency-graph/export", rt.authz(userdom.PermView, rt.exportProjectDependencySubtree))
		mux.HandleFunc("GET /api/v1/projects/{key}/measures", rt.authz(userdom.PermView, rt.getProjectMeasures))
		mux.HandleFunc("GET /api/v1/projects/{key}/analyses/{analysisID}/behavioral-hotspots", rt.authz(userdom.PermView, rt.getProjectBehavioralHotspots))
		mux.HandleFunc("GET /api/v1/projects/{key}/hotspots", rt.authz(userdom.PermView, rt.listProjectHotspots))
		mux.HandleFunc("GET /api/v1/projects/{key}/hotspots/{id}", rt.authz(userdom.PermView, rt.getProjectHotspot))
		mux.HandleFunc("POST /api/v1/projects/{key}/hotspots/{id}/transitions", rt.authz(userdom.PermReview, rt.transitionProjectHotspot))
		mux.HandleFunc("GET /api/v1/projects/{key}/hotspots/{id}/history", rt.authz(userdom.PermView, rt.projectHotspotHistory))
		mux.HandleFunc("GET /api/v1/projects/{key}/issues", rt.authz(userdom.PermView, rt.listProjectIssues))
		mux.HandleFunc("GET /api/v1/projects/{key}/issues/{id}", rt.authz(userdom.PermView, rt.getProjectIssue))
		mux.HandleFunc("POST /api/v1/projects/{key}/issues/{id}/transitions", rt.authz(userdom.PermReview, rt.transitionProjectIssue))
		mux.HandleFunc("GET /api/v1/projects/{key}/issues/{id}/history", rt.authz(userdom.PermView, rt.projectIssueHistory))
		mux.HandleFunc("PUT /api/v1/projects/{key}/gate", rt.authz(userdom.PermOperate, rt.assignProjectGate))
		mux.HandleFunc("PUT /api/v1/projects/{key}/decoration", rt.authz(userdom.PermOperate, rt.setProjectDecoration))
		if rt.qualityProfiles != nil {
			mux.HandleFunc("PUT /api/v1/projects/{key}/profiles/{language}", rt.authz(userdom.PermOperate, rt.assignProjectProfile))
		}
		mux.HandleFunc("POST /api/v1/projects/{key}/analyses", rt.authz(userdom.PermOperate, rt.startProjectAnalysis))
		mux.HandleFunc("POST /api/v1/projects/{key}/source-scans", rt.authz(userdom.PermOperate, rt.startProjectSourceScan))
		mux.HandleFunc("GET /api/v1/projects/{key}/source-scans/{jobID}", rt.authz(userdom.PermView, rt.getProjectSourceScan))
		mux.HandleFunc("GET /api/v1/projects/{key}/source-findings", rt.authz(userdom.PermView, rt.listProjectSourceFindings))
		mux.HandleFunc("GET /api/v1/projects/{key}/source-findings/{fid}", rt.authz(userdom.PermView, rt.getProjectSourceFinding))
		mux.HandleFunc("PATCH /api/v1/projects/{key}/source-findings/{fid}", rt.authz(userdom.PermTriage, rt.updateProjectSourceFinding))
		// A pipeline that ran synapse-cli on its own checkout hands the result to the server here, and
		// it is recorded through the same recorder as a server analysis.
		mux.HandleFunc("POST /api/v1/projects/{key}/analyses/import", rt.authz(userdom.PermOperate, rt.importProjectAnalysis))
		mux.HandleFunc("GET /api/v1/projects/{key}/analyses", rt.authz(userdom.PermView, rt.listProjectAnalyses))
		mux.HandleFunc("GET /api/v1/projects/{key}/analyses/{id}", rt.authz(userdom.PermView, rt.getProjectAnalysis))
		mux.HandleFunc("POST /api/v1/projects/{key}/analyses/{id}/source", rt.authz(userdom.PermOperate, rt.publishProjectSource))
		mux.HandleFunc("GET /api/v1/projects/{key}/analyses/{id}/code/files", rt.authz(userdom.PermView, rt.listProjectCodeFiles))
		mux.HandleFunc("GET /api/v1/projects/{key}/analyses/{id}/code/file", rt.authz(userdom.PermView, rt.getProjectCodeFile))
		mux.HandleFunc("GET /api/v1/projects/{key}/analyses/{id}/code/diff", rt.authz(userdom.PermView, rt.getProjectCodeDiff))
		mux.HandleFunc("GET /api/v1/projects/{key}/analysis-status", rt.authz(userdom.PermView, rt.projectAnalysisStatus))
		mux.HandleFunc("GET /api/v1/projects/{key}/analysis", rt.authz(userdom.PermView, rt.latestProjectAnalysis))
	}
	mux.HandleFunc("POST /api/v1/engagements", rt.authz(userdom.PermOperate, rt.createEngagement))
	if rt.assessmentCycles != nil && rt.assessmentCycleAPI {
		mux.HandleFunc("POST /api/v1/engagements/{assessmentId}/retests", rt.authz(userdom.PermOperate, rt.requireAssessmentLifecycleWrite(rt.createAssessmentRetest)))
		mux.HandleFunc("GET /api/v1/engagements/{assessmentId}/lifecycle", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.getAssessmentLifecycle)))
		mux.HandleFunc("GET /api/v1/assessment-cycles/{cycleId}", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.getAssessmentCycle)))
		mux.HandleFunc("GET /api/v1/assessment-cycles/{cycleId}/members", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.listAssessmentCycleMembers)))
		mux.HandleFunc("GET /api/v1/assessment-cycles", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.listAssessmentCycles)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/archive", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.archiveAssessmentCycle)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/reopen", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.reopenAssessmentCycle)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/relationship-previews", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.previewAssessmentRelationshipChange)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/relationship-commits", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.commitAssessmentRelationshipChange)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/closure-previews", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.previewAssessmentClosure)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/closure-commits", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.commitAssessmentClosure)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/reopen-previews", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.previewAssessmentReopen)))
		mux.HandleFunc("POST /api/v1/assessment-cycles/{cycleId}/reopen-commits", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleWrite(rt.commitAssessmentReopen)))
		mux.HandleFunc("GET /api/v1/assessment-cycles/{cycleId}/closure-manifests", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.listAssessmentClosureManifests)))
		mux.HandleFunc("GET /api/v1/assessment-cycles/{cycleId}/closure-manifests/{manifestId}", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.getAssessmentClosureManifest)))
		mux.HandleFunc("GET /api/v1/assessment-cycles/{cycleId}/closure-manifests/{manifestId}/report", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.downloadAssessmentClosureReport)))
	}
	if rt.assessmentSnapshots != nil {
		mux.HandleFunc("POST /api/v1/engagements/{id}/snapshots/finalize", rt.authz(userdom.PermOperate, rt.requireAssessmentLifecycleWrite(rt.withEngTenant(rt.finalizeAssessmentSnapshot))))
		mux.HandleFunc("GET /api/v1/engagements/{id}/snapshots", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.withEngTenant(rt.listAssessmentSnapshots))))
		mux.HandleFunc("GET /api/v1/assessment-snapshots/{snapshotId}", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.getAssessmentSnapshot)))
	}
	if rt.assessmentComparisons != nil {
		mux.HandleFunc("POST /api/v1/assessment-comparisons", rt.authz(userdom.PermOperate, rt.requireAssessmentLifecycleRead(rt.createAssessmentComparison)))
		mux.HandleFunc("GET /api/v1/assessment-comparisons/{comparisonId}", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.getAssessmentComparison)))
		mux.HandleFunc("GET /api/v1/assessment-comparisons/{comparisonId}/summary", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.getAssessmentComparisonSummary)))
		mux.HandleFunc("GET /api/v1/assessment-comparisons/{comparisonId}/items", rt.authz(userdom.PermView, rt.requireAssessmentLifecycleRead(rt.listAssessmentComparisonItems)))
		mux.HandleFunc("POST /api/v1/assessment-comparisons/{comparisonId}/items/{itemId}/confirm", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleRead(rt.confirmAssessmentComparisonItem)))
		mux.HandleFunc("POST /api/v1/assessment-comparisons/{comparisonId}/items/{itemId}/unlink", rt.authz(userdom.PermReview, rt.requireAssessmentLifecycleRead(rt.unlinkAssessmentComparisonItem)))
	}
	if rt.assessmentRelationships != nil {
		mux.HandleFunc("POST /api/v1/assessment-relationship-candidates/generate", rt.authz(userdom.PermReview, rt.generateAssessmentRelationshipCandidate))
		mux.HandleFunc("GET /api/v1/assessment-relationship-candidates", rt.authz(userdom.PermReview, rt.listAssessmentRelationshipCandidates))
		mux.HandleFunc("GET /api/v1/assessment-relationship-candidates/{candidateId}", rt.authz(userdom.PermReview, rt.getAssessmentRelationshipCandidate))
		mux.HandleFunc("POST /api/v1/assessment-relationship-candidates/{candidateId}/decisions", rt.authz(userdom.PermReview, rt.decideAssessmentRelationshipCandidate))
	}
	if rt.fleetRolloutAdmin != nil {
		// These are OPERATOR routes and they live under /api/v1/agents, not /api/v1/fleet.
		// Handler() mounts /api/v1/fleet/ on the untrusted AGENT auth plane, which deliberately
		// bypasses the human authenticator and the AUP gate — an operator control mounted there
		// would be authenticated by agent credentials, which is precisely backwards for the one
		// action that can replace a binary on every host.
		//
		// Rollout is ADMINISTER, not operate: it is a larger authority than issuing work to a
		// single agent. Reading the plan is VIEW, so an on-call engineer can see why the fleet is
		// or is not updating without holding the power to change it.
		mux.HandleFunc("GET /api/v1/agents/rollout", rt.authz(userdom.PermView, rt.getFleetRollout))
		mux.HandleFunc("PUT /api/v1/agents/rollout", rt.authz(userdom.PermAdminister, rt.setFleetRolloutTarget))
		mux.HandleFunc("POST /api/v1/agents/rollout/promote", rt.authz(userdom.PermAdminister, rt.promoteFleetRollout))
		mux.HandleFunc("POST /api/v1/agents/rollout/pause", rt.authz(userdom.PermAdminister, rt.pauseFleetRollout))
		mux.HandleFunc("POST /api/v1/agents/rollout/resume", rt.authz(userdom.PermAdminister, rt.resumeFleetRollout))
	}
	if rt.offensiveHalt != nil {
		// The kill switch (#418, document 8). PermAdminister, not PermOperate: halting the whole fleet's
		// offensive work is an administrative act, and the same person who can run offensive work should
		// not be the only one who can stop it.
		mux.HandleFunc("POST /api/v1/redteam/halt", rt.authz(userdom.PermAdminister, rt.haltOffensiveWork))
	}
	if rt.offensivePolicy != nil {
		mux.HandleFunc("GET /api/v1/redteam/policy", rt.authz(userdom.PermView, rt.getOffensivePolicy))
	}
	if rt.responses != nil {
		// Governed defensive response (#425): plan (dry run), apply, revert, list. PermOperate to act,
		// PermView to list; a machine approver is refused inside the use case, and the kill switch cancels
		// pending actions.
		mux.HandleFunc("POST /api/v1/blueteam/engagements/{id}/response/plan", rt.authz(userdom.PermOperate, rt.planResponse))
		mux.HandleFunc("POST /api/v1/blueteam/engagements/{id}/response/apply", rt.authz(userdom.PermOperate, rt.applyResponse))
		mux.HandleFunc("POST /api/v1/blueteam/response/{id}/decide", rt.authz(userdom.PermReview, rt.decideResponse))
		mux.HandleFunc("POST /api/v1/blueteam/response/{id}/revert", rt.authz(userdom.PermOperate, rt.revertResponse))
		mux.HandleFunc("GET /api/v1/blueteam/response", rt.authz(userdom.PermView, rt.listResponses))
		if rt.responseHaltStatus != nil {
			// Read-only halt readback: the durable dispatch fence and the commands still awaiting
			// verification, visible after a restart without issuing another halt.
			mux.HandleFunc("GET /api/v1/blueteam/response/halt", rt.authz(userdom.PermView, rt.getResponseHaltStatus))
		}
	}
	if rt.connectors != nil {
		// Source-control connectors: tenant-scoped git-host + PAT bindings that let a server-initiated
		// scan clone a PRIVATE repository. Listing needs manage_integrations; creating (a new host
		// and token) and deleting need PermAdminister. The token is write-only (sealed on create,
		// never returned), and the acquirer resolves it by host at clone time.
		mux.HandleFunc("GET /api/v1/connectors", rt.authz(userdom.PermManageIntegrations, rt.listConnectors))
		mux.HandleFunc("POST /api/v1/connectors", rt.authz(userdom.PermAdminister, rt.createConnector))
		mux.HandleFunc("DELETE /api/v1/connectors/{id}", rt.authz(userdom.PermAdminister, rt.deleteConnector))
	}
	mux.HandleFunc("GET /api/v1/engagements", rt.authz(userdom.PermView, rt.listEngagements))
	mux.HandleFunc("GET /api/v1/engagements/{id}", rt.authz(userdom.PermView, rt.getEngagement))
	// Lifecycle transition. Two spellings reach the same handler: the original PATCH on the
	// engagement row, and the resource-shaped PUT on its status that clients and the guide document.
	// Both are described in api/openapi.yaml.
	mux.HandleFunc("PATCH /api/v1/engagements/{id}", rt.authz(userdom.PermOperate, rt.transitionEngagement))
	mux.HandleFunc("PUT /api/v1/engagements/{id}/status", rt.authz(userdom.PermOperate, rt.transitionEngagement))
	mux.HandleFunc("PUT /api/v1/engagements/{id}/scope", rt.authz(userdom.PermOperate, rt.updateScope))
	mux.HandleFunc("PUT /api/v1/engagements/{id}/authorization-window", rt.authz(userdom.PermOperate, rt.setAuthorizationWindow))
	mux.HandleFunc("PUT /api/v1/engagements/{id}/roe", rt.authz(userdom.PermOperate, rt.setRoE))
	mux.HandleFunc("PUT /api/v1/engagements/{id}/live-recon", rt.authz(userdom.PermOperate, rt.setLiveRecon))
	mux.HandleFunc("PUT /api/v1/engagements/{id}/offensive-roe", rt.authz(userdom.PermOperate, rt.setOffensiveRoE))
	mux.HandleFunc("GET /api/v1/engagements/{id}/findings", rt.authz(userdom.PermView, rt.withEngTenant(rt.listFindings)))
	mux.HandleFunc("POST /api/v1/engagements/{id}/findings", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.createFinding)))
	if rt.detectionProvenance != nil {
		mux.HandleFunc("GET /api/v1/engagements/{id}/detection-provenance", rt.authz(userdom.PermView, rt.withEngTenant(rt.listDetectionProvenance)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/detections/{did}/provenance", rt.authz(userdom.PermView, rt.withEngTenant(rt.listDetectionProvenanceTransitions)))
	}
	if rt.sarif != nil {
		// Ingesting a third-party report is an OPERATE action on the engagement, tenant-scoped like any
		// other child resource. It grants no promotion authority: an imported finding can never confirm
		// itself through the judgment gate.
		mux.HandleFunc("POST /api/v1/engagements/{id}/sarif", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.importSARIF)))
		// Reading them back is a VIEW action. The read exists so an imported finding is visible as what
		// it is: every row carries its provenance and states that it is external and cannot promote
		// itself, rather than the governance claim being made by a method nothing calls.
		mux.HandleFunc("GET /api/v1/engagements/{id}/imported-findings", rt.authz(userdom.PermView, rt.withEngTenant(rt.listImportedFindings)))
	}
	if rt.observationBindings != nil {
		// Approving an observation onto a canonical finding is an OPERATE action: it decides which
		// remediation workflow owns the issue. Without this route the deduplicator's location match stays
		// what it is, a candidate, and the read above says so.
		mux.HandleFunc("POST /api/v1/engagements/{id}/imported-findings/{observationId}/binding", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.decideObservationBinding)))
		// The lineage read carries superseded versions too, so a decision that turned out to be wrong can
		// be audited against what it replaced.
		mux.HandleFunc("GET /api/v1/engagements/{id}/observation-bindings", rt.authz(userdom.PermView, rt.withEngTenant(rt.listObservationBindings)))
	}
	if rt.detections != nil {
		mux.HandleFunc("GET /api/v1/engagements/{id}/detections", rt.authz(userdom.PermView, rt.withEngTenant(rt.listDetections)))
	}
	mux.HandleFunc("GET /api/v1/engagements/{id}/risk-stories", rt.authz(userdom.PermView, rt.withEngTenant(rt.listRiskStories)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/risk-stories/{assetID}", rt.authz(userdom.PermView, rt.withEngTenant(rt.getRiskStory)))
	if rt.purpleCoverage != nil {
		mux.HandleFunc("GET /api/v1/engagements/{id}/purple-coverage", rt.authz(userdom.PermView, rt.withEngTenant(rt.listPurpleCoverage)))
	}
	if rt.purpleTeam != nil {
		mux.HandleFunc("POST /api/v1/engagements/{id}/emulation", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.runEmulation)))
	}
	if rt.chainRehearsal != nil {
		mux.HandleFunc("POST /api/v1/engagements/{id}/exploitation/rehearsals", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.rehearseChain)))
	}
	mux.HandleFunc("GET /api/v1/engagements/{id}/scan", rt.authz(userdom.PermView, rt.withEngTenant(rt.latestScan)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/source", rt.authz(userdom.PermView, rt.withEngTenant(rt.uploadedSource)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/scan-status", rt.authz(userdom.PermView, rt.withEngTenant(rt.scanStatus)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/scan-runs", rt.authz(userdom.PermView, rt.withEngTenant(rt.scanRuns)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/scan-runs/compare", rt.authz(userdom.PermView, rt.withEngTenant(rt.compareScanRuns)))
	mux.HandleFunc("GET /api/v1/sca/scans/{id}", rt.authz(userdom.PermView, rt.scanJob))
	mux.HandleFunc("GET /api/v1/engagements/{id}/credentials", rt.authz(userdom.PermView, rt.withEngTenant(rt.listCredentials)))
	mux.HandleFunc("POST /api/v1/engagements/{id}/credentials", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.setCredential)))
	mux.HandleFunc("DELETE /api/v1/engagements/{id}/credentials/{name}", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.deleteCredential)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/evidence", rt.authz(userdom.PermView, rt.withEngTenant(rt.evidenceLedger)))
	mux.HandleFunc("POST /api/v1/engagements/{id}/evidence", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.captureEvidence)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/evidence/{sha}", rt.authz(userdom.PermView, rt.withEngTenant(rt.downloadArtifact)))
	mux.HandleFunc("PATCH /api/v1/engagements/{id}/findings/{fid}", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.updateFindingStatus)))
	if rt.exploitation != nil { // distinct-verifier verdict that gates promotion (sign-off → PermReview)
		mux.HandleFunc("POST /api/v1/engagements/{id}/findings/{fid}/verify", rt.authz(userdom.PermReview, rt.withEngTenant(rt.verifyFinding)))
	}
	if rt.judgments != nil { // AI judgment lifecycle – read (PermView) + sign-off verify/accept (PermReview, SoD)
		mux.HandleFunc("GET /api/v1/engagements/{id}/judgments", rt.authz(userdom.PermView, rt.withEngTenant(rt.listJudgments)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/judgments/{jid}/verify", rt.authz(userdom.PermReview, rt.withEngTenant(rt.verifyJudgment)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/judgments/{jid}/accept", rt.authz(userdom.PermReview, rt.withEngTenant(rt.acceptJudgment)))
	}
	if rt.autoVerifier != nil { // automated LLM verifier: a distinct verifier model seals verdicts (PermReview, SoD)
		mux.HandleFunc("POST /api/v1/engagements/{id}/judgments/auto-verify", rt.authz(userdom.PermReview, rt.withEngTenant(rt.autoVerifyJudgments)))
	}
	if rt.dastVerifier != nil {
		mux.HandleFunc("POST /api/v1/engagements/{id}/judgments/{jid}/runtime-verification", rt.authz(userdom.PermReview, rt.withEngTenant(rt.applyRuntimeVerification)))
	}
	if rt.dastWorkflow != nil {
		mux.HandleFunc("POST /api/v1/engagements/{id}/judgments/{jid}/runtime-verification/proposals", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.proposeRuntimeVerification)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/dast/approvals/{aid}/decide", rt.authz(userdom.PermReview, rt.withEngTenant(rt.decideRuntimeVerification)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/judgments/{jid}/runtime-verification/proposals/{aid}/run", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.runRuntimeVerification)))
		if rt.dastRun != nil {
			mux.HandleFunc("GET /api/v1/engagements/{id}/dast/runs/{rid}", rt.authz(userdom.PermView, rt.withEngTenant(rt.getDASTRun)))
		}
	}
	if rt.dastScan != nil {
		mux.HandleFunc("POST /api/v1/engagements/{id}/dast/proposals", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.proposeDASTScan)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/dast/proposals/{aid}/run", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.runDASTScan)))
	}
	if rt.threatModels != nil { // architecture threat-model ingest (PermOperate) + read (PermView)
		mux.HandleFunc("PUT /api/v1/engagements/{id}/threat-model", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.putThreatModel)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/threat-model", rt.authz(userdom.PermView, rt.withEngTenant(rt.getThreatModel)))
	}
	if rt.sca != nil { // persisted Code Quality reports are stored by the SCA service
		mux.HandleFunc("GET /api/v1/engagements/{id}/code-quality", rt.authz(userdom.PermView, rt.withEngTenant(rt.codeQualityReport)))
	}
	if rt.drafts != nil { // AI-proposed write-up drafts – read (PermView) + human sign-off edit/accept/reject (PermReview, SoD)
		mux.HandleFunc("GET /api/v1/engagements/{id}/writeup-drafts", rt.authz(userdom.PermView, rt.withEngTenant(rt.listWriteupDrafts)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/writeup-drafts/{did}/edit", rt.authz(userdom.PermReview, rt.withEngTenant(rt.editWriteupDraft)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/writeup-drafts/{did}/accept", rt.authz(userdom.PermReview, rt.withEngTenant(rt.acceptWriteupDraft)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/writeup-drafts/{did}/reject", rt.authz(userdom.PermReview, rt.withEngTenant(rt.rejectWriteupDraft)))
	}
	mux.HandleFunc("PUT /api/v1/engagements/{id}/findings/{fid}/assignee", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.setFindingAssignee)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/findings/{fid}/comments", rt.authz(userdom.PermView, rt.withEngTenant(rt.listFindingComments)))
	mux.HandleFunc("POST /api/v1/engagements/{id}/findings/{fid}/comments", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.addFindingComment)))
	mux.HandleFunc("GET /api/v1/cvss", rt.authz(userdom.PermView, rt.cvssScore))
	mux.HandleFunc("GET /api/v1/writeups", rt.authz(userdom.PermView, rt.listWriteups))
	mux.HandleFunc("GET /api/v1/engagements/{id}/export/sarif", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportSARIF)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/export/openvex", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportOpenVEX)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/export/csaf", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportCSAF)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/export/spdx", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportSPDX)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/export/cyclonedx", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportCycloneDX)))
	mux.HandleFunc("POST /api/v1/engagements/{id}/vex", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.applyVEX)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/sbom", rt.authz(userdom.PermView, rt.withEngTenant(rt.importedSBOM)))
	mux.HandleFunc("POST /api/v1/engagements/{id}/sbom", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.importSBOM)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/report.pdf", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportReport)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/report.html", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportReportHTML)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/report.docx", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportReportDOCX)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/bundle", rt.authz(userdom.PermView, rt.withEngTenant(rt.exportBundle)))
	mux.HandleFunc("POST /api/v1/engagements/import", rt.authz(userdom.PermOperate, rt.importBundle))
	mux.HandleFunc("GET /api/v1/engagements/{id}/findings/{fid}/retests", rt.authz(userdom.PermView, rt.withEngTenant(rt.listRetests)))
	mux.HandleFunc("POST /api/v1/engagements/{id}/findings/{fid}/retests", rt.authz(userdom.PermTriage, rt.withEngTenant(rt.recordRetest)))
	// Audit is oversight data: reads are tenant-scoped by the store (Postgres enforces it with
	// the audit_log RLS policy from migration 0086; the file store filters on the bound tenant),
	// and the route is gated to the sign-off capability (reviewer/admin) rather than the view
	// floor. Legacy v1 rows predate tenant chaining and are visible to no tenant by design.
	mux.HandleFunc("GET /api/v1/audit", rt.authz(userdom.PermReview, rt.listAudit))
	mux.HandleFunc("GET /api/v1/audit/verify", rt.authz(userdom.PermReview, rt.verifyAudit))
	// Engine detection-accuracy trend (#860 D8.6). Registered unconditionally: the handler is nil-safe
	// (returns an empty list when the nightly job is not wired), so the console can always distinguish a
	// disabled job from a broken endpoint, matching the capabilities route's rationale.
	mux.HandleFunc("GET /api/v1/engine/accuracy", rt.authz(userdom.PermView, rt.listAccuracyRuns))
	if rt.capabilities != nil {
		// Optional-subsystem catalog: configuration booleans only, so the view floor is the right
		// gate. It must stay registered whatever else is off — a client uses it to tell a disabled
		// subsystem from a broken one.
		mux.HandleFunc("GET /api/v1/capabilities", rt.authz(userdom.PermView, rt.listCapabilities))
	}
	mux.HandleFunc("GET /api/v1/me", rt.recoverable("", authz.RecoveryReadSelf, rt.currentUser))
	if rt.assigneeReview != nil {
		mux.HandleFunc("GET /api/v1/findings/assignee-review", rt.authz(userdom.PermAdminister, rt.listAssigneeReview))
	}
	if rt.userPicker != nil {
		mux.HandleFunc("GET /api/v1/users/picker", rt.authz(userdom.PermTriage, rt.listUserChoices))
	}
	if rt.userContacts != nil {
		mux.HandleFunc("GET /api/v1/me/contacts", rt.authz(userdom.PermView, rt.listMyContacts))
		mux.HandleFunc("POST /api/v1/me/contacts", rt.authz(userdom.PermView, rt.addMyContact))
		mux.HandleFunc("DELETE /api/v1/me/contacts/{id}", rt.authz(userdom.PermView, rt.deleteMyContact))
		mux.HandleFunc("POST /api/v1/me/contacts/{id}/verification", rt.authz(userdom.PermView, rt.requestMyContactVerification))
		mux.HandleFunc("POST /api/v1/me/contacts/{id}/verify", rt.authz(userdom.PermView, rt.verifyMyContact))
		mux.HandleFunc("GET /api/v1/me/personal-channels", rt.authz(userdom.PermView, rt.getMyPersonalChannels))
		if rt.teamsLink != nil {
			mux.HandleFunc("POST /api/v1/me/contacts/teams", rt.authz(userdom.PermView, rt.linkMyTeams))
		}
	}
	// User management is administer-only and confined to the caller's own tenant. Deleting a user is
	// deliberately absent: an identity owns its audit, evidence, and finding attribution, so access is
	// revoked by disabling the account or rotating its key, never by removing the row.
	mux.HandleFunc("GET /api/v1/users", rt.recoverable(userdom.PermAdminister, authz.RecoveryListUsers, rt.listUsers))
	mux.HandleFunc("POST /api/v1/users", rt.authz(userdom.PermAdminister, rt.createUser))
	mux.HandleFunc("PATCH /api/v1/users/{id}", rt.recoverable(userdom.PermAdminister, authz.RecoveryAssignRole, rt.updateUser))
	mux.HandleFunc("POST /api/v1/users/{id}/disable", rt.recoverable(userdom.PermAdminister, authz.RecoveryDisableUser, rt.disableUser))
	mux.HandleFunc("POST /api/v1/users/{id}/enable", rt.recoverable(userdom.PermAdminister, authz.RecoveryEnableUser, rt.enableUser))
	mux.HandleFunc("POST /api/v1/users/{id}/rotate-key", rt.authz(userdom.PermAdminister, rt.rotateUserAPIKey))
	mux.HandleFunc("GET /api/v1/users/{id}/oidc-links", rt.authz(userdom.PermAdminister, rt.listUserOIDCLinks))
	mux.HandleFunc("POST /api/v1/users/{id}/oidc-links", rt.authz(userdom.PermAdminister, rt.linkUserOIDCIdentity))
	mux.HandleFunc("DELETE /api/v1/users/{id}/oidc-links/{linkId}", rt.authz(userdom.PermAdminister, rt.unlinkUserOIDCIdentity))
	if rt.vulnerabilitySources != nil && rt.vulnerabilityMonitor != nil {
		mux.HandleFunc("GET /api/v1/vulnerability/sources/types", rt.authz(userdom.PermView, rt.listVulnerabilityAdapterTypes))
		mux.HandleFunc("GET /api/v1/vulnerability/sources", rt.authz(userdom.PermView, rt.listVulnerabilitySources))
		mux.HandleFunc("POST /api/v1/vulnerability/sources", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.createVulnerabilitySource)))
		mux.HandleFunc("PUT /api/v1/vulnerability/sources/{id}", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.updateVulnerabilitySource)))
		mux.HandleFunc("PATCH /api/v1/vulnerability/sources/{id}", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.updateVulnerabilitySource)))
		mux.HandleFunc("POST /api/v1/vulnerability/sources/{id}/enable", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.setVulnerabilitySourceEnabled)))
		mux.HandleFunc("POST /api/v1/vulnerability/sources/{id}/disable", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.setVulnerabilitySourceEnabled)))
		mux.HandleFunc("POST /api/v1/vulnerability/sources/{id}/archive", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.archiveVulnerabilitySource)))
		mux.HandleFunc("POST /api/v1/vulnerability/sources/test", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.testVulnerabilitySourceDraft)))
		mux.HandleFunc("POST /api/v1/vulnerability/sources/{id}/test", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.testVulnerabilitySource)))
		mux.HandleFunc("POST /api/v1/vulnerability/sources/{id}/sync", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.startVulnerabilitySync)))
		mux.HandleFunc("POST /api/v1/vulnerability/sync-all", rt.authz(userdom.PermAdminister, rt.requirePlatformAdmin(rt.startAllVulnerabilitySync)))
		if rt.vulnerabilityRead != nil {
			mux.HandleFunc("GET /api/v1/vulnerability/sync-runs/{id}", rt.authz(userdom.PermView, rt.getVulnerabilitySyncRun))
		}
	}
	if rt.vulnerabilityRead != nil {
		mux.HandleFunc("GET /api/v1/vulnerability/advisories", rt.authz(userdom.PermView, rt.listVulnerabilityAdvisories))
		mux.HandleFunc("GET /api/v1/vulnerability/advisories/{id}", rt.authz(userdom.PermView, rt.getVulnerabilityAdvisory))
		mux.HandleFunc("GET /api/v1/vulnerability/advisories/{id}/revisions", rt.authz(userdom.PermView, rt.listVulnerabilityAdvisoryRevisions))
		mux.HandleFunc("GET /api/v1/vulnerability/advisories/{id}/revisions/{revision}", rt.authz(userdom.PermView, rt.getVulnerabilityAdvisoryRevision))
		mux.HandleFunc("GET /api/v1/vulnerability/occurrences", rt.authz(userdom.PermView, rt.listAllVulnerabilityOccurrences))
		mux.HandleFunc("GET /api/v1/vulnerability/occurrences/{id}/assessments", rt.authz(userdom.PermView, rt.listVulnerabilityAssessments))
		mux.HandleFunc("GET /api/v1/vulnerability/occurrences/{id}/transitions", rt.authz(userdom.PermView, rt.listVulnerabilityTransitions))
		mux.HandleFunc("GET /api/v1/vulnerability/sync-runs", rt.authz(userdom.PermView, rt.listVulnerabilitySyncRuns))
		mux.HandleFunc("GET /api/v1/vulnerability/overview", rt.authz(userdom.PermView, rt.getVulnerabilityOverview))
	}
	if rt.vulnerabilityReconcile != nil {
		mux.HandleFunc("POST /api/v1/vulnerability/advisories/{id}/reconcile", rt.authz(userdom.PermOperate, rt.startAdvisoryVulnerabilityReconciliation))
		mux.HandleFunc("POST /api/v1/vulnerability/reconcile/tenant", rt.authz(userdom.PermOperate, rt.startTenantVulnerabilityReconciliation))
		mux.HandleFunc("POST /api/v1/vulnerability/reconcile/full", rt.authz(userdom.PermOperate, rt.startFullVulnerabilityReconciliation))
		mux.HandleFunc("GET /api/v1/vulnerability/reconcile-runs/{id}", rt.authz(userdom.PermView, rt.getVulnerabilityReconciliationRun))
		mux.HandleFunc("GET /api/v1/vulnerability/reconcile-runs/{id}/diffs", rt.authz(userdom.PermView, rt.listVulnerabilityReconciliationDiffs))
	}
	if rt.vulnerabilityRead != nil {
		mux.HandleFunc("GET /api/v1/engagements/{id}/vulnerability/occurrences", rt.authz(userdom.PermView, rt.withEngTenant(rt.listVulnerabilityOccurrences)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/vulnerability/occurrences/{oid}/events", rt.authz(userdom.PermView, rt.withEngTenant(rt.listVulnerabilityOccurrenceEvents)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/vulnerability/occurrences/{oid}/risk", rt.authz(userdom.PermView, rt.withEngTenant(rt.getVulnerabilityOccurrenceRisk)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/vulnerability/occurrences/{oid}/risk/history", rt.authz(userdom.PermView, rt.withEngTenant(rt.listVulnerabilityOccurrenceRiskHistory)))
	}
	if rt.vulnerabilityActions != nil {
		mux.HandleFunc("GET /api/v1/vulnerability/actions", rt.authz(userdom.PermView, rt.listAllVulnerabilityActions))
		mux.HandleFunc("GET /api/v1/engagements/{id}/vulnerability/actions", rt.authz(userdom.PermView, rt.withEngTenant(rt.listVulnerabilityActions)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/vulnerability/actions/{aid}/acknowledge", rt.authz(userdom.PermReview, rt.withEngTenant(rt.acknowledgeVulnerabilityAction)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/vulnerability/actions/{aid}/resolve", rt.authz(userdom.PermReview, rt.withEngTenant(rt.resolveVulnerabilityAction)))
	}
	mux.HandleFunc("POST /api/v1/sca/scans", rt.authz(userdom.PermOperate, rt.runSCAScan))
	mux.HandleFunc("GET /api/v1/recon/tools", rt.authz(userdom.PermView, rt.listReconTools))
	mux.HandleFunc("POST /api/v1/engagements/{id}/recon/runs", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.startReconRun)))
	if rt.cspm != nil {
		mux.HandleFunc("POST /api/v1/engagements/{id}/cspm/runs", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.runCSPM)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/cspm/runs/{rid}", rt.authz(userdom.PermView, rt.withEngTenant(rt.getCSPMRun)))
	}
	mux.HandleFunc("GET /api/v1/engagements/{id}/recon/runs", rt.authz(userdom.PermView, rt.withEngTenant(rt.listReconRuns)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/recon/runs/{rid}", rt.authz(userdom.PermView, rt.withEngTenant(rt.getReconRun)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/recon/runs/{rid}/logs", rt.authz(userdom.PermView, rt.withEngTenant(rt.streamReconLogs)))
	mux.HandleFunc("GET /api/v1/engagements/{id}/recon/runs/{rid}/results", rt.authz(userdom.PermView, rt.withEngTenant(rt.getReconRunResults)))

	// AI agent orchestration (only when wired via EnableAgent). decide = sign-off →
	// PermReview (a machine role is granted nothing, so it cannot approve its own actions).
	if rt.agent != nil {
		mux.HandleFunc("GET /api/v1/engagements/{id}/agent/readiness", rt.authz(userdom.PermView, rt.withEngTenant(rt.agentReadiness)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/agent/sessions", rt.authz(userdom.PermOperate, rt.withEngTenant(rt.startAgentSession)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/agent/sessions", rt.authz(userdom.PermView, rt.withEngTenant(rt.listAgentSessions)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/agent/sessions/{sid}", rt.authz(userdom.PermView, rt.withEngTenant(rt.getAgentSession)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/agent/sessions/{sid}/decisions", rt.authz(userdom.PermView, rt.withEngTenant(rt.listAgentDecisions)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/agent/sessions/{sid}/plan", rt.authz(userdom.PermView, rt.withEngTenant(rt.getAgentPlan)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/agent/sessions/{sid}/stream", rt.authz(userdom.PermView, rt.withEngTenant(rt.streamAgentSession)))
		mux.HandleFunc("GET /api/v1/engagements/{id}/agent/approvals", rt.authz(userdom.PermView, rt.withEngTenant(rt.listAgentApprovals)))
		mux.HandleFunc("POST /api/v1/engagements/{id}/agent/approvals/{aid}/decide", rt.authz(userdom.PermReview, rt.withEngTenant(rt.decideAgentApproval)))
	}

	if rt.rules != nil { // read-only rule catalog (PermView)
		mux.HandleFunc("GET /api/v1/rules", rt.authz(userdom.PermView, rt.listRules))
		mux.HandleFunc("GET /api/v1/rules/{key}", rt.authz(userdom.PermView, rt.getRule))
	}

	return mux
}

// Handler returns the root http.Handler. Middleware chain (outermost first):
// normalize-path → auth → AUP gate → routes. Per-route RBAC is applied at registration via
// authz(perm, …) – not a path-set. Normalizing first ensures the public/AUP-exempt path-sets
// (matched on the request path) see exactly the path the ServeMux will route on (closes the
// raw-vs-cleaned path mismatch).
// publicPaths carry no authentication and no AUP gate.
func publicPaths() map[string]bool {
	return map[string]bool{
		"/healthz": true, "/readyz": true,
		"/api/auth/oidc/login": true, "/api/auth/oidc/callback": true, "/api/auth/session": true,
		"/api/auth/enterprise/context": true, "/api/auth/enterprise/begin": true, "/api/auth/enterprise/callback": true,
		"/api/auth/enterprise/recovery":             true,
		"/api/auth/enterprise/switch":               true,
		"/api/auth/enterprise/invitation":           true,
		"/api/auth/enterprise/invitation/pending":   true,
		"/api/auth/enterprise/invitation/challenge": true,
	}
}

// aupExemptPaths are reachable without an accepted acceptable-use policy, so the operator can
// read and accept it. Every entry in publicPaths must also appear here: skipping authentication
// still leaves the AUP gate in the chain, and an unauthenticated visitor has no principal that
// could ever have accepted the policy, so omitting a public path makes it permanently 403.
func aupExemptPaths() map[string]bool {
	exempt := map[string]bool{
		"/api/v1/aup":        true,
		"/api/v1/aup/accept": true,
		"/api/v1/me":         true,
		"/api/auth/logout":   true,
	}
	for path := range publicPaths() {
		exempt[path] = true
	}
	return exempt
}

func (rt *Router) Handler() http.Handler {
	public := publicPaths()
	aupExempt := aupExemptPaths()
	routes := rt.routes()
	human := rt.auth.Middleware(public, rt.requireAUP(aupExempt, routes))
	// Attach a method-aware route pattern before auth/AUP can reject a known human
	// route. ServeMux returns an empty pattern for unknown paths and method mismatches.
	human = annotateRoutePattern(routes, limitRequestBody(human))
	// Mount exact hook route before the human chain. Never create a prefix-wide
	// publicPaths exemption: methods and siblings stay on human auth.
	var complete http.Handler
	if rt.fleet == nil && rt.inboundWebhooks == nil && rt.teamsLink == nil {
		complete = normalizePath(human)
	} else {
		top := http.NewServeMux()
		if rt.fleet != nil {
			agentPlane := rt.fleet.handler()
			for _, mount := range fleetAgentPlaneMounts() {
				top.Handle(mount, agentPlane)
			}
		}
		if rt.inboundWebhooks != nil {
			top.HandleFunc("POST /api/v1/hooks/{public_id}", rt.inboundWebhooks.handle)
		}
		if rt.teamsLink != nil && rt.teamsVerifier != nil {
			// The Teams bot endpoint (#1420) authenticates with the Bot Framework JWT only.
			top.HandleFunc("POST /api/v1/teams/messages", rt.handleTeamsActivity)
		}
		top.Handle("/", human)
		complete = normalizePath(top)
	}
	// Instrument wraps the entire normalized human+fleet handler exactly once.
	return Instrument(complete, rt.log, rt.accessLogEnabled, rt.httpObserver)
}

func annotateRoutePattern(mux *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern != "" && pattern != "/" {
			r.Pattern = pattern
		}
		next.ServeHTTP(w, r)
	})
}

// normalizePath rejects non-canonical request paths (e.g. `/a//b`, `/a/../b`,
// trailing slashes) with 400 before any auth/AUP check runs, so authorization
// decisions are made on the same path the router uses.
func normalizePath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || r.URL.Path != path.Clean(r.URL.Path) {
			writeJSON(w, http.StatusBadRequest, errorBody{Error: "non-canonical request path"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
