// Package config loads runtime configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/consolelink"
	"github.com/KKloudTarus/synapse-ce/internal/domain/selfhosted"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	defaultWorkerConcurrency       = 1
	maxWorkerConcurrency           = 64
	defaultAssessmentBatchSize     = 500
	maxAssessmentBatchSize         = 2000
	defaultAssessmentTenantJobs    = 4
	maxAssessmentTenantJobs        = 4
	defaultComparisonBacklogWarn   = 500
	defaultComparisonBacklogHard   = 1000
	maxComparisonBacklogHard       = 1000
	defaultFPTriageMaxFindings     = 100
	maxFPTriageMaxFindings         = 1000
	defaultFPTriageConcurrency     = 6
	maxFPTriageConcurrency         = 32
	defaultFPTriageMaxTokens       = int64(1_000_000)
	maxFPTriageMaxTokens           = int64(100_000_000)
	defaultFPTriageCircuitFailures = 5
	maxFPTriageCircuitFailures     = 100
)

// Config holds runtime configuration.
type Config struct {
	HTTPAddr string
	// MetricsEnabled turns on the Prometheus /metrics endpoint on a SEPARATE,
	// uninstrumented, non-bearer-protected listener. Off by default.
	MetricsEnabled bool
	// MetricsAddr is the loopback-by-default listen address for the metrics endpoint.
	MetricsAddr string
	// SIEMEnabled stops worker sends and, when set consistently on writers,
	// disables incident capture. Events during an outage require backfill.
	SIEMEnabled bool
	// SIEMPublicBaseURL is an optional HTTPS console origin for exported links.
	SIEMPublicBaseURL string
	// AccessLogEnabled turns on the single structured access-log event per HTTP
	// request (method, matched route, status, latency, request id). On by default.
	AccessLogEnabled bool
	Environment      string
	LogLevel         string
	SingleTenant     bool

	// APIToken protects all API + UI routes; required (no anonymous access).
	APIToken string
	// OIDCEnabled enables the browser-based OIDC authorization-code BFF flow.
	OIDCEnabled      bool
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCRedirectURL  string
	OIDCFrontendURL  string
	// PublicBaseURL is the trusted console URL for outbound links, independent of OIDC enablement.
	PublicBaseURL string
	OIDCTenantID  string
	// OIDCGroupRoleMapping is deprecated and ignored. It is still parsed so an existing
	// SYNAPSE_OIDC_GROUP_ROLE_MAPPING does not break startup, and a non-empty value produces a
	// deprecation warning. Provider groups never assign or change a Synapse role.
	OIDCGroupRoleMapping []string
	OIDCTransactionTTL   time.Duration
	OIDCSessionTTL       time.Duration
	// AUPVersion is the current Acceptable-Use Policy version.
	AUPVersion string
	// AUPFile is where first-run AUP acceptance is recorded (file-backed until Postgres).
	AUPFile string
	// AuditFile is the append-only audit log (file-backed until Postgres).
	AuditFile string
	// DBDSN, when set, enables PostgreSQL persistence; empty = in-memory (dev).
	DBDSN string
	// DBMigrationDSN, when set, is used only for schema migrations and runtime-role grants.
	// It must be a DDL owner credential; DBDSN remains the least-privilege application credential.
	DBMigrationDSN string
	// DBHaltWriterDSN is the separate, narrowly privileged identity permitted to manufacture
	// response halt fences and immutable halt dispatches.
	DBHaltWriterDSN string
	// DBAutoMigrate controls embedded migrations for long-running services. A dedicated
	// synapse-migrate job may own migrations while services rely on readiness instead.
	DBAutoMigrate bool
	// AlpineSecdbURL is the base URL of the apk secdb mirror `sync-advisories --remote-secdb` ingests. It is
	// configurable so an air-gapped estate can point it at an internal mirror of the same layout.
	AlpineSecdbURL string

	// SyftBin is the Syft executable used for SBOM generation (shell-out).
	SyftBin string
	// SBOMProducer selects the SBOM-generation producer: "ownsbom" (default – the detection-independent
	// owned per-ecosystem parsers across 23 ecosystems, emitting dependency-graph edges, so a production
	// deployment needs no third-party scanner binary) or "syft" (the pinned Syft binary, retained as an
	// opt-in cross-check). The owned producer's ecosystem breadth and Syft edge parity are gated by the
	// scabench oracle and the per-ecosystem parity tests (EPIC #1034, #1036); the default flip was gated on
	// those passing (#1037). Set SYNAPSE_SBOM_PRODUCER=syft to roll back.
	SBOMProducer string
	// GrypeBin is the Grype executable for the second detection source;
	// missing binary degrades gracefully to OSV-only.
	GrypeBin string
	// GrypeDBDir pins Grype's vulnerability DB to a pre-synced cache directory and
	// disables auto-update (E7/CRA): offline + reproducible scans against a fixed DB
	// build. Empty = Grype's default (online).
	GrypeDBDir string
	// DetectionSources selects and orders the scan-time vulnerability detection sources as a comma
	// list from {grype, osv, advisory-store}. Empty selects the owned-only default: live OSV (unless
	// SYNAPSE_OFFLINE) then the owned advisory-store (when SYNAPSE_OWNED_ADVISORY, the default), with Grype
	// dropped to an opt-in cross-check. Dropping Grype does not silently lower OS-package recall: the SCA
	// pipeline's OS-distro coverage guard marks a scan not-confident when an OS-package's distro is not
	// covered by the owned advisory store and Grype is absent. When set this var is authoritative, so an
	// operator restores Grype with "osv,grype,advisory-store". Unknown names fail closed.
	DetectionSources string
	// StrictSources, when true, restores fail-closed detection: any source error aborts the scan.
	// Default false: a source that errors (a transient OSV.dev outage, an advisory-store read blip)
	// is skipped with a SourceWarning and the scan continues on the remaining sources, matching how
	// Grype already self-degrades to a no-op when its binary/DB is absent.
	StrictSources bool
	// OSVBaseURL overrides the OSV.dev API base (mainly for tests); empty = OSV.dev.
	OSVBaseURL string
	// OSVBulkURL overrides the OSV bulk-data bucket base for the owned-advisory ingester;
	// empty = the public OSV bucket. Mainly for tests/mirrors.
	OSVBulkURL string
	// DepsDevURL overrides the deps.dev API base for license enrichment (tests).
	DepsDevURL string
	// KEVURL / EPSSURL override the CISA KEV feed + FIRST EPSS API (tests); empty = defaults.
	KEVURL  string
	EPSSURL string
	// NVDAPIURL overrides the NVD CVE API base for severity backfill (tests/mirrors); empty =
	// the public NVD API. NVDAPIKey is the optional NVD API key (raises the rate limit so more
	// unknown-severity CVEs are backfilled per scan); NEVER logged. NVDBudget
	// caps the per-scan time the backfill may spend (best-effort); raise it (with a key) to
	// resolve more of a large unknown set.
	NVDAPIURL string
	NVDAPIKey string
	NVDBudget time.Duration
	// ScanTimeout bounds a single SCA scan; 0 disables.
	ScanTimeout time.Duration
	// ProjectAnalysisCompletionTimeout bounds immutable Project snapshot persistence
	// after a scan completes. It must remain positive even when scan timeout is disabled.
	ProjectAnalysisCompletionTimeout time.Duration
	// FindingMinSeverity is the lowest vuln severity promoted to a finding.
	FindingMinSeverity string
	// IgnoreUnfixed, when true, does NOT promote vulnerabilities that have no available fix
	// (FixedVersion empty – not-fixed / wont-fix / deferred) to findings, matching Trivy's
	// --ignore-unfixed. Default false (show everything); they remain in the vuln inventory.
	IgnoreUnfixed bool
	// Offline, when true, forbids network egress for a scan. It omits detection sources that require it
	// (the live OSV.dev source), running only offline sources – the owned advisory store, plus Grype's
	// pre-synced DB when SYNAPSE_DETECTION_SOURCES names it (scacompose.resolveDetectionSourceNames owns
	// the selection and never adds Grype by default) – AND switches off every registry resolver (npm, composer, poetry, Bundler, Maven,
	// Gradle), the Maven Central JAR SHA-1 lookup, the KEV/EPSS and online NVD enrichers, the deps.dev
	// and PyPI license metadata, and AI triage. Trades some recall for an air-gapped scan (no HTTP at
	// all). Default false.
	Offline bool
	// MaxWorkspaceBytes caps the total size of a prepared SCA workspace: the
	// acquirer rejects a target whose files exceed it. <=0 keeps the 2 GiB default.
	MaxWorkspaceBytes int64
	// LocalScanRoots are the directories a local scan target or a local project source may sit
	// under. Empty, the default, refuses every local target: the engagement scope is written by the
	// tenant it contains, so it cannot keep a tenant off the server's own disk, and this list is the
	// operator's floor under it. SYNAPSE_LOCAL_SCAN_ROOTS, comma-separated absolute paths.
	LocalScanRoots []string
	// AllowPrivateAcquisitionOrigins admits a git or container registry origin that resolves to
	// RFC 1918, CGNAT or IPv6 unique local space. Default false, so a tenant cannot use the server to
	// probe the operator's internal network. Loopback, link-local and cloud metadata addresses stay
	// refused either way. SYNAPSE_ALLOW_PRIVATE_ACQUISITION_ORIGINS.
	AllowPrivateAcquisitionOrigins bool
	// ProjectUploadDir retains uploaded Project source archives for repeat analysis.
	ProjectUploadDir string
	// EngagementSourceDir is the durable operator-owned upload object root used
	// when MinIO/S3 is not configured. API and workers must share the same root.
	EngagementSourceDir string
	// ProjectSourceArtifactDir retains immutable, analysis-owned Code source snapshots.
	// It must be operator-owned; source contents are never fetched again at read time.
	ProjectSourceArtifactDir string
	// ProjectSourceStore is where new captures are written: "local" (ProjectSourceArtifactDir) or
	// "object" (the object store, under the project-source/ prefix). Captures in either are read back.
	ProjectSourceStore            string
	ProjectSourceRetention        time.Duration
	ProjectAnalysisShortLivedKeep int
	ProjectSourceMaxFileBytes     int64
	ProjectSourceMaxFiles         int
	ProjectSourceMaxBytes         int64
	// SASTSourceBudgetBytes is the source the pattern SAST analyzer retains for cross-file context. The
	// default bounds memory on an untrusted tree and never binds on an ordinary repository; it DOES bind on a
	// monorepo, where the unretained part of the tree is scanned by no rule at all. 0 keeps the built-in
	// default.
	SASTSourceBudgetBytes int64
	// SASTMaxFindings and SASTMaxFindingsPerFile are the pattern SAST analyzer's whole-report and per-file
	// finding caps, each per finding class. 0 keeps the default; ValidateSASTFindingBudget bounds them.
	SASTMaxFindings        int
	SASTMaxFindingsPerFile int
	// ProjectGitComparisonDepth bounds history fetched to resolve an immutable
	// Code comparison base; comparison degrades gracefully when insufficient.
	ProjectGitComparisonDepth int
	// Evidence artifact blob store: when BlobEndpoint is set, artifacts go to
	// MinIO/S3; empty = in-memory (dev). Bucket defaults to synapse-evidence.
	BlobEndpoint  string
	BlobAccessKey string
	BlobSecretKey string
	BlobBucket    string
	BlobUseSSL    bool
	// Recon: bounds for the argv ToolRunner + worker pool. Timeout
	// kills a run; MaxOutput caps captured stdout/stderr; Concurrency/QueueSize size
	// the bounded pool that replaces the P1 bare goroutine.
	ReconTimeout     time.Duration
	ReconMaxOutput   int
	ReconConcurrency int
	ReconQueueSize   int
	// ReconAllowCapabilitySensitive is the development override that lets a process run
	// capability-sensitive tools (naabu, raw sockets) without a sandbox that enforces scoped
	// egress. Default false. A dispatch-only API does not need it: the worker decides.
	ReconAllowCapabilitySensitive bool
	// EvidenceSigningSeed is the ed25519 seed (64 hex chars or base64 of 32 bytes)
	// used to attest evidence chain heads (non-repudiation). Empty = an ephemeral
	// key is generated per start (attestations still self-verify, but the key id is not
	// stable across restarts). Never logged.
	EvidenceSigningSeed string
	// TSAURL is an RFC-3161 timestamp authority. When set, verified evidence +
	// audit chain heads are externally anchored (tamper-PROOF), out-of-band so report
	// bytes are unchanged. Empty = signed-but-not-externally-anchored (tamper-evident).
	TSAURL string
	// SandboxEnabled selects the bubblewrap SandboxRunner for tool execution. When
	// true on a host without bubblewrap, startup FAILS CLOSED (never silently runs
	// unsandboxed). Default false. NOTE: the sandbox is egress default-deny until the
	// scope-derived allowlist lands, so network recon tools won't reach targets
	// until then. SandboxMemMax/PidsMax are the per-run cgroup limits (via systemd-run).
	SandboxEnabled bool
	SandboxMemMax  int64
	SandboxPidsMax int
	// ToolHashes are operator-supplied authoritative sha256 pins for tool binaries,
	// format "name=hex,/abs/path=hex,…". When set, the SandboxRunner refuses to execute a
	// binary whose hash does not match its pin – closing the initial-supply-chain gap that
	// trust-on-first-use alone cannot (TOFU only detects post-first-run replacement). Empty
	// = TOFU only. Parsed from SYNAPSE_TOOL_HASHES.
	ToolHashes map[string]string
	// DAST authenticated scan execution ceilings. Per-run values may only lower these.
	DASTHelperBin    string
	DASTMaxReauth    int
	DASTRatePerSec   int
	DASTConcurrency  int
	DASTMaxDepth     int
	DASTMaxPages     int
	DASTMaxRequests  int
	DASTMaxWallClock time.Duration
	// DASTActiveEnabled opts a non-production process into the active DAST check suite
	// (SYNAPSE_DAST_ACTIVE_ENABLED). Production ignores it.
	DASTActiveEnabled bool
	// VaultMasterKey is the AES-256 master key for the credential vault: 64 hex
	// chars or base64 of 32 bytes. Empty = an ephemeral key (dev only; stored secrets do
	// not survive restart). Required in production. Never logged.
	VaultMasterKey string
	// NotificationEnabled enables tenant-managed durable notification delivery.
	// It requires PostgreSQL and a stable VaultMasterKey shared by API and worker.
	NotificationEnabled bool
	// InboundWebhooksEnabled mounts a separate authenticated ingress plane; off by default.
	// PostgreSQL, a durable vault key, and an RLS-enforcing runtime role are mandatory.
	InboundWebhooksEnabled       bool
	OwnershipMode                string // off (default), observe, enforce; PostgreSQL only
	NotificationSMTPHost         string
	NotificationSMTPPort         int
	NotificationSMTPFrom         string
	NotificationSMTPUsername     string
	NotificationSMTPPassword     string
	NotificationSMTPRequireTLS   bool
	NotificationSMTPAllowedHosts []string
	NotificationChatAllowedHosts []string
	// NotificationUnsubscribeURL is an operator-owned receiver endpoint for tenant-channel email.
	// It must remove the recipient using receiver-side state; Synapse never interpolates a recipient.
	NotificationUnsubscribeURL string
	// NotificationProvidersDisabled is the operator kill switch
	// (SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED): channel and provider types no tenant may create,
	// test or deliver to. Parsed trimmed, lowercased and deduplicated; the API and the worker check
	// each name against the notification driver registry at startup.
	NotificationProvidersDisabled []string
	// TeamsBotAppID, TeamsBotAppPassword and TeamsBotTenantID register the operator's Microsoft Teams
	// bot for personal delivery (#1420). The password is secret. All empty leaves Teams off.
	TeamsBotAppID       string
	TeamsBotAppPassword string
	TeamsBotTenantID    string
	// NotificationChannelPauseThreshold is how many consecutive permanent delivery failures pause
	// a notification channel (#1464). Zero keeps counting but never pauses. Read by the worker.
	NotificationChannelPauseThreshold int
	// NotificationSLABreachMaxReminders caps reminders after the initial breach.
	NotificationSLABreachMaxReminders int
	// ReconViaWorker routes recon runs through the durable queue: the API enqueues
	// and the non-root synapse-worker claims and executes them. Scoped egress is
	// configured by a separate root-owned broker. Requires Postgres. Default false
	// = the API runs recon in-process (dev).
	ReconViaWorker bool
	// EgressBrokerSocket is the root-owned scoped-egress broker Unix socket. The
	// non-root worker is only a protocol client and receives no network-admin capabilities.
	EgressBrokerSocket string
	// EgressGrantAuthorityAddr is the private control-plane listener used only for
	// machine-authenticated egress grant issuance. It is separate from human API/AUP auth.
	EgressGrantAuthorityAddr string
	// EgressGrantAuthorityURL and EgressGrantAuthorityToken configure the worker's
	// machine-only grant client. The token must not reuse the human bootstrap API token.
	EgressGrantAuthorityURL   string
	EgressGrantAuthorityToken string
	// EgressGrantIssuerToken authenticates workers to the private issuer listener.
	// EgressGrantSigningSeed is a dedicated Ed25519 seed and must not reuse evidence signing.
	EgressGrantIssuerToken string
	EgressGrantSigningSeed string
	// ToolExecutionMode is the explicit process execution posture. Empty selects a
	// role- and environment-safe default in ResolveToolExecution.
	ToolExecutionMode string
	// AgentEnabled turns on the AI orchestrator. Default false (fail-safe): no
	// LLM is contacted and no agent endpoints are active unless explicitly enabled.
	AgentEnabled bool
	// LLM provider: OpenAI-compatible Chat Completions. BaseURL defaults to
	// the LLM gateway; APIKey is a Bearer token (NEVER logged);
	// Model is the provider model id. Empty BaseURL + AgentEnabled fails closed at wiring.
	LLMBaseURL string
	LLMAPIKey  string
	LLMModel   string
	// LLMProvider is an explicit audit identity, not a value inferred from the URL. A gateway may
	// route several providers and distinct URLs may still address the same provider.
	LLMProvider string
	LLMTimeout  time.Duration

	// FPTriageEnabled turns on opt-in LLM false-positive analysis. A proposer may mark a finding
	// suspected-FP, but it remains advisory unless a distinct verifier agrees and the deterministic
	// human-review floor permits a gate exemption. High/critical, secrets, and dangerous CWEs always gate.
	// Off by default; needs an LLM.
	// FPTriageModel is the model to critique with (defaults to LLMModel).
	FPTriageEnabled bool
	FPTriageModel   string
	// FPTriageProvider defaults to LLMProvider but may identify a provider routed specifically for
	// the triage proposer model.
	FPTriageProvider string
	// FPTriageMode is shadow|enforce. Shadow is the fail-closed default: decisions are persisted for
	// evaluation but can never set gate_exempt. Enforce requires a deliberate operator choice.
	FPTriageMode               string
	FPTriageMaxFindings        int
	FPTriageConcurrency        int
	FPTriageMaxTokens          int64
	FPTriageMaxCostMicroUSD    int64
	FPTriageProposerInputRate  int64
	FPTriageProposerOutputRate int64
	FPTriageVerifierInputRate  int64
	FPTriageVerifierOutputRate int64
	FPTriageCircuitFailures    int
	FPTriageCircuitCooldown    time.Duration
	FPTriageAlertMinSamples    int
	FPTriageDisagreeBaseBPS    int
	FPTriageExemptBaseBPS      int
	FPTriageParseFailBaseBPS   int
	FPTriageAlertDeltaBPS      int
	// FPTriageIndependence is model_family (default) or provider. Provider mode additionally
	// requires a different explicit provider identity; invalid values disable verifier authority.
	FPTriageIndependence string

	// Agent orchestration policy. ApprovalMode: manual|filter|auto (manual is
	// the safe default – a human approves every action). The rest bound a run.
	AgentApprovalMode    string
	AgentApprovalTimeout time.Duration
	AgentMaxSteps        int
	AgentTokenBudget     int
	AgentMaxDuration     time.Duration

	// Agent runtime/ops. DB pool sizing (the durable agent path
	// holds a connection-bearing advisory lock per active run, so the pool must be sized).
	DBMaxConns        int
	DBMinConns        int
	DBMaxConnLifetime time.Duration
	DBMaxConnIdleTime time.Duration
	// AgentViaWorker routes agent runs to synapse-worker durably (requires ReconViaWorker +
	// Postgres); else the API runs them inline-bounded. Concurrency/QueueDepth bound admission
	// (backpressure → 503). ApprovalSweepInterval drives the prod timeout sweeper. MaxParallel
	// caps in-flight plan nodes (P5). ReconConcurrency sizes the agent's dedicated recon pool.
	// PromotionReconcileInterval schedules server-only recovery of confirmed promotions and audits.
	// FleetDetectionReconcileInterval schedules tenant-scoped repair of pending attributed detections.
	AgentViaWorker                  bool
	AgentConcurrency                int
	AgentQueueDepth                 int
	AgentMaxParallel                int
	AgentReconConcurrency           int
	ApprovalSweepInterval           time.Duration
	PromotionReconcileInterval      time.Duration
	FleetDetectionReconcileInterval time.Duration

	// JudgmentsEnabled turns on the AI judgment lifecycle HTTP routes; on by default.
	JudgmentsEnabled bool
	// FleetAssetsEnabled turns on the multi-tenant fleet asset model (assets, edges, business
	// services) and its HTTP routes; off by default. When on with Postgres, startup refuses to
	// serve unless the DB role can enforce Row Level Security (not SUPERUSER/BYPASSRLS).
	FleetAssetsEnabled bool
	// CSPM enables read-only live cloud posture connectors. Providers is an allowlist;
	// Rate is requests per second, with zero selecting provider defaults.
	CSPMEnabled     bool
	CSPMProviders   []string
	CSPMRate        int
	CSPMEgressHosts []string
	CSPMHelperBin   string
	// Attack-path traversal is bounded by length, retained paths per target, and wall clock.
	AttackPathMaxLen    int
	AttackPathMaxPaths  int
	AttackPathWallClock time.Duration
	// FleetEnabled turns on the agent-facing transport (#409: enrol/heartbeat/work) plus the
	// operator agent-admin routes; off by default. When on with Postgres, startup fails closed
	// unless the DB role can enforce RLS.
	FleetEnabled bool
	// FleetClusterIngestEnabled turns on the cluster-inventory ingest endpoint (#446), where an agent
	// POSTs a Kubernetes snapshot that is persisted into the asset model. Off by default. It requires
	// both FleetEnabled (transport) and FleetAssetsEnabled (persistence); it is a no-op otherwise.
	FleetClusterIngestEnabled bool
	// FleetHostIngestEnabled turns on the host-inventory ingest endpoint (#446), where a VM agent POSTs
	// its collected host inventory (facts + packages + coverage) to be persisted as a Kind=host asset.
	// Off by default; requires FleetEnabled + FleetAssetsEnabled.
	FleetHostIngestEnabled bool
	// FleetTelemetryIngestEnabled turns on the agent→control-plane telemetry batch ingest endpoint
	// (A3, #624): an enrolled agent ships a signed TelemetryBatchManifest which the control plane verifies
	// (identity + signing key + schema, fail-closed), sequences idempotently, and acks. Off by default;
	// requires FleetEnabled.
	FleetTelemetryIngestEnabled bool
	// FleetDetectionIngestEnabled turns on the agent→control-plane detection batch ingest endpoint (A4,
	// #625): an enrolled agent ships a signed AgentBatch which the control plane verifies (identity +
	// signing key + per-detection content digest, fail-closed) and seals once into the evidence chain.
	// Off by default; requires FleetEnabled.
	FleetDetectionIngestEnabled bool
	// FleetKeyRegistrationEnabled turns on the agent-plane signing-key registration endpoint plus the
	// operator key management routes (A4, #625, A0.2): an agent registers its Ed25519 signing key with a
	// proof-of-possession. Off by default; requires FleetEnabled.
	FleetKeyRegistrationEnabled bool
	// FleetAgentStaleAfter is how long since an agent's last heartbeat before it is reported stale in
	// the coverage/agent-health views (#413, SYNAPSE_FLEET_STALE_AFTER). <=0 disables the staleness
	// check. Default 10m, per the issue spec.
	FleetAgentStaleAfter time.Duration
	// FleetCoverageFreshnessTarget is the default per-capability freshness target (#413): an assessment
	// older than this is reported stale, not covered. <=0 means no freshness requirement. Default 24h.
	FleetCoverageFreshnessTarget time.Duration
	// FleetMinAgentVersion is the minimum supported agent version (#412 version skew). An agent whose
	// reported version is below it is refused work with an instruction to update. Empty = no floor. A
	// malformed value is treated as no floor (a config typo must not brick the fleet). Parsed loosely
	// as major.minor.patch (see domain/fleetversion).
	FleetMinAgentVersion string
	// FleetSignerKey is the HMAC key that signs agent work orders. Required and at least 32 bytes
	// when FleetEnabled; a missing/short key fails startup closed rather than boot a forgeable signer.
	FleetSignerKey string
	// ResponseExecutionEnabled replaces the simulation executor with the signed fleet response lane.
	// It requires fleet identity, telemetry, and key registration so execution fails closed.
	ResponseExecutionEnabled      bool
	ResponseCommandSigningKeyFile string
	ResponseCommandTTL            time.Duration
	ResponseExecutionPollInterval time.Duration
	// FleetCACertPEM / FleetCAKeyPEM are the control-plane CA that issues agent client certificates
	// (#408). When both are set and FleetEnabled, enrolment with a CSR returns a client certificate.
	FleetCACertPEM string
	FleetCAKeyPEM  string
	// FleetCertTTL is the issued client certificate lifetime (default 720h).
	FleetCertTTL time.Duration
	// FleetClientCertHeader, when set, is the header a trusted mutual-TLS-terminating proxy uses to
	// pass the verified client certificate to the agent plane. Empty = certificate auth disabled
	// (bearer token only). Trust it ONLY behind a proxy that strips any client-supplied value.
	FleetClientCertHeader string
	// FleetClientCertHost and FleetEnrollmentHost isolate mTLS agent traffic from the one-time
	// bearer enrollment exchange. Both are mandatory and distinct for production fleet transport.
	FleetClientCertHost string
	FleetEnrollmentHost string
	// SingletonOwner selects who runs the global periodic work the API used to run (#1559 section 4):
	// "legacy" (default) keeps it in the API; "control" moves every singleton the control worker can
	// run there. Promotion, detection and response reconciliation still run in the API under both.
	SingletonOwner SingletonOwner
	// LeaderElectionEnabled runs the fenced-lease leader elector (#406). Off by default. Postgres
	// only (a single in-memory process is trivially the leader). Renewing < Term/2 is enforced.
	LeaderElectionEnabled bool
	// LeaderResource is the lease key elected over (default "scheduler").
	LeaderResource string
	// LeaderTerm is the lease term; LeaderRenew is the renewal interval (must be < Term/2).
	LeaderTerm  time.Duration
	LeaderRenew time.Duration
	// LeaderStopBound is how long a worker's singleton group has to stop once its lease is lost or one
	// of its tasks fails (#1559 section 4). Renew, the one-second leadership poll, and this bound must
	// fit inside the term, so the group has stopped before another instance can take the lease.
	LeaderStopBound time.Duration
	// WorkerConcurrency is the number of durable-queue claim loops in one synapse-worker process.
	WorkerConcurrency int
	// WorkerDrainTimeout (D) is how long a run in flight may continue after the worker stops claiming
	// on SIGTERM. WorkerCleanupTimeout (C) bounds the wait for a cancelled run to stop. D + C must stay
	// below WorkerStopTimeout minus WorkerStopMargin; WorkerStopTimeout is the stop timeout the shipped
	// systemd unit and Helm chart give the process (#1559 section 5).
	WorkerDrainTimeout   time.Duration
	WorkerCleanupTimeout time.Duration
	// WorkerProfile narrows synapse-worker composition and queue claims. "all" keeps the
	// hardened scanner worker; "integrations" runs only provider polling jobs and needs no
	// executable-tool sandbox.
	WorkerProfile WorkerProfile
	// WorkerLaunchGate is the execution launch gate mode (#1559 section 5): "enforce" refuses to claim
	// when a launch check fails, "report" logs the failure and claims anyway. Empty selects enforce in
	// production and report elsewhere; production refuses report.
	WorkerLaunchGate string
	// WorkerLaunchUnits are the systemd units the launch gate requires active before claiming.
	WorkerLaunchUnits []string
	// WorkerLaunchRequiredTools are absolute tool paths the launch gate requires present and, when
	// pinned in SYNAPSE_TOOL_HASHES, matching their pin.
	WorkerLaunchRequiredTools []string
	// SandboxCheckBin is the synapse-sandbox-check helper the launch gate runs for exact conformance.
	SandboxCheckBin string
	// WorkerLaunchReadyFile, when set, is the file the worker writes once its launch gate passed and
	// removes at start. The Helm startupProbe tests it. Empty writes nothing.
	WorkerLaunchReadyFile string
	// WorkerDBWaitTimeout bounds how long the worker retries its database setup at startup before it
	// exits with the shared-dependency status (#1559 section 5).
	WorkerDBWaitTimeout time.Duration
	// VulnerabilitySchedulerEnabled dispatches due vulnerability-source syncs and recovers stale
	// runs. Postgres deployments must also enable fenced leader election to prevent duplicate work.
	VulnerabilitySchedulerEnabled      bool
	VulnerabilitySchedulerPollInterval time.Duration
	VulnerabilitySchedulerStaleAfter   time.Duration
	VulnerabilitySchedulerJitter       int
	VulnerabilitySchedulerDispatch     int
	VulnerabilitySchedulerQueueDepth   int
	VulnerabilitySchedulerRecovery     int
	// IntegrationSchedulerEnabled dispatches polling operations for enabled external CI/CD
	// integrations. The maintenance task is leader-gated by synapse-worker.
	IntegrationSchedulerEnabled bool
	// TicketingEnabled exposes manual links and governed Jira workflow.
	TicketingEnabled               bool
	IntegrationSchedulerInterval   time.Duration
	IntegrationSchedulerDispatch   int
	IntegrationSchedulerQueueDepth int
	// AccuracyEvalInterval is how often the leader worker runs the detection-accuracy regression over
	// the golden corpus and persists a run for the console trend (EPIC #860 D8.6). Zero disables it.
	AccuracyEvalInterval time.Duration
	// IntegrationAllowPrivateNetwork is an operator-controlled exception that permits
	// tenant administrators to configure integrations targeting private address space.
	// It is intentionally off by default because the API flag alone must not weaken SSRF controls.
	IntegrationAllowPrivateNetwork bool
	// IntegrationHostAllowlist, when set, is the only set of hosts a self-hosted integration
	// (Jenkins, Jira Data Center) may be saved with or dial. Entries are host, host:port or
	// *.domain. Empty keeps the default: any public host.
	IntegrationHostAllowlist []string
	// IntegrationPrivateCIDRs narrows IntegrationAllowPrivateNetwork to these private-use ranges.
	IntegrationPrivateCIDRs []string
	// Vulnerability rollout gates default off. Tenant-scoped mutations additionally require
	// an explicit tenant allowlist entry; "*" enables all tenants. Dry-run records correlation
	// differences without mutating occurrences, findings, actions, or notification outbox rows.
	VulnerabilityProviderSyncEnabled bool
	// VulnerabilityInlineWorkerEnabled lets synapse-api consume only vulnerability sync and reconciliation
	// jobs when PostgreSQL is configured. It is an explicit local/single-process topology option; the default
	// remains a separately deployed worker. Unlike scan workers, these handlers execute no target code and do
	// not require the external-tool sandbox.
	VulnerabilityInlineWorkerEnabled bool
	// VulnerabilitySyncSchedulerInterval turns on the leader-gated cadence-driven sync scheduler when set
	// above zero: every interval a single worker enqueues each enabled source whose last successful sync is
	// older than its Cadence, and reclaims runs stranded past VulnerabilitySyncStaleAfter. Zero (the default)
	// leaves syncing manual, so the corpus is only as fresh as the last explicit trigger. It has no effect
	// unless SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED is on.
	VulnerabilitySyncSchedulerInterval time.Duration
	VulnerabilitySyncStaleAfter        time.Duration
	VulnerabilitySyncSchedulerDispatch int
	// VulnerabilitySourceAllowPrivateNetwork lets a vulnerability source reach RFC1918
	// addresses. Off by default: a source is a URL the control plane fetches on a schedule,
	// so private-range egress turns whoever can write a source into a probe of the
	// operator's own network.
	VulnerabilitySourceAllowPrivateNetwork bool
	VulnerabilityOccurrenceWritesEnabled   bool
	VulnerabilityFindingProjectionEnabled  bool
	VulnerabilityActionsEnabled            bool
	VulnerabilityNotificationsEnabled      bool
	VulnerabilityDryRunEnabled             bool
	VulnerabilityTenantAllowlist           []string
	// Vulnerability maintenance is disabled until an interval is configured.
	// Even then it remains audit-only unless DeleteEnabled is explicitly set.
	VulnerabilityMaintenanceInterval           time.Duration
	VulnerabilityMaintenanceDeleteEnabled      bool
	VulnerabilityRawPayloadRetention           time.Duration
	VulnerabilitySyncRunRetention              time.Duration
	VulnerabilityResolvedOccurrenceRetention   time.Duration
	VulnerabilityUnreferencedAdvisoryRetention time.Duration
	VulnerabilityMaintenanceBatchSize          int
	// TelemetryBatchRetention is how long an accepted raw batch event stays in telemetry_batch_events
	// after the server received it. Zero turns retention off. An event that a detection provenance
	// transition references is never expired.
	TelemetryBatchRetention time.Duration
	// SLAEnabled turns on durable risk-based remediation deadlines, versioned tenant policy, and
	// human lifecycle APIs. Default false until an operator explicitly opts into the new schema/path.
	SLAEnabled bool
	// Assessment lifecycle gates default off and use explicit tenant allowlists for staged rollout.
	AssessmentCycleAPIEnabled           bool
	AssessmentCycleDualWriteEnabled     bool
	AssessmentCycleDualWriteTenants     []string
	AssessmentSnapshotEnabled           bool
	AssessmentSnapshotCompletionEnabled bool
	AssessmentSnapshotCompletionTenants []string
	AssessmentShadowEnabled             bool
	AssessmentShadowTenants             []string
	// IdentityCutoverEnabled permits the shared enterprise identity request path. Tenant lists
	// remain explicit and native mutation tenants are always a subset of read tenants.
	IdentityCutoverEnabled            bool
	IdentityCutoverReadTenants        []string
	IdentityCutoverMutationTenants    []string
	IdentityLegacyBearerGraceDuration time.Duration
	AssessmentLifecycleReadEnabled    bool
	AssessmentLifecycleReadTenants    []string
	AssessmentLifecycleUIDefault      bool
	AssessmentLifecycleUITenants      []string
	AssessmentClosureEnabled          bool
	AssessmentBatchSize               int
	AssessmentTenantJobs              int
	AssessmentBacklogWarning          int
	AssessmentBacklogHardLimit        int
	// SASTEnabled turns on the deterministic pattern-SAST analyzer in the scan pipeline; off by default.
	SASTEnabled bool
	// SecretScanEnabled turns on the deterministic secret scanner in the scan pipeline; off by default.
	// It reads workspace files and redacts every match, so nothing sensitive reaches logs or the report.
	SecretScanEnabled bool
	// SecretHistoryEnabled additionally scans the git history (every blob reachable from all refs) for a
	// secret committed and later removed, which the working-tree scan cannot see. Off by default: it is
	// heavier and reports credentials no longer in the tree. Requires the workspace to be a git repository;
	// otherwise it is a best-effort no-op with a warning. Redacts every match like the working-tree scan.
	SecretHistoryEnabled bool
	// SecretVerifyEnabled turns on OPT-IN active secret verification (D6.3): for a detected credential whose
	// provider is supported (GitHub, GitLab, OpenAI, configured Vault, or an unambiguously paired AWS
	// credential set), the scanner makes ONE minimal read-only API call to confirm it is live and stamps the
	// finding verified/unverified.
	// OFF by default and SECURITY-SENSITIVE: it sends the raw leaked secret to its issuing provider over the
	// network (SSRF-hardened client, rate-limited, secret never logged). Enable only for an authorized
	// assessment. A verified credential is raised above needs-verify; an unverified/unknown verdict never
	// suppresses a finding.
	SecretVerifyEnabled bool
	// SecretVerifyRPS caps the verifier's outbound provider requests per second (default 5). Only meaningful
	// when SecretVerifyEnabled is true.
	SecretVerifyRPS int
	// SecretVerifyVaultAddr is the optional absolute HTTPS base address used to verify Vault tokens. It may
	// resolve to private network space, but loopback/link-local/special ranges remain blocked. Empty disables
	// Vault verification while leaving the public providers available.
	SecretVerifyVaultAddr string
	// MisconfigEnabled turns on the deterministic IaC/config misconfig scanner (Dockerfile, Kubernetes
	// manifests) in the scan pipeline; off by default. Read-only, first-party checks, no policy engine.
	MisconfigEnabled bool
	// SuppressionEnabled turns on the repo-committed .synapseignore accepted-risk policy; off by default.
	// Suppressed findings are always retained + surfaced in the result, never silently dropped.
	SuppressionEnabled bool
	// VEXEnabled turns on consuming an in-repo OpenVEX doc (.synapse.vex.json) at scan time; off by default.
	// A not_affected/fixed statement gate-exempts the matched finding (still reported + sealed), never removes it.
	VEXEnabled bool
	// ComplianceEnabled attaches the owned AppSec-baseline benchmark (per-control PASS/FAIL over the scan's
	// findings, LLM-free) to each scan result; off by default.
	ComplianceEnabled bool
	// DetectionPriority is the default vulnerability detection priority: "comprehensive" (default; every
	// detected vuln is actionable) or "precise" (single-source, non-KEV vulns are quarantined into a
	// needs-verify queue – reported + sealed, exempt from the --fail-on gate). Empty = comprehensive.
	DetectionPriority string
	// DBMaxAgeDays warns (non-fatal, SourceWarning) when a dated reference DB (CISA KEV / EPSS catalog, or a
	// pinned vuln DB) is older than this many days – so a scan on stale advisory data can't silently
	// under-report (Trivy uses a stale DB silently). 0 disables the check.
	DBMaxAgeDays int
	// ScanCacheEnabled turns on the content-addressed generated-SBOM and AI-triage caches. An SBOM hit
	// skips cataloging; an AI hit reuses only typed claims and still reapplies policy + seals new evidence.
	ScanCacheEnabled bool
	// ScanCacheDir is where cached scan artifacts live when ScanCacheEnabled. Empty preserves the existing
	// "synapse-sbom" per-user default; AI claims use its own owner-only subdirectory. It MUST be
	// operator-owned and not writable by untrusted users: cache poisoning could create a false negative.
	ScanCacheDir string
	// ImageRootFSEnabled materializes a container image's assembled root filesystem from the pulled OCI
	// layout (applying layers + whiteouts), so the owned parsers can read on-disk OS-package DBs and
	// /etc/os-release. ON by default; extraction is hardened but adds disk + time to an image scan. The owned
	// SBOM producer (the default) can only catalog an image target through this materialized rootfs, so
	// turning it off darkens image scans under the owned producer (a startup warning names the combination).
	ImageRootFSEnabled bool
	// OwnedAdvisoryEnabled wires the owned advisory DetectionSource: match the SBOM
	// against the owned normalized-advisory store (offline, reproducible). ON by default (it is the default
	// primary vulnerability source, with live OSV as online enrichment and Grype an opt-in cross-check). An
	// empty store yields no findings (a harmless no-op) until the advisory ingester populates it; the
	// OS-distro coverage guard flags an OS package whose distro the store does not cover, so an unsynced
	// distro feed is a surfaced not-confident gap rather than a silent clean posture.
	OwnedAdvisoryEnabled bool
	// SymbolOverlayDir points at a directory of curated advisory-id -> affected-symbol JSON files. The owned
	// advisory matcher merges these symbols onto findings so advisories whose feed carries none (non-Go,
	// NVD/CSAF-only) can still drive symbol-level reachability. Empty (default) disables it; a load error is
	// a warning, never a scan failure.
	SymbolOverlayDir string
	// ReachabilityEnabled turns on deterministic Tier-2 call-graph reachability proof: post-scan,
	// it proves which findings' affected symbols are actually called and mints Tier-2 judgments that
	// supersede weaker LLM claims. Off by default; opt-in + best-effort (a no-coverage/un-buildable target
	// leaves the prior tier standing). GovulncheckBin is the pinned builder binary.
	ReachabilityEnabled bool
	GovulncheckBin      string
	// ReachabilityBuilder selects the Go Tier-2 call-graph producer: "owned" (default) runs Synapse's own
	// go/ssa builder through the sandboxed synapse-callgraph binary (TaintCallgraphBin); "govulncheck" runs
	// the third-party govulncheck (GovulncheckBin). The owned CHA graph over-approximates the call set, which
	// is sound for reachability (it never reports a genuinely-reachable symbol as not-reachable), so it is the
	// default and drops the last third-party engine from the default scan.
	ReachabilityBuilder string

	// PyReachabilityEnabled turns on deterministic Tier-1 Python import-reachability: post-scan, it mints a
	// not_reachable judgment for a declared PyPI package that first-party code never imports (a dead
	// dependency) → an OpenVEX not_affected justification. Weaker than the Go Tier-2 call-graph proof
	// (import-level, not a reached call path). Off by default; opt-in + best-effort (a non-Python /
	// dynamic-import / no-coverage target leaves the prior tier standing, never a false "not reachable").
	// Also requires the judgment lifecycle (SYNAPSE_JUDGMENTS_ENABLED).
	PyReachabilityEnabled bool
	// PySemanticReachabilityEnabled turns on the Tier-2 Python affected-symbol call graph. It requires
	// Tier-1 Python reachability so any semantic refusal has a weaker judgment to leave standing.
	// ASTBin is the sandboxable synapse-ast sidecar; empty enables bundled/PATH discovery.
	PySemanticReachabilityEnabled bool
	ASTBin                        string
	// PythonTaintEnabled turns on source-only Python semantic value-flow analysis. The same synapse-ast
	// sidecar extracts bounded facts, but unlike Go taint this pass never compiles or imports target code.
	// Positive paths become gated CapSAST proposals; incomplete coverage never produces a clean verdict.
	PythonTaintEnabled bool
	// TaintRulesFile is an optional operator-provided YAML file of CUSTOM Python and JavaScript taint rules
	// (Semgrep-style user sources and sinks, under `python.*` and `js.*`) merged additively into the built-in
	// catalogs at startup. Empty (the default) uses only the built-in catalogs. Custom rules can only ADD
	// detection, never suppress a built-in flow.
	TaintRulesFile string
	// JsTaintEnabled turns on source-only JavaScript/TypeScript semantic value-flow analysis. Like Python
	// taint it uses the synapse-ast sidecar to extract bounded facts and never compiles or executes target
	// code. OFF by default while the catalog breadth grows; positive paths become gated CapSAST proposals and
	// incomplete coverage never produces a clean verdict.
	JsTaintEnabled bool
	// JavaTaintEnabled turns on source-only Java semantic value-flow analysis (Spring/Servlet/JDBC). Like the
	// JS/Python engines it uses the synapse-ast sidecar to extract bounded facts and never compiles or
	// executes target code. OFF by default while the catalog breadth grows; positive paths become gated
	// CapSAST proposals and incomplete coverage never produces a clean verdict.
	JavaTaintEnabled bool
	// TriScoreReassessEnabled turns on the tri-score risk reassessment surface (#594 C3/D/X5): an operator
	// route that re-scores an incident's RiskAssessment from its factors (Threat now; Exposure/Behavior/
	// Coverage as their producers are wired) via the deterministic Scorer. Off by default while the
	// Exposure/Behavior/Coverage producers are still being integrated.
	TriScoreReassessEnabled bool
	// FleetCorrelationEnabled turns on the correlation orchestration (#594 C2/C3): an operator route that
	// folds an engagement's sealed detections into incidents and (when tri-score is enabled) auto-scores
	// each. Off by default.
	FleetCorrelationEnabled bool
	// FleetCorrelationWindow is the session gap for correlation: detections on one (asset, host) more than
	// this apart start a new incident.
	FleetCorrelationWindow time.Duration
	// FleetCorrelationAllowedLateness controls how far the event-time watermark trails the newest detection.
	FleetCorrelationAllowedLateness time.Duration
	// FleetCorrelationMaxPerIncident caps how many candidate signals one incident reflects individually:
	// the initial signal, detection signals and distinct detection-timeline event pairs share one count.
	// Beyond it, assignments are recorded as suppressed and summarized per affected incident and page.
	FleetCorrelationMaxPerIncident              int
	FleetCorrelationPageSize                    int
	FleetCorrelationMaxActiveSessions           int
	FleetCorrelationMaxTimelineRefsPerDetection int
	FleetCorrelationMaxTimelineRefsPerPage      int
	// RemovedAlertWebhookSet reports whether SYNAPSE_ALERT_WEBHOOK_URL is still set. The legacy
	// deployment-wide incident webhook was removed in 0.6.0 (#1792); ValidateRemovedSettings refuses
	// startup while it is set. Only the presence is kept: the URL can embed a credential.
	RemovedAlertWebhookSet bool

	// JSReachabilityEnabled turns on deterministic Tier-1 JavaScript/TypeScript import-reachability: a
	// declared npm dependency that first-party source never imports becomes not_reachable, which the
	// export path turns into an OpenVEX not_affected justification. Source-only (nothing is executed or
	// installed), best-effort and opt-in, and it answers only for DIRECT dependencies because a
	// first-party import graph cannot prove a transitive package unused. Also requires the judgment
	// lifecycle (SYNAPSE_JUDGMENTS_ENABLED).
	JSReachabilityEnabled bool

	// JSSymbolReachabilityEnabled turns on the TIER-2 JavaScript/TypeScript pass: not "is this package
	// imported" but "is the affected EXPORT reached". It is a strictly stronger and strictly more
	// dangerous claim — a wrong negative suppresses a real vulnerability — so it is separately gated and
	// refuses to answer whenever a binding escapes observation.
	JSSymbolReachabilityEnabled bool

	// JSInterprocSuppressionEnabled turns on the SUPPRESSING direction of the interprocedural JavaScript
	// Tier-2 call graph (#1139): a proven-unreached affected npm export becomes not_reachable, which the
	// export path turns into an OpenVEX not_affected. The interprocedural recorder is otherwise raise-only
	// (it only ever adds a reachable verdict, #1058). Suppression is sound-gated: the analyzer emits a
	// negative only on a COMPLETE resolver graph (any dynamic construct or escaping callable taints every
	// negative), and the coordinator refuses a Tier-2 not_reachable with no entry points. Off by default,
	// so the shipped behavior stays raise-only; a wrong negative would hide a real vulnerability.
	JSInterprocSuppressionEnabled bool

	// RustReachabilityEnabled, PHPReachabilityEnabled and RubyReachabilityEnabled turn on deterministic
	// Tier-1 import-reachability for those ecosystems: a declared dependency that first-party source
	// never references becomes not_reachable, which the export path turns into an OpenVEX not_affected
	// justification. All are source-only (nothing is executed, installed or resolved over the network),
	// best-effort and opt-in, and each refuses a verdict whenever a dynamic construct could hide a
	// reference. All require the judgment lifecycle (SYNAPSE_JUDGMENTS_ENABLED).
	RustReachabilityEnabled   bool
	PHPReachabilityEnabled    bool
	RubyReachabilityEnabled   bool
	DotNetReachabilityEnabled bool
	// CppReachabilityEnabled turns on the source-only, RAISE-ONLY C/C++ (conan) affected-symbol reachability:
	// first-party source that references a curated vulnerable function raises the finding's urgency. It never
	// mints not_reachable (macros, function pointers, dlopen, LTO/inlining and mangling hide calls), so it can
	// only ever raise, never suppress.
	CppReachabilityEnabled bool
	// GoBinaryReachabilityEnabled turns on RAISE-ONLY Go-binary reachability: a supported Linux/amd64 binary
	// must expose a PCLNTAB-backed direct call path, including linker-recorded inline frames, from main.main to
	// the vulnerable function before raising urgency. Unsupported formats, indirect calls, malformed metadata, or
	// any absence are no coverage, never not_reachable.
	GoBinaryReachabilityEnabled bool
	// TaintCallgraphBin is the pinned synapse-callgraph binary: the sandboxed go/ssa call-graph builder
	// the taint analyzer shells out to. In-repo cmd (built by `make build` into bin/); pin its hash via
	// SYNAPSE_TOOL_HASHES, like any other tool binary.
	TaintCallgraphBin string
	// TaintEnabled turns on deterministic taint-analysis CapSAST proposals: post-scan, build the
	// workspace call graph, assemble the taint FlowGraph over the injection catalog, and PROPOSE gated
	// CapSAST judgments for a distinct verifier to gate. Off by default; opt-in + best-effort. Requires
	// JudgmentsEnabled (it mints judgments) AND the SCA sandbox (it compiles untrusted target source).
	TaintEnabled bool
	// GoModGraphEnabled turns on transitive Go dependency-edge resolution via `go mod graph`:
	// post-SBOM, add pkg:golang edges between existing components (go.mod alone has no edge graph). ON by
	// default, and best-effort (a non-Go target / no module cache adds no edges, never fails the scan). The
	// composition root skips it when no Go toolchain is on PATH, which is the case in the published images
	// and on a stock CI runner, and says so once at startup rather than failing a step in every scan.
	// GoBin is the go executable. Low-risk (go mod graph only reads go.mod files, never compiles the target).
	GoModGraphEnabled bool
	GoBin             string
	// MavenResolveEnabled turns on full Maven dependency-tree resolution via `mvn dependency:list`
	// (best-effort + opt-in): a from-source Maven scan otherwise sees only direct deps with UNKNOWN
	// (parent-BOM-managed) versions and no transitive tree, under-reporting vs a build-artifact scan.
	// Off by default – it runs the Maven toolchain over untrusted project config + reaches the Maven
	// repo, so production MUST run it sandbox-confined. MvnBin is the mvn executable.
	MavenResolveEnabled bool
	MvnBin              string
	// MavenRepoHosts are extra Maven-repository hosts (comma-separated) the sandboxed resolver may reach
	// beyond Maven Central – e.g. a corporate mirror or the Apache plugin repo. Empty = Central only.
	MavenRepoHosts []string
	// MavenLocalRepo pins Maven's local repository to a PERSISTENT dir so the resolved tree is cached
	// across scans instead of re-downloaded. Empty = ephemeral (under the sandbox tmpfs HOME).
	MavenLocalRepo string
	// GradleResolveEnabled turns on full Gradle dependency-tree resolution via `gradle dependencies`
	// (best-effort + opt-in). HIGHER risk than Maven – evaluating build.gradle runs arbitrary build
	// logic – so production MUST run it sandbox-confined and it never invokes the project's./gradlew.
	// GradleBin is the pinned gradle executable; GradleHome is an optional persistent GRADLE_USER_HOME
	// cache. MavenRepoHosts (above) extends the egress allow-list for both resolvers (shared JVM repos).
	GradleResolveEnabled bool
	GradleBin            string
	GradleHome           string
	// NPMResolveEnabled turns on npm dependency resolution via `npm install --package-lock-only` for a
	// package.json with no committed lockfile (best-effort + opt-in). It runs --ignore-scripts (no project
	// code executes) against a throwaway copy, but reaches the registry, so production MUST run it
	// sandbox-confined. NPMBin is the pinned npm executable; NPMRegistryHosts extends the egress allow-list.
	NPMResolveEnabled bool
	NPMBin            string
	NPMRegistryHosts  []string
	// ManifestResolveEnabled turns on lockfile-less manifest resolution for composer.json / Gemfile /
	// pyproject.toml via each ecosystem's own lock tool (no scripts). Reaches the registry, so production
	// MUST run it sandbox-confined. Bins default to composer/bundle/poetry; ManifestRegistryHosts extends
	// the egress allow-list (private mirror).
	ManifestResolveEnabled bool
	ComposerBin            string
	BundleBin              string
	PoetryBin              string
	ManifestRegistryHosts  []string
	// BundlerResolveEnabled turns on the Ruby Bundler resolver (`bundle lock` over a lockfile-less
	// Gemfile). Unlike the composer/poetry/npm resolvers — which run lock-only with no project scripts —
	// `bundle lock` EVALUATES the Gemfile, which IS a Ruby program, so it executes arbitrary project code
	// on the host. It is therefore OPT-IN everywhere (default false), including the CLI, and production
	// MUST run it sandbox-confined.
	BundlerResolveEnabled bool
	// JVMReachabilityEnabled turns on coarse JVM class-reachability tagging: after resolving the
	// dependency tree, tag each component with whether the app's own compiled classes (transitively)
	// reference its classes, so a finding on an unreferenced dependency can be deprioritized. Read-only
	// bytecode parsing (no exec); best-effort + opt-in; never emits "unreferenced" for a not-built target.
	JVMReachabilityEnabled bool
	// JarHashOnlineEnabled turns on SHA-1 coordinate recovery for shaded/metadata-less JARs
	// via an EGRESS call to Maven Central's SHA-1 search API. Recovers CVEs for JARs whose in-file
	// identity was stripped. Off by default (it reaches the network); best-effort + rate-limit disciplined.
	// JarHashBaseURL overrides the search endpoint (tests/mirrors); empty = search.maven.org.
	// JarHashDBPath points at a local trivy-java-db-format SQLite index: OFFLINE SHA-1
	// coordinate recovery, no rate limit, air-gap friendly. When BOTH are set, the offline DB is tried
	// first and the online API is the fallback for its misses. Empty = no offline DB.
	JarHashOnlineEnabled bool
	JarHashBaseURL       string
	JarHashDBPath        string
	// CrossCheckEnabled turns on cross-check disagreement judgments: post-scan, where the run
	// detection sources disagree on a vuln, mint an ungated CapCorrelation judgment for human review. On by
	// default (effective-by-default policy, TestAnalysisDefaultsOn); best-effort — it degrades to a no-op when
	// a second detection source is unavailable — set SYNAPSE_CROSSCHECK_ENABLED=false to opt out. Requires
	// JudgmentsEnabled (it mints judgments).
	CrossCheckEnabled bool
	// SBOMCrossCheckEnabled turns on SBOM-PRODUCER cross-check judgments: a 2nd SBOM producer runs
	// alongside the primary and components only one producer emits are minted as ungated CapCorrelation
	// judgments (subject = component) for human review.
	//
	// OFF by default, unlike the other best-effort analysis capabilities. The owned parsers are the
	// primary producer, so the only second producer is Syft, and defaulting this on made a stock
	// deployment reach for a third-party binary Synapse does not otherwise need. The cross-check keeps
	// its value as an opt-in independence check; it is not a condition of scanning.
	// Requires JudgmentsEnabled (it mints judgments) and a Syft binary on PATH.
	SBOMCrossCheckEnabled bool
	// WriteupDraftsEnabled turns on the propose_writeup_draft agent tool: the agent can DRAFT a
	// finding's write-up prose as a proposal; a human edits/signs off out of band. Off by default; opt-in.
	// Requires AgentEnabled (the tool is advertised only on the agent catalog).
	WriteupDraftsEnabled bool
	// The verifier may use an independent endpoint, credential, provider, and model. Endpoint/key
	// default to the proposer transport for backwards compatibility; the key is never logged.
	VerifierBaseURL  string
	VerifierAPIKey   string
	VerifierProvider string
	VerifierModel    string

	// MeasureCursorSecret is the HMAC-SHA256 key used to sign pagination cursors for
	// the Measures API. Must be at least 32 bytes (hex or raw). Never logged.
	// Required in production; in development an ephemeral key is generated.
	MeasureCursorSecret string

	// MCP server: exposes the agent tool catalog to external MCP clients,
	// bearer-locked (role "mcp") and pinned to one engagement. Token is never logged.
	MCPToken        string
	MCPAddr         string
	MCPEngagementID string

	// malformedSettings lists typed variables Load found set to a value it could not parse, in read
	// order; ValidateSettingSyntax reports them.
	malformedSettings []malformedSetting
}

// Load reads configuration from environment variables with sane defaults.
func Load() Config {
	// Every typed read below goes through env, which records a set value that does not parse so
	// ValidateSettingSyntax can refuse to start on it. These names shadow the package helpers on purpose.
	env := &envReader{}
	getbool, getduration, getint, getint64 := env.boolean, env.duration, env.integer, env.integer64
	maxReauth := getint("SYNAPSE_DAST_MAX_REAUTH", 2)
	ratePerSec := getint("SYNAPSE_DAST_RATE_PER_SEC", 5)
	concurrency := getint("SYNAPSE_DAST_CONCURRENCY", 4)
	maxDepth := getint("SYNAPSE_DAST_MAX_DEPTH", 8)
	maxPages := getint("SYNAPSE_DAST_MAX_PAGES", 2000)
	maxRequests := getint("SYNAPSE_DAST_MAX_REQUESTS", 20000)
	maxWallClock := getduration("SYNAPSE_DAST_MAX_WALL_CLOCK", 30*time.Minute)
	if maxReauth < 0 || maxReauth > 2 || ratePerSec < 1 || ratePerSec > 5 || concurrency < 1 || concurrency > 4 || maxDepth < 1 || maxDepth > 8 || maxPages < 1 || maxPages > 2000 || maxRequests < 1 || maxRequests > 20000 || maxWallClock < time.Second || maxWallClock > 30*time.Minute {
		maxReauth, ratePerSec, concurrency, maxDepth, maxPages, maxRequests, maxWallClock = 2, 5, 4, 8, 2000, 20000, 30*time.Minute
	}
	scanTimeout := getduration("SYNAPSE_SCAN_TIMEOUT", 10*time.Minute)
	completionTimeout := scanTimeout
	if completionTimeout <= 0 {
		completionTimeout = time.Minute
	}
	completionTimeout = getduration("SYNAPSE_PROJECT_ANALYSIS_COMPLETION_TIMEOUT", completionTimeout)
	if completionTimeout <= 0 {
		completionTimeout = time.Minute
	}
	// A stock agent cites up to 64 references for one detection. A lower limit per page also lowers this default,
	// so a deployment that sets only that limit still starts.
	timelineRefsPerPage := getint("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE", 500)
	timelineRefsPerDetection := 64
	if timelineRefsPerPage > 0 {
		timelineRefsPerDetection = min(timelineRefsPerDetection, timelineRefsPerPage)
	}
	timelineRefsPerDetection = getint("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION", timelineRefsPerDetection)
	cfg := Config{
		HTTPAddr:                         getenv("SYNAPSE_HTTP_ADDR", ":8080"),
		MetricsEnabled:                   getbool("SYNAPSE_METRICS_ENABLED", false),
		MetricsAddr:                      getenv("SYNAPSE_METRICS_ADDR", "127.0.0.1:9090"),
		SIEMEnabled:                      getbool("SYNAPSE_SIEM_ENABLED", true),
		SIEMPublicBaseURL:                getenv("SYNAPSE_SIEM_PUBLIC_BASE_URL", ""),
		AccessLogEnabled:                 getbool("SYNAPSE_ACCESS_LOG_ENABLED", true),
		Environment:                      normalizeEnv(getenv("SYNAPSE_ENV", "development")),
		LogLevel:                         getenv("SYNAPSE_LOG_LEVEL", "info"),
		SingleTenant:                     getbool("SYNAPSE_SINGLE_TENANT", true),
		APIToken:                         getenv("SYNAPSE_API_TOKEN", ""),
		OIDCEnabled:                      getbool("SYNAPSE_OIDC_ENABLED", false),
		OIDCIssuer:                       getenv("SYNAPSE_OIDC_ISSUER", ""),
		OIDCClientID:                     getenv("SYNAPSE_OIDC_CLIENT_ID", ""),
		OIDCClientSecret:                 getenv("SYNAPSE_OIDC_CLIENT_SECRET", ""),
		OIDCRedirectURL:                  getenv("SYNAPSE_OIDC_REDIRECT_URL", ""),
		OIDCFrontendURL:                  getenv("SYNAPSE_OIDC_FRONTEND_URL", ""),
		PublicBaseURL:                    getenv("SYNAPSE_PUBLIC_BASE_URL", getenv("SYNAPSE_OIDC_FRONTEND_URL", "")),
		OIDCTenantID:                     getenv("SYNAPSE_OIDC_TENANT_ID", ""),
		OIDCGroupRoleMapping:             splitList(getenv("SYNAPSE_OIDC_GROUP_ROLE_MAPPING", "")),
		OIDCTransactionTTL:               getduration("SYNAPSE_OIDC_TRANSACTION_TTL", 10*time.Minute),
		OIDCSessionTTL:                   getduration("SYNAPSE_OIDC_SESSION_TTL", 8*time.Hour),
		AUPVersion:                       getenv("SYNAPSE_AUP_VERSION", "1.0"),
		AUPFile:                          getenv("SYNAPSE_AUP_FILE", "data/aup-accepted.json"),
		AuditFile:                        getenv("SYNAPSE_AUDIT_FILE", "data/audit.jsonl"),
		DBDSN:                            getenv("SYNAPSE_DB_DSN", ""),
		DBMigrationDSN:                   getenv("SYNAPSE_DB_MIGRATION_DSN", ""),
		DBHaltWriterDSN:                  getenv("SYNAPSE_DB_HALT_WRITER_DSN", ""),
		DBAutoMigrate:                    getbool("SYNAPSE_DB_AUTO_MIGRATE", true),
		AlpineSecdbURL:                   getenv("SYNAPSE_ALPINE_SECDB_URL", ""),
		SyftBin:                          getenv("SYNAPSE_SYFT_BIN", "syft"),
		SBOMProducer:                     getenv("SYNAPSE_SBOM_PRODUCER", "ownsbom"),
		GrypeBin:                         getenv("SYNAPSE_GRYPE_BIN", "grype"),
		GrypeDBDir:                       getenv("SYNAPSE_GRYPE_DB_DIR", ""),
		DetectionSources:                 getenv("SYNAPSE_DETECTION_SOURCES", ""),
		StrictSources:                    getbool("SYNAPSE_STRICT_SOURCES", false),
		OSVBaseURL:                       getenv("SYNAPSE_OSV_URL", ""),
		OSVBulkURL:                       getenv("SYNAPSE_OSV_BULK_URL", ""),
		DepsDevURL:                       getenv("SYNAPSE_DEPSDEV_URL", ""),
		KEVURL:                           getenv("SYNAPSE_KEV_URL", ""),
		EPSSURL:                          getenv("SYNAPSE_EPSS_URL", ""),
		NVDAPIURL:                        getenv("SYNAPSE_NVD_API_URL", ""),
		NVDAPIKey:                        getenv("SYNAPSE_NVD_API_KEY", ""),
		NVDBudget:                        getduration("SYNAPSE_NVD_BUDGET", 20*time.Second),
		ScanTimeout:                      scanTimeout,
		ProjectAnalysisCompletionTimeout: completionTimeout,
		// Promote EVERY detected vulnerability by default (info = lowest rank), matching
		// Grype/Trivy/OSV-Scanner – a higher floor silently hides detected vulns and reads as
		// "missing vulns". Prioritization is done by risk priority (KEV→EPSS×CVSS), not by
		// dropping findings; raise this floor explicitly to trim a report's actionable set.
		FindingMinSeverity:             getenv("SYNAPSE_FINDING_MIN_SEVERITY", "info"),
		IgnoreUnfixed:                  getbool("SYNAPSE_IGNORE_UNFIXED", false),
		Offline:                        getbool("SYNAPSE_OFFLINE", false),
		MaxWorkspaceBytes:              getint64("SYNAPSE_MAX_WORKSPACE_BYTES", 2<<30),
		LocalScanRoots:                 splitList(getenv("SYNAPSE_LOCAL_SCAN_ROOTS", "")),
		AllowPrivateAcquisitionOrigins: getbool("SYNAPSE_ALLOW_PRIVATE_ACQUISITION_ORIGINS", false),
		ProjectUploadDir:               getenv("SYNAPSE_PROJECT_UPLOAD_DIR", "data/project-uploads"),
		EngagementSourceDir:            engagementSourceDir(),
		ProjectSourceArtifactDir:       projectSourceArtifactDir(),
		ProjectSourceStore:             normalizeEnv(getenv("SYNAPSE_PROJECT_SOURCE_STORE", ProjectSourceStoreLocal)),
		ProjectSourceRetention:         getduration("SYNAPSE_PROJECT_SOURCE_RETENTION", 90*24*time.Hour),
		ProjectAnalysisShortLivedKeep:  getint("SYNAPSE_PROJECT_ANALYSIS_SHORTLIVED_KEEP", 20),
		ProjectSourceMaxFileBytes:      getint64("SYNAPSE_PROJECT_SOURCE_MAX_FILE_BYTES", 2<<20),
		ProjectSourceMaxFiles:          getint("SYNAPSE_PROJECT_SOURCE_MAX_FILES", 10_000),
		ProjectSourceMaxBytes:          getint64("SYNAPSE_PROJECT_SOURCE_MAX_BYTES", 500<<20),
		SASTSourceBudgetBytes:          getint64("SYNAPSE_SAST_SOURCE_BUDGET_BYTES", 0),
		SASTMaxFindings:                getint("SYNAPSE_SAST_MAX_FINDINGS", ports.DefaultSASTMaxFindings),
		SASTMaxFindingsPerFile:         getint("SYNAPSE_SAST_MAX_FINDINGS_PER_FILE", ports.DefaultSASTMaxFindingsPerFile),
		ProjectGitComparisonDepth:      getint("SYNAPSE_PROJECT_GIT_COMPARISON_DEPTH", 256),
		BlobEndpoint:                   getenv("SYNAPSE_BLOB_ENDPOINT", ""),
		BlobAccessKey:                  getenv("SYNAPSE_BLOB_ACCESS_KEY", ""),
		BlobSecretKey:                  getenv("SYNAPSE_BLOB_SECRET_KEY", ""),
		BlobBucket:                     getenv("SYNAPSE_BLOB_BUCKET", "synapse-evidence"),
		BlobUseSSL:                     getbool("SYNAPSE_BLOB_USE_SSL", false),
		ReconTimeout:                   getduration("SYNAPSE_RECON_TIMEOUT", 3*time.Minute),
		ReconMaxOutput:                 getint("SYNAPSE_RECON_MAX_OUTPUT", 8<<20),
		ReconConcurrency:               getint("SYNAPSE_RECON_CONCURRENCY", 3),
		ReconQueueSize:                 getint("SYNAPSE_RECON_QUEUE", 64),

		ReconAllowCapabilitySensitive: getbool("SYNAPSE_RECON_ALLOW_CAPABILITY_SENSITIVE", false),

		NotificationProvidersDisabled: parseLowerSet(getenv("SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED", "")),

		EvidenceSigningSeed:          getenv("SYNAPSE_EVIDENCE_SIGNING_SEED", ""),
		TSAURL:                       getenv("SYNAPSE_TSA_URL", ""),
		SandboxEnabled:               getbool("SYNAPSE_SANDBOX_ENABLED", false),
		SandboxMemMax:                int64(getint("SYNAPSE_SANDBOX_MEM_MAX", 512<<20)),
		SandboxPidsMax:               getint("SYNAPSE_SANDBOX_PIDS_MAX", 256),
		DASTHelperBin:                getenv("SYNAPSE_DAST_HELPER_BIN", "synapse-dast-helper"),
		DASTActiveEnabled:            getbool("SYNAPSE_DAST_ACTIVE_ENABLED", false),
		DASTMaxReauth:                maxReauth,
		DASTRatePerSec:               ratePerSec,
		DASTConcurrency:              concurrency,
		DASTMaxDepth:                 maxDepth,
		DASTMaxPages:                 maxPages,
		DASTMaxRequests:              maxRequests,
		DASTMaxWallClock:             maxWallClock,
		VaultMasterKey:               getenv("SYNAPSE_VAULT_MASTER_KEY", ""),
		NotificationEnabled:          getbool("SYNAPSE_NOTIFICATIONS_ENABLED", false),
		InboundWebhooksEnabled:       getbool("SYNAPSE_INBOUND_WEBHOOKS_ENABLED", false),
		OwnershipMode:                getenv("SYNAPSE_OWNERSHIP_MODE", "off"),
		NotificationSMTPHost:         getenv("SYNAPSE_NOTIFICATION_SMTP_HOST", ""),
		NotificationSMTPPort:         getint("SYNAPSE_NOTIFICATION_SMTP_PORT", 587),
		NotificationSMTPFrom:         getenv("SYNAPSE_NOTIFICATION_SMTP_FROM", ""),
		NotificationSMTPUsername:     getenv("SYNAPSE_NOTIFICATION_SMTP_USERNAME", ""),
		NotificationSMTPPassword:     getenv("SYNAPSE_NOTIFICATION_SMTP_PASSWORD", ""),
		NotificationSMTPRequireTLS:   getbool("SYNAPSE_NOTIFICATION_SMTP_REQUIRE_TLS", true),
		NotificationSMTPAllowedHosts: parseLowerSet(getenv("SYNAPSE_NOTIFICATION_SMTP_ALLOWED_HOSTS", "")),
		NotificationChatAllowedHosts: parseLowerSet(getenv("SYNAPSE_NOTIFICATION_CHAT_ALLOWED_HOSTS", "")),
		TeamsBotAppID:                strings.TrimSpace(getenv("SYNAPSE_TEAMS_BOT_APP_ID", "")),
		TeamsBotAppPassword:          getenv("SYNAPSE_TEAMS_BOT_APP_PASSWORD", ""),
		TeamsBotTenantID:             strings.TrimSpace(getenv("SYNAPSE_TEAMS_BOT_TENANT_ID", "")),
		NotificationUnsubscribeURL:   getenv("SYNAPSE_NOTIFICATION_UNSUBSCRIBE_URL", ""),
		ReconViaWorker:               getbool("SYNAPSE_RECON_VIA_WORKER", false),
		EgressBrokerSocket:           getenv("SYNAPSE_EGRESS_BROKER_SOCKET", "/run/synapse-egress-broker/egress-broker.sock"),
		EgressGrantAuthorityAddr:     getenv("SYNAPSE_EGRESS_GRANT_AUTHORITY_ADDR", ""),
		EgressGrantAuthorityURL:      getenv("SYNAPSE_EGRESS_GRANT_AUTHORITY_URL", ""),
		EgressGrantAuthorityToken:    getenv("SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN", ""),
		EgressGrantIssuerToken:       getenv("SYNAPSE_EGRESS_GRANT_ISSUER_TOKEN", ""),
		EgressGrantSigningSeed:       getenv("SYNAPSE_EGRESS_GRANT_SIGNING_SEED", ""),
		ToolExecutionMode:            getenv("SYNAPSE_TOOL_EXECUTION_MODE", ""),
		ToolHashes:                   parsePins(getenv("SYNAPSE_TOOL_HASHES", "")),
		AgentEnabled:                 getbool("SYNAPSE_AGENT_ENABLED", false), // needs LLM creds → stays opt-in
		// Analysis capabilities default ON so the tool is fully effective out of the box (the UI and a
		// bare scan get every deterministic, best-effort feature without hunting env flags). Each is
		// safe to default on: file/compute-based, no external service, and a no-op when its input is
		// absent. Set the flag to false to opt out. Capabilities that need external setup or would be
		// unsafe unsandboxed stay OFF by default (sandbox, agent/LLM, taint, maven/gradle resolvers,
		// jarhash egress) – see their fields below.
		JudgmentsEnabled:                  getbool("SYNAPSE_JUDGMENTS_ENABLED", true),
		SASTEnabled:                       getbool("SYNAPSE_SAST_ENABLED", true),
		SecretScanEnabled:                 getbool("SYNAPSE_SECRET_SCAN_ENABLED", true),
		SecretHistoryEnabled:              getbool("SYNAPSE_SECRET_HISTORY_ENABLED", false),
		SecretVerifyEnabled:               getbool("SYNAPSE_SECRET_VERIFY_ENABLED", false),
		SecretVerifyRPS:                   getint("SYNAPSE_SECRET_VERIFY_RPS", 5),
		SecretVerifyVaultAddr:             strings.TrimSpace(getenv("SYNAPSE_SECRET_VERIFY_VAULT_ADDR", "")),
		MisconfigEnabled:                  getbool("SYNAPSE_MISCONFIG_ENABLED", true),
		SuppressionEnabled:                getbool("SYNAPSE_SUPPRESSION_ENABLED", true),
		VEXEnabled:                        getbool("SYNAPSE_VEX_ENABLED", true),
		ComplianceEnabled:                 getbool("SYNAPSE_COMPLIANCE_ENABLED", true),
		DetectionPriority:                 os.Getenv("SYNAPSE_DETECTION_PRIORITY"),
		DBMaxAgeDays:                      getint("SYNAPSE_DB_MAX_AGE_DAYS", 30),
		ScanCacheEnabled:                  getbool("SYNAPSE_SCAN_CACHE_ENABLED", true),
		ScanCacheDir:                      os.Getenv("SYNAPSE_SCAN_CACHE_DIR"),
		ImageRootFSEnabled:                getbool("SYNAPSE_IMAGE_ROOTFS_ENABLED", true),
		OwnedAdvisoryEnabled:              getbool("SYNAPSE_OWNED_ADVISORY", true),
		SymbolOverlayDir:                  getenv("SYNAPSE_SYMBOL_OVERLAY_DIR", ""),
		ReachabilityEnabled:               getbool("SYNAPSE_REACHABILITY_ENABLED", true),
		PyReachabilityEnabled:             getbool("SYNAPSE_PYREACH_ENABLED", true),
		PySemanticReachabilityEnabled:     getbool("SYNAPSE_PYREACH_TIER2_ENABLED", false),
		ASTBin:                            os.Getenv("SYNAPSE_AST_BIN"),
		PythonTaintEnabled:                getbool("SYNAPSE_PYTAINT_ENABLED", true),
		TaintRulesFile:                    strings.TrimSpace(getenv("SYNAPSE_TAINT_RULES_FILE", "")),
		JsTaintEnabled:                    getbool("SYNAPSE_JSTAINT_ENABLED", false),
		JavaTaintEnabled:                  getbool("SYNAPSE_JAVATAINT_ENABLED", false),
		TriScoreReassessEnabled:           getbool("SYNAPSE_TRISCORE_REASSESS_ENABLED", false),
		FleetCorrelationEnabled:           getbool("SYNAPSE_FLEET_CORRELATION_ENABLED", false),
		FleetCorrelationWindow:            getduration("SYNAPSE_FLEET_CORRELATION_WINDOW", 30*time.Minute),
		FleetCorrelationMaxPerIncident:    getint("SYNAPSE_FLEET_CORRELATION_MAX_PER_INCIDENT", 100),
		FleetCorrelationPageSize:          getint("SYNAPSE_FLEET_CORRELATION_PAGE_SIZE", 100),
		FleetCorrelationMaxActiveSessions: getint("SYNAPSE_FLEET_CORRELATION_MAX_ACTIVE_SESSIONS", 500),
		FleetCorrelationMaxTimelineRefsPerDetection: timelineRefsPerDetection,
		FleetCorrelationMaxTimelineRefsPerPage:      timelineRefsPerPage,
		JSReachabilityEnabled:                       getbool("SYNAPSE_JSREACH_ENABLED", true),
		JSSymbolReachabilityEnabled:                 getbool("SYNAPSE_JSREACH_TIER2_ENABLED", false),
		JSInterprocSuppressionEnabled:               getbool("SYNAPSE_JSREACH_INTERPROC_TIER2_ENABLED", false),
		RustReachabilityEnabled:                     getbool("SYNAPSE_REACH_RUST", true),
		PHPReachabilityEnabled:                      getbool("SYNAPSE_REACH_PHP", true),
		RubyReachabilityEnabled:                     getbool("SYNAPSE_REACH_RUBY", true),
		DotNetReachabilityEnabled:                   getbool("SYNAPSE_REACH_DOTNET", true),
		CppReachabilityEnabled:                      getbool("SYNAPSE_REACH_CPP", true),
		GoBinaryReachabilityEnabled:                 getbool("SYNAPSE_REACH_GOBIN", true),
		CrossCheckEnabled:                           getbool("SYNAPSE_CROSSCHECK_ENABLED", true),
		SBOMCrossCheckEnabled:                       getbool("SYNAPSE_SBOM_CROSSCHECK_ENABLED", false),
		WriteupDraftsEnabled:                        getbool("SYNAPSE_WRITEUP_DRAFTS_ENABLED", false), // needs agent → opt-in
		FleetAssetsEnabled:                          getbool("SYNAPSE_FLEET_ASSETS_ENABLED", false),
		CSPMEnabled:                                 getbool("SYNAPSE_CSPM_ENABLED", false),
		CSPMProviders:                               splitList(getenv("SYNAPSE_CSPM_PROVIDERS", "")),
		CSPMRate:                                    boundedNonNegative(getint("SYNAPSE_CSPM_RATE", 0), 100),
		CSPMEgressHosts:                             splitList(getenv("SYNAPSE_CSPM_EGRESS_HOSTS", "")),
		CSPMHelperBin:                               getenv("SYNAPSE_CSPM_HELPER_BIN", "synapse-cspm"),
		AttackPathMaxLen:                            getint("SYNAPSE_ATTACKPATH_MAX_LEN", 12),
		AttackPathMaxPaths:                          getint("SYNAPSE_ATTACKPATH_MAX_PATHS", 100),
		AttackPathWallClock:                         getduration("SYNAPSE_ATTACKPATH_WALLCLOCK", 2*time.Second),
		FleetEnabled:                                getbool("SYNAPSE_FLEET_ENABLED", false),
		FleetClusterIngestEnabled:                   getbool("SYNAPSE_FLEET_CLUSTER_INGEST_ENABLED", false),
		FleetHostIngestEnabled:                      getbool("SYNAPSE_FLEET_HOST_INGEST_ENABLED", false),
		FleetTelemetryIngestEnabled:                 getbool("SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED", false),
		FleetDetectionIngestEnabled:                 getbool("SYNAPSE_FLEET_DETECTION_INGEST_ENABLED", false),
		FleetKeyRegistrationEnabled:                 getbool("SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED", false),
		FleetMinAgentVersion:                        strings.TrimSpace(os.Getenv("SYNAPSE_FLEET_MIN_AGENT_VERSION")),
		FleetAgentStaleAfter:                        getduration("SYNAPSE_FLEET_STALE_AFTER", 10*time.Minute),
		FleetCoverageFreshnessTarget:                getduration("SYNAPSE_FLEET_COVERAGE_FRESHNESS_TARGET", 24*time.Hour),
		FleetSignerKey:                              getenv("SYNAPSE_FLEET_SIGNER_KEY", ""),
		FleetCACertPEM:                              getenv("SYNAPSE_FLEET_CA_CERT", ""),
		FleetCAKeyPEM:                               getenv("SYNAPSE_FLEET_CA_KEY", ""),
		FleetCertTTL:                                getduration("SYNAPSE_FLEET_CERT_TTL", 720*time.Hour),
		FleetClientCertHeader:                       getenv("SYNAPSE_FLEET_CLIENT_CERT_HEADER", ""),
		LeaderElectionEnabled:                       getbool("SYNAPSE_LEADER_ENABLED", false),
		LeaderResource:                              getenv("SYNAPSE_LEADER_RESOURCE", "scheduler"),
		LeaderTerm:                                  getduration("SYNAPSE_LEADER_TERM", 15*time.Second),
		LeaderRenew:                                 getduration("SYNAPSE_LEADER_RENEW", 3*time.Second),
		LeaderStopBound:                             getduration("SYNAPSE_LEADER_STOP_BOUND", 5*time.Second),
		WorkerConcurrency:                           getint("SYNAPSE_WORKER_CONCURRENCY", defaultWorkerConcurrency),
		WorkerDrainTimeout:                          getduration("SYNAPSE_WORKER_DRAIN_TIMEOUT", DefaultWorkerDrainTimeout),
		WorkerCleanupTimeout:                        getduration("SYNAPSE_WORKER_CLEANUP_TIMEOUT", DefaultWorkerCleanupTimeout),
		WorkerProfile:                               WorkerProfile(normalizeEnv(getenv("SYNAPSE_WORKER_PROFILE", string(WorkerProfileAll)))),
		WorkerLaunchGate:                            normalizeEnv(getenv("SYNAPSE_WORKER_LAUNCH_GATE", "")),
		WorkerLaunchUnits:                           splitList(getenv("SYNAPSE_WORKER_LAUNCH_UNITS", "")),
		WorkerLaunchRequiredTools:                   splitList(getenv("SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS", "")),
		SandboxCheckBin:                             getenv("SYNAPSE_SANDBOX_CHECK_BIN", DefaultSandboxCheckBin),
		WorkerLaunchReadyFile:                       getenv("SYNAPSE_WORKER_LAUNCH_READY_FILE", ""),
		WorkerDBWaitTimeout:                         getduration("SYNAPSE_WORKER_DB_WAIT_TIMEOUT", DefaultWorkerDBWaitTimeout),
		SingletonOwner:                              SingletonOwner(normalizeEnv(getenv("SYNAPSE_SINGLETON_OWNER", string(SingletonOwnerLegacy)))),
		VulnerabilitySchedulerEnabled:               getbool("SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED", false),
		VulnerabilitySchedulerPollInterval:          getduration("SYNAPSE_VULNERABILITY_SCHEDULER_POLL", time.Minute),
		VulnerabilitySchedulerStaleAfter:            getduration("SYNAPSE_VULNERABILITY_SCHEDULER_STALE_AFTER", 30*time.Minute),
		VulnerabilitySchedulerJitter:                getint("SYNAPSE_VULNERABILITY_SCHEDULER_JITTER_PERCENT", 10),
		VulnerabilitySchedulerDispatch:              getint("SYNAPSE_VULNERABILITY_SCHEDULER_DISPATCH_LIMIT", 10),
		VulnerabilitySchedulerQueueDepth:            getint("SYNAPSE_VULNERABILITY_SCHEDULER_MAX_QUEUE_DEPTH", 100),
		VulnerabilitySchedulerRecovery:              getint("SYNAPSE_VULNERABILITY_SCHEDULER_RECOVERY_LIMIT", 10),
		IntegrationSchedulerEnabled:                 getbool("SYNAPSE_INTEGRATION_SCHEDULER_ENABLED", false),
		TicketingEnabled:                            getbool("SYNAPSE_TICKETING_ENABLED", true),
		IntegrationSchedulerInterval:                getduration("SYNAPSE_INTEGRATION_SCHEDULER_POLL", time.Minute),
		AccuracyEvalInterval:                        getduration("SYNAPSE_ACCURACY_EVAL_INTERVAL", 0),
		IntegrationSchedulerDispatch:                getint("SYNAPSE_INTEGRATION_SCHEDULER_DISPATCH_LIMIT", 10),
		IntegrationSchedulerQueueDepth:              getint("SYNAPSE_INTEGRATION_SCHEDULER_MAX_QUEUE_DEPTH", 100),
		IntegrationAllowPrivateNetwork:              getbool("SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK", false),
		IntegrationHostAllowlist:                    splitList(os.Getenv("SYNAPSE_INTEGRATION_HOST_ALLOWLIST")),
		IntegrationPrivateCIDRs:                     splitList(os.Getenv("SYNAPSE_INTEGRATION_PRIVATE_CIDRS")),
		VulnerabilityProviderSyncEnabled:            getbool("SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED", false),
		VulnerabilityInlineWorkerEnabled:            getbool("SYNAPSE_VULNERABILITY_INLINE_WORKER_ENABLED", false),
		VulnerabilitySyncSchedulerInterval:          getduration("SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_INTERVAL", 0),
		VulnerabilitySyncStaleAfter:                 getduration("SYNAPSE_VULNERABILITY_SYNC_STALE_AFTER", 2*time.Hour),
		VulnerabilitySyncSchedulerDispatch:          getint("SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_DISPATCH_LIMIT", 16),
		VulnerabilityOccurrenceWritesEnabled:        getbool("SYNAPSE_VULNERABILITY_OCCURRENCE_WRITES_ENABLED", false),
		VulnerabilityFindingProjectionEnabled:       getbool("SYNAPSE_VULNERABILITY_FINDING_PROJECTION_ENABLED", false),
		VulnerabilityActionsEnabled:                 getbool("SYNAPSE_VULNERABILITY_ACTIONS_ENABLED", false),
		VulnerabilityNotificationsEnabled:           getbool("SYNAPSE_VULNERABILITY_NOTIFICATIONS_ENABLED", false),
		VulnerabilityDryRunEnabled:                  getbool("SYNAPSE_VULNERABILITY_DRY_RUN_ENABLED", true),
		VulnerabilityTenantAllowlist:                splitList(getenv("SYNAPSE_VULNERABILITY_TENANT_ALLOWLIST", "")),
		VulnerabilityMaintenanceInterval:            getduration("SYNAPSE_VULNERABILITY_MAINTENANCE_INTERVAL", 0),
		VulnerabilityMaintenanceDeleteEnabled:       getbool("SYNAPSE_VULNERABILITY_MAINTENANCE_DELETE_ENABLED", false),
		VulnerabilityRawPayloadRetention:            getduration("SYNAPSE_VULNERABILITY_RAW_PAYLOAD_RETENTION", 30*24*time.Hour),
		VulnerabilitySyncRunRetention:               getduration("SYNAPSE_VULNERABILITY_SYNC_RUN_RETENTION", 180*24*time.Hour),
		VulnerabilityResolvedOccurrenceRetention:    getduration("SYNAPSE_VULNERABILITY_RESOLVED_OCCURRENCE_RETENTION", 90*24*time.Hour),
		VulnerabilityUnreferencedAdvisoryRetention:  getduration("SYNAPSE_VULNERABILITY_UNREFERENCED_ADVISORY_RETENTION", 30*24*time.Hour),
		VulnerabilityMaintenanceBatchSize:           getint("SYNAPSE_VULNERABILITY_MAINTENANCE_BATCH_SIZE", 1000),
		TelemetryBatchRetention:                     getduration("SYNAPSE_TELEMETRY_BATCH_RETENTION", DefaultTelemetryBatchRetention),
		SLAEnabled:                                  getbool("SYNAPSE_SLA_ENABLED", false),
		GovulncheckBin:                              getenv("SYNAPSE_GOVULNCHECK_BIN", "govulncheck"),
		ReachabilityBuilder:                         normalizeEnv(getenv("SYNAPSE_REACHABILITY_BUILDER", "owned")),
		GoModGraphEnabled:                           getbool("SYNAPSE_GOMODGRAPH_ENABLED", true),
		GoBin:                                       getenv("SYNAPSE_GO_BIN", "go"),
		MavenResolveEnabled:                         getbool("SYNAPSE_MAVEN_RESOLVE_ENABLED", false),
		MvnBin:                                      getenv("SYNAPSE_MVN_BIN", "mvn"),
		MavenRepoHosts:                              splitList(getenv("SYNAPSE_MAVEN_REPO_HOSTS", "")),
		MavenLocalRepo:                              getenv("SYNAPSE_MAVEN_LOCAL_REPO", ""),
		GradleResolveEnabled:                        getbool("SYNAPSE_GRADLE_RESOLVE_ENABLED", false),
		GradleBin:                                   getenv("SYNAPSE_GRADLE_BIN", "gradle"),
		GradleHome:                                  getenv("SYNAPSE_GRADLE_HOME", ""),
		NPMResolveEnabled:                           getbool("SYNAPSE_NPM_RESOLVE_ENABLED", false),
		NPMBin:                                      getenv("SYNAPSE_NPM_BIN", "npm"),
		NPMRegistryHosts:                            splitList(getenv("SYNAPSE_NPM_REGISTRY_HOSTS", "")),
		ManifestResolveEnabled:                      getbool("SYNAPSE_MANIFEST_RESOLVE_ENABLED", false),
		ComposerBin:                                 getenv("SYNAPSE_COMPOSER_BIN", "composer"),
		BundleBin:                                   getenv("SYNAPSE_BUNDLE_BIN", "bundle"),
		PoetryBin:                                   getenv("SYNAPSE_POETRY_BIN", "poetry"),
		ManifestRegistryHosts:                       splitList(getenv("SYNAPSE_MANIFEST_REGISTRY_HOSTS", "")),
		BundlerResolveEnabled:                       getbool("SYNAPSE_BUNDLER_RESOLVE_ENABLED", false),
		JVMReachabilityEnabled:                      getbool("SYNAPSE_JVM_REACHABILITY_ENABLED", false),
		JarHashOnlineEnabled:                        getbool("SYNAPSE_JARHASH_ONLINE_ENABLED", false),
		JarHashBaseURL:                              getenv("SYNAPSE_JARHASH_BASE_URL", ""),
		JarHashDBPath:                               getenv("SYNAPSE_JARHASH_DB_PATH", ""),
		TaintCallgraphBin:                           getenv("SYNAPSE_TAINT_CALLGRAPH_BIN", "synapse-callgraph"),
		TaintEnabled:                                getbool("SYNAPSE_TAINT_ENABLED", false),
		LLMBaseURL:                                  getenv("SYNAPSE_LLM_BASE_URL", "http://localhost:20128/v1"),
		LLMAPIKey:                                   getenv("SYNAPSE_LLM_API_KEY", ""),
		LLMModel:                                    getenv("SYNAPSE_LLM_MODEL", ""),
		LLMProvider:                                 normalizeProvider(getenv("SYNAPSE_LLM_PROVIDER", "openai-compatible")),
		LLMTimeout:                                  getduration("SYNAPSE_LLM_TIMEOUT", 60*time.Second),
		FPTriageEnabled:                             getbool("SYNAPSE_FP_TRIAGE_ENABLED", false),
		FPTriageModel:                               getenv("SYNAPSE_FP_TRIAGE_MODEL", getenv("SYNAPSE_LLM_MODEL", "")),
		FPTriageProvider:                            normalizeProvider(getenv("SYNAPSE_FP_TRIAGE_PROVIDER", getenv("SYNAPSE_LLM_PROVIDER", "openai-compatible"))),
		FPTriageMode:                                normalizeFPTriageMode(getenv("SYNAPSE_FP_TRIAGE_MODE", "shadow")),
		FPTriageMaxFindings:                         boundedPositive(getint("SYNAPSE_FP_TRIAGE_MAX_FINDINGS", defaultFPTriageMaxFindings), defaultFPTriageMaxFindings, maxFPTriageMaxFindings),
		FPTriageConcurrency:                         boundedPositive(getint("SYNAPSE_FP_TRIAGE_CONCURRENCY", defaultFPTriageConcurrency), defaultFPTriageConcurrency, maxFPTriageConcurrency),
		FPTriageMaxTokens:                           boundedPositive64(getint64("SYNAPSE_FP_TRIAGE_MAX_TOKENS", defaultFPTriageMaxTokens), defaultFPTriageMaxTokens, maxFPTriageMaxTokens),
		FPTriageMaxCostMicroUSD:                     boundedNonNegative64(getint64("SYNAPSE_FP_TRIAGE_MAX_COST_MICRO_USD", 0), 1_000_000_000_000),
		FPTriageProposerInputRate:                   boundedNonNegative64(getint64("SYNAPSE_FP_TRIAGE_PROPOSER_INPUT_MICRO_USD_PER_MILLION", 0), 1_000_000_000_000),
		FPTriageProposerOutputRate:                  boundedNonNegative64(getint64("SYNAPSE_FP_TRIAGE_PROPOSER_OUTPUT_MICRO_USD_PER_MILLION", 0), 1_000_000_000_000),
		FPTriageVerifierInputRate:                   boundedNonNegative64(getint64("SYNAPSE_FP_TRIAGE_VERIFIER_INPUT_MICRO_USD_PER_MILLION", 0), 1_000_000_000_000),
		FPTriageVerifierOutputRate:                  boundedNonNegative64(getint64("SYNAPSE_FP_TRIAGE_VERIFIER_OUTPUT_MICRO_USD_PER_MILLION", 0), 1_000_000_000_000),
		FPTriageCircuitFailures:                     boundedPositive(getint("SYNAPSE_FP_TRIAGE_CIRCUIT_FAILURES", defaultFPTriageCircuitFailures), defaultFPTriageCircuitFailures, maxFPTriageCircuitFailures),
		FPTriageCircuitCooldown:                     boundedPositiveDuration(getduration("SYNAPSE_FP_TRIAGE_CIRCUIT_COOLDOWN", time.Minute), time.Minute, 24*time.Hour),
		FPTriageAlertMinSamples:                     boundedPositive(getint("SYNAPSE_FP_TRIAGE_ALERT_MIN_SAMPLES", 10), 10, 10000),
		FPTriageDisagreeBaseBPS:                     boundedNonNegative(getint("SYNAPSE_FP_TRIAGE_DISAGREEMENT_BASELINE_BPS", 1500), 10000),
		FPTriageExemptBaseBPS:                       boundedNonNegative(getint("SYNAPSE_FP_TRIAGE_EXEMPTION_BASELINE_BPS", 1000), 10000),
		FPTriageParseFailBaseBPS:                    boundedNonNegative(getint("SYNAPSE_FP_TRIAGE_PARSE_FAILURE_BASELINE_BPS", 200), 10000),
		FPTriageAlertDeltaBPS:                       boundedNonNegative(getint("SYNAPSE_FP_TRIAGE_ALERT_DEVIATION_BPS", 1000), 10000),
		FPTriageIndependence:                        normalizeFPTriageIndependence(getenv("SYNAPSE_FP_TRIAGE_INDEPENDENCE", "model_family")),
		RemovedAlertWebhookSet:                      strings.TrimSpace(os.Getenv("SYNAPSE_ALERT_WEBHOOK_URL")) != "",
		VulnerabilitySourceAllowPrivateNetwork:      getbool("SYNAPSE_VULNERABILITY_SOURCE_ALLOW_PRIVATE_NETWORK", false),
		AssessmentCycleAPIEnabled:                   getbool("SYNAPSE_ASSESSMENT_CYCLE_API_ENABLED", false),
		AssessmentCycleDualWriteEnabled:             getbool("SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_ENABLED", false),
		AssessmentCycleDualWriteTenants:             splitList(getenv("SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_TENANTS", "")),
		AssessmentSnapshotEnabled:                   getbool("SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED", false),
		AssessmentSnapshotCompletionEnabled:         getbool("SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_ENABLED", false),
		AssessmentSnapshotCompletionTenants:         splitList(getenv("SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_TENANTS", "")),
		AssessmentShadowEnabled:                     getbool("SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_ENABLED", false),
		AssessmentShadowTenants:                     splitList(getenv("SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_TENANTS", "")),
		IdentityCutoverEnabled:                      getbool("SYNAPSE_IDENTITY_CUTOVER_ENABLED", false),
		IdentityCutoverReadTenants:                  splitList(getenv("SYNAPSE_IDENTITY_CUTOVER_READ_TENANTS", "")),
		IdentityCutoverMutationTenants:              splitList(getenv("SYNAPSE_IDENTITY_CUTOVER_MUTATION_TENANTS", "")),
		IdentityLegacyBearerGraceDuration:           getduration("SYNAPSE_IDENTITY_LEGACY_BEARER_GRACE_DURATION", 0),
		AssessmentLifecycleReadEnabled:              getbool("SYNAPSE_ASSESSMENT_LIFECYCLE_READ_ENABLED", false),
		AssessmentLifecycleReadTenants:              splitList(getenv("SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS", "")),
		AssessmentLifecycleUIDefault:                getbool("SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_ENABLED", false),
		AssessmentLifecycleUITenants:                splitList(getenv("SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_TENANTS", "")),
		AssessmentClosureEnabled:                    getbool("SYNAPSE_ASSESSMENT_CLOSURE_REPORT_ENABLED", false),
		AssessmentBatchSize:                         getint("SYNAPSE_ASSESSMENT_MIGRATION_BATCH_SIZE", defaultAssessmentBatchSize),
		AssessmentTenantJobs:                        getint("SYNAPSE_ASSESSMENT_PROCESS_TENANT_JOBS", defaultAssessmentTenantJobs),
		AssessmentBacklogWarning:                    getint("SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_WARNING", defaultComparisonBacklogWarn),
		AssessmentBacklogHardLimit:                  getint("SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_HARD_LIMIT", defaultComparisonBacklogHard),
		FleetCorrelationAllowedLateness:             getduration("SYNAPSE_FLEET_CORRELATION_ALLOWED_LATENESS", 5*time.Minute),
		ResponseExecutionEnabled:                    getbool("SYNAPSE_RESPONSE_EXECUTION_ENABLED", false),
		ResponseCommandSigningKeyFile:               strings.TrimSpace(os.Getenv("SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE")),
		ResponseCommandTTL:                          getduration("SYNAPSE_RESPONSE_COMMAND_TTL", 2*time.Minute),
		ResponseExecutionPollInterval:               getduration("SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL", 100*time.Millisecond),
		FleetClientCertHost:                         getenv("SYNAPSE_FLEET_CLIENT_CERT_HOST", ""),
		FleetEnrollmentHost:                         getenv("SYNAPSE_FLEET_ENROLLMENT_HOST", ""),

		AgentApprovalMode:    getenv("SYNAPSE_AGENT_APPROVAL_MODE", "manual"),
		AgentApprovalTimeout: getduration("SYNAPSE_AGENT_APPROVAL_TIMEOUT", 30*time.Minute),
		AgentMaxSteps:        getint("SYNAPSE_AGENT_MAX_STEPS", 16),
		AgentTokenBudget:     getint("SYNAPSE_AGENT_TOKEN_BUDGET", 0),
		AgentMaxDuration:     getduration("SYNAPSE_AGENT_MAX_DURATION", 10*time.Minute),

		DBMaxConns:                      getint("SYNAPSE_DB_MAX_CONNS", 32),
		DBMinConns:                      getint("SYNAPSE_DB_MIN_CONNS", 0),
		DBMaxConnLifetime:               getduration("SYNAPSE_DB_MAX_CONN_LIFETIME", time.Hour),
		DBMaxConnIdleTime:               getduration("SYNAPSE_DB_MAX_CONN_IDLE", 30*time.Minute),
		AgentViaWorker:                  getbool("SYNAPSE_AGENT_VIA_WORKER", false),
		AgentConcurrency:                getint("SYNAPSE_AGENT_CONCURRENCY", 8),
		AgentQueueDepth:                 getint("SYNAPSE_AGENT_QUEUE_DEPTH", 256),
		AgentMaxParallel:                getint("SYNAPSE_AGENT_MAX_PARALLEL", 1), // serial by default; operators raise it to parallelize
		AgentReconConcurrency:           getint("SYNAPSE_AGENT_RECON_CONCURRENCY", 3),
		ApprovalSweepInterval:           getduration("SYNAPSE_APPROVAL_SWEEP_INTERVAL", time.Minute),
		PromotionReconcileInterval:      getduration("SYNAPSE_PROMOTION_RECONCILE_INTERVAL", time.Minute),
		FleetDetectionReconcileInterval: getduration("SYNAPSE_FLEET_DETECTION_RECONCILE_INTERVAL", time.Minute),
		VerifierBaseURL:                 getenv("SYNAPSE_VERIFIER_BASE_URL", getenv("SYNAPSE_LLM_BASE_URL", "http://localhost:20128/v1")),
		VerifierAPIKey:                  getenv("SYNAPSE_VERIFIER_API_KEY", getenv("SYNAPSE_LLM_API_KEY", "")),
		VerifierProvider: normalizeProvider(getenv("SYNAPSE_VERIFIER_PROVIDER",
			getenv("SYNAPSE_FP_TRIAGE_PROVIDER", getenv("SYNAPSE_LLM_PROVIDER", "openai-compatible")))),
		VerifierModel: getenv("SYNAPSE_VERIFIER_MODEL", getenv("SYNAPSE_LLM_MODEL", "")),

		MeasureCursorSecret: getenv("SYNAPSE_MEASURE_CURSOR_SECRET", ""),

		MCPToken:        getenv("SYNAPSE_MCP_TOKEN", ""),
		MCPAddr:         getenv("SYNAPSE_MCP_ADDR", ":8081"),
		MCPEngagementID: getenv("SYNAPSE_MCP_ENGAGEMENT_ID", ""),

		NotificationChannelPauseThreshold: getint("SYNAPSE_NOTIFICATION_CHANNEL_PAUSE_THRESHOLD", 5),
		NotificationSLABreachMaxReminders: getint("SYNAPSE_NOTIFICATION_SLA_BREACH_MAX_REMINDERS", 4),
	}
	// JVMTier2PointsToEnabled reads this variable lazily; reading it here reports a malformed value at startup.
	getbool(jvmTier2PointsToEnv, false)
	cfg.malformedSettings = env.malformed
	return cfg
}

// splitList parses a comma-separated env value into a trimmed, non-empty list ("" → nil).
func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseLowerSet parses a comma-separated list of names into trimmed, lowercased, deduplicated
// entries in first-seen order. Empty entries are ignored and "" yields nil.
func parseLowerSet(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range splitList(s) {
		p = strings.ToLower(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// parsePins parses "name=hex,/abs/path=hex" into a pin map (operator hashes).

func parsePins(s string) map[string]string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	m := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
			if k = strings.TrimSpace(k); k != "" {
				m[k] = strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	return m
}

// normalizeEnv canonicalizes a SYNAPSE_ENV value: trim surrounding whitespace and
// lowercase it, so "Production", " production\n", and "PRODUCTION" are one value.
func normalizeEnv(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func normalizeFPTriageMode(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "enforce") {
		return "enforce"
	}
	return "shadow"
}

func boundedPositive(value, fallback, max int) int {
	if value < 1 || value > max {
		return fallback
	}
	return value
}

func boundedPositive64(value, fallback, max int64) int64 {
	if value <= 0 || value > max {
		return fallback
	}
	return value
}

func boundedNonNegative64(value, max int64) int64 {
	if value < 0 || value > max {
		return 0
	}
	return value
}

func boundedPositiveDuration(value, fallback, max time.Duration) time.Duration {
	if value <= 0 || value > max {
		return fallback
	}
	return value
}

func normalizeProvider(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func normalizeFPTriageIndependence(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "model_family":
		return "model_family"
	case "provider":
		return "provider"
	default:
		return "disabled"
	}
}

func boundedNonNegative(value, max int) int {
	if value < 0 || value > max {
		return 0
	}
	return value
}

// DASTActiveChecksAllowed reports whether a process may compose the active DAST check suite.
// It needs the explicit SYNAPSE_DAST_ACTIVE_ENABLED opt-in. ADR 0008 refuses DAST execution in
// production until it has an authoritative aggregate and an independent egress-policy branch, so a
// production environment refuses the suite even when the opt-in is set.
func (c Config) DASTActiveChecksAllowed() bool { return c.DASTActiveEnabled && !c.IsProduction() }

// IsProduction reports whether this is a production-grade deployment, in which the
// security gates (credential-vault master key, evidence/audit chain-head signing,
// sandbox requirement) MUST fail closed. It is the single authority for that decision –
// never compare cfg.Environment to a string literal directly.
//
// It fails CLOSED: only an explicitly recognized non-production environment is treated
// as non-production; any other value (a typo like "prod"/"prodution", "staging", an
// empty/unset-then-overridden value, trailing whitespace) is treated as production, so a
// misconfigured environment lands in the STRICT gates rather than silently in lax,
// ephemeral-key dev behavior. The value is also normalized (trim + lowercase) here so the
// guarantee holds even if the field was not normalized at Load.
func (c Config) IsProduction() bool {
	switch normalizeEnv(c.Environment) {
	case "development", "dev", "local", "test", "ci":
		return false
	default: // production, prod, staging, or any unrecognized/misspelled value → fail closed
		return true
	}
}

// LeaderPoll is how often a singleton supervisor reads its leadership view.
const LeaderPoll = time.Second

// LeaderClockSkew is the clock difference between hosts that the lease tolerates. A leader judges its
// lease by its own clock and a challenger judges expiry by its clock, so the leader stops this much
// earlier than its own clock alone would require.
const LeaderClockSkew = 2 * time.Second

// OwnerWaitInterval is how often a singleton owner checks the other owner's leases (#1559 section 4). A
// standby takes a resigned or expired lease within the clock skew, one renew interval and two acquires,
// each bounded by the renew interval: at most LeaderClockSkew plus three renew intervals. The wait opens
// only after two consecutive free checks, so the interval is one lease term, raised to exceed that gap
// when the renew interval is long. A term left unset counts as the 15s default; a renew interval left unset
// (no elector to take a lease over) leaves the term.
func (c Config) OwnerWaitInterval() time.Duration {
	term := c.LeaderTerm
	if term <= 0 {
		term = 15 * time.Second
	}
	if c.LeaderRenew <= 0 {
		return term
	}
	if gap := LeaderClockSkew + 3*c.LeaderRenew; gap >= term {
		return gap + LeaderPoll
	}
	return term
}

// LeaderSafetyMargin is how long before its lease, as last renewed, expires that a leader stops
// reporting leadership: one poll, the stop bound, and the tolerated clock skew.
func (c Config) LeaderSafetyMargin() time.Duration {
	return LeaderPoll + c.LeaderStopBound + LeaderClockSkew
}

// ValidateLeaderStopBound requires a positive stop bound whose safety margin leaves room for a renewal
// and one retry: a leader stops reporting leadership the margin before its last renewal expires, and a
// failed renewal is retried after a fifth of the renew interval. A single transient failure therefore
// keeps the group running only while renew, that retry, and the margin are shorter than the term.
// SASTFindingBudget is the configured finding cap of the pattern SAST analyzer. A zero field keeps its
// default, as SYNAPSE_SAST_SOURCE_BUDGET_BYTES=0 does, so a Config built without Load still scans.
func (c Config) SASTFindingBudget() ports.SASTFindingBudget {
	b := ports.DefaultSASTFindingBudget()
	if c.SASTMaxFindings != 0 {
		b.Total = c.SASTMaxFindings
	}
	if c.SASTMaxFindingsPerFile != 0 {
		b.PerFile = c.SASTMaxFindingsPerFile
	}
	return b
}

// ValidateSASTFindingBudget refuses a finding cap outside 1 <= per-file <= whole-report <= the hard bound.
// The cap also stops the rules once the report is full, so an unbounded value would make every remaining
// file match every rule; a zero value would report nothing and read as clean.
func (c Config) ValidateSASTFindingBudget() error {
	if err := c.SASTFindingBudget().Validate(); err != nil {
		return fmt.Errorf("SYNAPSE_SAST_MAX_FINDINGS / SYNAPSE_SAST_MAX_FINDINGS_PER_FILE: %w", err)
	}
	return nil
}

func (c Config) ValidateLeaderStopBound() error {
	if c.LeaderStopBound <= 0 {
		return fmt.Errorf("SYNAPSE_LEADER_STOP_BOUND must be positive")
	}
	if c.LeaderRenew+c.LeaderRenew/5+c.LeaderSafetyMargin() >= c.LeaderTerm {
		return fmt.Errorf("SYNAPSE_LEADER_RENEW (%s) + one retry (%s) + 1s poll + SYNAPSE_LEADER_STOP_BOUND (%s) + %s clock skew must be less than SYNAPSE_LEADER_TERM (%s)",
			c.LeaderRenew, c.LeaderRenew/5, c.LeaderStopBound, LeaderClockSkew, c.LeaderTerm)
	}
	return nil
}

// ValidateFleetTransportPosture rejects a production fleet transport that shares its client-certificate
// and bearer enrollment virtual hosts, or has no trusted certificate forwarding boundary.
func (c Config) ValidateFleetTransportPosture() error {
	if !c.FleetEnabled || !c.IsProduction() {
		return nil
	}
	certHost := strings.ToLower(strings.TrimSpace(c.FleetClientCertHost))
	enrollmentHost := strings.ToLower(strings.TrimSpace(c.FleetEnrollmentHost))
	if strings.TrimSpace(c.FleetClientCertHeader) == "" || certHost == "" || enrollmentHost == "" {
		return errors.New("production fleet requires SYNAPSE_FLEET_CLIENT_CERT_HEADER, SYNAPSE_FLEET_CLIENT_CERT_HOST, and SYNAPSE_FLEET_ENROLLMENT_HOST")
	}
	if certHost == enrollmentHost {
		return errors.New("SYNAPSE_FLEET_CLIENT_CERT_HOST and SYNAPSE_FLEET_ENROLLMENT_HOST must be distinct")
	}
	return nil
}

// ValidateCorrelationPosture rejects unbounded correlation settings at startup.
func (c Config) ValidateCorrelationPosture() error {
	if !c.FleetCorrelationEnabled {
		return nil
	}
	switch {
	case c.FleetCorrelationWindow <= 0:
		return errors.New("SYNAPSE_FLEET_CORRELATION_WINDOW must be positive")
	case c.FleetCorrelationAllowedLateness < 0:
		return errors.New("SYNAPSE_FLEET_CORRELATION_ALLOWED_LATENESS must not be negative")
	case c.FleetCorrelationMaxPerIncident <= 0:
		return errors.New("SYNAPSE_FLEET_CORRELATION_MAX_PER_INCIDENT must be positive")
	case c.FleetCorrelationPageSize <= 0 || c.FleetCorrelationPageSize > 1000:
		return errors.New("SYNAPSE_FLEET_CORRELATION_PAGE_SIZE must be between 1 and 1000")
	case c.FleetCorrelationMaxActiveSessions <= 0 || c.FleetCorrelationMaxActiveSessions > 10000:
		return errors.New("SYNAPSE_FLEET_CORRELATION_MAX_ACTIVE_SESSIONS must be between 1 and 10000")
	case c.FleetCorrelationMaxTimelineRefsPerDetection <= 0 || c.FleetCorrelationMaxTimelineRefsPerDetection > 1000:
		return errors.New("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION must be between 1 and 1000")
	case c.FleetCorrelationMaxTimelineRefsPerPage <= 0 || c.FleetCorrelationMaxTimelineRefsPerPage > 10000:
		return errors.New("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE must be between 1 and 10000")
	case c.FleetCorrelationMaxTimelineRefsPerDetection > c.FleetCorrelationMaxTimelineRefsPerPage:
		return errors.New("SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION must not exceed per-page limit")
	}
	return nil
}

// ValidateVulnerabilitySchedulerOwnership rejects the two historical scheduler
// switches being enabled together. Both composition roots use the same scheduler
// implementation, but exactly one process may own source due-time dispatch.
func (c Config) ValidateVulnerabilitySchedulerOwnership() error {
	if c.VulnerabilitySchedulerEnabled && c.VulnerabilitySyncSchedulerInterval > 0 {
		return errors.New("configure only one vulnerability scheduler owner: SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED or SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_INTERVAL")
	}
	return nil
}

func (c Config) ValidateVulnerabilityMaintenance() error {
	if c.VulnerabilityMaintenanceInterval < 0 {
		return errors.New("SYNAPSE_VULNERABILITY_MAINTENANCE_INTERVAL must not be negative")
	}
	if c.VulnerabilityMaintenanceInterval > 0 && !c.LeaderElectionEnabled {
		return errors.New("SYNAPSE_VULNERABILITY_MAINTENANCE_INTERVAL requires SYNAPSE_LEADER_ENABLED=true")
	}
	if c.VulnerabilityMaintenanceDeleteEnabled && c.VulnerabilityMaintenanceInterval <= 0 {
		return errors.New("SYNAPSE_VULNERABILITY_MAINTENANCE_DELETE_ENABLED requires a positive maintenance interval")
	}
	if c.VulnerabilityRawPayloadRetention <= 0 || c.VulnerabilitySyncRunRetention <= 0 || c.VulnerabilityResolvedOccurrenceRetention <= 0 || c.VulnerabilityUnreferencedAdvisoryRetention <= 0 {
		return errors.New("vulnerability retention durations must be positive")
	}
	if c.VulnerabilityMaintenanceBatchSize <= 0 || c.VulnerabilityMaintenanceBatchSize > 1000 {
		return errors.New("SYNAPSE_VULNERABILITY_MAINTENANCE_BATCH_SIZE must be between 1 and 1000")
	}
	return nil
}

// DefaultTelemetryBatchRetention keeps accepted raw batch events for 30 days after receipt.
const DefaultTelemetryBatchRetention = 30 * 24 * time.Hour

// MinTelemetryBatchRetention is the shortest accepted retention. An agent ships a detection and the
// telemetry it cites on separate paths, and a detection can arrive after its events; a shorter window
// could expire those events before the detection's provenance transition protects them.
const MinTelemetryBatchRetention = 24 * time.Hour

// ValidateTelemetryBatchRetention rejects a negative retention and one shorter than a day. Zero turns
// retention off. A value that is not a Go duration is reported by ValidateSettingSyntax, because Load
// reads this variable through the shared typed reader like every other duration. The error never
// repeats the configured value.
func (c Config) ValidateTelemetryBatchRetention() error {
	if c.TelemetryBatchRetention < 0 {
		return errors.New("SYNAPSE_TELEMETRY_BATCH_RETENTION must not be negative")
	}
	if c.TelemetryBatchRetention > 0 && c.TelemetryBatchRetention < MinTelemetryBatchRetention {
		return fmt.Errorf("SYNAPSE_TELEMETRY_BATCH_RETENTION must be 0 (off) or at least %s", MinTelemetryBatchRetention)
	}
	return nil
}

// ValidateSandboxPosture rejects a production configuration that would execute tools without containment.
func (c Config) ValidateSandboxPosture() error {
	if c.IsProduction() && !c.SandboxEnabled {
		return errors.New("SYNAPSE_SANDBOX_ENABLED is required in production")
	}
	return nil
}

// ToolExecution is the resolved authority over whether a process may execute external
// tools against untrusted input itself, or must hand that work to the durable queue.
// It replaces inferring the boundary from a growing family of per-feature "via worker"
// booleans, which could not express "this process must never exec a tool".
type ToolExecution string

const (
	// ToolExecutionDispatchOnly forbids constructing tool runners in this process: work is
	// validated, authorized, and enqueued for an execution-capable worker to claim.
	ToolExecutionDispatchOnly ToolExecution = "dispatch-only"
	// ToolExecutionWorker executes queued work inside the hardened sandbox.
	ToolExecutionWorker ToolExecution = "worker"
	// ToolExecutionInProcess runs tools in the serving process. Development and CLI only.
	ToolExecutionInProcess ToolExecution = "in-process"
)

// ProcessRole names the composition root resolving its execution posture. The role is a
// property of the binary, not of the environment, so it is passed in rather than guessed.
type ProcessRole string

const (
	ProcessRoleAPI    ProcessRole = "api"
	ProcessRoleWorker ProcessRole = "worker"
	ProcessRoleCLI    ProcessRole = "cli"
)

// ControlMaintenanceResource is the lease the control worker's singletons run under (#1559 section 4).
// Under SYNAPSE_SINGLETON_OWNER=control it is a different lease, so holding it proves the worker runs the
// singletons it took over from the API: the API watches that one, and a control worker still configured
// for legacy cannot satisfy the watch.
func (c Config) ControlMaintenanceResource() string {
	if c.SingletonOwner == SingletonOwnerControl {
		return c.ControlOwnerResource()
	}
	return c.LeaderResource + "-worker-control-maintenance"
}

// ControlOwnerResource is the lease a control worker holds under SYNAPSE_SINGLETON_OWNER=control, whatever
// this process's own owner is. A legacy owner waits until it is free before it starts its singletons, so a
// rollback from control to legacy never runs them under two owners at once.
func (c Config) ControlOwnerResource() string {
	return c.LeaderResource + "-worker-control-owner"
}

// SingletonOwner names the owner of the global periodic work that predates the control tier.
type SingletonOwner string

const (
	// SingletonOwnerLegacy keeps that work where it ran before #1559: in every API replica.
	SingletonOwnerLegacy SingletonOwner = "legacy"
	// SingletonOwnerControl moves it to the control worker's leader.
	SingletonOwnerControl SingletonOwner = "control"
)

// ValidateSingletonOwner refuses an unknown owner and, with the control owner, the legacy owners that
// would run the same work a second time: the API's own vulnerability scheduler, and the all,
// integrations, lifecycle and notifications worker profiles, which a cutover stops before it enables
// control (the control profile composes their singletons too).
func (c Config) ValidateSingletonOwner(role ProcessRole) error {
	switch c.SingletonOwner {
	case SingletonOwnerLegacy:
		return nil
	case SingletonOwnerControl:
	default:
		return fmt.Errorf("SYNAPSE_SINGLETON_OWNER must be %q or %q (got %q)", SingletonOwnerLegacy, SingletonOwnerControl, c.SingletonOwner)
	}
	// The control owner is a leader elected over PostgreSQL; the API watches its lease, and the approval
	// sweeper it takes over must enforce a real window.
	if strings.TrimSpace(c.DBDSN) == "" {
		return errors.New("SYNAPSE_SINGLETON_OWNER=control requires PostgreSQL (SYNAPSE_DB_DSN): the control worker runs only against it")
	}
	if !c.LeaderElectionEnabled {
		return errors.New("SYNAPSE_SINGLETON_OWNER=control requires SYNAPSE_LEADER_ENABLED=true on the API and the workers")
	}
	if c.AgentApprovalTimeout <= 0 {
		return errors.New("SYNAPSE_SINGLETON_OWNER=control requires a positive SYNAPSE_AGENT_APPROVAL_TIMEOUT, the same on the API and the workers")
	}
	// The API no longer builds an elector under control, which used to reject a bad term; its lease watch
	// and the control worker's elector both run on these values.
	if c.LeaderTerm <= 0 || c.LeaderRenew <= 0 || c.LeaderRenew >= c.LeaderTerm/2 {
		return fmt.Errorf("SYNAPSE_SINGLETON_OWNER=control requires 0 < SYNAPSE_LEADER_RENEW < SYNAPSE_LEADER_TERM/2 (term=%s renew=%s)", c.LeaderTerm, c.LeaderRenew)
	}
	if role == ProcessRoleAPI && c.VulnerabilitySchedulerEnabled {
		return errors.New("SYNAPSE_SINGLETON_OWNER=control moves the vulnerability scheduler to the control worker; unset SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED on the API and set SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_INTERVAL on the worker")
	}
	if role == ProcessRoleWorker {
		switch c.WorkerProfile {
		case WorkerProfileAll, WorkerProfileIntegrations, WorkerProfileLifecycle, WorkerProfileNotifications:
			return fmt.Errorf("SYNAPSE_SINGLETON_OWNER=control requires the control and execution worker profiles; SYNAPSE_WORKER_PROFILE=%s is a legacy owner of the same singletons", c.WorkerProfile)
		}
		// The control worker replays live halts and re-dispatches live attempts as signed fleet commands,
		// so it needs the API's dispatch settings and both keys. It needs no halt-writer identity.
		if c.WorkerProfile == WorkerProfileControl && c.ResponseExecutionEnabled {
			if err := c.ValidateResponseExecutionDispatch(); err != nil {
				return fmt.Errorf("SYNAPSE_SINGLETON_OWNER=control runs response reconciliation in the control worker: %w", err)
			}
			if strings.TrimSpace(c.FleetSignerKey) == "" {
				return errors.New("SYNAPSE_SINGLETON_OWNER=control with SYNAPSE_RESPONSE_EXECUTION_ENABLED runs response reconciliation in the control worker; set SYNAPSE_FLEET_SIGNER_KEY on it")
			}
		}
	}
	return nil
}

// WorkerProfile selects the smallest safe composition for a durable worker.
type WorkerProfile string

const (
	WorkerProfileAll          WorkerProfile = "all"
	WorkerProfileIntegrations WorkerProfile = "integrations"
	WorkerProfileLifecycle    WorkerProfile = "lifecycle"
	// WorkerProfileNotifications claims only notification delivery, contact verification,
	// and personal inbox jobs. It never constructs an executable-tool handler.
	WorkerProfileNotifications WorkerProfile = "notifications"
	// WorkerProfileControl claims every data-only kind (integrations, lifecycle, notifications and
	// vulnerability intelligence) and runs the control singletons under one lease. It never
	// constructs an executable-tool handler, so it starts without a sandbox or grant credentials
	// (#1559).
	WorkerProfileControl WorkerProfile = "control"
	// WorkerProfileExecution claims only the kinds that run tools (sca, recon, dast_run, cspm,
	// agent) and campaigns for no lease. It is the native execution tier of #1559.
	WorkerProfileExecution WorkerProfile = "execution"
)

// DataOnly reports whether the profile never constructs or claims an executable-tool handler, so
// the production sandbox and egress-grant gates do not apply to it.
func (p WorkerProfile) DataOnly() bool {
	switch p {
	case WorkerProfileIntegrations, WorkerProfileLifecycle, WorkerProfileNotifications, WorkerProfileControl:
		return true
	default:
		return false
	}
}

// Project source stores.
const (
	ProjectSourceStoreLocal  = "local"
	ProjectSourceStoreObject = "object"
)

// ValidateProjectSourceStore refuses an unknown SYNAPSE_PROJECT_SOURCE_STORE.
func (c Config) ValidateProjectSourceStore() error {
	switch c.ProjectSourceStore {
	case ProjectSourceStoreLocal, ProjectSourceStoreObject:
		return nil
	default:
		return fmt.Errorf("SYNAPSE_PROJECT_SOURCE_STORE must be %q or %q (got %q)", ProjectSourceStoreLocal, ProjectSourceStoreObject, c.ProjectSourceStore)
	}
}

func (c Config) ValidateWorkerProfile() error {
	switch c.WorkerProfile {
	case WorkerProfileAll, WorkerProfileIntegrations, WorkerProfileLifecycle, WorkerProfileExecution:
		return nil
	case WorkerProfileControl:
		if c.NotificationEnabled && strings.TrimSpace(c.VaultMasterKey) == "" {
			return errors.New("SYNAPSE_WORKER_PROFILE=control with SYNAPSE_NOTIFICATIONS_ENABLED=true requires SYNAPSE_VAULT_MASTER_KEY shared by API and worker")
		}
		return nil
	case WorkerProfileNotifications:
		if !c.NotificationEnabled {
			return errors.New("SYNAPSE_WORKER_PROFILE=notifications requires SYNAPSE_NOTIFICATIONS_ENABLED=true")
		}
		if strings.TrimSpace(c.VaultMasterKey) == "" {
			return errors.New("SYNAPSE_WORKER_PROFILE=notifications requires SYNAPSE_VAULT_MASTER_KEY shared by API and worker")
		}
		return nil
	default:
		return fmt.Errorf("SYNAPSE_WORKER_PROFILE must be %q, %q, %q, %q, %q or %q (got %q)", WorkerProfileAll, WorkerProfileControl, WorkerProfileExecution, WorkerProfileIntegrations, WorkerProfileLifecycle, WorkerProfileNotifications, c.WorkerProfile)
	}
}

// ValidateWorkerSandboxPosture preserves the scanner worker's production fail-closed
// sandbox gate while allowing data-only workers, which never construct or claim an
// executable-tool handler.
func (c Config) ValidateWorkerSandboxPosture() error {
	if c.WorkerProfile.DataOnly() {
		return nil
	}
	return c.ValidateSandboxPosture()
}

// ResolveToolExecution decides how role may execute tools, failing closed on any
// combination that would let a production API run an untrusted tool locally.
//
// Production API pods are dispatch-only: they must not build a sandbox runner, and a
// missing queue is a startup failure rather than a silent fall back to local execution.
// The worker is always execution-capable, and the CLI always runs in process because it
// is the operator's own single-process scanner.
func (c Config) ResolveToolExecution(role ProcessRole) (ToolExecution, error) {
	requested := ToolExecution(normalizeEnv(c.ToolExecutionMode))
	switch role {
	case ProcessRoleWorker:
		if requested != "" && requested != ToolExecutionWorker {
			return "", fmt.Errorf("synapse-worker cannot run as %q: it exists to execute queued work", requested)
		}
		if c.DBDSN == "" {
			return "", errors.New("synapse-worker requires SYNAPSE_DB_DSN: queued execution cannot use process-local persistence")
		}
		if c.IsProduction() && !c.SandboxEnabled && !c.WorkerProfile.DataOnly() {
			return "", errors.New("production synapse-worker requires SYNAPSE_SANDBOX_ENABLED=true")
		}
		return ToolExecutionWorker, nil
	case ProcessRoleCLI:
		if requested != "" && requested != ToolExecutionInProcess {
			return "", fmt.Errorf("the CLI scanner cannot run as %q: it has no durable queue", requested)
		}
		return ToolExecutionInProcess, nil
	case ProcessRoleAPI:
	default:
		return "", fmt.Errorf("unknown process role %q", role)
	}

	if requested == "" && (c.ReconViaWorker || c.AgentViaWorker) {
		requested = ToolExecutionDispatchOnly
	}
	switch requested {
	case ToolExecutionWorker:
		return "", errors.New("SYNAPSE_TOOL_EXECUTION_MODE=worker is not valid for synapse-api; run synapse-worker instead")
	case ToolExecutionInProcess:
		if c.IsProduction() {
			return "", errors.New("SYNAPSE_TOOL_EXECUTION_MODE=in-process is refused in production: the API must not execute untrusted tools; use dispatch-only with synapse-worker")
		}
		return ToolExecutionInProcess, nil
	case ToolExecutionDispatchOnly:
		if c.DBDSN == "" {
			return "", errors.New("SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only requires SYNAPSE_DB_DSN: the durable queue is the only path to an execution worker")
		}
		return ToolExecutionDispatchOnly, nil
	case "":
		if !c.IsProduction() {
			return ToolExecutionInProcess, nil
		}
		if c.DBDSN == "" {
			return "", errors.New("production synapse-api requires SYNAPSE_DB_DSN: tool execution is dispatched to synapse-worker through the durable queue")
		}
		return ToolExecutionDispatchOnly, nil
	default:
		return "", fmt.Errorf("unknown SYNAPSE_TOOL_EXECUTION_MODE %q (want dispatch-only, worker, or in-process)", c.ToolExecutionMode)
	}
}

// ValidateResponseExecutionPosture rejects a partially wired live response boundary in the API, which
// also needs the separate halt-writer database identity.
func (c Config) ValidateResponseExecutionPosture() error {
	if err := c.ValidateResponseExecutionDispatch(); err != nil || !c.ResponseExecutionEnabled {
		return err
	}
	if c.DBDSN == "" || c.DBHaltWriterDSN == "" {
		return errors.New("SYNAPSE_DB_DSN and SYNAPSE_DB_HALT_WRITER_DSN are required when live response execution is enabled")
	}
	// A production API holds no DDL credential: only the one-shot migration Job receives
	// SYNAPSE_DB_MIGRATION_DSN (#1559 section 6). MigrationDSN would then fall back to the runtime DSN
	// and the check would compare the runtime role with itself, so without an owner DSN the API checks
	// the two identities it does hold. synapse-migrate checks all three.
	if strings.TrimSpace(c.DBMigrationDSN) == "" {
		return validateRuntimeHaltWriterSeparation(c.DBDSN, c.DBHaltWriterDSN)
	}
	return validateResponseDatabaseRoleSeparation(c.MigrationDSN(), c.DBDSN, c.DBHaltWriterDSN)
}

// ValidateResponseExecutionDispatch rejects live response execution without the fleet transport, the
// command signing key or bounded command timing. The control worker, which dispatches replayed halts and
// re-dispatched attempts under SYNAPSE_SINGLETON_OWNER=control, checks it too; it never advances the halt
// generation, so it needs no halt-writer identity.
func (c Config) ValidateResponseExecutionDispatch() error {
	if !c.ResponseExecutionEnabled {
		return nil
	}
	if !c.FleetEnabled || !c.FleetAssetsEnabled || !c.FleetHostIngestEnabled || !c.FleetTelemetryIngestEnabled || !c.FleetKeyRegistrationEnabled {
		return errors.New("SYNAPSE_RESPONSE_EXECUTION_ENABLED requires fleet transport, assets, host ingest, telemetry ingest, and key registration")
	}
	if strings.TrimSpace(c.ResponseCommandSigningKeyFile) == "" {
		return errors.New("SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE is required when live response execution is enabled")
	}
	if c.ResponseCommandTTL <= 0 || c.ResponseCommandTTL > 10*time.Minute {
		return errors.New("SYNAPSE_RESPONSE_COMMAND_TTL must be greater than zero and at most 10m")
	}
	if c.ResponseExecutionPollInterval <= 0 || c.ResponseExecutionPollInterval > time.Second {
		return errors.New("SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL must be greater than zero and at most 1s")
	}
	return nil
}

// ValidateEgressGrantPosture fails closed unless production APIs and workers use
// a distinct machine credential and a dedicated signing authority.
func (c Config) ValidateEgressGrantPosture(role ProcessRole) error {
	if !c.IsProduction() {
		return nil
	}
	switch role {
	case ProcessRoleAPI:
		if strings.TrimSpace(c.EgressGrantAuthorityAddr) == "" || strings.TrimSpace(c.EgressGrantIssuerToken) == "" || strings.TrimSpace(c.EgressGrantSigningSeed) == "" {
			return errors.New("production synapse-api requires SYNAPSE_EGRESS_GRANT_AUTHORITY_ADDR, SYNAPSE_EGRESS_GRANT_ISSUER_TOKEN, and SYNAPSE_EGRESS_GRANT_SIGNING_SEED")
		}
		if c.EgressGrantIssuerToken == c.APIToken {
			return errors.New("SYNAPSE_EGRESS_GRANT_ISSUER_TOKEN must not reuse SYNAPSE_API_TOKEN")
		}
		if c.EgressGrantSigningSeed == c.EvidenceSigningSeed {
			return errors.New("SYNAPSE_EGRESS_GRANT_SIGNING_SEED must not reuse SYNAPSE_EVIDENCE_SIGNING_SEED")
		}
	case ProcessRoleWorker:
		if c.WorkerProfile.DataOnly() {
			// A data-only worker never executes a tool, so it never asks the authority for a grant.
			return nil
		}
		if strings.TrimSpace(c.EgressGrantAuthorityURL) == "" || strings.TrimSpace(c.EgressGrantAuthorityToken) == "" {
			return errors.New("production synapse-worker requires SYNAPSE_EGRESS_GRANT_AUTHORITY_URL and SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN")
		}
		if c.EgressGrantAuthorityToken == c.APIToken {
			return errors.New("SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN must not reuse SYNAPSE_API_TOKEN")
		}
	default:
		return fmt.Errorf("unknown process role %q for egress grant posture", role)
	}
	return nil
}

// ValidateNetworkExecutionPosture requires the trusted issuer and sandbox for cloud execution.
func (c Config) ValidateNetworkExecutionPosture(role ProcessRole) error {
	if !c.IsProduction() {
		return nil
	}
	switch role {
	case ProcessRoleAPI, ProcessRoleWorker:
		if role == ProcessRoleWorker && c.WorkerProfile.DataOnly() {
			return nil // never claims the cspm kind
		}
		if c.CSPMEnabled {
			if !c.SandboxEnabled {
				return errors.New("production CSPM execution requires sandboxing")
			}
			return c.ValidateEgressGrantPosture(role)
		}
		return nil
	default:
		return fmt.Errorf("unknown process role %q for network execution posture", role)
	}
}

// ValidateMigrationPosture keeps DDL credentials out of long-running production services.
// Production migrations are owned by the dedicated synapse-migrate command.
func (c Config) ValidateMigrationPosture() error {
	if c.IsProduction() && c.DBAutoMigrate {
		return errors.New("SYNAPSE_DB_AUTO_MIGRATE=false is required in production; run synapse-migrate before starting services")
	}
	if c.IsProduction() && c.OIDCEnabled && c.DBDSN == "" {
		return errors.New("SYNAPSE_DB_DSN is required when OIDC is enabled in production")
	}
	return nil
}

// ValidateWorkerConcurrency bounds in-process queue claim loops so a configuration typo cannot
// create an unbounded number of privileged executions.
func (c Config) ValidateWorkerConcurrency() error {
	if c.WorkerConcurrency < 1 || c.WorkerConcurrency > maxWorkerConcurrency {
		return fmt.Errorf("SYNAPSE_WORKER_CONCURRENCY must be between 1 and %d (got %d)", maxWorkerConcurrency, c.WorkerConcurrency)
	}
	return nil
}

// WorkerStopTimeout is T_stop: how long the supervisor waits after SIGTERM before it kills the worker.
// packaging/systemd/synapse-worker.service sets TimeoutStopSec and the Helm chart sets
// worker.terminationGracePeriodSeconds to this value; a test in cmd/synapse-worker checks both.
const WorkerStopTimeout = 90 * time.Second

// WorkerStopMargin is the part of WorkerStopTimeout the worker keeps for itself: its shutdown deadline
// is WorkerStopTimeout minus this margin after the stop begins, so it exits on its own before the
// supervisor kills it.
const WorkerStopMargin = 5 * time.Second

// Default drain (D) and cleanup (C) bounds. D + C leaves 5s before the shutdown deadline for the
// steps after the claim loops.
const (
	DefaultWorkerDrainTimeout   = 60 * time.Second
	DefaultWorkerCleanupTimeout = 20 * time.Second
)

// ValidateWorkerDrain requires positive drain and cleanup bounds whose sum stays below the shutdown
// deadline, WorkerStopTimeout minus WorkerStopMargin, so the claim loops stop before it.
func (c Config) ValidateWorkerDrain() error {
	if c.WorkerDrainTimeout <= 0 {
		return fmt.Errorf("SYNAPSE_WORKER_DRAIN_TIMEOUT must be positive (got %s)", c.WorkerDrainTimeout)
	}
	if c.WorkerCleanupTimeout <= 0 {
		return fmt.Errorf("SYNAPSE_WORKER_CLEANUP_TIMEOUT must be positive (got %s)", c.WorkerCleanupTimeout)
	}
	if limit := WorkerStopTimeout - WorkerStopMargin; c.WorkerDrainTimeout+c.WorkerCleanupTimeout >= limit {
		return fmt.Errorf("SYNAPSE_WORKER_DRAIN_TIMEOUT (%s) plus SYNAPSE_WORKER_CLEANUP_TIMEOUT (%s) must be less than %s: the %s worker stop timeout minus a %s exit margin",
			c.WorkerDrainTimeout, c.WorkerCleanupTimeout, limit, WorkerStopTimeout, WorkerStopMargin)
	}
	return nil
}

// ValidateNotificationChannelHealth bounds the channel auto-pause threshold (0 disables pausing).
func (c Config) ValidateNotificationChannelHealth() error {
	if c.NotificationChannelPauseThreshold < 0 || c.NotificationChannelPauseThreshold > 100 {
		return fmt.Errorf("SYNAPSE_NOTIFICATION_CHANNEL_PAUSE_THRESHOLD must be between 0 and 100 (got %d)", c.NotificationChannelPauseThreshold)
	}
	return nil
}

// ValidateNotificationEvents bounds the exponentially spaced SLA reminders.
func (c Config) ValidateNotificationEvents() error {
	if c.NotificationSLABreachMaxReminders < 0 || c.NotificationSLABreachMaxReminders > 8 {
		return fmt.Errorf("SYNAPSE_NOTIFICATION_SLA_BREACH_MAX_REMINDERS must be between 0 and 8 (got %d)", c.NotificationSLABreachMaxReminders)
	}
	return nil
}

// ValidateAssessmentLifecycleRollout rejects rollout settings that can create
// unbounded migration work or expose UI/closure paths before their read inputs.
func (c Config) ValidateAssessmentLifecycleRollout() error {
	if c.AssessmentCycleDualWriteEnabled && len(c.AssessmentCycleDualWriteTenants) == 0 {
		return errors.New("SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_ENABLED requires SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_TENANTS")
	}
	if c.AssessmentBatchSize < 1 || c.AssessmentBatchSize > maxAssessmentBatchSize {
		return fmt.Errorf("SYNAPSE_ASSESSMENT_MIGRATION_BATCH_SIZE must be between 1 and %d (got %d)", maxAssessmentBatchSize, c.AssessmentBatchSize)
	}
	if c.AssessmentTenantJobs < 1 || c.AssessmentTenantJobs > maxAssessmentTenantJobs {
		return fmt.Errorf("SYNAPSE_ASSESSMENT_PROCESS_TENANT_JOBS must be between 1 and %d (got %d)", maxAssessmentTenantJobs, c.AssessmentTenantJobs)
	}
	if c.AssessmentBacklogWarning < 1 || c.AssessmentBacklogWarning > defaultComparisonBacklogWarn {
		return fmt.Errorf("SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_WARNING must be between 1 and %d (got %d)", defaultComparisonBacklogWarn, c.AssessmentBacklogWarning)
	}
	if c.AssessmentBacklogHardLimit < c.AssessmentBacklogWarning || c.AssessmentBacklogHardLimit > maxComparisonBacklogHard {
		return fmt.Errorf("SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_HARD_LIMIT must be between warning threshold %d and %d (got %d)", c.AssessmentBacklogWarning, maxComparisonBacklogHard, c.AssessmentBacklogHardLimit)
	}
	if c.AssessmentShadowEnabled && !c.AssessmentSnapshotEnabled {
		return errors.New("SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_ENABLED requires SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED=true")
	}
	if c.AssessmentShadowEnabled && len(c.AssessmentShadowTenants) == 0 {
		return errors.New("SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_ENABLED requires SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_TENANTS")
	}
	if c.AssessmentLifecycleReadEnabled && (!c.AssessmentShadowEnabled || len(c.AssessmentLifecycleReadTenants) == 0) {
		return errors.New("SYNAPSE_ASSESSMENT_LIFECYCLE_READ_ENABLED requires shadow generation and SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS")
	}
	if !tenantAllowlistCovers(c.AssessmentShadowTenants, c.AssessmentLifecycleReadTenants) {
		return errors.New("SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS must be a subset of SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_TENANTS")
	}
	if c.AssessmentSnapshotCompletionEnabled && !c.AssessmentSnapshotEnabled {
		return errors.New("SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_ENABLED requires SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED=true")
	}
	if c.AssessmentSnapshotCompletionEnabled && len(c.AssessmentSnapshotCompletionTenants) == 0 {
		return errors.New("SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_ENABLED requires SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_TENANTS")
	}
	if c.AssessmentSnapshotCompletionEnabled && !c.AssessmentLifecycleReadEnabled {
		return errors.New("SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_ENABLED requires SYNAPSE_ASSESSMENT_LIFECYCLE_READ_ENABLED=true")
	}
	if !tenantAllowlistCovers(c.AssessmentLifecycleReadTenants, c.AssessmentSnapshotCompletionTenants) {
		return errors.New("SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_TENANTS must be a subset of SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS")
	}
	if c.AssessmentLifecycleUIDefault && !c.AssessmentLifecycleReadEnabled {
		return errors.New("SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_ENABLED requires SYNAPSE_ASSESSMENT_LIFECYCLE_READ_ENABLED=true")
	}
	if c.AssessmentLifecycleUIDefault && len(c.AssessmentLifecycleUITenants) == 0 {
		return errors.New("SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_ENABLED requires SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_TENANTS")
	}
	if !tenantAllowlistCovers(c.AssessmentLifecycleReadTenants, c.AssessmentLifecycleUITenants) {
		return errors.New("SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_TENANTS must be a subset of SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS")
	}
	if c.AssessmentClosureEnabled && (!c.AssessmentLifecycleReadEnabled || !c.AssessmentSnapshotEnabled || !c.AssessmentShadowEnabled) {
		return errors.New("SYNAPSE_ASSESSMENT_CLOSURE_REPORT_ENABLED requires lifecycle read, snapshots, and identity/comparison shadow generation")
	}
	return nil
}

func (c Config) AssessmentCycleDualWriteForTenant(tenantID string) bool {
	return tenantFeatureEnabled(c.AssessmentCycleDualWriteEnabled, c.AssessmentCycleDualWriteTenants, tenantID)
}

func (c Config) AssessmentShadowForTenant(tenantID string) bool {
	return tenantFeatureEnabled(c.AssessmentShadowEnabled, c.AssessmentShadowTenants, tenantID)
}

func (c Config) AssessmentLifecycleReadForTenant(tenantID string) bool {
	return tenantFeatureEnabled(c.AssessmentLifecycleReadEnabled, c.AssessmentLifecycleReadTenants, tenantID)
}

func (c Config) AssessmentSnapshotCompletionForTenant(tenantID string) bool {
	return tenantFeatureEnabled(c.AssessmentSnapshotCompletionEnabled, c.AssessmentSnapshotCompletionTenants, tenantID)
}

func (c Config) AssessmentLifecycleUIForTenant(tenantID string) bool {
	return tenantFeatureEnabled(c.AssessmentLifecycleUIDefault, c.AssessmentLifecycleUITenants, tenantID)
}

func tenantFeatureEnabled(enabled bool, allowlist []string, tenantID string) bool {
	if !enabled {
		return false
	}
	tenantID = strings.TrimSpace(tenantID)
	for _, allowed := range allowlist {
		if allowed == "*" || strings.TrimSpace(allowed) == tenantID {
			return true
		}
	}
	return false
}

func tenantAllowlistCovers(superset, subset []string) bool {
	if len(subset) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(superset))
	for _, tenantID := range superset {
		tenantID = strings.TrimSpace(tenantID)
		if tenantID == "*" {
			return true
		}
		allowed[tenantID] = struct{}{}
	}
	for _, tenantID := range subset {
		if _, ok := allowed[strings.TrimSpace(tenantID)]; !ok {
			return false
		}
	}
	return true
}

// ValidateOIDCPosture fails closed when the browser OIDC BFF cannot bind identity/session state to a fixed tenant.
func (c Config) ValidateOIDCPosture() error {
	if !c.OIDCEnabled {
		return nil
	}
	if strings.TrimSpace(c.OIDCIssuer) == "" || strings.TrimSpace(c.OIDCClientID) == "" || strings.TrimSpace(c.OIDCClientSecret) == "" || strings.TrimSpace(c.OIDCRedirectURL) == "" || strings.TrimSpace(c.OIDCTenantID) == "" || c.OIDCTransactionTTL <= 0 || c.OIDCSessionTTL <= 0 {
		return errors.New("OIDC requires issuer, client id, client secret, redirect URL, fixed tenant, and positive lifetimes")
	}
	if !validOIDCIssuer(c.OIDCIssuer) {
		return errors.New("OIDC requires SYNAPSE_OIDC_ISSUER to be an absolute HTTPS URL without query or fragment")
	}
	if !validOIDCFrontendURL(c.OIDCFrontendURL) {
		return errors.New("OIDC requires an absolute HTTPS SYNAPSE_OIDC_FRONTEND_URL without query or fragment")
	}
	return nil
}

// OIDCDeprecationWarnings lists configuration that is accepted but ignored, for a startup warning.
func (c Config) OIDCDeprecationWarnings() []string {
	if len(c.OIDCGroupRoleMapping) == 0 {
		return nil
	}
	return []string{"SYNAPSE_OIDC_GROUP_ROLE_MAPPING is deprecated and ignored: identity-provider groups no longer assign or change Synapse roles; roles are managed in Synapse and new subjects need an operator-approved link"}
}

// EffectivePublicBaseURL resolves the console origin even when OIDC is disabled.
func (c Config) EffectivePublicBaseURL() string {
	if c.PublicBaseURL != "" {
		return c.PublicBaseURL
	}
	return c.OIDCFrontendURL
}

// IntegrationSelfHostedRules parses the operator's self-hosted integration endpoint rules. An
// invalid value is an error that names its variable, so the process refuses to start rather than
// running with an allowlist that admits nothing, or everything, by mistake.
func (c Config) IntegrationSelfHostedRules() (selfhosted.Rules, error) {
	hosts, err := selfhosted.ParseHostAllowlist(c.IntegrationHostAllowlist)
	if err != nil {
		return selfhosted.Rules{}, fmt.Errorf("SYNAPSE_INTEGRATION_HOST_ALLOWLIST: %w", err)
	}
	cidrs, err := selfhosted.ParsePrivateCIDRs(c.IntegrationPrivateCIDRs)
	if err != nil {
		return selfhosted.Rules{}, fmt.Errorf("SYNAPSE_INTEGRATION_PRIVATE_CIDRS: %w", err)
	}
	rules, err := selfhosted.NewRules(c.IntegrationAllowPrivateNetwork, hosts, cidrs)
	if err != nil {
		return selfhosted.Rules{}, fmt.Errorf("SYNAPSE_INTEGRATION_PRIVATE_CIDRS requires SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK=true: %w", err)
	}
	return rules, nil
}

// ValidateNotificationProvidersDisabled rejects a SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED entry
// that cannot be a channel or provider type name. Whether the name is one this build knows is
// checked against the driver registry by the composition root, so a typo stops startup there.
func (c Config) ValidateNotificationProvidersDisabled() error {
	for _, name := range c.NotificationProvidersDisabled {
		if !validProviderTypeName(name) {
			return fmt.Errorf("SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED entry %q is not a channel or provider type name", name)
		}
	}
	return nil
}

// validProviderTypeName accepts 1-64 characters of a-z, 0-9, '_' and '-', starting with a letter
// or number.
func validProviderTypeName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i, r := range name {
		alnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !alnum && (i == 0 || (r != '_' && r != '-')) {
			return false
		}
	}
	return true
}

// ValidatePublicBaseURL rejects unsafe origins without echoing credential-bearing input.
// An unset base is permitted until an outbound deep-link consumer is configured.
// ErrRemovedSetting marks a startup refusal caused by a setting a release removed.
var ErrRemovedSetting = errors.New("removed setting is still set")

// ValidateRemovedSettings refuses startup while a removed setting is still configured, so an operator who
// skipped the deprecation warning learns about the removal instead of silently losing its behaviour.
// SYNAPSE_ALERT_WEBHOOK_URL (removed in 0.6.0, #1792) delivered every incident to a deployment-wide
// webhook; an incident.created notification rule replaces it. The message never carries the value.
func (c Config) ValidateRemovedSettings() error {
	if c.RemovedAlertWebhookSet {
		return fmt.Errorf("%w: SYNAPSE_ALERT_WEBHOOK_URL was removed in 0.6.0 and no longer delivers incident alerts; "+
			"create an incident.created notification rule under Settings > Alerting, then unset "+
			"SYNAPSE_ALERT_WEBHOOK_URL and the other SYNAPSE_ALERT_WEBHOOK_* variables", ErrRemovedSetting)
	}
	return nil
}

func (c Config) ValidatePublicBaseURL() error {
	base := c.EffectivePublicBaseURL()
	if base == "" {
		return nil
	}
	if _, err := consolelink.NewBuilder(base); err != nil {
		return errors.New("SYNAPSE_PUBLIC_BASE_URL must be an absolute HTTPS console URL without credentials, query, or fragment")
	}
	return nil
}

// ValidateNotificationUnsubscribeURL checks the optional operator-owned List-Unsubscribe target.
// The destination cannot depend on a channel recipient or on tenant-provided content.
func (c Config) ValidateNotificationUnsubscribeURL() error {
	raw := c.NotificationUnsubscribeURL
	if raw == "" {
		return nil
	}
	if raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, "<>") {
		return errors.New("SYNAPSE_NOTIFICATION_UNSUBSCRIBE_URL must be an absolute HTTPS URL without credentials or whitespace")
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("SYNAPSE_NOTIFICATION_UNSUBSCRIBE_URL must be an absolute HTTPS URL without credentials or whitespace")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return errors.New("SYNAPSE_NOTIFICATION_UNSUBSCRIBE_URL must be an absolute HTTPS URL without credentials or whitespace")
	}
	return nil
}

// validOIDCIssuer applies the issuer rules the OIDC provider enforces when it normalizes the
// issuer (absolute HTTPS URL, no query, no fragment), so a bad value fails configuration
// validation instead of startup wiring. The config package cannot import the provider adapter;
// a test asserts that both checks agree.
func validOIDCIssuer(value string) bool {
	u, err := url.Parse(strings.TrimSpace(value))
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Hostname() != "" && u.RawQuery == "" && u.Fragment == ""
}

func validOIDCFrontendURL(value string) bool {
	u, err := url.Parse(strings.TrimSpace(value))
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

func validateResponseDatabaseRoleSeparation(migrationDSN, runtimeDSN, haltWriterDSN string) error {
	migrationUser, err := postgresDSNUser(migrationDSN)
	if err != nil {
		return fmt.Errorf("parse migration database DSN: %w", err)
	}
	runtimeUser, err := postgresDSNUser(runtimeDSN)
	if err != nil {
		return fmt.Errorf("parse runtime database DSN: %w", err)
	}
	haltUser, err := postgresDSNUser(haltWriterDSN)
	if err != nil {
		return fmt.Errorf("parse halt-writer database DSN: %w", err)
	}
	if migrationUser == runtimeUser || migrationUser == haltUser || runtimeUser == haltUser {
		return errors.New("migration, runtime, and halt-writer DSNs must use distinct database users")
	}
	return nil
}

// validateRuntimeHaltWriterSeparation is the check for a process given no migration DSN: the runtime and
// halt-writer identities must still be distinct users.
func validateRuntimeHaltWriterSeparation(runtimeDSN, haltWriterDSN string) error {
	runtimeUser, err := postgresDSNUser(runtimeDSN)
	if err != nil {
		return fmt.Errorf("parse runtime database DSN: %w", err)
	}
	haltUser, err := postgresDSNUser(haltWriterDSN)
	if err != nil {
		return fmt.Errorf("parse halt-writer database DSN: %w", err)
	}
	if runtimeUser == haltUser {
		return errors.New("runtime and halt-writer DSNs must use distinct database users")
	}
	return nil
}

// postgresDSNUser extracts the role a DSN connects as, for the role-separation check.
//
// It accepts both forms pgx accepts. Only the URL form was handled before, so a libpq
// keyword/value DSN, which pgxpool.ParseConfig takes and which therefore works on every other code
// path, was rejected here with "DSN has no user" as soon as response execution was enabled.
func postgresDSNUser(dsn string) (string, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return "", errors.New("DSN is empty")
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			// A *url.Error quotes the whole URL, password included, and this error reaches the startup log.
			return "", errors.New("DSN is not a valid URL; percent-encode reserved characters in the user and password")
		}
		if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
			return "", errors.New("DSN has no user; add user= to the connection URL")
		}
		return u.User.Username(), nil
	}
	user, ok := libpqKeywordValue(trimmed, "user")
	if !ok || strings.TrimSpace(user) == "" {
		// pgx would fall back to PGUSER or the OS user here, which this check cannot compare
		// against the other DSNs, so the role separation is unverifiable rather than violated.
		return "", errors.New("keyword/value DSN has no user= field; the role-separation check needs it stated explicitly")
	}
	return user, nil
}

// libpqKeywordValue reads one field out of a libpq keyword/value connection string, honouring the
// single-quoted form and its backslash escapes (`host=/tmp user='odd name' dbname=synapse`).
func libpqKeywordValue(dsn, key string) (string, bool) {
	runes := []rune(dsn)
	for i := 0; i < len(runes); {
		for i < len(runes) && (runes[i] == ' ' || runes[i] == '\t') {
			i++
		}
		start := i
		for i < len(runes) && runes[i] != '=' && runes[i] != ' ' && runes[i] != '\t' {
			i++
		}
		if i >= len(runes) || runes[i] != '=' {
			return "", false // malformed remainder; nothing more to read
		}
		field := string(runes[start:i])
		i++ // consume '='
		var value strings.Builder
		if i < len(runes) && runes[i] == '\'' {
			i++
			for i < len(runes) && runes[i] != '\'' {
				if runes[i] == '\\' && i+1 < len(runes) {
					i++
				}
				value.WriteRune(runes[i])
				i++
			}
			if i < len(runes) {
				i++ // closing quote
			}
		} else {
			for i < len(runes) && runes[i] != ' ' && runes[i] != '\t' {
				if runes[i] == '\\' && i+1 < len(runes) {
					i++
				}
				value.WriteRune(runes[i])
				i++
			}
		}
		if field == key {
			return value.String(), true
		}
	}
	return "", false
}

// MigrationDSN returns the DDL credential when configured, falling back to the runtime
// credential only for development convenience.
func (c Config) MigrationDSN() string {
	if c.DBMigrationDSN != "" {
		return c.DBMigrationDSN
	}
	return c.DBDSN
}

func getenv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

// getbool reads a boolean outside Load, where nothing can report a malformed value; Load reads the same
// variable through envReader so a typo still fails startup.
func getbool(key string, def bool) bool {
	return (&envReader{}).boolean(key, def)
}

// ResolveScanCacheDir returns the shared scan-cache root, defaulting to the backward-compatible
// "synapse-sbom" subdir of the OS user cache dir. Empty only when no cache dir can be determined.
func (c Config) ResolveScanCacheDir() string {
	if c.ScanCacheDir != "" {
		return c.ScanCacheDir
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(base, "synapse-sbom")
}

// Setting kinds that envReader parses. Each names the syntax a malformed value is reported against.
const (
	settingKindBool     = "true or false (1, t, T, TRUE, True, 0, f, F, FALSE and False are also accepted)"
	settingKindDuration = "a Go duration such as 90s, 15m or 720h"
	settingKindInteger  = "a base-10 integer"
)

// malformedSetting is a variable that was set to a value its kind cannot parse.
type malformedSetting struct {
	key  string
	kind string
}

// envReader reads Load's typed settings. An unset, empty or blank value keeps the default. A set
// value that does not parse also keeps the default, and envReader records it, so startup can refuse
// the typo instead of silently running on a value the operator never chose.
type envReader struct {
	malformed []malformedSetting
}

func (e *envReader) value(key string) (string, bool) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	return v, v != ""
}

func (e *envReader) reject(key, kind string) {
	for _, m := range e.malformed {
		if m.key == key {
			return
		}
	}
	e.malformed = append(e.malformed, malformedSetting{key: key, kind: kind})
}

func (e *envReader) boolean(key string, def bool) bool {
	v, ok := e.value(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		e.reject(key, settingKindBool)
		return def
	}
	return b
}

func (e *envReader) duration(key string, def time.Duration) time.Duration {
	v, ok := e.value(key)
	if !ok {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		e.reject(key, settingKindDuration)
		return def
	}
	return d
}

func (e *envReader) integer(key string, def int) int {
	v, ok := e.value(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		e.reject(key, settingKindInteger)
		return def
	}
	return n
}

func (e *envReader) integer64(key string, def int64) int64 {
	v, ok := e.value(key)
	if !ok {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		e.reject(key, settingKindInteger)
		return def
	}
	return n
}

// ErrMalformedSetting marks a startup failure caused by a typed setting whose value does not parse.
var ErrMalformedSetting = errors.New("malformed setting")

// ValidateSettingSyntax reports every boolean, duration and integer setting that Load found set to a
// value it could not parse. Load keeps the default for such a setting, so a process that started anyway
// would run on a value the operator never chose; each binary's startup calls this and refuses to start.
// The error names every variable and its accepted syntax, never the value, so a secret pasted into the
// wrong variable does not reach the log.
func (c Config) ValidateSettingSyntax() error {
	if len(c.malformedSettings) == 0 {
		return nil
	}
	parts := make([]string, 0, len(c.malformedSettings))
	for _, m := range c.malformedSettings {
		parts = append(parts, m.key+" must be "+m.kind)
	}
	return fmt.Errorf("%w: %s", ErrMalformedSetting, strings.Join(parts, "; "))
}

var teamsBotGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// TeamsBotEnabled reports whether the operator registered a Microsoft Teams bot (#1420).
func (c Config) TeamsBotEnabled() bool { return c.TeamsBotAppID != "" }

// ValidateTeamsBot checks the Teams bot registration: the app ID is a GUID, the password is set
// with it, and the tenant, when given, is a GUID. Errors never echo the password.
func (c Config) ValidateTeamsBot() error {
	if c.TeamsBotAppID == "" {
		if c.TeamsBotAppPassword != "" || c.TeamsBotTenantID != "" {
			return fmt.Errorf("SYNAPSE_TEAMS_BOT_APP_ID is required when the Teams bot password or tenant is set")
		}
		return nil
	}
	if !teamsBotGUID.MatchString(c.TeamsBotAppID) {
		return fmt.Errorf("SYNAPSE_TEAMS_BOT_APP_ID must be the bot's Microsoft app ID (a GUID)")
	}
	if c.TeamsBotAppPassword == "" {
		return fmt.Errorf("SYNAPSE_TEAMS_BOT_APP_PASSWORD is required with SYNAPSE_TEAMS_BOT_APP_ID")
	}
	if c.TeamsBotTenantID != "" && !teamsBotGUID.MatchString(c.TeamsBotTenantID) {
		return fmt.Errorf("SYNAPSE_TEAMS_BOT_TENANT_ID must be a Microsoft Entra tenant ID (a GUID)")
	}
	return nil
}
