// Package sca orchestrates the Software Composition Analysis pipeline. Scope and
// the engagement authorization window are enforced HERE (the execution layer),
// before any tool runs – never as a skippable check.
package sca

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/asset"
	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/distro"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sla"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepackage"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Service orchestrates the SCA pipeline over swappable ports.
type Service struct {
	engagements                      ports.EngagementRepository
	projects                         ports.ProjectRepository
	assets                           ports.AssetRepository
	attributor                       ports.FindingAttributor
	findings                         ports.FindingRepository
	scans                            ports.ScanRepository
	vulnerabilityReconciler          ports.SBOMVulnerabilityReconciler
	results                          ports.ScanResultStore
	scannedImages                    ports.ScannedImageStore
	importedSBOM                     ports.ImportedSBOMStore
	uploadedSources                  ports.EngagementSourceStore
	jobs                             ports.ScanJobStore
	runs                             ports.ScanRunStore
	evidence                         *evidenceuc.Service
	ids                              ports.IDGenerator
	jobQueue                         ports.JobQueue    // optional; when set, StartScan defers to the durable queue
	runLock                          ports.RunLocker   // optional; guards single active execution per scan job
	observer                         ports.SCAObserver // optional; observes terminal scan outcomes for metrics
	prov                             ports.Provenance
	clock                            ports.Clock
	audit                            ports.AuditLogger
	minSeverity                      shared.Severity
	timeout                          time.Duration
	projectAnalysisCompletionTimeout time.Duration
	acquirer                         ports.Acquirer
	ownershipReader                  ports.OwnershipSourceReader
	ownershipSources                 ports.OwnershipSourceStore
	detector                         ports.LanguageDetector
	sbomGen                          ports.SBOMGenerator
	sources                          []ports.DetectionSource
	riskEnricher                     ports.RiskEnricher
	licScan                          ports.LicenseScanner
	licEnricher                      ports.LicenseEnricher
	sbomEnricher                     ports.SBOMEnricher        // optional manifest enrichment (gem edges, maven/gradle deps, pnpm scope)
	licCoord                         ports.MavenCoordResolver  // optional: recover real Maven coords from JAR pom.properties before license lookup
	jarChecksum                      ports.JarChecksumResolver // optional: capture JAR artifact SHA-1 from the workspace (Syft omits it from CycloneDX)
	jarHash                          ports.JarHashResolver     // optional: recover coords of shaded/metadata-less JARs via SHA-1
	licFile                          ports.LicenseFileResolver // optional offline license-text fallback from JAR LICENSE files
	sastAnalyzer                     ports.SASTAnalyzer        // optional deterministic pattern-SAST over the live workspace
	sastSelected                     bool                      // selected by composition even when the adapter is unavailable
	secretScanner                    ports.SecretScanner       // optional deterministic secret scan over the live workspace
	secretSelected                   bool
	secretHistory                    bool                   // also scan git history for committed-then-removed secrets
	includeTestSecrets               bool                   // report secrets in test/fixture/docs paths (default false: suppress)
	secretVerifier                   ports.SecretVerifier   // optional opt-in active secret verification (D6.3); nil = off
	misconfig                        ports.MisconfigScanner // optional deterministic IaC/config misconfig scan over the live workspace
	misconfigSelected                bool
	imageConfig                      ports.ImageConfigChecker        // optional owned image config + build-history hardening checks (D7.10)
	fpTriager                        ports.FPTriager                 // optional LLM false-positive critique of production-scope source findings
	fpTriageMaxFindings              int                             // hard per-scan candidate cap; untriaged findings remain gating
	fpTriageMode                     aiTriageMode                    // shadow by default; enforce must be selected explicitly
	aiReviews                        ports.AITriageReviewRecorder    // optional durable human-review queue sink
	fpTriageIndependence             ports.AIIndependencePolicy      // deterministic verifier separation-of-duties requirement
	fpTriageAlerts                   aiTriageAlertPolicy             // scan-local safety metric baselines
	osPkgCataloger                   ports.OSPackageCataloger        // optional owned OS-package cataloging from an image rootfs
	instCataloger                    ports.InstalledPackageCataloger // optional owned installed-package cataloging (Go binaries, Python dist-info, Java jars, Node.js, Ruby gems) from an image rootfs
	artifactCataloger                ports.ArtifactCataloger         // optional owned standalone-artifact cataloging (.msi product identity) from the workspace dir
	suppression                      ports.SuppressionLoader         // optional repo-committed .synapseignore accepted-risk policy
	vexLoader                        ports.VEXLoader                 // optional in-repo OpenVEX (.synapse.vex.json) accepted-risk assertions
	vexReapplier                     ports.VEXReapplier              // optional re-apply of persisted imported VEX statements after a rescan (#1064)
	complianceOn                     bool                            // when set, attach the AppSec-baseline compliance report to a scan
	dbMaxAgeDays                     int                             // when > 0, warn if a reference DB (KEV/EPSS/vuln-DB) is older than this
	strictSources                    bool                            // when true, any detection-source error aborts the scan; default degrades (skip + warn)
	detectionPriority                string                          // server default detection priority (comprehensive|precise); empty = comprehensive
	reachability                     ports.ReachabilityRecorder      // optional deterministic Tier-2 reachability proof (Go call-graph)
	jsCallgraphReachability          ports.ReachabilityRecorder
	goBinaryReachability             ports.ReachabilityRecorder // optional raise-only Go binary reachability
	pyReachability                   ports.ReachabilityRecorder // optional deterministic Tier-1 Python import-reachability proof
	pySymbolReachability             ports.ReachabilityRecorder // optional deterministic Tier-2 Python semantic call-graph proof
	rustSymbolReachability           ports.ReachabilityRecorder // optional deterministic Tier-2 Rust affected-symbol reachability (raise-only)
	jsReachability                   jsSBOMReachabilityRecorder // optional deterministic Tier-1 JavaScript import-reachability proof
	jsSymbolReachability             jsSBOMReachabilityRecorder // optional deterministic Tier-2 JavaScript affected-export proof
	packageDependents                ports.PackageDependents    // reads which packages other packages use; nil allows no import-based negative
	packageMentions                  ports.PackageMentions
	packageNames                     func(purlType, pkg string) []string
	srcReachability                  map[string]ports.ReachabilityRecorder // optional Tier-1 provers keyed by package-URL type
	srcSymbolReachability            map[string]ports.ReachabilityRecorder // optional Tier-2 raise-only symbol provers keyed by package-URL type (php/ruby/dotnet)
	correlation                      ports.CorrelationRecorder             // optional cross-check disagreement → judgment minter
	sbomGen2                         ports.SBOMGenerator                   // optional 2nd SBOM producer for the cross-check
	sbomCache                        ports.SBOMCache                       // optional content+version-addressed cache of the generated SBOM
	sbomCrossCheck                   ports.SBOMCrossCheckRecorder          // optional SBOM-producer disagreement → judgment minter
	taint                            ports.TaintScanner                    // optional deterministic taint-analysis → gated CapSAST proposals
	taintSelection                   *TaintSelection                       // the operator's semantic-engine selection, recorded by the composition root
	pythonTaint                      ports.TaintScanner                    // optional Python semantic value-flow → gated CapSAST proposals
	jsTaint                          ports.TaintScanner                    // optional JavaScript/TypeScript semantic value-flow → gated CapSAST proposals
	javaTaint                        ports.TaintScanner                    // optional Java semantic value-flow → gated CapSAST proposals
	graphResolver                    ports.DependencyGraphResolver         // optional Go build list and graph resolver
	goToolchainUnavailable           bool                                  // failed the startup probe
	mavenResolver                    ports.MavenResolver                   // optional Maven transitive-tree resolver (`mvn dependency:tree` when it also implements ports.MavenGraphResolver, else `dependency:list`)
	gradleResolver                   ports.GradleResolver                  // optional Gradle transitive-tree resolver (`gradle dependencies`)
	npmResolver                      ports.NPMResolver                     // optional npm resolver (`npm install --package-lock-only`) for a lockfile-less package.json
	manifestResolvers                []ports.ManifestResolver              // optional lockfile-less resolvers for composer.json / Gemfile / pyproject.toml / ...
	jvmReach                         ports.JVMReachabilityAnalyzer         // optional coarse JVM class-reachability tagger
	jvmReachRecorder                 ports.JVMReachabilityRecorder         // optional: records the JVM tags as auditable Tier-1.5 judgments (D4.4)
	sevEnricher                      ports.SeverityEnricher                // optional NVD CVSS backfill for unknown-severity vulns
	ignoreUnfixed                    bool                                  // when set, don't promote no-fix vulns to findings (Trivy --ignore-unfixed)
	guard                            *execution.Guard                      // shared scope + window + audit gate; built in NewService
	codeQuality                      interface {
		BuildReport(context.Context, string) (codequality.Report, error)
	}
	projectAnalysisRecorder interface {
		RecordProjectAnalysis(context.Context, shared.ID, string, time.Time, *ScanResult) error
	}
	sourceArtifacts     ports.ProjectSourceArtifactStore
	admissionTx         ports.TenantTransactionRunner
	completionTx        ports.TenantTransactionRunner
	leasedCompleter     ports.LeasedJobCompleter
	comparisonSource    ports.ProjectComparisonSource
	log                 *slog.Logger
	gateDecoder         ports.GateDecoder
	slaAssessor         ports.FindingSLAAssessor // optional; nil while SYNAPSE_SLA_ENABLED=false
	scanRunObserver     ScanRunObserver          // optional; tenant-gated assessment lifecycle shadow writer
	runProvenance       ports.ScanRunProvenanceStore
	scanRunTransactions ports.TenantTransactionRunner
	assessmentCycles    ports.AssessmentCycleRepository
	assessmentSnapshots ports.AssessmentSnapshotDefaultReader
}

// SetSeverityEnricher configures optional severity backfill (NVD CVSS) for vulnerabilities the
// detection sources left unknown. Best-effort + bounded; nil skips it. Runs before risk
// enrichment so risk priority can use the backfilled CVSS.
func (s *Service) SetSeverityEnricher(e ports.SeverityEnricher) { s.sevEnricher = e }

// SetImportedSBOMStore configures the engagement-scoped client SBOM artifact store.
func (s *Service) SetImportedSBOMStore(store ports.ImportedSBOMStore) { s.importedSBOM = store }

func (s *Service) SetUploadedSourceStore(store ports.EngagementSourceStore) {
	s.uploadedSources = store
}

func (s *Service) UploadedSourceMetadata(ctx context.Context, tenantID, engagementID shared.ID) (sourcepackage.Package, error) {
	tenantID = shared.TenantOrDefault(tenantID)
	if _, err := s.engagements.GetByIDInTenant(ctx, tenantID, engagementID); err != nil {
		return sourcepackage.Package{}, fmt.Errorf("load engagement: %w", err)
	}
	if s.uploadedSources == nil {
		return sourcepackage.Package{}, fmt.Errorf("uploaded source for engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	return s.uploadedSources.Get(ctx, tenantID, engagementID)
}

func (s *Service) StartUploadedSourceScanWithOptions(ctx context.Context, actor string, tenantID, engagementID shared.ID, opts ScanOptions) (ports.ScanJob, error) {
	return s.StartUploadedSourceVersionScanWithOptions(ctx, actor, tenantID, engagementID, "", opts)
}

// SetScannedImageRecorder wires the scanned-image digest index (#446). When set, a completed image
// scan records its manifest digest under the engagement's tenant, so the fleet cluster agent can
// later correlate a running digest with this prior scan. Recording is best-effort — a failure never
// fails the scan.
func (s *Service) SetScannedImageRecorder(store ports.ScannedImageStore) { s.scannedImages = store }

// SetFindingAttribution enables explicit SCA producer attribution. A configured
// service resolves or creates the governed asset and records only persisted IDs.
func (s *Service) SetFindingAttribution(assets ports.AssetRepository, attributor ports.FindingAttributor) error {
	if assets == nil || attributor == nil {
		return fmt.Errorf("%w: SCA finding attribution needs assets and an attributor", shared.ErrValidation)
	}
	s.assets, s.attributor = assets, attributor
	return nil
}

func (s *Service) SetCodeQuality(q interface {
	BuildReport(context.Context, string) (codequality.Report, error)
}) {
	s.codeQuality = q
}

// SetProjectAnalysisRecorder registers the Project-only success boundary. Nil keeps
// ordinary Engagement and CLI scans unchanged.
func (s *Service) SetProjectAnalysisRecorder(r interface {
	RecordProjectAnalysis(context.Context, shared.ID, string, time.Time, *ScanResult) error
}) {
	s.projectAnalysisRecorder = r
}

// SetScanAdmissionTransactions binds the running slot and inventory generation
// even on an API that only dispatches jobs and never writes native snapshots.
func (s *Service) SetScanAdmissionTransactions(tx ports.TenantTransactionRunner) {
	s.admissionTx = tx
}

// SetAtomicCompletion makes a queued scan commit its terminal state, its Project analysis and the queue
// acknowledgement in one tenant transaction, guarded by the claim's fence and unexpired lease (#1559
// section 2). Without it, or for a scan run outside a queue claim, completion keeps its separate writes.
func (s *Service) SetAtomicCompletion(tx ports.TenantTransactionRunner, completer ports.LeasedJobCompleter) {
	s.completionTx, s.leasedCompleter = tx, completer
}

// SetProjectAnalysisCompletionTimeout bounds post-scan immutable Project persistence.
func (s *Service) SetProjectAnalysisCompletionTimeout(timeout time.Duration) {
	if timeout > 0 {
		s.projectAnalysisCompletionTimeout = timeout
	}
}

// SetProjectSourceArtifactStore captures immutable source for Project analyses while
// the acquired workspace still exists. Nil keeps non-Code deployments unchanged.
func (s *Service) SetProjectSourceArtifactStore(store ports.ProjectSourceArtifactStore) {
	s.sourceArtifacts = store
}

// SetProjectComparisonSource reads persisted Git changes before workspace cleanup.
func (s *Service) SetProjectComparisonSource(source ports.ProjectComparisonSource) {
	s.comparisonSource = source
}

// SetLogger records operational warnings that do not contain source data or paths.
func (s *Service) SetLogger(log *slog.Logger) { s.log = log }

func (s *Service) logger() *slog.Logger {
	if s.log != nil {
		return s.log
	}
	return slog.Default()
}

func (s *Service) SetGateDecoder(decoder ports.GateDecoder) { s.gateDecoder = decoder }

// SetSLAAssessor enables durable remediation SLA assessment at the finding persistence boundary.
// When unset, scan behavior and output remain unchanged.
func (s *Service) SetSLAAssessor(assessor ports.FindingSLAAssessor) { s.slaAssessor = assessor }

// SetVEXReapplier wires the re-apply of persisted imported VEX statements after a rescan (#1064). Optional:
// without it a rescan leaves findings as materialized, so a previously-imported not_affected/fixed decision
// is not re-applied.
func (s *Service) SetVEXReapplier(r ports.VEXReapplier) { s.vexReapplier = r }

// reapplyPersistedVEX re-evaluates the engagement's persisted imported VEX statements against the findings a
// scan just materialized (a rescan's Upsert resets them to open). It is best-effort: a failure leaves findings
// UN-suppressed, which is the safe direction (a VEX suppression that fails to re-apply can only over-report,
// never hide a vulnerability), so it never fails the scan. The tenant is ambient in ctx.
func (s *Service) reapplyPersistedVEX(ctx context.Context, engagementID shared.ID) {
	if s.vexReapplier == nil {
		return
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return
	}
	if err := s.vexReapplier.Reapply(ctx, tenantID, engagementID); err != nil {
		s.logger().Warn("re-apply persisted VEX after scan failed (best-effort)", "engagement", engagementID.String(), "err", err)
	}
}

// SetIgnoreUnfixed controls whether vulnerabilities with no available fix are promoted to
// findings. true = suppress them (Trivy's --ignore-unfixed); they stay in the vuln inventory.
func (s *Service) SetIgnoreUnfixed(v bool) { s.ignoreUnfixed = v }

// SetSBOMEnricher configures optional manifest-based SBOM enrichment.
// Best-effort: nil leaves the generator's SBOM untouched. A setter (not a
// constructor param) keeps the many existing NewService call sites unchanged.
func (s *Service) SetSBOMEnricher(e ports.SBOMEnricher) { s.sbomEnricher = e }

// SetMavenCoordResolver configures optional Maven coordinate recovery (deterministic,
// offline) that runs before registry license enrichment, so a mis-derived JAR groupId
// doesn't make the deps.dev lookup 404 → "unknown". Best-effort; nil disables it.
func (s *Service) SetMavenCoordResolver(r ports.MavenCoordResolver) { s.licCoord = r }

// SetJarChecksumResolver configures optional JAR artifact-SHA-1 capture from the prepared workspace, filling
// in a checksum Syft's CycloneDX output omits (deterministic, offline, read-only). It runs before the SHA-1
// coordinate recovery, which needs that checksum as input.
func (s *Service) SetJarChecksumResolver(r ports.JarChecksumResolver) { s.jarChecksum = r }

// SetJarHashResolver configures optional SHA-1 coordinate recovery for shaded/metadata-less JARs
// an egress call to Maven Central, so it's opt-in + best-effort. nil disables it.
func (s *Service) SetJarHashResolver(r ports.JarHashResolver) { s.jarHash = r }

// SetLicenseFileResolver configures an optional deterministic, offline fallback that
// recovers a component's license from the license text embedded in its JAR when the
// registry left it unknown. Best-effort; nil disables it.
func (s *Service) SetLicenseFileResolver(r ports.LicenseFileResolver) { s.licFile = r }

// SetSASTAnalyzer configures the optional deterministic pattern-SAST analyzer. nil ⇒ no SAST
// findings. A setter keeps the existing NewService call sites unchanged.
func (s *Service) SetSASTAnalyzer(a ports.SASTAnalyzer) { s.sastAnalyzer, s.sastSelected = a, true }

// SetSecretScanner configures the optional deterministic secret scanner. nil ⇒ no secret scanning.
func (s *Service) SetSecretScanner(sc ports.SecretScanner) {
	s.secretScanner, s.secretSelected = sc, true
}

// SetSourceEngineSelection records operator intent independently from adapter
// construction. A selected but unavailable adapter is a coverage gap; an
// unselected one is visible as not applicable.
func (s *Service) SetSourceEngineSelection(sast, secrets, iac bool) {
	s.sastSelected, s.secretSelected, s.misconfigSelected = sast, secrets, iac
}

// SetSecretHistoryEnabled turns on git-history secret scanning: when the workspace is a git repository and the
// secret scanner supports it, every blob in the repository's history is scanned so a committed-then-removed
// secret is caught, not just the working tree. Off by default (heavier, and it reports secrets no longer in
// the tree).
func (s *Service) SetSecretHistoryEnabled(enabled bool) { s.secretHistory = enabled }

// SetIncludeTestSecrets controls whether secret hits in test/fixture/docs/detector-pattern paths are
// reported. Default false: they are suppressed (they are overwhelmingly fake credentials, not leaked
// production secrets), so a customer report is not flooded with test-double noise.
func (s *Service) SetIncludeTestSecrets(v bool) { s.includeTestSecrets = v }

// SetSecretVerifier injects the OPT-IN active secret verifier (D6.3). When set AND the secret scanner
// implements ports.VerifyingSecretScanner, the working-tree secret scan additionally makes one minimal
// read-only provider call per detected credential to confirm it is live, stamping the finding's verdict.
// nil (the default) leaves the scan fully deterministic and offline. Verification runs inside the scan the
// engagement's authorization window already gated (execution.Guard), so it inherits that authorization.
func (s *Service) SetSecretVerifier(v ports.SecretVerifier) { s.secretVerifier = v }

// scanSecrets runs the working-tree secret scan. When a verifier is wired and the scanner implements the
// verifying extension, it uses the opt-in active-verification path (one read-only provider call per
// detected credential, verdict stamped on each finding); otherwise it uses the deterministic offline
// ScanFiles. Active verification never changes WHICH secrets are found, only stamps a verdict, so a scanner
// without the extension degrades cleanly to a deterministic scan.
func (s *Service) scanSecrets(ctx context.Context, dir string) (ports.SecretScanReport, error) {
	if s.secretVerifier != nil {
		if vs, ok := s.secretScanner.(ports.VerifyingSecretScanner); ok {
			return vs.ScanFilesVerified(ctx, dir, s.secretVerifier)
		}
	}
	return s.secretScanner.ScanFiles(ctx, dir)
}

// SetFPTriage injects the optional LLM false-positive triager. When set, the pipeline critiques the
// production-scope first-party source findings after they are built and records the advisory verdicts on
// ScanResult.AITriage. The deterministic AI gate policy separately decides whether a verified consensus
// clears the human-review floor; a suspected-FP opinion alone has no gate authority. Best-effort; nil =
// no triage. Implementations are trusted in-process components; policy revalidation contains buggy DTOs,
// not malicious code that already holds process authority.
func (s *Service) SetFPTriage(t ports.FPTriager) { s.fpTriager = t }

const (
	defaultFPTriageMaxFindings = 100
	maxFPTriageMaxFindings     = 1000
	// maxUnresolvedInputsReported bounds how many unresolved IaC attributes a warning names, so a large
	// configuration cannot push an unbounded list into the sealed result.
	maxUnresolvedInputsReported = 20
)

// SetFPTriageMaxFindings sets the hard per-scan LLM candidate cap. Invalid values restore the finite
// default; zero never means unbounded. Findings beyond the cap remain reported and gating.
func (s *Service) SetFPTriageMaxFindings(maxFindings int) {
	if maxFindings < 1 || maxFindings > maxFPTriageMaxFindings {
		maxFindings = defaultFPTriageMaxFindings
	}
	s.fpTriageMaxFindings = maxFindings
}

// SetFPTriageMode selects shadow observation or enforced gate authorization. Unknown and empty values
// fail closed to shadow. This setting never changes the human-review floors.
func (s *Service) SetFPTriageMode(mode string) {
	if strings.EqualFold(strings.TrimSpace(mode), string(aiTriageModeEnforce)) {
		s.fpTriageMode = aiTriageModeEnforce
		return
	}
	s.fpTriageMode = aiTriageModeShadow
}

// SetAITriageReviewRecorder materializes policy-held critiques after their scan
// evidence has been sealed. nil keeps CLI/standalone scans free of workflow state.
func (s *Service) SetAITriageReviewRecorder(r ports.AITriageReviewRecorder) { s.aiReviews = r }

// SetFPTriageIndependence selects the deterministic verifier identity requirement. Unknown values
// disable verifier authority rather than silently falling back to a weaker policy.
func (s *Service) SetFPTriageIndependence(policy string) {
	s.fpTriageIndependence = normalizeAIIndependencePolicy(ports.AIIndependencePolicy(policy))
}

// SetOSPackageCataloger configures optional owned OS-package cataloging from a materialized image
// rootfs (Workspace.RootFS). nil ⇒ no owned OS cataloging. It only runs when a rootfs was materialized.
func (s *Service) SetOSPackageCataloger(c ports.OSPackageCataloger) { s.osPkgCataloger = c }

// SetInstalledPackageCataloger configures optional owned installed-package cataloging (Go binaries, Python
// dist-info) from a materialized image rootfs. nil ⇒ off. It only runs when a rootfs was materialized.
func (s *Service) SetInstalledPackageCataloger(c ports.InstalledPackageCataloger) {
	s.instCataloger = c
}

// SetArtifactCataloger configures optional owned cataloging of standalone package/installer artifacts (a
// Windows Installer .msi) discovered under the workspace directory. nil ⇒ off. It runs on any target
// (file-target or source tree), independent of image-rootfs materialization.
func (s *Service) SetArtifactCataloger(c ports.ArtifactCataloger) { s.artifactCataloger = c }

// SetSBOMCache configures the optional generated-SBOM cache. nil ⇒ always regenerate. Best-effort: a cache
// miss or error never affects correctness, only whether the cataloging step is skipped.
func (s *Service) SetSBOMCache(c ports.SBOMCache) { s.sbomCache = c }

// sbomGeneratorKey names the SBOM producer's version by the role it fills rather than by one
// implementation of it. The owned parsers are the default producer, and filing their version under
// "syft" made the manifest contradict itself: `"syft": "ownsbom/0.8.0"`, naming a tool that did not
// run. legacySBOMGeneratorKey is still read so manifests written before this compare unchanged.
const sbomGeneratorKey = "sbom-generator"
const legacySBOMGeneratorKey = "syft"

// sbomGeneratorVersion reads the producer version under either key. The value is the same string in
// both, so a stored manifest and a fresh one still hash and diff identically.
func sbomGeneratorVersion(tv map[string]string) string {
	if tv == nil {
		return ""
	}
	if v := tv[sbomGeneratorKey]; v != "" {
		return v
	}
	return tv[legacySBOMGeneratorKey]
}

// sbomProducerIdentity resolves the selected producer and its input eligibility before lookup.
// Unknown identities and inputs that cannot be represented by the key disable caching.
func (s *Service) sbomProducerIdentity(ctx context.Context, dir string) (string, bool) {
	identified, ok := s.sbomGen.(ports.SBOMProducerIdentity)
	if !ok {
		return "", false
	}
	id, cacheable, err := identified.SBOMProducerIdentity(ctx, dir)
	if err != nil || !cacheable || strings.TrimSpace(id) == "" {
		return "", false
	}
	return id + "\x00" + s.prov.ToolVersions["go-enry"] + "\x00" + s.prov.ToolVersions["synapse"] + "\x00" + cacheLayoutVersion, true
}

// loadOrGenerateSBOM serves the inventory for dir from the cache when, and only when, the selected
// producer can be identified before the lookup, otherwise it generates. It returns the document,
// whether the cache served it, and the producer error that degrades the scan to an empty inventory.
//
// The identity gate is the fix for #1638: a key derived from the provenance map is written only
// after a successful generation, so a lookup made with it reads the same key for every producer and
// hands one producer's inventory to another. A producer that cannot say who it is disables the
// cache for this scan rather than being served someone else's components.
func (s *Service) loadOrGenerateSBOM(ctx context.Context, dir string) (*sbom.SBOM, bool, error) {
	var producerVer string
	cacheEligible := false
	if s.sbomCache != nil {
		producerVer, cacheEligible = s.sbomProducerIdentity(ctx, dir)
	}
	if cacheEligible {
		if cached, ok, _ := s.sbomCache.Load(ctx, dir, producerVer); ok && cached != nil {
			// Paths name this scan's root, not the storing scan's. An entry whose paths would leave the root
			// was altered on disk and is regenerated instead of served.
			if rebased, ok := rebaseCachedSBOM(cached, dir); ok {
				return rebased, true, nil
			}
		}
	}
	doc, err := s.sbomGen.Generate(ctx, dir)
	if err != nil {
		return &sbom.SBOM{}, false, err
	}
	// Generation warnings are intentionally absent from cache entries. Regenerate
	// unresolved locks so subsequent scans still explain the missing relationships.
	// A document that flags an unresolved required selection is likewise never cached,
	// even when it raised no warning text: the flag is per-generation, so a cached copy
	// would lose it and be served as complete. The same applies to required archive
	// omissions, whose count belongs to this generation. A document built from a file that
	// the identity does not cover is not cached, because the key would match other trees.
	if cacheEligible && !doc.UnkeyedInput && doc.UnreadableTotal == 0 && len(doc.Warnings) == 0 && !doc.UnresolvedRequiredSelection && doc.BunArchiveOmissions == 0 {
		// Store re-fingerprints dir; this assumes the generator did NOT mutate the workspace (Syft +
		// the owned parsers read only), so the stored key matches the next clean scan's Load key.
		// An input replaced since the lookup would put its inventory under the key of the old input, so the
		// identity is computed again and has to match.
		if now, ok := s.sbomProducerIdentity(ctx, dir); ok && now == producerVer {
			_ = s.sbomCache.Store(ctx, dir, producerVer, sbomForCache(doc, dir)) // best-effort; a store error never fails the scan
		}
	}
	return doc, false, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// SetMisconfigScanner configures the optional deterministic IaC/config misconfig scanner.
// nil ⇒ no misconfig scanning. A setter keeps the existing NewService call sites unchanged.
func (s *Service) SetMisconfigScanner(m ports.MisconfigScanner) {
	s.misconfig, s.misconfigSelected = m, true
}

// SetImageConfigChecker configures the optional owned image config + build-history hardening checker. nil ⇒ off.
func (s *Service) SetImageConfigChecker(c ports.ImageConfigChecker) { s.imageConfig = c }

// SetSuppressionLoader configures the optional repo-committed .synapseignore accepted-risk policy loader.
// nil ⇒ no suppression. Suppressed findings are always retained + surfaced, never silently dropped.
func (s *Service) SetSuppressionLoader(l ports.SuppressionLoader) { s.suppression = l }

// SetVEXLoader configures the optional in-repo OpenVEX (.synapse.vex.json) loader. nil ⇒ no in-scan VEX.
// A not_affected/fixed statement annotates the matched finding accepted-risk on the same retain-and-mark
// surface as .synapseignore (gate-exempt, but reported + sealed), never removed.
func (s *Service) SetVEXLoader(l ports.VEXLoader) { s.vexLoader = l }

// SetComplianceEnabled turns on attaching the owned AppSec-baseline compliance report (per-control
// PASS/FAIL over the scan's findings) to each scan result. Deterministic + LLM-free; off by default.
func (s *Service) SetComplianceEnabled(on bool) { s.complianceOn = on }

// SetDBMaxAgeDays sets the reference-DB freshness policy: a scan warns (SourceWarning) when a dated DB
// (KEV/EPSS catalog, vuln-DB build) is older than this many days. 0 (default) disables the check.
func (s *Service) SetDBMaxAgeDays(days int) { s.dbMaxAgeDays = days }

// SetStrictSources selects fail-closed detection when true: a detection-source error aborts the scan.
// The default (false) degrades instead — a source that errors is skipped with a SourceWarning and the
// remaining sources still run, so a transient OSV.dev outage or an advisory-store read blip does not
// fail an otherwise-good scan (Grype already self-degrades to a no-op when its binary/DB is absent).
func (s *Service) SetStrictSources(strict bool) { s.strictSources = strict }

// scanWithSources runs every configured detection source over the SBOM and collects their raw
// findings. On a source error it aborts only in strict mode; otherwise it records a warning and skips
// that source so the scan continues (end of the fail-hard asymmetry where OSV/advisory aborted the
// whole scan while Grype degraded silently). Warnings are returned for the caller to fold into the
// result's SourceWarnings.
func (s *Service) scanWithSources(ctx context.Context, doc *sbom.SBOM, trace *scanDebugTrace) ([]vulnerability.RawFinding, []string, error) {
	var raws []vulnerability.RawFinding
	var warnings []string
	for _, src := range s.sources {
		if err := ctx.Err(); err != nil {
			return raws, warnings, err
		}
		step := trace.start(stageVulns, src.Name(), src.Name(), "Scan vulnerabilities with "+src.Name(), map[string]int{"components": countComponents(doc)})
		rfs, err := src.Scan(ctx, doc)
		if err != nil {
			trace.fail(step, err)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return raws, warnings, err
			}
			if s.strictSources {
				return nil, nil, fmt.Errorf("scan vulnerabilities (%s): %w", src.Name(), err)
			}
			warnings = append(warnings, fmt.Sprintf("detection source %q errored and was skipped (its vulnerabilities are NOT included); set SYNAPSE_STRICT_SOURCES=true to fail closed instead: %v", src.Name(), err))
			continue
		}
		raws = append(raws, rfs...)
		trace.succeed(step, "Vulnerability source completed", map[string]int{"components": countComponents(doc), "raw_findings": len(rfs)})
	}
	return raws, warnings, nil
}

// correlatedPartialVulnerabilities preserves positive observations emitted
// before a later detection source is interrupted. It deliberately does not run
// enrichment or other later stages after cancellation/deadline.
func correlatedPartialVulnerabilities(doc *sbom.SBOM, raws []vulnerability.RawFinding) []vulnerability.Vulnerability {
	vulns := vulnerability.Correlate(raws)
	vulnerability.SortByRisk(vulns)
	attachDependencyPaths(doc, vulns)
	classifyVulns(doc, vulns)
	return vulns
}

// detectionReadiness is the owned-engine readiness guard. Called ONCE right after the vulnerability scan, it
// inspects each configured detection source's provenance: a source has "coverage" if it reports a non-empty
// DB marker, or if it does not report provenance at all (an opaque source is assumed to carry its own DB, as
// it cannot be judged). If NO source has coverage while the SBOM has components, then no detection actually
// ran and a zero-vulnerability result is a FALSE clean, not a clean bill: it returns a warning and
// incomplete=true so the scan is marked not-confident, and — under strict sources — a non-nil error so an
// owned-only deployment fails closed rather than shipping a misleading clean scan. This covers both an empty
// owned advisory corpus / missing Grype DB AND a misconfiguration that leaves the source list empty. The
// guarantee is scoped: for an owned-only or otherwise all-provenance deployment it fails closed on an empty
// corpus; a mixed deployment that includes an opaque source trusts that source to have attempted coverage
// (the guard does not prove a mixed deployment found vulnerabilities). The result is snapshotted by the caller
// and carried to the completeness site, so a concurrent advisory sync cannot flip the verdict between reads.
func (s *Service) detectionReadiness(hasComponents bool) (warning string, incomplete bool, err error) {
	if !hasComponents {
		return "", false, nil
	}
	withCoverage := 0
	for _, src := range s.sources {
		p, ok := src.(ports.SourceProvenance)
		if !ok {
			withCoverage++ // opaque source: assume its own DB, cannot judge readiness
			continue
		}
		// Coverage requires a non-empty DB marker specifically, not merely a tool version. A source can report
		// its binary/tool version while its vulnerability DB or advisory corpus is empty/missing (Grype binary
		// present, DB unbuilt); that source has no detection data, so a version-only marker is NOT coverage.
		if _, db := p.Provenance(); db != "" {
			withCoverage++
		}
	}
	if withCoverage > 0 {
		return "", false, nil
	}
	const w = "no detection source had a usable vulnerability database: every configured source reported an empty DB (an unsynced owned advisory corpus, or a missing Grype binary/DB), or no detection source is configured. A zero-vulnerability result is NOT a clean bill; sync advisories (synapse-cli sync-advisories) or provision the DB, then re-scan"
	if s.strictSources {
		return w, true, fmt.Errorf("detection readiness: %s", w)
	}
	return w, true, nil
}

// applyDetectionReadiness folds the SNAPSHOTTED non-strict readiness verdict into a built result: when the
// scan that just ran had no detection source with a usable DB, it forces Completeness not-confident and
// records the warning, so a zero-vulnerability result can never read as a clean bill. The verdict is passed in
// (captured once right after the scan) rather than recomputed, so a concurrent advisory sync cannot change it
// between the scan and result build. No-op when the scan was ready (incomplete=false); the strict path has
// already aborted before result build.
func applyDetectionReadiness(result *ScanResult, warning string, incomplete bool) {
	if result == nil || !incomplete || warning == "" {
		return
	}
	result.Completeness.Confident = false
	if result.Completeness.Warning == "" {
		result.Completeness.Warning = warning
	} else {
		result.Completeness.Warning = warning + "; " + result.Completeness.Warning
	}
	result.SourceWarnings = append(result.SourceWarnings, warning)
}

// ecosystemCoverageReporter is an owned detection source that can report which ecosystems its corpus covers.
// The owned advisory store source implements it; Grype and OSV do not.
type ecosystemCoverageReporter interface {
	CoveredEcosystems(ctx context.Context) (covered map[string]bool, ok bool, err error)
}

// osDistroCoverageReadiness is the OS-package distro-coverage guard behind the owned-only detection default.
// Grype ships bundled Red Hat / Ubuntu-USN / Alpine-secdb distro databases, so with Grype in the source set an
// OS-package's distro is assumed covered (matching the coarse readiness assumption) and this is a no-op. With
// Grype dropped (the owned-only posture), an OS-package whose distro the owned advisory store cannot match is a
// silent coverage gap: a zero-vulnerability result would read as a clean OS posture on a distro whose feed was
// never synced. This marks such a distro not-confident (and, under strict sources, an error) in three cases:
// no owned advisory-store source is wired at all (osv-only, so nothing matched the OS packages, since OSV skips
// OS-distro PURLs); a mapped distro the owned store holds no advisory for; and an unmapped distro (no
// advisory-matchable key). Language-ecosystem coverage is unaffected (OSV plus the owned store). "covered"
// here is PRESENCE (the corpus holds at least one advisory for the ecosystem), not feed completeness, matching
// the coarse readiness model: a partially-synced distro is treated as covered, so this guards against a
// missing feed, not a partial one. It is a no-op when Grype is present, when the owned store is wired but
// cannot report coverage (the dev/test file store), or when every OS distro present is covered.
func (s *Service) osDistroCoverageReadiness(ctx context.Context, doc *sbom.SBOM) (warning string, incomplete bool, err error) {
	if doc == nil || len(doc.Components) == 0 {
		return "", false, nil
	}
	var reporter ecosystemCoverageReporter
	for _, src := range s.sources {
		if src == nil {
			continue
		}
		if src.Name() == "grype" {
			return "", false, nil // Grype assumed to carry the distro DBs; guard is owned-only
		}
		if r, ok := src.(ecosystemCoverageReporter); ok {
			reporter = r
		}
	}
	// OS-package distros present in this SBOM. A mapped distro (Alpine:v3.19, Red Hat:9) is checked against the
	// owned store's coverage; an unmapped distro (DistroEcosystem returned "": CentOS Stream, a package with
	// no os-release) has NO advisory-matchable key, so in the owned-only posture it is never covered and is
	// flagged directly (labeled by its distro qualifier).
	osDistros := map[string]bool{}
	unmapped := map[string]bool{}
	rpmEcos := map[string]bool{}
	for _, c := range doc.Components {
		if !isOSPackagePURL(c.PURL) {
			continue
		}
		if eco := sbom.IdentityFromComponent(c).Ecosystem; eco != "" {
			osDistros[eco] = true
			if strings.HasPrefix(strings.ToLower(c.PURL), "pkg:rpm/") {
				rpmEcos[eco] = true
			}
		} else if q := purlDistroQualifier(c.PURL); q != "" {
			unmapped["unmapped distro "+q] = true
		} else {
			unmapped["unmapped distro (no os-release)"] = true
		}
	}
	if len(osDistros) == 0 && len(unmapped) == 0 {
		return "", false, nil // no OS packages: nothing to guard
	}
	// No owned advisory-store source AND no Grype (the loop above did not return): nothing matched these OS
	// packages at all (OSV skips OS-distro PURLs), so every OS distro present is an uncovered gap. This is the
	// owned-advisory-disabled / osv-only posture.
	if reporter == nil {
		return osDistroCoverageWarning(s.strictSources, union(osDistros, unmapped))
	}
	covered, ok, cerr := reporter.CoveredEcosystems(ctx)
	if cerr != nil {
		return "", false, fmt.Errorf("os distro coverage readiness: %w", cerr)
	}
	if !ok {
		// The owned advisory store is wired and ran matching but cannot report its coverage (the dev/test file
		// store). The coarse readiness guard still catches a truly-empty store, so this is a tolerable no-op.
		return "", false, nil
	}
	gaps := map[string]bool{}
	for eco := range osDistros {
		// covered means the corpus holds at least one advisory for the ecosystem (presence, not feed
		// completeness); a partially-synced distro is treated as covered, matching the coarse readiness model.
		if !covered[eco] {
			gaps[eco] = true
		}
	}
	for u := range unmapped {
		gaps[u] = true // an unmapped distro has no key the owned store could ever cover
	}
	// A covered rpm distro can still carry a feed-completeness limitation that the presence-based `covered`
	// check cannot see. Runtime coverage reporting does not yet prove that a complete, current not-yet-fixed
	// vendor snapshot is active, so retain the disclosure for every otherwise-covered rpm ecosystem.
	notYetFixed := map[string]bool{}
	for eco := range rpmEcos {
		if !gaps[eco] {
			notYetFixed[eco] = true
		}
	}
	if len(gaps) == 0 && len(notYetFixed) == 0 {
		return "", false, nil
	}
	var parts []string
	var incompleteOut bool
	var errOut error
	if len(gaps) > 0 {
		w, inc, e := osDistroCoverageWarning(s.strictSources, gaps)
		parts = append(parts, w)
		incompleteOut = inc
		errOut = e
	}
	if len(notYetFixed) > 0 {
		parts = append(parts, rpmNotYetFixedWarning(notYetFixed))
	}
	return strings.Join(parts, " "), incompleteOut, errOut
}

// rpmNotYetFixedWarning surfaces the runtime provenance gap for otherwise-covered rpm ecosystems. The current
// coverage reporter proves only that matching advisory rows exist, not that a complete and current vendor
// not-yet-fixed snapshot was successfully published. It never sets the incomplete flag on its own: it is a
// disclosure, not a hard gap like an uncovered distro.
func rpmNotYetFixedWarning(distros map[string]bool) string {
	names := make([]string, 0, len(distros))
	for eco := range distros {
		names = append(names, eco)
	}
	sort.Strings(names)
	return fmt.Sprintf("owned rpm advisory coverage for %s cannot currently prove that a complete, current vendor not-yet-fixed snapshot is active; a not-yet-fixed advisory (the vendor lists the package affected but has shipped no fix) may be unmatched, so a zero-vulnerability result is not a guaranteed clean bill for not-yet-fixed CVEs. Add grype to SYNAPSE_DETECTION_SOURCES for a not-yet-fixed cross-check on these distros", strings.Join(names, ", "))
}

// union merges two string sets into a new set.
func union(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool, len(a)+len(b))
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

// purlDistroQualifier returns the "distro=" qualifier of a PURL (e.g. "centos-9"), or "" when absent.
func purlDistroQualifier(purl string) string {
	i := strings.IndexByte(purl, '?')
	if i < 0 {
		return ""
	}
	for _, kv := range strings.Split(purl[i+1:], "&") {
		if v, ok := strings.CutPrefix(kv, "distro="); ok {
			return v
		}
	}
	return ""
}

// osDistroCoverageWarning builds the not-confident verdict naming the uncovered OS distros.
func osDistroCoverageWarning(strict bool, distros map[string]bool) (string, bool, error) {
	names := make([]string, 0, len(distros))
	for eco := range distros {
		names = append(names, eco)
	}
	sort.Strings(names)
	w := fmt.Sprintf("owned-only detection but no configured source covers OS distro(s) %s (the owned advisory store has no advisories for them and Grype is not in the detection set): their OS packages matched NO advisories and a zero-vulnerability result for them is NOT a clean bill. Sync those distro feeds (synapse-cli sync-advisories --remote-distros / --oval / --csaf) or add grype to SYNAPSE_DETECTION_SOURCES, then re-scan", strings.Join(names, ", "))
	if strict {
		return w, true, fmt.Errorf("os distro coverage readiness: %s", w)
	}
	return w, true, nil
}

// isOSPackagePURL reports whether a component PURL is an OS-package (deb/apk/rpm), whose distro ecosystem is
// the Grype-specialized coverage this guard checks. The type is lowercased, matching PURL canonicalization.
func isOSPackagePURL(purl string) bool {
	p := strings.ToLower(purl)
	return strings.HasPrefix(p, "pkg:deb/") || strings.HasPrefix(p, "pkg:apk/") || strings.HasPrefix(p, "pkg:rpm/")
}

// detectionReadinessAll runs both readiness guards captured once from the just-finished scan: the coarse
// no-usable-DB check and the owned-only OS-distro coverage check. It combines them so the snapshot carried to
// the completeness site reflects either signal; under strict sources either guard's error aborts the scan.
func (s *Service) detectionReadinessAll(ctx context.Context, doc *sbom.SBOM) (warning string, incomplete bool, err error) {
	hasComponents := doc != nil && len(doc.Components) > 0
	baseWarn, baseIncomplete, baseErr := s.detectionReadiness(hasComponents)
	if baseErr != nil {
		return baseWarn, true, baseErr
	}
	distroWarn, distroIncomplete, distroErr := s.osDistroCoverageReadiness(ctx, doc)
	if distroErr != nil {
		return joinReadinessWarnings(baseWarn, distroWarn), true, distroErr
	}
	return joinReadinessWarnings(baseWarn, distroWarn), baseIncomplete || distroIncomplete, nil
}

// joinReadinessWarnings concatenates two readiness warnings, dropping the empties.
func joinReadinessWarnings(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "; " + b
	}
}

// SetDetectionPriority sets the server-level default detection priority (comprehensive|precise) applied
// when a scan request does not specify one – so a server-configured SYNAPSE_DETECTION_PRIORITY reaches
// the API scan path, which has no per-request priority field. Empty leaves the comprehensive default.
func (s *Service) SetDetectionPriority(p string) { s.detectionPriority = p }

// withDetectionDefault fills the server default DetectionPriority into per-scan options when the caller
// left it empty, before normalization. A caller that specifies one (the CLI) is never overridden.
func (s *Service) withDetectionDefault(opts ScanOptions) ScanOptions {
	if strings.TrimSpace(opts.DetectionPriority) == "" {
		opts.DetectionPriority = s.detectionPriority
	}
	return opts
}

// attachCompliance computes the AppSec-baseline benchmark over the finalized findings when enabled. It runs
// over ALL findings (an accepted-risk finding still fails its control – compliance reflects what is present).
func (s *Service) attachCompliance(result *ScanResult) {
	if !s.complianceOn || result == nil {
		return
	}
	rep := compliance.Evaluate(compliance.BaselineSpec(), result.Findings)
	// Record the finding-set scope so a PASS is never misread: a raised floor / --ignore-unfixed drops
	// findings BEFORE compliance, and this qualifies the result accordingly.
	rep.MinSeverity = string(result.MinSeverity)
	rep.IgnoreUnfixed = s.ignoreUnfixed
	// Per-framework CIS/OWASP/PCI/ISO coverage rollup (D6.6): FAILED vs NOT_ASSESSED per assessable control,
	// never a PASS assertion. Surfaced in the scan result JSON and the report.
	rep.Frameworks = compliance.Rollup(result.Findings)
	result.Compliance = &rep
}

// SetReachability configures the optional deterministic Tier-2 reachability prover. nil ⇒ no
// reachability judgments. Best-effort + opt-in: a no-coverage/un-buildable target leaves the prior
// reachability tier standing (never a false "not reachable"). A setter keeps NewService call sites unchanged.
func (s *Service) SetReachability(r ports.ReachabilityRecorder) { s.reachability = r }

// SetJSCallgraphReachability configures JavaScript call graph proofs.
func (s *Service) SetJSCallgraphReachability(r ports.ReachabilityRecorder) {
	s.jsCallgraphReachability = r
}

// SetGoBinaryReachability wires the raise-only Go binary reachability recorder.
func (s *Service) SetGoBinaryReachability(r ports.ReachabilityRecorder) { s.goBinaryReachability = r }

// SetPyReachability configures the optional deterministic Tier-1 Python import-reachability prover: it
// mints a not_reachable judgment for a declared PyPI package that first-party code never imports (a dead
// dependency). nil ⇒ no Python reachability judgments. Same best-effort + opt-in contract as
// SetReachability (a no-coverage / dynamic-import target leaves the prior tier standing, never a false
// "not reachable"). Kept distinct from the Go call-graph prover: it is a WEAKER (Tier-1, import-level) proof.
func (s *Service) SetPyReachability(r ports.ReachabilityRecorder) { s.pyReachability = r }

// SetPySymbolReachability configures the optional Python Tier-2 affected-symbol call-graph proof. It is
// run after Tier-1 so an incomplete semantic analysis leaves the package-level judgment standing.
func (s *Service) SetPySymbolReachability(r ports.ReachabilityRecorder) { s.pySymbolReachability = r }

// SetRustSymbolReachability configures the optional Rust Tier-2 affected-symbol reachability prover
// (raise-only: it mints a reachable judgment for a proven qualified reference to a vulnerable crate function,
// never a not-reachable one). nil disables it. Fed the RustSec affected-function symbols per finding.
func (s *Service) SetRustSymbolReachability(r ports.ReachabilityRecorder) {
	s.rustSymbolReachability = r
}

// jsSBOMReachabilityRecorder is the narrow slice of a JavaScript reachability recorder this service
// needs. BOTH tiers satisfy it — the name is deliberately tier-neutral, because Go interfaces are
// structural and a tier-specific name would imply a distinction the type system does not enforce.
//
// It takes the SBOM explicitly because a component purl is only meaningful relative to one document: the
// subjects are minted from the scan's own SBOM, so the analysis must reason over that same document
// rather than re-deriving one that could differ.
type jsSBOMReachabilityRecorder interface {
	RecordWithSBOM(ctx context.Context, engagementID shared.ID, targetRef string, doc *sbom.SBOM, subjects []ports.ReachabilitySubject) (int, error)
}

// sourceReachabilityEcosystems is the fixed, ordered set of name-addressed ecosystems, so the pass runs
// deterministically regardless of registration order.
var sourceReachabilityEcosystems = []struct {
	purlType string
	prefix   string
}{
	{purlType: "cargo", prefix: "pkg:cargo/"},
	{purlType: "composer", prefix: "pkg:composer/"},
	{purlType: "gem", prefix: "pkg:gem/"},
	{purlType: "nuget", prefix: "pkg:nuget/"},
	{purlType: "conan", prefix: "pkg:conan/"},
}

// reachabilityEngineEcosystems is the authoritative set of PURL types for which Synapse HAS a reachability
// engine (Go/Python/JS Tier-1/Tier-2, the Rust/PHP/Ruby/.NET source provers, and the JVM Tier-1.5 tagger).
// It is the single source of truth for reachability coverage honesty (EPIC #1042 E.1): a finding whose
// ecosystem is NOT in this set has no engine and must surface an explicit no_analysis, never an implied
// reachability-clean. Membership is about whether an engine EXISTS, not whether it is registered at runtime
// (an opt-in engine that is simply unconfigured leaves the prior tier standing, a different concern).
var reachabilityEngineEcosystems = map[string]bool{
	"golang":   true,
	"pypi":     true,
	"npm":      true,
	"cargo":    true,
	"composer": true,
	"gem":      true,
	"nuget":    true,
	"maven":    true,
	"conan":    true,
}

// reachabilityEngineExists reports whether Synapse has any reachability engine for a PURL type. An unknown
// or engine-less ecosystem (swift, pub, hex, conda, cran, julia, ...) returns false.
func reachabilityEngineExists(purlType string) bool {
	return reachabilityEngineEcosystems[strings.ToLower(strings.TrimSpace(purlType))]
}

// SetSourceReachability registers a deterministic Tier-1 import-reachability prover for one package-URL
// ecosystem ("cargo", "composer", "gem"). Best-effort and opt-in; a prover that reports no coverage
// leaves the prior tier standing.
func (s *Service) SetSourceReachability(purlType string, r ports.ReachabilityRecorder) {
	if s.srcReachability == nil {
		s.srcReachability = map[string]ports.ReachabilityRecorder{}
	}
	s.srcReachability[purlType] = r
}

// SetSourceSymbolReachability registers a deterministic Tier-2 RAISE-ONLY affected-symbol prover for one
// package-URL ecosystem (composer/gem/nuget): it asks whether first-party source REFERENCES the specific
// curated vulnerable function, not merely imports the package. Best-effort and opt-in; because it only
// mints reachable (never not-reachable), a no-coverage result leaves the prior tier standing.
func (s *Service) SetSourceSymbolReachability(purlType string, r ports.ReachabilityRecorder) {
	if s.srcSymbolReachability == nil {
		s.srcSymbolReachability = map[string]ports.ReachabilityRecorder{}
	}
	s.srcSymbolReachability[purlType] = r
}

// SetJSReachability configures the optional deterministic Tier-1 JavaScript import-reachability prover.
// A dependency declared but never imported becomes not_reachable, which the export path turns into an
// OpenVEX not_affected justification. Best-effort and opt-in; nil disables it.
func (s *Service) SetJSReachability(r jsSBOMReachabilityRecorder) { s.jsReachability = r }

// SetJSSymbolReachability configures the optional deterministic TIER-2 JavaScript prover: not "is this
// package imported" but "is the affected EXPORT reached". It runs alongside Tier-1 rather than replacing
// it — a Tier-2 answer supersedes the Tier-1 judgment for the same subject under the existing
// stronger-tier-wins rule, and a subject Tier-2 cannot answer leaves the Tier-1 judgment standing.
// Best-effort and opt-in; nil disables it.
func (s *Service) SetJSSymbolReachability(r jsSBOMReachabilityRecorder) { s.jsSymbolReachability = r }

// SetCorrelation configures the optional cross-check disagreement→judgment minter. nil ⇒ no
// correlation judgments. Best-effort + opt-in: a recorder error is ignored (the scan never fails). A setter
// keeps NewService call sites unchanged.
func (s *Service) SetCorrelation(r ports.CorrelationRecorder) { s.correlation = r }

func (s *Service) SetVulnerabilityReconciler(reconciler ports.SBOMVulnerabilityReconciler) {
	s.vulnerabilityReconciler = reconciler
}

// SetTaint configures the optional deterministic taint-analysis CapSAST proposer. nil ⇒ no taint
// judgments. Best-effort + opt-in: a no-coverage/un-buildable target is ignored (the scan never fails). A
// setter keeps NewService call sites unchanged.
func (s *Service) SetTaint(t ports.TaintScanner) { s.taint = t }

// SetPythonTaint configures Python's source-only, interprocedural value-flow proposer separately from the
// legacy Go function-level scanner. Keeping independent hooks lets operators enable Python analysis without
// enabling target compilation. No-coverage parser/resolution failures remain best-effort and propose nothing.
func (s *Service) SetPythonTaint(t ports.TaintScanner) { s.pythonTaint = t }

// SetJsTaint configures the JavaScript/TypeScript source-only, interprocedural value-flow proposer. Like the
// Python hook it is independent and source-only (the synapse-ast sidecar only parses target JS), and it
// follows the same propose-only lifecycle: positive witnesses become gated CapSAST proposals while missing or
// partial coverage never becomes a clean conclusion.
func (s *Service) SetJsTaint(t ports.TaintScanner) { s.jsTaint = t }

// SetJavaTaint configures the Java source-only, interprocedural value-flow proposer. Like the JS/Python
// engines it is propose-only: positive witnesses become gated CapSAST proposals and partial coverage never
// becomes a clean conclusion. A setter keeps NewService call sites unchanged.
func (s *Service) SetJavaTaint(t ports.TaintScanner) { s.javaTaint = t }

// TaintSelection is what the operator asked for, separately from what this process could build. Without it
// the selection would be read back from the adapter, and an engine that was selected but could not be
// constructed would be indistinguishable from one nobody asked for.
//
// Supported says whether this entry point runs semantic taint at all. The CLI does not: these engines mint
// gated judgments through the propose-verify-confirm lifecycle, which needs a judgment store the CLI has
// no access to, and pattern evidence is not a substitute for semantic proof.
type TaintSelection struct {
	Supported  bool
	Go         bool
	Python     bool
	JavaScript bool
	Java       bool
}

// SetTaintSelection records the semantic-engine selection for this process. A composition root calls it
// with the configured flags whether or not it then manages to build each adapter, so an adapter that is
// absent reports as unavailable rather than as unselected. Not calling it leaves the legacy behaviour, in
// which a wired adapter is read as its own selection.
func (s *Service) SetTaintSelection(sel TaintSelection) { s.taintSelection = &sel }

// taintSelected reports whether engine was selected, and whether this entry point supports it at all.
func (s *Service) taintSelected(configured bool, pick func(TaintSelection) bool) (selected, supported bool) {
	if s.taintSelection == nil {
		return configured, true
	}
	return pick(*s.taintSelection), s.taintSelection.Supported
}

// SetGraphResolver configures the optional Go build list and graph resolver. nil ⇒
// no resolved Go edges. Best-effort + opt-in: a non-Go target / no module cache / tool error adds no edges
// and never fails the scan. A setter keeps NewService call sites unchanged.
func (s *Service) SetGraphResolver(r ports.DependencyGraphResolver) { s.graphResolver = r }

// SetGoToolchainUnavailable records a failed startup probe without scheduling a failing tool run.
func (s *Service) SetGoToolchainUnavailable() { s.goToolchainUnavailable = true }

// SetJVMReachability configures the optional coarse JVM class-reachability tagger. nil ⇒ no
// reachability tagging (components keep an empty/unknown verdict).
func (s *Service) SetJVMReachability(a ports.JVMReachabilityAnalyzer) { s.jvmReach = a }

// SetJVMReachabilityRecorder configures the optional recorder that mints the coarse JVM class-reachability
// tags as auditable Tier-1.5 judgments (feeding VEX + the SLA scorer). nil ⇒ JVM reachability stays a
// finding tag only.
func (s *Service) SetJVMReachabilityRecorder(r ports.JVMReachabilityRecorder) { s.jvmReachRecorder = r }

// SetMavenResolver configures the optional Maven transitive-tree resolver. When it also implements
// ports.MavenGraphResolver the pipeline runs `mvn dependency:tree` and folds in the dependency edges; nil ⇒
// Maven projects are scanned from pom.xml only (direct deps, managed versions UNKNOWN, no transitive
// tree → under-reports, flagged INCOMPLETE). Best-effort + opt-in: a non-Maven target / missing mvn /
// resolution error leaves the SBOM unchanged and never fails the scan.
func (s *Service) SetMavenResolver(r ports.MavenResolver) { s.mavenResolver = r }

// SetGradleResolver configures the optional Gradle transitive-tree resolver (`gradle dependencies`). nil
// ⇒ Gradle projects are scanned from the build script only (direct deps, often versionless, no transitive
// tree → under-reports, flagged INCOMPLETE). Best-effort + opt-in: a non-Gradle target / missing gradle /
// resolution error leaves the SBOM unchanged and never fails the scan.
func (s *Service) SetGradleResolver(r ports.GradleResolver) { s.gradleResolver = r }

// SetNPMResolver configures the optional npm resolver (`npm install --package-lock-only`), which resolves
// a package.json that has no committed lockfile into a pinned pkg:npm tree. nil ⇒ disabled.
func (s *Service) SetNPMResolver(r ports.NPMResolver) { s.npmResolver = r }

// AddManifestResolver registers a lockfile-less manifest resolver (composer/gem/poetry/...). Several may
// be added; each runs best-effort and no-ops when its manifest is absent or already locked.
func (s *Service) AddManifestResolver(r ports.ManifestResolver) {
	if r != nil {
		s.manifestResolvers = append(s.manifestResolvers, r)
	}
}

// mergeResolvedJVM folds a resolver's transitive pkg:maven tree into doc and dedups by identity. Shared by
// the Maven + Gradle resolvers (both emit Maven coordinates). No-op on an empty resolved set – with nothing
// authoritative to substitute, syft's view (including any target/ jars, then the only version source) is
// left intact rather than zeroed out.
//
// completeScopes selects how much of syft's pkg:maven view the resolved tree supersedes:
//
// true (Maven): `mvn dependency:list` enumerates ALL non-test scopes (compile/provided/runtime/system),
// so the resolved set is a complete view of the shipped deps. Drop syft's ENTIRE pkg:maven view –
// including the concretely-versioned jars syft catalogs from a built target/ dir. That last case is the
// real hazard: a Spring Boot fat jar re-lists every dependency as a nested BOOT-INF/lib jar, so a
// from-source scan of an already-built project counts each dependency twice (observed 162 real deps →
// 235 components) and emits UNKNOWN-license noise for the nested jars that lack POM metadata.
// false (Gradle): `gradle dependencies` resolves only runtimeClasspath, which OMITS compileOnly/
// provided/annotationProcessor. Dropping all pkg:maven would silently discard actionable provided/
// compileOnly jars syft cataloged from a built build/ dir (development scope is NOT background). So drop
// only syft's unversioned pom placeholders (superseded by the resolved versions); keep versioned jars
// the runtimeClasspath tree never queried. (Broadening Gradle to also resolve compileClasspath is the
// follow-up that would let it use the complete-scope path too.)
func mergeResolvedJVM(doc *sbom.SBOM, resolved []sbom.Component, completeScopes bool) {
	if len(resolved) == 0 {
		return
	}
	kept := make([]sbom.Component, 0, len(doc.Components))
	for _, c := range doc.Components {
		if strings.HasPrefix(c.PURL, "pkg:maven/") && (completeScopes || !sbom.IsResolvedVersion(c.Version)) {
			continue // resolver owns (this slice of) the JVM tree; drop the redundant syft entries
		}
		kept = append(kept, c)
	}
	doc.Components = sbom.DedupeComponents(append(kept, resolved...))
}

// mergeResolvedDeps replaces the generator's dependency edges with a resolver's authoritative tree, so
// PathToRoot / IsDirect / IntroducedBy / PackageGraph.Reach run over the resolved graph rather than the
// generator's (which for a manifest-only scan has no transitive edges at all). The resolver owns every
// PURL type it emitted an edge for; edges of any other ecosystem are kept. No-op on an empty resolved
// edge set, so a components-only resolver leaves the graph untouched.
func mergeResolvedDeps(doc *sbom.SBOM, resolved []sbom.Dependency) {
	if len(resolved) == 0 {
		return
	}
	owned := make(map[string]struct{}, 2)
	for _, d := range resolved {
		if t := purlType(d.Ref); t != "" {
			owned[t] = struct{}{}
		}
	}
	kept := make([]sbom.Dependency, 0, len(doc.Dependencies))
	for _, d := range doc.Dependencies {
		if _, ok := owned[purlType(d.Ref)]; ok {
			continue // the resolver owns this ecosystem's subgraph
		}
		kept = append(kept, d)
	}
	doc.Dependencies = append(kept, resolved...)
}

// mergeResolvedNPM folds an npm resolver's pinned pkg:npm tree into doc. Like the Gradle path it drops
// only the generator's UNVERSIONED npm placeholders (a lockfile-less package.json yields range-declared,
// version-less entries) and keeps any concretely-versioned npm components, then adds the resolved tree and
// dedups by identity. No-op on an empty resolved set.
func mergeResolvedNPM(doc *sbom.SBOM, resolved []sbom.Component) {
	if len(resolved) == 0 {
		return
	}
	kept := make([]sbom.Component, 0, len(doc.Components))
	for _, c := range doc.Components {
		if strings.HasPrefix(c.PURL, "pkg:npm/") && !sbom.IsResolvedVersion(c.Version) {
			continue // resolver owns the versioned npm tree; drop the redundant unversioned placeholders
		}
		kept = append(kept, c)
	}
	doc.Components = sbom.DedupeComponents(append(kept, resolved...))
}

// mergeResolvedManifest folds a lockfile-less manifest resolver's pinned tree into doc. It drops the
// generator's UNVERSIONED components of the SAME ecosystem(s) as the resolved set (e.g. the range-declared
// placeholders a composer.json/Gemfile/pyproject.toml yields), keeps concretely-versioned ones, then adds
// the resolved tree and dedups by PURL. The ecosystem is derived from the resolved components' PURL type
// (pkg:composer/, pkg:gem/, pkg:pypi/, ...), so it is generic across resolvers. No-op on an empty set.
func mergeResolvedManifest(doc *sbom.SBOM, resolved []sbom.Component) {
	if len(resolved) == 0 {
		return
	}
	prefixes := map[string]bool{}
	for _, c := range resolved {
		if i := strings.IndexByte(c.PURL, '/'); i > 0 {
			prefixes[c.PURL[:i+1]] = true // e.g. "pkg:composer/"
		}
	}
	kept := make([]sbom.Component, 0, len(doc.Components))
	for _, c := range doc.Components {
		drop := false
		for p := range prefixes {
			if strings.HasPrefix(c.PURL, p) && !sbom.IsResolvedVersion(c.Version) {
				drop = true
				break
			}
		}
		if !drop {
			kept = append(kept, c)
		}
	}
	doc.Components = sbom.DedupeComponents(append(kept, resolved...))
}

// SetSBOMCrossCheck configures the SBOM-producer cross-check: a SECOND SBOM producer plus
// the disagreement→judgment recorder. nil either ⇒ no cross-check. Best-effort and enabled by default at the
// composition root (SYNAPSE_SBOM_CROSSCHECK_ENABLED defaults true): the 2nd producer
// runs only for the cross-check and a failure is ignored (the scan never fails). A setter keeps NewService
// call sites unchanged.
func (s *Service) SetSBOMCrossCheck(producer ports.SBOMGenerator, r ports.SBOMCrossCheckRecorder) {
	s.sbomGen2, s.sbomCrossCheck = producer, r
}

// NewService wires the SCA use case. minSeverity is the lowest vuln severity that
// is promoted to a finding; timeout bounds a single scan (0 disables).
func NewService(
	engagements ports.EngagementRepository,
	findings ports.FindingRepository,
	scans ports.ScanRepository,
	results ports.ScanResultStore,
	jobs ports.ScanJobStore,
	runs ports.ScanRunStore,
	ev *evidenceuc.Service,
	ids ports.IDGenerator,
	prov ports.Provenance,
	clock ports.Clock,
	audit ports.AuditLogger,
	minSeverity shared.Severity,
	timeout time.Duration,
	a ports.Acquirer,
	d ports.LanguageDetector,
	s ports.SBOMGenerator,
	sources []ports.DetectionSource,
	r ports.RiskEnricher,
	l ports.LicenseScanner,
	le ports.LicenseEnricher,
) *Service {
	svc := &Service{
		engagements: engagements, findings: findings, scans: scans, results: results, jobs: jobs, runs: runs, evidence: ev, ids: ids, prov: prov, clock: clock, audit: audit,
		minSeverity: minSeverity, timeout: timeout, projectAnalysisCompletionTimeout: completionTimeout(timeout), acquirer: a,
		detector: d, sbomGen: s, sources: sources, riskEnricher: r, licScan: l, licEnricher: le,
		fpTriageMaxFindings:  defaultFPTriageMaxFindings,
		fpTriageIndependence: ports.AIIndependenceModelFamily,
		fpTriageAlerts:       defaultAITriageAlertPolicy(),
	}
	// Build the shared execution guard from the service's own scope/clock/audit
	// deps, so every scan is gated + audited through the one chokepoint recon will
	// also use. NewService keeps its (no-error) signature to avoid churn at
	// the 20-param composition root; the guard's only failure mode is a nil dep, and
	// a nil guard FAILS CLOSED – gateAndAudit returns ErrValidation so no scan runs
	// (defended + tested). Revisit if NewService gains an error return.
	if g, err := execution.NewGuard(engagements, clock, audit); err == nil {
		svc.guard = g
	}
	return svc
}

func completionTimeout(timeout time.Duration) time.Duration {
	if timeout > 0 {
		return timeout
	}
	return time.Minute
}

// ScanResult is the aggregate output of an SCA scan.
type ScanResult struct {
	// notificationSummary is captured before cache composition. The terminal scan
	// job must describe this execution, never findings inherited from LatestResult.
	notificationSummary notification.ScanSummary
	licenseFactsSHA256  string
	// Assigned by the durable worker, never decoded from imported results.
	WebhookContext *projectanalysis.CIContext `json:"-"`
	// Fork metadata is used for the baseline but cannot trigger forge writes.
	WebhookFork  bool   `json:"-"`
	Target       string `json:"target"`
	SourceRef    string `json:"source_ref,omitempty"`
	SourceCommit string `json:"source_commit,omitempty"`
	ScanMode     string `json:"scan_mode"`
	// ExecutionMode describes this invocation. ScanMode may become "full" after
	// cache composition, so it cannot describe what engines actually ran.
	ExecutionMode           string                  `json:"execution_mode"`
	IncludesPreviousResults bool                    `json:"includes_previous_results,omitempty"`
	EngineOutcomes          []scanrun.EngineOutcome `json:"engine_outcomes,omitempty"`
	EngineCoverage          scanrun.EngineCoverage  `json:"engine_coverage"`
	plannedEngines          []scanrun.EngineOutcome
	Languages               []ports.DetectedLanguage `json:"languages"`
	SBOM                    *sbom.SBOM               `json:"sbom"`
	// Image carries container-image metadata (manifest digest, platform, ordered layer
	// stack with base-image classification) for image scans; nil otherwise. Every vuln on
	// an image is also attributed to its layer (Vulnerability.Layer*) – Epic D.
	Image *sbom.ImageInfo `json:"image,omitempty"`
	// Distro is the captured OS distribution (from OS-package PURLs) + its End-of-Life verdict;
	// nil when the target has no OS packages. An EOL distro receives no security updates – a
	// first-class posture signal for a container/host scan (Epic E).
	Distro            *distro.Status                `json:"distro,omitempty"`
	Vulnerabilities   []vulnerability.Vulnerability `json:"vulnerabilities"`
	Licenses          []ports.LicenseFinding        `json:"licenses"`
	ComponentLicenses []ComponentLicenseAudit       `json:"component_licenses"`
	Findings          []finding.Finding             `json:"findings"`
	// SLAs is populated only when SLA governance is enabled. Each entry joins immutable scoring
	// provenance with the separately human-owned remediation lifecycle.
	SLAs []sla.View `json:"slas,omitempty"`
	// MinSeverity + VulnsBelowThreshold make the severity floor VISIBLE: every detected vuln is
	// kept in Vulnerabilities, but only those at/above MinSeverity become promoted Findings.
	// VulnsBelowThreshold counts the detected-but-not-promoted vulns so a raised floor can never
	// silently hide them ("no silent gap"). Default floor = info ⇒ this is 0 (everything promoted).
	MinSeverity         shared.Severity `json:"min_severity"`
	VulnsBelowThreshold int             `json:"vulns_below_threshold"`
	// UnfixedSuppressed counts vulns not promoted ONLY because --ignore-unfixed is on and they
	// have no available fix (they remain in Vulnerabilities) – surfaced so it's never silent.
	UnfixedSuppressed int `json:"unfixed_suppressed"`
	// SourceWarnings flags a configured detection source that did NOT run (e.g. the Grype
	// binary/DB is missing), so a silently-degraded source can't masquerade as "0 vulns / clean".
	SourceWarnings     []string             `json:"source_warnings,omitempty"`
	UnreadableCoverage []UnreadableCoverage `json:"unreadable_coverage,omitempty"`
	// WithheldAdvisories lists every scanned package version named by a record the advisory catalog
	// withheld, with the record's source identity and how its ranges relate to the version.
	WithheldAdvisories []ports.WithheldAdvisoryNotice `json:"withheld_advisories,omitempty"`
	// IaCUnprocessedInputs names each Helm chart and Kustomize overlay the scan's renderer did not process,
	// with the reason recorded at scan time. It is stored with the result, so reopening the result after a
	// helper is installed or removed still shows the original coverage. Capped at
	// ports.MaxMisconfigUnprocessedInputs; the iac engine outcome counts stay the exact totals.
	IaCUnprocessedInputs []ports.MisconfigUnprocessedInput `json:"iac_unprocessed_inputs,omitempty"`
	// ScanID is the sealed evidence link of the run that produced this result. An async scan seals under its
	// job ID, so a reader can tell whether a cached result belongs to the job it is showing; a failed
	// best-effort cache write would otherwise leave an older run's result beside a newer job. It is set after
	// sealing and is not part of the sealed content.
	ScanID string `json:"scan_id,omitempty"`
	// RiskUnavailable names each risk feed the scan needed but could not read, with the cause class
	// ("kev": "http 403"). Absent when every needed feed was read, so a consumer can tell "the catalogue
	// had no match" (risk_matches.kev == 0) from "the catalogue was never consulted".
	RiskUnavailable map[string]string `json:"risk_unavailable,omitempty"`
	// AnalysisCoverage makes semantic-analysis negative-proof coverage explicit. A partial analyzer can
	// still produce positive witnesses, but an empty result must not be interpreted as clean.
	AnalysisCoverage []ports.AnalysisCoverage `json:"analysis_coverage,omitempty"`
	// ResultAccounting says, per bounded engine, how much input was evaluated and how many results were
	// retained or omitted, so a capped result is never read as the whole answer.
	ResultAccounting []ResultAccounting `json:"result_accounting,omitempty"`
	// SASTLanguageCoverage separates file admission from property evaluation per source language. A
	// language whose files were admitted but that no language-specific security rule evaluated reads as
	// unsupported, so a zero-finding result there is never mistaken for a completed evaluation.
	SASTLanguageCoverage []ports.SASTLanguageCoverage `json:"sast_language_coverage,omitempty"`
	// SuppressedFindings marks findings accepted by the repo's .synapseignore policy. The findings REMAIN in
	// Findings (reported, persisted, evidence-sealed – never hidden); this is only an accepted-risk
	// annotation a CI --fail-on gate consults to exempt them. Acceptance suppresses the GATE, not visibility.
	SuppressedFindings []SuppressedFinding `json:"suppressed_findings,omitempty"`
	// ExpiredSuppressions lists .synapseignore rule ids that have lapsed, surfaced so accepted risk gets
	// revisited rather than lingering – an expired rule no longer suppresses, so its finding re-surfaces.
	ExpiredSuppressions []string `json:"expired_suppressions,omitempty"`
	// MalformedSuppressions lists .synapseignore rule ids whose expiry could not be parsed; fail-safe, they
	// do NOT suppress (a date typo must not become a permanent silent acceptance) and are surfaced to fix.
	MalformedSuppressions []string `json:"malformed_suppressions,omitempty"`
	// Compliance is the owned AppSec-baseline benchmark re-projected onto this scan's findings (per-control
	// PASS/FAIL, LLM-free); nil unless compliance is enabled. Computed over ALL findings (an accepted-risk
	// finding still fails its control – compliance reflects what is present, not the CI-gate decision).
	Compliance *compliance.Report `json:"compliance,omitempty"`
	// NeedsVerification lists vuln findings the precise detection-priority quarantined as lower-confidence
	// (single uncorroborated source, non-KEV): still reported + sealed, but exempt from the --fail-on gate.
	// nil in comprehensive mode. Recall is retained; only the lower-confidence set is separated.
	NeedsVerification        []NeedsVerifyFinding     `json:"needs_verification,omitempty"`
	ToolVersions             map[string]string        `json:"tool_versions"`
	VulnDBSnapshot           string                   `json:"vuln_db_snapshot"`
	Completeness             ports.Completeness       `json:"completeness"`
	LicenseCoverage          sbom.LicenseCoverage     `json:"license_coverage"`
	LicenseCoverageBreakdown LicenseCoverageBreakdown `json:"license_coverage_breakdown"`
	Manifest                 ports.ScanManifest       `json:"manifest"`
	RiskMatches              map[string]int           `json:"risk_matches"` // kev/epss match counts (diagnostic)
	FindingQuality           FindingQuality           `json:"finding_quality"`
	CodeQuality              *codequality.Report      `json:"code_quality,omitempty"`
	LineCoverage             *measure.CoverageReport  `json:"line_coverage,omitempty"`
	Gate                     qualitygate.Gate         `json:"-"`
	// Coverage is the per-ecosystem component tally: components + resolved-version counts per
	// ecosystem, so a thin / partially-resolved ecosystem is VISIBLE rather than hidden behind the single
	// global Completeness number ("no silent gap").
	Coverage []sbom.EcosystemCoverage `json:"coverage"`
	// SBOMQuality scores the produced SBOM against the NTIA minimum elements + semantic-quality checks –
	// how well the components are DESCRIBED (supplier, unique id, checksum, license, dependency graph, ...),
	// distinct from Completeness (which judges scan COVERAGE). Surfaced so a thin, hard-to-share, or
	// non-regulation-minimum SBOM is a visible signal rather than a silent assumption. A consumer gates on
	// len(.Elements) > 0 (a nil-SBOM / recon-only run leaves it zero-valued = "not computed", not "graded 0"),
	// and any hard pass/fail gate keys off .NTIAMet / .NTIAScore, never the blended .Score.
	SBOMQuality sbom.QualityReport `json:"sbom_quality"`
	// ReproDigest is a stable content fingerprint of the reproducible output: same target + pinned
	// producer + pinned advisory/DB snapshot ⇒ same digest. Excludes timestamps + per-run metadata.
	ReproDigest string                 `json:"repro_digest"`
	DebugEvents []ports.ScanDebugEvent `json:"debug_events"`
	// AITriage holds optional LLM false-positive critiques plus the deterministic policy decision for each
	// finding. SuspectedFP is advisory; only GateExempt=true may affect a CI/project gate, and that requires
	// distinct-model consensus plus clearance of the high-risk human-review floor. Findings are never
	// deleted. The complete array is sealed into the scan evidence link.
	AITriage []ports.AICritique `json:"ai_triage,omitempty"`
	// AITriageBudget makes the bounded AI coverage explicit. AttemptedFindings were submitted to the
	// triager even when a provider error produced no critique; SkippedFindings never enter an LLM and
	// remain gating. nil means AI triage did not run for any eligible finding.
	AITriageBudget *AITriageBudget `json:"ai_triage_budget,omitempty"`
	// AITriageTelemetry contains source-free request, latency, provider outcome, token, cost, consensus,
	// and exemption observations for this scan. It is sealed with the policy decision.
	AITriageTelemetry *ports.FPTriageTelemetry `json:"ai_triage_telemetry,omitempty"`
	AITriageAlerts    []AITriageAlert          `json:"ai_triage_alerts,omitempty"`
	// SourceCapture is analysis-owned source availability metadata. Content is held by
	// ProjectSourceArtifactStore, never embedded in this scan result.
	SourceCapture *projectanalysis.SourceCapture `json:"source_capture,omitempty"`
	// Comparison is persisted scan-time Git metadata and base artifact inventory.
	// It is empty or unavailable for non-Git/first analyses.
	Comparison       projectanalysis.Comparison   `json:"comparison,omitempty"`
	LiteralDiffPaths bool                         `json:"-"`
	FileChanges      []projectanalysis.FileChange `json:"file_changes,omitempty"`
}

// SuspectedFPKeys returns advisory model opinions. Consumers MUST NOT use this set to authorize a gate
// exemption; use AIGateExemptKeys, whose values have passed the deterministic P0 policy.
func (r *ScanResult) SuspectedFPKeys() map[string]bool {
	out := map[string]bool{}
	for _, c := range r.AITriage {
		if c.SuspectedFP {
			out[strings.TrimSpace(c.DedupKey)] = true
		}
	}
	return out
}

// AIGateExemptKeys returns only AI critiques that the server-owned policy authorized to affect a gate.
func (r *ScanResult) AIGateExemptKeys() map[string]bool {
	return r.aiGateExemptKeys(r.Findings)
}

// AIGateExemptions returns export-safe metadata only for decisions that still pass the complete
// server-owned authorization check. Consumers must use this projection instead of trusting persisted
// GateExempt flags directly; severity/profile changes and forged or stale decisions fail closed here.
func (r *ScanResult) AIGateExemptions() map[string]ports.AIGateExemption {
	return r.aiGateExemptions(r.Findings)
}

func (r *ScanResult) aiGateExemptions(items []finding.Finding) map[string]ports.AIGateExemption {
	findings := make(map[string]finding.Finding, len(items))
	for _, item := range items {
		if key := strings.TrimSpace(item.DedupKey); key != "" {
			findings[key] = item
		}
	}
	out := map[string]ports.AIGateExemption{}
	for _, critique := range r.AITriage {
		key := strings.TrimSpace(critique.DedupKey)
		item, found := findings[key]
		if !authorizedAIGateExemption(critique, item, found) {
			continue
		}
		out[key] = ports.AIGateExemption{
			DedupKey:      key,
			PolicyVersion: critique.PolicyVersion,
			PolicyReason:  critique.PolicyReason,
		}
	}
	return out
}

// aiGateExemptKeys revalidates decisions against the exact finding view a gate will consume. Project
// quality profiles may overlay severity, so using r.Findings here could exempt a finding the tenant
// deliberately escalated to High/Critical.
func (r *ScanResult) aiGateExemptKeys(items []finding.Finding) map[string]bool {
	out := map[string]bool{}
	findings := make(map[string]finding.Finding, len(items))
	for _, item := range items {
		if key := strings.TrimSpace(item.DedupKey); key != "" {
			findings[key] = item
		}
	}
	for _, c := range r.AITriage {
		key := strings.TrimSpace(c.DedupKey)
		item, found := findings[key]
		if authorizedAIGateExemption(c, item, found) {
			out[key] = true
		}
	}
	return out
}

func authorizedAIGateExemption(c ports.AICritique, item finding.Finding, found bool) bool {
	return !c.Shadow && c.GateExempt &&
		c.PolicyVersion == aiTriagePolicyVersion &&
		c.PolicyReason == aiPolicyVerifiedConsensus &&
		hasVerifiedConsensus(c) &&
		found && humanReviewFloor(item) == "" && isFPTriageEligible(item)
}

// AIWouldGateExemptKeys returns shadow observations that passed every enforced-policy check except the
// rollout-mode switch. This set is for evaluation/observability only and MUST NOT authorize a gate.
func (r *ScanResult) AIWouldGateExemptKeys() map[string]bool {
	return r.aiWouldGateExemptKeys(r.Findings)
}

func (r *ScanResult) aiWouldGateExemptKeys(items []finding.Finding) map[string]bool {
	out := map[string]bool{}
	findings := make(map[string]finding.Finding, len(items))
	for _, item := range items {
		if key := strings.TrimSpace(item.DedupKey); key != "" {
			findings[key] = item
		}
	}
	for _, c := range r.AITriage {
		key := strings.TrimSpace(c.DedupKey)
		item, found := findings[key]
		if c.Shadow && c.WouldGateExempt && !c.GateExempt &&
			c.PolicyVersion == aiTriagePolicyVersion && c.PolicyReason == aiPolicyShadowMode &&
			hasVerifiedConsensus(c) && found && humanReviewFloor(item) == "" && isFPTriageEligible(item) {
			out[key] = true
		}
	}
	return out
}

// AIReviewRequiredKeys returns suspected false positives held in the human-review floor.
func (r *ScanResult) AIReviewRequiredKeys() map[string]bool {
	out := map[string]bool{}
	for _, c := range r.AITriage {
		if c.ReviewRequired {
			if key := strings.TrimSpace(c.DedupKey); key != "" {
				out[key] = true
			}
		}
	}
	return out
}

// GateExemptKeys returns retain-and-mark findings excluded from a Project quality gate.
func (r *ScanResult) GateExemptKeys(items []finding.Finding) map[string]bool {
	exempt := map[string]bool{}
	for _, keys := range []map[string]bool{r.SuppressedKeys(), r.NeedsVerifyKeys(), r.aiGateExemptKeys(items)} {
		for key := range keys {
			if key = strings.TrimSpace(key); key != "" {
				exempt[key] = true
			}
		}
	}
	for _, item := range items {
		key := finding.Identity(item)
		if key == "" {
			continue
		}
		if item.Class == finding.ClassFirstPartyHistoric || item.Impact == vulnerability.ImpactBackground || sbom.IsBackgroundScope(item.Scope) ||
			item.Status == finding.StatusFalsePos || item.Status == finding.StatusRemediated {
			exempt[key] = true
		}
	}
	return exempt
}

// isFPTriageEligible is shared by candidate selection and the authorization re-check. Secrets are
// deliberately excluded: even a redacted finding description cannot make the surrounding raw source
// snippet safe to send to an external model.
func isFPTriageEligible(f finding.Finding) bool {
	if f.Class != finding.ClassFirstParty || f.Scope != sbom.ScopeProduction ||
		f.Kind == finding.KindSecret || hasCredentialCWE(f.CWE) {
		return false
	}
	return f.Kind == finding.KindSAST || f.Kind == finding.KindMisconfig
}

// fpTriageCandidates selects production-scope first-party SAST/misconfig findings worth an LLM
// critique. Background findings are already gate-exempt deterministically; SCA findings are DB-backed
// facts; secret source context must never enter an LLM transcript.
func fpTriageCandidates(fs []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		if isFPTriageEligible(f) {
			out = append(out, f)
		}
	}
	return out
}

const (
	ScanModeFull            = "full"
	ScanModeVulnerabilities = "vulnerabilities"
	ScanModeLicenses        = "licenses"
)

const (
	// DetectionComprehensive is the default: every detected vulnerability at/above the floor is an
	// actionable finding (current behavior). DetectionPrecise raises the ACTIONABLE bar – a single-source,
	// uncorroborated, non-KEV vulnerability finding is quarantined into a needs-verify queue (still reported
	// + evidence-sealed, just exempt from the --fail-on gate) rather than dropped, so recall is retained
	// with the lower-confidence set clearly separated. KEV + multi-source findings are never quarantined.
	DetectionComprehensive = "comprehensive"
	DetectionPrecise       = "precise"
)

type ScanOptions struct {
	// The digest verifies the input bytes. The ID distinguishes identical
	// uploads when publishing a stored license job's cache.
	ImportedSBOMSHA256 string `json:"imported_sbom_sha256,omitempty"`
	importedSBOMID     shared.ID
	// Authenticated SCM metadata persisted through the internal queue.
	WebhookContext *projectanalysis.CIContext `json:"webhook_context,omitempty"`
	Mode           string                     `json:"mode"`
	// PolicyDir overrides where the repo-committed accepted-risk policy (.synapseignore / OpenVEX) is read
	// from. Empty ⇒ the scanned workspace (ws.Dir), correct for a source/repo scan where the policy travels
	// with the code. For an IMAGE scan the workspace is the materialized image, which does NOT carry the
	// operator's CI-repo governance, so the CLI sets this to the invocation CWD (the checked-out repo).
	PolicyDir string `json:"policy_dir,omitempty"`
	// DetectionPriority selects comprehensive (default) or precise; see the Detection* consts.
	DetectionPriority string `json:"detection_priority,omitempty"`
	CodeQuality       bool   `json:"code_quality,omitempty"`
	// NoBuildExecution disables package-manager/build-system commands for
	// untrusted fork pull requests while retaining static source/SBOM analysis.
	NoBuildExecution bool `json:"no_build_execution,omitempty"`
	ProjectAnalysis  bool `json:"project_analysis,omitempty"`
	// ProjectAnalysisID is assigned after the durable job is created. It is not
	// caller input and binds captured artifacts to the immutable analysis snapshot.
	ProjectAnalysisID string                  `json:"project_analysis_id,omitempty"`
	LineCoverage      *measure.CoverageReport `json:"line_coverage,omitempty"`
	Gate              qualitygate.Gate        `json:"gate,omitempty"`
}

func normalizeScanOptions(opts ScanOptions) (ScanOptions, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = ScanModeFull
	}
	switch mode {
	case ScanModeFull, ScanModeVulnerabilities, ScanModeLicenses:
		opts.Mode = mode
	default:
		return ScanOptions{}, fmt.Errorf("%w: unknown scan mode %q", shared.ErrValidation, opts.Mode)
	}
	prio := strings.ToLower(strings.TrimSpace(opts.DetectionPriority))
	if prio == "" {
		prio = DetectionComprehensive
	}
	switch prio {
	case DetectionComprehensive, DetectionPrecise:
		opts.DetectionPriority = prio
		return opts, nil
	default:
		return ScanOptions{}, fmt.Errorf("%w: unknown detection priority %q (want comprehensive|precise)", shared.ErrValidation, opts.DetectionPriority)
	}
}

func NormalizeScanOptions(opts ScanOptions) (ScanOptions, error) { return normalizeScanOptions(opts) }

const maxGateFileBytes = 1 << 20

func readGateFile(root string) ([]byte, error) {
	path := filepath.Join(root, ".synapse-gate.yaml")
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat project quality gate: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxGateFileBytes {
		return nil, fmt.Errorf("%w: project quality gate is not a regular file within %d bytes", shared.ErrValidation, maxGateFileBytes)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- fixed basename under the acquired workspace
	if err != nil {
		return nil, fmt.Errorf("read project quality gate: %w", err)
	}
	return data, nil
}

func (o ScanOptions) scansVulnerabilities() bool {
	return o.Mode == ScanModeFull || o.Mode == ScanModeVulnerabilities
}

func (o ScanOptions) scansLicenses() bool {
	return o.Mode == ScanModeFull || o.Mode == ScanModeLicenses
}

type ComponentLicenseAudit struct {
	Component          string               `json:"component"`
	Version            string               `json:"version"`
	VersionStatus      string               `json:"version_status"`
	PURL               string               `json:"purl"`
	Scope              string               `json:"scope"`
	Location           string               `json:"location"`
	Locations          []string             `json:"locations,omitempty"`
	DependencyType     string               `json:"dependency_type"`
	EvidenceStatus     string               `json:"evidence_status"`
	RawLicense         string               `json:"raw_license"`
	License            string               `json:"license"`
	DetectedExpression string               `json:"detected_expression"`
	Category           sbom.LicenseCategory `json:"category"`
	Verdict            ports.LicenseVerdict `json:"verdict"`
	OptionSeverity     string               `json:"option_severity"`
	EffectiveSeverity  string               `json:"effective_severity"`
	PolicyRuleID       string               `json:"policy_rule_id"`
	RecommendedChoice  string               `json:"recommended_choice"`
	SelectionReason    string               `json:"selection_reason"`
	Source             string               `json:"source"`
	Confidence         string               `json:"confidence"`
	UnknownReason      string               `json:"unknown_reason"`
	// Notices lists the license files behind this row with the folder each one covers. A notice
	// with a scope applies only to that folder of the package, not to the package as a whole.
	Notices []LicenseNotice `json:"notices,omitempty"`
}

// LicenseNotice is one license file recorded for a component: its workspace path and, for a
// notice below the package root, the folder it covers.
type LicenseNotice struct {
	License string `json:"license"`
	Path    string `json:"path"`
	Scope   string `json:"scope,omitempty"`
}

// licenseNotices returns the recorded license files for one license value, or every recorded
// file when value is empty.
func licenseNotices(c sbom.Component, value string) []LicenseNotice {
	var out []LicenseNotice
	for _, e := range c.LicenseEvidence {
		if e.Source != sbom.LicenseSourceLicenseFile || e.Path == "" {
			continue
		}
		license := e.Value
		if e.Expression != "" {
			license = e.Expression
		}
		if value != "" && e.Value != value && e.Expression != value {
			continue
		}
		out = append(out, LicenseNotice{License: license, Path: e.Path, Scope: e.Scope})
	}
	return out
}

type LicenseCoverageBreakdown struct {
	ByScope           map[string]sbom.LicenseCoverage `json:"by_scope"`
	ByEcosystem       map[string]sbom.LicenseCoverage `json:"by_ecosystem"`
	ProductionUnknown int                             `json:"production_unknown"`
}

type scanDebugTrace struct {
	events   []ports.ScanDebugEvent
	onUpdate func([]ports.ScanDebugEvent)
}

func newScanDebugTrace(onUpdate func([]ports.ScanDebugEvent)) *scanDebugTrace {
	return &scanDebugTrace{events: []ports.ScanDebugEvent{}, onUpdate: onUpdate}
}

func (t *scanDebugTrace) start(stage, step, tool, message string, counts map[string]int) int {
	event := ports.ScanDebugEvent{
		Stage: stage, Step: step, Tool: tool, Message: message,
		Status: ports.ScanDebugRunning, Counts: counts, StartedAt: time.Now().UTC(),
	}
	t.events = append(t.events, event)
	t.publish()
	return len(t.events) - 1
}

func (t *scanDebugTrace) succeed(idx int, message string, counts map[string]int) {
	t.finish(idx, ports.ScanDebugSucceeded, message, counts, "")
}

func (t *scanDebugTrace) fail(idx int, err error) {
	t.finish(idx, ports.ScanDebugFailed, "", nil, truncateErr(err))
}

func (t *scanDebugTrace) finish(idx int, status ports.ScanDebugStatus, message string, counts map[string]int, errText string) {
	if idx < 0 || idx >= len(t.events) {
		return
	}
	finished := time.Now().UTC()
	event := &t.events[idx]
	event.Status = status
	event.FinishedAt = &finished
	event.DurationMS = finished.Sub(event.StartedAt).Milliseconds()
	if event.DurationMS < 0 {
		event.DurationMS = 0
	}
	if message != "" {
		event.Message = message
	}
	if counts != nil {
		event.Counts = counts
	}
	event.Error = errText
	t.publish()
}

func (t *scanDebugTrace) snapshot() []ports.ScanDebugEvent {
	out := make([]ports.ScanDebugEvent, len(t.events))
	copy(out, t.events)
	return out
}

func (t *scanDebugTrace) publish() {
	if t.onUpdate != nil {
		t.onUpdate(t.snapshot())
	}
}

func countComponents(doc *sbom.SBOM) int {
	if doc == nil {
		return 0
	}
	return len(doc.Components)
}

// mergeComponents adds owned rootfs-cataloged components (OS packages from dpkg/apk, plus installed Go/Python
// packages) not already present, so owned cataloging fills the gap under the owned producer WITHOUT
// duplicating what the generator already cataloged from the image. Go uses its case-sensitive PURL.
// For other packages the dedup key is PURL-type + lowercased
// name@version + arch: including the type prevents a same name@version component in a DIFFERENT ecosystem
// (which a hostile image could plant) from masking another's advisories, and including the arch keeps a
// multiarch pair (libc6:amd64 + :i386, same version) distinct – while still matching the generator's own
// same-type+arch entry so it is not double-counted. Returns the number added.
func mergeComponents(doc *sbom.SBOM, extra []sbom.Component) int {
	if doc == nil || len(extra) == 0 {
		return 0
	}
	key := func(c sbom.Component) string {
		kind := purlType(c.PURL)
		if kind == "golang" {
			return c.PURL
		}
		return kind + "|" + strings.ToLower(c.Name) + "@" + c.Version + "|" + purlArch(c.PURL)
	}
	type originEvidence struct {
		verified   sbom.Component
		hasSigned  bool
		hasUnknown bool
	}
	origins := make(map[string]originEvidence)
	for _, c := range extra {
		if purlType(c.PURL) != "rpm" {
			continue
		}
		k := key(c)
		evidence := origins[k]
		if sbom.VerifiedRPMOrigin(c) == "rhel-base" {
			evidence.verified, evidence.hasSigned = c, true
		} else {
			evidence.hasUnknown = true
		}
		origins[k] = evidence
	}
	have := make(map[string][]int, len(doc.Components))
	for i, c := range doc.Components {
		have[key(c)] = append(have[key(c)], i)
	}
	added := 0
	for _, c := range extra {
		k := key(c)
		evidence := origins[k]
		if indices, exists := have[k]; exists {
			admitted := false
			for _, i := range indices {
				dst := &doc.Components[i]
				if len(c.GoBinaryOccurrences) > 0 && purlType(c.PURL) == "golang" && dst.DeclaredEvidence == nil && c.DeclaredEvidence == nil {
					// Locations can coincide only after rebasing. Collapse them with the layer join.
					dst.GoBinaryOccurrences = append(dst.GoBinaryOccurrences, c.GoBinaryOccurrences...)
					if dst.Location == "" && dst.LayerID == "" {
						dst.Location = c.Location
					}
				}
				if evidence.hasSigned && evidence.hasUnknown {
					// Two installed RPM headers claim the same package identity but
					// only one proves base origin. Neither may borrow its proof.
					doc.Components[i] = sbom.WithVerifiedRPMOrigin(doc.Components[i], "")
				} else if evidence.hasSigned {
					doc.Components[i] = sbom.TransferVerifiedRPMOrigin(doc.Components[i], evidence.verified)
					admitted = admitted || sbom.VerifiedRPMOrigin(doc.Components[i]) == "rhel-base" &&
						sbom.DistroEcosystemForComponent(doc.Components[i]) == "Red Hat:7"
				}
			}
			if evidence.hasSigned && !evidence.hasUnknown && !admitted {
				// A prior producer can use the same name, version, and arch with
				// an incompatible distro PURL. Keep its unsupported inventory
				// entry, but also retain the independently proven installed RPM.
				have[k] = append(have[k], len(doc.Components))
				doc.Components = append(doc.Components, evidence.verified)
				added++
			}
			continue
		}
		component := c
		if evidence.hasSigned && evidence.hasUnknown {
			component = sbom.WithVerifiedRPMOrigin(component, "")
		}
		have[k] = []int{len(doc.Components)}
		doc.Components = append(doc.Components, component)
		added++
	}
	return added
}

// mergeDependencies folds dependency edges from extra into base. A Ref new to base is appended; a Ref already
// in base has extra's DependsOn UNIONED into it (deduped, order-stable), so a node whose base edge list was
// empty or partial gains the rootfs pass's real edges rather than losing them. Returns the merged slice.
func mergeDependencies(base, extra []sbom.Dependency) []sbom.Dependency {
	if len(extra) == 0 {
		return base
	}
	idx := make(map[string]int, len(base))
	for i := range base {
		idx[base[i].Ref] = i
	}
	for _, d := range extra {
		i, ok := idx[d.Ref]
		if !ok {
			idx[d.Ref] = len(base)
			base = append(base, d)
			continue
		}
		existing := make(map[string]bool, len(base[i].DependsOn))
		for _, dep := range base[i].DependsOn {
			existing[dep] = true
		}
		for _, dep := range d.DependsOn {
			if !existing[dep] {
				existing[dep] = true
				base[i].DependsOn = append(base[i].DependsOn, dep)
			}
		}
	}
	return base
}

// purlType returns a PURL's package type ("pkg:deb/..." -> "deb"), or "" if absent. A minimal read-only
// subset for the OS-package dedup key (the full PURL parser lives in the advisory infra, which usecase cannot
// import).
func purlType(purl string) string {
	s := strings.TrimPrefix(purl, "pkg:")
	if s == purl { // no "pkg:" prefix
		return ""
	}
	if i := strings.IndexByte(s, '/'); i > 0 {
		return s[:i]
	}
	return ""
}

// purlArch returns a PURL's "arch" qualifier value, or "" if absent.
func purlArch(purl string) string {
	i := strings.IndexByte(purl, '?')
	if i < 0 {
		return ""
	}
	for _, kv := range strings.Split(purl[i+1:], "&") {
		if v, ok := strings.CutPrefix(kv, "arch="); ok {
			return v
		}
	}
	return ""
}

func buildComponentLicenseAudit(doc *sbom.SBOM, findings []ports.LicenseFinding) []ComponentLicenseAudit {
	policy := map[string]ports.LicenseFinding{}
	for _, f := range findings {
		policy[f.License] = f
	}
	out := make([]ComponentLicenseAudit, 0, len(doc.Components))
	dependencies := indexComponentDependencies(doc)
	for _, c := range doc.Components {
		licenses := make([]string, 0, len(c.Licenses))
		for _, current := range c.Licenses {
			if key := componentLicenseKey(current); key != "" {
				licenses = append(licenses, key)
			}
		}
		licenses = uniqueStrings(licenses)
		expression := strings.Join(licenses, " OR ")
		recommendedChoice, effectiveSeverity, policyRuleID, selectionReason := componentLicensePolicy(licenses, policy)
		if c.LicenseConfidence == "review" {
			expression, recommendedChoice, effectiveSeverity, policyRuleID, selectionReason = "", "", "unknown", "LIC-UNKNOWN", "Review distinct local notices before applying a license choice"
		}
		locations := componentLocations(c)
		dependencyType, evidenceStatus := componentDependencyEvidence(dependencies, c, locations)
		versionStatus := vulnerability.VersionResolved
		if !sbom.IsResolvedVersion(c.Version) {
			versionStatus = vulnerability.VersionUnresolved
		}
		if len(c.Licenses) == 0 {
			out = append(out, ComponentLicenseAudit{
				Component:          c.Name,
				Version:            c.Version,
				VersionStatus:      versionStatus,
				PURL:               c.PURL,
				Scope:              c.Scope,
				Location:           c.Location,
				Locations:          locations,
				DependencyType:     dependencyType,
				EvidenceStatus:     evidenceStatus,
				DetectedExpression: expression,
				Category:           sbom.LicenseUnknown,
				Verdict:            ports.LicenseWarn,
				OptionSeverity:     "unknown",
				EffectiveSeverity:  "unknown",
				PolicyRuleID:       "LIC-UNKNOWN",
				SelectionReason:    "No license metadata resolved",
				Source:             c.LicenseSource,
				Confidence:         c.LicenseConfidence,
				UnknownReason:      c.UnknownReason,
				Notices:            licenseNotices(c, ""),
			})
			continue
		}
		for _, lic := range c.Licenses {
			key := componentLicenseKey(lic)
			if key == "" {
				continue
			}
			category := sbom.LicenseUnknown
			verdict := ports.LicenseWarn
			optionSeverity := "unknown"
			if f, ok := policy[key]; ok {
				category = f.Category
				verdict = f.Verdict
				optionSeverity = f.Severity
			}
			rawLicense := strings.TrimSpace(lic.RawValue)
			if rawLicense == "" {
				rawLicense = licenseKeyForAudit(lic)
			}
			source := c.LicenseSource
			for _, e := range c.LicenseEvidence {
				if e.Source != "" && (e.Value == rawLicense || e.Expression == rawLicense) {
					source = e.Source
					if source == sbom.LicenseSourceManifest {
						break
					}
				}
			}
			out = append(out, ComponentLicenseAudit{
				Component:          c.Name,
				Version:            c.Version,
				VersionStatus:      versionStatus,
				PURL:               c.PURL,
				Scope:              c.Scope,
				Location:           c.Location,
				Locations:          locations,
				DependencyType:     dependencyType,
				EvidenceStatus:     evidenceStatus,
				RawLicense:         rawLicense,
				License:            key,
				DetectedExpression: expression,
				Category:           category,
				Verdict:            verdict,
				OptionSeverity:     optionSeverity,
				EffectiveSeverity:  effectiveSeverity,
				PolicyRuleID:       policyRuleID,
				RecommendedChoice:  recommendedChoice,
				SelectionReason:    selectionReason,
				Source:             source,
				Confidence:         c.LicenseConfidence,
				UnknownReason:      c.UnknownReason,
				Notices:            licenseNotices(c, rawLicense),
			})
		}
	}
	return out
}

func componentLocations(component sbom.Component) []string {
	return uniqueStrings(append(append([]string(nil), component.Locations...), component.Location))
}

type componentDependency struct {
	inGraph            bool
	hasComponentParent bool
	projectDeclared    bool
}

// PathToRoot returns a nonempty path for every graph member, even in a rootless
// cycle. IsDirect counts only parents that are components in this inventory.
func indexComponentDependencies(doc *sbom.SBOM) map[string]componentDependency {
	if len(doc.Dependencies) == 0 {
		return nil
	}
	index := make(map[string]componentDependency, len(doc.Components))
	for _, c := range doc.Components {
		index[c.DependencyID()] = componentDependency{}
	}
	for _, d := range doc.Dependencies {
		parent, isComponent := index[d.Ref]
		if isComponent {
			parent.inGraph = true
			index[d.Ref] = parent
		}
		for _, id := range d.DependsOn {
			if child, ok := index[id]; ok {
				child.inGraph = true
				child.projectDeclared = child.projectDeclared || d.ProjectRoot && d.Ref != ""
				child.hasComponentParent = child.hasComponentParent || isComponent
				index[id] = child
			}
		}
	}
	return index
}

func componentDependencyEvidence(dependencies map[string]componentDependency, component sbom.Component, locations []string) (string, string) {
	if component.FirstParty {
		return "INTERNAL_MODULE", "INTERNAL_SOURCE"
	}
	for _, location := range locations {
		normalized := filepath.ToSlash(location)
		if strings.Contains(normalized, "/BOOT-INF/lib/") || strings.Contains(normalized, "/WEB-INF/lib/") {
			return "PACKAGED_JAR", "CONFIRMED_PACKAGED"
		}
	}
	dependency := dependencies[component.DependencyID()]
	if dependency.hasComponentParent && !dependency.projectDeclared {
		return "RESOLVED_TRANSITIVE", "CONFIRMED_DEPENDENCY"
	}
	if dependency.inGraph {
		return "DECLARED_DIRECT", "CONFIRMED_DEPENDENCY"
	}
	return "UNVERIFIED_INVENTORY", "UNVERIFIED_INVENTORY"
}

func componentLicensePolicy(licenses []string, policy map[string]ports.LicenseFinding) (string, string, string, string) {
	if len(licenses) == 0 {
		return "", "unknown", "LIC-UNKNOWN", "No license metadata resolved"
	}
	recommendedChoice := ""
	selectedSeverity := "unknown"
	selectedRule := "LIC-UNKNOWN"
	for index, license := range licenses {
		finding, ok := policy[license]
		if !ok {
			continue
		}
		if index == 0 || licenseSeverityRank(finding.Severity) < licenseSeverityRank(selectedSeverity) {
			recommendedChoice = finding.RecommendedChoice
			if recommendedChoice == "" && len(licenses) > 1 {
				recommendedChoice = license
			}
			selectedSeverity = finding.Severity
			selectedRule = finding.PolicyRuleID
		}
	}
	reason := "Single detected license"
	if len(licenses) > 1 || strings.Contains(licenses[0], " OR ") {
		reason = "Lowest-risk valid OR option"
	} else if strings.Contains(licenses[0], " AND ") {
		reason = "Highest-risk mandatory AND option"
	}
	return recommendedChoice, selectedSeverity, selectedRule, reason
}

func licenseSeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "low":
		return 0
	case "medium":
		return 1
	case "high":
		return 2
	case "critical":
		return 3
	default:
		return 4
	}
}

func licenseKeyForAudit(license sbom.License) string {
	if strings.TrimSpace(license.SPDXID) != "" {
		return strings.TrimSpace(license.SPDXID)
	}
	return strings.TrimSpace(license.Name)
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func componentLicenseKey(l sbom.License) string {
	if strings.TrimSpace(l.SPDXID) != "" {
		return strings.TrimSpace(l.SPDXID)
	}
	return strings.TrimSpace(l.Name)
}

func buildLicenseCoverageBreakdown(comps []sbom.Component) LicenseCoverageBreakdown {
	byScopeComps := map[string][]sbom.Component{}
	byEcoComps := map[string][]sbom.Component{}
	productionUnknown := 0
	for _, c := range comps {
		scope := c.Scope
		if scope == "" {
			scope = sbom.ScopeUnknown
		}
		byScopeComps[scope] = append(byScopeComps[scope], c)
		byEcoComps[ecosystemFromPURL(c.PURL)] = append(byEcoComps[ecosystemFromPURL(c.PURL)], c)
		if scope == sbom.ScopeProduction && !c.LicenseResolved() {
			productionUnknown++
		}
	}
	byScope := make(map[string]sbom.LicenseCoverage, len(byScopeComps))
	for scope, scoped := range byScopeComps {
		byScope[scope] = sbom.ComputeLicenseCoverage(scoped)
	}
	byEco := make(map[string]sbom.LicenseCoverage, len(byEcoComps))
	for eco, ecoComps := range byEcoComps {
		byEco[eco] = sbom.ComputeLicenseCoverage(ecoComps)
	}
	return LicenseCoverageBreakdown{ByScope: byScope, ByEcosystem: byEco, ProductionUnknown: productionUnknown}
}

func ecosystemFromPURL(purl string) string {
	if !strings.HasPrefix(purl, "pkg:") {
		return "(no purl)"
	}
	rest := strings.TrimPrefix(purl, "pkg:")
	idx := strings.Index(rest, "/")
	if idx <= 0 {
		return "(no purl)"
	}
	return strings.ToLower(rest[:idx])
}

// FindingQuality is the honest finding breakdown shown before any vulnerability
// counts: actionable third-party findings vs first-party historical
// advisories, with coverage + confidence so the headline numbers aren't misread.
type FindingQuality struct {
	ThirdParty           int     `json:"third_party"`            // actionable findings
	ThirdPartyCritical   int     `json:"third_party_critical"`   // critical, third-party only
	ThirdPartyHigh       int     `json:"third_party_high"`       // high, third-party only
	FirstPartyHistorical int     `json:"first_party_historical"` // informational, unversioned
	VersionCoveragePct   float64 `json:"version_coverage_pct"`
	PathCoveragePct      float64 `json:"path_coverage_pct"`
	Confidence           string  `json:"confidence"` // high | medium | low

	// Scope + priority breakdown: separates actionable from background
	// without hiding anything.
	RawFindings int            `json:"raw_findings"`
	Actionable  int            `json:"actionable"` // non-background, non-historical
	Background  int            `json:"background"` // example/test/fixture/etc + historical
	Production  int            `json:"production"`
	Development int            `json:"development"`
	ExampleTest int            `json:"example_test"` // example+test+fixture+benchmark+docs
	ByPriority  map[int]int    `json:"by_priority"`  // priority 1..5 -> count
	ByScope     map[string]int `json:"by_scope"`
}

func computeFindingQuality(res *ScanResult) FindingQuality {
	q := FindingQuality{ByPriority: map[int]int{}, ByScope: map[string]int{}}
	q.RawFindings = len(res.Findings)
	for _, f := range res.Findings {
		q.ByScope[nonEmptyScope(f.Scope)]++
		if f.Priority > 0 {
			q.ByPriority[f.Priority]++
		}
		switch f.Scope {
		case sbom.ScopeProduction:
			q.Production++
		case sbom.ScopeDevelopment:
			q.Development++
		case sbom.ScopeExample, sbom.ScopeTest, sbom.ScopeFixture, sbom.ScopeBenchmark, sbom.ScopeDocumentation:
			q.ExampleTest++
		}
		// Actionable vs background: historical advisories + background scopes are
		// background; everything else is actionable.
		if f.Class == finding.ClassFirstPartyHistoric || f.Impact == vulnerability.ImpactBackground || sbom.IsBackgroundScope(f.Scope) {
			q.Background++
		} else {
			q.Actionable++
		}
		if f.Class == finding.ClassFirstPartyHistoric {
			q.FirstPartyHistorical++
			continue
		}
		if f.Class == finding.ClassFirstParty {
			continue // first-party actionable (e.g. SAST) – counted in Actionable above, not a third-party advisory
		}
		q.ThirdParty++
		switch f.Severity {
		case shared.SeverityCritical:
			q.ThirdPartyCritical++
		case shared.SeverityHigh:
			q.ThirdPartyHigh++
		}
	}
	// version coverage: resolved third-party components.
	total, resolved := 0, 0
	for _, c := range res.SBOM.Components {
		if c.FirstParty {
			continue
		}
		total++
		if sbom.IsResolvedVersion(c.Version) {
			resolved++
		}
	}
	if total > 0 {
		q.VersionCoveragePct = float64(resolved) / float64(total) * 100
	} else {
		q.VersionCoveragePct = 100
	}
	// path coverage: vulnerable third-party components with a resolved dependency path.
	pv, pp := 0, 0
	for _, v := range res.Vulnerabilities {
		if v.Unversioned {
			continue
		}
		pv++
		if len(v.Path) >= 1 {
			pp++
		}
	}
	if pv > 0 {
		q.PathCoveragePct = float64(pp) / float64(pv) * 100
	} else {
		q.PathCoveragePct = 100
	}
	switch {
	case res.Completeness.Confident && q.VersionCoveragePct >= 95:
		q.Confidence = "high"
	case q.VersionCoveragePct >= 80:
		q.Confidence = "medium"
	default:
		q.Confidence = "low"
	}
	return q
}

// Scan stages reported on the asynchronous job's progress bar.
const (
	stageAcquire  = "acquiring target"
	stageDetect   = "detecting languages"
	stageSBOM     = "generating SBOM"
	stageVulns    = "scanning vulnerabilities"
	stageRisk     = "prioritizing risk"
	stageLicense  = "scanning licenses"
	stageFindings = "deriving findings"
)

// Scan runs the SCA pipeline synchronously and returns the result (used by the
// CLI). The API uses StartScan. Scope + the authorization window are enforced and
// the action audited BEFORE any tool runs.
func (s *Service) Scan(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest) (*ScanResult, error) {
	return s.ScanWithOptions(ctx, actor, engagementID, req, ScanOptions{})
}

func (s *Service) ScanWithOptions(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest, opts ScanOptions) (*ScanResult, error) {
	job := ports.ScanJob{EngagementID: engagementID.String(), Target: req.Value, Kind: kindOrLocal(req.Kind), StartedAt: s.clock.Now(), DebugEvents: []ports.ScanDebugEvent{}}
	result, err := s.scanWithOptions(ctx, actor, engagementID, req, opts, &job)
	if err != nil || s.jobs == nil || s.ids == nil {
		return result, err
	}
	// Synchronous callers persist the same successful terminal boundary as queued scans.
	job.ID = s.ids.NewID().String()
	s.finishScanJob(&job, s.clock.Now(), result, nil)
	if req.ProjectSource != nil {
		job.Purpose = ports.ScanPurposeProjectSource
	}
	completionCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err = s.jobs.Save(completionCtx, job); err != nil {
		return result, fmt.Errorf("persist synchronous scan completion: %w", err)
	}
	return result, nil
}

func (s *Service) scanWithOptions(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest, opts ScanOptions, job *ports.ScanJob) (*ScanResult, error) {
	var err error
	opts, err = normalizeScanOptions(s.withDetectionDefault(opts))
	if err != nil {
		return nil, err
	}
	req = normalizeLocalTarget(req)
	if err := s.validateProjectSourceScan(ctx, engagementID, req, opts); err != nil {
		return nil, err
	}
	req, err = s.pinUploadedSource(ctx, engagementID, req)
	if err != nil {
		return nil, err
	}
	if s.timeout > 0 {
		parent := ctx
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
		ctx = context.WithValue(ctx, scanBudgetParentKey{}, parent)
	}
	started := s.clock.Now()
	if imported, doc, ok, err := s.loadImportedSBOMForRequest(ctx, engagementID, req, opts); err != nil {
		return nil, err
	} else if ok {
		now, err := s.gateImportedSBOMAndAudit(ctx, actor, engagementID, imported, opts)
		if err != nil {
			s.observeGateOutcome(err)
			return nil, err
		}
		job.Target, job.Kind = importedJobIdentity(imported)
		ctx, err = s.withInventoryAdmission(ctx, engagementID, job.Target, now)
		if err != nil {
			return nil, err
		}
		result, err := s.runImportedSBOMPipeline(ctx, actor, engagementID, now, imported, doc, opts, func(string, int, []ports.ScanDebugEvent) {}, job)
		s.observeSyncTerminal(started, err)
		return result, err
	}
	now, err := s.gateAndAudit(ctx, actor, engagementID, req, opts)
	if err != nil {
		s.observeGateOutcome(err)
		return nil, err
	}
	ctx, err = s.withInventoryAdmission(ctx, engagementID, req.Value, now)
	if err != nil {
		return nil, err
	}
	result, err := s.runPipeline(ctx, actor, engagementID, now, req, opts, func(string, int, []ports.ScanDebugEvent) {}, "")
	s.observeSyncTerminal(started, err)
	return result, err
}

// StartScan gates + audits the scan, then runs the pipeline ASYNCHRONOUSLY
// (single-instance goroutine; a queue lands later) and returns the job
// immediately. The UI polls the job for progress and can resume after a reload.
func (s *Service) StartScan(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest) (ports.ScanJob, error) {
	return s.StartScanWithOptions(ctx, actor, engagementID, req, ScanOptions{})
}

// StartDurableScanWithOptions refuses inline execution. Webhook dedupe and scan
// enqueue must commit together before any worker starts acquiring source.
func (s *Service) StartDurableScanWithOptions(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest, opts ScanOptions) (ports.ScanJob, error) {
	if s.jobQueue == nil {
		return ports.ScanJob{}, fmt.Errorf("%w: webhook scans require a durable queue", shared.ErrValidation)
	}
	return s.StartScanWithOptions(ctx, actor, engagementID, req, opts)
}

func (s *Service) StartScanWithOptions(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest, opts ScanOptions) (ports.ScanJob, error) {
	return s.startScanWithOptions(ctx, actor, engagementID, req, opts, false)
}

func (s *Service) startScanWithOptions(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest, opts ScanOptions, deferredAdmission bool) (ports.ScanJob, error) {
	if s.jobs == nil || s.ids == nil {
		return ports.ScanJob{}, fmt.Errorf("async scan is not configured: %w", shared.ErrValidation)
	}
	var err error
	opts, err = normalizeScanOptions(s.withDetectionDefault(opts))
	if err != nil {
		return ports.ScanJob{}, err
	}
	req = normalizeLocalTarget(req)
	if err := s.validateProjectSourceScan(ctx, engagementID, req, opts); err != nil {
		return ports.ScanJob{}, err
	}
	req, err = s.pinUploadedSource(ctx, engagementID, req)
	if err != nil {
		return ports.ScanJob{}, err
	}
	imported, _, useImported, err := s.loadImportedSBOMForRequest(ctx, engagementID, req, opts)
	if err != nil {
		return ports.ScanJob{}, err
	}
	var now time.Time
	if useImported {
		now, err = s.gateImportedSBOMAndAudit(ctx, actor, engagementID, imported, opts)
	} else {
		now, err = s.gateAndAudit(ctx, actor, engagementID, req, opts)
	}
	if err != nil {
		s.observeGateOutcome(err)
		return ports.ScanJob{}, err
	}
	target := req.Value
	kind := kindOrLocal(req.Kind)
	opts.ImportedSBOMSHA256 = imported.SHA256
	opts.importedSBOMID = ""
	if useImported {
		target, kind = importedJobIdentity(imported)
		if opts.Mode == ScanModeLicenses {
			opts.importedSBOMID = imported.ID
		}
	}
	job := ports.ScanJob{
		SourcePackage:  publicSourcePackage(req.SourcePackage),
		ID:             s.ids.NewID().String(),
		EngagementID:   engagementID.String(),
		Target:         target,
		Kind:           kind,
		Status:         ports.ScanRunning,
		Stage:          "queued",
		StartedAt:      now,
		DebugEvents:    []ports.ScanDebugEvent{},
		EngineOutcomes: s.engineOutcomePlan(opts, useImported, !useImported && req.Kind != ports.TargetImage),
	}
	if req.ProjectSource != nil {
		job.Purpose = ports.ScanPurposeProjectSource
	}
	job.EngineCoverage = scanrun.ComputeEngineCoverage(job.EngineOutcomes)
	var admission sbom.InventoryAdmission
	if useImported && !deferredAdmission && s.scans != nil {
		admission, err = s.admitImportedScan(ctx, job)
		if err != nil {
			return ports.ScanJob{}, err
		}
	} else {
		admissionCtx, err := s.withInventoryAdmission(ctx, engagementID, target, now)
		if err != nil {
			return ports.ScanJob{}, err
		}
		admission, _ = inventoryAdmissionFrom(admissionCtx)
		if !deferredAdmission {
			if err := s.jobs.CreateRunning(ctx, job); err != nil {
				return ports.ScanJob{}, fmt.Errorf("create scan job: %w", err)
			}
		}
	}
	// defer to the durable queue when configured (an in-process or separate worker
	// claims + runs the pipeline with syft/grype sandboxed) – replaces the bare goroutine,
	// so queued work survives a restart. Without a queue, the in-process goroutine runs it.
	if s.jobQueue != nil {
		tenantID, ok := shared.TenantFrom(ctx)
		if !ok {
			return ports.ScanJob{}, fmt.Errorf("%w: tenant context is required for scan job", shared.ErrValidation)
		}
		tenant := tenantID.String()
		payload, mErr := json.Marshal(scaJobPayload{
			Actor: actor, TenantID: &tenant, EngagementID: engagementID.String(), Now: now,
			Req: req, Options: opts, Job: job, InventoryAdmission: admission,
			DeferredAdmission: deferredAdmission, ImportedSBOMID: opts.importedSBOMID,
		})
		if mErr != nil {
			return ports.ScanJob{}, fmt.Errorf("marshal scan job: %w", mErr)
		}
		if queue, ok := s.jobQueue.(ports.ImportedLicenseQueue); ok && useImported && opts.Mode == ScanModeLicenses {
			_, err = queue.EnqueueImportedLicense(ctx, job.ID, payload)
		} else {
			_, err = s.jobQueue.Enqueue(ctx, ScanJobKind, payload)
		}
		if err != nil {
			fin := s.clock.Now()
			job.Status, job.Stage, job.Error, job.FinishedAt = ports.ScanFailed, "enqueue", truncateErr(err), &fin
			_ = s.jobs.Save(context.WithoutCancel(ctx), job)
			// Terminal: the job never reaches execution, so it dead-ends here rather than
			// double-counting when a worker later (never) runs it.
			s.observeOutcome("failed")
			return ports.ScanJob{}, fmt.Errorf("enqueue scan job: %w", err)
		}
		return job, nil
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return ports.ScanJob{}, fmt.Errorf("%w: tenant context is required for scan job", shared.ErrValidation)
	}
	go func() {
		background := shared.WithTenant(context.Background(), tenantID)
		if admission.Generation > 0 {
			background = context.WithValue(background, inventoryAdmissionContextKey{}, admission)
		}
		// Hold the run lease for the inline execution too. SweepStaleScans reads the lease as
		// its liveness signal, so without this it sees a free lease for a live inline scan and
		// has only staleFor to tell the two apart. The lease expires when this process dies,
		// which is what lets the sweeper reclaim the job.
		if s.runLock != nil {
			release, ok, lerr := s.runLock.TryLock(background, job.ID)
			switch {
			case lerr != nil:
				s.logger().Warn("run lease unavailable for inline scan; the sweeper falls back to staleFor", "job_id", job.ID, "err", lerr)
			case !ok:
				s.logger().Warn("run lease for a new inline scan is already held; the sweeper falls back to staleFor", "job_id", job.ID)
			default:
				defer release()
			}
		}
		if err := s.runScanJob(background, actor, engagementID, now, req, opts, job); err != nil {
			s.logger().Error("inline scan stopped before completion", "job_id", job.ID)
		}
	}()
	return job, nil
}

// ScanJobKind is the durable-queue Kind for an SCA scan.
const ScanJobKind = "sca"

// scaJobPayload is the durable-queue payload for one SCA scan run.
type scaJobPayload struct {
	ImportedSBOMID     shared.ID               `json:"imported_sbom_id,omitempty"`
	DeferredAdmission  bool                    `json:"deferred_admission,omitempty"`
	Actor              string                  `json:"actor"`
	TenantID           *string                 `json:"tenant_id"`
	EngagementID       string                  `json:"engagement_id"`
	Now                time.Time               `json:"now"`
	Req                ports.AcquireRequest    `json:"req"`
	Options            ScanOptions             `json:"options"`
	Job                ports.ScanJob           `json:"job"`
	InventoryAdmission sbom.InventoryAdmission `json:"inventory_admission,omitempty"`
}

// SetQueue routes SCA scans through the durable job queue: StartScan enqueues and
// a worker claims + calls RunScanJob. Optional – without it, the in-process goroutine runs.
func (s *Service) SetQueue(q ports.JobQueue) { s.jobQueue = q }

// SetRunLock guards against duplicate concurrent execution of the same scan job under
// at-least-once queue redelivery.
func (s *Service) SetRunLock(l ports.RunLocker) { s.runLock = l }

// SetObserver installs an optional terminal SCA execution observer (duration +
// success/failed/blocked outcome). Nil disables observation.
func (s *Service) SetObserver(observer ports.SCAObserver) { s.observer = observer }

// observeTerminal records one terminal SCA execution outcome with its duration when
// an observer is configured; a no-op otherwise.
func (s *Service) observeTerminal(started time.Time, outcome string) {
	if s.observer != nil {
		s.observer.ObserveSCAScan(s.clock.Now().Sub(started), outcome)
	}
}

func (s *Service) observeOutcome(outcome string) {
	if s.observer != nil {
		s.observer.ObserveSCAOutcome(outcome)
	}
}

// observeGateOutcome records "blocked" only for an execution-gate denial
// (shared.ErrForbidden) reached AFTER a genuine scan attempt (past option
// normalization and SBOM-import loading). A validation failure (malformed
// options, unconfigured guard) is not a scan attempt and is never observed here.
func (s *Service) observeGateOutcome(err error) {
	if errors.Is(err, shared.ErrForbidden) {
		s.observeOutcome("blocked")
	}
}

// observeSyncTerminal records the synchronous pipeline's terminal outcome
// (success/failed) after the execution gate has already passed.
func (s *Service) observeSyncTerminal(started time.Time, err error) {
	if err != nil {
		s.observeTerminal(started, "failed")
		return
	}
	s.observeTerminal(started, "success")
}

// RunScanJob runs an SCA scan claimed from the durable queue (the worker handler calls
// this). A malformed payload is a hard error (dead-letters); pipeline failures are
// recorded on the ScanJob (not a job error), so the job completes.
func (s *Service) RunScanJob(ctx context.Context, payload []byte) error {
	var p scaJobPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: malformed scan job payload: %v", shared.ErrValidation, err)
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok || p.TenantID == nil || *p.TenantID != tenantID.String() {
		return fmt.Errorf("%w: scan job tenant context is missing or mismatched", shared.ErrValidation)
	}
	// single-active-execution lease at the JOB boundary (re-audit fix) – a lock ERROR
	// returns an error so the queue REDELIVERS (never silently completes a never-run scan).
	// A held lease completes this delivery only once the scan job is terminal; until then
	// the delivery is released without consuming an attempt, so an unfinished scan is
	// redelivered when the lease frees instead of being acknowledged unfinished.
	if s.runLock != nil {
		release, ok, lerr := s.runLock.TryLock(ctx, p.Job.ID)
		if lerr != nil {
			return fmt.Errorf("run lock unavailable for scan %s (will retry): %w", p.Job.ID, lerr)
		}
		if !ok {
			return s.contendedScanDelivery(ctx, p.Job.ID)
		}
		defer release()
	}
	opts, err := normalizeScanOptions(p.Options)
	if err != nil {
		return err
	}
	opts.importedSBOMID = p.ImportedSBOMID
	if p.InventoryAdmission.Generation > 0 {
		if err := p.InventoryAdmission.Validate(); err != nil {
			return err
		}
		if shared.TenantOrDefault(p.InventoryAdmission.TenantID) != tenantID || p.InventoryAdmission.EngagementID != shared.ID(p.EngagementID) {
			return fmt.Errorf("%w: scan job inventory admission is mismatched", shared.ErrValidation)
		}
		ctx = context.WithValue(ctx, inventoryAdmissionContextKey{}, p.InventoryAdmission)
	}
	if p.DeferredAdmission {
		terminal, err := s.admitQueuedScanJob(ctx, p)
		if err != nil || terminal {
			return s.expireTemporaryRead(ctx, p.Job, err)
		}
		// A webhook can wait behind another scan. Recheck current scope and
		// authorization before executing rather than trusting the enqueue time.
		if _, err := s.gateAndAudit(ctx, p.Actor, shared.ID(p.EngagementID), p.Req, opts); err != nil {
			return fmt.Errorf("authorize queued scan execution: %w", err)
		}
	}
	err = s.runScanJob(ctx, p.Actor, shared.ID(p.EngagementID), p.Now, p.Req, opts, p.Job)
	return s.expireTemporaryRead(ctx, p.Job, err)
}

// A delayed first claim can retry a temporary read. Subsequent reads share the admission deadline.
func (s *Service) expireTemporaryRead(ctx context.Context, job ports.ScanJob, err error) error {
	var read temporaryLicenseRead
	if errors.As(err, &read) {
		if claim, ok := ports.QueueClaimFrom(ctx); ok && claim.Fence > 1 && !s.clock.Now().Before(s.licenseRecoveryDeadline(job.StartedAt)) {
			return fmt.Errorf("scan %s read recovery window expired: %w", job.ID, read.error)
		}
	}
	return err
}

// A healthy worker renews the lease without setting a handler deadline.
// Limit each status check to the same short read budget as stale-job recovery.
func (s *Service) jobReadTimeout() time.Duration {
	return min(completionTimeout(s.projectAnalysisCompletionTimeout), time.Second)
}

func (s *Service) readDeliveryJob(ctx context.Context, jobID string) (ports.ScanJob, error) {
	readCtx, cancel := context.WithTimeout(ctx, s.jobReadTimeout())
	defer cancel()
	return s.jobs.GetJob(readCtx, jobID)
}

// contendedScanDelivery decides a delivery whose run lease is held elsewhere. It
// acknowledges the delivery (nil) only when the stored scan job is already terminal.
// A running, missing or unreadable job keeps the delivery retryable: ErrRetryable
// releases the claim without consuming an attempt. A failed read wraps both its cause
// and ErrRetryable, so a temporary storage error cannot spend the last attempt and
// dead-letter a scan whose live owner still holds the lease.
func (s *Service) contendedScanDelivery(ctx context.Context, jobID string) error {
	if s.jobs == nil {
		return fmt.Errorf("scan %s is held by another delivery and its status cannot be read: %w", jobID, ports.ErrRetryable)
	}
	job, err := s.readDeliveryJob(ctx, jobID)
	switch {
	case errors.Is(err, shared.ErrNotFound):
		return fmt.Errorf("scan %s is held by another delivery and has no stored status: %w", jobID, ports.ErrRetryable)
	case err != nil:
		return fmt.Errorf("load contended scan job %s: %w: %w", jobID, err, ports.ErrRetryable)
	case job.Status == ports.ScanSucceeded || job.Status == ports.ScanFailed:
		return nil
	default:
		return fmt.Errorf("scan %s is held by another delivery and is not finished: %w", jobID, ports.ErrRetryable)
	}
}

func importedLicenseDelivery(job ports.ScanJob, opts ScanOptions) bool {
	return (job.Kind == importedSBOMKind || opts.ImportedSBOMSHA256 != "") &&
		strings.EqualFold(strings.TrimSpace(opts.Mode), ScanModeLicenses)
}

func matchesImportedLicenseJob(stored, admitted ports.ScanJob, engagementID string) bool {
	return stored.ID == admitted.ID && stored.EngagementID == engagementID && admitted.EngagementID == engagementID &&
		stored.Kind == importedSBOMKind && admitted.Kind == stored.Kind && stored.Target == admitted.Target
}

// FailStrandedScanJob marks the scan job behind a DEAD-LETTERED sca job failed if it has not
// already reached a terminal state – so a crash/lock-error that exhausts the retries leaves a
// terminal, operator-visible ScanJob (status=failed) instead of one stuck non-terminal with no
// result. It is the worker's DeadLetterer hook for SCA (parity with recon + agent). It takes the
// run lease so it never races a live redelivery and no-ops when the scan is already terminal.
func (s *Service) FailStrandedScanJob(ctx context.Context, payload []byte, cause error) error {
	var p scaJobPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("%w: malformed scan job payload: %v", shared.ErrValidation, err)
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok || p.TenantID == nil || *p.TenantID != tenantID.String() {
		return fmt.Errorf("%w: scan job tenant context is missing or mismatched", shared.ErrValidation)
	}
	if p.DeferredAdmission && !validQueuedScanIdentity(p) {
		return fmt.Errorf("%w: invalid queued scan identity", shared.ErrValidation)
	}
	if s.jobs == nil {
		return nil
	}
	if s.runLock != nil {
		release, ok, lerr := s.runLock.TryLock(ctx, p.Job.ID)
		if lerr != nil {
			return fmt.Errorf("run lock for scan %s: %w", p.Job.ID, lerr)
		}
		if !ok {
			return nil // a live delivery owns this scan
		}
		defer release()
	}
	// Load the SPECIFIC dead-lettered job by its id (parity with recon's load-by-runID), so a
	// newer scan for the same engagement cannot mislead the terminal-guard. A deferred scan
	// may not have acquired a running slot yet; it still needs a visible failure record.
	job, err := s.readDeliveryJob(ctx, p.Job.ID)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) && p.DeferredAdmission {
			job = p.Job
		} else if errors.Is(err, shared.ErrNotFound) {
			return nil
		} else {
			return fmt.Errorf("load stranded scan job %s: %w", p.Job.ID, err)
		}
	}
	if p.DeferredAdmission && (job.EngagementID != p.EngagementID || job.Target != p.Job.Target || job.Kind != p.Job.Kind) {
		return fmt.Errorf("%w: queued scan identity changed", shared.ErrValidation)
	}
	// Older dead letters may omit the options. Bind those imports to the
	// stored job even when the delivery no longer identifies its scan mode.
	legacyImport := strings.TrimSpace(p.Options.Mode) == "" && (p.Job.Kind == importedSBOMKind || job.Kind == importedSBOMKind)
	if (legacyImport || importedLicenseDelivery(p.Job, p.Options)) && !matchesImportedLicenseJob(job, p.Job, p.EngagementID) {
		return fmt.Errorf("%w: imported license job identity changed", shared.ErrValidation)
	}
	if job.Status == ports.ScanSucceeded || job.Status == ports.ScanFailed {
		return nil // already terminal
	}
	if cause == nil {
		cause = errors.New("scan job dead-lettered after exhausting retries")
	}
	reason := truncateErr(cause)
	if sealed := s.strandedScanReason(ctx, tenantID, job); sealed != strandedScanReasonDefault {
		// Retries ran out after the native run was sealed. Keep the documented
		// recovery action rather than the last delivery's error.
		reason = sealed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fin := s.clock.Now()
	job.FinishedAt, job.Progress = &fin, 100
	job.Status, job.Stage, job.Error = ports.ScanFailed, "dead-letter", reason
	if err := s.jobs.Save(ctx, job); err != nil {
		return err
	}
	// This is the ONE place dead-letter finalization observes a terminal outcome; the
	// terminal guard above (already-terminal jobs return early) keeps it from double-
	// counting a scan runScanJob already finished.
	s.observeOutcome("failed")
	return nil
}

// SweepStaleScans reclaims scan jobs a crashed worker left `running` past staleFor WITHOUT a
// dead-letter event – parity with recon's SweepStaleRuns, using the run lease as the liveness
// signal (acquirable lease ⇒ no live owner ⇒ stranded ⇒ finalize failed). Requires the lease;
// no-ops without it. Returns the number reclaimed.
func (s *Service) SweepStaleScans(ctx context.Context, staleFor time.Duration) (int, error) {
	if s.runLock == nil || s.jobs == nil {
		return 0, nil
	}
	if staleFor <= 0 {
		staleFor = 15 * time.Minute
	}
	stale, err := s.jobs.ListStaleRunning(ctx, s.clock.Now().Add(-staleFor), 100)
	if err != nil {
		return 0, fmt.Errorf("list stale scans: %w", err)
	}
	// The sweep owner may have snapshots disabled while another worker
	// seals native runs. Read those runs without enabling local native writes.
	var reader ports.AssessmentSnapshotRunReader = s.runProvenance
	if reader == nil {
		reader, _ = s.runs.(ports.AssessmentSnapshotRunReader)
	}
	n := 0
	var failures []error
	for _, staleJob := range stale {
		if err := ctx.Err(); err != nil {
			return n, errors.Join(append(failures, err)...)
		}
		job := staleJob.Job
		release, ok, lerr := s.runLock.TryLock(ctx, job.ID)
		if lerr != nil {
			if err := ctx.Err(); err != nil {
				return n, errors.Join(append(failures, err)...)
			}
			continue
		}
		if !ok {
			continue // can't acquire or a live owner holds it → leave for next pass
		}
		reclaimed, candidateErr := func() (bool, error) {
			defer release()
			// The enumerated copy may be stale: a completion can commit between the
			// list and the lock. Finalize only from a record read under the lock, and
			// leave a candidate that cannot be read for the next pass.
			// A page of 100 serial checks must fit within the five-minute sweep interval.
			readCtx, cancel := context.WithTimeout(ctx, s.jobReadTimeout())
			defer cancel()
			fresh, gerr := s.jobs.GetJob(readCtx, job.ID)
			if gerr != nil {
				return false, fmt.Errorf("read stranded scan job %s: %w", job.ID, gerr)
			}
			if fresh.Status != ports.ScanRunning {
				return false, nil
			}
			job = fresh
			if staleJob.TenantID.IsZero() {
				return false, fmt.Errorf("%w: stranded scan owner tenant is missing", shared.ErrValidation)
			}
			jobCtx := shared.WithTenant(ctx, staleJob.TenantID)
			if source := job.SourcePackage; source != nil {
				if source.TenantID.IsZero() || source.TenantID != staleJob.TenantID || source.EngagementID.String() != job.EngagementID || job.Kind != ports.TargetUpload || job.Target != source.Target() {
					return false, fmt.Errorf("%w: stranded scan source ownership is invalid", shared.ErrValidation)
				}
			}
			// Maintenance also recovers hidden project analysis contexts. GetByID
			// preserves tenant RLS without the public engagement visibility filter.
			readCtx = shared.WithTenant(readCtx, staleJob.TenantID)
			owner, err := s.engagements.GetByID(readCtx, shared.ID(job.EngagementID))
			if err != nil {
				return false, fmt.Errorf("verify stranded scan owner: %w", err)
			}
			if owner == nil || shared.TenantOrDefault(owner.TenantID) != staleJob.TenantID {
				return false, fmt.Errorf("%w: stranded scan engagement tenant mismatch", shared.ErrNotFound)
			}
			fin := s.clock.Now()
			runCtx := readCtx
			var header ports.NativeScanRunSealReader
			licenseCandidate := importedLicenseCandidate(job)
			if licenseCandidate && !fin.Before(s.licenseRecoveryDeadline(job.StartedAt).Add(s.projectAnalysisCompletionTimeout)) {
				header, _ = reader.(ports.NativeScanRunSealReader)
				if header != nil {
					// A slow lane read must leave time to check the original seal.
					deadline, _ := readCtx.Deadline()
					var cancelRun context.CancelFunc
					runCtx, cancelRun = context.WithTimeout(readCtx, time.Until(deadline)*3/4)
					defer cancelRun()
				}
			}
			// Only a license candidate reads its run here, so a stalled run store cannot
			// delay sweeping other jobs. Those keep the default reason.
			reason := strandedScanReasonDefault
			var sealedAt *time.Time
			var readErr error
			if licenseCandidate {
				reason, sealedAt, readErr = readStrandedScanReason(runCtx, reader, staleJob.TenantID, job)
			}
			if readErr != nil && licenseCandidate && readCtx.Err() == nil && errors.Is(importedLicenseReadError(readErr), ports.ErrRetryable) {
				if err := s.checkLicenseSweep(readCtx, header, job, fin, readErr); err != nil {
					return false, fmt.Errorf("read scan run for stranded job %s: %w", job.ID, err)
				}
			}
			if err := readCtx.Err(); err != nil {
				return false, fmt.Errorf("read scan run for stranded job %s: %w", job.ID, err)
			}
			if licenseCandidate && sealedAt == nil && (s.runProvenance == nil || errors.Is(readErr, shared.ErrNotFound)) {
				active, err := s.unsealedLicenseDeliveryActive(readCtx, job, fin)
				if err != nil {
					return false, fmt.Errorf("check delivery for stranded job %s: %w", job.ID, err)
				}
				if active {
					return false, nil
				}
			}
			// The first claim can arrive late. Redelivery reuses the original seal.
			if sealedAt != nil && fin.Before(s.licenseSweepDeadline(job.StartedAt, *sealedAt)) {
				return false, nil
			}
			job.FinishedAt, job.Progress = &fin, 100
			job.Status, job.Stage, job.Error = ports.ScanFailed, "swept", reason
			if err := s.jobs.Save(jobCtx, job); err != nil {
				return false, fmt.Errorf("save swept scan job %s: %w", job.ID, err)
			}
			return true, nil
		}()
		if candidateErr != nil {
			failures = append(failures, candidateErr)
			continue
		}
		if reclaimed {
			s.observeOutcome("failed")
			n++
		}
	}
	return n, errors.Join(failures...)
}

const (
	strandedScanReasonDefault = "scan stranded running past staleFor with no live owner – reclaimed by sweeper"
	// An imported license job whose deliveries kept failing after its native run was
	// sealed. The run stays as recorded evidence; a new scan republishes the results.
	strandedScanReasonSealedRun = "imported license publication was interrupted after its native run was sealed and did not resume; start a new license scan"
	// Any other async scan whose deliveries kept failing after its native run was sealed.
	strandedScanReasonSealedScanRun = "scan publication was interrupted after its native run was sealed and did not resume; start a new scan"
)

// A temporary read can release the run lock before the first native seal.
// The last refund needs time to become claimable but cannot extend the admission window.
func (s *Service) unsealedLicenseDeliveryActive(ctx context.Context, job ports.ScanJob, now time.Time) (bool, error) {
	until := s.licenseRecoveryDeadline(job.StartedAt).Add(ports.RunLockReleaseTimeout + ports.DefaultJobBackoff + ports.DefaultJobPoll)
	if !now.Before(until) {
		return false, nil
	}
	// The standalone worker only receives the completer. A dispatch-only API only enqueues.
	reader, ok := s.leasedCompleter.(ports.JobStatusReader)
	if !ok {
		reader, ok = s.jobQueue.(ports.JobStatusReader)
	}
	if !ok {
		return false, nil
	}
	status, err := reader.JobStatus(ctx, ports.ImportedLicenseQueueID(job.ID))
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	return status.Active, err
}

func (s *Service) checkLicenseSweep(ctx context.Context, reader ports.NativeScanRunSealReader, job ports.ScanJob, now time.Time, readErr error) error {
	if reader == nil {
		return readErr
	}
	seal, err := reader.NativeScanRunSealedAt(ctx, shared.ID(job.EngagementID), job.ID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil
	}
	if err != nil {
		return errors.Join(readErr, err)
	}
	if seal.IsZero() || now.Before(s.licenseSweepDeadline(job.StartedAt, seal)) {
		return readErr
	}
	return nil
}

// strandedScanReason names a dead-lettered job's failure. A sealed license-only
// import gets the license-specific recovery action. Any other async scan whose
// native run is sealed gets the generic one.
func (s *Service) strandedScanReason(ctx context.Context, tenantID shared.ID, job ports.ScanJob) string {
	if s.runProvenance == nil {
		return strandedScanReasonDefault
	}
	// Guidance is optional. Reserve time to save the original delivery failure.
	budget := s.jobReadTimeout()
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)*3/4)
	}
	readCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	reason, _, _ := readStrandedScanReason(readCtx, s.runProvenance, tenantID, job)
	return reason
}

// Older jobs may have no outcome plan. A required SCA engine rules out a license-only import.
func importedLicenseCandidate(job ports.ScanJob) bool {
	return job.Kind == importedSBOMKind && !slices.ContainsFunc(job.EngineOutcomes, func(o scanrun.EngineOutcome) bool {
		return o.Engine == "sca" && o.Required
	})
}

// readStrandedScanReason returns the seal time only for a license-only import,
// the one kind whose sweep waits for a late first claim.
func readStrandedScanReason(ctx context.Context, reader ports.AssessmentSnapshotRunReader, tenantID shared.ID, job ports.ScanJob) (string, *time.Time, error) {
	if reader == nil {
		return strandedScanReasonDefault, nil, nil
	}
	run, err := reader.GetScanRun(ctx, tenantID, job.ID)
	if err != nil {
		return strandedScanReasonDefault, nil, err
	}
	if run.TenantID != tenantID || run.ID != job.ID || run.EngagementID.String() != job.EngagementID ||
		run.Provenance != scanrun.ProvenanceNative || !run.IsSealed() {
		return strandedScanReasonDefault, nil, nil
	}
	if isLicenseOnlyImport(job, run.Lanes) {
		return strandedScanReasonSealedRun, run.SealedAt, nil
	}
	return strandedScanReasonSealedScanRun, nil, nil
}

func isLicenseOnlyImport(job ports.ScanJob, lanes []scanrun.Lane) bool {
	requiredSCA := func(o scanrun.EngineOutcome) bool {
		return o.Engine == "sca" && o.Required
	}
	if !importedLicenseCandidate(job) {
		return false
	}
	var license, inventory bool
	for _, lane := range lanes {
		if lane.LaneKey != lane.Producer || lane.SealedAt == nil || lane.SealedAt.IsZero() {
			return false
		}
		switch lane.Producer {
		case "license":
			if license || slices.ContainsFunc(lane.EngineOutcomes, requiredSCA) {
				return false
			}
			license = true
		case "sca":
			// License-only imports also record inventory in the sca lane.
			if inventory || len(lane.EngineOutcomes) == 0 || slices.ContainsFunc(lane.EngineOutcomes, func(o scanrun.EngineOutcome) bool {
				return o.Engine != "inventory" && o.Engine != "dependency_resolution"
			}) {
				return false
			}
			inventory = true
		default:
			return false
		}
	}
	return license
}

// LatestJob returns the engagement's most recent scan job (for the status poll).
func (s *Service) LatestJob(ctx context.Context, engagementID shared.ID) (ports.ScanJob, error) {
	if s.jobs == nil {
		return ports.ScanJob{}, fmt.Errorf("scan job: %w", shared.ErrNotFound)
	}
	return s.jobs.LatestForEngagement(ctx, engagementID)
}

// ScanJob returns one asynchronous scan by its stable job ID.
func (s *Service) ScanJob(ctx context.Context, jobID string) (ports.ScanJob, error) {
	if s.jobs == nil {
		return ports.ScanJob{}, fmt.Errorf("scan job: %w", shared.ErrNotFound)
	}
	return s.jobs.GetJob(ctx, jobID)
}

// gateAndAudit enforces scope + the authorization window and records the
// append-only audit entry, all BEFORE any tool runs, by delegating to the shared
// execution guard – the same server-side chokepoint recon uses, never an
// SCA-private copy. Source targets are matched as repositories; container
// acquisition is matched as an image so registry URL carve-outs remain effective.
// Returns the scan timestamp.
func (s *Service) gateAndAudit(ctx context.Context, actor string, engagementID shared.ID, req ports.AcquireRequest, opts ScanOptions) (time.Time, error) {
	if s.guard == nil {
		return time.Time{}, fmt.Errorf("%w: execution guard not configured", shared.ErrValidation)
	}
	targetKind := engagement.TargetRepo
	if req.Kind == ports.TargetImage {
		targetKind = engagement.TargetImage
	}
	metadata := map[string]string{"kind": kindOrLocal(req.Kind), "engagement": engagementID.String(), "mode": opts.Mode}
	if req.SourcePackage != nil {
		metadata["source_version_id"] = req.SourcePackage.VersionID.String()
		metadata["source_sha256"] = req.SourcePackage.SHA256
		if !req.SourcePackage.ReusedFromVersionID.IsZero() {
			metadata["reused_from_version_id"] = req.SourcePackage.ReusedFromVersionID.String()
		}
	}
	return s.guard.Authorize(ctx, execution.Request{
		Actor:        actor,
		EngagementID: engagementID,
		Action:       "sca.scan",
		Target:       engagement.Target{Kind: targetKind, Value: req.Value},
		Metadata:     metadata,
	})
}

const importedSBOMKind = "imported-sbom"

func importedJobIdentity(record importedsbom.Record) (target, kind string) {
	target = record.TargetRef
	if strings.TrimSpace(target) == "" {
		target = record.Filename
	}
	return target, importedSBOMKind
}

func (s *Service) gateImportedSBOMAndAudit(ctx context.Context, actor string, engagementID shared.ID, record importedsbom.Record, opts ScanOptions) (time.Time, error) {
	if s.guard == nil {
		return time.Time{}, fmt.Errorf("%w: execution guard not configured", shared.ErrValidation)
	}
	target := record.TargetRef
	if target == "" {
		target = record.Filename
	}
	return s.guard.AuthorizeEngagementArtifact(ctx, execution.Request{
		Actor:        actor,
		EngagementID: engagementID,
		Action:       "sca.scan",
		Target:       engagement.Target{Kind: engagement.TargetRepo, Value: target},
		Metadata:     map[string]string{"kind": "imported-sbom", "engagement": engagementID.String(), "mode": opts.Mode, "sbom_sha256": record.SHA256},
	})
}

func (s *Service) loadImportedSBOMForRequest(ctx context.Context, engagementID shared.ID, req ports.AcquireRequest, opts ScanOptions) (importedsbom.Record, *sbom.SBOM, bool, error) {
	if req.ProjectSource != nil {
		return importedsbom.Record{}, nil, false, nil
	}
	if req.Kind == ports.TargetUpload {
		return importedsbom.Record{}, nil, false, nil
	}
	return s.loadImportedSBOM(ctx, engagementID, opts)
}

func (s *Service) loadImportedSBOM(ctx context.Context, engagementID shared.ID, opts ScanOptions) (importedsbom.Record, *sbom.SBOM, bool, error) {
	// Project analyses must acquire their configured source so the snapshot and
	// persisted diff describe the exact bytes that were analyzed.
	if opts.ProjectAnalysis || s.importedSBOM == nil {
		return importedsbom.Record{}, nil, false, nil
	}
	eng, err := s.engagements.GetByID(ctx, engagementID)
	if err != nil {
		return importedsbom.Record{}, nil, false, fmt.Errorf("load engagement: %w", err)
	}
	record, err := s.importedSBOM.LatestByEngagement(ctx, eng.TenantID, engagementID)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return importedsbom.Record{}, nil, false, nil
		}
		return importedsbom.Record{}, nil, false, err
	}
	parsed, err := parseCycloneDX(record.RawJSON)
	if err != nil {
		return importedsbom.Record{}, nil, false, fmt.Errorf("parse imported SBOM artifact: %w", err)
	}
	target := record.TargetRef
	if strings.TrimSpace(target) == "" {
		target = parsed.TargetRef
	}
	if strings.TrimSpace(target) == "" {
		target = importedsbom.DefaultFilename
	}
	doc := parsed.document(target, record.CreatedAt, record.RawJSON)
	doc.ID = record.ID
	return record, doc, true, nil
}

// normalizeLocalTarget canonicalizes a LOCAL-filesystem target path – absolute, cleaned,
// OS-native separators – so the scope check and the acquisition see the SAME stable value
// regardless of how the operator typed the path (relative, trailing slash, mixed '/' and '\',
// '.'/'..', drive-letter case on Windows). It runs ONLY for the local kind: filepath.Clean would
// corrupt a git URL (it collapses "https://" to "https:/"), so non-local kinds are returned
// untouched. An empty value, or a path that cannot be made absolute, is left as-is for the
// existing validation to reject. This only canonicalizes – it never widens scope (an out-of-scope
// path still fails the gate); it fixes the cross-OS case where a valid local repo path was matched
// inconsistently against scope.
func normalizeLocalTarget(req ports.AcquireRequest) ports.AcquireRequest {
	if req.Kind != "" && req.Kind != ports.TargetLocal {
		return req
	}
	v := strings.TrimSpace(req.Value)
	// Only canonicalize values that are clearly filesystem paths; a bare logical token
	// (e.g. "myrepo") is left exact so a value-keyed scope entry still matches it.
	if v == "" || !looksLikePath(v) {
		return req
	}
	if abs, err := filepath.Abs(v); err == nil {
		req.Value = filepath.Clean(abs)
	}
	return req
}

// looksLikePath reports whether v is a filesystem path (absolute, dot-relative, or containing a
// separator) rather than a bare logical identifier, so canonicalization only touches real paths.
func looksLikePath(v string) bool {
	return filepath.IsAbs(v) || strings.HasPrefix(v, ".") || strings.ContainsAny(v, `/\`)
}

type inventoryAdmissionContextKey struct{}

func inventoryAdmissionFrom(ctx context.Context) (sbom.InventoryAdmission, bool) {
	admission, ok := ctx.Value(inventoryAdmissionContextKey{}).(sbom.InventoryAdmission)
	return admission, ok && admission.Generation > 0
}

// A rejected import must never advance the current job's inventory generation.
// Reserve the running slot first, then admit inventory in the same tenant transaction.
func (s *Service) admitImportedScan(ctx context.Context, job ports.ScanJob) (sbom.InventoryAdmission, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return sbom.InventoryAdmission{}, fmt.Errorf("%w: tenant context is required for scan job", shared.ErrValidation)
	}
	var admission sbom.InventoryAdmission
	reserved := false
	admit := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.jobs.CreateRunning(ctx, job); err != nil {
			return fmt.Errorf("create scan job: %w", err)
		}
		reserved = true
		admissionCtx, err := s.withInventoryAdmission(ctx, shared.ID(job.EngagementID), job.Target, job.StartedAt)
		if err != nil {
			return err
		}
		admission, _ = inventoryAdmissionFrom(admissionCtx)
		return ctx.Err()
	}
	tx := s.admissionTx
	if tx == nil {
		tx = s.scanRunTransactions
	}
	if tx == nil {
		tx = s.completionTx
	}
	if tx != nil {
		err := tx.Run(ctx, tenantID, admit)
		return admission, err
	}
	// Standalone stores cannot roll back the slot. Close only the record
	// created by this request, even when its caller has already gone away.
	err := admit(ctx)
	if err != nil && reserved {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.projectAnalysisCompletionTimeout)
		defer cancel()
		finished := s.clock.Now()
		job.Status, job.Stage, job.Error, job.FinishedAt = ports.ScanFailed, "admission", truncateErr(err), &finished
		if saveErr := s.jobs.Save(cleanup, job); saveErr != nil {
			return admission, errors.Join(err, fmt.Errorf("close rejected import: %w", saveErr))
		}
		s.observeOutcome("failed")
	}
	return admission, err
}

func (s *Service) withInventoryAdmission(ctx context.Context, engagementID shared.ID, target string, admittedAt time.Time) (context.Context, error) {
	if s.scans == nil {
		return ctx, nil
	}
	scope := sbom.InventoryScope(target)
	if scope == "" {
		return nil, fmt.Errorf("%w: inventory target is required", shared.ErrValidation)
	}
	admission, err := s.scans.AdmitInventory(ctx, engagementID, scope, admittedAt)
	if err != nil {
		return nil, fmt.Errorf("admit inventory generation: %w", err)
	}
	return context.WithValue(ctx, inventoryAdmissionContextKey{}, admission), nil
}

// errProjectAnalysisPublicationUnavailable fails a Project analysis scan in a process that has no
// Project analysis recorder wired.
var errProjectAnalysisPublicationUnavailable = errors.New("project analysis publication is not configured in this process")

// runScanJob runs the pipeline on a detached background context (the request that
// started the scan has returned), advancing + finishing the job.
func retryableScanInterruption(ctx context.Context, err error) error {
	if err == nil || ctx.Err() == nil || !errors.Is(err, ctx.Err()) {
		return nil
	}
	return fmt.Errorf("scan execution interrupted: %w", ports.ErrRetryable)
}

func (s *Service) runScanJob(ctx context.Context, actor string, engagementID shared.ID, now time.Time, req ports.AcquireRequest, opts ScanOptions, job ports.ScanJob) error {
	// The run lease protects this job, even when a later CI import is now the
	// engagement's latest job. A terminal delivery must never reopen it.
	claim, claimed := ports.QueueClaimFrom(ctx)
	var jobReadErr error
	importedLicense := importedLicenseDelivery(job, opts)
	if s.jobs != nil && importedLicense {
		stored, err := s.readDeliveryJob(ctx, job.ID)
		if err != nil && !claimed {
			// Inline jobs have no queue to redeliver them. Recheck only the status
			// under the lease before recording the original failure.
			jobReadErr = fmt.Errorf("read imported license job %s: %w", job.ID, err)
			for _, delay := range [...]time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond} {
				if err == nil || !errors.Is(importedLicenseReadError(err), ports.ErrRetryable) {
					break
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(delay):
				}
				stored, err = s.readDeliveryJob(ctx, job.ID)
			}
		}
		if err != nil {
			if claimed {
				err = importedLicenseReadError(err)
			}
			return fmt.Errorf("read imported license job %s: %w", job.ID, err)
		}
		if !matchesImportedLicenseJob(stored, job, engagementID.String()) {
			return fmt.Errorf("%w: imported license job identity changed", shared.ErrValidation)
		}
		if stored.Status == ports.ScanSucceeded || stored.Status == ports.ScanFailed {
			return nil
		}
		if stored.Status != ports.ScanRunning {
			return fmt.Errorf("%w: invalid stored imported license job status", shared.ErrValidation)
		}
	} else if s.jobs != nil {
		// Idempotency (audit): the durable queue is at-least-once, so a redelivery can
		// re-invoke a scan a prior delivery already finished, or one the sweeper or the
		// dead-letter hook already failed. Re-running would write progress over the terminal
		// record, recover a sealed run into a success that drops the recorded reason, and
		// project the lifecycle again. The guard reads the delivered job by its own id, so a
		// newer scan for the same engagement cannot hide it, and a terminal job is skipped
		// unchanged – the worker then Completes the delivery. A claimed delivery whose job
		// read fails temporarily is released without spending an attempt, within the
		// recovery window; a missing, denied or invalid record spends one. With no stored
		// record there is nothing to protect and the scan runs.
		current, err := s.readDeliveryJob(ctx, job.ID)
		switch {
		case err == nil:
			if current.Status == ports.ScanSucceeded || current.Status == ports.ScanFailed {
				return nil
			}
		case errors.Is(err, shared.ErrNotFound):
			// No stored record to protect: run the scan.
		default:
			if claimed {
				return fmt.Errorf("load scan job %s before execution: %w", job.ID, importedLicenseReadError(err))
			}
		}
	}
	if claimed && s.jobs != nil {
		if s.completionTx == nil || s.leasedCompleter == nil {
			return errAtomicCompletionUnavailable
		}
		if importedLicense {
			if err := s.verifyLicenseClaim(ctx); err != nil {
				return err
			}
		}
	}
	if opts.ProjectAnalysis {
		opts.ProjectAnalysisID = job.ID
	}
	if err := s.validateProjectSourceScan(ctx, engagementID, req, opts); err != nil {
		return err
	}
	if req.ProjectSource != nil {
		if job.Purpose != ports.ScanPurposeProjectSource {
			return fmt.Errorf("%w: project source scan job purpose is invalid", shared.ErrValidation)
		}
		if _, err := s.gateAndAudit(ctx, actor, engagementID, req, opts); err != nil {
			return fmt.Errorf("authorize project source scan execution: %w", err)
		}
	}
	// Async duration is measured from EXECUTION (this claim/delivery), not from the
	// original enqueue time (job.StartedAt) – the queue wait is not scan work.
	execStarted := s.clock.Now()
	executionCtx := ctx
	if s.timeout > 0 {
		var cancel context.CancelFunc
		executionCtx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
		executionCtx = context.WithValue(executionCtx, scanBudgetParentKey{}, ctx)
	}
	report := func(stage string, pct int, events []ports.ScanDebugEvent) {
		if s.jobs == nil {
			return
		}
		job.Stage, job.Progress, job.DebugEvents = stage, pct, events
		_ = s.jobs.Save(executionCtx, job)
	}

	var (
		result *ScanResult
		err    error
	)
	if jobReadErr != nil {
		err = jobReadErr
	} else if opts.ProjectAnalysis && s.projectAnalysisRecorder == nil {
		// A Project analysis is published by the recorder; success without it would report a scan the
		// Project never sees (#1559). Fail before running the pipeline rather than skip the publication.
		err = errProjectAnalysisPublicationUnavailable
	} else if job.Kind == importedSBOMKind || opts.ImportedSBOMSHA256 != "" {
		// The active import can change while waiting. An older job without a digest cannot prove its input.
		imported, doc, ok, loadErr := s.loadImportedSBOMForRequest(executionCtx, engagementID, req, opts)
		target, kind := importedJobIdentity(imported)
		switch {
		case loadErr != nil:
			err = loadErr
			if claimed && importedLicense {
				err = importedLicenseReadError(loadErr)
			}
		case !ok || opts.ImportedSBOMSHA256 == "" || imported.SHA256 != opts.ImportedSBOMSHA256 || job.Target != target || job.Kind != kind:
			err = fmt.Errorf("%w: admitted SBOM is no longer available for this scan", shared.ErrConflict)
		default:
			result, err = s.runImportedSBOMPipeline(executionCtx, actor, engagementID, now, imported, doc, opts, report, &job)
		}
	} else {
		result, err = s.runPipeline(executionCtx, actor, engagementID, now, req, opts, report, shared.ID(job.ID))
	}
	if claimed && importedLicense && (errors.Is(err, ports.ErrStaleLease) || errors.Is(err, ports.ErrRetryable)) {
		return err
	}
	if retryErr := retryableScanInterruption(ctx, err); retryErr != nil {
		// The worker lost this delivery (lease loss or process shutdown) before the
		// pipeline produced a durable terminal result. Leave the backing ScanJob running
		// and release the queue claim for redelivery; a stale worker must not publish
		// ScanFailed. Evidence append failures remain terminal unless the vault can prove
		// the append did not occur.
		return retryErr
	}

	fin := s.clock.Now()
	if claimed && s.jobs != nil {
		done, completeErr := s.completeAtomically(ctx, engagementID, job, fin, result, err, opts, claim)
		if done {
			s.observeSyncTerminal(execStarted, err)
		}
		return completeErr
	}
	if err == nil && opts.ProjectAnalysis && s.projectAnalysisRecorder != nil {
		// Detach from the request's cancellation but KEEP the tenant that runScanJob's ctx
		// carries: the recorder reads the engagement through a tenant-scoped (RLS) repository,
		// and a bare context.Background() would drop the tenant and fail the whole scan at
		// the persistence boundary.
		completionCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.projectAnalysisCompletionTimeout)
		if result != nil {
			result.WebhookContext = opts.WebhookContext
			result.WebhookFork = opts.WebhookContext != nil && opts.NoBuildExecution
		}
		err = s.projectAnalysisRecorder.RecordProjectAnalysis(completionCtx, engagementID, job.ID, fin, result)
		cancel()
	}

	s.finishScanJob(&job, fin, result, err)
	if s.jobs != nil {
		// Detached from cancellation so the record still lands when the completion
		// timeout above has fired. context.WithoutCancel retains ctx values,
		// including the tenant required by the PostgreSQL snapshot writer.
		if saveErr := s.jobs.Save(context.WithoutCancel(ctx), job); saveErr != nil {
			// Do NOT return saveErr here: the durable queue treats a non-nil error as
			// redeliverable, but the scan already executed. The job is left stranded at
			// Status=Running (not terminal), so runScanJob's idempotency guard above would
			// NOT skip a redelivery – it would re-run the pipeline and seal a DUPLICATE "scan"
			// evidence link plus a phantom ScanRun row, violating the append-only evidence
			// chain. SweepStaleScans is the single component that finalizes a stranded running
			// job, so it alone counts the eventual "failed" outcome; observing here too would
			// double-count. Log and swallow instead.
			s.logger().Error("terminal scan job save failed; job left stranded for SweepStaleScans to finalize", "job_id", job.ID, "err", saveErr)
			return nil
		}
	}
	s.observeSyncTerminal(execStarted, err)
	return nil
}

// finishScanJob sets a scan job's terminal fields from the run's result and error.
func (s *Service) finishScanJob(job *ports.ScanJob, fin time.Time, result *ScanResult, err error) {
	job.FinishedAt, job.Progress = &fin, 100
	if result != nil {
		job.EngineOutcomes = scanrun.CloneEngineOutcomes(result.EngineOutcomes)
		job.EngineCoverage = scanrun.ComputeEngineCoverage(job.EngineOutcomes)
	} else if err != nil {
		job.EngineOutcomes = s.failedAttemptEngineOutcomes(job.EngineOutcomes, job.Stage, err)
		job.EngineCoverage = scanrun.ComputeEngineCoverage(job.EngineOutcomes)
	}
	if err != nil {
		job.Status, job.Stage, job.Error = ports.ScanFailed, "failed", truncateErr(err)
		// A partial result is useful for diagnostics, but a completion snapshot is
		// evidence of a successful scan only. Keeping one on this correction
		// would let a failed project-analysis publication notify as completed.
		job.NotificationSnapshot = notification.ScanSummary{}
	} else {
		job.Status, job.Stage = ports.ScanSucceeded, "done"
		if result != nil {
			job.NotificationSnapshot = result.notificationScanSummary(job.Target, job.Kind)
		}
	}
}

// runPipeline is the read-only tool chain (acquire -> detect -> SBOM -> vulns ->
// risk -> licenses -> findings -> persist). report() advances the progress bar.
func (s *Service) runImportedSBOMPipeline(ctx context.Context, actor string, engagementID shared.ID, now time.Time, record importedsbom.Record, doc *sbom.SBOM, opts ScanOptions, report func(stage string, pct int, events []ports.ScanDebugEvent), job *ports.ScanJob) (*ScanResult, error) {
	evidenceID := shared.ID(job.ID)
	ownershipSource, err := s.captureImportedOwnershipSource(ctx, actor, engagementID, record.TargetRef, opts.Mode, job)
	if err != nil {
		return nil, err
	}
	stage, pct := stageSBOM, 35
	trace := newScanDebugTrace(func(events []ports.ScanDebugEvent) { report(stage, pct, events) })
	inventoryCompleteness := importedCompleteness(doc)
	attempt := &ScanResult{Target: doc.TargetRef, ExecutionMode: opts.Mode, SBOM: doc, Completeness: inventoryCompleteness}
	attempt.setEnginePlan(s.engineOutcomePlan(opts, true, false))
	if inventoryCompleteness.Confident {
		attempt.completeEngine("inventory")
		attempt.completeEngine("dependency_resolution")
	} else {
		attempt.partialEngine("inventory", scanrun.ReasonAnalysisIncomplete, nil)
		attempt.partialEngine("dependency_resolution", scanrun.ReasonDependencyUnresolved, nil)
	}
	report(stage, pct, trace.snapshot())
	step := trace.start(stageSBOM, "imported-sbom", "cyclonedx", "Use imported SBOM as scan inventory", map[string]int{"components": countComponents(doc), "dependencies": len(doc.Dependencies)})
	trace.succeed(step, "Imported SBOM loaded", map[string]int{"components": countComponents(doc), "dependencies": len(doc.Dependencies)})

	var raws []vulnerability.RawFinding
	var vulns []vulnerability.Vulnerability
	var riskVersions map[string]string
	var riskMatches map[string]int
	var riskUnavailable map[string]string
	var detectionSourceWarnings []string
	var detectionProvenanceIncomplete bool
	var detectionReadinessWarn string     // snapshotted readiness verdict (captured once, applied at result build)
	var detectionReadinessIncomplete bool // true ⇒ no detection source had a usable DB for this scan
	var withheld []ports.WithheldAdvisoryNotice
	if opts.scansVulnerabilities() {
		stage, pct = stageVulns, 55
		report(stage, pct, trace.snapshot())
		if stopped, cancelErr := attempt.stopCoreForContext("sca", ctx); stopped {
			attempt.refreshEngineCoverage()
			return attempt, cancelErr
		}
		srcRaws, srcWarnings, srcErr := s.scanWithSources(ctx, doc, trace)
		detectionProvenanceIncomplete = detectionSourceProvenanceUnavailable(s.sources, doc)
		if srcErr != nil {
			attempt.Vulnerabilities = correlatedPartialVulnerabilities(doc, srcRaws)
			attempt.recordEngineError("sca", srcErr)
			attempt.refreshEngineCoverage()
			return attempt, srcErr
		}
		// Readiness, captured ONCE from the just-finished scan's provenance: under strict sources an empty
		// detection corpus (no source had a usable DB) aborts rather than return a misleading zero-vulnerability
		// result; non-strict carries the snapshot to the completeness site (applyDetectionReadiness) so a
		// concurrent advisory sync cannot flip the verdict between the scan and result build.
		var readyErr error
		detectionReadinessWarn, detectionReadinessIncomplete, readyErr = s.detectionReadinessAll(ctx, doc)
		if readyErr != nil {
			attempt.recordEngineError("sca", readyErr)
			attempt.refreshEngineCoverage()
			return attempt, readyErr
		}
		var withheldWarnings []string
		var withheldErr error
		withheld, withheldWarnings, withheldErr = s.withheldAdvisories(ctx, doc)
		if withheldErr != nil {
			attempt.recordEngineError("sca", withheldErr)
			attempt.refreshEngineCoverage()
			return attempt, withheldErr
		}
		srcWarnings = append(srcWarnings, withheldWarnings...)
		raws = append(raws, srcRaws...)
		detectionSourceWarnings = srcWarnings
		step = trace.start(stageVulns, "correlate", "", "Correlate and deduplicate vulnerability findings", map[string]int{"raw_findings": len(raws)})
		raws = s.expandFindingAliases(ctx, raws) // widen cross-source aliases so one CVE under non-overlapping ids merges
		vulns = vulnerability.Correlate(raws)
		trace.succeed(step, "Vulnerabilities correlated", map[string]int{"raw_findings": len(raws), "vulnerabilities": len(vulns)})
		if s.sevEnricher != nil {
			step = trace.start(stageVulns, "severity-backfill", "severity-enricher", "Backfill unknown severities from NVD", map[string]int{"vulnerabilities": len(vulns)})
			sr := s.sevEnricher.Enrich(ctx, vulns)
			vulns = sr.Vulns
			trace.succeed(step, "Severity backfilled", map[string]int{"vulnerabilities": len(vulns), "backfilled": sr.Matches})
		}
		stage, pct = stageRisk, 75
		report(stage, pct, trace.snapshot())
		if s.riskEnricher != nil {
			step = trace.start(stageRisk, "risk-enrichment", "risk-enricher", "Enrich vulnerabilities with risk signals", map[string]int{"vulnerabilities": len(vulns)})
			r := s.riskEnricher.Enrich(ctx, vulns)
			vulns, riskVersions, riskMatches, riskUnavailable = r.Vulns, r.Versions, r.Matches, r.Unavailable
			trace.succeed(step, "Risk enrichment completed", map[string]int{"vulnerabilities": len(vulns)})
		}
		vulnerability.SortByRisk(vulns)
		attachDependencyPaths(doc, vulns)
		classifyVulns(doc, vulns)
		attempt.settleVulnerabilityEngine(len(srcWarnings) > 0 || detectionReadinessIncomplete || detectionProvenanceIncomplete, false, withheld)
		attempt.WithheldAdvisories = withheld
		attempt.Vulnerabilities = vulns
	}

	var lics []ports.LicenseFinding
	var licenseCoverage sbom.LicenseCoverage
	var componentLicenses []ComponentLicenseAudit
	var licenseCoverageBreakdown LicenseCoverageBreakdown
	if opts.scansLicenses() {
		stage, pct = stageLicense, 85
		report(stage, pct, trace.snapshot())
		if stopped, cancelErr := attempt.stopCoreForContext("licenses", ctx); stopped {
			attempt.refreshEngineCoverage()
			return attempt, cancelErr
		}
		if s.licEnricher != nil {
			step = trace.start(stageLicense, "license-enrichment", "license-enricher", "Enrich component license metadata", map[string]int{"components": countComponents(doc)})
			doc.Components = s.licEnricher.Enrich(ctx, doc.Components)
			trace.succeed(step, "License metadata enrichment completed", map[string]int{"components": countComponents(doc)})
		}
		step = trace.start(stageLicense, "license-policy", "license-policy", "Evaluate component licenses against policy", map[string]int{"components": countComponents(doc)})
		var err error
		lics, err = s.licScan.Scan(ctx, doc)
		if err != nil {
			trace.fail(step, err)
			attempt.recordEngineError("licenses", err)
			attempt.refreshEngineCoverage()
			return attempt, fmt.Errorf("scan licenses: %w", err)
		}
		trace.succeed(step, "License policy scan completed", map[string]int{"components": countComponents(doc), "licenses": len(lics)})
		licenseCoverage = sbom.ComputeLicenseCoverage(doc.Components)
		componentLicenses = buildComponentLicenseAudit(doc, lics)
		licenseCoverageBreakdown = buildLicenseCoverageBreakdown(doc.Components)
		attempt.completeEngine("licenses")
		attempt.Licenses = lics
	}

	stage, pct = stageFindings, 92
	report(stage, pct, trace.snapshot())
	step = trace.start(stageFindings, "derive-findings", "", "Derive findings from imported SBOM scan outputs", map[string]int{"vulnerabilities": len(vulns), "licenses": len(lics)})
	toolVersions := make(map[string]string, len(s.prov.ToolVersions)+len(riskVersions)+2)
	for k, v := range s.prov.ToolVersions {
		toolVersions[k] = v
	}
	for k, v := range riskVersions {
		toolVersions[k] = v
	}
	if doc.GeneratorVersion != "" {
		toolVersions["imported-sbom-generator"] = doc.GeneratorVersion
	}
	toolVersions["imported-sbom"] = record.SpecVersion
	grypeDB, sourceWarnings := recordSourceProvenance(s.sources, len(doc.Components), opts.scansVulnerabilities(), toolVersions)
	admission, _ := inventoryAdmissionFrom(ctx)
	snap := ports.ScanSnapshot{ToolVersions: toolVersions, VulnDBSnapshot: vulnDBSnapshot(s.prov.VulnDBSource, now), GrypeDBVersion: grypeDB,
		InventoryAdmission: admission, InventoryCompleteness: inventoryCompletenessState(inventoryCompleteness.Confident),
		InventoryAuthoritative: inventoryCompleteness.Confident, InventoryAuthorityReason: "server_validated_import_artifact"}
	// The freshness policy covers vulnerability/risk feeds, so it applies only when matching was selected.
	if opts.scansVulnerabilities() {
		sourceWarnings = append(sourceWarnings, dbFreshnessWarnings(toolVersions, now, s.dbMaxAgeDays)...)
	}
	sourceWarnings = append(sourceWarnings, riskUnavailableWarnings(riskUnavailable)...) // a risk feed that could not be read
	sourceWarnings = append(sourceWarnings, detectionSourceWarnings...)                  // sources skipped by the non-strict degrade policy
	sourceWarnings = append(sourceWarnings, withheldAdvisoryWarnings(withheld)...)       // catalog records withheld for a scanned package
	manifest := buildManifest(toolVersions, snap.VulnDBSnapshot, grypeDB, doc)
	manifest.SBOMSHA256 = record.SHA256
	result := &ScanResult{
		Target:                   doc.TargetRef,
		ScanMode:                 opts.Mode,
		ExecutionMode:            opts.Mode,
		SBOM:                     doc,
		Vulnerabilities:          vulns,
		Licenses:                 lics,
		ComponentLicenses:        componentLicenses,
		ToolVersions:             toolVersions,
		VulnDBSnapshot:           snap.VulnDBSnapshot,
		Completeness:             inventoryCompleteness,
		LicenseCoverage:          licenseCoverage,
		LicenseCoverageBreakdown: licenseCoverageBreakdown,
		Manifest:                 manifest,
		RiskMatches:              riskMatches,
		RiskUnavailable:          riskUnavailable,
		SourceWarnings:           sourceWarnings,
		DebugEvents:              trace.snapshot(),
		LineCoverage:             opts.LineCoverage,
		Gate:                     opts.Gate,
	}
	result.setEnginePlan(s.engineOutcomePlan(opts, true, false))
	if inventoryCompleteness.Confident {
		result.completeEngine("inventory")
		result.completeEngine("dependency_resolution")
	} else {
		result.partialEngine("inventory", scanrun.ReasonAnalysisIncomplete, nil)
		result.partialEngine("dependency_resolution", scanrun.ReasonDependencyUnresolved, nil)
	}
	if opts.scansVulnerabilities() {
		result.settleVulnerabilityEngine(len(detectionSourceWarnings) > 0 || detectionReadinessIncomplete || detectionProvenanceIncomplete, false, withheld)
		result.WithheldAdvisories = withheld
	}
	if opts.scansLicenses() {
		result.completeEngine("licenses")
	}
	result.refreshEngineCoverage()
	applyDetectionReadiness(result, detectionReadinessWarn, detectionReadinessIncomplete) // empty detection corpus ⇒ not-confident + warning (non-strict)
	result.Findings = buildFindings(engagementID, result, now, s.minSeverity, s.ignoreUnfixed, nil)
	result.MinSeverity = s.minSeverity
	result.VulnsBelowThreshold = countBelowThreshold(vulns, s.minSeverity)
	result.UnfixedSuppressed = countUnfixedSuppressed(vulns, s.minSeverity, s.ignoreUnfixed)
	result.FindingQuality = computeFindingQuality(result)
	trace.succeed(step, "Findings derived", map[string]int{"vulnerabilities": len(vulns), "licenses": len(lics), "findings": len(result.Findings)})
	result.DebugEvents = trace.snapshot()
	result.Coverage = sbom.CoverageByEcosystem(*result.SBOM)
	result.SBOMQuality = sbom.Quality(*result.SBOM)

	if opts.scansVulnerabilities() && s.correlation != nil {
		if report := vulnerability.CrossCheck(detectionSourceNames(s.sources), raws); len(report.Disagreements) > 0 {
			_, _ = s.correlation.Record(ctx, engagementID, report)
		}
	}
	// The UI cache may combine different scan modes. Native comparison evidence
	// must contain only the detections from this execution, captured beforehand.
	result.refreshEngineCoverage()
	publicationCtx, cancelPublication, err := scanPublicationContext(ctx)
	if err != nil {
		return result, err
	}
	defer cancelPublication()
	ctx = publicationCtx
	if opts.Mode == ScanModeLicenses && !evidenceID.IsZero() {
		// Without the admitted generation, SaveScan would create a fresh snapshot on every delivery.
		if s.scans != nil && admission.Generation <= 0 {
			return result, fmt.Errorf("%w: run %s: the delivery has no admitted inventory generation: %w", shared.ErrConflict, evidenceID, errSealedRunResumeRefused)
		}
		// The imported bytes and denied keys alone cannot prove enriched inventory or policy decisions.
		facts, err := json.Marshal(struct {
			SBOMSHA256        string
			Scope             string
			Generation        int64
			Components        []sbom.Component
			Licenses          []ports.LicenseFinding
			ComponentLicenses []ComponentLicenseAudit
		}{record.SHA256, admission.Scope, admission.Generation, doc.Components, lics, componentLicenses})
		if err != nil {
			return result, fmt.Errorf("marshal imported license facts: %w", err)
		}
		result.licenseFactsSHA256 = fmt.Sprintf("%x", sha256.Sum256(facts))
	}
	assessmentResult := s.copyAssessmentScanResult(result)
	// Notifications compare admitted jobs. The native run below still identifies the uploaded artifact.
	result.notificationSummary = notification.NewScanSummary(notificationTargetKey(job.Target, job.Kind), job.Kind, result.EngineCoverage.Complete(), assessmentResult.Findings)
	// Inline and queued jobs have an ID before publication. Older payloads
	// lack the admitted artifact ID. They can recover verified evidence, but
	// cannot prove that the current cache belongs to their upload.
	claim, claimed := ports.QueueClaimFrom(ctx)
	storedLicense := opts.Mode == ScanModeLicenses && (claimed || !evidenceID.IsZero())
	cacheEligible := !storedLicense || (!opts.importedSBOMID.IsZero() && opts.importedSBOMID == record.ID)
	var previousData []byte
	var loadErr error
	if s.results != nil && cacheEligible {
		previousData, loadErr = s.results.LatestResult(ctx, engagementID)
		if loadErr == nil {
			var previous ScanResult
			// A source result hashes normalized components. Only the imported file
			// digest can establish that cached facts belong to this document.
			if json.Unmarshal(previousData, &previous) == nil && (opts.Mode != ScanModeLicenses ||
				(record.SHA256 != "" && previous.Manifest.SBOMSHA256 == record.SHA256 &&
					(previous.SBOM == nil || previous.SBOM.ID.IsZero() || previous.SBOM.ID == record.ID))) {
				mergeCachedScanResult(result, previous, opts)
			}
		}
	}
	result.VulnsBelowThreshold = countBelowThreshold(result.Vulnerabilities, s.minSeverity)
	result.UnfixedSuppressed = countUnfixedSuppressed(result.Vulnerabilities, s.minSeverity, s.ignoreUnfixed)
	result.FindingQuality = computeFindingQuality(result)
	applyDetectionPriority(result, opts.DetectionPriority)
	quarantineUnkeyedEntropySecrets(result)
	s.attachCompliance(result)
	result.ReproDigest = ReproDigest(result)
	// A claim can be lost during cache composition, before the first evidence link.
	if opts.Mode == ScanModeLicenses {
		if err := s.verifyLicenseClaim(ctx); err != nil {
			return result, err
		}
	}
	evidenceRef, err := s.sealEvidenceFailClosedWithID(ctx, actor, engagementID, now, result, evidenceID)
	if err != nil {
		return result, err
	}
	result.ScanID = evidenceRef.String()
	runRequest := ports.AcquireRequest{Kind: ports.TargetUpload, Value: record.TargetRef}
	// An imported license redelivery can find the run this job already sealed.
	// Reuse it only when it verifies against this delivery, then republish the
	// idempotent steps below.
	resumed, err := s.resumeSealedAssessmentScanRun(ctx, importedLicenseRecovery, engagementID, evidenceID, now, runRequest, assessmentResult, record.SHA256)
	if err != nil {
		return result, err
	}
	// A worker can lose its first claim before sealing. Retry refunds the attempt
	// but the next claim still advances the fence.
	if resumed || (claimed && opts.Mode == ScanModeLicenses && claim.Fence > 1) {
		// A lease can expire while reconstructing the result. Recheck before
		// replaying any publication, and keep the final transaction fenced.
		if err := s.verifyLicenseClaim(ctx); err != nil {
			return result, err
		}
	}
	assessmentRunID := evidenceID
	if !resumed {
		if assessmentRunID, err = s.persistAssessmentScanRun(ctx, engagementID, evidenceID, now, runRequest, assessmentResult, record.SHA256); err != nil {
			return result, err
		}
	}
	ctx = s.ownershipFindingContext(ctx, ownershipSource, "", result)
	var inventoryPublication sbom.InventoryPublication
	if s.scans != nil {
		saved, err := s.scans.SaveScan(ctx, engagementID, doc, vulns, snap)
		if err != nil {
			return result, fmt.Errorf("persist scan: %w", err)
		}
		inventoryPublication = saved.Publication
		if saved.SkippedVulnerabilities > 0 {
			if err := s.audit.Record(ctx, ports.AuditEntry{Actor: actor, Action: "sca.scan.vulns_unlinked", Target: doc.TargetRef, Metadata: map[string]string{"engagement": engagementID.String(), "count": strconv.Itoa(saved.SkippedVulnerabilities)}, At: s.clock.Now()}); err != nil {
				return result, fmt.Errorf("audit unlinked vulns: %w", err)
			}
		}
	}
	if s.findings != nil {
		if err := s.findings.Upsert(ctx, result.Findings); err != nil {
			return result, fmt.Errorf("persist findings: %w", err)
		}
		if err := s.assessFindingSLAs(ctx, result); err != nil {
			s.logger().Warn("assess SCA finding SLAs failed (best-effort)", "err", err)
		}
		if err := s.reconcileVulnerabilities(ctx, inventoryPublication); err != nil {
			s.logger().Warn("reconcile persisted SBOM vulnerabilities failed; durable inventory work will retry", "err", err)
		}
		if err := s.attributeFindings(ctx, engagementID, strings.TrimSpace(doc.TargetRef), result); err != nil {
			s.logger().Warn("attribute SCA findings failed (best-effort)", "err", err)
		}
		// Replaying a sealed license run must preserve decisions edited since the first delivery.
		if !resumed {
			s.reapplyPersistedVEX(ctx, engagementID)
		}
	}
	if s.aiReviews != nil {
		if err := s.aiReviews.RecordScan(ctx, engagementID, evidenceRef, result.Findings, result.AITriage); err != nil {
			return result, fmt.Errorf("record AI-triage reviews: %w", err)
		}
	}
	var admitted *importedsbom.Metadata
	if storedLicense {
		meta := record.Metadata()
		admitted = &meta
	}
	if cacheEligible && (admitted == nil || !inventoryPublication.Superseded) {
		s.publishScanResult(ctx, engagementID, job.ID, admitted, result, previousData, loadErr)
	}
	if err := s.ownershipSourceReady(ctx, ownershipSource); err != nil {
		return result, err
	}
	if err := s.notifyAssessmentScanRun(ctx, engagementID, assessmentRunID); err != nil {
		if job.Kind == importedSBOMKind && opts.Mode == ScanModeLicenses {
			if claimed && errors.Is(err, ports.ErrAssessmentLifecycleRead) {
				err = importedLicenseReadError(err)
			}
			return result, fmt.Errorf("%s: %w", strandedScanReasonSealedRun, err)
		}
		return result, err
	}
	return result, nil
}

// noteIaCUnprocessed records one misconfig pass's unprocessed rendered inputs under scope, keeping the
// combined list within ports.MaxMisconfigUnprocessedInputs. The engine outcome counts stay exact.
func (r *ScanResult) noteIaCUnprocessed(scope string, inputs []ports.MisconfigUnprocessedInput) {
	for _, in := range inputs {
		if len(r.IaCUnprocessedInputs) >= ports.MaxMisconfigUnprocessedInputs {
			return
		}
		in.Scope = scope
		r.IaCUnprocessedInputs = append(r.IaCUnprocessedInputs, in)
	}
}

func (s *Service) verifyLicenseClaim(ctx context.Context) error {
	claim, ok := ports.QueueClaimFrom(ctx)
	if !ok || s.jobs == nil {
		return nil
	}
	readCtx, cancel := context.WithTimeout(ctx, s.jobReadTimeout())
	defer cancel()
	if err := s.leasedCompleter.VerifyClaim(readCtx, claim.ID, claim.Fence); err != nil {
		if errors.Is(err, ports.ErrStaleLease) {
			return err
		}
		return fmt.Errorf("verify imported license claim: %w", temporaryLicenseRead{err})
	}
	return nil
}

func (s *Service) publishScanResult(ctx context.Context, engagementID shared.ID, jobID string, admitted *importedsbom.Metadata, result *ScanResult, expected []byte, readErr error) {
	if s.results == nil {
		return
	}
	data, err := json.Marshal(result)
	if err != nil {
		return
	}
	if admitted == nil {
		_ = s.results.SaveResult(ctx, engagementID, data)
		return
	}
	conditional, ok := s.results.(ports.ConditionalScanResultStore)
	if !ok {
		return
	}
	if readErr != nil && !errors.Is(readErr, shared.ErrNotFound) {
		return
	}
	if admitted.EngagementID != engagementID || !s.isLatestScanJob(ctx, engagementID, jobID) {
		return
	}
	if _, err := conditional.SaveResultIfUnchanged(ctx, *admitted, expected, readErr == nil, data); err != nil {
		s.logger().Warn("conditional scan result was not published (best-effort cache)", "job_id", jobID, "err", err)
	}
}

// isLatestScanJob reports whether jobID is still the assessment's newest scan job.
func (s *Service) isLatestScanJob(ctx context.Context, engagementID shared.ID, jobID string) bool {
	if s.jobs == nil {
		return false
	}
	latest, err := s.jobs.LatestForEngagement(ctx, engagementID)
	return err == nil && latest.ID == jobID
}

// assessFindingSLAs is an opt-in enrichment after finding persistence (the PostgreSQL SLA schema has
// a composite finding foreign key). It retains every successful view and reports all failures to the
// caller for logging; an unavailable governance dependency must never turn a committed scan into a
// client-visible failure. Continuous-intelligence reconciliation may immediately replace a basic
// finding-only assessment with a richer one carrying PoC/exploitation provenance.
func (s *Service) assessFindingSLAs(ctx context.Context, result *ScanResult) error {
	if s.slaAssessor == nil || result == nil {
		return nil
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return fmt.Errorf("%w: tenant context is required for sla assessment", shared.ErrValidation)
	}
	views := make([]sla.View, 0, len(result.Findings))
	var assessmentErrors []error
	for _, item := range result.Findings {
		view, err := s.slaAssessor.AssessFinding(ctx, shared.TenantOrDefault(tenantID), item)
		if err != nil {
			assessmentErrors = append(assessmentErrors, fmt.Errorf("assess finding %s sla: %w", item.ID, err))
			continue
		}
		views = append(views, view)
	}
	result.SLAs = views
	return errors.Join(assessmentErrors...)
}

// normalizedSourceTarget is the same canonical request identity authorized for a
// source scan; it never infers an asset from findings, SBOM content, or source prose.
func normalizedSourceTarget(req ports.AcquireRequest) string {
	return strings.TrimSpace(normalizeLocalTarget(req).Value)
}

// attributeFindings binds the final producer-owned finding set to its governed
// target. An image uses only its exact resolved manifest digest; every other SCA
// producer uses the normalized authoritative request target. ReproDigest is the
// reproducibility provenance for the complete observed finding set.
func (s *Service) attributeFindings(ctx context.Context, engagementID shared.ID, sourceTarget string, result *ScanResult) error {
	if s.attributor == nil {
		return nil
	}
	if s.assets == nil || result == nil || strings.TrimSpace(result.ReproDigest) == "" {
		return fmt.Errorf("%w: SCA finding attribution is not fully configured", shared.ErrValidation)
	}
	eng, err := s.engagements.GetByID(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("load attribution engagement: %w", err)
	}
	tenantID := shared.TenantOrDefault(eng.TenantID)
	kind, key, name := asset.KindRepository, strings.TrimSpace(sourceTarget), strings.TrimSpace(sourceTarget)
	if result.Image != nil {
		kind, key, name = asset.KindImage, result.Image.Digest, result.Image.Reference
		if !validManifestDigest(key) {
			return fmt.Errorf("%w: image finding attribution requires an exact sha256 manifest digest", shared.ErrValidation)
		}
	} else if key == "" {
		return fmt.Errorf("%w: source finding attribution requires a normalized target", shared.ErrValidation)
	}
	a, err := s.assets.GetAssetByKey(ctx, tenantID, kind, key)
	if errors.Is(err, shared.ErrNotFound) {
		if s.ids == nil || s.clock == nil {
			return fmt.Errorf("%w: SCA asset creation needs ids and clock", shared.ErrValidation)
		}
		a, err = asset.New(s.ids.NewID(), tenantID, kind, key, name, nil, s.clock.Now())
		if err != nil {
			return fmt.Errorf("create attribution asset: %w", err)
		}
		if err := s.assets.UpsertAsset(ctx, a); err != nil {
			return fmt.Errorf("persist attribution asset: %w", err)
		}
		// Natural-key upsert may race; use the canonical stored ID for the binding.
		a, err = s.assets.GetAssetByKey(ctx, tenantID, kind, key)
	}
	if err != nil {
		return fmt.Errorf("resolve attribution asset: %w", err)
	}
	findingIDs := make([]shared.ID, 0, len(result.Findings))
	for _, f := range result.Findings {
		findingIDs = append(findingIDs, f.ID)
	}
	if err := s.attributor.Record(ctx, engagementID, a.ID, "sca:"+a.ID, shared.ID(result.ReproDigest), asset.EdgeObserved, findingIDs); err != nil {
		return &ports.PartialWriteError{Operation: "sca findings", IDs: findingIDs, Err: fmt.Errorf("record SCA finding attribution: %w", err)}
	}
	return nil
}

func validManifestDigest(digest string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(digest, prefix) || len(digest) != len(prefix)+64 {
		return false
	}
	for _, r := range digest[len(prefix):] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// recordScannedImage records a completed image scan's manifest digest under the engagement's tenant
// (#446), so the fleet cluster agent can correlate a running digest with this scan. Best-effort:
// every failure (no recorder, non-image scan, tenant lookup, or store write) is a no-op/logged and
// never fails the scan — a missed record just surfaces later as a conservative "unscanned" gap. It is
// a small helper (rather than inline) so it is unit-testable without the full scan pipeline.
func (s *Service) recordScannedImage(ctx context.Context, engagementID shared.ID, result *ScanResult) {
	if s.scannedImages == nil || result == nil || result.Image == nil || result.Image.Digest == "" {
		return
	}
	eng, err := s.engagements.GetByID(ctx, engagementID)
	if err != nil {
		s.logger().Warn("record scanned image: engagement lookup failed (best-effort)", "digest", result.Image.Digest, "err", err)
		return
	}
	if err := s.scannedImages.MarkScanned(ctx, eng.TenantID, result.Image.Digest, s.clock.Now()); err != nil {
		s.logger().Warn("record scanned image digest failed (best-effort)", "digest", result.Image.Digest, "err", err)
	}
}

func importedCompleteness(doc *sbom.SBOM) ports.Completeness {
	resolved := 0
	for _, c := range doc.Components {
		if sbom.IsResolvedVersion(c.Version) {
			resolved++
		}
	}
	return ports.Completeness{ComponentsTotal: len(doc.Components), ComponentsResolved: resolved, Confident: resolved == len(doc.Components), Warning: "imported client SBOM used as scan inventory; source-only analyzers skipped"}
}

func inventoryCompletenessState(complete bool) sbom.InventoryCompleteness {
	if complete {
		return sbom.InventoryComplete
	}
	return sbom.InventoryIncomplete
}

// osCoverageWarnings builds the structured OS-package coverage warnings from the cataloger's signals, so none
// of the non-clean states is ever silent. A CentOS 7 rootfs can contain both
// verified base RPMs and packages whose origin is unsupported; both signals
// must remain visible even if every cataloged component deduplicates against
// an earlier SBOM producer.
//   - unsupportedDistro: a recognized-but-deliberately-unmatched distro (CentOS Stream / CentOS >=8) →
//     coverage=unsupported, never aliased to another distro's advisories.
//   - approximateDistro: a distro resolved through another distro's ecosystem (CentOS Linux 7 → Red Hat:7) →
//     coverage=approximate provenance, so a Red Hat finding on a CentOS 7 package is never mistaken for
//     native CentOS-feed coverage and the EPEL/SIG/third-party scope limit is explicit.
//   - unresolved: packages cataloged but the release could not be keyed at all.
func osCoverageWarnings(osPkgsCataloged int, unsupportedDistro, approximateDistro string, unresolved bool) []string {
	var out []string
	if unsupportedDistro != "" {
		out = append(out, fmt.Sprintf(
			"%d OS package(s) cataloged from %s with coverage=unsupported outside the reviewed advisory scope; packages without verified origin were NOT matched or treated as clean", osPkgsCataloged, unsupportedDistro))
	}
	if approximateDistro != "" {
		out = append(out, fmt.Sprintf(
			"OS package(s) cataloged from %s: coverage=approximate for verified base RPMs matched against Red Hat 7 advisories; other RPMs require independent origin proof and remain unsupported", approximateDistro))
	}
	if unresolved {
		out = append(out, fmt.Sprintf(
			"%d OS package(s) cataloged but the distro release could not be resolved (/etc/os-release absent, garbled, or inconsistent with the package database) – OS advisories were NOT matched", osPkgsCataloged))
	}
	return out
}

func applyOSCoverageCompleteness(completeness *ports.Completeness, unsupportedDistro string, unresolved bool) bool {
	if unsupportedDistro == "" && !unresolved {
		return false
	}
	completeness.Confident = false
	const gap = "OS package advisory coverage is incomplete; a low finding count does not mean the image is clean"
	if completeness.Warning == "" {
		completeness.Warning = gap
	} else {
		completeness.Warning = gap + "; " + completeness.Warning
	}
	return true
}

func (s *Service) runPipeline(ctx context.Context, actor string, engagementID shared.ID, now time.Time, req ports.AcquireRequest, opts ScanOptions, report func(stage string, pct int, events []ports.ScanDebugEvent), evidenceID shared.ID) (scanResult *ScanResult, scanErr error) {
	// A manifest resolver reaches a package registry, so it runs sandboxed under an egress policy,
	// and the sandbox refuses a policy that carries no authoritative execution identity. Without
	// this the resolvers failed for exactly that reason whenever the sandbox was on, which is the
	// configuration production requires: a project with a manifest but no lockfile then resolved
	// to nothing and the scan reported it as having no recognized dependency manifests.
	//
	// The evidence record is the binding, because it is the control-plane row this scan already
	// writes and the one an auditor would reconcile a network authorization against.
	ctx = ports.WithEgressExecution(ctx, "sca", evidenceID.String())
	var err error
	req, err = s.pinUploadedSource(ctx, engagementID, req)
	if err != nil {
		return nil, err
	}
	stage, pct := stageAcquire, 5
	trace := newScanDebugTrace(func(events []ports.ScanDebugEvent) { report(stage, pct, events) })
	// Keep attempt facts from the first external operation. Fatal paths must not
	// make the job reconstruct completion from its progress label.
	attempt := &ScanResult{Target: req.Value, ExecutionMode: opts.Mode, EngineOutcomes: s.engineOutcomePlan(opts, false, true)}
	activeEngine := "inventory"
	defer func() {
		if scanErr == nil {
			return
		}
		if scanResult == nil {
			scanResult = attempt
		}
		if scanResult == attempt && activeEngine != "" {
			attempt.recordEngineError(activeEngine, scanErr)
		}
		for i := range scanResult.EngineOutcomes {
			outcome := &scanResult.EngineOutcomes[i]
			if outcome.Required && outcome.Execution == scanrun.EngineNotRun && outcome.Reason == scanrun.ReasonNone {
				outcome.Reason = scanrun.ReasonUpstreamFailure
				if errors.Is(scanErr, context.DeadlineExceeded) {
					outcome.Reason = scanrun.ReasonBudgetExhausted
				}
			}
		}
		scanResult.DebugEvents = trace.snapshot()
		scanResult.refreshEngineCoverage()
	}()
	report(stage, pct, trace.snapshot())
	if stopped, cancelErr := attempt.stopCoreForContext("inventory", ctx); stopped {
		activeEngine = ""
		attempt.refreshEngineCoverage()
		return attempt, cancelErr
	}
	step := trace.start(stageAcquire, "acquire", "", "Acquire and prepare target workspace", nil)
	if opts.CodeQuality && req.Kind == ports.TargetGit {
		req.RequireCodeQualityHistory = true
	}
	ws, err := s.acquirer.Acquire(ctx, req)
	if err != nil {
		trace.fail(step, err)
		attempt.failEngine("inventory", scanrun.ReasonEngineError)
		attempt.refreshEngineCoverage()
		return attempt, fmt.Errorf("acquire target: %w", err)
	}
	attempt.EngineOutcomes = s.engineOutcomePlan(opts, false, ws.Image == nil)
	attempt.completeEngine("inventory")
	if opts.ProjectAnalysis && len(opts.Gate.Conditions) == 0 {
		data, readErr := readGateFile(ws.Dir)
		if readErr != nil {
			trace.fail(step, readErr)
			return nil, readErr
		}
		if len(data) > 0 {
			if s.gateDecoder == nil {
				return nil, fmt.Errorf("%w: project quality gate decoder is not configured", shared.ErrValidation)
			}
			opts.Gate, err = s.gateDecoder(data)
			if err != nil {
				trace.fail(step, err)
				return nil, fmt.Errorf("load project quality gate: %w", err)
			}
		}
	}
	trace.succeed(step, "Target workspace acquired", nil)
	defer func() { _ = ws.Close() }()
	ownershipSource, err := s.captureOwnershipSource(ctx, actor, engagementID, req, ws)
	if err != nil {
		return nil, err
	}

	stage, pct = stageDetect, 20
	report(stage, pct, trace.snapshot())
	if stopped, cancelErr := attempt.stopCoreForContext("inventory", ctx); stopped {
		activeEngine = ""
		attempt.refreshEngineCoverage()
		return attempt, cancelErr
	}
	step = trace.start(stageDetect, "language-detection", "", "Detect source languages", nil)
	langs, err := s.detector.Detect(ctx, ws.Dir)
	if err != nil {
		trace.fail(step, err)
		attempt.failEngine("inventory", scanrun.ReasonEngineError)
		attempt.refreshEngineCoverage()
		return attempt, fmt.Errorf("detect languages: %w", err)
	}
	trace.succeed(step, "Languages detected", map[string]int{"languages": len(langs)})
	attempt.Languages = langs
	stage, pct = stageSBOM, 35
	report(stage, pct, trace.snapshot())
	if stopped, cancelErr := attempt.stopCoreForContext("inventory", ctx); stopped {
		activeEngine = ""
		attempt.refreshEngineCoverage()
		return attempt, cancelErr
	}
	step = trace.start(stageSBOM, "sbom-generation", "sbom", "Generate SBOM", nil)
	// Content+version-addressed cache (opt-in): on an unchanged tree scanned with the same producer, reuse
	// the cataloged SBOM and skip generation; a producer version bump makes the key miss (Trivy's
	// analyzer-version invalidation). Best-effort – a miss/error just regenerates.
	// The cache key names the producer that will run, resolved BEFORE the lookup. The provenance map
	// cannot provide it: the generator's version is stamped there only after a successful generation,
	// so a key built from it reads the same for every producer and serves one producer's inventory to
	// another (#1638). An identity that cannot be established disables the cache for this scan, so a
	// selected-but-unavailable producer fails visibly instead of being masked by a hit.
	doc, cacheHit, sbomGenErr := s.loadOrGenerateSBOM(ctx, ws.Dir)
	if sbomGenErr != nil {
		// Degrade, don't abort. An SBOM producer (syft) failing or being absent must NOT discard the
		// source-only analyzers (secret / SAST / misconfig) — they run in-process, need no SBOM, and
		// doctor advertises them as available with no external setup. Continue with an empty inventory
		// and mark the scan INCOMPLETE (below) so the missing dependency/vuln/license coverage is
		// explicit, never a silent clean result.
		trace.fail(step, sbomGenErr)
	}
	// Stamp the SBOM's creation time from the scan clock (an NTIA minimum element the producers don't set).
	// Applied AFTER the cache block so it is the CURRENT scan's time on both a fresh generate and a cache hit
	// (the cache stores component content, not this per-scan timestamp), and so a cached SBOM never carries a
	// stale one. Excluded from ReproDigest, so it does not perturb reproducibility.
	if doc != nil && doc.Audit.CreatedAt.IsZero() {
		doc.Audit.CreatedAt = now
		doc.Audit.UpdatedAt = now
	}
	// An SBOM producer that could not reach a package repository returns a SMALLER tree, not an error, and a
	// small tree is indistinguishable from a small project. Read what it could not resolve so a rate limit or
	// an unreachable repository is stated rather than inferred.
	var producerWarnings []string
	if reporter, ok := s.sbomGen.(ports.SBOMWarningReporter); ok {
		producerWarnings = reporter.SBOMWarnings()
	}
	// Warnings carried on the document belong to this generation only; a cached document has none to replay.
	if doc != nil && !cacheHit {
		producerWarnings = append(producerWarnings, doc.Warnings...)
	}
	if doc != nil {
		if diagnostic := doc.BunPeers.Diagnostic(); diagnostic != "" {
			producerWarnings = append(producerWarnings, diagnostic)
		}
	}
	if sbomGenErr == nil {
		trace.succeed(step, "SBOM generated", map[string]int{"components": countComponents(doc), "dependencies": len(doc.Dependencies), "cache_hit": boolToInt(cacheHit)})
	}
	// SBOM producer cross-check: when a 2nd producer is configured, diff the two RAW
	// component sets – BEFORE enrichment, so it compares the PRODUCERS themselves, not a shared post-process –
	// and record components only one producer emitted as ungated CapCorrelation judgments for human review.
	// Best-effort + opt-in: a 2nd-producer error is ignored (the scan never fails); never auto-resolved.
	if s.sbomCrossCheck != nil && s.sbomGen2 != nil {
		step = trace.start(stageSBOM, "sbom-cross-check", "sbom", "Cross-check SBOM producer output", map[string]int{"components": countComponents(doc)})
		if doc2, derr := s.sbomGen2.Generate(ctx, ws.Dir); derr == nil && doc2 != nil {
			disagreements := 0
			if rep := sbom.CrossCheck([]string{doc.Source, doc2.Source}, []*sbom.SBOM{doc, doc2}); len(rep.Disagreements) > 0 {
				disagreements = len(rep.Disagreements)
				_, _ = s.sbomCrossCheck.Record(ctx, engagementID, rep)
			}
			trace.succeed(step, "SBOM cross-check completed", map[string]int{"components": countComponents(doc), "crosscheck_components": countComponents(doc2), "disagreements": disagreements})
		} else if derr != nil {
			trace.fail(step, derr)
		} else {
			trace.succeed(step, "SBOM cross-check skipped", map[string]int{"components": countComponents(doc)})
		}
	}
	// Enrich the SBOM from manifests Syft under-uses: reconstruct
	// Gemfile.lock dependency edges, recover Maven/Gradle deps Syft can't resolve
	// from source (added BEFORE detection so they get vuln + license scanned), and
	// refine scope via pnpm workspace attribution. Best-effort: what it left out makes the inventory partial.
	var enrichmentWarnings []string
	if s.sbomEnricher != nil {
		before := countComponents(doc)
		step = trace.start(stageSBOM, "sbom-enrichment", "manifest-enricher", "Enrich SBOM from manifests", map[string]int{"components": before})
		enrichmentWarnings = s.sbomEnricher.Enrich(ctx, ws.Dir, doc).Warnings
		trace.succeed(step, "SBOM enrichment completed", map[string]int{"components_before": before, "components": countComponents(doc)})
	}
	// Owned standalone-artifact cataloging (.msi product identity) over the workspace dir: the SBOM generator
	// has no cataloger for a Windows Installer, so recover each installer's product from its OLE2 Property
	// table and add it to the SBOM. Best-effort; deduped by name@version. Runs on any target (file or tree),
	// independent of image-rootfs materialization.
	if s.artifactCataloger != nil && ws.Dir != "" {
		before := countComponents(doc)
		step = trace.start(stageSBOM, "artifact-catalog", "artifact-cataloger", "Catalog standalone artifacts (.msi)", map[string]int{"components": before})
		if artComps, aerr := s.artifactCataloger.CatalogArtifacts(ctx, ws.Dir); aerr != nil {
			trace.fail(step, aerr)
		} else {
			trace.succeed(step, "Artifact cataloging completed", map[string]int{"artifacts_added": mergeComponents(doc, artComps)})
		}
	}
	// Owned OS-package cataloging from a materialized image rootfs: detection-independent OS
	// packages, added BEFORE detection so they get advisory-matched. Deduped by name@version
	// so it fills the gap under the owned producer WITHOUT duplicating OS packages the generator already
	// cataloged from the image layout. A non-image target / disabled or failed extraction leaves RootFS empty,
	// so this is a no-op there.
	osPkgsCataloged, osDistroUnresolved := 0, false
	osUnsupportedDistro := ""
	osApproximateDistro := ""
	osCatalogFailed := false
	inventoryPassIncomplete := len(enrichmentWarnings) > 0
	// inventoryWarnings carries the cataloging gaps found here into the run's source warnings, which are
	// assembled further down.
	inventoryWarnings := enrichmentWarnings
	// goStdlibUnassessed counts Go binaries in the image whose standard library could not be matched because
	// their build information names no Go release; the vulnerability engine then reports partial coverage.
	goStdlibUnassessed := 0
	var goStdlibUnassessedPaths []string
	var inventoryGaps []UnreadableCoverage
	// A license-only rescan can retain findings from passes it did not run. A successful
	// inventory replaces the workspace gap even on a cache hit: partial inventories are never cached.
	var refreshedPasses []string
	if sbomGenErr == nil {
		refreshedPasses = append(refreshedPasses, "inventory")
	}
	// inventoryUnreadable is set when the SBOM producer skipped a directory or manifest it could not read. It
	// keeps the components it did read, so the inventory is partial (analysis_incomplete, the reason an
	// unreadable image root-filesystem entry already gives) rather than failed.
	inventoryUnreadable := false
	if gap := sbomUnreadable(doc); sbomGenErr == nil && !cacheHit && gap.Total > 0 {
		inventoryUnreadable, inventoryPassIncomplete = true, true
		coverage := newUnreadableCoverage("inventory", gap)
		inventoryGaps = append(inventoryGaps, coverage)
	}
	if s.osPkgCataloger != nil && ws.RootFS != "" {
		before := countComponents(doc)
		step = trace.start(stageSBOM, "os-package-catalog", "ospkg-cataloger", "Catalog OS packages from image rootfs", map[string]int{"components": before})
		osRes, oerr := s.osPkgCataloger.Catalog(ctx, ws.RootFS)
		if oerr != nil {
			trace.fail(step, oerr)
			if s.strictSources || ctx.Err() != nil {
				return nil, fmt.Errorf("catalog image OS packages: %w", oerr)
			}
			osCatalogFailed = true
		}
		osPkgsCataloged = len(osRes.Components)
		if osRes.InventoryWarning != "" && !slices.ContainsFunc(doc.Components, func(c sbom.Component) bool { return isOSPackage(c.PURL) }) {
			inventoryWarnings = append(inventoryWarnings, osRes.InventoryWarning)
			inventoryPassIncomplete = true
		}
		osPkgsAdded := mergeComponents(doc, osRes.Components)
		if oerr == nil {
			trace.succeed(step, "OS-package cataloging completed", map[string]int{"os_packages_added": osPkgsAdded})
		}
		// no-silent-gap: packages cataloged but the release could not be keyed to an ecosystem → warn below.
		// A recognized-but-unsupported distro (CentOS Stream / CentOS >=8) gets a distinct structured warning
		// instead. A distro keyed by approximation (CentOS Linux 7 → Red Hat:7) is resolved, but gets its own
		// coverage=approximate provenance warning so the approximation is never silent.
		if osRes.UnsupportedDistro != "" {
			osUnsupportedDistro = osRes.UnsupportedDistro
		} else {
			osDistroUnresolved = osCatalogFailed || (osPkgsCataloged > 0 && !osRes.DistroResolved)
		}
		// Gate on the flag itself, not osPkgsAdded: the cataloger sets ApproximateDistro only when CentOS 7
		// components were cataloged, and mergeComponents returns 0 new when an identical pkg:rpm/centos PURL
		// was already added by another cataloger. Keying it to osPkgsAdded would then suppress the
		// coverage=approximate provenance banner while Red Hat:7 findings still appear.
		if osRes.ApproximateDistro != "" {
			osApproximateDistro = osRes.ApproximateDistro
		}
	}
	// Owned installed-package cataloging (Go binaries + Python dist-info) from the same materialized rootfs:
	// detection-independent inventory of what the shipped image actually contains, added BEFORE detection and
	// deduped so it fills the gap under the owned producer without duplicating the generator's findings.
	if s.instCataloger != nil && ws.RootFS != "" {
		before := countComponents(doc)
		step = trace.start(stageSBOM, "installed-package-catalog", "bincat-cataloger", "Catalog installed Go/Python packages from image rootfs", map[string]int{"components": before})
		var instReport ports.InstalledCatalogReport
		var ierr error
		reporter, hasInstalledReport := s.instCataloger.(ports.InstalledPackageCatalogReporter)
		if hasInstalledReport {
			instReport, ierr = reporter.CatalogInstalledReport(ctx, ws.RootFS)
		} else {
			instReport.Components, ierr = s.instCataloger.CatalogInstalled(ctx, ws.RootFS)
		}
		switch {
		case ierr != nil:
			trace.fail(step, ierr)
			inventoryPassIncomplete = true
		default:
			trace.succeed(step, "Installed-package cataloging completed", map[string]int{"packages_added": mergeComponents(doc, instReport.Components)})
			goStdlibUnassessed, goStdlibUnassessedPaths = instReport.UnassessedGoStdlib, instReport.UnassessedGoStdlibPaths
			// A catalog that stopped at a bound, or skipped entries it could not read, found real packages
			// and did not look everywhere. The components stand; the claim of a complete inventory does not.
			if instReport.Truncated || instReport.Unreadable > 0 {
				inventoryPassIncomplete = true
				warning := "the installed-package catalog did not cover the whole image root filesystem, so its inventory is a lower bound"
				if len(instReport.TruncationReasons) > 0 {
					warning += ": " + strings.Join(instReport.TruncationReasons, "; ")
				}
				if instReport.Unreadable > 0 {
					warning += fmt.Sprintf("; %d root-filesystem entries could not be read", instReport.Unreadable)
				}
				inventoryWarnings = append(inventoryWarnings, warning)
			}
		}
	}
	// Owned SBOM producer over the materialized image ROOTFS (D7.1): an owned producer's scan of the OCI layout
	// (ws.Dir) is empty because the layout is packed blobs, not a filesystem, so every language manifest/lockfile
	// BAKED INTO the image (e.g. /app/package-lock.json, /app/requirements.txt) is invisible. Scan the extracted
	// rootfs too and merge the declared components + dependency edges. It runs AFTER the OS and installed-package
	// catalogers, so an evidence-backed installed component wins the dedup and a manifest only fills a gap it left.
	// Only for the owned producer: syft catalogs the squashed image filesystem natively from the layout, so a
	// second full-rootfs pass would be redundant. Best-effort: a failure is traced, never a scan failure.
	if doc != nil && doc.Source == "ownsbom" && ws.RootFS != "" && ws.RootFS != ws.Dir {
		before := countComponents(doc)
		step = trace.start(stageSBOM, "rootfs-manifest-catalog", "ownsbom-rootfs", "Catalog image rootfs manifests", map[string]int{"components": before})
		generate := s.sbomGen.Generate
		if manifests, ok := s.sbomGen.(ports.RootFSManifestGenerator); ok && s.instCataloger != nil {
			generate = manifests.GenerateRootFSManifests
		}
		if rootDoc, rerr := generate(ctx, ws.RootFS); rerr != nil {
			trace.fail(step, rerr)
			inventoryPassIncomplete = true
		} else if rootDoc != nil {
			refreshedPasses = append(refreshedPasses, "image_inventory")
			added := mergeComponents(doc, rootDoc.Components)
			doc.Dependencies = mergeDependencies(doc.Dependencies, rootDoc.Dependencies)
			if gap := sbomUnreadable(rootDoc); gap.Total > 0 {
				inventoryUnreadable, inventoryPassIncomplete = true, true
				coverage := newUnreadableCoverage("image_inventory", gap)
				inventoryGaps = append(inventoryGaps, coverage)
			}
			trace.succeed(step, "Rootfs manifest cataloging completed", map[string]int{"components_before": before, "components": countComponents(doc), "manifests_added": added})
		}
	}
	// Resolve the FULL Maven dependency tree via `mvn dependency:list` (best-effort + opt-in): a from-source
	// Maven scan otherwise sees only the direct starters with UNKNOWN (parent-BOM-managed) versions and no
	// transitive tree, so it under-reports vs a build-artifact scan. When it resolves, replace syft's
	// unversioned pom-derived Maven placeholders with the resolved tree (direct + transitive, versioned) so
	// detection + licensing run over the real artifacts. A non-Maven target / missing mvn / error is a no-op.
	mavenResolved := false
	var mavenResolveErr, gradleResolveErr, npmResolveErr error // surfaced as a SourceWarning so a failed resolve is diagnosable
	if !opts.NoBuildExecution && s.mavenResolver != nil {
		step = trace.start(stageSBOM, "maven-resolve", "maven-resolver", "Resolve Maven dependency tree", map[string]int{"components": countComponents(doc)})
		// Prefer the graph-aware resolver (`mvn dependency:tree`): it returns the dependency EDGES too, so a
		// transitive Maven CVE gets a dependency path + its introducing direct deps. A resolver that only
		// implements the flat MavenResolver still works (components, no edges).
		var resolvedComps []sbom.Component
		var resolvedDeps []sbom.Dependency
		var mrr error
		if gr, ok := s.mavenResolver.(ports.MavenGraphResolver); ok {
			resolvedComps, resolvedDeps, mrr = gr.ResolveGraph(ctx, ws.Dir)
		} else {
			resolvedComps, mrr = s.mavenResolver.Resolve(ctx, ws.Dir)
		}
		before := countComponents(doc)
		// Merge whatever resolved – a partial multi-project result still returns the projects that
		// succeeded (alongside a non-nil error), and those must not be discarded.
		if len(resolvedComps) > 0 {
			mergeResolvedJVM(doc, resolvedComps, true) // dependency:tree = all non-test scopes → complete
			mergeResolvedDeps(doc, resolvedDeps)       // fold the resolved edges over syft's maven subgraph
			mavenResolved = true
		}
		switch {
		case mrr != nil:
			mavenResolveErr = mrr // surfaced as a SourceWarning below (partial OR total failure)
			trace.fail(step, mrr)
		case mavenResolved:
			trace.succeed(step, "Maven dependency tree resolved", map[string]int{"components_before": before, "components": countComponents(doc), "resolved": len(resolvedComps)})
		default:
			trace.succeed(step, "Maven resolution skipped (not a Maven project)", map[string]int{"components": countComponents(doc)})
		}
	}
	// Resolve the FULL Gradle dependency tree via `gradle dependencies` (best-effort + opt-in): same
	// gap as Maven (build.gradle alone gives only direct deps, often versionless, no transitive tree).
	// Gradle uses Maven coordinates, so the resolved set is also pkg:maven and merges the same way.
	gradleResolved := false
	if !opts.NoBuildExecution && s.gradleResolver != nil {
		step = trace.start(stageSBOM, "gradle-resolve", "gradle-resolver", "Resolve Gradle dependency tree", map[string]int{"components": countComponents(doc)})
		// Prefer the graph-aware resolver: it returns the resolution-graph EDGES, so a transitive Gradle CVE
		// gets a dependency path + its introducing direct deps. A components-only resolver still works.
		var resolvedComps []sbom.Component
		var resolvedDeps []sbom.Dependency
		var grr error
		if gr, ok := s.gradleResolver.(ports.GradleGraphResolver); ok {
			resolvedComps, resolvedDeps, grr = gr.ResolveGraph(ctx, ws.Dir)
		} else {
			resolvedComps, grr = s.gradleResolver.Resolve(ctx, ws.Dir)
		}
		before := countComponents(doc)
		if len(resolvedComps) > 0 {
			mergeResolvedJVM(doc, resolvedComps, false) // runtimeClasspath only → keep syft's provided/compileOnly jars
			mergeResolvedDeps(doc, resolvedDeps)        // fold the resolved edges over syft's maven subgraph
			gradleResolved = true
		}
		switch {
		case grr != nil:
			gradleResolveErr = grr
			trace.fail(step, grr)
		case gradleResolved:
			trace.succeed(step, "Gradle dependency tree resolved", map[string]int{"components_before": before, "components": countComponents(doc), "resolved": len(resolvedComps)})
		default:
			trace.succeed(step, "Gradle resolution skipped (not a Gradle project)", map[string]int{"components": countComponents(doc)})
		}
	}
	// Resolve a lockfile-less npm package.json to a pinned tree via `npm install --package-lock-only`
	// (best-effort + opt-in). Zero-setup: package.json alone declares only semver ranges, so without this
	// (and without a committed lockfile) there is no version to advisory-match. npm components merge like
	// the JVM ones: drop the generator's unversioned placeholders, keep resolved versions.
	npmResolved := false
	if !opts.NoBuildExecution && s.npmResolver != nil {
		step = trace.start(stageSBOM, "npm-resolve", "npm-resolver", "Resolve npm dependency tree", map[string]int{"components": countComponents(doc)})
		// Prefer the graph-aware resolver, as the Gradle path does: the generated lockfile carries the
		// edges, and without them every npm CVE here reports no path and no direct/transitive split.
		var resolvedComps []sbom.Component
		var resolvedDeps []sbom.Dependency
		var nrr error
		if gr, ok := s.npmResolver.(ports.NPMGraphResolver); ok {
			resolvedComps, resolvedDeps, nrr = gr.ResolveGraph(ctx, ws.Dir)
		} else {
			resolvedComps, nrr = s.npmResolver.Resolve(ctx, ws.Dir)
		}
		before := countComponents(doc)
		if len(resolvedComps) > 0 {
			mergeResolvedNPM(doc, resolvedComps)
			mergeResolvedDeps(doc, resolvedDeps)
			npmResolved = true
		}
		switch {
		case nrr != nil:
			npmResolveErr = nrr
			trace.fail(step, nrr)
		case npmResolved:
			trace.succeed(step, "npm dependency tree resolved", map[string]int{"components_before": before, "components": countComponents(doc), "resolved": len(resolvedComps), "edges": len(resolvedDeps)})
		default:
			trace.succeed(step, "npm resolution skipped (no lockless package.json)", map[string]int{"components": countComponents(doc)})
		}
	}
	// Lockfile-less manifest resolvers (composer.json / Gemfile / pyproject.toml): each runs the
	// ecosystem's own lock tool over a throwaway copy (no scripts) to pin versions; best-effort + opt-in,
	// sandbox-gated in production. Merge like npm: drop the generator's unversioned placeholders of that
	// ecosystem, keep versioned, dedup.
	var manifestResolveErrs []string
	var manifestResolvedEco []string
	manifestResolvers := s.manifestResolvers
	if opts.NoBuildExecution {
		manifestResolvers = nil
	}
	for _, mr := range manifestResolvers {
		if ctx.Err() != nil {
			break
		}
		eco := mr.Ecosystem()
		step = trace.start(stageSBOM, "manifest-resolve", eco+"-resolver", "Resolve "+eco+" dependency tree", map[string]int{"components": countComponents(doc)})
		var resolvedComps []sbom.Component
		var resolvedDeps []sbom.Dependency
		var mrr error
		if gr, ok := mr.(ports.ManifestGraphResolver); ok {
			resolvedComps, resolvedDeps, mrr = gr.ResolveGraph(ctx, ws.Dir)
		} else {
			resolvedComps, mrr = mr.Resolve(ctx, ws.Dir)
		}
		before := countComponents(doc)
		if len(resolvedComps) > 0 {
			mergeResolvedManifest(doc, resolvedComps)
			mergeResolvedDeps(doc, resolvedDeps)
			manifestResolvedEco = append(manifestResolvedEco, eco)
		}
		switch {
		case mrr != nil:
			manifestResolveErrs = append(manifestResolveErrs, fmt.Sprintf("%s: %v", eco, mrr))
			trace.fail(step, mrr)
		case len(resolvedComps) > 0:
			trace.succeed(step, eco+" dependency tree resolved", map[string]int{"components_before": before, "components": countComponents(doc), "resolved": len(resolvedComps), "edges": len(resolvedDeps)})
		default:
			trace.succeed(step, eco+" resolution skipped (no lockless manifest)", map[string]int{"components": countComponents(doc)})
		}
	}
	// Coarse JVM class-reachability, best-effort + opt-in: tag each JVM component with whether the
	// app's own compiled code (transitively) references its classes, so a finding on a dependency the
	// project never wires in can be DEPRIORITIZED. Runs post-resolve over the resolved tree + the built
	// classes in the workspace; a non-JVM / not-built target tags nothing (never a false "unreferenced").
	if s.jvmReach != nil {
		step = trace.start(stageSBOM, "jvm-reachability", "jvm-reachability", "Tag JVM class-reachability", map[string]int{"components": countComponents(doc)})
		// Scan the build tree AND, for an image/binary target, the extracted rootfs where a containerized
		// app's shipped fat jars live: ws.Dir for an image is the packed OCI layout (not walkable for
		// classes/jars), so without ws.RootFS a scanned Java image would tag nothing (D4.8).
		if n, rerr := s.jvmReach.AnalyzeDirs(ctx, jvmReachRoots(ws.Dir, ws.RootFS), doc.Components); rerr != nil {
			trace.fail(step, rerr)
		} else {
			trace.succeed(step, "JVM reachability tagged", map[string]int{"components": countComponents(doc), "tagged": n})
		}
	}
	// Resolve Go's build list and module graph offline. A failed or skipped resolution keeps the manifest.
	if !opts.NoBuildExecution && s.graphResolver != nil {
		step = trace.start(stageSBOM, "dependency-graph", "graph-resolver", "Resolve dependency graph edges", map[string]int{"components": countComponents(doc)})
		resolved, rerr := s.graphResolver.ResolveEdges(ctx, ws.Dir, doc)
		if rerr != nil {
			trace.fail(step, rerr)
		} else {
			trace.succeed(step, "Dependency graph resolution completed", map[string]int{"components": countComponents(doc), "resolved_edges": resolved})
		}
	}
	if doc != nil && doc.GoModuleGraph == sbom.GoGraphManifestOnly {
		switch {
		case opts.NoBuildExecution:
			doc.GoModuleGraph = sbom.GoGraphDisabled
		case s.goToolchainUnavailable:
			doc.GoModuleGraph = sbom.GoGraphUnavailable
		case s.graphResolver == nil:
			doc.GoModuleGraph = sbom.GoGraphDisabled
		default:
			doc.GoModuleGraph = sbom.GoGraphIncomplete
		}
	}
	// Capture each JAR's artifact SHA-1 from the workspace (Syft computes it but omits it from CycloneDX),
	// BEFORE the SHA-1 coordinate recovery below (which needs it) and so the SBOM carries a checksum. Offline,
	// read-only, best-effort.
	if s.jarChecksum != nil {
		step = trace.start(stageSBOM, "jar-checksum", "jar-sha1", "Capture JAR artifact SHA-1 from the workspace", map[string]int{"components": countComponents(doc)})
		n := s.jarChecksum.Resolve(ctx, ws.Dir, doc.Components)
		trace.succeed(step, "JAR checksum capture completed", map[string]int{"checksummed": n})
	}
	// Recover the coordinate of a shaded / metadata-less JAR from its SHA-1, BEFORE detection,
	// so its CVEs are looked up (a JAR with no resolvable coordinate is otherwise skipped by every source).
	// Best-effort + opt-in (an egress call to Maven Central); a miss/throttle is a no-op.
	if s.jarHash != nil {
		step = trace.start(stageSBOM, "jar-hash-identity", "jar-sha1", "Recover shaded-JAR coordinates by SHA-1", map[string]int{"components": countComponents(doc)})
		n := s.jarHash.Resolve(ctx, doc.Components)
		trace.succeed(step, "JAR SHA-1 coordinate recovery completed", map[string]int{"recovered": n})
	}
	// Maven, once its full tree is resolved (mvn dependency:list), is no longer an under-reporting
	// unresolved ecosystem – drop it from the completeness signal so the scan reads as complete.
	unresolvedEco := ws.UnresolvedEcosystems
	if doc != nil && doc.GoModuleGraph != "" && doc.GoModuleGraph != sbom.GoGraphComplete {
		unresolvedEco = append(slices.Clone(unresolvedEco), "go")
		producerWarnings = append(producerWarnings, "Go module graph "+doc.GoModuleGraph+". Only manifest inventory is available for Go dependencies.")
	}
	// A successful Maven/Gradle resolution produces the FULL versioned tree – a complete resolving
	// source, equivalent to a lockfile. Drop the ecosystem from the unresolved set AND record a synthetic
	// lockfile marker so completeness reads the scan as confident (no "transitive tree unresolved" or
	// "X of Y pinned" warning) rather than still flagging it incomplete.
	lockfiles := ws.Lockfiles
	if mavenResolved {
		unresolvedEco = removeEcosystem(unresolvedEco, "maven")
		lockfiles = append(append([]string{}, lockfiles...), "maven-dependency-tree")
	}
	if gradleResolved {
		unresolvedEco = removeEcosystem(unresolvedEco, "gradle")
		lockfiles = append(append([]string{}, lockfiles...), "gradle-dependency-tree")
	}
	// The owned pom.xml parser resolves the full tree out of the LOCAL Maven repository whenever one is
	// present, needing no toolchain and no network, and it emits dependency EDGES only in that case: a
	// direct-literal parse yields components and no edges. So an SBOM that carries maven edges already holds
	// the transitive tree, and leaving maven in the unresolved set would tell an operator to run
	// `mvn package` for a tree the scan is already reporting on.
	if sbomHasEcosystemEdges(doc, "pkg:maven/") {
		unresolvedEco = removeEcosystem(unresolvedEco, "maven")
		lockfiles = append(append([]string{}, lockfiles...), "maven-local-repository")
	}
	// The same marker for the resolvers that pin a lockfile-less manifest. Resolution IS a
	// resolving source: it runs the ecosystem's own lock tool and the versions it returns are
	// as pinned as a committed lockfile's. Without this a scan that resolved every component
	// still reported "Only 1171 of 1171 components have pinned versions; some dependencies are
	// unresolved", which tells an operator the opposite of what happened.
	if npmResolved {
		unresolvedEco = removeEcosystem(unresolvedEco, "npm")
		lockfiles = append(append([]string{}, lockfiles...), "npm-resolved-tree")
	}
	for _, eco := range manifestResolvedEco {
		unresolvedEco = removeEcosystem(unresolvedEco, eco)
		lockfiles = append(append([]string{}, lockfiles...), eco+"-resolved-tree")
	}

	// Mark the project's own modules first-party, so advisories matched
	// against their unresolvable versions become historical, not actionable.
	sbom.ClassifyFirstParty(doc.Components, ws.LocalModules)
	// Finalize image paths before a partial result or a license audit can retain the extraction root.
	stampOwnedLayerIDs(ws, doc)
	attempt.SBOM = doc
	attempt.Completeness = computeCompleteness(doc, lockfiles, unresolvedEco)
	if sbomGenErr != nil {
		attempt.recordEngineError("inventory", sbomGenErr)
		attempt.notRunEngine("dependency_resolution", scanrun.ReasonUpstreamFailure)
	} else {
		attempt.completeEngine("inventory")
		if inventoryUnreadable {
			attempt.partialEngine("inventory", scanrun.ReasonAnalysisIncomplete, nil)
		}
		// A required bun.lock archive the inventory cannot represent is unresolved required coverage even
		// when every retained component is pinned and the graph is clean, so it ORs in outside the
		// component guard: an empty-but-omitting inventory must stay partial too.
		if !attempt.Completeness.Confident && len(doc.Components) > 0 || len(unresolvedEco) > 0 || doc.BunPeers.HasMissingRequired() || doc.UnresolvedRequiredSelection || doc.BunArchiveOmissions > 0 {
			attempt.partialEngine("dependency_resolution", scanrun.ReasonDependencyUnresolved, nil)
		} else {
			attempt.completeEngine("dependency_resolution")
		}
	}
	var raws []vulnerability.RawFinding
	var vulns []vulnerability.Vulnerability
	var riskVersions map[string]string
	var riskMatches map[string]int
	var riskUnavailable map[string]string
	var detectionSourceWarnings []string
	var detectionProvenanceIncomplete bool
	var detectionReadinessWarn string     // snapshotted readiness verdict (captured once, applied at result build)
	var detectionReadinessIncomplete bool // true ⇒ no detection source had a usable DB for this scan
	var withheld []ports.WithheldAdvisoryNotice
	if opts.scansVulnerabilities() && sbomGenErr == nil {
		stage, pct = stageVulns, 55
		activeEngine = "sca"
		report(stage, pct, trace.snapshot())
		if stopped, cancelErr := attempt.stopCoreForContext("sca", ctx); stopped {
			activeEngine = ""
			attempt.refreshEngineCoverage()
			return attempt, cancelErr
		}
		// Run every detection source against the SAME SBOM, then correlate: OSV + Grype (+ Trivy,
		// advisory-store) augment each other. The correlator dedups by advisory id and derives
		// multi-source confidence. A source that errors is skipped (SourceWarning) unless strict.
		srcRaws, srcWarnings, srcErr := s.scanWithSources(ctx, doc, trace)
		detectionProvenanceIncomplete = detectionSourceProvenanceUnavailable(s.sources, doc)
		if srcErr != nil {
			attempt.Vulnerabilities = correlatedPartialVulnerabilities(doc, srcRaws)
			return nil, srcErr
		}
		// Readiness, captured ONCE from the just-finished scan's provenance: under strict sources an empty
		// detection corpus (no source had a usable DB) aborts rather than return a misleading zero-vulnerability
		// result; non-strict carries the snapshot to the completeness site (applyDetectionReadiness) so a
		// concurrent advisory sync cannot flip the verdict between the scan and result build.
		var readyErr error
		detectionReadinessWarn, detectionReadinessIncomplete, readyErr = s.detectionReadinessAll(ctx, doc)
		if readyErr != nil {
			return nil, readyErr
		}
		var withheldWarnings []string
		var withheldErr error
		withheld, withheldWarnings, withheldErr = s.withheldAdvisories(ctx, doc)
		if withheldErr != nil {
			return nil, withheldErr
		}
		srcWarnings = append(srcWarnings, withheldWarnings...)
		attempt.settleVulnerabilityEngine(len(srcWarnings) > 0 || detectionReadinessIncomplete || detectionProvenanceIncomplete, goStdlibUnassessed > 0, withheld)
		attempt.WithheldAdvisories = withheld
		activeEngine = ""
		raws = append(raws, srcRaws...)
		detectionSourceWarnings = srcWarnings
		step = trace.start(stageVulns, "correlate", "", "Correlate and deduplicate vulnerability findings", map[string]int{"raw_findings": len(raws)})
		raws = s.expandFindingAliases(ctx, raws) // widen cross-source aliases so one CVE under non-overlapping ids merges
		vulns = vulnerability.Correlate(raws)
		trace.succeed(step, "Vulnerabilities correlated", map[string]int{"raw_findings": len(raws), "vulnerabilities": len(vulns)})
		// Backfill severity for vulns the sources left unknown (e.g. OSV-only distro CVEs with
		// no CVSS) from NVD, BEFORE risk enrichment so risk priority can use the backfilled CVSS.
		// Best-effort + bounded: a slow/absent NVD leaves them unknown.
		if s.sevEnricher != nil {
			step = trace.start(stageVulns, "severity-backfill", "severity-enricher", "Backfill unknown severities from NVD", map[string]int{"vulnerabilities": len(vulns)})
			sr := s.sevEnricher.Enrich(ctx, vulns)
			vulns = sr.Vulns
			trace.succeed(step, "Severity backfilled", map[string]int{"vulnerabilities": len(vulns), "backfilled": sr.Matches})
		}
		stage, pct = stageRisk, 75
		report(stage, pct, trace.snapshot())
		// Enrich with CISA KEV + EPSS and order by real risk priority (risk priority is
		// KEV -> EPSS x CVSS, never raw CVSS). Best-effort: an outage leaves vulns unenriched.
		if s.riskEnricher != nil {
			step = trace.start(stageRisk, "risk-enrichment", "risk-enricher", "Enrich vulnerabilities with risk signals", map[string]int{"vulnerabilities": len(vulns)})
			r := s.riskEnricher.Enrich(ctx, vulns)
			vulns, riskVersions, riskMatches, riskUnavailable = r.Vulns, r.Versions, r.Matches, r.Unavailable
			counts := map[string]int{"vulnerabilities": len(vulns)}
			for k, v := range riskMatches {
				counts[k+"_matches"] = v
			}
			trace.succeed(step, "Risk enrichment completed", counts)
		}
		vulnerability.SortByRisk(vulns)
		attachDependencyPaths(doc, vulns)
		classifyVulns(doc, vulns)
		attempt.Vulnerabilities = vulns
	}

	var lics []ports.LicenseFinding
	var licenseCoverage sbom.LicenseCoverage
	var componentLicenses []ComponentLicenseAudit
	var licenseCoverageBreakdown LicenseCoverageBreakdown
	if opts.scansLicenses() && sbomGenErr == nil {
		stage, pct = stageLicense, 85
		activeEngine = "licenses"
		report(stage, pct, trace.snapshot())
		if stopped, cancelErr := attempt.stopCoreForContext("licenses", ctx); stopped {
			activeEngine = ""
			attempt.refreshEngineCoverage()
			return attempt, cancelErr
		}
		// Recover authoritative Maven coordinates from JAR pom.properties FIRST, so a
		// mis-derived groupId (Syft inferring it from the class namespace, e.g.
		// io.grpc.internal vs io.grpc) doesn't make the registry lookup 404 → "unknown"
		// for a package that is actually published with a known license. Deterministic +
		// offline (reads JARs in the workspace); best-effort.
		if s.licCoord != nil {
			step = trace.start(stageLicense, "coordinate-recovery", "maven-pom", "Recover Maven coordinates from JAR metadata", map[string]int{"components": countComponents(doc)})
			n := s.licCoord.Resolve(ctx, ws.Dir, doc.Components)
			trace.succeed(step, "Maven coordinate recovery completed", map[string]int{"corrected": n})
		}
		// Recover missing licenses from package-registry metadata before
		// classification, so policy + coverage see registry-declared licenses too.
		if s.licEnricher != nil {
			step = trace.start(stageLicense, "license-enrichment", "license-enricher", "Enrich component license metadata", map[string]int{"components": countComponents(doc)})
			doc.Components = s.licEnricher.Enrich(ctx, doc.Components)
			trace.succeed(step, "License metadata enrichment completed", map[string]int{"components": countComponents(doc)})
		}
		// Deterministic OFFLINE fallback: for components the registry left unknown, classify
		// the license TEXT embedded in their JAR (META-INF/LICENSE, …) into an SPDX id
		// Best-effort; reads JARs in the workspace, no network.
		if s.licFile != nil {
			step = trace.start(stageLicense, "license-file-fallback", "jar-license", "Recover licenses from embedded JAR license text", map[string]int{"components": countComponents(doc)})
			n := s.licFile.Resolve(ctx, ws.Dir, doc.Components)
			trace.succeed(step, "License file fallback completed", map[string]int{"resolved": n})
		}
		step = trace.start(stageLicense, "license-policy", "license-policy", "Evaluate component licenses against policy", map[string]int{"components": countComponents(doc)})
		lics, err = s.licScan.Scan(ctx, doc)
		if err != nil {
			trace.fail(step, err)
			return nil, fmt.Errorf("scan licenses: %w", err)
		}
		trace.succeed(step, "License policy scan completed", map[string]int{"components": countComponents(doc), "licenses": len(lics)})
		attempt.completeEngine("licenses")
		activeEngine = ""
		attempt.Licenses = lics
		licenseCoverage = sbom.ComputeLicenseCoverage(doc.Components)
		componentLicenses = buildComponentLicenseAudit(doc, lics)
		licenseCoverageBreakdown = buildLicenseCoverageBreakdown(doc.Components)
	}

	// Reproducibility: the tool versions used + an OSV snapshot marker
	// (source + query time, since OSV.dev is a live DB with no global version). The
	// map is built fresh per scan and shared read-only by the result + the snapshot.
	stage, pct = stageFindings, 92
	report(stage, pct, trace.snapshot())
	step = trace.start(stageFindings, "derive-findings", "", "Derive findings from scan outputs", map[string]int{"vulnerabilities": len(vulns), "licenses": len(lics)})
	toolVersions := make(map[string]string, len(s.prov.ToolVersions)+len(riskVersions)+1)
	for k, v := range s.prov.ToolVersions {
		toolVersions[k] = v
	}
	for k, v := range riskVersions {
		toolVersions[k] = v
	}
	if doc.GeneratorVersion != "" {
		toolVersions[sbomGeneratorKey] = doc.GeneratorVersion
	}
	// Detection-source provenance: record each source's tool + DB version so
	// a result is reproducible/explainable ("why did this differ from last month?").
	grypeDB := ""
	var sourceWarnings []string
	sourceWarnings = append(sourceWarnings, inventoryWarnings...)
	if goStdlibUnassessed > 0 && opts.scansVulnerabilities() {
		sourceWarnings = append(sourceWarnings, goStdlibUnassessedWarning(goStdlibUnassessed, goStdlibUnassessedPaths))
	}
	for _, gap := range inventoryGaps {
		sourceWarnings = append(sourceWarnings, gap.warning())
	}
	// A build-system resolver that ERRORED (vs "not this ecosystem") leaves the transitive tree
	// uncaptured. The scan is already flagged INCOMPLETE, but surface WHY so the operator can act
	// (e.g. unreachable private repo, missing mvn, un-resolvable parent POM) instead of guessing.
	if mavenResolveErr != nil {
		if mavenResolved { // some projects resolved, at least one did not → partial under-count
			sourceWarnings = append(sourceWarnings, fmt.Sprintf(
				"Maven resolution PARTIALLY failed – some project(s)' transitive tree NOT captured: %v", mavenResolveErr))
		} else {
			sourceWarnings = append(sourceWarnings, fmt.Sprintf(
				"Maven dependency resolution failed – transitive tree NOT captured (result INCOMPLETE): %v", mavenResolveErr))
		}
	}
	if gradleResolveErr != nil {
		if gradleResolved {
			sourceWarnings = append(sourceWarnings, fmt.Sprintf(
				"Gradle resolution PARTIALLY failed – some project(s)' transitive tree NOT captured: %v", gradleResolveErr))
		} else {
			sourceWarnings = append(sourceWarnings, fmt.Sprintf(
				"Gradle dependency resolution failed – transitive tree NOT captured (result INCOMPLETE): %v", gradleResolveErr))
		}
	}
	if npmResolveErr != nil {
		sourceWarnings = append(sourceWarnings, fmt.Sprintf(
			"npm dependency resolution failed – package.json tree NOT captured (result INCOMPLETE): %v", npmResolveErr))
	}
	for _, e := range manifestResolveErrs {
		sourceWarnings = append(sourceWarnings, fmt.Sprintf(
			"manifest dependency resolution failed – tree NOT captured (result INCOMPLETE): %s", e))
	}
	// An image target whose rootfs could not be assembled means OS packages were NOT owned-cataloged; surface
	// it (never silent) so an absent OS-package set reads as "not analyzed", not "no OS packages".
	if ws.RootFSNote != "" {
		sourceWarnings = append(sourceWarnings, fmt.Sprintf(
			"image rootfs NOT materialized – OS packages NOT owned-cataloged (result may under-report OS vulns): %s", ws.RootFSNote))
	}
	// A multi-platform index scanned for one platform leaves the others unexamined. Say which, so a clean
	// result for linux/amd64 is never read as a clean result for the linux/arm64 image beside it.
	if w := unscannedPlatformsWarning(ws.Image); w != "" {
		sourceWarnings = append(sourceWarnings, w)
	}
	if w := ImageIndexPlatformWarning(ws.Image); w != "" {
		sourceWarnings = append(sourceWarnings, w)
	}
	// OS packages were cataloged but their distro release could not be resolved, was deliberately unsupported,
	// or was resolved only by approximation. osCoverageWarnings turns those signals into structured warnings so
	// none of the states ever reads as a clean OS posture (a hostile image cannot suppress its own OS vulns by
	// lying in /etc/os-release, and an approximation is never silent).
	sourceWarnings = append(sourceWarnings, osCoverageWarnings(osPkgsCataloged, osUnsupportedDistro, osApproximateDistro, osDistroUnresolved)...)
	if osCatalogFailed {
		sourceWarnings = append(sourceWarnings, "OS-package cataloging was incomplete; scan results may under-report OS vulnerabilities")
	}
	var provenanceWarnings []string
	// Matching runs only over a generated SBOM; OS packages cataloged after a producer failure were never matched.
	grypeDB, provenanceWarnings = recordSourceProvenance(s.sources, len(doc.Components), opts.scansVulnerabilities() && sbomGenErr == nil, toolVersions)
	sourceWarnings = append(sourceWarnings, provenanceWarnings...)
	snap := ports.ScanSnapshot{
		ToolVersions:   toolVersions,
		VulnDBSnapshot: vulnDBSnapshot(s.prov.VulnDBSource, now),
		GrypeDBVersion: grypeDB,
	}
	// The freshness policy covers vulnerability/risk feeds, so it applies only when matching ran.
	if opts.scansVulnerabilities() && sbomGenErr == nil {
		sourceWarnings = append(sourceWarnings, dbFreshnessWarnings(toolVersions, now, s.dbMaxAgeDays)...)
	}
	sourceWarnings = append(sourceWarnings, riskUnavailableWarnings(riskUnavailable)...) // a risk feed that could not be read
	sourceWarnings = append(sourceWarnings, detectionSourceWarnings...)                  // sources skipped by the non-strict degrade policy
	sourceWarnings = append(sourceWarnings, withheldAdvisoryWarnings(withheld)...)       // catalog records withheld for a scanned package
	manifest := buildManifest(toolVersions, snap.VulnDBSnapshot, grypeDB, doc)
	manifest.SourcePackage = publicSourcePackage(req.SourcePackage)

	result := &ScanResult{
		Target:                   req.Value, // report the original target, not the temp dir
		SourceRef:                req.Ref,
		SourceCommit:             ws.Commit,
		ScanMode:                 opts.Mode,
		ExecutionMode:            opts.Mode,
		Languages:                langs,
		SBOM:                     doc,
		Vulnerabilities:          vulns,
		Licenses:                 lics,
		ComponentLicenses:        componentLicenses,
		ToolVersions:             toolVersions,
		VulnDBSnapshot:           snap.VulnDBSnapshot,
		Completeness:             computeCompleteness(doc, lockfiles, unresolvedEco),
		LicenseCoverage:          licenseCoverage,
		LicenseCoverageBreakdown: licenseCoverageBreakdown,
		Manifest:                 manifest,
		RiskMatches:              riskMatches,
		RiskUnavailable:          riskUnavailable,
		SourceWarnings:           append(append([]string(nil), producerWarnings...), sourceWarnings...),
		UnreadableCoverage:       inventoryGaps,
		Image:                    ws.Image,
		DebugEvents:              trace.snapshot(),
		LineCoverage:             opts.LineCoverage,
		Gate:                     opts.Gate,
		Comparison:               comparisonFromWorkspace(req, ws),
	}
	result.setEnginePlan(s.engineOutcomePlan(opts, false, ws.Image == nil))
	attempt, activeEngine = result, ""
	if sbomGenErr != nil {
		result.recordEngineError("inventory", sbomGenErr)
		result.notRunEngine("dependency_resolution", scanrun.ReasonUpstreamFailure)
		if opts.scansVulnerabilities() {
			result.notRunEngine("sca", scanrun.ReasonUpstreamFailure)
		}
		if opts.scansLicenses() {
			result.notRunEngine("licenses", scanrun.ReasonUpstreamFailure)
		}
	} else {
		result.completeEngine("inventory")
		// The same omission rule as the attempt above: an omitted required archive keeps dependency
		// resolution partial outside the component guard.
		if len(unresolvedEco) > 0 || (!result.Completeness.Confident && len(doc.Components) > 0) || doc.BunPeers.HasMissingRequired() || doc.UnresolvedRequiredSelection || doc.BunArchiveOmissions > 0 {
			result.partialEngine("dependency_resolution", scanrun.ReasonDependencyUnresolved, nil)
		} else {
			result.completeEngine("dependency_resolution")
		}
		if opts.scansVulnerabilities() {
			result.settleVulnerabilityEngine(len(detectionSourceWarnings) > 0 || detectionReadinessIncomplete || detectionProvenanceIncomplete, goStdlibUnassessed > 0, withheld)
			result.WithheldAdvisories = withheld
		}
		if opts.scansLicenses() {
			result.completeEngine("licenses")
		}
	}
	osCoverageIncomplete := applyOSCoverageCompleteness(&result.Completeness, osUnsupportedDistro, osDistroUnresolved)
	if inventoryPassIncomplete {
		result.Completeness.Confident = false
		if inventoryUnreadable {
			inventoryWarnings = append(inventoryWarnings, unreadableInventoryNote)
		}
		inventoryGap := strings.Join(inventoryWarnings, "; ")
		if inventoryGap == "" {
			inventoryGap = "image inventory cataloging was incomplete; package coverage is not exhaustive"
		}
		if result.Completeness.Warning == "" {
			result.Completeness.Warning = inventoryGap
		} else {
			result.Completeness.Warning = inventoryGap + "; " + result.Completeness.Warning
		}
	}
	inventoryAuthoritative := !osCoverageIncomplete && !inventoryPassIncomplete && (result.Completeness.Confident || (sbomGenErr == nil && len(doc.Components) == 0 && len(unresolvedEco) == 0))
	admission, _ := inventoryAdmissionFrom(ctx)
	snap.InventoryAdmission = admission
	snap.InventoryCompleteness = inventoryCompletenessState(inventoryAuthoritative)
	snap.InventoryAuthoritative = inventoryAuthoritative
	if osCoverageIncomplete {
		snap.InventoryAuthorityReason = "os_package_advisory_coverage_incomplete"
	} else if inventoryAuthoritative {
		snap.InventoryAuthorityReason = "server_native_inventory_acquisition_complete"
	} else {
		snap.InventoryAuthorityReason = "native_inventory_acquisition_incomplete"
	}
	applyDetectionReadiness(result, detectionReadinessWarn, detectionReadinessIncomplete) // empty detection corpus ⇒ not-confident + warning (non-strict)
	if (osCoverageIncomplete || inventoryPassIncomplete) && sbomGenErr == nil {
		result.partialEngine("inventory", scanrun.ReasonAnalysisIncomplete, nil)
	}
	// SBOM production failed: force the scan INCOMPLETE and surface it, so the empty dependency/vuln/
	// license coverage reads as a known gap rather than a clean result. The source-only analyzers below
	// still run and contribute findings.
	if sbomGenErr != nil {
		const warn = "SBOM generation did not run (producer unavailable or errored); dependency, vulnerability and license coverage is EMPTY — the source-only analyzers (secret/SAST/misconfig) still ran"
		result.Completeness.Confident = false
		if result.Completeness.Warning == "" {
			result.Completeness.Warning = warn
		} else {
			result.Completeness.Warning = warn + "; " + result.Completeness.Warning
		}
		result.SourceWarnings = append(result.SourceWarnings, warn)
	}
	// Container-image layer attribution (Epic D): join each vuln to the layer that introduced
	// its component, and classify base vs application layers. No-op for non-image scans.
	attributeImageLayers(result.Image, doc, result.Vulnerabilities)
	// Capture the OS distribution from the SBOM's OS-package PURLs and flag it if End-of-Life
	// (no security updates) as of the scan time – a posture signal for container/host scans (Epic E).
	result.Distro = captureDistro(doc, now)
	// Deterministic pattern-SAST over the LIVE workspace: weak crypto / hardcoded secrets /
	// insecure config in first-party source. In-process, read-only, no LLM; findings publish like SCA.
	var sastRaws []ports.SASTRawFinding
	if opts.scansVulnerabilities() && ws.Image == nil && s.sastSelected && s.sastAnalyzer != nil {
		if skipped, cancelErr := result.skipEngineForContext("sast", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
			result.appendDeadlineWarningForSkippedSourceEngine("sast")
		} else {
			// Prefer the reporting form so the completeness of the scan reaches the caller. An
			// analyzer that does not implement it is treated as "completeness unknown", which is why
			// the plain form remains the fallback rather than an error.
			if reporter, ok := s.sastAnalyzer.(ports.SASTSourceReporter); ok {
				report, rerr := reporter.AnalyzeSourceReport(ctx, ws.Dir)
				switch {
				case budgetExpired(rerr):
					result.timeoutEngine("sast")
					result.SourceWarnings = append(result.SourceWarnings, stageBudgetWarning("static analysis"))
				case errors.Is(rerr, context.Canceled):
					result.updateEngine("sast", scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
					return result, rerr
				case rerr != nil:
					result.failEngine("sast", scanrun.ReasonEngineError)
					return result, fmt.Errorf("analyze source (sast): %w", rerr)
				case report.Truncated || report.UnscannedFiles > 0 || report.Unreadable.Total > 0:
					result.partialEngine("sast", scanrun.ReasonTruncated, map[scanrun.EngineMeasure]int64{
						scanrun.MeasureFindings: int64(len(report.Findings)), scanrun.MeasureFilesSkipped: int64(report.SkippedFiles),
						scanrun.MeasureFilesUnscanned: int64(report.UnscannedFiles), scanrun.MeasureSourceBudgetBytes: report.SourceBudget,
						scanrun.MeasureFilesSeen: int64(report.RetainedFiles), scanrun.MeasureFilesParsed: int64(report.EvaluatedFiles),
					})
					result.ResultAccounting = append(result.ResultAccounting, sastResultAccounting(report, false))
				default:
					result.completeEngineWithCounts("sast", map[scanrun.EngineMeasure]int64{
						scanrun.MeasureFindings: int64(len(report.Findings)), scanrun.MeasureFilesSkipped: int64(report.SkippedFiles),
						scanrun.MeasureFilesSeen: int64(report.RetainedFiles), scanrun.MeasureFilesParsed: int64(report.EvaluatedFiles),
					})
					result.ResultAccounting = append(result.ResultAccounting, sastResultAccounting(report, true))
				}
				sastRaws = report.Findings
				result.SASTLanguageCoverage = report.Languages
				result.SourceWarnings = append(result.SourceWarnings, sastLanguageWarnings(report.Languages)...)
				if report.Truncated {
					result.SourceWarnings = append(result.SourceWarnings, "static analysis incomplete or truncated; SAST findings are a lower bound")
				}
				// The summary follows the accounting verdict, not Truncated alone: an unreadable path or an
				// unscanned file makes the row incomplete too, and the JSON row and the human line must agree.
				// The unreadable and unscanned warnings below still name the paths and the budget separately.
				// A complete row that reached the limit gets no warning: any source warning marks the run
				// partial, and that row is complete. The CLI prints its line as a note instead.
				if n := len(result.ResultAccounting); n > 0 && result.ResultAccounting[n-1].Engine == "sast" && !result.ResultAccounting[n-1].Complete {
					result.SourceWarnings = append(result.SourceWarnings, "static analysis "+result.ResultAccounting[n-1].Summary())
				}
				if report.Unreadable.Total > 0 {
					result.noteUnreadable("sast", report.Unreadable)
				}
				if w := report.SkippedWarning(); w != "" {
					result.SourceWarnings = append(result.SourceWarnings, w)
				}
				// A file the walk reached but could not hold is a different thing from one it deliberately
				// skipped, and it is the one that makes a clean-looking report wrong: every rule reports nothing
				// for source that was never retained. On a 2.1 GB monorepo holding 163 MiB of source against the
				// 64 MiB budget, most of the tree is in this state, so the count and the budget are both named.
				if n := report.UnscannedFiles - report.OversizedFiles.Total; n > 0 {
					result.SourceWarnings = append(result.SourceWarnings, fmt.Sprintf(
						"static analysis did not scan %d file(s): the retained-source budget of %d MiB was already full, so no rule ran over them. "+
							"Raise SYNAPSE_SAST_SOURCE_BUDGET_BYTES to cover the tree (it trades memory for coverage)",
						n, report.SourceBudget>>20))
				}
				if report.OversizedFiles.Total > 0 {
					result.SourceWarnings = append(result.SourceWarnings, report.OversizedWarning())
				}
				// The walk stops at a fixed entry cap so a ten-million-entry build tree cannot pin the stage.
				// Files past the cap were neither scanned nor counted, so the unscanned count above is a
				// lower bound and the warning says so.
				if report.EntryCapReached {
					result.SourceWarnings = append(result.SourceWarnings, fmt.Sprintf(
						"static analysis stopped walking the tree after %d entries, so files past that point were neither scanned nor counted "+
							"and the unscanned-file count is a lower bound", report.EntryCap))
				}
			} else {
				sastRaws, err = s.sastAnalyzer.AnalyzeSource(ctx, ws.Dir)
				switch {
				case budgetExpired(err):
					result.timeoutEngine("sast")
					result.SourceWarnings = append(result.SourceWarnings, stageBudgetWarning("static analysis"))
				case errors.Is(err, context.Canceled):
					result.updateEngine("sast", scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
					return result, err
				case err != nil:
					result.failEngine("sast", scanrun.ReasonEngineError)
					return result, fmt.Errorf("analyze source (sast): %w", err)
				default:
					result.unknownEngine("sast", scanrun.ReasonLegacyReporter)
				}
			}
		}
	}
	result.Findings = buildFindings(engagementID, result, now, s.minSeverity, s.ignoreUnfixed, sastRaws)
	// Deterministic secret scan over the LIVE workspace: hardcoded credentials, redacted before they
	// leave the scanner. Ungated Kind=secret findings, publishable like SCA. Best-effort.
	if opts.scansVulnerabilities() && s.secretSelected && s.secretScanner != nil {
		if skipped, cancelErr := result.skipEngineForContext("secrets", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
			result.appendDeadlineWarningForSkippedSourceEngine("secrets")
			result.skipSelectedSecretHistoryAfterSecretDeadline()
		} else {
			// Active verification (D6.3) is opt-in: only when a verifier is wired AND the scanner supports the
			// verifying extension. Otherwise the scan stays deterministic and offline. The raw secret is
			// confined to the scanner; only the verdict rides back on each finding.
			secretReport, serr := s.scanSecrets(ctx, ws.Dir)
			switch {
			case budgetExpired(serr):
				result.timeoutEngine("secrets")
				result.SourceWarnings = append(result.SourceWarnings, stageBudgetWarning("secret scan"))
			case errors.Is(serr, context.Canceled):
				result.updateEngine("secrets", scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
				return result, serr
			case serr != nil:
				result.failEngine("secrets", scanrun.ReasonEngineError)
				return result, fmt.Errorf("scan secrets: %w", serr)
			case secretReport.Truncated || secretReport.Unreadable.Total > 0:
				result.partialEngine("secrets", scanrun.ReasonTruncated, map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(secretReport.Findings))})
			default:
				result.completeEngineWithCounts("secrets", map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(secretReport.Findings))})
			}
			if secretReport.Truncated {
				result.SourceWarnings = append(result.SourceWarnings, "secret scan incomplete or truncated; secret findings are a lower bound")
			}
			if secretReport.Unreadable.Total > 0 {
				result.noteUnreadable("secrets", secretReport.Unreadable)
			}
			result.Findings = append(result.Findings, buildSecretFindings(engagementID, secretReport.Findings, now, s.minSeverity, s.includeTestSecrets)...)
			// Git-history secret scan (opt-in): catch a secret committed then removed, which the working-tree scan
			// above cannot see. Best-effort: a non-git workspace or a git failure is a warning, never a scan
			// failure, and the secret is redacted like any other finding.
			if history, eligible := result.engineOutcome("secret_history"); s.secretHistory && eligible && history.Required && history.Execution == scanrun.EngineNotRun && history.Reason == scanrun.ReasonNone {
				if skipped, cancelErr := result.skipEngineForContext("secret_history", ctx); skipped {
					if cancelErr != nil {
						return result, cancelErr
					}
					result.appendDeadlineWarningForSkippedSourceEngine("secret_history")
				} else {
					if hist, ok := s.secretScanner.(ports.SecretHistoryScanner); ok {
						historyReport, herr := hist.ScanHistory(ctx, ws.Dir)
						switch {
						case errors.Is(herr, context.Canceled):
							result.updateEngine("secret_history", scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
							return result, herr
						case budgetExpired(herr):
							result.timeoutEngine("secret_history")
							result.SourceWarnings = append(result.SourceWarnings, "git-history secret scan skipped: "+herr.Error())
						case herr != nil:
							result.failEngine("secret_history", scanrun.ReasonEngineError)
							result.SourceWarnings = append(result.SourceWarnings, "git-history secret scan skipped: "+herr.Error())
						default:
							if historyReport.Truncated {
								result.partialEngine("secret_history", scanrun.ReasonTruncated, map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(historyReport.Findings))})
							} else {
								result.completeEngineWithCounts("secret_history", map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(historyReport.Findings))})
							}
							if historyReport.Truncated {
								result.SourceWarnings = append(result.SourceWarnings, "git-history secret scan incomplete or truncated; secret findings are a lower bound")
							}
							result.Findings = append(result.Findings, buildSecretFindings(engagementID, historyReport.Findings, now, s.minSeverity, s.includeTestSecrets)...)
						}
					}
				}
			}
			// Image filesystem: scan the materialized rootfs too, so a credential baked into an image layer (a
			// top container-secret finding class that a source-tree scan cannot see) is caught. Best-effort: a
			// rootfs scan error is a warning, never a scan failure; the precise prefix detectors + allowlist
			// bound the base-image noise and every secret is redacted. Only runs for an image target (RootFS
			// materialized and distinct from the scanned layout).
			if ws.RootFS != "" && ws.RootFS != ws.Dir {
				if ctx.Err() != nil {
					result.mergeEnginePass("secrets", scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonBudgetExhausted, nil)
					if errors.Is(ctx.Err(), context.Canceled) {
						return result, ctx.Err()
					}
				} else {
					rootfsReport, rerr := s.secretScanner.ScanFiles(ctx, ws.RootFS)
					if rerr != nil {
						result.mergeEnginePassError("secrets", rerr, nil)
						result.SourceWarnings = append(result.SourceWarnings, "image-filesystem secret scan skipped: "+rerr.Error())
						if errors.Is(rerr, context.Canceled) {
							return result, rerr
						}
					} else if rootfsReport.Truncated || rootfsReport.Unreadable.Total > 0 {
						result.mergeEnginePass("secrets", scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonTruncated, map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(rootfsReport.Findings))})
					} else {
						result.mergeEnginePass("secrets", scanrun.EngineCompleted, scanrun.CoverageComplete, scanrun.ReasonNone, map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(rootfsReport.Findings))})
					}
					if rootfsReport.Truncated {
						result.SourceWarnings = append(result.SourceWarnings, "image-filesystem secret scan incomplete or truncated; secret findings are a lower bound")
					}
					if rootfsReport.Unreadable.Total > 0 {
						result.noteUnreadable("image_secrets", rootfsReport.Unreadable)
					}
					result.Findings = append(result.Findings, buildSecretFindings(engagementID, rootfsReport.Findings, now, s.minSeverity, s.includeTestSecrets)...)
				}
			}
			if ws.Image != nil && ws.RootFS == "" {
				result.mergeEnginePass("secrets", scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonUnavailable, nil)
			}
		}
	}
	if opts.scansVulnerabilities() && s.misconfigSelected && s.misconfig != nil {
		if skipped, cancelErr := result.skipEngineForContext("iac", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
			result.appendDeadlineWarningForSkippedSourceEngine("iac")
		} else {
			// Prefer the reporting form, so a Helm chart the scan could not RENDER reaches the caller. A chart
			// that refuses to render contributes no findings, and on one live repository 112 of 126 charts refused
			// (a declared dependency not vendored, a Chart.yaml with no name) while the report said nothing, so
			// every one of those applications read as clean.
			var misRaws []ports.MisconfigRawFinding
			var merr error
			_, hasMisconfigReport := s.misconfig.(ports.MisconfigReporter)
			if reporter, ok := s.misconfig.(ports.MisconfigReporter); ok {
				var misReport ports.MisconfigScanReport
				misReport, merr = reporter.ScanConfigsReport(ctx, ws.Dir)
				misRaws = misReport.Findings
				result.noteIaCUnprocessed("", misReport.UnprocessedInputs)
				if misReport.Unreadable.Total > 0 {
					result.partialEngine("iac", scanrun.ReasonTruncated, map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(misReport.Findings)), scanrun.MeasureUnrenderedCharts: int64(misReport.UnrenderedCharts)})
					result.noteUnreadable("iac", misReport.Unreadable)
				}
				if misReport.Truncated {
					result.partialEngine("iac", scanrun.ReasonTruncated, map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(misReport.Findings)), scanrun.MeasureUnrenderedCharts: int64(misReport.UnrenderedCharts)})
					result.SourceWarnings = append(result.SourceWarnings,
						"infrastructure-as-code scan hit its file cap, so it did not cover the whole tree and its findings are a lower bound")
				}
				if misReport.UnrenderedCharts > 0 {
					result.partialEngine("iac", scanrun.ReasonUnrenderedCharts, map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(misReport.Findings)), scanrun.MeasureUnrenderedCharts: int64(misReport.UnrenderedCharts)})
					warning := fmt.Sprintf("%d Helm chart(s) could not be rendered, so their manifests were NOT evaluated",
						misReport.UnrenderedCharts)
					if len(misReport.ChartRenderReasons) > 0 {
						warning += ": " + strings.Join(misReport.ChartRenderReasons, "; ")
					}
					result.SourceWarnings = append(result.SourceWarnings, warning)
				}
				// A capability that could not evaluate its input leaves that input unassessed. The raw
				// manifests behind it were still scanned, so coverage is partial rather than failed, and the
				// difference between "nothing wrong" and "nothing applied" reaches the caller.
				if misReport.UnassessedInputs > 0 {
					// Keep the chart count from the branch above: updateEngine replaces counts, and a scan that
					// left both charts and overlays unrendered must report both, as its named inputs do.
					counts := map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(misReport.Findings)), scanrun.MeasureFilesUnscanned: int64(misReport.UnassessedInputs)}
					if misReport.UnrenderedCharts > 0 {
						counts[scanrun.MeasureUnrenderedCharts] = int64(misReport.UnrenderedCharts)
					}
					result.partialEngine("iac", scanrun.ReasonAnalysisIncomplete, counts)
					warning := fmt.Sprintf("%d infrastructure-as-code input(s) were NOT evaluated by the capability that owns them",
						misReport.UnassessedInputs)
					if len(misReport.UnassessedReasons) > 0 {
						warning += ": " + strings.Join(misReport.UnassessedReasons, "; ")
					}
					result.SourceWarnings = append(result.SourceWarnings, warning)
				}
				// An attribute whose effective value the bounded evaluator could not establish is a place a
				// rule read source text rather than a value, or skipped a Kubernetes field. Coverage stays complete, because the evaluation
				// contract is documented and these are inside it, but the reader is told where it stopped.
				if n := len(misReport.UnresolvedInputs); n > 0 {
					shown := misReport.UnresolvedInputs
					if len(shown) > maxUnresolvedInputsReported {
						shown = shown[:maxUnresolvedInputsReported]
					}
					result.SourceWarnings = append(result.SourceWarnings, fmt.Sprintf(
						"%d infrastructure-as-code attribute(s) did not resolve to a value, so the rules did not fully evaluate them: %s",
						n, strings.Join(shown, "; ")))
				}
			} else {
				misRaws, merr = s.misconfig.ScanConfigs(ctx, ws.Dir)
			}
			switch {
			case budgetExpired(merr):
				result.timeoutEngine("iac")
				result.SourceWarnings = append(result.SourceWarnings, stageBudgetWarning("infrastructure-as-code scan"))
			case errors.Is(merr, context.Canceled):
				result.updateEngine("iac", scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
				return result, merr
			case merr != nil:
				result.failEngine("iac", scanrun.ReasonEngineError)
				return result, fmt.Errorf("scan misconfig: %w", merr)
			case !hasMisconfigReport:
				result.unknownEngine("iac", scanrun.ReasonLegacyReporter)
			default:
				if outcome, ok := result.engineOutcome("iac"); !ok || outcome.Coverage != scanrun.CoveragePartial {
					result.completeEngineWithCounts("iac", map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(misRaws))})
				}
			}
			result.Findings = append(result.Findings, buildMisconfigFindings(engagementID, misRaws, now, s.minSeverity)...)
			// Image filesystem: scan the rootfs for misconfigured configs shipped inside the image (a baked-in
			// Dockerfile, a Kubernetes manifest, a Terraform file). Best-effort; the misconfig rules are precise
			// attribute matches, so this adds coverage with low false-positive risk. Image targets only.
			if ws.RootFS != "" && ws.RootFS != ws.Dir {
				if ctx.Err() != nil {
					result.mergeEnginePass("iac", scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonBudgetExhausted, nil)
					if errors.Is(ctx.Err(), context.Canceled) {
						return result, ctx.Err()
					}
				} else {
					var rootfsReport ports.MisconfigScanReport
					var rerr error
					if reporter, ok := s.misconfig.(ports.MisconfigReporter); ok {
						rootfsReport, rerr = reporter.ScanConfigsReport(ctx, ws.RootFS)
					} else {
						rootfsReport.Findings, rerr = s.misconfig.ScanConfigs(ctx, ws.RootFS)
					}
					counts := map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: int64(len(rootfsReport.Findings)), scanrun.MeasureUnrenderedCharts: int64(rootfsReport.UnrenderedCharts)}
					result.noteIaCUnprocessed(ports.MisconfigScopeImageFilesystem, rootfsReport.UnprocessedInputs)
					if rootfsReport.UnassessedInputs > 0 {
						counts[scanrun.MeasureFilesUnscanned] = int64(rootfsReport.UnassessedInputs)
						warning := fmt.Sprintf("%d image-filesystem infrastructure-as-code input(s) were NOT evaluated by the capability that owns them", rootfsReport.UnassessedInputs)
						if len(rootfsReport.UnassessedReasons) > 0 {
							warning += ": " + strings.Join(rootfsReport.UnassessedReasons, "; ")
						}
						result.SourceWarnings = append(result.SourceWarnings, warning)
					}
					if rootfsReport.Unreadable.Total > 0 {
						result.noteUnreadable("image_iac", rootfsReport.Unreadable)
					}
					if n := len(rootfsReport.UnresolvedInputs); n > 0 {
						shown := rootfsReport.UnresolvedInputs
						if len(shown) > maxUnresolvedInputsReported {
							shown = shown[:maxUnresolvedInputsReported]
						}
						result.SourceWarnings = append(result.SourceWarnings, fmt.Sprintf(
							"%d image-filesystem infrastructure-as-code attribute(s) did not resolve to a value, so the rules did not fully evaluate them: %s",
							n, strings.Join(shown, "; ")))
					}
					switch {
					case rerr != nil:
						result.mergeEnginePassError("iac", rerr, counts)
						result.SourceWarnings = append(result.SourceWarnings, "image-filesystem misconfig scan skipped: "+rerr.Error())
						if errors.Is(rerr, context.Canceled) {
							return result, rerr
						}
					case rootfsReport.Truncated || rootfsReport.UnrenderedCharts > 0 || rootfsReport.Unreadable.Total > 0:
						result.mergeEnginePass("iac", scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonTruncated, counts)
					case rootfsReport.UnassessedInputs > 0:
						result.mergeEnginePass("iac", scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonAnalysisIncomplete, counts)
					case !hasMisconfigReport:
						result.mergeEnginePass("iac", scanrun.EngineCompleted, scanrun.CoverageUnknown, scanrun.ReasonLegacyReporter, counts)
					default:
						result.mergeEnginePass("iac", scanrun.EngineCompleted, scanrun.CoverageComplete, scanrun.ReasonNone, counts)
					}
					result.Findings = append(result.Findings, buildMisconfigFindings(engagementID, rootfsReport.Findings, now, s.minSeverity)...)
				}
			}
			if ws.Image != nil && ws.RootFS == "" {
				result.mergeEnginePass("iac", scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonUnavailable, nil)
			}
		}
	}
	// Image config + build-history hardening (D7.10): a container that runs as root, a credential baked into
	// an ENV variable, and a sensitive build command (a remote script piped to a shell, an ADD of a remote
	// URL). Pure over the recovered image config; runs for any image target, independent of the misconfig
	// scanner, and needs no filesystem walk.
	if opts.scansVulnerabilities() && s.imageConfig != nil && result.Image != nil {
		result.Findings = append(result.Findings, buildMisconfigFindings(engagementID, s.imageConfig.Check(result.Image), now, s.minSeverity)...)
	}
	if opts.CodeQuality && ws.Image == nil && s.codeQuality != nil {
		if skipped, cancelErr := result.skipEngineForContext("code_quality", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
			result.appendDeadlineWarningForSkippedSourceEngine("code_quality")
		} else {
			var report codequality.Report
			var qerr error
			if pinned, ok := s.codeQuality.(interface {
				BuildReportForCommit(context.Context, string, string) (codequality.Report, error)
			}); ok {
				report, qerr = pinned.BuildReportForCommit(ctx, ws.Dir, ws.Commit)
			} else {
				report, qerr = s.codeQuality.BuildReport(ctx, ws.Dir)
			}
			switch {
			case budgetExpired(qerr):
				result.timeoutEngine("code_quality")
				result.SourceWarnings = append(result.SourceWarnings, stageBudgetWarning("code-quality analysis"))
			case errors.Is(qerr, context.Canceled):
				result.updateEngine("code_quality", scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
				return result, qerr
			case codequality.OnlyCheckFailures(qerr):
				// A structural, complexity or bug check failed; the rule engine, duplication and every other
				// check still produced findings, and the grades that need the failed check are qualified as
				// failed. Keep that report and record the engine as partial instead of discarding the scan.
				qerr = nil
				result.partialEngine("code_quality", scanrun.ReasonEngineError, nil)
				result.SourceWarnings = append(result.SourceWarnings, codeQualityCheckFailureWarning(report.ASTCoverage))
			case qerr != nil:
				result.failEngine("code_quality", scanrun.ReasonEngineError)
				return result, fmt.Errorf("analyze code quality: %w", qerr)
			case report.Truncated || report.Unreadable.Total > 0:
				result.partialEngine("code_quality", scanrun.ReasonTruncated, nil)
			case codeQualityChecksMissing(report.Rating):
				result.partialEngine("code_quality", codeQualityChecksReason(report.Rating), nil)
			default:
				result.completeEngine("code_quality")
			}
			if qerr == nil {
				refreshedPasses = append(refreshedPasses, "code_quality")
				report.Unreadable = result.noteUnreadable("code_quality", report.Unreadable)
			}
			result.CodeQuality = &report
			result.Findings = append(result.Findings, buildCodeQualityFindings(engagementID, report.Findings, now)...)
		}
	}
	// Apply the repo-committed .synapseignore accepted-risk policy. It ANNOTATES matched findings as
	// accepted-risk (SuppressedFindings) so a CI --fail-on gate can exempt them, but does NOT remove them:
	// they stay reported, persisted, and evidence-sealed, so an acceptance can never hide a finding from a
	// deliverable or the tamper-evident record. Expired/malformed rules are surfaced, not applied. Best-effort.
	// The accepted-risk policy is CI-repo governance: read it from opts.PolicyDir when set (the invocation
	// CWD for an image scan), else from the scanned workspace (a source/repo scan carries its own policy).
	policyDir := ws.Dir
	if opts.PolicyDir != "" {
		policyDir = opts.PolicyDir
	}
	if s.suppression != nil {
		if set, serr := s.suppression.Load(ctx, policyDir); serr == nil {
			applySuppressions(result, set, now)
		}
	}
	// In-repo OpenVEX (.synapse.vex.json): a not_affected/fixed statement annotates the matched finding
	// accepted-risk on the SAME surface (gate-exempt, still reported + sealed). A malformed doc is surfaced,
	// not silently ignored, and fail-safe (nothing suppressed).
	if s.vexLoader != nil {
		if doc, verr := s.vexLoader.Load(ctx, policyDir); verr != nil {
			result.SourceWarnings = append(result.SourceWarnings, "in-repo VEX (.synapse.vex.json) was not applied (unreadable or not a valid OpenVEX document)")
		} else {
			applyVEX(result, doc)
		}
	}
	// Deterministic Tier-2 reachability proof, best-effort + opt-in: prove which findings' affected
	// symbols are actually CALLED in the live workspace and mint Tier-2 judgments that supersede weaker
	// (LLM Tier-1.5) reachability claims. A no-coverage/un-buildable target (e.g. non-Go, or no module
	// cache) returns an error here – IGNORED: reachability is an enhancement, so the prior tier stands and
	// the scan is never failed (mirrors the best-effort sbom/risk enrichers). Runs while ws.Dir still exists.
	var use packageUse
	if opts.scansVulnerabilities() && s.recordsImportReachability() {
		use = s.packageUseIn(ctx, ws.Dir, result.Findings, result.Vulnerabilities, result.SBOM)
	}
	if opts.scansVulnerabilities() && s.reachability != nil {
		if subs := goReachabilitySubjects(result.Findings, result.Vulnerabilities); len(subs) > 0 {
			_, _ = s.reachability.Record(ctx, engagementID, ws.Dir, use.mark(subs))
		}
	}

	if opts.scansVulnerabilities() && s.jsCallgraphReachability != nil {
		if subs := jsCallgraphSubjects(result.Findings, result.Vulnerabilities); len(subs) > 0 {
			_, _ = s.jsCallgraphReachability.Record(ctx, engagementID, ws.Dir, use.mark(subs))
		}
	}

	// Scan compiled Go binaries under ws.Dir for version-bound, rooted direct-call proof. Runs after the
	// source call-graph pass so a stronger judgment is preserved. Unproven paths provide no coverage.
	if opts.scansVulnerabilities() && s.goBinaryReachability != nil {
		if subs := goBinaryReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM); len(subs) > 0 {
			_, _ = s.goBinaryReachability.Record(ctx, engagementID, ws.Dir, subs)
		}
	}

	// D4.4: record the coarse JVM class-reachability tags (computed in-scan by the jvmreach tagger) as
	// auditable Tier-1.5 judgments, so the JVM signal feeds VEX + the SLA scorer, not just the finding tag.
	// Best-effort; Tier-1.5 is never a promotable proof, so a JVM not-reachable verdict only deprioritizes.
	if opts.scansVulnerabilities() && s.jvmReachRecorder != nil {
		if verdicts := jvmReachabilityVerdicts(result.Findings, result.Vulnerabilities); len(verdicts) > 0 {
			_, _ = s.jvmReachRecorder.RecordVerdicts(ctx, engagementID, verdicts)
		}
	}

	// Deterministic TIER-1 Python import-reachability, best-effort + opt-in: for each PyPI finding, mint a
	// judgment on whether first-party code actually imports the vulnerable package. A dead dependency
	// (declared, never imported) becomes not_reachable → an OpenVEX not_affected justification. Same
	// best-effort contract: a non-Python / dynamic-import / no-coverage target returns an error here that is
	// IGNORED (the prior tier stands; never a false "not reachable"). Runs while ws.Dir still exists.
	if opts.scansVulnerabilities() && s.pyReachability != nil {
		if subs := pyReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM); len(subs) > 0 {
			_, _ = s.pyReachability.Record(ctx, engagementID, ws.Dir, use.mark(subs))
		}
	}

	// Python Tier-2 runs after Tier-1. Partial semantic coverage may still prove a positive path, but an
	// incomplete negative is filtered by the recorder and therefore leaves the Tier-1 judgment standing.
	if opts.scansVulnerabilities() && s.pySymbolReachability != nil {
		if subs := pySymbolReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM); len(subs) > 0 {
			_, _ = s.pySymbolReachability.Record(ctx, engagementID, ws.Dir, use.mark(subs))
		}
	}
	// Tier-2 Rust affected-symbol reachability (raise-only): raise a finding whose vulnerable crate function
	// first-party source actually references. Best-effort; a no-coverage result is ignored.
	if opts.scansVulnerabilities() && s.rustSymbolReachability != nil {
		if subs := rustSymbolReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM); len(subs) > 0 {
			_, _ = s.rustSymbolReachability.Record(ctx, engagementID, ws.Dir, subs)
		}
	}

	// Deterministic TIER-1 reachability for the name-addressed ecosystems (Rust, PHP, Ruby). Each is
	// best-effort and opt-in; a no-coverage result is ignored so the scan is never failed by it.
	if opts.scansVulnerabilities() && len(s.srcReachability) > 0 {
		for _, eco := range sourceReachabilityEcosystems {
			recorder, ok := s.srcReachability[eco.purlType]
			if !ok || recorder == nil {
				continue
			}
			if subs := ecosystemReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM, eco.prefix); len(subs) > 0 {
				_, _ = recorder.Record(ctx, engagementID, ws.Dir, use.mark(subs))
			}
		}
	}

	// Deterministic TIER-2 RAISE-ONLY affected-symbol reachability for the source ecosystems whose vulnerable
	// symbols come from the curated DB (PHP/Ruby/.NET): does first-party source REFERENCE the specific
	// vulnerable function, not merely import the package? Best-effort and opt-in; it only ever raises, so a
	// no-coverage result leaves the prior tier standing.
	if opts.scansVulnerabilities() && len(s.srcSymbolReachability) > 0 {
		for _, eco := range sourceReachabilityEcosystems {
			recorder, ok := s.srcSymbolReachability[eco.purlType]
			if !ok || recorder == nil {
				continue
			}
			if subs := sourceSymbolReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM, eco.prefix); len(subs) > 0 {
				_, _ = recorder.Record(ctx, engagementID, ws.Dir, subs)
			}
		}
	}

	// Deterministic TIER-1 JavaScript import-reachability, best-effort + opt-in. The scan's own SBOM is
	// handed over so the subjects and the analysis reason over the SAME document. A no-coverage result
	// is IGNORED here: reachability is an enhancement, so the prior tier stands and the scan never fails.
	if opts.scansVulnerabilities() && s.jsReachability != nil {
		if subs := jsReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM); len(subs) > 0 {
			_, _ = s.jsReachability.RecordWithSBOM(ctx, engagementID, ws.Dir, result.SBOM, use.mark(subs))
		}
	}

	// Deterministic TIER-2 JavaScript affected-export reachability. It runs AFTER Tier-1 on purpose:
	// supersession is rank-ordered, so a Tier-2 judgment minted first would stop Tier-1 minting at all
	// and the audit trail would lose the "the package is imported" record entirely. Running it second
	// leaves both records, with the stronger one superseding.
	if opts.scansVulnerabilities() && s.jsSymbolReachability != nil {
		if subs := jsSymbolReachabilitySubjects(result.Findings, result.Vulnerabilities, result.SBOM); len(subs) > 0 {
			_, _ = s.jsSymbolReachability.RecordWithSBOM(ctx, engagementID, ws.Dir, result.SBOM, use.mark(subs))
		}
	}

	// Taint correlation consumes the same version-correct finding subjects as symbol reachability. It is
	// computed once from this scan's findings so a flow can only link to an SCA finding that actually exists.
	taintSubjects := reachabilitySubjects(result.Findings, result.Vulnerabilities)

	// Deterministic taint-analysis CapSAST proposals, best-effort + opt-in: build the workspace call
	// graph (sandboxed), assemble the taint FlowGraph over the injection catalog, and PROPOSE gated CapSAST
	// judgments (one per injection path × class) for a distinct verifier to gate. Same best-effort contract
	// as reachability – a no-coverage/un-buildable target returns an error here that is IGNORED (taint is an
	// enhancement; the scan is never failed). Runs while ws.Dir still exists.
	if opts.scansVulnerabilities() && ws.Image == nil && s.taint != nil {
		if skipped, cancelErr := result.skipEngineForContext("taint_go", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
		} else if scanner, ok := s.taint.(ports.CorrelatedTaintScanner); ok {
			outcome, terr := scanner.ScanCorrelated(ctx, engagementID, ws.Dir, taintSubjects)
			if result.applyTaintOutcome("taint_go", outcome, terr) {
				return result, terr
			}
		} else if scanner, ok := s.taint.(ports.TaintCoverageScanner); ok {
			outcome, terr := scanner.ScanWithCoverage(ctx, engagementID, ws.Dir)
			if result.applyTaintOutcome("taint_go", outcome, terr) {
				return result, terr
			}
		} else {
			_, terr := s.taint.Scan(ctx, engagementID, ws.Dir)
			if terr != nil {
				if result.recordEngineError("taint_go", terr) {
					return result, terr
				}
			} else {
				result.unknownEngine("taint_go", scanrun.ReasonLegacyReporter)
			}
		}
	}

	// Reachability honesty (EPIC #1042 E.1): an ecosystem with a finding but NO reachability engine (swift,
	// pub, hex, conda, cran, julia, ...) gets an explicit no_reachability_engine coverage entry, so a reader
	// sees "no analysis" rather than an implied reachability-clean. Deterministic (sorted) and additive.
	if opts.scansVulnerabilities() {
		for _, eco := range unanalyzedReachabilityEcosystems(result.Findings, result.Vulnerabilities, result.SBOM) {
			result.AnalysisCoverage = mergeAnalysisCoverage(result.AnalysisCoverage, ports.AnalysisCoverage{
				Analyzer:  "reachability",
				Language:  eco,
				Status:    ports.AnalysisCoverageNotApplicable,
				Reason:    ports.AnalysisReasonNoEngine,
				Available: false,
				Complete:  false,
			})
		}
	}

	// Python semantic taint is source-only and value-granular. It runs independently of the legacy Go
	// function-level scanner, but follows the same propose-only lifecycle: positive witnesses become gated
	// CapSAST proposals, while missing/partial coverage never becomes a clean conclusion.
	if opts.scansVulnerabilities() && ws.Image == nil && s.pythonTaint != nil {
		if skipped, cancelErr := result.skipEngineForContext("taint_python", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
		} else if scanner, ok := s.pythonTaint.(ports.CorrelatedTaintScanner); ok {
			outcome, terr := scanner.ScanCorrelated(ctx, engagementID, ws.Dir, taintSubjects)
			if result.applyTaintOutcome("taint_python", outcome, terr) {
				return result, terr
			}
		} else if scanner, ok := s.pythonTaint.(ports.TaintCoverageScanner); ok {
			outcome, terr := scanner.ScanWithCoverage(ctx, engagementID, ws.Dir)
			if result.applyTaintOutcome("taint_python", outcome, terr) {
				return result, terr
			}
		} else {
			if _, err := s.pythonTaint.Scan(ctx, engagementID, ws.Dir); err != nil {
				if result.recordEngineError("taint_python", err) {
					return result, err
				}
			} else {
				result.unknownEngine("taint_python", scanrun.ReasonLegacyReporter)
			}
		}
	}

	// JavaScript/TypeScript semantic taint is source-only and value-granular. It runs independently of the
	// Python and Go scanners on the same propose-only lifecycle: positive witnesses become gated CapSAST
	// proposals, while missing/partial coverage never becomes a clean conclusion.
	if opts.scansVulnerabilities() && ws.Image == nil && s.jsTaint != nil {
		if skipped, cancelErr := result.skipEngineForContext("taint_javascript", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
		} else if scanner, ok := s.jsTaint.(ports.CorrelatedTaintScanner); ok {
			outcome, terr := scanner.ScanCorrelated(ctx, engagementID, ws.Dir, taintSubjects)
			if result.applyTaintOutcome("taint_javascript", outcome, terr) {
				return result, terr
			}
		} else if scanner, ok := s.jsTaint.(ports.TaintCoverageScanner); ok {
			outcome, terr := scanner.ScanWithCoverage(ctx, engagementID, ws.Dir)
			if result.applyTaintOutcome("taint_javascript", outcome, terr) {
				return result, terr
			}
		} else {
			if _, err := s.jsTaint.Scan(ctx, engagementID, ws.Dir); err != nil {
				if result.recordEngineError("taint_javascript", err) {
					return result, err
				}
			} else {
				result.unknownEngine("taint_javascript", scanrun.ReasonLegacyReporter)
			}
		}
	}

	// Java semantic value-flow taint, same propose-only lifecycle as the JS/Python/Go scanners.
	if opts.scansVulnerabilities() && ws.Image == nil && s.javaTaint != nil {
		if skipped, cancelErr := result.skipEngineForContext("taint_java", ctx); skipped {
			if cancelErr != nil {
				return result, cancelErr
			}
		} else if scanner, ok := s.javaTaint.(ports.CorrelatedTaintScanner); ok {
			outcome, terr := scanner.ScanCorrelated(ctx, engagementID, ws.Dir, taintSubjects)
			if result.applyTaintOutcome("taint_java", outcome, terr) {
				return result, terr
			}
		} else if scanner, ok := s.javaTaint.(ports.TaintCoverageScanner); ok {
			outcome, terr := scanner.ScanWithCoverage(ctx, engagementID, ws.Dir)
			if result.applyTaintOutcome("taint_java", outcome, terr) {
				return result, terr
			}
		} else {
			if _, err := s.javaTaint.Scan(ctx, engagementID, ws.Dir); err != nil {
				if result.recordEngineError("taint_java", err) {
					return result, err
				}
			} else {
				result.unknownEngine("taint_java", scanrun.ReasonLegacyReporter)
			}
		}
	}

	// AI false-positive triage (opt-in, best-effort, PROPOSE-ONLY). After the deterministic pass, the
	// injected triager critiques production-scope first-party findings. The server-owned policy then
	// separates advisory suspected-FP opinions from verified, low-risk gate exemptions. Single-model,
	// high/critical, secret, and dangerous-CWE refutations stay gating for human review.
	s.runFPTriage(ctx, result, ws.Dir, trace, sastRaws)
	result.MinSeverity = s.minSeverity
	result.VulnsBelowThreshold = countBelowThreshold(vulns, s.minSeverity)
	result.UnfixedSuppressed = countUnfixedSuppressed(vulns, s.minSeverity, s.ignoreUnfixed)
	result.FindingQuality = computeFindingQuality(result)
	trace.succeed(step, "Findings derived", map[string]int{"vulnerabilities": len(vulns), "licenses": len(lics), "findings": len(result.Findings)})
	result.DebugEvents = trace.snapshot()
	if result.SBOM != nil {
		result.Coverage = sbom.CoverageByEcosystem(*result.SBOM) // per-ecosystem coverage breakdown
		result.SBOMQuality = sbom.Quality(*result.SBOM)          // NTIA + semantic describe-quality of the SBOM
	}

	// Cross-check disagreement judgments, best-effort + opt-in: where the RUN detection sources
	// disagree on a vuln (one reported it; another that ran did not), mint an ungated CapCorrelation
	// judgment for human review (never auto-resolved). Uses the pre-correlation multi-source raws
	// + the run source names. A recorder error is IGNORED – like reachability, this is an enhancement, not a
	// gate; the scan is never failed. No-op with <2 sources (nothing can disagree).
	if opts.scansVulnerabilities() && s.correlation != nil {
		if report := vulnerability.CrossCheck(detectionSourceNames(s.sources), raws); len(report.Disagreements) > 0 {
			_, _ = s.correlation.Record(ctx, engagementID, report)
		}
	}

	result.refreshEngineCoverage()
	executionCtx := ctx
	publicationCtx, cancelPublication, err := scanPublicationContext(ctx)
	if err != nil {
		return result, err
	}
	defer cancelPublication()
	ctx = publicationCtx
	assessmentResult := s.copyAssessmentScanResult(result)
	result.notificationSummary = notification.NewScanSummary(notificationTargetKey(req.Value, kindOrLocal(req.Kind)), kindOrLocal(req.Kind), result.EngineCoverage.Complete(), assessmentResult.Findings)
	if s.results != nil {
		if previousData, loadErr := s.results.LatestResult(ctx, engagementID); loadErr == nil {
			var previous ScanResult
			if json.Unmarshal(previousData, &previous) == nil {
				mergeCachedScanResult(result, previous, opts, refreshedPasses...)
			}
		}
	}
	result.VulnsBelowThreshold = countBelowThreshold(result.Vulnerabilities, s.minSeverity)
	result.UnfixedSuppressed = countUnfixedSuppressed(result.Vulnerabilities, s.minSeverity, s.ignoreUnfixed)
	result.FindingQuality = computeFindingQuality(result)
	applyDetectionPriority(result, opts.DetectionPriority)
	quarantineUnkeyedEntropySecrets(result)
	s.attachCompliance(result)
	// Reproducibility fingerprint: a stable content digest of the final SBOM + findings, so the same
	// inputs (target + pinned producer + pinned advisory/DB snapshot) verifiably yield the same scan.
	result.ReproDigest = ReproDigest(result)

	// Seal this scan into the engagement's append-only hash-chained evidence ledger
	// before writing any run, scan, finding, or result state.
	evidenceRef, err := s.sealEvidenceFailClosedWithID(ctx, actor, engagementID, now, result, evidenceID)
	if err != nil {
		return nil, err
	}
	result.ScanID = evidenceRef.String()
	// An async redelivery after an interruption can find the run this job already
	// sealed under its job ID. Reuse it only when it verifies against this delivery,
	// then republish the steps below. A synchronous scan has no job ID and
	// always persists a fresh run.
	resumed, err := s.resumeSealedAssessmentScanRun(ctx, scanPipelineRecovery, engagementID, evidenceID, now, req, assessmentResult, "")
	if err != nil {
		return nil, err
	}
	if resumed && s.scans != nil && snap.InventoryAdmission.Generation <= 0 {
		// SaveScan replays the first delivery's SBOM snapshot by the generation
		// StartScan admitted and the payload carries. Without one it admits a fresh
		// generation and writes a second snapshot, so such a payload cannot resume.
		return nil, fmt.Errorf("%w: run %s: the delivery has no admitted inventory generation: %w", shared.ErrConflict, evidenceID, scanPipelineRecovery.refused)
	}
	assessmentRunID := evidenceID
	if !resumed {
		if assessmentRunID, err = s.persistAssessmentScanRun(ctx, engagementID, evidenceID, now, req, assessmentResult, ""); err != nil {
			return nil, err
		}
	}

	ctx = s.ownershipFindingContext(ctx, ownershipSource, ws.Dir, result)
	// The scan snapshot and the findings are written in SEPARATE transactions. A
	// SaveScan that commits without its findings is tolerated: findings are
	// deterministically re-derivable on the next scan. (P-later: outbox / one txn.)
	var inventoryPublication sbom.InventoryPublication
	if s.scans != nil {
		saved, err := s.scans.SaveScan(ctx, engagementID, doc, vulns, snap)
		if err != nil {
			return nil, fmt.Errorf("persist scan: %w", err)
		}
		inventoryPublication = saved.Publication
		if saved.SkippedVulnerabilities > 0 {
			// A vuln could not be linked to an SBOM component and was dropped – record it
			// on the append-only audit log (counts only; never advisory/component text).
			if err := s.audit.Record(ctx, ports.AuditEntry{
				Actor:    actor,
				Action:   "sca.scan.vulns_unlinked",
				Target:   req.Value,
				Metadata: map[string]string{"engagement": engagementID.String(), "count": strconv.Itoa(saved.SkippedVulnerabilities)},
				At:       s.clock.Now(),
			}); err != nil {
				return nil, fmt.Errorf("audit unlinked vulns: %w", err)
			}
		}
	}
	if s.findings != nil {
		if err := s.findings.Upsert(ctx, result.Findings); err != nil {
			return nil, fmt.Errorf("persist findings: %w", err)
		}
		if err := s.assessFindingSLAs(ctx, result); err != nil {
			s.logger().Warn("assess SCA finding SLAs failed (best-effort)", "err", err)
		}
		if err := s.reconcileVulnerabilities(ctx, inventoryPublication); err != nil {
			s.logger().Warn("reconcile persisted SBOM vulnerabilities failed; durable inventory work will retry", "err", err)
		}
		if err := s.attributeFindings(ctx, engagementID, normalizedSourceTarget(req), result); err != nil {
			s.logger().Warn("attribute SCA findings failed (best-effort)", "err", err)
		}
		// A rescan's Upsert reset these findings to open; re-apply the engagement's persisted imported VEX
		// so a prior not_affected/fixed decision survives the rescan (#1064). Best-effort and safe: a failure
		// leaves findings un-suppressed. A resumed delivery skips it: the first delivery
		// already applied them, and applying again would undo an operator edit made since.
		if !resumed {
			s.reapplyPersistedVEX(ctx, engagementID)
		}
	}
	if s.aiReviews != nil {
		if err := s.aiReviews.RecordScan(ctx, engagementID, evidenceRef, result.Findings, result.AITriage); err != nil {
			return nil, fmt.Errorf("record AI-triage reviews: %w", err)
		}
	}
	// Cache the full result so the UI can re-display it after a reload (best-effort;
	// a cache-write failure must not fail an otherwise-successful scan). A resumed
	// delivery skips the cache: a scan that started after it may already have
	// written a newer result, and the conditional write is bound to imported SBOMs.
	if s.results != nil && !resumed {
		if data, mErr := json.Marshal(result); mErr == nil {
			_ = s.results.SaveResult(ctx, engagementID, data)
		}
	}
	// Capture only after all source readers have completed, but before deferred
	// workspace cleanup. Capture failure is explicit metadata, never a scan failure.
	if opts.ProjectAnalysis {
		s.captureProjectSource(executionCtx, engagementID, opts.ProjectAnalysisID, ws.Dir, result)
		if result.SourceCapture != nil && result.SourceCapture.Capabilities.Source.Available {
			s.captureProjectComparison(executionCtx, engagementID, opts.ProjectAnalysisID, ws.Dir, ws.Commit, result)
		}
	}
	// Record the image's manifest digest so the fleet cluster agent can correlate a running digest
	// with this scan (#446). This is the pipeline that populates result.Image (image scans).
	s.recordScannedImage(ctx, engagementID, result)
	if err := s.ownershipSourceReady(ctx, ownershipSource); err != nil {
		return nil, err
	}
	if err := s.notifyAssessmentScanRun(ctx, engagementID, assessmentRunID); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) reconcileVulnerabilities(ctx context.Context, publication sbom.InventoryPublication) error {
	if s.vulnerabilityReconciler == nil || publication.Generation <= 0 {
		return nil
	}
	if err := s.vulnerabilityReconciler.ReconcileSBOM(ctx, publication); err != nil {
		return fmt.Errorf("reconcile persisted SBOM vulnerabilities: %w", err)
	}
	return nil
}

func (s *Service) captureProjectComparison(ctx context.Context, engagementID shared.ID, analysisID, sourceDir, head string, result *ScanResult) {
	if result == nil || !result.Comparison.Available || s.sourceArtifacts == nil {
		return
	}
	if ctx.Err() != nil {
		result.Comparison = projectanalysis.Comparison{Reason: projectanalysis.UnavailableCaptureFailed}
		return
	}
	if s.comparisonSource == nil {
		result.Comparison = projectanalysis.Comparison{Reason: projectanalysis.UnavailableCaptureFailed}
		return
	}
	changes, err := s.comparisonSource.FileChanges(ctx, sourceDir, result.Comparison.MergeBase, head)
	if err != nil {
		result.Comparison = projectanalysis.Comparison{Reason: projectanalysis.UnavailableNoComparableBase}
		return
	}
	inventory := map[string]struct{}{}
	if result.CodeQuality != nil {
		for _, file := range result.CodeQuality.Inventory.Files {
			inventory[file.Path] = struct{}{}
		}
	}
	measured := func(path string) bool { _, found := inventory[path]; return found }
	baseFiles := make(map[string][]byte)
	for i, change := range changes {
		const submodule = "160000"
		var data []byte
		if change.OldPath != "" && sourcepolicy.RetainPath(change.OldPath) && !change.Binary && change.ModeOld != submodule {
			data, err = s.comparisonSource.FileAtRevision(ctx, sourceDir, result.Comparison.MergeBase, change.OldPath)
			if err != nil {
				result.Comparison = projectanalysis.Comparison{Reason: projectanalysis.UnavailableCaptureFailed}
				return
			}
			change.BaseMeasured = s.comparisonSource.IsCodeFile(change.OldPath, data)
		}
		if !projectanalysis.ChangeShown(change, measured) {
			changes[i] = change.WithoutText()
			continue
		}
		changes[i] = change
		if data != nil {
			baseFiles[change.OldPath] = data
		}
	}
	engagement, err := s.engagements.GetByID(ctx, engagementID)
	if err != nil || engagement.ProjectID.IsZero() || strings.TrimSpace(analysisID) == "" {
		result.Comparison = projectanalysis.Comparison{Reason: projectanalysis.UnavailableCaptureFailed}
		return
	}
	manifest, err := s.sourceArtifacts.CaptureBase(ctx, engagement.TenantID, engagement.ProjectID, analysisID, baseFiles)
	if err != nil {
		s.logger().Warn("project source snapshot unavailable", "analysis_id", analysisID, "stage", "base", "reason", projectanalysis.UnavailableCaptureFailed, "cause", sourceCaptureCause(err))
		result.Comparison = projectanalysis.Comparison{Reason: projectanalysis.UnavailableCaptureFailed}
		return
	}
	result.FileChanges, result.Comparison.BaseManifest = changes, manifest
	result.LiteralDiffPaths = true
}

func comparisonFromWorkspace(req ports.AcquireRequest, ws *ports.Workspace) projectanalysis.Comparison {
	if req.Kind != ports.TargetGit {
		return projectanalysis.Comparison{Reason: projectanalysis.UnavailableUnsupportedTarget}
	}
	if ws == nil || ws.BaseCommit == "" || ws.MergeBase == "" {
		return projectanalysis.Comparison{Reason: projectanalysis.UnavailableNoComparableBase}
	}
	return projectanalysis.Comparison{Available: true, BaseRef: req.BaseRef, BaseCommit: ws.BaseCommit, MergeBase: ws.MergeBase}
}

// sourceCaptureCause names the class of a capture error for the log. The error text itself can carry
// workspace paths, so only the matching domain sentinel, or the context's end, is logged.
func sourceCaptureCause(err error) string {
	for _, known := range []struct {
		err   error
		cause string
	}{
		{context.Canceled, "canceled"},
		{context.DeadlineExceeded, "deadline"},
		{projectanalysis.ErrSourceTransient, "transient"},
		{projectanalysis.ErrSourceLimit, "limit"},
		{projectanalysis.ErrSourceUnsupported, "unsupported"},
		{projectanalysis.ErrSourceIntegrity, "integrity"},
		{shared.ErrConflict, "conflict"},
	} {
		if errors.Is(err, known.err) {
			return known.cause
		}
	}
	return "other"
}

func (s *Service) captureProjectSource(ctx context.Context, engagementID shared.ID, analysisID, sourceDir string, result *ScanResult) {
	if s.sourceArtifacts == nil || result == nil {
		return
	}
	if ctx.Err() != nil {
		result.SourceCapture = &projectanalysis.SourceCapture{Capabilities: unavailableSourceCapabilities(projectanalysis.UnavailableCaptureFailed)}
		return
	}
	engagement, err := s.engagements.GetByID(ctx, engagementID)
	if err != nil || engagement.ProjectID.IsZero() {
		result.SourceCapture = &projectanalysis.SourceCapture{Capabilities: unavailableSourceCapabilities(projectanalysis.UnavailableCaptureFailed)}
		return
	}
	if strings.TrimSpace(analysisID) == "" {
		result.SourceCapture = &projectanalysis.SourceCapture{Capabilities: unavailableSourceCapabilities(projectanalysis.UnavailableCaptureFailed)}
		return
	}
	capture, err := s.sourceArtifacts.Capture(ctx, engagement.TenantID, engagement.ProjectID, analysisID, sourceDir)
	if err != nil {
		s.logger().Warn("project source snapshot unavailable", "analysis_id", analysisID, "stage", "head", "reason", projectanalysis.UnavailableCaptureFailed, "cause", sourceCaptureCause(err))
		capture = projectanalysis.SourceCapture{Capabilities: unavailableSourceCapabilities(projectanalysis.UnavailableCaptureFailed)}
	}
	result.SourceCapture = &capture
}

func unavailableSourceCapabilities(reason projectanalysis.UnavailableReason) projectanalysis.SourceCapabilities {
	return projectanalysis.SourceCapabilities{
		Source: projectanalysis.Capability{Reason: reason}, Comparison: projectanalysis.Capability{Reason: reason},
		UnifiedDiff: projectanalysis.Capability{Reason: reason}, SplitDiff: projectanalysis.Capability{Reason: reason}, Highlighting: projectanalysis.Capability{Reason: reason},
	}
}

func mergeCachedScanResult(current *ScanResult, previous ScanResult, opts ScanOptions, refreshedPasses ...string) {
	if current == nil || opts.Mode == ScanModeFull {
		return
	}
	preserved := false
	preservedVulnerabilities := false
	if !opts.scansVulnerabilities() {
		source := current.Manifest.SourcePackage
		current.Vulnerabilities = previous.Vulnerabilities
		current.VulnDBSnapshot = previous.VulnDBSnapshot
		current.ToolVersions = previous.ToolVersions
		current.Manifest = previous.Manifest
		current.Manifest.SourcePackage = source
		current.RiskMatches = previous.RiskMatches
		current.RiskUnavailable = previous.RiskUnavailable
		current.Findings = mergeFindingsByKind(previous.Findings, current.Findings, true)
		current.AnalysisCoverage = cloneAnalysisCoverage(previous.AnalysisCoverage)
		preservedVulnerabilities = len(previous.Vulnerabilities) > 0 || hasFindingKind(previous.Findings, false)
		if preservedVulnerabilities || len(previous.SASTLanguageCoverage) > 0 {
			current.SASTLanguageCoverage = cloneSASTLanguageCoverage(previous.SASTLanguageCoverage)
		}
		if preservedVulnerabilities || len(previous.ResultAccounting) > 0 {
			current.ResultAccounting = append([]ResultAccounting(nil), previous.ResultAccounting...)
		}
		// Without findings, carry only stored warnings that match a coverage row or an
		// incomplete accounting row. The broader annotation merge would also restore unrelated warnings.
		if !preservedVulnerabilities {
			for _, warning := range sastLanguageWarnings(previous.SASTLanguageCoverage) {
				if slices.Contains(previous.SourceWarnings, warning) {
					appendSourceWarningOnce(current, warning)
				}
			}
			for _, row := range current.ResultAccounting {
				if row.Engine != "sast" || row.Complete {
					continue
				}
				warning := "static analysis " + row.Summary()
				if slices.Contains(previous.SourceWarnings, warning) {
					appendSourceWarningOnce(current, warning)
				}
			}
		}
		preserved = preservedVulnerabilities
	}
	if !opts.scansLicenses() {
		current.Licenses = previous.Licenses
		current.ComponentLicenses = previous.ComponentLicenses
		current.LicenseCoverage = previous.LicenseCoverage
		current.LicenseCoverageBreakdown = previous.LicenseCoverageBreakdown
		current.Findings = mergeFindingsByKind(current.Findings, previous.Findings, true)
		preserved = preserved || len(previous.Licenses) > 0 || len(previous.ComponentLicenses) > 0 || hasFindingKind(previous.Findings, true)
	}
	if !preserved {
		return
	}
	// Findings from the other mode are cache material, not evidence that its
	// engines ran in this invocation. Preserve that distinction for consumers.
	current.IncludesPreviousResults = true
	current.ScanMode = ScanModeFull
	current.refreshEngineCoverage()
	mergeCachedAnnotations(current, previous, preservedVulnerabilities, refreshedPasses)
}

// engineOutcomePlan records the capabilities selected for this execution before
// their work starts. It is deliberately independent of warning text: a warning is
// presentation, while this is the server-owned fact used by jobs and scan runs.
func (s *Service) engineOutcomePlan(opts ScanOptions, imported, sourceApplicable bool) []scanrun.EngineOutcome {
	plan := make([]scanrun.EngineOutcome, 0, 12)
	add := func(engine string, required bool, applicable bool) {
		outcome := scanrun.EngineOutcome{Engine: engine, Required: required, Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown}
		switch {
		case !applicable:
			outcome.Coverage, outcome.Reason = scanrun.CoverageNotApplicable, scanrun.ReasonNotApplicable
		case !required:
			outcome.Coverage, outcome.Reason = scanrun.CoverageNotApplicable, scanrun.ReasonNotSelected
		}
		plan = append(plan, outcome)
	}
	addSecuritySource := func(engine string, selected, available, sourceOnly bool) {
		if imported || (sourceOnly && !sourceApplicable) {
			add(engine, false, false)
			return
		}
		if !opts.scansVulnerabilities() || !selected {
			add(engine, false, true)
			return
		}
		if !available {
			plan = append(plan, scanrun.EngineOutcome{Engine: engine, Required: true, Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown, Reason: scanrun.ReasonUnavailable})
			return
		}
		add(engine, true, true)
	}
	addRequested := func(engine string, selected bool, configured bool, applicable bool) {
		if !applicable {
			add(engine, false, false)
			return
		}
		if !selected {
			add(engine, false, true)
			return
		}
		if !configured {
			plan = append(plan, scanrun.EngineOutcome{Engine: engine, Required: true, Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown, Reason: scanrun.ReasonUnavailable})
			return
		}
		add(engine, true, true)
	}
	add("inventory", true, true)
	add("dependency_resolution", true, true)
	add("sca", opts.scansVulnerabilities(), true)
	add("licenses", opts.scansLicenses(), true)
	addSecuritySource("sast", s.sastSelected, s.sastAnalyzer != nil, true)
	// Secret and IaC scanners inspect the materialized image filesystem too;
	// only SAST requires first-party source and is N/A for image targets.
	addSecuritySource("secrets", s.secretSelected, s.secretScanner != nil, false)
	addSecuritySource("iac", s.misconfigSelected, s.misconfig != nil, false)
	addRequested("code_quality", opts.CodeQuality, s.codeQuality != nil, sourceApplicable)
	_, historySupported := s.secretScanner.(ports.SecretHistoryScanner)
	addRequested("secret_history", opts.scansVulnerabilities() && s.secretHistory, historySupported, sourceApplicable)
	// Semantic engines are selected by the operator, not by whether this process managed to build their
	// adapter. A selected engine that could not be built reports unavailable, and one this entry point does
	// not support at all reports not applicable with its reason. Neither becomes a silent not_selected.
	addSemantic := func(engine string, pick func(TaintSelection) bool, adapter ports.TaintScanner) {
		selected, supported := s.taintSelected(adapter != nil, pick)
		switch {
		case !sourceApplicable:
			add(engine, false, false)
		case !opts.scansVulnerabilities() || !selected:
			add(engine, false, true)
		case !supported:
			plan = append(plan, scanrun.EngineOutcome{Engine: engine, Required: false, Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNotApplicable})
		case adapter == nil:
			plan = append(plan, scanrun.EngineOutcome{Engine: engine, Required: true, Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown, Reason: scanrun.ReasonUnavailable})
		default:
			add(engine, true, true)
		}
	}
	addSemantic("taint_go", func(t TaintSelection) bool { return t.Go }, s.taint)
	addSemantic("taint_python", func(t TaintSelection) bool { return t.Python }, s.pythonTaint)
	addSemantic("taint_javascript", func(t TaintSelection) bool { return t.JavaScript }, s.jsTaint)
	addSemantic("taint_java", func(t TaintSelection) bool { return t.Java }, s.javaTaint)
	return plan
}

// failedAttemptEngineOutcomes keeps a failed job useful without converting its
// failure into a successful result. The current stage is the worker's structured
// progress value; it is not inferred from a human-facing warning.
func (s *Service) failedAttemptEngineOutcomes(outcomes []scanrun.EngineOutcome, stage string, err error) []scanrun.EngineOutcome {
	result := scanrun.CloneEngineOutcomes(outcomes)
	current := map[string]string{
		stageAcquire: "inventory", stageSBOM: "dependency_resolution", stageVulns: "sca", stageLicense: "licenses",
	}[stage]
	for i := range result {
		if !result[i].Required || result[i].Execution != scanrun.EngineNotRun {
			continue
		}
		if result[i].Engine == current {
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				result[i].Execution, result[i].Coverage, result[i].Reason = scanrun.EngineTimedOut, scanrun.CoveragePartial, scanrun.ReasonDeadlineExceeded
			case errors.Is(err, context.Canceled):
				result[i].Execution, result[i].Coverage, result[i].Reason = scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled
			default:
				result[i].Execution, result[i].Coverage, result[i].Reason = scanrun.EngineFailed, scanrun.CoverageUnknown, scanrun.ReasonEngineError
			}
			continue
		}
		result[i].Reason = scanrun.ReasonUpstreamFailure
	}
	return result
}

func (r *ScanResult) engineOutcome(engine string) (scanrun.EngineOutcome, bool) {
	for _, outcome := range r.EngineOutcomes {
		if outcome.Engine == engine {
			return outcome, true
		}
	}
	return scanrun.EngineOutcome{}, false
}

func (r *ScanResult) updateEngine(engine string, execution scanrun.EngineExecution, coverage scanrun.CoverageStatus, reason scanrun.EngineReason, counts map[scanrun.EngineMeasure]int64) {
	for i := range r.EngineOutcomes {
		if r.EngineOutcomes[i].Engine != engine {
			continue
		}
		r.EngineOutcomes[i].Execution = execution
		r.EngineOutcomes[i].Coverage = coverage
		r.EngineOutcomes[i].Reason = reason
		r.EngineOutcomes[i].Counts = counts
		return
	}
}

func (r *ScanResult) setEnginePlan(plan []scanrun.EngineOutcome) {
	r.plannedEngines = scanrun.CloneEngineOutcomes(plan)
	r.EngineOutcomes = scanrun.CloneEngineOutcomes(plan)
}

// mergeEnginePass combines a workspace pass with a subsequent image filesystem
// pass. A successful later pass cannot erase an earlier coverage gap.
func (r *ScanResult) mergeEnginePass(engine string, execution scanrun.EngineExecution, coverage scanrun.CoverageStatus, reason scanrun.EngineReason, counts map[scanrun.EngineMeasure]int64) {
	old, ok := r.engineOutcome(engine)
	if !ok {
		return
	}
	combined := make(map[scanrun.EngineMeasure]int64, len(old.Counts)+len(counts))
	for key, value := range old.Counts {
		combined[key] = value
	}
	for key, value := range counts {
		combined[key] += value
	}
	if execution == scanrun.EngineCompleted && old.Execution != scanrun.EngineCompleted {
		execution, reason = old.Execution, old.Reason
	}
	if old.Coverage == scanrun.CoveragePartial || coverage == scanrun.CoveragePartial {
		coverage = scanrun.CoveragePartial
	} else if old.Coverage != scanrun.CoverageComplete || coverage != scanrun.CoverageComplete {
		coverage = scanrun.CoverageUnknown
	}
	if reason == scanrun.ReasonNone && coverage != scanrun.CoverageComplete {
		reason = old.Reason
	}
	r.updateEngine(engine, execution, coverage, reason, combined)
}

func (r *ScanResult) mergeEnginePassError(engine string, err error, counts map[scanrun.EngineMeasure]int64) {
	execution, reason := scanrun.EngineFailed, scanrun.ReasonEngineError
	switch {
	case errors.Is(err, context.Canceled):
		execution, reason = scanrun.EngineCancelled, scanrun.ReasonCancelled
	case budgetExpired(err):
		execution, reason = scanrun.EngineTimedOut, scanrun.ReasonDeadlineExceeded
	}
	r.mergeEnginePass(engine, execution, scanrun.CoveragePartial, reason, counts)
}

func (r *ScanResult) completeEngine(engine string) {
	r.updateEngine(engine, scanrun.EngineCompleted, scanrun.CoverageComplete, scanrun.ReasonNone, nil)
}

func (r *ScanResult) completeEngineWithCounts(engine string, counts map[scanrun.EngineMeasure]int64) {
	r.updateEngine(engine, scanrun.EngineCompleted, scanrun.CoverageComplete, scanrun.ReasonNone, counts)
}

func (r *ScanResult) partialEngine(engine string, reason scanrun.EngineReason, counts map[scanrun.EngineMeasure]int64) {
	r.updateEngine(engine, scanrun.EngineCompleted, scanrun.CoveragePartial, reason, counts)
}

func (r *ScanResult) unknownEngine(engine string, reason scanrun.EngineReason) {
	r.updateEngine(engine, scanrun.EngineCompleted, scanrun.CoverageUnknown, reason, nil)
}

func (r *ScanResult) applyAnalysisCoverageEngine(engine string, coverage ports.AnalysisCoverage) {
	counts := map[scanrun.EngineMeasure]int64{
		scanrun.MeasureFilesSeen:   int64(coverage.FilesSeen),
		scanrun.MeasureFilesParsed: int64(coverage.FilesParsed),
		scanrun.MeasureProposals:   int64(coverage.Proposals),
	}
	switch {
	case coverage.Status == ports.AnalysisCoveragePartial || coverage.Truncated:
		r.partialEngine(engine, scanrun.ReasonAnalysisIncomplete, counts)
	case coverage.Status == ports.AnalysisCoverageComplete && coverage.Complete:
		r.completeEngineWithCounts(engine, counts)
	case coverage.Status == ports.AnalysisCoverageNotApplicable:
		// The analyzer made a successful applicability decision (for example,
		// a repository has no matching language). That is distinct from an
		// unavailable selected analyzer and must not make coverage fail.
		r.notApplicableEngine(engine)
	default:
		r.unknownEngine(engine, scanrun.ReasonUnavailable)
	}
}

// recordEngineError classifies the outcome of an invocation that actually
// began. It deliberately differs from skipEngineForContext: a deadline here
// is a timed-out engine, whereas a deadline observed before invocation is
// budget-exhausted work that never started.
func (r *ScanResult) recordEngineError(engine string, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, context.Canceled):
		r.updateEngine(engine, scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
		return true
	case budgetExpired(err):
		r.timeoutEngine(engine)
		return false
	default:
		r.failEngine(engine, scanrun.ReasonEngineError)
		return false
	}
}

// applyTaintOutcome preserves invocation failures even if an adapter also returns
// a coverage value. Only successful invocations can establish coverage.
func (r *ScanResult) applyTaintOutcome(engine string, outcome ports.TaintScanOutcome, err error) bool {
	if err != nil {
		// Retain partial parser diagnostics without turning them into proof of
		// successful execution. A contradictory complete value is not usable.
		if outcome.Coverage.Status == ports.AnalysisCoveragePartial || outcome.Coverage.Status == ports.AnalysisCoverageUnavailable {
			r.AnalysisCoverage = mergeAnalysisCoverage(r.AnalysisCoverage, outcome.Coverage)
			if warning := semanticCoverageWarning(outcome.Coverage); warning != "" {
				r.SourceWarnings = mergeStrings(r.SourceWarnings, []string{warning})
			}
		}
		return r.recordEngineError(engine, err)
	}
	r.AnalysisCoverage = mergeAnalysisCoverage(r.AnalysisCoverage, outcome.Coverage)
	r.applyAnalysisCoverageEngine(engine, outcome.Coverage)
	if warning := semanticCoverageWarning(outcome.Coverage); warning != "" {
		r.SourceWarnings = mergeStrings(r.SourceWarnings, []string{warning})
	}
	return false
}

func (r *ScanResult) failEngine(engine string, reason scanrun.EngineReason) {
	r.updateEngine(engine, scanrun.EngineFailed, scanrun.CoverageUnknown, reason, nil)
}

func (r *ScanResult) timeoutEngine(engine string) {
	r.updateEngine(engine, scanrun.EngineTimedOut, scanrun.CoveragePartial, scanrun.ReasonDeadlineExceeded, nil)
}

func (r *ScanResult) notRunEngine(engine string, reason scanrun.EngineReason) {
	r.updateEngine(engine, scanrun.EngineNotRun, scanrun.CoverageUnknown, reason, nil)
}

func (r *ScanResult) notApplicableEngine(engine string) {
	for i := range r.plannedEngines {
		if r.plannedEngines[i].Engine == engine {
			r.plannedEngines[i].Required = false
		}
	}
	for i := range r.EngineOutcomes {
		if r.EngineOutcomes[i].Engine != engine {
			continue
		}
		r.EngineOutcomes[i].Required = false
		r.EngineOutcomes[i].Execution = scanrun.EngineNotRun
		r.EngineOutcomes[i].Coverage = scanrun.CoverageNotApplicable
		r.EngineOutcomes[i].Reason = scanrun.ReasonNotApplicable
		r.EngineOutcomes[i].Counts = nil
		return
	}
}

// skipEngineForContext prevents later engines from being invoked after the
// shared scan budget has expired. A caller cancellation remains an error; a
// budget exhaustion remains a partial scan with explicit missing work.
func (r *ScanResult) skipEngineForContext(engine string, ctx context.Context) (bool, error) {
	err := ctx.Err()
	switch {
	case errors.Is(err, context.Canceled):
		r.updateEngine(engine, scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
		return true, err
	case errors.Is(err, context.DeadlineExceeded):
		// This check happens before the adapter invocation. No work began for
		// this engine, even if an earlier engine timed out, so it is always a
		// budget-exhausted non-start rather than a timeout.
		r.notRunEngine(engine, scanrun.ReasonBudgetExhausted)
		return true, nil
	default:
		return false, nil
	}
}

// appendDeadlineWarningForSkippedSourceEngine preserves the warning emitted by
// source stages that used to observe the expired context from inside their
// adapter. The adapter must no longer be invoked after the shared scan budget
// expires, but the compatibility warning still explains the missing findings.
func (r *ScanResult) appendDeadlineWarningForSkippedSourceEngine(engine string) {
	outcome, ok := r.engineOutcome(engine)
	if !ok || outcome.Execution != scanrun.EngineNotRun || outcome.Reason != scanrun.ReasonBudgetExhausted {
		return
	}
	if engine == "secret_history" {
		r.SourceWarnings = append(r.SourceWarnings, "git-history secret scan skipped: "+context.DeadlineExceeded.Error())
		return
	}
	var stage string
	switch engine {
	case "sast":
		stage = "static analysis"
	case "secrets":
		stage = "secret scan"
	case "iac":
		stage = "infrastructure-as-code scan"
	case "code_quality":
		stage = "code-quality analysis"
	}
	if stage != "" {
		r.SourceWarnings = append(r.SourceWarnings, stageBudgetWarning(stage))
	}
}

// skipSelectedSecretHistoryAfterSecretDeadline carries the shared deadline to
// selected, supported history scanning when its enclosing working-tree secret
// scan was never invoked. Disabled, unavailable, and inapplicable history work
// keeps its planned reason rather than being presented as budget exhaustion.
func (r *ScanResult) skipSelectedSecretHistoryAfterSecretDeadline() {
	history, ok := r.engineOutcome("secret_history")
	if !ok || !history.Required || history.Execution != scanrun.EngineNotRun || history.Reason != scanrun.ReasonNone {
		return
	}
	r.notRunEngine("secret_history", scanrun.ReasonBudgetExhausted)
	r.appendDeadlineWarningForSkippedSourceEngine("secret_history")
}

// stopCoreForContext checks a core phase before its first adapter call. A
// completed inventory may have several passes; an expired budget before a later
// pass makes that inventory partial rather than erasing completed work.
func (r *ScanResult) stopCoreForContext(engine string, ctx context.Context) (bool, error) {
	err := ctx.Err()
	if err == nil {
		return false, nil
	}
	if errors.Is(err, context.Canceled) {
		r.updateEngine(engine, scanrun.EngineCancelled, scanrun.CoverageUnknown, scanrun.ReasonCancelled, nil)
		return true, err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		if outcome, ok := r.engineOutcome(engine); ok && outcome.Execution == scanrun.EngineCompleted {
			r.partialEngine(engine, scanrun.ReasonBudgetExhausted, outcome.Counts)
		} else {
			r.notRunEngine(engine, scanrun.ReasonBudgetExhausted)
		}
		for i := range r.EngineOutcomes {
			outcome := &r.EngineOutcomes[i]
			if outcome.Required && outcome.Execution == scanrun.EngineNotRun && outcome.Reason == scanrun.ReasonNone {
				outcome.Reason = scanrun.ReasonBudgetExhausted
			}
		}
		return true, err
	}
	return false, nil
}

func detectionSourceProvenanceUnavailable(sources []ports.DetectionSource, doc *sbom.SBOM) bool {
	if doc == nil || len(doc.Components) == 0 {
		return false
	}
	for _, source := range sources {
		if provenance, ok := source.(ports.SourceProvenance); ok {
			version, database := provenance.Provenance()
			if version == "" && database == "" {
				return true
			}
		}
	}
	return false
}

func (r *ScanResult) refreshEngineCoverage() {
	r.EngineCoverage = scanrun.ComputeEngineCoverage(r.EngineOutcomes)
}

type scanBudgetParentKey struct{}

// scanPublicationValues keeps admission and execution metadata while cancellation
// continues to come directly from the caller or worker lease context.
type scanPublicationValues struct {
	context.Context
	values context.Context
}

func (c scanPublicationValues) Value(key any) any { return c.values.Value(key) }

const scanPublicationTimeout = 10 * time.Second

// scanPublicationContext ends the service-owned execution budget at the persistence
// boundary. Its bounded publication window cannot revive caller cancellation.
func scanPublicationContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	noop := func() {}
	parent, owned := ctx.Value(scanBudgetParentKey{}).(context.Context)
	if !owned {
		return ctx, noop, ctx.Err()
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx, noop, ctx.Err()
	}
	if err := parent.Err(); err != nil {
		return ctx, noop, err
	}
	publication, cancel := context.WithTimeout(scanPublicationValues{Context: parent, values: ctx}, scanPublicationTimeout)
	return publication, cancel, nil
}

func semanticCoverageWarning(coverage ports.AnalysisCoverage) string {
	switch coverage.Status {
	case ports.AnalysisCoveragePartial:
		return coverage.Analyzer + " coverage is partial; negative findings are not conclusive"
	case ports.AnalysisCoverageUnavailable:
		return coverage.Analyzer + " is unavailable; no semantic taint coverage was produced"
	default:
		return ""
	}
}

// mergeAnalysisCoverage keeps one current summary per analyzer and deterministic analyzer ordering.
func mergeAnalysisCoverage(items []ports.AnalysisCoverage, current ports.AnalysisCoverage) []ports.AnalysisCoverage {
	if current.Analyzer == "" {
		return items
	}
	out := make([]ports.AnalysisCoverage, 0, len(items)+1)
	for _, item := range items {
		if item.Analyzer != current.Analyzer {
			out = append(out, item)
		}
	}
	out = append(out, current)
	sort.Slice(out, func(i, j int) bool { return out[i].Analyzer < out[j].Analyzer })
	return out
}

func cloneAnalysisCoverage(items []ports.AnalysisCoverage) []ports.AnalysisCoverage {
	out := append([]ports.AnalysisCoverage(nil), items...)
	for i := range out {
		out[i].Gaps = append([]ports.AnalysisCoverageGap(nil), out[i].Gaps...)
	}
	return out
}

func cloneSASTLanguageCoverage(rows []ports.SASTLanguageCoverage) []ports.SASTLanguageCoverage {
	if len(rows) == 0 {
		return nil
	}
	out := append([]ports.SASTLanguageCoverage(nil), rows...)
	for i := range out {
		out[i].AvailableProperties = append([]string(nil), out[i].AvailableProperties...)
		out[i].Properties = append([]string(nil), out[i].Properties...)
	}
	return out
}

func mergeCachedAnnotations(current *ScanResult, previous ScanResult, preservePrevious bool, refreshedPasses []string) {
	keys := make(map[string]struct{}, len(current.Findings))
	for _, item := range current.Findings {
		keys[item.DedupKey] = struct{}{}
	}
	current.SuppressedFindings = mergeSuppressedFindings(current.SuppressedFindings, previous.SuppressedFindings, keys)
	current.NeedsVerification = mergeNeedsVerification(current.NeedsVerification, previous.NeedsVerification, keys)
	current.AITriage = mergeAITriage(current.AITriage, previous.AITriage, keys)
	if current.AITriageTelemetry == nil {
		current.AITriageTelemetry = previous.AITriageTelemetry
		current.AITriageAlerts = append([]AITriageAlert(nil), previous.AITriageAlerts...)
		current.AITriageBudget = previous.AITriageBudget
	}
	if preservePrevious {
		priorWarnings := slices.DeleteFunc(slices.Clone(previous.SourceWarnings), generatedUnreadableWarning)
		current.SourceWarnings = mergeStrings(current.SourceWarnings, priorWarnings)
		for _, gap := range previous.storedUnreadableCoverage() {
			if !slices.Contains(refreshedPasses, gap.Pass) && !hasUnreadablePass(current.UnreadableCoverage, gap.Pass) {
				current.noteUnreadable(gap.Pass, gap.UnreadablePaths)
			}
		}
		current.ExpiredSuppressions = mergeStrings(current.ExpiredSuppressions, previous.ExpiredSuppressions)
		current.MalformedSuppressions = mergeStrings(current.MalformedSuppressions, previous.MalformedSuppressions)
	}
}

func mergeSuppressedFindings(current, previous []SuppressedFinding, keys map[string]struct{}) []SuppressedFinding {
	out := make([]SuppressedFinding, 0, len(current)+len(previous))
	seen := make(map[string]struct{}, len(current)+len(previous))
	for _, items := range [][]SuppressedFinding{current, previous} {
		for _, item := range items {
			if _, ok := keys[item.DedupKey]; !ok {
				continue
			}
			if _, ok := seen[item.DedupKey]; ok {
				continue
			}
			seen[item.DedupKey] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func mergeNeedsVerification(current, previous []NeedsVerifyFinding, keys map[string]struct{}) []NeedsVerifyFinding {
	out := make([]NeedsVerifyFinding, 0, len(current)+len(previous))
	seen := make(map[string]struct{}, len(current)+len(previous))
	for _, items := range [][]NeedsVerifyFinding{current, previous} {
		for _, item := range items {
			if _, ok := keys[item.DedupKey]; !ok {
				continue
			}
			if _, ok := seen[item.DedupKey]; ok {
				continue
			}
			seen[item.DedupKey] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func mergeAITriage(current, previous []ports.AICritique, keys map[string]struct{}) []ports.AICritique {
	out := make([]ports.AICritique, 0, len(current)+len(previous))
	seen := make(map[string]struct{}, len(current)+len(previous))
	for _, items := range [][]ports.AICritique{current, previous} {
		for _, item := range items {
			if _, ok := keys[item.DedupKey]; !ok {
				continue
			}
			if _, ok := seen[item.DedupKey]; ok {
				continue
			}
			seen[item.DedupKey] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func mergeStrings(current, previous []string) []string {
	out := make([]string, 0, len(current)+len(previous))
	seen := make(map[string]struct{}, len(current)+len(previous))
	for _, items := range [][]string{current, previous} {
		for _, item := range items {
			if item == "" {
				continue
			}
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func mergeFindingsByKind(primary, secondary []finding.Finding, takeLicenseFromSecondary bool) []finding.Finding {
	out := make([]finding.Finding, 0, len(primary)+len(secondary))
	seen := map[string]struct{}{}
	appendIf := func(items []finding.Finding, wantLicense bool) {
		for _, item := range items {
			if isLicenseFinding(item) != wantLicense {
				continue
			}
			if _, ok := seen[item.DedupKey]; ok {
				continue
			}
			seen[item.DedupKey] = struct{}{}
			out = append(out, item)
		}
	}
	appendIf(primary, !takeLicenseFromSecondary)
	appendIf(secondary, takeLicenseFromSecondary)
	return out
}

func hasFindingKind(items []finding.Finding, license bool) bool {
	for _, item := range items {
		if isLicenseFinding(item) == license {
			return true
		}
	}
	return false
}

func isLicenseFinding(item finding.Finding) bool {
	return strings.HasPrefix(item.DedupKey, "license:")
}

// LatestResult returns the cached JSON of the engagement's most recent scan
// (SBOM, vulnerabilities, dependency graph, languages, provenance) so the UI can
// rehydrate the scan tabs after a page reload. shared.ErrNotFound if none.
func (s *Service) LatestResult(ctx context.Context, engagementID shared.ID) ([]byte, error) {
	if s.results == nil {
		return nil, fmt.Errorf("scan result: %w", shared.ErrNotFound)
	}
	return s.results.LatestResult(ctx, engagementID)
}

// AIGateExemptions reads the latest durable scan and returns a stable projection revalidated against
// the exact findings being exported. Older scans with no AI triage naturally return an empty slice.
func (s *Service) AIGateExemptions(ctx context.Context, engagementID shared.ID, findings []finding.Finding) ([]ports.AIGateExemption, error) {
	data, err := s.LatestResult(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	var result ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode latest scan result: %w", err)
	}
	byKey := result.aiGateExemptions(findings)
	out := make([]ports.AIGateExemption, 0, len(byKey))
	for _, exemption := range byKey {
		out = append(out, exemption)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DedupKey < out[j].DedupKey })
	return out, nil
}

func kindOrLocal(kind string) string {
	if kind == "" {
		return ports.TargetLocal
	}
	return kind
}

func notificationTargetKey(target, kind string) string {
	return notification.CanonicalScanTarget(target, kind)
}

func (r *ScanResult) notificationScanSummary(target, kind string) notification.ScanSummary {
	if r != nil && r.notificationSummary.TargetKey != "" {
		return r.notificationSummary.Clone()
	}
	if r == nil {
		return notification.ScanSummary{}
	}
	return notification.NewScanSummary(notificationTargetKey(target, kind), kind, r.EngineCoverage.Complete(), r.Findings)
}

// NotificationScanSummary returns the execution snapshot captured before cache
// composition. CI import callers use it at their terminal ScanJob transition.
func (r *ScanResult) NotificationScanSummary(target, kind string) notification.ScanSummary {
	return r.notificationScanSummary(target, kind)
}

// attachDependencyPaths annotates each vulnerability with the dependency path from
// a top-level dependency down to its component (remediation context), using the
// SBOM's dependency graph.
// classifyVulns marks each vuln first-party / unversioned from its SBOM component
// . Unversioned (no resolvable version) means the advisory cannot be
// confirmed against an affected range – it becomes a historical advisory.
// expandFindingAliases widens each raw finding's alias set with the owned advisory store's transitive alias
// closure BEFORE correlation, so two findings that are the same vulnerability under non-overlapping ids (a
// GHSA-only finding from one source, a CVE-only finding from another) cluster into one. It collects the
// findings' ids, asks each detection source that provides alias edges (the owned advisory source) for the
// edges touching those ids - a bounded, index-backed query, not a corpus scan - and applies the closure.
// Best-effort: an alias-edge lookup error never fails the scan, and with no alias provider the raws are
// returned unchanged (correlation behaves exactly as before).
func (s *Service) expandFindingAliases(ctx context.Context, raws []vulnerability.RawFinding) []vulnerability.RawFinding {
	if len(raws) == 0 {
		return raws
	}
	idSet := map[string]struct{}{}
	for _, r := range raws {
		if r.AdvisoryID != "" {
			idSet[r.AdvisoryID] = struct{}{}
		}
		for _, a := range r.Aliases {
			if a != "" {
				idSet[a] = struct{}{}
			}
		}
	}
	if len(idSet) == 0 {
		return raws
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	var edges []advisory.AliasEdge
	for _, src := range s.sources {
		provider, ok := src.(ports.AliasEdgeProvider)
		if !ok {
			continue
		}
		e, err := provider.AliasEdges(ctx, ids)
		if err != nil {
			continue // best-effort: alias expansion never fails the scan
		}
		edges = append(edges, e...)
	}
	if len(edges) == 0 {
		return raws
	}
	return vulnerability.ExpandAliases(raws, advisory.NewAliasGraph(edges).Closure)
}

func classifyVulns(doc *sbom.SBOM, vulns []vulnerability.Vulnerability) {
	firstParty := make(map[string]bool, len(doc.Components))
	scopeByCV := make(map[string]string, len(doc.Components))
	reachByCV := make(map[string]string, len(doc.Components))
	for _, c := range doc.Components {
		if c.FirstParty {
			firstParty[c.Name+"\x00"+c.Version] = true
		}
		if c.Scope != "" {
			// Components that share a name and version (two PURL spellings of one package) are one match for a
			// vulnerability; their order in the SBOM must not decide its scope.
			key := c.Name + "\x00" + c.Version
			scopeByCV[key] = sbom.MergeScope(scopeByCV[key], c.Scope)
		}
		if c.Reachability != "" {
			reachByCV[c.Name+"\x00"+c.Version] = c.Reachability
		}
	}
	// Graph-propagated dependency scope: a transitive component reachable from a root ONLY through non-
	// production (test/provided) edges is lower risk than its file-path scope suggests. ProductionReachable
	// reports, per graph node, whether at least one all-production path exists; a graph whose edges carry no
	// scope (every ecosystem but Maven today) returns production for everything, so nothing regresses. Keyed
	// by name+version to meet the vuln loop below.
	prodReach := sbom.ProductionReachable(doc.Dependencies)
	graphProdReachByCV := make(map[string]*bool, len(doc.Components))
	for _, c := range doc.Components {
		if r, ok := prodReach[c.DependencyID()]; ok {
			key := c.Name + "\x00" + c.Version
			if existing := graphProdReachByCV[key]; existing == nil || r {
				graphProdReachByCV[key] = new(r)
			}
		}
	}
	for i := range vulns {
		v := &vulns[i]
		v.Unversioned = !sbom.IsResolvedVersion(v.Version)
		v.VersionStatus = vulnerability.VersionResolved
		if v.Unversioned {
			// No resolvable installed version → the advisory cannot be confirmed to apply (the
			// source matched by NAME only, e.g. a vendored dep whose package.json has the version
			// stripped, like Next.js dist/compiled/*). A "fixed in X" is not actionable without a
			// known current version, so drop it: the finding stays as a historical/informational
			// advisory (ClassFirstPartyHistoric) but is treated as no-fix, so --ignore-unfixed keeps
			// it out of the actionable gate instead of matching every historical CVE for the name.
			v.FixedVersion = ""
			v.AlternativeFixedVersions = nil
			v.FixStatus = vulnerability.FixStatusVersionUnresolved
			v.UpgradeType = ""
			v.FixConfidence = vulnerability.ConfidenceLow
			v.FixReason = "Installed package version could not be resolved"
			v.VersionStatus = vulnerability.VersionUnresolved
			if v.FixState == "fixed" {
				v.FixState = "unknown"
			}
		}
		if firstParty[v.Component+"\x00"+v.Version] {
			v.FirstParty = true
		}
		v.Scope = scopeByCV[v.Component+"\x00"+v.Version]
		if v.Scope == "" {
			v.Scope = sbom.ScopeUnknown
		}
		// If the dependency graph proves this component is reachable only through non-production edges,
		// deprioritize it one tier below production, overriding a production/unknown file-path scope. This is
		// a DOWNGRADE only (it never raises a test/dev finding to production) and fires only when the graph
		// actually carries scope, so a scope-less graph leaves the file-path scope untouched.
		if r := graphProdReachByCV[v.Component+"\x00"+v.Version]; r != nil && !*r &&
			(v.Scope == sbom.ScopeProduction || v.Scope == sbom.ScopeUnknown) {
			v.Scope = sbom.ScopeDevelopment
		}
		// Finding-quality signals: reachability, impact, priority. The coarse JVM
		// class-reachability verdict rides along and DEPRIORITIZES a vuln on an unreferenced
		// component by one tier (never suppresses – it's a coarse, reflection-blind signal).
		v.ClassReachability = reachByCV[v.Component+"\x00"+v.Version]
		v.Reachability = vulnerability.Reachability(v.Scope, v.Direct)
		v.Impact = vulnerability.Impact(v.Severity, v.Scope)
		v.Priority = vulnerability.RiskPriority(v.Impact, v.Reachability, v.KEV, v.ClassReachability == sbom.ReachabilityUnreferenced)
	}
}

func attachDependencyPaths(doc *sbom.SBOM, vulns []vulnerability.Vulnerability) {
	if len(doc.Dependencies) == 0 {
		return
	}
	idByNV := make(map[string]string, len(doc.Components))
	for _, c := range doc.Components {
		idByNV[c.Name+"@"+c.Version] = sbom.ComponentID(c.Name, c.Version, c.PURL)
	}
	// A parser can split one package version into several graph nodes; the facts combine every copy and
	// name each node by its package. One index serves every finding: the reverse edges are read once, and
	// each finding walks only the ancestors of its own component.
	graph := sbom.NewPackageGraph(doc.Components)
	index := sbom.NewDependencyIndex(doc.Dependencies)
	for i := range vulns {
		id := idByNV[vulns[i].Component+"@"+vulns[i].Version]
		if id == "" {
			continue
		}
		// Direct: no COMPONENT depends on it, the one canonical rule. Introducers: the complete set of direct
		// deps that introduce this component (Path is only one of them), so remediation lists every parent to
		// bump for a transitive vuln reachable through several, combined across split copies, empty
		// when the component is absent or only in a cycle.
		vulns[i].Path, vulns[i].Direct, vulns[i].Introducers = graph.ReachIndexed(index, id)
	}
}

// computeCompleteness reports whether dependency versions were actually resolved.
// A scan of source WITHOUT a lockfile leaves versions unresolved, so a low/zero
// vulnerability count must not be read as "clean" – never silently
// under-report (a trust signal).
// resolvedTreeSuffix marks a resolving source the scan produced itself by resolving a lockfile-less
// manifest (npm-resolved-tree, pypi-resolved-tree, ...), as opposed to a lockfile it read.
const resolvedTreeSuffix = "-resolved-tree"

func computeCompleteness(doc *sbom.SBOM, lockfiles, unresolvedEco []string) ports.Completeness {
	total := 0
	resolved, osPkgs, appTotal, appResolved := 0, 0, 0, 0
	// Go build metadata (debug/buildinfo) embedded in an executable lists every module linked into that
	// binary with the exact version it was built from. For those modules it answers what dependency
	// resolution asks, which versions shipped, as authoritatively as a lockfile, and it does so whether
	// or not the image also carries an OS package database. It records no requirement edges, so it
	// supports versions, not the graph; the notice below says so when the graph is absent.
	goBuild, goBuildOutsideGraph := 0, 0
	// uncoveredApp counts, by PURL type, the application components Go build metadata does not vouch
	// for. Beside a Go binary a lockfile counts only when it resolves each of these ecosystems.
	uncoveredApp := map[string]int{}
	linked := dependencyGraphNodes(doc.Dependencies)
	for _, c := range doc.Components {
		// A GitHub Action a workflow uses is pinned by tag or commit, not by a lockfile, and a SHA pin is
		// the safest form there is. Counting it here marked a fully locked repository incomplete because its
		// workflows pin actions by SHA (#1665). Actions are reported; they do not measure dependency
		// resolution.
		if strings.HasPrefix(c.PURL, "pkg:githubactions/") {
			continue
		}
		total++
		pinned := isPinnedVersion(c.Version)
		if pinned {
			resolved++
		}
		if isOSPackage(c.PURL) {
			osPkgs++
			continue
		}
		appTotal++ // non-OS (application) dependency
		if pinned {
			appResolved++
		}
		if pinned && len(c.GoBinaryOccurrences) > 0 {
			goBuild++
			if !linked[c.DependencyID()] {
				goBuildOutsideGraph++
			}
			continue
		}
		uncoveredApp[purlType(c.PURL)]++
	}
	c := ports.Completeness{Lockfiles: lockfiles, ComponentsTotal: total, ComponentsResolved: resolved}
	// Confidence is judged on the APPLICATION (non-OS) components ONLY. OS packages are read
	// installed + fully pinned from the package-manager DB, so they must not DILUTE an
	// unresolved app surface – otherwise a few range-versioned app deps could hide behind many
	// pinned OS packages and falsely read "confident" (a silent under-report).
	appRatio := 1.0
	if appTotal > 0 {
		appRatio = float64(appResolved) / float64(appTotal)
	}
	// A container / OS image scan reads INSTALLED packages from the package-manager DB
	// (dpkg/apk/rpm) – authoritative + pinned, needing NO manifest lockfile. Record the DB as
	// the resolving source so the scan is not mislabeled "INCOMPLETE – provide a lockfile"
	// (nonsensical for a container).
	osScan := osPkgs > 0
	// Both sources are synthetic, produced only here, so there is nothing to dedup against lockfiles.
	if goBuild > 0 {
		c.Lockfiles = append(append([]string{}, c.Lockfiles...), goBuildMetadata)
	}
	if osScan {
		c.Lockfiles = append(append([]string{}, c.Lockfiles...), osPackageDB)
	}
	// Go build metadata vouches only for the modules it records. It makes the scan's resolving source
	// only when every application component carries it; a pinned PyPI or npm component beside a Go
	// binary still needs its own lockfile, so one ecosystem's evidence never stands in for another's.
	goBuildCoversApp := goBuild > 0 && goBuild == appTotal
	// The OS package database records installed OS packages only. Beside Go build metadata that leaves an
	// application component uncovered, it must not stand in for that component: an npm or PyPI component
	// next to a Go binary needs its own evidence whether or not the image also has a dpkg database. Without
	// Go build metadata the OS database keeps its existing role for container scans.
	osResolvesApp := osScan && (goBuild == 0 || goBuildCoversApp)
	// The same rule binds a manifest lockfile. Without Go build metadata any lockfile keeps its existing
	// role. Beside it, a go.sum resolves Go modules and says nothing about an npm component, so the
	// lockfiles present must resolve every ecosystem the build metadata leaves uncovered.
	missingEco, missingComponents := lockfileMissingEcosystems(lockfiles, uncoveredApp)
	lockfileResolvesApp := len(lockfiles) > 0 && (goBuild == 0 || goBuildCoversApp || len(missingEco) == 0)
	// Confident when a resolving source exists (a manifest lockfile for the application ecosystems, the
	// OS DB, or Go build metadata for every application component), the APP components are
	// well-resolved, and no app build system is left unresolved (Gradle/Maven without a lockfile
	// under-reports that ecosystem's transitive tree – honesty fix).
	c.Confident = (lockfileResolvesApp || osResolvesApp || goBuildCoversApp) && appRatio >= 0.8 && len(unresolvedEco) == 0
	for _, source := range lockfiles {
		if eco, ok := strings.CutSuffix(source, resolvedTreeSuffix); ok {
			c.ResolvedAtScan = append(c.ResolvedAtScan, eco)
		}
	}
	switch {
	case len(unresolvedEco) > 0:
		c.Warning = fmt.Sprintf("Unresolved build system(s) present: %s. Their dependencies are NOT fully captured "+
			"(the transitive tree wasn't resolved from source), so this result is INCOMPLETE – a low finding count does NOT mean clean. %s",
			strings.Join(unresolvedEco, ", "), unresolvedRemediation(unresolvedEco))
		// Beside a lone bun.lockb the npm resolver supplies the versions. The reader has to know those are
		// npm's resolution today, not what the unread lockfile pinned.
		if len(c.ResolvedAtScan) > 0 {
			c.Warning += " " + resolvedAtScanNotice(c.ResolvedAtScan)
		}
	case c.Confident && len(c.ResolvedAtScan) > 0:
		// The versions are pinned, so the result is confident about what it scanned. What it scanned is
		// today's resolution of the manifest's ranges, which a reader must not take for the shipped build
		// (#1665).
		c.Warning = resolvedAtScanNotice(c.ResolvedAtScan)
	case c.Confident:
	case total == 0:
		// Two different situations reach zero components, and the message used to assert only the first.
		// A repository whose requirements.txt lists bare package names, or whose lockfile holds nothing but
		// workspace and catalog references, HAS a recognised manifest; nothing in it pins a version, so
		// nothing can become a component an advisory could match. Telling that reader there is no manifest
		// sends them looking for a missing file instead of at the versions they never pinned.
		c.Warning = "No components resolved. Either the target has no recognized dependency manifest, or the " +
			"manifests it has pin no versions (bare package names in a requirements.txt, or a lockfile holding " +
			"only workspace/catalog references, resolve to nothing an advisory can match). A low finding count " +
			"here does NOT mean clean."
	case appTotal > 0 && appRatio < 0.8 && len(lockfiles) == 0:
		// Application dependencies are present without a lockfile (whether or not OS packages
		// are too): their versions are unresolved and under-reported. Reported over the APP
		// components so abundant pinned OS packages can't make it look complete.
		c.Warning = fmt.Sprintf("No application lockfile found; only %d of %d application components have pinned versions. "+
			"Those dependencies are unresolved, so this result is INCOMPLETE for the application – a low vulnerability count does "+
			"NOT mean clean. Provide a lockfile (package-lock.json, yarn.lock, Gemfile.lock, poetry.lock, go.sum, ...) for a complete scan.", appResolved, appTotal)
	case goBuild > 0 && len(lockfiles) > 0 && !lockfileResolvesApp:
		// A lockfile is present but records a different ecosystem. Saying "no lockfile" would be false;
		// naming the ecosystem without one tells the operator which file is missing.
		c.Warning = fmt.Sprintf("%d application component(s) beside the Go build metadata belong to %s, and no lockfile "+
			"present records that ecosystem (found: %s), so dependencies they pull in may be under-reported.",
			missingComponents, strings.Join(missingEco, ", "), strings.Join(lockfiles, ", "))
	case resolved == total:
		// Every version is pinned, so none is unresolved. What is missing is a record of how the
		// application components were resolved, which is what an operator has to supply.
		c.Warning = fmt.Sprintf("All %d components have pinned versions, but no lockfile, package database or build "+
			"metadata records how the %d application component(s) were resolved, so dependencies they pull in may be "+
			"under-reported.", total, appTotal-goBuild)
	default:
		c.Warning = fmt.Sprintf("Only %d of %d components have pinned versions; some dependencies are unresolved and may be under-reported.", resolved, total)
	}
	if c.Confident && goBuildOutsideGraph > 0 {
		c.Warning = strings.TrimSpace(c.Warning + " " + goBuildGraphNotice(goBuildOutsideGraph))
	}
	return c
}

// goBuildMetadata is the synthetic resolving source recorded when Go build metadata embedded in a
// scanned executable supplied module versions.
const goBuildMetadata = "go-build-metadata"

// lockfileEcosystem returns the PURL type a resolving source covers: a recognised lockfile basename,
// a synthetic resolver marker, or "<ecosystem>-resolved-tree". It returns "" when the source is not
// known, so an unknown source never vouches for a component.
func lockfileEcosystem(source string) string {
	name := strings.ToLower(strings.TrimSpace(source))
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock":
		return "npm"
	case "gemfile.lock":
		return "gem"
	case "poetry.lock", "pipfile.lock", "uv.lock":
		return "pypi"
	case "go.sum":
		return "golang"
	case "cargo.lock":
		return "cargo"
	case "composer.lock":
		return "composer"
	case "gradle.lockfile", "maven-dependency-tree", "gradle-dependency-tree", "maven-local-repository":
		return "maven"
	}
	eco, ok := strings.CutSuffix(name, resolvedTreeSuffix)
	if !ok || eco == "" {
		return ""
	}
	// Resolver ecosystem names match their PURL type except these two.
	switch eco {
	case "rubygems":
		return "gem"
	case "go":
		return "golang"
	}
	return eco
}

// lockfileMissingEcosystems returns, sorted, the ecosystems in want that no source in lockfiles
// resolves, and how many components they hold. A component with no PURL type is reported as
// "unknown"; no lockfile resolves it.
func lockfileMissingEcosystems(lockfiles []string, want map[string]int) ([]string, int) {
	have := make(map[string]bool, len(lockfiles))
	for _, source := range lockfiles {
		if eco := lockfileEcosystem(source); eco != "" {
			have[eco] = true
		}
	}
	var missing []string
	components := 0
	for eco, count := range want {
		if have[eco] {
			continue
		}
		components += count
		if eco == "" {
			eco = "unknown"
		}
		missing = append(missing, eco)
	}
	sort.Strings(missing)
	return missing, components
}

// goBuildGraphNotice says what Go build metadata does not record: which module requires which.
func goBuildGraphNotice(modules int) string {
	return fmt.Sprintf("Versions for %d Go module(s) come from build metadata embedded in the scanned executables. "+
		"It records each linked module and its exact version, not which module requires which, so dependency "+
		"paths for those modules are not reported.", modules)
}

// dependencyGraphNodes returns every graph node that appears in an edge, as parent or child.
func dependencyGraphNodes(deps []sbom.Dependency) map[string]bool {
	nodes := make(map[string]bool)
	for _, d := range deps {
		if len(d.DependsOn) == 0 {
			continue
		}
		nodes[d.Ref] = true
		for _, child := range d.DependsOn {
			nodes[child] = true
		}
	}
	return nodes
}

// osPackageDB is the synthetic "resolving source" recorded for a container/OS scan, where the
// OS package-manager DB (dpkg/apk/rpm) – not a manifest lockfile – is the authoritative pinned source.
const osPackageDB = "os-package-db"

// isOSPackage reports whether a PURL is an OS package-manager package (Debian/Ubuntu deb, Alpine
// apk, RHEL/Fedora rpm, Arch alpm) – an installed package read from the OS DB, always pinned.
func isOSPackage(purl string) bool {
	switch ecosystemFromPURL(purl) {
	case "deb", "apk", "rpm", "alpm":
		return true
	}
	return false
}

// captureDistro derives the target's OS distribution from its OS-package PURL "distro" qualifiers
// (Syft sets these from /etc/os-release) and evaluates its End-of-Life status as of asOf (Epic E).
// Returns nil when the target has no OS packages (e.g. a source-only scan). Deterministic + offline.
func captureDistro(doc *sbom.SBOM, asOf time.Time) *distro.Status {
	if doc == nil {
		return nil
	}
	var tags []string
	for _, c := range doc.Components {
		if !isOSPackage(c.PURL) {
			continue
		}
		if tag := purlDistroTag(c.PURL); tag != "" {
			tags = append(tags, tag)
		}
	}
	rel, ok := distro.Detect(tags)
	if !ok {
		return nil
	}
	st := distro.Evaluate(rel, asOf)
	return &st
}

// purlDistroTag extracts the "distro" qualifier value from a PURL ("…?arch=amd64&distro=debian-9" →
// "debian-9"); "" if absent.
func purlDistroTag(purl string) string {
	i := strings.IndexByte(purl, '?')
	if i < 0 {
		return ""
	}
	for _, kv := range strings.Split(purl[i+1:], "&") {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "distro" {
			return v
		}
	}
	return ""
}

// removeEcosystem returns unresolvedEco without the named ecosystem (case-insensitive), preserving order.
// budgetExpired reports whether a stage failed because the SCAN'S OWN TIME BUDGET ran out rather than
// because the stage is broken. SYNAPSE_SCAN_TIMEOUT wraps the whole scan, so on a very large repository a
// late stage can hit it after every earlier stage has already produced its findings.
//
// Such a failure must NOT discard the scan. It used to: a 1.7 GB repository whose secret scan ran past the
// ten-minute default returned an error and nothing else, throwing away the SBOM, the vulnerabilities, the
// SAST findings and the IaC findings that were already computed and sitting in result. Trivy behaves the
// same way on a throttled dependency request, which is why a single 429 loses an entire Java scan; there is
// no version of that behaviour worth keeping. The stage's absence is recorded as a source warning instead,
// so a zero count there reads as a gap in the scan.
//
// A caller CANCELLATION still propagates, because nobody is waiting for a partial answer then.
// sbomHasEcosystemEdges reports whether the SBOM carries a dependency EDGE whose requiring component is in
// the given ecosystem. An edge is the evidence that a transitive tree was resolved: a manifest parse that
// only reads declared dependencies produces components with no edges between them.
func sbomHasEcosystemEdges(doc *sbom.SBOM, purlPrefix string) bool {
	if doc == nil {
		return false
	}
	for _, edge := range doc.Dependencies {
		if strings.HasPrefix(edge.Ref, purlPrefix) {
			return true
		}
	}
	return false
}

func budgetExpired(err error) bool {
	return err != nil && errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
}

// stageBudgetWarning is the source warning recorded when a stage is cut short by the scan budget.
func stageBudgetWarning(stage string) string {
	return stage + " did not finish within the scan time budget (SYNAPSE_SCAN_TIMEOUT); its findings are ABSENT, so a zero count there is a gap in the scan rather than a clean result"
}

func removeEcosystem(unresolvedEco []string, name string) []string {
	out := make([]string, 0, len(unresolvedEco))
	for _, e := range unresolvedEco {
		if !strings.EqualFold(e, name) {
			out = append(out, e)
		}
	}
	return out
}

// resolvedAtScanNotice says that the versions of the named ecosystems came from resolving manifest
// ranges during the scan rather than from a committed lockfile.
func resolvedAtScanNotice(ecosystems []string) string {
	return fmt.Sprintf("Versions for %s were resolved at scan time from the manifest's version ranges, not read "+
		"from a committed lockfile. They describe what those ranges resolve to today, which may differ from what was "+
		"built and shipped. Commit a lockfile for a reproducible result.", strings.Join(ecosystems, ", "))
}

// unresolvedRemediation gives ECOSYSTEM-ACCURATE guidance for turning an incomplete scan into a
// complete one. Maven has no lockfile, so the generic "write a lockfile" advice (correct for Gradle)
// misleads a Maven user – the fix there is to scan a built artifact or resolve the tree first. This is
// why a Maven-from-source scan under-reports vs a tool that resolves the full dependency tree.
func unresolvedRemediation(unresolvedEco []string) string {
	has := func(name string) bool {
		for _, e := range unresolvedEco {
			if strings.EqualFold(e, name) {
				return true
			}
		}
		return false
	}
	var tips []string
	if has("go") {
		tips = append(tips, "Go – enable the Go module graph resolver with a local toolchain and a populated module cache")
	}
	if has("maven") {
		tips = append(tips, "Maven has no lockfile – scan a BUILT artifact (`mvn package`, then scan the produced JAR or `target/`), "+
			"or resolve the tree first (`mvn dependency:copy-dependencies -DoutputDirectory=target/deps`) and scan that directory")
	}
	if has("gradle") {
		tips = append(tips, "Gradle – generate a lockfile (`gradle dependencies --write-locks`) then re-scan")
	}
	if has("bun") {
		// The acquirer reports bun only for a bun.lockb that no bun.lock covers, beside it or at the root of
		// a workspace listing its directory. Bun has written the text lockfile by default since 1.2; this
		// flag writes it from an older project's binary one.
		tips = append(tips, "Bun – bun.lockb is Bun's binary lockfile, which Synapse cannot read; write the text lockfile "+
			"with `bun install --save-text-lockfile`, commit bun.lock, or delete a leftover bun.lockb in a workspace member, then re-scan")
	}
	if len(tips) == 0 {
		tips = append(tips, "provide a resolved lockfile or a built artifact, then re-scan")
	}
	return "For a COMPLETE scan: " + strings.Join(tips, "; ") + "."
}

// attributeImageLayers attributes each vulnerability to the container-image layer that
// introduced its component, and classifies the image's base layers (Epic D). No-op for
// non-image scans (img == nil). It joins vulns → SBOM components → layers entirely on data
// already gathered (Syft's per-component layerID + the OCI image config), deterministically.
// stampOwnedLayerIDs attributes each OWNED-cataloger component to the image layer that wrote its evidence
// file, so attributeImageLayers can then join the vulnerability to that layer. The owned catalogers (ospkg,
// bincat, ownsbom) record each component's on-disk Location under the materialized rootfs; the extractor
// recorded a rootfs-relative path -> layer diff_id map. A component whose Location maps to a layer gets that
// layer's diff_id as its LayerID. A component that already carries a LayerID (syft, which attributes
// internally), one with no Location, one whose Location is not under the rootfs, or one whose file is unmapped
// is left unchanged, so this only fills the gap the owned path leaves and never overrides a stronger source.
func stampOwnedLayerIDs(ws *ports.Workspace, doc *sbom.SBOM) {
	if ws == nil || doc == nil || ws.RootFS == "" {
		return
	}
	if ws.Image != nil && doc.TargetRef == ws.Dir {
		doc.TargetRef = ws.Image.Reference
	}
	prefix := ws.RootFS + string(os.PathSeparator)
	for i := range doc.Components {
		c := &doc.Components[i]
		if len(c.GoBinaryOccurrences) > 0 {
			stampGoBinaryLocations(c, prefix, ws.RootFSLayers)
			continue
		}
		if c.LayerID != "" || c.Location == "" || !strings.HasPrefix(c.Location, prefix) {
			continue
		}
		if id, ok := ws.RootFSLayers[filepath.ToSlash(strings.TrimPrefix(c.Location, prefix))]; ok {
			c.LayerID = id
		}
	}
}

// Only observed files join to layers. The extractor can retain keys for deleted files.
func stampGoBinaryLocations(c *sbom.Component, prefix string, layers map[string]string) {
	imagePath := func(location string) string {
		if rel, ok := strings.CutPrefix(location, prefix); ok {
			return "/" + filepath.ToSlash(rel)
		}
		return location
	}
	if rel, ok := strings.CutPrefix(c.Location, prefix); ok && c.LayerID == "" {
		c.LayerID = layers[filepath.ToSlash(rel)]
	}
	c.Location = imagePath(c.Location)
	paths := make([]string, 0, len(c.Locations)+1+len(c.GoBinaryOccurrences))
	if c.Location != "" {
		paths = append(paths, c.Location)
	}
	for _, loc := range c.Locations {
		if loc != "" {
			paths = append(paths, imagePath(loc))
		}
	}
	for i := range c.GoBinaryOccurrences {
		file := &c.GoBinaryOccurrences[i]
		if rel, ok := strings.CutPrefix(file.Location, prefix); ok {
			rel = filepath.ToSlash(rel)
			file.Location = "/" + rel
			file.LayerID = layers[rel]
		}
		paths = append(paths, file.Location)
	}
	slices.Sort(paths)
	c.Locations = slices.Compact(paths)
	slices.SortStableFunc(c.GoBinaryOccurrences, func(a, b sbom.GoBinaryOccurrence) int {
		return strings.Compare(a.Location, b.Location)
	})
	c.GoBinaryOccurrences = slices.CompactFunc(c.GoBinaryOccurrences, func(a, b sbom.GoBinaryOccurrence) bool {
		return a.Location == b.Location
	})
}

func attributeImageLayers(img *sbom.ImageInfo, doc *sbom.SBOM, vulns []vulnerability.Vulnerability) {
	if img == nil || doc == nil {
		return
	}
	// component (name@version) -> its layer diff_id; and the set of layers that introduced an
	// APPLICATION (non-OS) package, which marks the base/application boundary.
	compLayer := make(map[string]string, len(doc.Components))
	appLayers := map[string]bool{}
	for _, c := range doc.Components {
		if c.LayerID == "" {
			continue
		}
		compLayer[c.Name+"@"+c.Version] = c.LayerID
		if !isOSPackage(c.PURL) {
			appLayers[c.LayerID] = true
		}
	}
	img.MarkBaseLayers(appLayers)

	// Index the layers by diff_id for a single-pass join; take each vuln's index / base
	// classification / build command from the matched layer itself (the single source of
	// truth set by MarkBaseLayers) rather than re-deriving from the count.
	byDiff := make(map[string]*sbom.ImageLayer, len(img.Layers))
	for i := range img.Layers {
		byDiff[img.Layers[i].DiffID] = &img.Layers[i]
	}
	for i := range vulns {
		v := &vulns[i]
		layerID := compLayer[v.Component+"@"+v.Version]
		if layerID == "" {
			continue // unattributed: LayerID stays empty (the canonical "no layer" signal)
		}
		l, ok := byDiff[layerID]
		if !ok {
			continue // component carried a layerID the image config doesn't list – treat as unattributed
		}
		idx := l.Index
		v.LayerID = layerID
		v.LayerIndex = &idx // pointer ⇒ a genuine layer-0 attribution is never confused with "unset"
		v.InBaseImage = l.InBase
		v.LayerCreatedBy = l.CreatedBy
	}
}

// isPinnedVersion reports whether v looks like a single resolved version (starts
// with a digit, or v<digit>) rather than a range/wildcard (^, ~, >=, *, "latest").
func isPinnedVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	switch c := v[0]; {
	case c >= '0' && c <= '9':
		return true
	case (c == 'v' || c == 'V') && len(v) > 1 && v[1] >= '0' && v[1] <= '9':
		return true
	}
	return false
}

// credInErr matches credentials embedded in a URL (scheme://userinfo@host) that a
// future tool adapter might echo into an error, so they never reach the client via
// job.Error – a second layer beyond the acquirer's own redaction.
var credInErr = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`)

type scanEvidencePayload struct {
	LicenseFactsSHA256      string                   `json:"license_facts_sha256,omitempty"`
	SBOMSHA256              string                   `json:"sbom_sha256"`
	Findings                []string                 `json:"findings"`
	Suppressed              []string                 `json:"suppressed,omitempty"`
	AITriagePolicy          string                   `json:"ai_triage_policy,omitempty"`
	AITriage                []ports.AICritique       `json:"ai_triage,omitempty"`
	AITriageFindings        []scanEvidenceAIFinding  `json:"ai_triage_findings,omitempty"`
	AITriageBudget          *AITriageBudget          `json:"ai_triage_budget,omitempty"`
	AITriageTelemetry       *ports.FPTriageTelemetry `json:"ai_triage_telemetry,omitempty"`
	AITriageAlerts          []AITriageAlert          `json:"ai_triage_alerts,omitempty"`
	Manifest                ports.ScanManifest       `json:"manifest"`
	ExecutionMode           string                   `json:"execution_mode,omitempty"`
	IncludesPreviousResults bool                     `json:"includes_previous_results,omitempty"`
	EngineOutcomes          []scanrun.EngineOutcome  `json:"engine_outcomes,omitempty"`
	Image                   *scanEvidenceImage       `json:"image,omitempty"`
	SealedAt                string                   `json:"sealed_at"`
	Actor                   string                   `json:"actor"`
}

// scanEvidenceImage seals which image platform a scan actually ran against, so swapping a
// multi-arch manifest's platform after the fact is detectable in the evidence chain.
type scanEvidenceImage struct {
	Reference   string `json:"reference,omitempty"`
	Platform    string `json:"platform,omitempty"`
	Digest      string `json:"digest,omitempty"`
	IndexDigest string `json:"index_digest,omitempty"`
}

// scanEvidenceAIFinding seals every input the gate policy reads. Sealing a dedup key alone would not
// detect a later severity/CWE/kind/scope/class mutation that changes the human-review floor.
type scanEvidenceAIFinding struct {
	DedupKey string          `json:"dedup_key"`
	Severity shared.Severity `json:"severity"`
	CWE      string          `json:"cwe,omitempty"`
	Kind     finding.Kind    `json:"kind"`
	Scope    string          `json:"scope,omitempty"`
	Class    string          `json:"class,omitempty"`
}

// scanEvidenceContent builds the canonical scan evidence payload. AI decisions are sorted and sealed
// alongside findings, so changing a verdict, verifier identity, policy reason, or gate authorization is
// detectable even when the finding set itself is unchanged.
func scanEvidenceContent(actor string, now time.Time, result *ScanResult) ([]byte, error) {
	var outcomes []scanrun.EngineOutcome
	if len(result.EngineOutcomes) > 0 {
		var err error
		outcomes, err = scanrun.CanonicalEngineOutcomes(result.EngineOutcomes)
		if err != nil {
			return nil, fmt.Errorf("canonicalize scan evidence engine outcomes: %w", err)
		}
	}
	keys := make([]string, 0, len(result.Findings))
	for _, f := range result.Findings {
		keys = append(keys, f.DedupKey)
	}
	sort.Strings(keys)
	// Seal the accepted-risk exemptions too (rule=finding-key pairs), so a .synapseignore decision – which
	// findings were exempted from the --fail-on gate, by which rule – is itself tamper-evident, not just a
	// mutable convenience in the results cache. omitempty keeps a suppression-free scan's seal unchanged.
	var suppressed []string
	for _, sf := range result.SuppressedFindings {
		suppressed = append(suppressed, sf.RuleID+"="+sf.DedupKey)
	}
	sort.Strings(suppressed)
	aiTriage := append([]ports.AICritique(nil), result.AITriage...)
	sort.SliceStable(aiTriage, func(i, j int) bool {
		if aiTriage[i].DedupKey != aiTriage[j].DedupKey {
			return aiTriage[i].DedupKey < aiTriage[j].DedupKey
		}
		if aiTriage[i].FindingID != aiTriage[j].FindingID {
			return aiTriage[i].FindingID < aiTriage[j].FindingID
		}
		if aiTriage[i].ProposerProvider != aiTriage[j].ProposerProvider {
			return aiTriage[i].ProposerProvider < aiTriage[j].ProposerProvider
		}
		if aiTriage[i].ProposerModel != aiTriage[j].ProposerModel {
			return aiTriage[i].ProposerModel < aiTriage[j].ProposerModel
		}
		if aiTriage[i].VerifierProvider != aiTriage[j].VerifierProvider {
			return aiTriage[i].VerifierProvider < aiTriage[j].VerifierProvider
		}
		return aiTriage[i].VerifierModel < aiTriage[j].VerifierModel
	})
	triagedKeys := make(map[string]struct{}, len(aiTriage))
	for _, critique := range aiTriage {
		if key := strings.TrimSpace(critique.DedupKey); key != "" {
			triagedKeys[key] = struct{}{}
		}
	}
	var aiFindings []scanEvidenceAIFinding
	for _, item := range result.Findings {
		key := strings.TrimSpace(item.DedupKey)
		if _, triaged := triagedKeys[key]; !triaged {
			continue
		}
		aiFindings = append(aiFindings, scanEvidenceAIFinding{
			DedupKey: key,
			Severity: item.Severity,
			CWE:      item.CWE,
			Kind:     item.Kind,
			Scope:    item.Scope,
			Class:    item.Class,
		})
	}
	sort.SliceStable(aiFindings, func(i, j int) bool {
		if aiFindings[i].DedupKey != aiFindings[j].DedupKey {
			return aiFindings[i].DedupKey < aiFindings[j].DedupKey
		}
		if aiFindings[i].Severity != aiFindings[j].Severity {
			return aiFindings[i].Severity < aiFindings[j].Severity
		}
		if aiFindings[i].CWE != aiFindings[j].CWE {
			return aiFindings[i].CWE < aiFindings[j].CWE
		}
		if aiFindings[i].Kind != aiFindings[j].Kind {
			return aiFindings[i].Kind < aiFindings[j].Kind
		}
		if aiFindings[i].Scope != aiFindings[j].Scope {
			return aiFindings[i].Scope < aiFindings[j].Scope
		}
		return aiFindings[i].Class < aiFindings[j].Class
	})
	policyVersion := ""
	if len(aiTriage) > 0 {
		policyVersion = aiTriagePolicyVersion
	}
	// Image metadata joins the sealed set only when a scan actually ran against an image, so
	// non-image scans keep sealing byte-identical evidence and empty fields stay out (omitempty).
	var image *scanEvidenceImage
	if result.Image != nil {
		reference := strings.TrimSpace(result.Image.Reference)
		platform := strings.TrimSpace(result.Image.PlatformString())
		digest := strings.TrimSpace(result.Image.Digest)
		indexDigest := strings.TrimSpace(result.Image.IndexDigest)
		if reference != "" || platform != "" || digest != "" || indexDigest != "" {
			image = &scanEvidenceImage{
				Reference:   reference,
				Platform:    platform,
				Digest:      digest,
				IndexDigest: indexDigest,
			}
		}
	}
	return json.Marshal(scanEvidencePayload{
		LicenseFactsSHA256:      result.licenseFactsSHA256,
		SBOMSHA256:              result.Manifest.SBOMSHA256,
		Findings:                keys,
		Suppressed:              suppressed,
		AITriagePolicy:          policyVersion,
		AITriage:                aiTriage,
		AITriageFindings:        aiFindings,
		AITriageBudget:          result.AITriageBudget,
		AITriageTelemetry:       result.AITriageTelemetry,
		AITriageAlerts:          result.AITriageAlerts,
		Manifest:                result.Manifest,
		ExecutionMode:           result.ExecutionMode,
		IncludesPreviousResults: result.IncludesPreviousResults,
		EngineOutcomes:          outcomes,
		Image:                   image,
		SealedAt:                now.UTC().Format(time.RFC3339),
		Actor:                   actor,
	})
}

// sealEvidence appends one tamper-evident link summarizing this scan to the engagement's hash chain.
// Content covers every gate-affecting AI field as well as the deterministic finding/suppression set.
// A configured ledger failure prevents result persistence, preserving the fail-closed contract.
func (s *Service) sealEvidence(ctx context.Context, actor string, engagementID shared.ID, now time.Time, result *ScanResult, evidenceID shared.ID) (shared.ID, error) {
	if s.evidence == nil {
		return "", nil
	}
	content, err := scanEvidenceContent(actor, now, result)
	if err != nil {
		return "", fmt.Errorf("marshal scan evidence: %w", err)
	}
	// Queued scans reserve a stable evidence ID from the durable job ID. A redelivery can
	// therefore prove a prior commit and reuse the link rather than appending a duplicate after a
	// commit-ambiguous cancellation. This is deliberately first-commit-authoritative (see
	// SealWithID): a retry whose AI-triage telemetry differs reuses the first sealed link instead
	// of conflicting, so the finding-linked evidence stays byte-stable to the first commit.
	var link evidence.Evidence
	if evidenceID.IsZero() {
		link, err = s.evidence.Seal(ctx, engagementID, "scan", content, actor)
	} else {
		link, err = s.evidence.SealWithID(ctx, evidenceID, engagementID, "scan", content, actor)
	}
	if err != nil {
		var lookup evidenceuc.ReservedLookupError
		if _, claimed := ports.QueueClaimFrom(ctx); claimed && result.licenseFactsSHA256 != "" &&
			errors.As(err, &lookup) && !errors.Is(err, evidence.ErrChainBroken) {
			err = importedLicenseReadError(err)
		}
		return "", fmt.Errorf("seal scan evidence: %w", err)
	}
	// A delivery may have committed this link before it could seal the native run.
	if result.licenseFactsSHA256 != "" {
		if want := evidence.ComputeHash(link); want == "" || want != link.Hash {
			return "", fmt.Errorf("%w: run %s: stored scan evidence hash does not verify: %w", shared.ErrConflict, evidenceID, errSealedRunResumeRefused)
		}
		var original struct {
			LicenseFactsSHA256 string `json:"license_facts_sha256"`
		}
		if err := json.Unmarshal(link.Content, &original); err != nil || original.LicenseFactsSHA256 != result.licenseFactsSHA256 {
			return "", fmt.Errorf("%w: run %s: cannot verify the original license facts: %w", shared.ErrConflict, evidenceID, errSealedRunResumeRefused)
		}
	}
	return link.ID, nil
}

// ReportInsight assembles the scan-level context the executive report needs:
// license coverage, completeness, reproducibility, and evidence integrity. Returns
// a zero-value (HasScan=false) insight when no scan has run.
func (s *Service) ReportInsight(ctx context.Context, engagementID shared.ID) (ports.ReportInsight, error) {
	var ins ports.ReportInsight
	// A scan is optional (recon-only / manual engagements have none); ErrNotFound just
	// means "no scan", any other error is fatal.
	data, err := s.LatestResult(ctx, engagementID)
	if err != nil && !errors.Is(err, shared.ErrNotFound) {
		return ports.ReportInsight{}, err
	}
	if err == nil {
		var res ScanResult
		if err := json.Unmarshal(data, &res); err != nil {
			return ports.ReportInsight{}, fmt.Errorf("decode scan result: %w", err)
		}
		// The persisted aggregate is redundant. Derive from canonical facts so a
		// stale or forged aggregate cannot influence report policy.
		coverage := scanrun.ComputeEngineCoverage(res.EngineOutcomes)
		ins = ports.ReportInsight{
			ScanTarget:              res.Target,
			HasScan:                 true,
			ScanTime:                res.scanTime(),
			LicenseDetected:         res.LicenseCoverage.Detected,
			LicenseUnknown:          res.LicenseCoverage.Unknown,
			LicensePct:              res.LicenseCoverage.Pct,
			Confident:               res.Completeness.Confident,
			CompletenessNote:        reportCompletenessNote(res.Completeness.Warning),
			CoverageWarnings:        reportCoverageWarnings(res.SourceWarnings, res.storedUnreadableCoverage()),
			EngineOutcomes:          scanrun.CloneEngineOutcomes(res.EngineOutcomes),
			EngineCoverage:          coverage,
			ExecutionMode:           res.ExecutionMode,
			IncludesPreviousResults: res.IncludesPreviousResults,

			ThirdPartyFindings:   res.FindingQuality.ThirdParty,
			FirstPartyHistorical: res.FindingQuality.FirstPartyHistorical,
			VersionCoveragePct:   res.FindingQuality.VersionCoveragePct,
			PathCoveragePct:      res.FindingQuality.PathCoveragePct,
			RawFindings:          res.FindingQuality.RawFindings,
			Actionable:           res.FindingQuality.Actionable,
			Background:           res.FindingQuality.Background,
			Production:           res.FindingQuality.Production,
			Development:          res.FindingQuality.Development,
			ExampleTest:          res.FindingQuality.ExampleTest,
			PriorityCounts:       res.FindingQuality.ByPriority,
		}
		projectReportInputs(&ins, &res)
	}
	// Always verify the evidence chain – recon-only and manual engagements seal
	// evidence too. A verification ERROR fails closed (not silently read as "no
	// evidence"), so the report gate can block a custody chain it could not prove.
	if s.evidence == nil {
		ins.EvidenceIntact = true
		return ins, nil
	}
	ev, exhibits, err := s.evidence.VerifyForReport(ctx, engagementID)
	if err != nil {
		return ports.ReportInsight{}, fmt.Errorf("verify evidence for report: %w", err)
	}
	ins.VerifiedExhibits = exhibits
	ins.EvidenceIntact = ev.Intact
	// DAST phase rows come from the same verified chain, so they cannot drift from it.
	ins.DASTPhases, ins.DASTPhasesOmitted = dastworkflow.ReportPhases(ev.Items)
	ins.EvidenceHead = ev.Head
	ins.EvidenceCount = ev.Verified
	if ev.Attestation != nil {
		ins.EvidenceAttested = true
		ins.EvidenceKeyID = ev.Attestation.KeyID
	}
	return ins, nil
}

var reportGrypeSchema = regexp.MustCompile(`^schema-v?[0-9]+(\.[0-9]+)*$`)

func reportGrypeVersion(version string) bool {
	schema, built, ok := strings.Cut(version, "@")
	if !ok || len(version) > 80 || !reportGrypeSchema.MatchString(schema) {
		return false
	}
	_, valid := parseFlexibleDate(built)
	return valid
}

// The manifest lists potential inputs even on runs that never used them.
// Only a successful source step can establish current execution. Grype can
// silently skip a run, so it also needs a recorded version or a positive result.
func projectReportInputs(ins *ports.ReportInsight, res *ScanResult) {
	outcomes, err := scanrun.CanonicalEngineOutcomes(res.EngineOutcomes)
	if err != nil || !slices.ContainsFunc(outcomes, func(o scanrun.EngineOutcome) bool {
		return o.Engine == "sca" && o.Execution != scanrun.EngineNotRun
	}) {
		return
	}
	for _, name := range res.Manifest.PinnedInputs {
		if slices.Contains(ins.PinnedInputs, name) {
			continue
		}
		switch name {
		case sbomGeneratorKey, "kev-catalog", "epss", "correlation", "sbom":
			ins.PinnedInputs = append(ins.PinnedInputs, name)
		}
	}
	for _, event := range res.DebugEvents {
		if event.Stage != stageVulns || event.Tool != event.Step || event.Status != ports.ScanDebugSucceeded || event.Counts["components"] <= 0 || slices.Contains(ins.DetectionSources, event.Tool) {
			continue
		}
		switch event.Tool {
		case "advisory-store":
			if res.Manifest.ToolVersions["advisory-store-db"] == "" && res.ToolVersions["advisory-store-db"] == "" && event.Counts["raw_findings"] <= 0 {
				continue
			}
		case "grype":
			pinned := reportGrypeVersion(res.Manifest.GrypeDBVersion)
			if !pinned && res.ToolVersions["grype"] == "" && res.Manifest.ToolVersions["grype"] == "" && event.Counts["raw_findings"] <= 0 {
				continue
			}
			if pinned {
				ins.GrypeDBVersion = res.Manifest.GrypeDBVersion
				ins.PinnedInputs = append(ins.PinnedInputs, "grype-db")
			} else {
				ins.UnpinnedInputs = append(ins.UnpinnedInputs, "grype-db")
			}
		case "osv":
			// A successful step with only distribution packages or no PURLs issued no query.
			if event.Counts["raw_findings"] <= 0 && (res.SBOM == nil || !slices.ContainsFunc(res.SBOM.Components, func(c sbom.Component) bool {
				return c.PURL != "" && !isOSPackagePURL(c.PURL)
			})) {
				continue
			}
			ins.UnpinnedInputs = append(ins.UnpinnedInputs, "osv.dev")
			if value, ok := strings.CutPrefix(res.VulnDBSnapshot, "osv.dev@"); ok {
				if _, err := time.Parse(time.RFC3339, value); err == nil {
					ins.VulnDBSnapshot = res.VulnDBSnapshot
				}
			}
		default:
			continue
		}
		ins.DetectionSources = append(ins.DetectionSources, event.Tool)
	}
	if total := len(ins.PinnedInputs) + len(ins.UnpinnedInputs); total > 0 {
		ins.ReproScore = len(ins.PinnedInputs) * 100 / total
	}
}

// reportCoverageWarnings selects the existing persisted coverage messages for report
// consumers. Other source diagnostics can contain internal tool or filesystem errors.
func reportCoverageWarnings(warnings []string, gaps []UnreadableCoverage) []string {
	var out []string
	for _, warning := range warnings {
		if strings.HasPrefix(warning, "the installed-package catalog did not cover ") ||
			strings.HasPrefix(warning, "Gemfile.lock: ") ||
			strings.HasPrefix(warning, "infrastructure-as-code scan hit its file cap,") ||
			warning == stageBudgetWarning("infrastructure-as-code scan") ||
			warning == stageBudgetWarning("secret scan") ||
			warning == "secret scan incomplete or truncated; secret findings are a lower bound" ||
			warning == "git-history secret scan incomplete or truncated; secret findings are a lower bound" ||
			warning == "image-filesystem secret scan incomplete or truncated; secret findings are a lower bound" {
			out = append(out, warning)
			continue
		}
		count, message, _ := strings.Cut(warning, " ")
		if n, err := strconv.Atoi(count); err != nil || n <= 0 {
			continue
		}
		message = strings.TrimPrefix(message, "image-filesystem ")
		if strings.HasPrefix(message, "infrastructure-as-code input(s) were NOT evaluated ") ||
			strings.HasPrefix(message, "infrastructure-as-code attribute(s) did not resolve ") ||
			strings.HasPrefix(message, "Helm chart(s) could not be rendered,") {
			out = append(out, warning)
		}
	}
	for _, gap := range gaps {
		if warning := newUnreadableCoverage(gap.Pass, gap.UnreadablePaths).warning(); warning != "" {
			out = append(out, warning)
		}
	}
	return out
}

// EvidenceReport is the engagement's evidence ledger plus its verification status.
type EvidenceReport struct {
	Items       []evidence.Evidence   `json:"items"`
	Intact      bool                  `json:"intact"`
	Head        string                `json:"head"`
	Error       string                `json:"error,omitempty"`
	Verified    int                   `json:"verified"` // number of links verified
	Attestation *evidence.Attestation `json:"attestation,omitempty"`
	Anchored    bool                  `json:"anchored"` // external RFC-3161 timestamp present
	Timestamp   *ports.TimestampToken `json:"timestamp,omitempty"`
}

// VerifyEvidence loads the engagement's evidence chain and verifies its integrity
// (tamper detection). Used by the API + before the report is generated.
func (s *Service) VerifyEvidence(ctx context.Context, engagementID shared.ID) (EvidenceReport, error) {
	if s.evidence == nil {
		return EvidenceReport{Intact: true}, nil
	}
	// Delegate to the evidence vault so a tamper is detected + ALERTED from one
	// place, whether reached via the API or before a report.
	rep, err := s.evidence.Verify(ctx, engagementID)
	if err != nil {
		return EvidenceReport{}, err
	}
	return EvidenceReport{Items: rep.Items, Intact: rep.Intact, Head: rep.Head, Error: rep.Error, Verified: rep.Verified, Attestation: rep.Attestation, Anchored: rep.Anchored, Timestamp: rep.Timestamp}, nil
}

// ScanRuns returns the engagement's scan-run history (newest first) for the
// reproducibility / drift UI.
func (s *Service) ScanRuns(ctx context.Context, engagementID shared.ID) ([]ports.ScanRun, error) {
	if s.runs == nil {
		return nil, nil
	}
	return s.runs.List(ctx, engagementID)
}

// ScanDrift is the difference between two scan runs: which findings appeared or
// disappeared, and the manifest deltas that explain why.
type ScanDrift struct {
	RunA        ports.ScanRun `json:"run_a"`
	RunB        ports.ScanRun `json:"run_b"`
	Added       []string      `json:"added"`       // finding keys in B not in A
	Removed     []string      `json:"removed"`     // finding keys in A not in B
	Unchanged   int           `json:"unchanged"`   // count present in both
	Explanation []string      `json:"explanation"` // manifest deltas that explain the drift
}

// CompareRuns computes the drift between two runs and explains it from the
// manifest deltas (chain-of-custody: "why does this differ from last month?").
func (s *Service) CompareRuns(ctx context.Context, engagementID shared.ID, runA, runB string) (ScanDrift, error) {
	if s.runs == nil {
		return ScanDrift{}, fmt.Errorf("scan runs: %w", shared.ErrNotFound)
	}
	a, err := s.runs.Get(ctx, runA)
	if err != nil {
		return ScanDrift{}, err
	}
	b, err := s.runs.Get(ctx, runB)
	if err != nil {
		return ScanDrift{}, err
	}
	if a.EngagementID != engagementID.String() || b.EngagementID != engagementID.String() {
		return ScanDrift{}, fmt.Errorf("scan runs: %w", shared.ErrNotFound)
	}
	return diffRuns(a, b), nil
}

func diffRuns(a, b ports.ScanRun) ScanDrift {
	inA := map[string]bool{}
	for _, k := range a.FindingKeys {
		inA[k] = true
	}
	inB := map[string]bool{}
	for _, k := range b.FindingKeys {
		inB[k] = true
	}
	d := ScanDrift{RunA: a, RunB: b}
	for _, k := range b.FindingKeys {
		if !inA[k] {
			d.Added = append(d.Added, k)
		} else {
			d.Unchanged++
		}
	}
	for _, k := range a.FindingKeys {
		if !inB[k] {
			d.Removed = append(d.Removed, k)
		}
	}
	sort.Strings(d.Added)
	sort.Strings(d.Removed)
	d.Explanation = explainDrift(a.Manifest, b.Manifest)
	return d
}

// explainDrift lists the manifest inputs that changed between two runs – the
// reasons a result can legitimately differ.
func explainDrift(a, b ports.ScanManifest) []string {
	var out []string
	cmp := func(label, av, bv string) {
		if av != bv {
			out = append(out, fmt.Sprintf("%s changed: %q -> %q", label, av, bv))
		}
	}
	cmp("grype-db", a.GrypeDBVersion, b.GrypeDBVersion)
	cmp("sbom generator", sbomGeneratorVersion(a.ToolVersions), sbomGeneratorVersion(b.ToolVersions))
	cmp("grype", a.ToolVersions["grype"], b.ToolVersions["grype"])
	cmp("kev-catalog", a.ToolVersions["kev-catalog"], b.ToolVersions["kev-catalog"])
	cmp("epss-date", a.ToolVersions["epss-date"], b.ToolVersions["epss-date"])
	if a.CorrelationVersion != b.CorrelationVersion {
		out = append(out, fmt.Sprintf("correlation logic changed: v%d -> v%d", a.CorrelationVersion, b.CorrelationVersion))
	}
	if a.SBOMSHA256 != b.SBOMSHA256 {
		out = append(out, "SBOM changed (the target's dependencies differ between runs)")
	}
	if a.VulnDBSnapshot != b.VulnDBSnapshot {
		out = append(out, "OSV.dev is a live source queried per scan – advisories may have changed between runs (unpinned)")
	}
	if len(out) == 0 {
		out = append(out, "no manifest inputs changed – results should be identical")
	}
	return out
}

func nonEmptyScope(s string) string {
	if s == "" {
		return sbom.ScopeUnknown
	}
	return s
}

// newRunID returns an id for a persisted scan run (uses the injected generator
// when available, else a content-free fallback so the CLI path still works).
func (s *Service) newRunID() string {
	if s.ids != nil {
		return s.ids.NewID().String()
	}
	return "run"
}

// buildManifest assembles the reproducibility manifest + score. The
// repro score is the fraction of detection inputs that are version-pinned; the
// live OSV.dev query is honestly counted as unpinned.
// vulnDBSnapshot builds the "<source>@<time>" evidence marker for the online vulnerability feed. It
// returns "" when no online source was queried (e.g. an --offline / air-gapped scan), so the evidence
// never asserts a feed — like osv.dev — that was never contacted. Grype's offline DB version is recorded
// separately in GrypeDBVersion, so offline scans still carry honest DB provenance.
func vulnDBSnapshot(source string, t time.Time) string {
	if source == "" {
		return ""
	}
	return source + "@" + t.UTC().Format(time.RFC3339)
}

func buildManifest(toolVersions map[string]string, vulnDBSnapshot, grypeDB string, doc *sbom.SBOM) ports.ScanManifest {
	m := ports.ScanManifest{
		ToolVersions:       toolVersions,
		VulnDBSnapshot:     vulnDBSnapshot,
		GrypeDBVersion:     grypeDB,
		CorrelationVersion: vulnerability.CorrelationVersion,
	}
	// Hash the NORMALIZED component set (sorted name@version@purl), not doc.Raw:
	// Syft's CycloneDX embeds a random serialNumber + timestamp, so the raw bytes
	// differ between identical scans and would flag spurious drift.
	if doc != nil && len(doc.Components) > 0 {
		ids := make([]string, 0, len(doc.Components))
		for _, c := range doc.Components {
			ids = append(ids, c.Name+"@"+c.Version+"@"+c.PURL)
		}
		sort.Strings(ids)
		sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
		m.SBOMSHA256 = fmt.Sprintf("%x", sum)
	}
	// Inputs that determine the result, and whether each is version-pinned.
	pin := func(label string, pinned bool) {
		if pinned {
			m.PinnedInputs = append(m.PinnedInputs, label)
		} else {
			m.UnpinnedInputs = append(m.UnpinnedInputs, label)
		}
	}
	pin(sbomGeneratorKey, sbomGeneratorVersion(toolVersions) != "")
	pin("grype-db", grypeDB != "")
	pin("kev-catalog", toolVersions["kev-catalog"] != "")
	pin("epss", toolVersions["epss-date"] != "")
	pin("correlation", true)
	pin("sbom", m.SBOMSHA256 != "")
	pin("osv.dev", false) // live source: queried at scan time, not version-pinned
	total := len(m.PinnedInputs) + len(m.UnpinnedInputs)
	if total > 0 {
		m.ReproScore = len(m.PinnedInputs) * 100 / total
	}
	return m
}

// truncateErr renders a scan error for the job status: credential-redacted at the
// client-facing sink, then bounded (rune-safe).
func truncateErr(err error) string {
	s := credInErr.ReplaceAllString(err.Error(), "$1***@")
	r := []rune(s)
	if len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return string(r)
}
