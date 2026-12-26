// Command synapse-api is the HTTP API server entrypoint.
//
// normalize-path → minimal auth (single-user token, fail-closed) →
// first-run AUP gate, in front of the clean-architecture layers. SCA scans are
// gated by engagement scope + authorization window, acquired into an
// isolated workspace, and audited. Real adapters: go-enry (languages),
// Syft (SBOM), OSV.dev (vulns), license policy. Persistence is PostgreSQL when
// SYNAPSE_DB_DSN is set, else in-memory (dev).
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcestore"

	// The tenant settings API validates IANA time zones (#1359). Embedding the database keeps that
	// independent of whether the runtime image ships /usr/share/zoneinfo.
	_ "time/tzdata"

	"github.com/jackc/pgx/v5/pgxpool"

	eventschemas "github.com/KKloudTarus/synapse-ce/docs/guide/schemas/events"
	"github.com/KKloudTarus/synapse-ce/internal/adapter/httpapi"
	"github.com/KKloudTarus/synapse-ce/internal/adapter/notificationbuiltin"
	"github.com/KKloudTarus/synapse-ce/internal/adapter/observability"
	"github.com/KKloudTarus/synapse-ce/internal/composition/detectioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/identitycompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/packagenames"
	"github.com/KKloudTarus/synapse-ce/internal/composition/projectcompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/promotioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/responsecompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/scacompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/ticketruntime"
	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	ap "github.com/KKloudTarus/synapse-ce/internal/domain/attackpath"
	"github.com/KKloudTarus/synapse-ce/internal/domain/cloudposture"
	"github.com/KKloudTarus/synapse-ce/internal/domain/consolelink"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	integrationdom "github.com/KKloudTarus/synapse-ce/internal/domain/integration"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/offensivepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/siem"
	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/taint"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilityreconcile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastengine"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ebpf"
	egressinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/egress"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/egressbroker"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetca"
	azurepipelinesintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/azurepipelines"
	bitbucketintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/bitbucket"
	confluenceintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/confluence"
	documentproviders "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/documentproviders"
	githubintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/github"
	gitlabintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/gitlab"
	jenkinsintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/jenkins"
	jiraintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/jira"
	ticketproviders "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/ticketproviders"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/llm/openai"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/logstream"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/messageformat"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationsender"
	oidcadapter "github.com/KKloudTarus/synapse-ce/internal/infrastructure/oidc"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ownershipcapture"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/file"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/projectarchive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/reachcache"
	recontools "github.com/KKloudTarus/synapse-ce/internal/infrastructure/recon"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/responsekey"
	responseobserverinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/responseobserver"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/rulecatalog"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/safehttp"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/scmdecoration"
	elastic "github.com/KKloudTarus/synapse-ce/internal/infrastructure/siem/elastic"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/siem/ocsf"
	siemseal "github.com/KKloudTarus/synapse-ce/internal/infrastructure/siem/seal"
	sentinel "github.com/KKloudTarus/synapse-ce/internal/infrastructure/siem/sentinel"
	splunk "github.com/KKloudTarus/synapse-ce/internal/infrastructure/siem/splunk"
	syslogtls "github.com/KKloudTarus/synapse-ce/internal/infrastructure/siem/syslog"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/signing"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/slackapi"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceupload"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/teamsbot"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/timestamp"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/toolrunner"
	asttool "github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/dotnetreach"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/enry"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitdiff"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gobinreach"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/govulncheck"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensemeta"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/lockdeps"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/pkgmentions"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/pyimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/risk"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/syft"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/taintcallgraph"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/vulnerabilityprovider"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/vault"
	"github.com/KKloudTarus/synapse-ce/internal/platform/binregistry"
	"github.com/KKloudTarus/synapse-ce/internal/platform/buildinfo"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/executionmode"
	"github.com/KKloudTarus/synapse-ce/internal/platform/httpserver"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/platform/jobs"
	"github.com/KKloudTarus/synapse-ce/internal/platform/logging"
	"github.com/KKloudTarus/synapse-ce/internal/platform/worksign"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/agenttools"
	aitriagereviewuc "github.com/KKloudTarus/synapse-ce/internal/usecase/aitriagereviewuc"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	cycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcycle"
	lifecycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentlifecycle"
	relationshipuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentrelationship"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/assetuc"
	attackpathuc "github.com/KKloudTarus/synapse-ce/internal/usecase/attackpath"
	audituc "github.com/KKloudTarus/synapse-ce/internal/usecase/audit"
	aupuc "github.com/KKloudTarus/synapse-ce/internal/usecase/aup"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/businessassetuc"
	capabilitiesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/capabilities"
	chainrehearsaluc "github.com/KKloudTarus/synapse-ce/internal/usecase/chainrehearsal"
	credentialsuc "github.com/KKloudTarus/synapse-ce/internal/usecase/credentials"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/crosscheckjudge"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	dastrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrun"
	dastrunneruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	dastsessionuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastsession"
	dastverifieruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	docpublishuc "github.com/KKloudTarus/synapse-ce/internal/usecase/docpublish"
	egresspolicy "github.com/KKloudTarus/synapse-ce/internal/usecase/egress"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/egressgrant"
	emulationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/emulation"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	exploitationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/exploitation"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	lineageuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findinglineage"
	findingsuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findings"
	clusterinventoryuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/clusterinventory"
	correlationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	coverageuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/coverage"
	coveragewindow "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/coveragewindow"
	desired "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/desired"
	detectledger "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detectledger"
	endpointstate "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/endpointstate"
	fleetaudit "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/fleetaudit"
	hostinventoryuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/hostinventory"
	hostvulnuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/hostvuln"
	incidenttriage "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidenttriage"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	keyregistry "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/keyregistry"
	privacyexport "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/privacyexport"
	privacypolicy "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/privacypolicy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/processreport"
	responseobserveruc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/responseobserver"
	responseverificationingest "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/responseverificationingest"
	retrohunt "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/retrohunt"
	riskscoreuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/riskscoreuc"
	runtimeevidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/runtimeevidence"
	telemetryingest "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/telemetryingest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetrolloutuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	identitybff "github.com/KKloudTarus/synapse-ce/internal/usecase/identitybff"
	identityuc "github.com/KKloudTarus/synapse-ce/internal/usecase/identityuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/inbox"
	integrationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/integrations"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/jsreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/llmverifier"
	notificationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/notification"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/nugetreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/observationbindinguc"
	offensivepolicyuc "github.com/KKloudTarus/synapse-ce/internal/usecase/offensivepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/orchestrator"
	ownershipuc "github.com/KKloudTarus/synapse-ce/internal/usecase/ownership"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	projectuc "github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
	promotionuc "github.com/KKloudTarus/synapse-ce/internal/usecase/promotion"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/purplecoverage"
	purpleteamuc "github.com/KKloudTarus/synapse-ce/internal/usecase/purpleteam"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/pyreach"
	qualitygatesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualitygates"
	qualityprofilesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualityprofiles"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachproof"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
	responseuc "github.com/KKloudTarus/synapse-ce/internal/usecase/response"
	riskstoryuc "github.com/KKloudTarus/synapse-ce/internal/usecase/riskstoryuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/rules"
	runtimereachuc "github.com/KKloudTarus/synapse-ce/internal/usecase/runtimereach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/rustsymreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sarifingest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sbomcrosscheckjudge"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	scanrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/scmconnectoruc"
	scmwebhookuc "github.com/KKloudTarus/synapse-ce/internal/usecase/scmwebhook"
	siemuc "github.com/KKloudTarus/synapse-ce/internal/usecase/siem"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/slauc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/srcreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/taintscan"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/teamslink"
	tenancyuc "github.com/KKloudTarus/synapse-ce/internal/usecase/tenancy"
	threatmodeluc "github.com/KKloudTarus/synapse-ce/internal/usecase/threatmodeluc"
	ticketuc "github.com/KKloudTarus/synapse-ce/internal/usecase/ticketing"
	transferuc "github.com/KKloudTarus/synapse-ce/internal/usecase/transfer"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/usercontacts"
	usersuc "github.com/KKloudTarus/synapse-ce/internal/usecase/users"
	vexuc "github.com/KKloudTarus/synapse-ce/internal/usecase/vex"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityactionuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitycorrelation"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityevaluation"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityinteluc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitymonitor"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityprojection"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityreconciliation"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityrollout"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityruntime"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityscheduler"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitysourceuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
	writeupdraftuc "github.com/KKloudTarus/synapse-ce/internal/usecase/writeupdraftuc"
)

// evidenceCaptureLease is the claim TTL of a keyed evidence capture reservation. The holder
// renews it while the capture runs; after a crash a retry with the same key waits at most this
// long before it can claim the key.
const evidenceCaptureLease = 2 * time.Minute

// requireJudgmentsOrSkip decides whether a judgment-minting analyzer that now defaults ON (reachability,
// cross-check, SBOM cross-check) may wire. With the judgment service present it wires. With judgments off it
// AUTO-SKIPS (warn) – a default-on analyzer must not crash a judgments-off deployment – UNLESS the operator
// EXPLICITLY set the analyzer's flag =true, which is a real contradiction worth failing closed on.
// explicitTaintEnvKey names, for the combined semantic-taint gate, whichever taint flag the operator set in
// the environment (so requireJudgmentsOrSkip fails loud when either was requested without judgments). It
// falls back to the Python key, which is default-on and therefore quietly skipped when nothing is set.
func explicitTaintEnvKey() string {
	if _, ok := os.LookupEnv("SYNAPSE_PYTAINT_ENABLED"); ok {
		return "SYNAPSE_PYTAINT_ENABLED"
	}
	if _, ok := os.LookupEnv("SYNAPSE_JSTAINT_ENABLED"); ok {
		return "SYNAPSE_JSTAINT_ENABLED"
	}
	if _, ok := os.LookupEnv("SYNAPSE_JAVATAINT_ENABLED"); ok {
		return "SYNAPSE_JAVATAINT_ENABLED"
	}
	return "SYNAPSE_PYTAINT_ENABLED"
}

// explicitJudgmentScannerEnvKey extends the legacy semantic-taint gate with JVM Tier-2.
// Only an explicitly ENABLED JVM flag wins; an explicit false value must not turn another
// default-on scanner into a startup contradiction when judgments are disabled.
func explicitJudgmentScannerEnvKey(cfg config.Config) string {
	if cfg.JVMReachabilityEnabled {
		if _, ok := os.LookupEnv("SYNAPSE_JVM_REACHABILITY_ENABLED"); ok {
			return "SYNAPSE_JVM_REACHABILITY_ENABLED"
		}
	}
	return explicitTaintEnvKey()
}

func requireJudgmentsOrSkip(log *slog.Logger, hasJudgment bool, envKey, name string) bool {
	if hasJudgment {
		return true
	}
	if _, explicit := os.LookupEnv(envKey); explicit {
		log.Error(name + " requires SYNAPSE_JUDGMENTS_ENABLED (it mints judgments); enable judgments or unset " + envKey)
		os.Exit(1)
	}
	log.Warn(name + " auto-skipped: SYNAPSE_JUDGMENTS_ENABLED is off (it mints judgments)")
	return false
}

// metricsAddrIsLoopback reports whether addr binds only to a loopback interface. The
// metrics listener is intentionally unauthenticated, so a non-loopback bind exposes
// aggregate operational metrics to anything that can reach it; callers use this to
// decide whether to warn. It fails loud (returns false, i.e. "warn") on anything it
// cannot confidently classify as loopback-only.
func metricsAddrIsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false // empty host binds all interfaces
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

func shouldStartVulnerabilityWorker(cfg config.Config) bool {
	return cfg.DBDSN == "" || cfg.VulnerabilityInlineWorkerEnabled
}

// telemetryBindingReader adapts the telemetry transport store's agent→asset binding list to the
// desired-vs-observed BindingReader (#633), mapping ports.TelemetryAssetBinding to desired.CurrentBinding.
type telemetryBindingReader struct {
	list func(context.Context) ([]ports.TelemetryAssetBinding, error)
}

func (b telemetryBindingReader) ListCurrentBindings(ctx context.Context, _ shared.ID) ([]desired.CurrentBinding, error) {
	raw, err := b.list(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]desired.CurrentBinding, 0, len(raw))
	for _, r := range raw {
		out = append(out, desired.CurrentBinding{TenantID: r.TenantID, AssetID: r.AssetID, AgentID: r.AgentID})
	}
	return out, nil
}

func main() {
	cfg := config.Load()
	log := logging.New(cfg.LogLevel)
	if err := startupSettingsError(cfg); err != nil {
		if errors.Is(err, config.ErrMalformedSetting) {
			log.Error("invalid setting", "err", err)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
	if err := cfg.ValidateRemovedSettings(); err != nil {
		log.Error("removed setting is still configured", "err", err)
		os.Exit(1)
	}
	toolExecution, err := cfg.ResolveToolExecution(config.ProcessRoleAPI)
	if err != nil {
		log.Error("tool execution posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateSingletonOwner(config.ProcessRoleAPI); err != nil {
		log.Error("singleton owner invalid", "err", err)
		os.Exit(1)
	}
	log.Info("starting synapse-api", "env", cfg.Environment, "single_tenant", cfg.SingleTenant, "tool_execution", toolExecution, "singleton_owner", cfg.SingletonOwner)
	if toolExecution == config.ToolExecutionInProcess {
		if err := cfg.ValidateSandboxPosture(); err != nil {
			log.Error("sandbox posture invalid", "err", err)
			os.Exit(1)
		}
	}
	if err := cfg.ValidateMigrationPosture(); err != nil {
		log.Error("database migration posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateVulnerabilitySchedulerOwnership(); err != nil {
		log.Error("vulnerability scheduler ownership invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateVulnerabilityMaintenance(); err != nil {
		log.Error("vulnerability maintenance configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNotificationProvidersDisabled(); err != nil {
		log.Error("notification kill switch invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNotificationUnsubscribeURL(); err != nil {
		log.Error("notification unsubscribe URL invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNotificationEvents(); err != nil {
		log.Error("notification event configuration invalid", "err", err)
		os.Exit(1)
	}
	// The notification driver registry is the one list of channel types this build delivers to. The
	// capability catalog advertises it and the operator kill switch is checked against it, so it is
	// built whether or not tenant notifications are enabled: a typo in the switch always stops startup.
	if err := cfg.ValidateNotificationHosts(); err != nil {
		log.Error("notification host policy invalid", "err", err)
		os.Exit(1)
	}
	notificationSender := notificationsender.New(notificationsender.SMTPConfig{
		Host: cfg.NotificationSMTPHost, Port: cfg.NotificationSMTPPort, From: cfg.NotificationSMTPFrom,
		Username: cfg.NotificationSMTPUsername, Password: cfg.NotificationSMTPPassword, RequireTLS: cfg.NotificationSMTPRequireTLS, UnsubscribeURL: cfg.NotificationUnsubscribeURL, AllowedHosts: cfg.NotificationSMTPAllowedHosts,
	}, 10*time.Second)
	notificationSender.SetSelfHostedChannelHosts(cfg.NotificationChatAllowedHosts)
	notificationSender.SetPagerKey(cfg.VaultMasterKey)
	disabledNotificationTypes, err := notificationSender.ResolveDisabled(cfg.NotificationProvidersDisabled)
	if err != nil {
		log.Error("notification kill switch invalid", "err", err)
		os.Exit(1)
	}
	if len(disabledNotificationTypes) > 0 {
		log.Warn("notification channel types disabled by the operator", "types", cfg.NotificationProvidersDisabled)
	}
	if err := cfg.ValidatePublicBaseURL(); err != nil {
		log.Error("console link configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateTeamsBot(); err != nil {
		log.Error("Microsoft Teams bot configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateOIDCPosture(); err != nil {
		log.Error("OIDC posture invalid", "err", err)
		os.Exit(1)
	}
	for _, warning := range cfg.OIDCDeprecationWarnings() {
		log.Warn("deprecated OIDC configuration", "detail", warning)
	}
	if err := cfg.ValidateSecretVerification(); err != nil {
		log.Error("active secret verification configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateEgressGrantPosture(config.ProcessRoleAPI); err != nil {
		log.Error("egress grant posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNetworkExecutionPosture(config.ProcessRoleAPI); err != nil {
		log.Error("network execution posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateAssessmentLifecycleRollout(); err != nil {
		log.Error("assessment lifecycle rollout invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateResponseExecutionPosture(); err != nil {
		log.Error("response execution posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateCorrelationPosture(); err != nil {
		log.Error("correlation posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateFleetTransportPosture(); err != nil {
		log.Error("fleet transport posture invalid", "err", err)
		os.Exit(1)
	}

	// Fail closed: no anonymous access. The token is never logged.
	if cfg.APIToken == "" {
		log.Error("SYNAPSE_API_TOKEN is required (no anonymous access). Set it, e.g. `export SYNAPSE_API_TOKEN=$(openssl rand -hex 32)`.")
		os.Exit(1)
	}

	clock := idgen.SystemClock{}
	ids := idgen.RandomID{}
	var acquirer ports.Acquirer
	if toolExecution == config.ToolExecutionDispatchOnly {
		acquirer = executionmode.DispatchOnly{}
	}

	// Persistence: PostgreSQL when configured, else file + in-memory (dev).
	var databasePool *pgxpool.Pool
	var haltWriter ports.ResponseHaltWriter
	var repo ports.EngagementRepository
	var projectRepo ports.ProjectRepository
	var assetStore ports.AssetRepository
	var attackPathStore ports.AttackPathStore
	var scannedImageStore ports.ScannedImageStore
	var workOrderStore ports.WorkOrderAuditStore
	var responseStore ports.ResponseAuditStore
	var responseVerificationStore interface {
		ports.ResponseVerificationAuditStore
		ports.ResponseTargetEvidenceReceiptStore
	}
	var responseObserverBindingStore ports.ResponseObserverBindingAuditStore
	var fleetAgentStore ports.FleetAgentStore
	var agentSigningKeyStore ports.AgentSigningKeyStore // A0.2 signing-key registry (A3 resolve+verify)
	var telemetryTransportStore interface {
		ports.TelemetryAuditStore
		ports.TelemetryReferenceResolver
		ports.TelemetryBatchAccountingReader
		ports.CoverageGapReader
		ports.TelemetryAssetBindingStore
		ports.TelemetryAssetBindingLister
	} // A3 telemetry transport sequencing state, #610 causal-reference resolver, agent→asset binding
	var sensorStateStore interface {
		ports.SensorStateAuditStore
		ports.CoverageSensorStateReader
	} // #611 append-only signed P0 health history
	var privacyPolicyStore ports.PrivacyPolicyAuditStore // #611 immutable source-redaction policy history
	var coverageWindowStore interface {
		ports.CoverageWindowStore
		ports.BoundedCoverageWindowReader
	} // #611 immutable coverage-window revisions
	var endpointProcessStore ports.EndpointProcessStore   // #594 B5 per-host running-process projection
	var fleetProcessReportSvc *processreport.Service      // #594 D: agent running-process report -> behavior baseline
	var fleetDesiredStore ports.FleetDesiredStore         // #633 desired-vs-observed capability state
	var endpointTimelineStore ports.EndpointTimelineStore // #594 B7 State Timeline projection
	var baselineStore ports.BaselineStore                 // #594 D behavioral baseline state
	var telemetrySvc *telemetryingest.Service             // wired to detection repair after both services exist
	var endpointStateSvc *endpointstate.Service           // #594 B7 State-Timeline projector; fed by telemetry ingest
	var detectSvc *detectledger.Service                   // tenant-scoped startup and periodic provenance repair
	var detectionRunner *detectledger.ReconciliationRunner
	var fleetAuditRunner *fleetaudit.ReconciliationRunner // #610/#611 state-local audit intention delivery
	var fleetRolloutStore ports.FleetRolloutStore         // operator update-rollout plans (#412 req 9)
	var leaderStore ports.LeaderStore                     // postgres only; nil in memory mode (single process)
	var findingRepo ports.FindingRepository
	var judgmentStore interface {
		analysisuc.Store
		ports.JudgmentStore
	}
	var commentRepo ports.CommentRepository
	var retestRepo ports.RetestRepository
	var userRepo ports.UserRepository
	var identityStore ports.IdentityStore
	var auditReader ports.AuditReader
	var scanRepo ports.ScanRepository
	var scanResultStore ports.ScanResultStore
	var aiTriageReviewStore ports.AITriageReviewStore
	var importedSBOMStore ports.ImportedSBOMStore
	var importedFindingStore ports.ImportedFindingStore // third-party (SARIF) findings under governance
	var vexStatementStore ports.VEXStatementRepository  // persisted imported VEX statements, re-applied after a rescan (#1064)
	var detectionRecordStore interface {
		ports.DetectionRecordStore
		ports.CorrelationDetectionSource
	} // #423 detection ledger projection
	var legalHoldStore ports.LegalHoldStore           // #635 legal hold over an engagement's detection data
	var purpleCoverageStore ports.PurpleCoverageStore // #426 emulated technique vs observed detection
	var emulationRunStore emulationuc.RunStore        // #426 adversary-emulation run producer
	var accuracyRunStore ports.AccuracyRunStore       // #860 D8.6 detection-accuracy regression trend
	var exploitChainStore exploitationuc.ChainStore   // governed exploitation chain rehearsal store
	// Registry of the LLM agent runs executing in this process, so the offensive kill switch can cancel
	// one mid-decision. Declared here because the kill switch is built before the orchestrator is.
	agentRunRegistry := orchestrator.NewRunRegistry()
	var detectionProvenanceStore interface {
		ports.DetectionProvenanceStore
		ports.CorrelationProvenanceSource
	} // #610 durable detection lifecycle facts
	var incidentEventStore ports.IncidentEventStore       // #594 C7 incident append-only event log
	var correlationStateStore ports.CorrelationStateStore // #594 C2 event-time watermark + assignments
	var promotionStore ports.PendingPromotionAuditStore
	var scanJobStore ports.ScanJobStore
	var engagementSourceRepo ports.EngagementSourceRepository
	var scanRunStore ports.ScanRunStore
	var scanRunTransactions ports.TenantTransactionRunner
	var assessmentSnapshotStore ports.AssessmentSnapshotRepository
	var projectAnalysisStore ports.ProjectAnalysisStore
	var qualityGateStore ports.QualityGateStore
	var qualityProfileStore ports.QualityProfileStore
	var qualityGateMutator ports.QualityGateMutator
	var reconRunStore ports.ReconRunStore
	var cloudRunStore ports.CloudRunStore
	var dastRunStore ports.DASTRunStore
	var cloudObservationStore ports.CloudObservationStore
	var evidenceStore ports.EvidenceStore
	var advisoryStore ports.AdvisoryStore         // owned normalized-advisory store (global reference data, not tenant-scoped)
	var threatModelStore ports.ThreatModelStore   // per-engagement architecture threat model (tenant-scoped)
	var writeupDraftStore ports.WriteupDraftStore // AI-proposed, human-gated finding write-up drafts
	var aupStore ports.AUPStore
	var auditLog ports.IdempotentAuditLogger
	var timestampStore ports.TimestampStore
	var credVault ports.CredentialVault
	var scmConnectorStore ports.SCMConnectorStore // tenant-scoped source-control connectors (private-repo clone auth)
	var reconQueue ports.JobQueue                 // durable queue for recon-via-worker (Postgres only)
	var vulnerabilityQueue ports.JobQueue         // continuous vulnerability sync queue
	var vulnerabilitySourceStore ports.VulnerabilitySourceStore
	var vulnerabilityRunStore ports.SyncRunStore
	var vulnerabilityMaterializer ports.AdvisoryMaterializer
	var vulnerabilityAdvisoryStore ports.AdvisoryStore
	var vulnerabilityInventory ports.ComponentInventoryStore
	var vulnerabilityOccurrences ports.VulnerabilityOccurrenceStore
	var vulnerabilityAssessments ports.VulnerabilityRiskAssessmentStore
	var vulnerabilityActions ports.VulnerabilityActionStore
	var vulnerabilityReconcileRuns ports.VulnerabilityReconcileRunStore
	var vulnerabilityTransactions ports.TenantTransactionRunner
	var correlationTransactions ports.TenantTransactionRunner
	var integrationStore ports.IntegrationStore
	var integrationMatcher ports.IntegrationAnalysisMatcher
	var assessmentCycleStore interface {
		ports.AssessmentCycleRepository
		ports.AssessmentCycleListRepository
		ports.AssessmentClosureRepository
		ports.AssessmentClosureReportStore
	}
	var assessmentCycleRequests ports.AssessmentCycleRequestStore
	var assessmentCycleTransactions ports.TenantTransactionRunner
	var assessmentComparisonStore ports.AssessmentComparisonRepository
	var findingLineageStore ports.FindingLineageRepository
	var assessmentRelationshipStore ports.AssessmentRelationshipRepository
	var assessmentComparisonService *comparisonuc.Service
	var assessmentClosureReportService *cycleuc.ClosureReportService
	var closureDecisionReader ports.AssessmentClosureDecisionReader
	var slaStore ports.SLAStore
	var vulnerabilityWorker *worker.Worker
	var reconRunLock ports.RunLocker              // recon run lease (Postgres only); row-lease, no pinned conn
	var agentRunLock ports.RunLocker              // agent SESSION lock (advisory; cannot expire mid-LLM-loop)
	var evidenceCaptureLock ports.RunLocker       // keyed evidence capture reservation (row lease, Postgres only)
	var agentSessionStore ports.AgentSessionStore // agent sessions + transcript
	var approvalStore ports.ApprovalStore         // durable HITL approval queue
	var planStore ports.PlanStore                 // agent execution-plan DAG
	var decisionStore ports.DecisionStore         // structured decision log
	readinessChecks := map[string]httpapi.ReadinessCheck{}

	// Credential vault cipher: a configured master key gives durable
	// encryption; an empty key yields an ephemeral one (dev only – stored secrets won't
	// survive a restart, and Postgres ciphertext becomes undecryptable, so production
	// fails closed). The key is never logged.
	vaultCipher := func() *vault.Cipher {
		var key []byte
		if cfg.VaultMasterKey != "" {
			k, err := vault.DecodeKey(cfg.VaultMasterKey)
			if err != nil {
				log.Error("vault master key invalid", "err", err) // never log the key itself
				os.Exit(1)
			}
			key = k
		} else {
			if cfg.IsProduction() {
				log.Error("SYNAPSE_VAULT_MASTER_KEY is required in production (durable credential encryption)")
				os.Exit(1)
			}
			key = make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				log.Error("vault ephemeral key generation failed", "err", err)
				os.Exit(1)
			}
			log.Warn("credential vault key is ephemeral – set SYNAPSE_VAULT_MASTER_KEY; stored secrets will not survive restart")
		}
		c, err := vault.NewCipher(key)
		if err != nil {
			log.Error("vault cipher init failed", "err", err)
			os.Exit(1)
		}
		return c
	}()

	if cfg.DBDSN != "" {
		// Bounded so a contended migration lock cannot hang boot forever.
		startup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if cfg.DBAutoMigrate {
			migrationDSN := cfg.MigrationDSN()
			if cfg.ResponseExecutionEnabled {
				if err := postgres.ValidateResponseRoleSeparation(migrationDSN, cfg.DBDSN, cfg.DBHaltWriterDSN); err != nil {
					log.Error("response database role configuration invalid", "err", err)
					os.Exit(1)
				}
			}
			migrationStarted := time.Now()
			if err := postgres.MigrateLocked(startup, migrationDSN); err != nil {
				log.Error("db migrate failed", "err", err)
				os.Exit(1)
			}
			log.Info("db migrations complete", "duration", time.Since(migrationStarted))
			if migrationDSN != cfg.DBDSN {
				if err := postgres.GrantRuntimePrivileges(startup, migrationDSN, cfg.DBDSN, cfg.DBHaltWriterDSN); err != nil {
					log.Error("db runtime role grant failed", "err", err)
					os.Exit(1)
				}
			}
		} else {
			log.Info("db auto-migration disabled; readiness requires current migrations")
		}
		pool, err := postgres.ConnectPool(startup, cfg.DBDSN, postgres.PoolConfig{
			MaxConns: int32(cfg.DBMaxConns), MinConns: int32(cfg.DBMinConns),
			MaxConnLifetime: cfg.DBMaxConnLifetime, MaxConnIdleTime: cfg.DBMaxConnIdleTime,
			SIEMCaptureEnabled: &cfg.SIEMEnabled,
		})
		if err != nil {
			log.Error("db connect failed", "err", err)
			os.Exit(1)
		}
		defer pool.Close()
		databasePool = pool
		haltPool, err := postgres.ConnectPool(startup, cfg.DBHaltWriterDSN, postgres.PoolConfig{MaxConns: 2, MinConns: 0, MaxConnLifetime: cfg.DBMaxConnLifetime, MaxConnIdleTime: cfg.DBMaxConnIdleTime, SIEMCaptureEnabled: &cfg.SIEMEnabled})
		if err != nil {
			log.Error("halt-writer database connect failed", "err", err)
			os.Exit(1)
		}
		defer haltPool.Close()
		haltWriter = postgres.NewResponseHaltWriterRepository(haltPool)
		readinessChecks["database"] = func(ctx context.Context) error {
			return postgres.CheckDatabaseReady(ctx, pool)
		}
		readinessChecks["migrations"] = func(ctx context.Context) error {
			return postgres.CheckMigrationsReady(ctx, pool)
		}
		repo = postgres.NewEngagementRepository(pool)
		projectRepo = postgres.NewProjectRepository(pool)
		findingRepo = postgres.NewFindingRepository(pool)
		judgmentStore = postgres.NewJudgmentRepository(pool)
		commentRepo = postgres.NewCommentRepository(pool)
		retestRepo = postgres.NewRetestRepository(pool)
		userRepo = postgres.NewUserRepository(pool)
		identityStore, err = postgres.NewIdentityStore(pool)
		if err != nil {
			log.Error("postgres OIDC identity store init failed", "err", err)
			os.Exit(1)
		}
		scanRepo = postgres.NewScanRepository(pool)
		vulnerabilityInventory = postgres.NewComponentInventoryStore(pool)
		scanResultStore = postgres.NewScanResultStore(pool)
		aiTriageReviewStore = postgres.NewAITriageReviewRepository(pool)
		importedSBOMStore = postgres.NewImportedSBOMStore(pool)
		importedFindingStore = postgres.NewImportedFindingRepository(pool)
		vexStatementStore = postgres.NewVEXStatementRepository(pool)
		detectionRecordStore = postgres.NewDetectionRecordRepository(pool)
		legalHoldStore = postgres.NewLegalHoldRepository(pool)
		purpleCoverageStore = postgres.NewPurpleRepository(pool)
		accuracyRunStore = postgres.NewAccuracyRunRepository(pool)
		emulationRunStore = postgres.NewEmulationRunRepository(pool)
		exploitChainStore = postgres.NewExploitationChainRepository(pool)
		detectionProvenanceStore, err = postgres.NewDetectionProvenanceRepository(pool)
		if err != nil {
			log.Error("postgres detection provenance store init failed", "err", err)
			os.Exit(1)
		}
		incidentEventStore = postgres.NewIncidentEventRepository(pool)
		correlationStateStore = postgres.NewCorrelationStateRepository(pool)
		promotionStore, err = postgres.NewPromotionStore(pool)
		if err != nil {
			log.Error("postgres promotion store init failed", "err", err)
			os.Exit(1)
		}
		scanJobStore = postgres.NewScanJobStore(pool)
		engagementSourceRepo = postgres.NewEngagementSourceRepository(pool)
		scanRunStore = postgres.NewScanRunStore(pool)
		assessmentSnapshotStore = postgres.NewAssessmentSnapshotRepository(pool)
		assessmentComparisonStore = postgres.NewAssessmentComparisonRepository(pool)
		assessmentCycleStore = postgres.NewAssessmentCycleRepository(pool)
		assessmentCycleRequests = postgres.NewAssessmentCycleRequestRepository(pool)
		assessmentCycleTransactions = postgres.NewTenantTransactionRunner(pool)
		findingLineageStore = postgres.NewFindingLineageRepository(pool)
		assessmentRelationshipStore = postgres.NewAssessmentRelationshipRepository(pool)
		projectAnalysisStore = postgres.NewProjectAnalysisStore(pool)
		qualityGateStore = postgres.NewQualityGateStore(pool)
		qualityProfileStore = postgres.NewQualityProfileStore(pool)
		reconRunStore = postgres.NewReconRunStore(pool)
		cloudRunStore = postgres.NewCloudRunStore(pool)
		dastRunStore = postgres.NewDASTRunStore(pool)
		cloudObservationStore = postgres.NewCloudObservationStore(pool)
		evidenceStore = postgres.NewEvidenceStore(pool)
		advisoryStore = postgres.NewAdvisoryRepository(pool)
		threatModelStore = postgres.NewThreatModelRepository(pool)
		writeupDraftStore = postgres.NewWriteupDraftRepository(pool)
		assetStore = postgres.NewAssetRepository(pool)
		attackPathStore = postgres.NewAttackPathStore(pool)
		scannedImageStore = postgres.NewScannedImageStore(pool)
		workOrderStore = postgres.NewWorkOrderRepository(pool)
		responseStore = postgres.NewResponseRepository(pool)
		responseVerificationStore, err = postgres.NewResponseVerificationRepository(pool)
		if err != nil {
			log.Error("postgres response-verification store init failed", "err", err)
			os.Exit(1)
		}
		responseObserverBindingStore, err = postgres.NewResponseObserverBindingRepository(pool)
		if err != nil {
			log.Error("postgres response-observer binding store init failed", "err", err)
			os.Exit(1)
		}
		fleetAgentStore = postgres.NewFleetAgentRepository(pool)
		agentSigningKeyStore = postgres.NewAgentSigningKeyRepository(pool)
		telemetryTransportStore, err = postgres.NewTelemetryTransportRepository(pool)
		if err != nil {
			log.Error("postgres telemetry transport store init failed", "err", err)
			os.Exit(1)
		}
		privacyPolicyStore, err = postgres.NewPrivacyPolicyRepository(pool)
		if err != nil {
			log.Error("postgres privacy-policy store init failed", "err", err)
			os.Exit(1)
		}
		sensorStateStore, err = postgres.NewSensorStateRepository(pool)
		if err != nil {
			log.Error("postgres sensor-state store init failed", "err", err)
			os.Exit(1)
		}
		coverageWindowStore, err = postgres.NewCoverageWindowRepository(pool)
		if err != nil {
			log.Error("postgres coverage-window store init failed", "err", err)
			os.Exit(1)
		}
		endpointProcessStore = postgres.NewEndpointProcessRepository(pool)
		fleetDesiredStore = postgres.NewFleetDesiredRepository(pool)
		endpointTimelineStore = postgres.NewEndpointTimelineRepository(pool)
		baselineStore = postgres.NewBaselineRepository(pool)
		fleetRolloutStore = postgres.NewFleetRolloutRepository(pool)
		leaderStore = postgres.NewLeaderStore(pool)
		// SECURITY (#431 req 6, #432, #409): the fleet_* tables are RLS-protected, but RLS is a
		// silent no-op if the runtime DB role is SUPERUSER or holds BYPASSRLS. When any fleet
		// feature is enabled we refuse to serve unless the role can actually enforce isolation.
		// imported_findings is RLS-protected too (migration 0064), and RLS is a silent no-op under a
		// SUPERUSER/BYPASSRLS role no matter what FORCE says. The check is unconditional here rather
		// than fleet-only: a table whose isolation claim is written into its own migration must not be
		// served by a role that cannot honour it.
		if rerr := postgres.CheckRLSRuntimeRole(startup, pool); rerr != nil {
			log.Error("an RLS-protected table is in use but the DB role cannot enforce row level security – refusing to serve", "err", rerr)
			os.Exit(1)
		}
		aupStore = postgres.NewAUPStore(pool)
		pgAudit := postgres.NewAuditLog(pool)
		auditLog, auditReader = pgAudit, pgAudit
		qualityGateMutator = postgres.NewQualityGateMutator(pool)
		timestampStore = postgres.NewTimestampStore(pool)
		credVault = vault.NewPostgresVault(pool, vaultCipher)
		scmRepo, scmErr := postgres.NewSCMConnectorRepository(pool, vaultCipher)
		if scmErr != nil {
			log.Error("source-control connector store init failed", "err", scmErr)
			os.Exit(1)
		}
		scmConnectorStore = scmRepo
		reconQueue = postgres.NewJobQueue(pool, ids)
		vulnerabilityQueue = reconQueue
		postgresIntegrationStore := postgres.NewIntegrationStore(pool, vaultCipher)
		integrationStore, integrationMatcher = postgresIntegrationStore, postgres.NewProjectAnalysisStore(pool)
		vulnerabilitySourceStore = postgres.NewVulnerabilitySourceStore(pool)
		vulnerabilityRunStore = postgres.NewSyncRunStore(pool, ids)
		vulnerabilityMaterializer = postgres.NewAdvisoryMaterializer(pool)
		vulnerabilityAdvisoryStore = vulnerabilityMaterializer.(ports.AdvisoryStore)
		vulnerabilityOccurrences = postgres.NewVulnerabilityOccurrenceStore(pool)
		vulnerabilityAssessments = postgres.NewVulnerabilityRiskAssessmentStore(pool)
		vulnerabilityActions = postgres.NewVulnerabilityActionStore(pool)
		vulnerabilityReconcileRuns = postgres.NewVulnerabilityReconcileRunStore(pool, ids)
		vulnerabilityTransactions = postgres.NewTenantTransactionRunner(pool)
		correlationTransactions = vulnerabilityTransactions
		scanRunTransactions = vulnerabilityTransactions
		slaStore = postgres.NewSLAStore(pool)
		// Shared by recon AND the in-process SCA worker, so the base lease TTL must cover the
		// longer of the two timeouts (the renewer extends it while live, but the base must not
		// be shorter than a max-length scan). row-lease: no pinned conn.
		reconRunLock = postgres.NewLeaseRunLock(pool, ids.NewID().String(), max(cfg.ReconTimeout, cfg.ScanTimeout)+time.Minute)
		agentRunLock = postgres.NewRunLock(pool) // advisory: held for the agent run, cannot expire mid-loop
		// row-lease: the capture reads and writes through stores on this same pool, so its
		// reservation must not pin a connection for the length of the capture.
		evidenceCaptureLock = postgres.NewLeaseRunLock(pool, ids.NewID().String(), evidenceCaptureLease)
		agentSessionStore = postgres.NewAgentSessionStore(pool)
		approvalStore = postgres.NewApprovalStore(pool)
		planStore = postgres.NewAgentPlanStore(pool)
		decisionStore = postgres.NewAgentDecisionStore(pool)
		log.Info("persistence: postgres")
	} else {
		repo = memory.NewEngagementRepository()
		projectRepo = memory.NewProjectRepository()
		assetStore = memory.NewAssetStore()
		attackPathStore = memory.NewAttackPathStore()
		scannedImageStore = memory.NewScannedImageStore()
		memoryWorkOrders := memory.NewWorkOrderStore()
		memoryResponses := memory.NewResponseStore()
		memoryResponseVerifications := memory.NewResponseVerificationStore()
		memoryResponseObserverBindings := memory.NewResponseObserverBindingStore()
		workOrderStore = memoryWorkOrders
		responseStore = memoryResponses
		haltWriter = memoryResponses

		responseVerificationStore = memoryResponseVerifications
		responseObserverBindingStore = memoryResponseObserverBindings
		agentSigningKeyStore = memory.NewAgentSigningKeyStore()
		memoryTelemetryTransport := memory.NewTelemetryTransportStore()
		telemetryTransportStore = memoryTelemetryTransport
		privacyPolicyStore = memory.NewPrivacyPolicyStore()
		sensorStateStore = memory.NewSensorStateStore()
		coverageWindowStore = memory.NewCoverageWindowStore()
		memoryEndpointProcesses := memory.NewEndpointProcessStore()
		endpointProcessStore = memoryEndpointProcesses
		fleetDesiredStore = memory.NewFleetDesiredStore()
		memoryTimeline := memory.NewEndpointTimelineStore()
		endpointTimelineStore = memoryTimeline
		baselineStore = memory.NewBaselineStore()
		fleetRolloutStore = memory.NewFleetRolloutStore()
		findingRepo = memory.NewFindingRepository()
		judgmentStore = memory.NewJudgmentStore()
		commentRepo = memory.NewCommentRepository()
		retestRepo = memory.NewRetestRepository()
		userRepo = memory.NewUserRepository()
		var identityStoreErr error
		identityStore, identityStoreErr = memory.NewIdentityStore(userRepo)
		if identityStoreErr != nil {
			log.Error("memory OIDC identity store init failed", "err", identityStoreErr)
			os.Exit(1)
		}
		memoryInventory := memory.NewComponentInventoryStore()
		scanRepo = memory.NewScanRepository(memoryInventory)
		vulnerabilityInventory = memoryInventory
		memoryImports := memory.NewImportedSBOMStore()
		importedSBOMStore = memoryImports
		scanResultStore = memory.NewScanResultStoreWithImports(memoryImports)
		aiTriageReviewStore = memory.NewAITriageReviewStore()
		importedFindingStore = memory.NewImportedFindingStore()
		vexStatementStore = memory.NewVEXStatementStore()
		memoryDetectionRecords := memory.NewDetectionRecordStore()
		detectionRecordStore = memoryDetectionRecords
		legalHoldStore = memory.NewLegalHoldStore()
		purpleCoverageStore = memory.NewPurpleStore()
		accuracyRunStore = memory.NewAccuracyRunStore()
		emulationRunStore = memory.NewEmulationRunStore()
		exploitChainStore = memory.NewExploitationChainStore()
		detectionProvenanceStore = memory.NewDetectionProvenanceStore()
		memoryIncidents := memory.NewIncidentEventStore()
		memoryCorrelation := memory.NewCorrelationStateStore()
		incidentEventStore = memoryIncidents
		correlationStateStore = memoryCorrelation
		correlationTransactions = memory.NewCorrelationTransactionRunner(memoryCorrelation, memoryIncidents)

		memoryFindings, ok := findingRepo.(*memory.FindingRepository)
		if !ok {
			log.Error("memory finding repository type mismatch")
			os.Exit(1)
		}
		memoryEngagements, ok := repo.(*memory.EngagementRepository)
		if !ok {
			log.Error("memory engagement repository type mismatch")
			os.Exit(1)
		}
		var promotionErr error
		promotionStore, promotionErr = memory.NewPromotionStore(memoryFindings, memoryEngagements)
		if promotionErr != nil {
			log.Error("memory promotion store init failed", "err", promotionErr)
			os.Exit(1)
		}
		scanJobStore = memory.NewScanJobStore()
		engagementSourceRepo = memory.NewEngagementSourceRepository()
		memoryScanRuns := memory.NewScanRunStore()
		scanRunStore = memoryScanRuns
		scanRunTransactions = memory.NewTenantTransactionRunner()
		assessmentSnapshotStore = memory.NewAssessmentSnapshotRepository()
		assessmentComparisonStore = memory.NewAssessmentComparisonRepository()
		assessmentCycleStore = memory.NewAssessmentCycleRepository(memory.AssessmentCycleReaders{
			Engagements: repo, Snapshots: assessmentSnapshotStore, Comparisons: assessmentComparisonStore, Runs: memoryScanRuns,
		})
		assessmentCycleRequests = memory.NewAssessmentCycleRequestRepository()
		assessmentCycleTransactions = memory.NewTenantTransactionRunner()
		findingLineageStore = memory.NewFindingLineageRepository()
		assessmentRelationshipStore = memory.NewAssessmentRelationshipRepository()
		projectAnalysisStore = memory.NewProjectAnalysisStore()
		qualityGateStore = memory.NewQualityGateStore()
		qualityProfileStore = memory.NewQualityProfileStore()
		reconRunStore = memory.NewReconRunRepository()
		cloudRunStore = memory.NewCloudRunStore()
		dastRunStore = memory.NewDASTRunStore()
		cloudObservationStore = memory.NewCloudObservationStore()
		memoryEvidence := memory.NewEvidenceStore()
		evidenceStore = memoryEvidence
		advisoryStore = memory.NewAdvisoryStore()
		threatModelStore = memory.NewThreatModelStore()
		writeupDraftStore = memory.NewWriteupDraftStore()
		aupStore = file.NewAUPStore(cfg.AUPFile)
		fileAudit := file.NewAuditLog(cfg.AuditFile)
		auditLog, auditReader = fileAudit, fileAudit
		fleetAgentStore = memory.NewFleetAgentStoreWithAudit(auditLog)
		qualityGateMutator = memory.NewQualityGateMutator(qualityGateStore.(*memory.QualityGateStore), projectRepo.(*memory.ProjectRepository), auditLog)
		timestampStore = memory.NewTimestampStore()
		credVault = vault.NewMemoryVault(vaultCipher, nil)
		scmConnectorStore = memory.NewSCMConnectorStore()
		vulnerabilityQueue = memory.NewJobQueue(ids, clock.Now)
		integrationStore = memory.NewIntegrationStore(vulnerabilityQueue, vaultCipher, clock, auditLog)
		integrationMatcher = memory.MissingIntegrationAnalysisMatcher{}
		vulnerabilitySourceStore = memory.NewVulnerabilitySourceStore()
		vulnerabilityRunStore = memory.NewSyncRunStore(ids, clock.Now, vulnerabilityQueue)
		vulnerabilityMaterializer = memory.NewAdvisoryMaterializer()
		vulnerabilityAdvisoryStore = vulnerabilityMaterializer.(ports.AdvisoryStore)
		vulnerabilityOccurrences = memory.NewVulnerabilityOccurrenceStore()
		vulnerabilityAssessments = memory.NewVulnerabilityRiskAssessmentStore()
		vulnerabilityActions = memory.NewVulnerabilityActionStore()
		vulnerabilityReconcileRuns = memory.NewVulnerabilityReconcileRunStore(ids, clock, vulnerabilityQueue)
		slaStore = memory.NewSLAStore()
		memoryAgentSessions := memory.NewAgentSessionStore()
		memoryApprovals := memory.NewApprovalStore()
		memoryPlans := memory.NewPlanStore()
		memoryDecisions := memory.NewDecisionStore()
		agentSessionStore, approvalStore, planStore, decisionStore = memoryAgentSessions, memoryApprovals, memoryPlans, memoryDecisions

		log.Info("persistence: in-memory + file (set SYNAPSE_DB_DSN for postgres)")
	}
	// Reproducibility provenance: tool/lib versions captured at startup;
	// Syft's version is read per scan from the SBOM, the OSV snapshot from scan time.
	prov := ports.Provenance{
		ToolVersions: map[string]string{
			"go-enry": buildinfo.Module("github.com/go-enry/go-enry/v2"),
			"synapse": buildinfo.App(),
		},
		VulnDBSource: "osv.dev",
	}
	if cfg.Offline {
		prov.VulnDBSource = "" // No live OSV query: do not invent a per-scan feed revision.
	}

	// Use cases.
	engService := enguc.NewService(repo, clock, ids, auditLog)
	engService.SetCompletionSnapshotPolicy(assessmentSnapshotStore, cfg.AssessmentSnapshotCompletionForTenant)
	projectService := projectuc.NewService(projectRepo, repo, clock, ids, auditLog, !cfg.IsProduction())
	integrationRegistry := integrationdom.NewRegistry()
	if err := ticketproviders.Register(integrationRegistry, scmConnectorStore); err != nil {
		log.Error("ticket provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := documentproviders.Register(integrationRegistry); err != nil {
		log.Error("document provider registry init failed", "err", err)
		os.Exit(1)
	}

	if err := jenkinsintegration.Register(integrationRegistry); err != nil {
		log.Error("integration provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := jiraintegration.Register(integrationRegistry); err != nil {
		log.Error("Jira provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := confluenceintegration.Register(integrationRegistry); err != nil {
		log.Error("Confluence provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := azurepipelinesintegration.Register(integrationRegistry); err != nil {
		log.Error("integration provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := githubintegration.Register(integrationRegistry); err != nil {
		log.Error("integration provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := gitlabintegration.Register(integrationRegistry); err != nil {
		log.Error("integration provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := bitbucketintegration.Register(integrationRegistry); err != nil {
		log.Error("integration provider registry init failed", "err", err)
		os.Exit(1)
	}
	integrationRules, err := cfg.IntegrationSelfHostedRules()
	if err != nil {
		log.Error("integration endpoint configuration invalid", "err", err)
		os.Exit(1)
	}
	integrationRegistry.SetSelfHostedRules(integrationRules)
	integrationService, err := integrationuc.NewService(integrationStore, integrationRegistry, projectRepo, integrationMatcher, ids, clock)
	if err != nil {
		log.Error("integration service init failed", "err", err)
		os.Exit(1)
	}
	if cfg.DBDSN == "" {
		integrationService.SetRunLock(memory.NewRunLock())
	}
	qualityGateService := qualitygatesuc.NewService(qualityGateStore, auditLog, clock)
	qualityGateService.SetMutator(qualityGateMutator)
	ruleCatalog, catalogErr := rulecatalog.Default()
	if catalogErr != nil {
		log.Error("rule catalog init failed", "err", catalogErr)
		os.Exit(1)
	}
	qualityProfileService := qualityprofilesuc.NewService(qualityProfileStore, ruleCatalog, projectRepo, auditLog, clock)
	// PR decoration writes the quality-gate result back to the forge for a project that opted in
	// (project.DecoratePullRequests). One multiplexing decorator serves all forges, resolving the
	// write credential from the tenant-scoped SCM connector store per call. It stays off for every
	// project by default, so composing it here performs no outward write until a project opts in.
	// A project hosted on GHES or self-managed GitLab is decorated through its connector's API base,
	// only while that host stays on the operator's integration host allowlist.
	var prDecorator ports.PRDecorator
	if scmConnectorStore != nil {
		if decorator, decErr := scmdecoration.NewMultiplexDecorator(scmConnectorStore, scmdecoration.WithSelfHostedRules(integrationRules)); decErr != nil {
			log.Warn("pr decoration disabled: multiplex decorator not constructed", "error", decErr.Error())
		} else {
			prDecorator = decorator
		}
	}
	// The recorder is configured by the same function the worker uses, so an analysis the API records
	// (a CI import, or a scan without a durable queue) is built exactly as a worker-recorded one.
	// Retention: after a new analysis lands on a short-lived (feature/PR) branch, keep only the newest
	// N and prune the rest. A value < 1 disables pruning.
	if err := projectcompose.ConfigureAnalysisRecording(projectService, projectcompose.AnalysisRecording{
		Analyses: projectAnalysisStore, Evidence: evidenceStore, ScanJobs: scanJobStore, Findings: findingRepo,
		QualityGates: qualityGateService, QualityGateMutator: qualityGateMutator, RuleCatalog: ruleCatalog,
		QualityProfiles: qualityProfileService, Decorator: prDecorator,
		ShortLivedBranchKeep: cfg.ProjectAnalysisShortLivedKeep, CompletionTimeout: cfg.ProjectAnalysisCompletionTimeout,
	}); err != nil {
		log.Error("project analysis recording init failed", "err", err)
		os.Exit(1)
	}
	// Measures API cursor signing: an HMAC-SHA256 key that prevents pagination token tampering.
	// Production MUST supply at least 32 bytes via SYNAPSE_MEASURE_CURSOR_SECRET; dev gets an
	// ephemeral random key (cursors won't survive a restart, which is acceptable for dev).
	{
		var cursorKey []byte
		if raw := cfg.MeasureCursorSecret; raw != "" {
			cursorKey = []byte(raw)
		} else if cfg.IsProduction() {
			log.Error("SYNAPSE_MEASURE_CURSOR_SECRET is required in production (at least 32 bytes); set it, e.g. `openssl rand -hex 32`")
			os.Exit(1)
		} else {
			cursorKey = make([]byte, 32)
			if _, err := rand.Read(cursorKey); err != nil {
				log.Error("measure cursor secret ephemeral key generation failed", "err", err)
				os.Exit(1)
			}
			log.Warn("measure cursor signing key is ephemeral – set SYNAPSE_MEASURE_CURSOR_SECRET; tokens won't survive restart")
		}
		if err := projectService.SetCursorSecret(cursorKey); err != nil {
			log.Error("measure cursor signing key rejected", "err", err)
			os.Exit(1)
		}
	}
	// Evidence artifact blob store: MinIO/S3 when configured, else in-memory (dev).
	var blobStore ports.BlobStore
	var objectStore ports.ObjectStore
	if cfg.BlobEndpoint != "" {
		bs, err := blob.NewMinIO(context.Background(), blob.Config{
			Endpoint:  cfg.BlobEndpoint,
			AccessKey: cfg.BlobAccessKey,
			SecretKey: cfg.BlobSecretKey,
			Bucket:    cfg.BlobBucket,
			UseSSL:    cfg.BlobUseSSL,
		})
		if err != nil {
			log.Error("blob store init failed", "err", err)
			os.Exit(1)
		}
		blobStore = bs
		objectStore = bs
	} else {
		memoryStore := blob.NewMemory()
		blobStore = memoryStore
		objectStore = memoryStore
		log.Info("blob store: in-memory (set SYNAPSE_BLOB_ENDPOINT for MinIO/S3)")
	}
	// Raw source archives must survive an API restart and be readable by a
	// separate worker. Evidence's development memory fallback is not suitable.
	sourceObjects := objectStore
	if cfg.BlobEndpoint == "" {
		localSources, err := blob.NewFilesystem(cfg.EngagementSourceDir)
		if err != nil {
			log.Error("durable engagement source store init failed", "err", err)
			os.Exit(1)
		}
		defer func() { _ = localSources.Close() }()
		sourceObjects = localSources
		log.Info("engagement source archives: durable filesystem")
	}
	uploadedSources := sourceupload.NewStoreWithRepository(sourceObjects, engagementSourceRepo, 0)
	engService.SetSourceStore(uploadedSources)
	// Uploaded Project archives are copied to object storage when it is configured, so a worker on
	// another host can read them without mounting SYNAPSE_PROJECT_UPLOAD_DIR.
	projectArchiveObjects := scacompose.ProjectArchiveObjects(cfg, objectStore)
	projectArchives, err := projectarchive.NewStore(file.NewProjectArchiveStore(cfg.ProjectUploadDir, cfg.MaxWorkspaceBytes), projectArchiveObjects)
	if err != nil {
		log.Error("project archive store init failed", "err", err)
		os.Exit(1)
	}
	projectService.SetArchiveStore(projectArchives)
	// Evidence vault: the one tamper-evident chain + verify-on-read path per engagement.
	evidenceService, err := evidenceuc.NewService(evidenceStore, blobStore, auditLog, clock, ids)
	if err != nil {
		log.Error("evidence vault init failed", "err", err)
		os.Exit(1)
	}
	evidenceService.SetLogger(log) // surface dropped tamper alerts (not silent)
	if evidenceCaptureLock != nil {
		// Reserve a keyed capture across API replicas before its bytes are stored.
		evidenceService.SetCaptureLock(evidenceCaptureLock)
	}
	// Chain-head attestation (audit anchor): one ed25519 signer attests verified
	// evidence AND audit heads, so both custody chains prove origin, not just integrity.
	// A configured seed gives a stable key id; an empty seed yields an ephemeral key
	// (self-verifying, but not stable across runs).
	// auditSigner is the audit-context sibling of the evidence signer (same key, a
	// distinct domain-separation tag) so an evidence-head attestation can never be
	// replayed as an audit-head one. Assigned alongside the evidence signer below.
	var auditSigner ports.ChainSigner
	var evidenceSigner ports.ChainSigner
	var evidencePublicKey string
	if seed, serr := signing.DecodeSeed(cfg.EvidenceSigningSeed); serr != nil {
		log.Error("evidence signing seed invalid", "err", serr) // never log the seed itself
		os.Exit(1)
	} else if signer, serr := signing.NewEd25519Signer(seed); serr != nil {
		log.Error("evidence signer init failed", "err", serr)
		os.Exit(1)
	} else {
		if signer.Ephemeral() && cfg.IsProduction() {
			// Fail closed: an ephemeral key changes every restart, so "origin attested"
			// would be a custody claim the instance cannot stand behind across runs.
			log.Error("SYNAPSE_EVIDENCE_SIGNING_SEED is required in production for a stable attestation key")
			os.Exit(1)
		}
		evidenceSigner = signer.WithContext(evidence.AttestationContextEvidence)
		evidenceService.SetSigner(evidenceSigner)
		auditSigner = signer.WithContext(evidence.AttestationContextAudit)
		evidencePublicKey = signer.PublicKey()
		if signer.Ephemeral() {
			log.Warn("chain-head signing key is ephemeral – set SYNAPSE_EVIDENCE_SIGNING_SEED for a stable attestation key", "key_id", signer.KeyID())
		} else {
			log.Info("chain-head attestation enabled (evidence + audit)", "key_id", signer.KeyID())
		}
	}
	// External RFC-3161 anchor: when a TSA is configured, verified evidence + audit
	// heads are externally timestamped (tamper-PROOF). The token is stored/returned
	// out-of-band, so report bytes are unchanged whether or not a TSA is set. Best-effort:
	// an unreachable TSA leaves heads pending-anchor, never failing a verify/report. The
	// audit service is given the timestamper after it is constructed below.
	var tsaClient ports.TimestampAuthority
	if cfg.TSAURL != "" {
		tc, terr := timestamp.NewClient(cfg.TSAURL, 0)
		if terr != nil {
			log.Error("timestamp authority init failed", "err", terr)
			os.Exit(1)
		}
		tsaClient = tc
		log.Info("external RFC-3161 anchoring enabled", "tsa", cfg.TSAURL)
	}
	evidenceService.SetTimestamper(tsaClient, timestampStore)
	var scaSandbox *sandbox.Runner
	var syftGen *syft.Generator
	var sbomGen ports.SBOMGenerator
	var detectionSources []ports.DetectionSource
	if toolExecution == config.ToolExecutionDispatchOnly {
		dispatchOnly := executionmode.DispatchOnly{}
		sbomGen = dispatchOnly
		detectionSources = []ports.DetectionSource{dispatchOnly}
		log.Info("SCA execution adapters omitted from dispatch-only API")
	} else {
		execution, eerr := scacompose.BuildExecution(context.Background(), cfg, log, advisoryStore, scmConnectorStore)
		if eerr != nil {
			log.Error(eerr.Error())
			os.Exit(1)
		}
		scaSandbox = execution.Sandbox
		syftGen = execution.SyftGen
		acquirer = execution.Acquirer
		sbomGen = execution.SBOMGen
		detectionSources = execution.Sources
	}
	// The floor goes in front of the whole chain. The engagement scope is written by the tenant it
	// contains; this is the operator's limit under it on local paths and archives (#1701).
	targetFloor, err := scacompose.TargetFloor(cfg)
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
	acquirer, err = projectarchive.NewAcquirer(acquire.GuardPaths(sourceupload.NewAcquirer(acquirer, uploadedSources), targetFloor), projectArchiveObjects, cfg.ProjectUploadDir, cfg.MaxWorkspaceBytes)
	if err != nil {
		log.Error("project archive acquirer init failed", "err", err)
		os.Exit(1)
	}
	scaService := scauc.NewService(repo, findingRepo, scanRepo, scanResultStore, scanJobStore, scanRunStore, evidenceService, ids, prov, clock, auditLog, shared.Severity(cfg.FindingMinSeverity), cfg.ScanTimeout, acquirer,
		enry.New(), sbomGen,
		detectionSources,
		risk.New(cfg.KEVURL, cfg.EPSSURL, nil), license.New(), licensemeta.NewChain(licensemeta.NewOSMetadata(), licensemeta.New(cfg.DepsDevURL, nil), licensemeta.NewPyPI("", nil)))
	provenanceStore, ok := scanRunStore.(ports.ScanRunProvenanceStore)
	if !ok || scanRunTransactions == nil {
		log.Error("scan-run provenance dependencies are not configured")
		os.Exit(1)
	}
	scaService.SetScanAdmissionTransactions(scanRunTransactions)
	if cfg.AssessmentSnapshotEnabled {
		scaService.SetScanRunProvenance(provenanceStore, assessmentCycleTransactions)
		scaService.SetAssessmentCycleMembership(assessmentCycleStore, assessmentSnapshotStore)
	}
	scanRunService, err := scanrunuc.NewService(provenanceStore, repo, scanRunTransactions, ids, clock, auditLog)
	if err != nil {
		log.Error("scan-run provenance service init failed", "err", err)
		os.Exit(1)
	}
	var slaService *slauc.Service
	if cfg.SLAEnabled {
		var slaErr error
		slaService, slaErr = slauc.NewService(slaStore, clock, ids)
		if slaErr != nil {
			log.Error("sla governance service init failed", "err", slaErr)
			os.Exit(1)
		}
		scaService.SetSLAAssessor(slaService)
		log.Info("risk-based remediation SLA governance ENABLED")
	}
	scaService.SetImportedSBOMStore(importedSBOMStore)
	scaService.SetUploadedSourceStore(uploadedSources)
	// Record scanned image digests so the fleet cluster agent can correlate running images (#446).
	scaService.SetScannedImageRecorder(scannedImageStore)
	configureCleanup := func() {}
	if toolExecution != config.ToolExecutionDispatchOnly {
		configureCleanup = scacompose.Configure(scaService, cfg, scaSandbox, log)
	}
	defer configureCleanup()
	if cfg.ComplianceEnabled {
		scaService.SetComplianceEnabled(true) // attach the AppSec-baseline benchmark (per-control PASS/FAIL)
		log.Info("compliance report ENABLED (Synapse AppSec Baseline; deterministic, LLM-free)")
	}
	aupService := aupuc.NewService(aupStore, auditLog, clock, cfg.AUPVersion)
	exportService := exportuc.NewService(findingRepo, clock, buildinfo.App())
	exportService.SetAIGateExemptions(scaService)
	findingsService := findingsuc.NewService(findingRepo, commentRepo, retestRepo, auditLog, clock, ids)
	findingsService.SetMentionUsers(userRepo)
	// Both additions are independent; the tenant resolver is wired first because the review service
	// takes findingsService as a dependency.
	findingsService.SetEngagementTenantResolver(repo)

	aiTriageReviewService, err := aitriagereviewuc.NewService(aiTriageReviewStore, repo, findingsService, auditLog, clock, ids)
	if err != nil {
		log.Error("AI-triage review service init failed", "err", err)
		os.Exit(1)
	}
	scaService.SetAITriageReviewRecorder(aiTriageReviewService)
	// Exploitation needs the SCORE-MUTATING finding store (SetEvidenceScore is on the concrete
	// repo, NOT ports.FindingRepository – read-only consumers can't move a score). Both the
	// postgres + memory concrete repos implement it; assert it from the interface-typed var.
	exploitFindings, ok := findingRepo.(exploitationuc.FindingStore)
	if !ok {
		log.Error("finding repository does not support evidence scoring (SetEvidenceScore)")
		os.Exit(1)
	}
	exploitationService, err := exploitationuc.NewService(exploitFindings, evidenceService, auditLog, clock, ids) // finding lifecycle
	if err != nil {
		log.Error("exploitation service init failed", "err", err)
		os.Exit(1)
	}
	reportRenderer := report.NewRenderer()
	reportService := reportuc.NewService(repo, findingRepo, retestRepo, evidenceService, reportRenderer, scaService, clock, buildinfo.App())
	// Findings, reports and SARIF hold stored DAST confirmations to the current proof checks, also
	// when the judgment routes are off.
	dastProofReviewer, err := dastworkflowuc.NewProofReviewer(evidenceService, dastchecks.NewEvaluator(), dastactive.Verifier{})
	if err != nil {
		log.Error("dast proof reviewer init failed", "err", err)
		os.Exit(1)
	}
	dastFindings, err := dastworkflowuc.NewFindingPresenter(judgmentStore, dastProofReviewer)
	if err != nil {
		log.Error("dast finding presenter init failed", "err", err)
		os.Exit(1)
	}
	reportService.SetDASTProofs(dastFindings)
	exportService.SetDASTProofs(dastFindings)
	shownFindings := dastFindings.Reviewed(findingRepo)

	// Report builder formats: deterministic HTML/DOCX renderers consume the
	// same assembled document; PDF keeps its own typed maroto path.
	reportService.RegisterFormat(reportuc.FormatHTML, report.NewHTMLRenderer())
	reportService.RegisterFormat(reportuc.FormatDOCX, report.NewDOCXRenderer())
	// Engagement export/import: a portable bundle whose evidence chain is
	// re-verified on import (a tampered chain is rejected before any write).
	transferService, err := transferuc.NewService(repo, findingRepo, commentRepo, evidenceService, auditLog, clock, ids)
	if err != nil {
		log.Error("transfer service init failed", "err", err)
		os.Exit(1)
	}
	if vulnerabilityTransactions != nil {
		// An import writes an engagement, findings, comments, an append-only evidence chain and an audit
		// entry. One transaction keeps a failure anywhere from leaving an engagement without its record.
		transferService.SetTransactionRunner(vulnerabilityTransactions)
	}

	// VEX consume: apply client OpenVEX statements to findings (CRA-aligned).
	vexService, err := vexuc.NewService(repo, findingRepo, auditLog, clock)
	if err != nil {
		log.Error("vex service init failed", "err", err)
		os.Exit(1)
	}
	if aliasStore, ok := advisoryStore.(ports.AdvisoryAliasStore); ok {
		// A statement naming a CVE matches the finding reported under the GHSA whose record aliases it.
		vexService.SetAliasStore(aliasStore)
	}
	if vulnerabilityTransactions != nil {
		// One VEX document retires many findings. Without a transaction each retirement commits
		// on its own, so a failure part way through leaves some findings retired and the rest not.
		vexService.SetTransactionRunner(vulnerabilityTransactions)
	}
	if judgmentStore != nil {
		// Reconcile an imported/persisted not_affected against Synapse's own reachability judgment, so a
		// vendor assertion never suppresses a finding proved reachable (the apply-path twin of the export
		// guard). #1064 completes here: import AND reapply read the judgment winner, not just the finding
		// field (which for an SCA finding is a scope heuristic, never "reachable"). Independent of persistence.
		vexService.SetJudgments(judgmentStore)
	}
	// Persist imported VEX statements and re-apply them after a rescan resets findings to open (#1064).
	if vexStatementStore != nil {
		vexService.SetStatementStore(vexStatementStore)
		scaService.SetVEXReapplier(vexService)
	}

	// Recon orchestration: one shared execution guard, an argv-only
	// ToolRunner (timeout + output cap), a bounded worker pool replacing the P1 bare
	// goroutine, and an in-memory log broker for SSE. Live recon stays lab-only
	// behind each engagement's LiveReconEnabled flag.
	reconGuard, err := execution.NewGuard(repo, clock, auditLog)
	if err != nil {
		log.Error("recon guard init failed", "err", err)
		os.Exit(1)
	}
	var privateAuthorityHandler http.Handler
	var dastGrantAuthorityConfigured bool
	if cfg.EgressGrantAuthorityAddr != "" {
		seed, serr := signing.DecodeSeed(cfg.EgressGrantSigningSeed)
		if serr != nil {
			log.Error("egress grant signing seed invalid", "err", serr)
			os.Exit(1)
		}
		brokerSigner, serr := egressbroker.NewGrantSigner(seed)
		if serr != nil {
			log.Error("egress grant signer init failed", "err", serr)
			os.Exit(1)
		}
		grantSigner, serr := egressbroker.NewEgressGrantSigner(brokerSigner)
		if serr != nil {
			log.Error("egress grant signer adapter init failed", "err", serr)
			os.Exit(1)
		}
		grantService, serr := egressgrant.NewService(reconRunStore, repo, reconGuard, clock, recontools.Registry(), egresspolicy.Compiler{}, egressbroker.EgressGrantCanonicalizer{}, grantSigner)
		if serr != nil {
			log.Error("egress grant service init failed", "err", serr)
			os.Exit(1)
		}
		if cfg.CSPMEnabled {
			reader, ok := cloudRunStore.(ports.CloudRunAuthorizationReader)
			if !ok {
				log.Error("CSPM grant authority requires persisted execution metadata")
				os.Exit(1)
			}
			hosts := make(map[cloudposture.Provider][]string, len(cfg.CSPMProviders))
			for _, name := range cfg.CSPMProviders {
				hosts[cloudposture.Provider(strings.ToLower(strings.TrimSpace(name)))] = nil
			}
			for _, entry := range cfg.CSPMEgressHosts {
				name, host, valid := strings.Cut(entry, "=")
				provider := cloudposture.Provider(strings.ToLower(strings.TrimSpace(name)))
				if _, enabled := hosts[provider]; valid && enabled {
					hosts[provider] = append(hosts[provider], strings.TrimSpace(host))
				}
			}
			if serr = grantService.SetCSPM(reader, hosts); serr != nil {
				log.Error("CSPM grant authority init failed", "err", serr)
				os.Exit(1)
			}
		}
		if cfg.JudgmentsEnabled && cfg.DBDSN != "" {
			reader, ok := dastRunStore.(ports.DASTRunAuthority)
			if !ok {
				log.Error("DAST grant authority requires persisted run and approval custody")
				os.Exit(1)
			}
			if serr = grantService.SetDAST(reader); serr != nil {
				log.Error("DAST grant authority init failed", "err", serr)
				os.Exit(1)
			}
			dastGrantAuthorityConfigured = true
		}
		egressGrantHandler, serr := httpapi.NewEgressGrantHandler(cfg.EgressGrantIssuerToken, grantService)
		if serr != nil {
			log.Error("egress grant HTTP handler init failed", "err", serr)
			os.Exit(1)
		}
		privateMux := http.NewServeMux()
		privateMux.Handle(httpapi.EgressGrantPath, egressGrantHandler)
		privateAuthorityHandler = privateMux
	}
	logBroker := logstream.NewBroker(0)
	var reconRunner ports.ToolRunner
	var reconDispatcher reconuc.Dispatcher
	egressLive := false // set when the sandbox can kernel-enforce scope egress
	// Readiness the capability catalog cannot infer from switches: what this process saw
	// while wiring a subsystem. A key left out keeps the catalog default.
	capabilityObservations := map[string]capabilitiesuc.Observation{}
	observeCapability := func(key string, state capabilitiesuc.ReadinessState, reason string) {
		capabilityObservations[key] = capabilitiesuc.Observation{State: state, Reason: reason, ObservedAt: clock.Now()}
	}
	if toolExecution == config.ToolExecutionDispatchOnly {
		dispatchOnly := executionmode.DispatchOnly{}
		reconRunner = dispatchOnly
		reconDispatcher = dispatchOnly
		log.Info("recon execution adapters omitted from dispatch-only API")
	} else {
		reconPool := jobs.NewPool(cfg.ReconConcurrency, cfg.ReconQueueSize)
		defer reconPool.Shutdown(context.Background())
		reconDispatcher = reconPool
		// Select the tool runner: the bubblewrap sandbox when enabled, else the plain
		// argv ExecRunner. Fail closed if the sandbox is required but unavailable – never
		// silently run unsandboxed (mirrors the prod-signing-seed hardening).
		reconRunner = toolrunner.NewExecRunner(cfg.ReconTimeout, cfg.ReconMaxOutput)
		if cfg.SandboxEnabled {
			sb, serr := sandbox.NewRunner(cfg.ReconTimeout, cfg.ReconMaxOutput, cfg.SandboxMemMax, cfg.SandboxPidsMax)
			if serr != nil {
				log.Error("SYNAPSE_SANDBOX_ENABLED but the sandbox is unavailable – install bubblewrap or disable it", "err", serr)
				os.Exit(1)
			}
			observeCapability("sandbox", capabilitiesuc.ReadinessAvailable, "The sandbox runner passed its startup self-check in this API process.")
			reconRunner = sb
			sb.SetVault(credVault)                                      // resolve {{secret:NAME}} into the child env at exec time
			sb.SetBinaryRegistry(binregistry.New(cfg.ToolHashes, true)) // refuse a replaced recon tool binary (TOFU)
			// Egress enforcement: enable ONLY when the applier actually works here – it
			// needs CAP_NET_ADMIN + CAP_SYS_ADMIN, which an unprivileged API lacks. Probe and
			// degrade to network-isolated (still safe) rather than failing recon at runtime.
			if app, aerr := egressinfra.NewApplier(); aerr == nil {
				probeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				perr := app.Probe(probeCtx)
				cancel()
				if perr == nil {
					sb.SetEgress(app)
					sb.SetConnMonitor(ebpf.NewMonitor()) // per-run eBPF connect-log (best-effort)
					egressLive = true
					log.Info("recon sandbox enabled with KERNEL EGRESS enforcement (scope-restricted netns)")
				} else {
					log.Warn("sandbox egress not usable here (needs CAP_NET_ADMIN/SYS_ADMIN) – sandboxed recon runs network-ISOLATED; run capability-sensitive/live recon via synapse-worker", "err", perr)
				}
			} else {
				log.Warn("sandbox egress applier unavailable (no ip/iptables) – sandboxed recon runs network-isolated", "err", aerr)
			}
			if !sb.CgroupLimitsEnforced() {
				log.Warn("sandbox cgroup resource limits NOT enforced (no usable systemd-run --user)")
			}
		}
	}
	reconService, err := reconuc.NewService(reconGuard, reconRunner,
		reconRunStore, evidenceService, repo, logBroker, reconDispatcher, clock, ids, recontools.Registry(),
		cfg.ReconTimeout, cfg.ReconMaxOutput, cfg.ReconAllowCapabilitySensitive)
	if err != nil {
		log.Error("recon service init failed", "err", err)
		os.Exit(1)
	}
	// A refusal names the settings that fix it. This API only refuses a capability-sensitive
	// tool when it would run the tool itself; dispatch-only and queued runs are checked by the
	// worker that executes them.
	reconService.SetCapabilityRemediation("run recon on synapse-worker with SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only (or SYNAPSE_RECON_VIA_WORKER=true), or give this API SYNAPSE_SANDBOX_ENABLED=true with CAP_NET_ADMIN and CAP_SYS_ADMIN so its sandbox can enforce scoped egress")
	if egressLive {
		// with kernel egress enforcement available, recon runs sandboxed-live –
		// capability-sensitive tools are permitted (contained) and each run carries a
		// scope-derived egress policy.
		reconService.SetSandboxEnforcement(egresspolicy.Compile)
	}
	// The run lease is the liveness signal both stale sweepers read, so it is wired whenever
	// Postgres provides one. The queue branches below only decide who executes a run.
	if reconRunLock != nil {
		reconService.SetRunLock(reconRunLock)
		scaService.SetRunLock(reconRunLock)
	}
	var scaWorker *worker.Worker
	if toolExecution == config.ToolExecutionDispatchOnly {
		if reconQueue == nil {
			log.Error("dispatch-only execution requires the PostgreSQL durable queue")
			os.Exit(1)
		}
		reconService.SetQueue(reconQueue)
		scaService.SetQueue(reconQueue)
		log.Info("all untrusted tool execution deferred to synapse-worker")
	} else if cfg.ReconViaWorker {
		// Backward-compatible development posture: recon is durable while offline SCA
		// remains in an in-process worker. Explicit dispatch-only never starts this worker.
		if reconQueue != nil {
			reconService.SetQueue(reconQueue)
			scaService.SetQueue(reconQueue)
			scaWorker = worker.New(reconQueue, map[string]worker.Handler{
				scauc.ScanJobKind: scaJobHandler{svc: scaService},
			}, worker.Config{Visibility: cfg.ScanTimeout + time.Minute, MaxAttempts: 3}, log)
			enableAtomicSCACompletion(scaService, databasePool, reconQueue, log)
			log.Info("legacy durable execution enabled: recon via synapse-worker, SCA via in-process worker")
		} else {
			log.Warn("SYNAPSE_RECON_VIA_WORKER set but no Postgres queue (set SYNAPSE_DB_DSN) – running in-process")
		}
	}

	// Driving adapter.
	// Real operator identity: per-user API keys back attribution. The
	// env SYNAPSE_API_TOKEN seeds a bootstrap admin (id "operator") so existing
	// deployments keep authenticating and historical attribution stays valid.
	usersService, err := usersuc.NewService(userRepo, auditLog, clock, ids)
	if err != nil {
		log.Error("users service init failed", "err", err)
		os.Exit(1)
	}
	// The last-admin guard counts the roster and then writes, and every user mutation commits with
	// its audit record. Both need one transaction: PostgreSQL uses the tenant runner, and the
	// no-DSN stores use the in-memory runner, whose repositories register compensations.
	if vulnerabilityTransactions != nil {
		usersService.SetTransactionRunner(vulnerabilityTransactions)
	} else {
		usersService.SetTransactionRunner(memory.NewTenantTransactionRunner())
	}
	if err := usersService.EnsureBootstrapAdmin(context.Background(), cfg.APIToken); err != nil {
		log.Error("bootstrap admin seed failed", "err", err)
		os.Exit(1)
	}
	// Disabling a user revokes its browser sessions in the same transaction as the user write.
	usersService.SetIdentityStore(identityStore)
	auth := httpapi.NewAuthenticator(func(ctx context.Context, token string) (httpapi.Principal, error) {
		// The users service classifies the failure (invalid credential versus dependency outage)
		// and constructs the bootstrap principal explicitly from SYNAPSE_API_TOKEN.
		p, u, err := usersService.AuthenticatePrincipal(ctx, token)
		if err != nil {
			return httpapi.Principal{}, err
		}
		return controlPlanePrincipal(p, u), nil
	})
	// Audit read/verify use case: same signer as evidence, so the audit head is
	// origin-attested at parity with the evidence chain.
	auditService, err := audituc.NewService(auditReader)
	if err != nil {
		log.Error("audit service init failed", "err", err)
		os.Exit(1)
	}
	auditService.SetSigner(auditSigner)
	auditService.SetTimestamper(tsaClient, timestampStore)
	auditService.SetLogger(log)
	// Credential vault management: write-only secrets, audited sans value.
	credentialsService, err := credentialsuc.NewService(credVault, auditLog, clock)
	if err != nil {
		log.Error("credentials service init failed", "err", err)
		os.Exit(1)
	}
	approvalSvc, err := approval.NewService(approvalStore, auditLog, clock, agent.ApprovalMode(cfg.AgentApprovalMode), cfg.AgentApprovalTimeout)
	if err != nil {
		log.Error("approval service init failed", "err", err)
		os.Exit(1)
	}
	if vulnerabilityTransactions != nil {
		// A human's approve or deny and its audit record commit together, so an operator is
		// never told the decision failed while the agent acts on it.
		approvalSvc.SetTransactionRunner(vulnerabilityTransactions)
	}
	safetyGate, err := safety.NewGate(reconGuard, approvalSvc, evidenceService)
	if err != nil {
		log.Error("safety gate init failed", "err", err)
		os.Exit(1)
	}
	router := httpapi.NewRouter(log, auth, engService, scaService, aupService, findingsService, exportService, reportService, evidenceService, reconService, logBroker, transferService, auditService, vexService, usersService, credentialsService)
	router.SetDASTProofs(dastFindings)
	if cfg.InboundWebhooksEnabled {
		if databasePool == nil || reconQueue == nil || cfg.VaultMasterKey == "" {
			log.Error("inbound webhooks require PostgreSQL and SYNAPSE_VAULT_MASTER_KEY")
			os.Exit(1)
		}
		checkCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := postgres.CheckRLSRuntimeRole(checkCtx, databasePool)
		cancel()
		if err != nil {
			log.Error("inbound webhook runtime DB role cannot enforce tenant isolation", "err", err)
			os.Exit(1)
		}
		// Receipt and enqueue commit together before any source work starts.
		scaService.SetQueue(reconQueue)
		if toolExecution != config.ToolExecutionDispatchOnly && scaWorker == nil {
			scaWorker = worker.New(reconQueue, map[string]worker.Handler{
				scauc.ScanJobKind: scaJobHandler{svc: scaService},
			}, worker.Config{Visibility: cfg.ScanTimeout + time.Minute, MaxAttempts: 3}, log)
			enableAtomicSCACompletion(scaService, databasePool, reconQueue, log)
		}
		webhookRepository := postgres.NewInboundWebhookRepository(databasePool)
		githubWebhookReceiver := scmwebhookuc.NewService(integrationService, projectService)
		if err := githubWebhookReceiver.SetAdmin(
			webhookRepository, vaultCipher, auditLog, clock,
			postgres.NewTenantTransactionRunner(databasePool),
		); err != nil {
			log.Error("GitHub inbound webhook administration init failed", "err", err)
			os.Exit(1)
		}
		bitbucketReceiver, err := scmwebhookuc.NewBitbucketReceiver(integrationService, projectService, webhookRepository)
		if err != nil {
			log.Error("Bitbucket webhook receiver init failed", "err", err)
			os.Exit(1)
		}
		gitlabWebhookReceiver, err := scmwebhookuc.NewReceiver(integrationStore, projectService, webhookRepository, clock)
		if err != nil {
			log.Error("GitLab inbound webhook receiver init failed", "err", err)
			os.Exit(1)
		}
		providerReceiver, err := scmwebhookuc.NewProviderReceiver(githubWebhookReceiver, gitlabWebhookReceiver, bitbucketReceiver)
		if err != nil {
			log.Error("SCM inbound webhook receiver init failed", "err", err)
			os.Exit(1)
		}
		router.SetInboundWebhookPlane(webhookRepository, vaultCipher, providerReceiver)
		router.SetInboundWebhookAdmin(githubWebhookReceiver)
	}
	if cfg.OwnershipMode != "off" && cfg.OwnershipMode != "observe" && cfg.OwnershipMode != "enforce" {
		log.Error("SYNAPSE_OWNERSHIP_MODE must be off, observe or enforce")
		os.Exit(1)
	}
	if cfg.OwnershipMode != "off" && databasePool != nil {
		ownershipRepo, ownershipErr := postgres.NewOwnershipRepository(databasePool)
		if ownershipErr != nil {
			log.Error("ownership repository init failed", "err", ownershipErr)
			os.Exit(1)
		}
		ownershipService, ownershipErr := ownershipuc.NewService(ownershipRepo, ownershipRepo, findingRepo, postgres.NewTenantTransactionRunner(databasePool), auditLog, clock, ids, cfg.OwnershipMode, cfg.NotificationEnabled)
		if ownershipErr != nil {
			log.Error("ownership service init failed", "err", ownershipErr)
			os.Exit(1)
		}
		ownershipExecution, ownershipErr := postgres.NewOwnershipExecution(ownershipRepo, ids, clock)
		if ownershipErr != nil {
			log.Error("ownership execution init failed", "err", ownershipErr)
			os.Exit(1)
		}
		ownershipWorker, ownershipErr := ownershipuc.NewWorker(ownershipExecution, ownershipRepo, cfg.OwnershipMode, cfg.NotificationEnabled, log)
		if ownershipErr != nil {
			log.Error("ownership worker init failed", "err", ownershipErr)
			os.Exit(1)
		}
		ownershipService.SetRunStarter(ownershipWorker)
		ownershipService.SetDASTProofs(dastFindings)
		var ownershipReader ports.ToolRunner
		if scaSandbox != nil {
			ownershipReader = scaSandbox
		} else if toolExecution != config.ToolExecutionDispatchOnly {
			ownershipReader = toolrunner.NewExecRunner(15*time.Second, 3_000_001)
		}
		if ownershipErr := scaService.SetOwnershipSource(ownershipcapture.New(ownershipReader), ownershipRepo); ownershipErr != nil {
			log.Error("ownership capture init failed", "err", ownershipErr)
			os.Exit(1)
		}
		router.SetOwnership(ownershipService, cfg.OwnershipMode, "")
		findingsService.SetAssigneeWriter(ownershipService)
	} else if cfg.OwnershipMode != "off" {
		router.SetOwnership(nil, cfg.OwnershipMode, "postgres_required")
	} else {
		router.SetOwnership(nil, "off", "disabled")
	}
	// Tenant language and time zone (#1359), read by message templates and digests.
	var tenantSettingsStore ports.TenantSettingsStore = memory.NewTenantSettingsStore()
	if databasePool != nil {
		tenantSettingsStore = postgres.NewTenantSettingsStore(databasePool)
	}
	tenantSettingsService, err := tenancyuc.NewService(tenantSettingsStore, auditLog, clock)
	if err != nil {
		log.Error("tenant settings service init failed", "err", err)
		os.Exit(1)
	}
	router.SetTenantSettings(tenantSettingsService)
	var developmentTicketRunner *ticketruntime.Runner
	if cfg.TicketingEnabled {
		var store ports.TicketStore
		var policy ports.TicketPolicyReader
		if databasePool != nil {
			store, err = postgres.NewTicketStore(databasePool)
			policy = postgres.NewNotificationRepository(databasePool)
		} else {
			store, err = memory.NewTicketStore(repo.(*memory.EngagementRepository), findingRepo.(*memory.FindingRepository))
			if err == nil {
				store.(*memory.TicketStore).SetGroupAssetSources(assetStore, attackPathStore)
				policy, err = memory.NewTicketPolicyReader(repo)
			}
		}
		if err != nil {
			log.Error("ticket store init failed", "err", err)
			os.Exit(1)
		}
		workflow, ticketErr := ticketuc.NewWorkflow(store, integrationStore, integrationService, findingRepo, repo, policy, auditLog, ids, clock)
		if ticketErr != nil {
			log.Error("ticket workflow init failed", "err", ticketErr)
			os.Exit(1)
		}
		workflow.SetPublicBaseURL(cfg.EffectivePublicBaseURL())
		workflow.SetProjects(projectRepo)
		workflow.SetDASTProofs(dastFindings)
		workflow.SetAutoPushSourceAvailable(databasePool != nil && cfg.NotificationEnabled)
		workflow.SetSLAStore(slaStore)
		router.SetTicketing(workflow)
		if cfg.InboundWebhooksEnabled && databasePool != nil {
			hooks := postgres.NewInboundWebhookRepository(databasePool)
			workflow.SetInboundWebhookDeduper(hooks)
			admin, adminErr := ticketuc.NewWebhookAdmin(workflow, hooks, store.(ports.TicketInboundConfigurationStore), vaultCipher, postgres.NewTenantTransactionRunner(databasePool))
			if adminErr != nil {
				log.Error("Jira inbound webhook administration init failed", "err", adminErr)
				os.Exit(1)
			}
			router.SetJiraInboundWebhooks(admin, workflow)
		}
		if databasePool == nil {
			developmentTicketRunner, ticketErr = ticketruntime.New(workflow, repo.(ports.TenantLister), log)
			if ticketErr != nil {
				log.Error("development ticket runner init failed", "err", ticketErr)
				os.Exit(1)
			}
		}
	}
	var notificationService *notificationuc.Service
	var notificationErr error
	var userContactService *usercontacts.Service
	if databasePool != nil {
		router.SetAssigneeReviewReader(postgres.NewAssigneeReviewReader(databasePool))
		router.SetUserPickerReader(postgres.NewUserPickerReader(databasePool))
	}
	if cfg.NotificationEnabled {
		if databasePool == nil {
			log.Error("SYNAPSE_NOTIFICATIONS_ENABLED requires PostgreSQL")
			os.Exit(1)
		}
		if cfg.VaultMasterKey == "" {
			log.Error("SYNAPSE_NOTIFICATIONS_ENABLED requires SYNAPSE_VAULT_MASTER_KEY shared by API and worker")
			os.Exit(1)
		}
		if err := engService.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool), postgres.NewNotificationLifecycleFactsReader(databasePool)); err != nil {
			log.Error("engagement notification producers init failed", "err", err)
			os.Exit(1)
		}
		notificationLifecycleFacts := postgres.NewNotificationLifecycleFactsReader(databasePool)
		if err := evidenceService.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool), notificationLifecycleFacts); err != nil {
			log.Error("evidence notification producers init failed", "err", err)
			os.Exit(1)
		}
		if err := approvalSvc.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool), notificationLifecycleFacts, notificationLifecycleFacts); err != nil {
			log.Error("approval notification producers init failed", "err", err)
			os.Exit(1)
		}
		notificationRepository := postgres.NewNotificationRepository(databasePool)
		notificationRepository.EnableDestinationNotices()
		notificationRepository.SetEventProjector(notificationuc.NewEventBuilders())
		if err := findingsService.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool), postgres.NewNotificationFindingFactsReader(databasePool)); err != nil {
			log.Error("finding notification producers init failed", "err", err)
			os.Exit(1)
		}
		notificationService, notificationErr = notificationuc.NewService(notificationRepository, vaultCipher, nil, auditLog, clock, ids)
		if notificationErr != nil {
			log.Error("notification service init failed", "err", notificationErr)
			os.Exit(1)
		}
		notificationService.SetTransactionRunner(postgres.NewTenantTransactionRunner(databasePool))
		notificationService.SetSelfHostedChannelHosts(cfg.NotificationChatAllowedHosts)
		notificationService.SetSMTPAllowedHosts(cfg.NotificationSMTPAllowedHosts)
		notificationService.SetEmailSettingsStore(postgres.NewNotificationEmailSettingsStore(databasePool))
		notificationService.SetNotificationTXTResolver(net.DefaultResolver)
		notificationService.SetDisabledChannelTypes(disabledNotificationTypes)
		notificationService.SetTemplateStore(postgres.NewNotificationTemplateStore(databasePool))
		notificationService.SetTenantSettings(tenantSettingsStore)
		notificationService.SetFormatters(messageformat.Formatters())
		notificationService.SetBuiltinTemplates(notificationbuiltin.New())
		if base := cfg.EffectivePublicBaseURL(); base != "" {
			builder, linkErr := consolelink.NewBuilder(base)
			if linkErr != nil {
				log.Error("notification console link configuration invalid", "err", linkErr)
				os.Exit(1)
			}
			notificationService.SetConsoleLinkBuilder(builder)
		}
		// The template preview (#1372) renders against the published fixtures or the tenant's
		// recent events.
		notificationService.SetEventFixtures(eventschemas.Fixtures)
		notificationService.SetEventReader(notificationRepository)
		// Slack bot channels (#1383) are checked against the Slack Web API when they are saved, and
		// the channel form lists a bot's conversations. The client goes through the SSRF guard.
		notificationService.SetSlackWorkspace(slackapi.Workspace{Client: slackapi.New(safehttp.New(10*time.Second, false))})
		// Personal Slack and Teams messages link back to the console (#1419, #1420).
		notificationService.SetPublicBaseURL(cfg.EffectivePublicBaseURL())
		router.SetNotifications(notificationService)
		// The API still needs SMTP for contact verification and personal inbox mail.
		userContactService, notificationErr = usercontacts.NewService(postgres.NewUserContactStore(databasePool), userRepo, vaultCipher, notificationSender, ids, clock, usercontacts.DeriveVerifierKey(cfg.VaultMasterKey), cfg.NotificationSMTPHost != "" && cfg.NotificationSMTPFrom != "")
		if notificationErr != nil {
			log.Error("user contact service init failed", "err", notificationErr)
			os.Exit(1)
		}
		// Slack contacts (#1419) are checked against the tenant's Slack app when they are added.
		userContactService.SetSlack(notificationService)
		router.SetUserContacts(userContactService)
		inboxStore := postgres.NewInboxStore(databasePool)
		inboxService, inboxErr := inbox.NewService(inboxStore, clock)
		if inboxErr != nil {
			log.Error("personal inbox init failed", "err", inboxErr)
			os.Exit(1)
		}
		inboxService.SetMailer(notificationSender)
		// Tenant defaults for personal channels (#1418); Teams preferences need the operator's bot.
		inboxService.SetPersonalDefaults(inboxStore)
		inboxService.SetTeamsAvailable(cfg.TeamsBotEnabled())
		router.SetInbox(inboxService)
		if cfg.TeamsBotEnabled() {
			teamsHTTP := safehttp.New(10*time.Second, false)
			teamsService, teamsErr := teamslink.NewService(teamslink.Config{
				Bot:      teamsbot.New(teamsbot.Config{AppID: cfg.TeamsBotAppID, AppPassword: cfg.TeamsBotAppPassword, TenantID: cfg.TeamsBotTenantID}, teamsHTTP),
				Offers:   postgres.NewTeamsLinkOffers(databasePool),
				Contacts: postgres.NewUserContactStore(databasePool), Protector: vaultCipher, IDs: ids, Clock: clock,
				Key: teamslink.DeriveKey(cfg.VaultMasterKey), AcceptsServiceURL: teamsbot.ValidServiceURL,
				Formatter: messageformat.TeamsFormatter{}, PublicBaseURL: cfg.EffectivePublicBaseURL(),
			})
			if teamsErr != nil {
				log.Error("Microsoft Teams bot init failed", "err", teamsErr)
				os.Exit(1)
			}
			router.SetTeamsLink(teamsService, teamsbot.NewVerifier(cfg.TeamsBotAppID, teamsHTTP))
			log.Info("Microsoft Teams personal delivery ENABLED")
		}
		log.Info("tenant notification management ENABLED")
	}
	var siemService *siemuc.Service
	if databasePool != nil {
		siemRepository := postgres.NewSIEMRepository(databasePool)
		schema, siemErr := ocsf.New()
		if siemErr != nil {
			log.Error("siem schema init failed", "err", siemErr)
			os.Exit(1)
		}
		siemService, siemErr = siemuc.NewService(siemRepository, siemRepository, siemRepository, siemseal.Vault{Cipher: vaultCipher}, map[siem.Provider]ports.SIEMDriver{
			siem.ProviderSplunk:            splunk.New(5*time.Second, true),
			siem.ProviderElasticsearch:     elastic.New(5 * time.Second),
			siem.ProviderMicrosoftSentinel: sentinel.New(5 * time.Second),
			siem.ProviderSyslogTLS:         syslogtls.New(5 * time.Second),
		}, auditLog, clock, ids, schema)
		if siemErr != nil {
			log.Error("siem service init failed", "err", siemErr)
			os.Exit(1)
		}
		siemService.SetTransactions(postgres.NewTenantTransactionRunner(databasePool))
		if err := siemService.SetPublicBase(cfg.SIEMPublicBaseURL); err != nil {
			log.Error("siem public base URL is invalid", "err", err)
			os.Exit(1)
		}
		router.SetSIEM(siemService)
		log.Info("siem streams enabled")
	}
	router.SetIntegrations(integrationService)
	if summaries, ok := findingRepo.(ports.FindingSummaryReader); ok {
		router.SetFindingSummaries(summaries)
	}
	router.SetScanJobs(scanJobStore)
	if toolExecution == config.ToolExecutionDispatchOnly || scaWorker != nil {
		if reader, ok := scanJobStore.(ports.HostScanReader); ok {
			router.SetQueuedScans(reader)
		}
	}
	observerAwareBindings, err := responseobserverinfra.NewBindingResolver(telemetryTransportStore, responseObserverBindingStore, clock)
	if err != nil {
		log.Error("response-observer telemetry binding resolver init failed", "err", err)
		os.Exit(1)
	}
	router.SetScanRunHistory(scanRunService)
	coverageWindowSvc, err := coveragewindow.NewService(sensorStateStore, telemetryTransportStore, telemetryTransportStore, coverageWindowStore, clock)
	if err != nil {
		log.Error("coverage window service init failed", "err", err)
		os.Exit(1)
	}
	coverageReconciler, err := coveragewindow.NewReconciler(coverageWindowSvc, coveragewindow.DefaultInterval, coveragewindow.DefaultMaxAffectedWindows)
	if err != nil {
		log.Error("coverage window reconciler init failed", "err", err)
		os.Exit(1)
	}
	privacyPolicySvc, err := privacypolicy.NewService(privacyPolicyStore, auditLog, clock)
	if err != nil {
		log.Error("privacy policy service init failed", "err", err)
		os.Exit(1)
	}
	// #610/#611: privacy activation, telemetry batch commitment, signed gap revisions and signed
	// sensor state each commit their EXACT audit payload in the same tenant-local transaction as the
	// mutation itself, then deliver it into the hash-chained audit log and acknowledge. A crash between
	// commit and delivery leaves the intention pending, never lost, so state can never outrun mandatory
	// auditing. This reconciler is the recovery path for exactly those windows.
	tenantLister, tenantListerOK := repo.(fleetaudit.TenantLister)
	if !tenantListerOK {
		// Fail closed: without tenant enumeration there is no recovery path for an
		// obligation committed before a crash, and the process would keep admitting
		// fleet mutations whose audit entries could never be delivered.
		log.Error("fleet audit reconciliation requires tenant enumeration from the engagement repository – refusing to serve")
		os.Exit(1)
	}

	var agentSvc *fleetagentuc.Service
	var workSvc *fleetwork.Service
	var responseObserverSvc *responseobserveruc.Service
	if cfg.FleetEnabled {
		// SECURITY: a missing/short signer key fails startup closed rather than boot a forgeable
		// work-order signer (worksign.New rejects keys under 32 bytes).
		fleetSigner, signerErr := worksign.New([]byte(cfg.FleetSignerKey))
		if signerErr != nil {
			log.Error("fleet enabled but the work-order signer key is missing or too short - set SYNAPSE_FLEET_SIGNER_KEY (>=32 bytes)", "err", signerErr)
			os.Exit(1)
		}
		agentSvc, err = fleetagentuc.NewService(fleetAgentStore, auditLog, clock, ids)
		if err != nil {
			log.Error("fleet agent service init failed", "err", err)
			os.Exit(1)
		}
		workSvc, err = fleetwork.NewService(workOrderStore, fleetSigner, auditLog, clock, ids)
		if err != nil {
			log.Error("fleet work service init failed", "err", err)
			os.Exit(1)
		}
		workSvc.SetExecutionAuthorizer(reconGuard)
		agentSvc.SetWorkOrders(workOrderStore)
		responseObserverSvc, err = responseobserveruc.NewService(responseObserverBindingStore, fleetAgentStore, telemetryTransportStore, auditLog, clock)
		if err != nil {
			log.Error("response-observer assignment service init failed", "err", err)
			os.Exit(1)
		}
	}
	// The control worker builds the same graph from responsecompose (#1559 section 4).
	responseDeps := responsecompose.Deps{
		Gate: safetyGate, Store: responseStore, Verifications: responseVerificationStore, Timeline: endpointTimelineStore,
		Coverage: coverageWindowStore, Evidence: evidenceService, EvidencePublicKey: evidencePublicKey, SigningKeys: agentSigningKeyStore,
		Approvals: approvalSvc, Audit: auditLog, Clock: clock, VerificationTimeout: cfg.ResponseCommandTTL, HaltWriter: haltWriter,
		Fleet: responsecompose.Fleet{
			Agents: fleetAgentStore, Bindings: telemetryTransportStore, Observers: responseObserverBindingStore, AgentStaleAfter: cfg.FleetAgentStaleAfter,
		},
	}
	if cfg.ResponseExecutionEnabled {
		commandSigner, signerErr := responsekey.LoadSignerFile(cfg.ResponseCommandSigningKeyFile)
		if signerErr != nil {
			log.Error("response command signer init failed", "err", signerErr)
			os.Exit(1)
		}
		responseDeps.Live = &responsecompose.Live{
			Work: workSvc, Signer: commandSigner, CommandTTL: cfg.ResponseCommandTTL, PollInterval: cfg.ResponseExecutionPollInterval,
		}
		log.Warn("live fleet response execution ENABLED", "signing_key_id", commandSigner.PublicKey().KeyID)
	}
	if cfg.NotificationEnabled {
		responseDeps.Notifications = &responsecompose.Notifications{
			Transactions: postgres.NewTenantTransactionRunner(databasePool), Outbox: postgres.NewNotificationOutbox(databasePool),
			Facts: postgres.NewNotificationLifecycleFactsReader(databasePool),
		}
	}
	responseService, err := responsecompose.New(responseDeps)
	if err != nil {
		log.Error("governed response service init failed", "err", err)
		os.Exit(1)
	}
	// The control worker logs the same key id; a mismatch means the two derive different keys from
	// SYNAPSE_EVIDENCE_SIGNING_SEED and the worker rejects verification evidence this API attested.
	log.Info("governed response trusts evidence attestation key", "evidence_key_id", responsecompose.EvidenceKeyID(evidencePublicKey))
	var incidentResponseCoordinator *responseuc.IncidentCoordinator
	// Hoisted so the agent catalog can read incidents too; the read service itself stays the same instance
	// the operator surface uses, so the agent sees exactly what a human analyst sees.
	var agentIncidentSvc *incidentuc.Service
	var responseRunner *responseuc.ReconciliationRunner
	// In Postgres mode the fleet repositories share one fleet_audit_intents table. In memory mode each store owns a private map and must be swept
	// on its own.
	fleetAuditStores := []ports.FleetAuditIntentStore{privacyPolicyStore, telemetryTransportStore, sensorStateStore, responseVerificationStore, responseObserverBindingStore, detectionProvenanceStore}
	if cfg.DBDSN != "" {
		fleetAuditStores = []ports.FleetAuditIntentStore{privacyPolicyStore}
	}
	fleetAuditReconciler, ferr := fleetaudit.NewReconciler(fleetAuditStores, auditLog)
	if ferr != nil {
		log.Error("fleet audit reconciler init failed", "err", ferr)
		os.Exit(1)
	}
	fleetAuditRunner, err = fleetaudit.NewReconciliationRunner(tenantLister, fleetAuditReconciler, log)
	if err != nil {
		log.Error("fleet audit reconciliation runner init failed", "err", err)
		os.Exit(1)
	}
	// DAST route registration below and the catalog's DAST operations read the same conditions,
	// so the console never offers a DAST action whose route this process did not register.
	dastWiring := capabilitiesuc.DASTWiring{
		Judgments:       cfg.JudgmentsEnabled,
		EgressEnforced:  egressLive,
		DispatchOnly:    toolExecution == config.ToolExecutionDispatchOnly,
		DurableVerifier: reconQueue != nil && dastGrantAuthorityConfigured,
	}
	router.SetCoverageWindowReader(coverageWindowStore)
	router.SetPrivacyPolicyService(privacyPolicySvc)
	if cfg.OIDCEnabled {
		provider, oidcErr := oidcadapter.New(context.Background(), oidcadapter.Config{
			Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
			RedirectURL: cfg.OIDCRedirectURL,
		})
		if oidcErr != nil {
			log.Error("OIDC provider initialization failed", "err", oidcErr)
			os.Exit(1)
		}
		identityService, oidcErr := identityuc.NewService(identityStore, oidcadapter.NewSecretProtector(vaultCipher), clock, ids)
		if oidcErr != nil {
			log.Error("OIDC identity service initialization failed", "err", oidcErr)
			os.Exit(1)
		}
		oidcService, oidcErr := identitybff.NewService(provider, identityService, identityStore, userRepo, clock, ids, identitybff.Config{
			TenantID: shared.ID(cfg.OIDCTenantID), TransactionTTL: cfg.OIDCTransactionTTL, SessionTTL: cfg.OIDCSessionTTL,
		})
		if oidcErr != nil {
			log.Error("OIDC BFF initialization failed", "err", oidcErr)
			os.Exit(1)
		}
		if userContactService != nil {
			oidcService.SetVerifiedEmailImporter(userContactService)
		}
		// Operator-approved subject linking uses the issuer exactly as the provider verifies it.
		linkIssuer, oidcErr := oidcadapter.NormalizeIssuer(cfg.OIDCIssuer)
		if oidcErr == nil {
			oidcErr = usersService.SetOIDCLinking(linkIssuer, shared.ID(cfg.OIDCTenantID))
		}
		if oidcErr != nil {
			log.Error("OIDC identity linking initialization failed", "err", oidcErr)
			os.Exit(1)
		}
		httpOIDCService, oidcErr := httpapi.NewOIDCService(
			func(ctx context.Context) (httpapi.OIDCAuthorization, error) {
				result, err := oidcService.Begin(ctx)
				return httpapi.OIDCAuthorization{URL: result.URL, Nonce: result.Nonce}, err
			},
			func(ctx context.Context, state, code, nonce string) (httpapi.OIDCSession, error) {
				result, err := oidcService.Complete(ctx, state, code, nonce)
				return httpapi.OIDCSession{Token: result.Token, CSRFToken: result.CSRFToken, Principal: oidcHTTPPrincipal(result.Principal)}, err
			},
			func(ctx context.Context, token string) (httpapi.OIDCSession, error) {
				result, err := oidcService.Discover(ctx, token)
				return httpapi.OIDCSession{Token: result.Token, CSRFToken: result.CSRFToken, Principal: oidcHTTPPrincipal(result.Principal)}, err
			},
			func(ctx context.Context, token, csrf string, unsafe bool) (httpapi.OIDCPrincipal, error) {
				result, err := oidcService.Authenticate(ctx, token, csrf, unsafe)
				return oidcHTTPPrincipal(result), err
			},
			oidcService.Logout,
		)
		if oidcErr != nil {
			log.Error("OIDC HTTP service initialization failed", "err", oidcErr)
			os.Exit(1)
		}
		router.SetOIDC(httpOIDCService, cfg.OIDCFrontendURL)
	}
	if err := wireEnterpriseIdentity(cfg, router, auth, databasePool, vaultCipher, notificationSender, clock, ids, usersService.BootstrapCredentialID()); err != nil {
		log.Error("enterprise identity initialization failed", "err", err)
		os.Exit(1)
	}
	router.SetReadinessChecks(readinessChecks)
	if slaService != nil {
		router.SetSLA(slaService)
	}
	// Metrics stay off by default and, when enabled, are exposed only on the separate
	// loopback-by-default listener (never bearer-protected, never instrumented itself).
	var metrics *observability.Collectors
	var httpObserver httpapi.HTTPObserver // kept as a nil INTERFACE unless metrics is built
	if cfg.MetricsEnabled {
		queueReader, ok := vulnerabilityQueue.(ports.AggregateJobQueueStatsReader)
		if !ok {
			log.Error("metrics enabled but the configured job queue does not support aggregate stats")
			os.Exit(1)
		}
		metrics = observability.New(queueReader, postgres.NewPoolStatsSource(databasePool))
		if cfg.NotificationEnabled {
			metrics.EnableNotifications()
		}
		httpObserver = metrics
		scaService.SetObserver(metrics)
		integrationService.SetObserver(metrics)
		if !metricsAddrIsLoopback(cfg.MetricsAddr) {
			log.Warn("metrics listener is bound to a non-loopback address; it is unauthenticated and exposes aggregate operational metrics to anything that can reach it", "addr", cfg.MetricsAddr)
		}
	}
	router.SetObservability(cfg.AccessLogEnabled, httpObserver)
	router.SetAssessmentLifecycleRollout(cfg.AssessmentLifecycleReadForTenant, cfg.AssessmentLifecycleUIForTenant)
	var snapshotService *snapshotuc.Service
	if cfg.AssessmentSnapshotEnabled {
		snapshotService, err = snapshotuc.NewService(assessmentSnapshotStore, assessmentCycleStore, repo, provenanceStore, assessmentCycleTransactions, ids, clock, auditLog)
		if err != nil {
			log.Error("assessment snapshot service init failed", "err", err)
			os.Exit(1)
		}
		snapshotService.SetScanJobStore(scanJobStore)
	}
	if cfg.AssessmentShadowEnabled {
		var lineageObserver ports.FindingLineageObserver
		if metrics != nil {
			lineageObserver = metrics
		}
		lineageService, lineageErr := lineageuc.NewService(findingLineageStore, assessmentCycleTransactions, auditLog, clock, ids, lineageObserver)
		if lineageErr != nil {
			log.Error("finding lineage service init failed", "err", lineageErr)
			os.Exit(1)
		}
		shadowProjector, shadowErr := lineageuc.NewShadowProjector(lineageService, assessmentCycleStore, assessmentSnapshotStore, findingRepo, cfg.AssessmentShadowForTenant)
		if shadowErr != nil {
			log.Error("finding lineage shadow projector init failed", "err", shadowErr)
			os.Exit(1)
		}
		if evidenceStore, ok := provenanceStore.(ports.ScanRunEvidenceStore); ok {
			shadowProjector.SetNativeEvidence(evidenceStore, provenanceStore)
		}
		if err := findingsService.SetLifecycleShadow(assessmentCycleTransactions, shadowProjector, cfg.AssessmentShadowForTenant); err != nil {
			log.Error("manual finding lineage shadow init failed", "err", err)
			os.Exit(1)
		}
		if err := exploitationService.SetLifecycleShadow(assessmentCycleTransactions, shadowProjector, cfg.AssessmentShadowForTenant, repo); err != nil {
			log.Error("offensive finding lineage shadow init failed", "err", err)
			os.Exit(1)
		}
		snapshotService.SetFinalizationObserver(shadowProjector)
		comparisonVerification, verificationErr := comparisonuc.NewRetestVerificationReader(findingLineageStore, assessmentSnapshotStore, retestRepo)
		if verificationErr != nil {
			log.Error("assessment comparison verification reader init failed", "err", verificationErr)
			os.Exit(1)
		}
		assessmentComparisonService, err = comparisonuc.NewService(assessmentComparisonStore, assessmentSnapshotStore, assessmentCycleStore, findingLineageStore, assessmentCycleTransactions, auditLog, clock, ids, comparisonVerification, nil)
		if err != nil {
			log.Error("assessment comparison service init failed", "err", err)
			os.Exit(1)
		}
		if metrics != nil {
			assessmentComparisonService.SetObserver(metrics)
		}
		assessmentComparisonService.SetAPIStores(assessmentCycleRequests, vulnerabilityQueue, lineageService)
		shadowSnapshotService, shadowErr := snapshotuc.NewService(assessmentSnapshotStore, assessmentCycleStore, repo, provenanceStore, assessmentCycleTransactions, ids, clock, auditLog)
		if shadowErr != nil {
			log.Error("assessment lifecycle shadow snapshot writer init failed", "err", shadowErr)
			os.Exit(1)
		}
		shadowSnapshotService.SetFinalizationObserver(shadowProjector)
		shadowCoordinator, shadowErr := lifecycleuc.NewShadowCoordinator(assessmentCycleStore, assessmentSnapshotStore, shadowSnapshotService, assessmentComparisonService, cfg.AssessmentShadowForTenant)
		if shadowErr != nil {
			log.Error("assessment lifecycle shadow coordinator init failed", "err", shadowErr)
			os.Exit(1)
		}
		scaService.SetScanRunObserver(shadowCoordinator)
		if cfg.AssessmentLifecycleReadEnabled {
			router.SetAssessmentComparisons(assessmentComparisonService)
		}
		if cfg.AssessmentClosureEnabled {
			closureDecisionReader, err = cycleuc.NewClosureDecisionReader(findingLineageStore, assessmentSnapshotStore, retestRepo, slaStore)
			if err != nil {
				log.Error("assessment closure decision reader init failed", "err", err)
				os.Exit(1)
			}
			assessmentClosureReportService, err = cycleuc.NewClosureReportService(assessmentCycleStore, assessmentCycleStore, assessmentSnapshotStore, assessmentComparisonStore, closureDecisionReader, auditLog)
			if err != nil {
				log.Error("assessment closure report service init failed", "err", err)
				os.Exit(1)
			}
			if metrics != nil {
				assessmentClosureReportService.SetObserver(metrics)
			}
		}
		log.Info("assessment lifecycle shadow writers configured", "tenant_count", len(cfg.AssessmentShadowTenants))
	}
	if databasePool != nil {
		if closureDecisionReader == nil {
			closureDecisionReader, err = cycleuc.NewClosureDecisionReader(findingLineageStore, assessmentSnapshotStore, retestRepo, slaStore)
			if err != nil {
				log.Error("document closure decision reader init failed", "err", err)
				os.Exit(1)
			}
		}
		if assessmentClosureReportService == nil {
			assessmentClosureReportService, err = cycleuc.NewClosureReportService(assessmentCycleStore, assessmentCycleStore, assessmentSnapshotStore, assessmentComparisonStore, closureDecisionReader, auditLog)
			if err != nil {
				log.Error("document closure report service init failed", "err", err)
				os.Exit(1)
			}
		}
		documentStore, documentErr := postgres.NewDocumentStore(databasePool)
		if documentErr != nil {
			log.Error("document store init failed", "err", documentErr)
			os.Exit(1)
		}
		documentAuthority, documentErr := postgres.NewDocumentAuthorityReader(databasePool)
		if documentErr != nil {
			log.Error("document authority init failed", "err", documentErr)
			os.Exit(1)
		}
		documentSourcePolicy, documentErr := postgres.NewDocumentSourceReleaseReader(databasePool)
		if documentErr != nil {
			log.Error("document source policy init failed", "err", documentErr)
			os.Exit(1)
		}
		documentArtifacts, documentErr := docpublishuc.NewArtifactBuilder(repo, reportService, assessmentCycleStore, assessmentCycleStore, assessmentClosureReportService, projectService, reportRenderer)
		if documentErr != nil {
			log.Error("document artifact builder init failed", "err", documentErr)
			os.Exit(1)
		}
		documentArtifacts.SetEvidenceProvider(evidenceService)
		documentArtifacts.SetEvidenceIntegrityProvider(scaService)
		if cfg.NotificationEnabled {
			if err := assessmentClosureReportService.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool)); err != nil {
				log.Error("assessment closure report notification producers init failed", "err", err)
				os.Exit(1)
			}
		}
		documentService, documentErr := docpublishuc.NewService(documentStore, integrationStore, integrationService, documentArtifacts, documentAuthority, documentSourcePolicy, auditLog, ids, clock)
		if documentErr != nil {
			log.Error("document publishing service init failed", "err", documentErr)
			os.Exit(1)
		}
		if cfg.NotificationEnabled {
			if err := documentService.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool)); err != nil {
				log.Error("document publication notification producers init failed", "err", err)
				os.Exit(1)
			}
		}
		router.SetDocumentPublishing(documentService)
		if notificationService != nil {
			documentSchedules, scheduleErr := docpublishuc.NewScheduleService(docpublishuc.ScheduleDependencies{
				Store: documentStore, Authority: documentAuthority, ReportPolicy: documentSourcePolicy,
				Integrations: integrationStore, Projects: projectRepo,
				Artifacts: documentArtifacts, Channels: postgres.NewNotificationRepository(databasePool),
				EmailConfig: notificationService, EmailSender: notificationSender,
				Publisher: documentService, Executor: documentService,
				Audit: auditLog, IDs: ids, Clock: clock, PublicBaseURL: cfg.EffectivePublicBaseURL(),
			})
			if scheduleErr != nil {
				log.Error("document schedule service init failed", "err", scheduleErr)
				os.Exit(1)
			}
			if cfg.NotificationEnabled {
				if scheduleErr := documentSchedules.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool)); scheduleErr != nil {
					log.Error("document schedule notification producers init failed", "err", scheduleErr)
					os.Exit(1)
				}
			}
			documentScheduleHistory, scheduleErr := docpublishuc.NewScheduleHistoryService(documentStore, documentStore)
			if scheduleErr != nil {
				log.Error("document schedule history init failed", "err", scheduleErr)
				os.Exit(1)
			}
			router.SetDocumentScheduling(documentSchedules, ids)
			router.SetDocumentScheduleHistory(documentScheduleHistory)
			log.Info("document schedule admission enabled", "persistence", "postgres")
		}
		log.Info("document publishing enabled", "persistence", "postgres")
	}
	vulnerabilityRollout, err := vulnerabilityrollout.New(vulnerabilityrollout.Config{
		ProviderSync: cfg.VulnerabilityProviderSyncEnabled, OccurrenceWrites: cfg.VulnerabilityOccurrenceWritesEnabled,
		FindingProjection: cfg.VulnerabilityFindingProjectionEnabled, Actions: cfg.VulnerabilityActionsEnabled,
		Notifications: cfg.VulnerabilityNotificationsEnabled, DryRun: cfg.VulnerabilityDryRunEnabled,
		TenantAllowlist: cfg.VulnerabilityTenantAllowlist,
	})
	if err != nil {
		log.Error("vulnerability rollout init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityRegistry := vulnerabilitymonitor.NewRegistry()
	vulnerabilityRegistry.AllowPrivateNetworkSources(cfg.VulnerabilitySourceAllowPrivateNetwork)
	if err := vulnerabilityprovider.RegisterAll(vulnerabilityRegistry, vulnerabilityprovider.Dependencies{
		LookupCanonical: vulnerabilityMaterializer.GetCanonical,
		CurrentRecords:  vulnerabilityMaterializer.CurrentSourceRecordIDs,
		ResolveSecret: func(ctx context.Context, reference string) ([]byte, error) {
			// Feed provider keys live under the default tenant's operator namespace (engagement id
			// "default"); a feed sync runs outside any tenant request, so it binds that tenant here.
			return credVault.Resolve(shared.WithTenant(ctx, shared.DefaultTenant), shared.DefaultTenant, reference)
		},
	}); err != nil {
		log.Error("vulnerability provider registry init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityMonitor, err := vulnerabilitymonitor.NewService(vulnerabilitySourceStore, vulnerabilityRunStore, vulnerabilityMaterializer, vulnerabilityRegistry, clock)
	if err != nil {
		log.Error("vulnerability monitor init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityMonitor.SetRollout(vulnerabilityRollout)
	vulnerabilitySourceService, err := vulnerabilitysourceuc.NewService(vulnerabilitySourceStore, vulnerabilityRegistry, auditLog, clock, ids)
	if err != nil {
		log.Error("vulnerability source service init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilitySourceService.AllowPrivateNetworkSources(cfg.VulnerabilitySourceAllowPrivateNetwork)
	vulnerabilityProjection, err := vulnerabilityprojection.NewService(findingRepo)
	if err != nil {
		log.Error("vulnerability finding projection init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityProjection.SetWorkflowSources(vulnerabilityOccurrences, vulnerabilityAssessments)
	vulnerabilityEvaluator, err := vulnerabilityevaluation.NewService(vulnerabilityMaterializer, vulnerabilityAssessments, vulnerabilityProjection, clock)
	if err != nil {
		log.Error("vulnerability evaluation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityEvaluator.SetActionStore(vulnerabilityActions)
	vulnerabilityEvaluator.SetRollout(vulnerabilityRollout)
	if slaService != nil {
		vulnerabilityEvaluator.SetSLAAssessor(slaService)
		if judgmentStore != nil {
			// Fold the authoritative reachability verdict into the SLA urgency score (D4.5). The reader
			// returns empty (neutral) until reachability judgments exist, so this is safe with judgments off.
			vulnerabilityEvaluator.SetReachabilityReader(judgmentStore)
		}
	}
	vulnerabilityActionService, err := vulnerabilityactionuc.NewService(vulnerabilityActions, auditLog, clock)
	if err != nil {
		log.Error("vulnerability action service init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityAdvisoryCorrelation, err := vulnerabilitycorrelation.NewService(vulnerabilityInventory, vulnerabilityMaterializer, vulnerabilityOccurrences)
	if err != nil {
		log.Error("vulnerability advisory correlation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityAdvisoryCorrelation.SetEvaluator(vulnerabilityEvaluator, clock)
	vulnerabilityAdvisoryCorrelation.SetTransactionRunner(vulnerabilityTransactions)
	vulnerabilityAdvisoryCorrelation.SetRollout(vulnerabilityRollout)
	vulnerabilityReconciliationEngagements, ok := repo.(ports.VulnerabilityReconciliationEngagementStore)
	if !ok {
		log.Error("engagement repository does not support vulnerability reconciliation traversal")
		os.Exit(1)
	}
	vulnerabilityAdvisoryCorpus, ok := vulnerabilityMaterializer.(ports.AdvisoryCorpusStore)
	if !ok {
		log.Error("advisory materializer does not support vulnerability reconciliation traversal")
		os.Exit(1)
	}
	vulnerabilityOccurrenceReconciliation, ok := vulnerabilityOccurrences.(ports.VulnerabilityOccurrenceReconciliationStore)
	if !ok {
		log.Error("vulnerability occurrence store does not support reconciliation retirement")
		os.Exit(1)
	}
	vulnerabilityEvaluationCheckpoints, ok := vulnerabilityMaterializer.(ports.AdvisoryEvaluationCheckpointStore)
	if !ok {
		log.Error("advisory materializer does not support evaluation checkpoints")
		os.Exit(1)
	}
	vulnerabilityAdvisoryRead, ok := vulnerabilityMaterializer.(ports.VulnerabilityAdvisoryReadStore)
	if !ok {
		log.Error("advisory materializer does not support vulnerability read queries")
		os.Exit(1)
	}
	vulnerabilityOccurrenceRead, ok := vulnerabilityOccurrences.(ports.VulnerabilityOccurrenceReadStore)
	if !ok {
		log.Error("vulnerability occurrence store does not support read queries")
		os.Exit(1)
	}
	vulnerabilityRiskRead, ok := vulnerabilityAssessments.(ports.VulnerabilityRiskReadStore)
	if !ok {
		log.Error("vulnerability assessment store does not support read queries")
		os.Exit(1)
	}
	vulnerabilityTransitionRead, ok := vulnerabilityActions.(ports.VulnerabilityTransitionReadStore)
	if !ok {
		log.Error("vulnerability action store does not support transition reads")
		os.Exit(1)
	}
	vulnerabilitySyncRunRead, ok := vulnerabilityRunStore.(ports.VulnerabilitySyncRunReadStore)
	if !ok {
		log.Error("vulnerability sync run store does not support read queries")
		os.Exit(1)
	}
	vulnerabilityRead, err := vulnerabilityinteluc.NewService(vulnerabilityMaterializer, vulnerabilityAdvisoryRead, vulnerabilityEvaluationCheckpoints, vulnerabilityOccurrences, vulnerabilityOccurrenceRead, vulnerabilityAssessments, vulnerabilityRiskRead, vulnerabilityTransitionRead, vulnerabilitySyncRunRead, vulnerabilityQueue)
	if err != nil {
		log.Error("vulnerability read model init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityReconciliation, err := vulnerabilityreconciliation.NewService(vulnerabilityReconcileRuns, vulnerabilityReconciliationEngagements, vulnerabilityAdvisoryCorpus, vulnerabilityMaterializer, vulnerabilityOccurrenceReconciliation, vulnerabilityAdvisoryCorrelation, vulnerabilityEvaluationCheckpoints, 0)
	if err != nil {
		log.Error("vulnerability reconciliation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityReconciliation.SetRollout(vulnerabilityRollout)
	vulnerabilityReconciliation.SetInventoryStore(vulnerabilityInventory)
	if cfg.VulnerabilityInlineWorkerEnabled && databasePool != nil {
		// PostgreSQL execution is lease-protected in the standalone worker. Inline mode must preserve the
		// same single-run guarantee; otherwise the monitor correctly fails closed when it consumes a job.
		vulnerabilityMonitor.SetRunLock(postgres.NewLeaseRunLock(databasePool, ids.NewID().String(), cfg.ReconTimeout+time.Minute))
		vulnerabilityReconciliation.SetRunLock(postgres.NewLeaseRunLock(databasePool, ids.NewID().String(), cfg.ReconTimeout+time.Minute))
	}
	vulnerabilitySBOMCorrelation, err := vulnerabilitycorrelation.NewSBOMReconciler(vulnerabilityInventory, vulnerabilityAdvisoryStore, vulnerabilityMaterializer, vulnerabilityOccurrences)
	if err != nil {
		log.Error("vulnerability SBOM correlation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilitySBOMCorrelation.SetEvaluator(vulnerabilityEvaluator, clock)
	vulnerabilitySBOMCorrelation.SetTransactionRunner(vulnerabilityTransactions)
	vulnerabilitySBOMCorrelation.SetRollout(vulnerabilityRollout)
	vulnerabilityRuntime, err := vulnerabilityruntime.NewCoordinator(repo.(ports.VulnerabilityReconciliationTenantStore), repo, vulnerabilityAdvisoryCorrelation, vulnerabilitySBOMCorrelation, vulnerabilityEvaluationCheckpoints, clock)
	if err != nil {
		log.Error("vulnerability runtime init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityRuntime.SetAdvisoryRunStarter(vulnerabilityReconciliation)
	vulnerabilityInventoryWork, ok := vulnerabilityInventory.(ports.InventoryWorkStore)
	if !ok {
		log.Error("vulnerability inventory store does not support durable work")
		os.Exit(1)
	}
	vulnerabilityRuntime.SetInventoryWorkStore(vulnerabilityInventoryWork)
	vulnerabilityMonitor.SetReconciler(vulnerabilityRuntime)
	scaService.SetVulnerabilityReconciler(vulnerabilityRuntime)
	router.SetVulnerabilityIntelligence(vulnerabilitySourceService, vulnerabilityMonitor)
	router.SetVulnerabilityReconciliation(vulnerabilityReconciliation)
	router.SetVulnerabilityAudit(auditLog)
	router.SetVulnerabilityReadModel(vulnerabilityRead)
	router.SetVulnerabilityActions(vulnerabilityActionService)
	if shouldStartVulnerabilityWorker(cfg) {
		handlers := map[string]worker.Handler{
			vulnerabilitymonitor.JobKind:   vulnerabilitySyncJobHandler{svc: vulnerabilityMonitor},
			vulnerabilityreconcile.JobKind: vulnerabilityReconcileJobHandler{svc: vulnerabilityReconciliation},
		}
		// Preserve the historical in-memory single-process worker. PostgreSQL inline mode is intentionally
		// narrower: it consumes only data-only vulnerability jobs and cannot claim scan/integration work that
		// belongs to the separately sandboxed worker topology.
		if cfg.DBDSN == "" {
			handlers[integrationuc.JobKind] = integrationJobHandler{svc: integrationService}
			if assessmentComparisonService != nil {
				handlers[comparisonuc.JobKind] = assessmentComparisonJobHandler{svc: assessmentComparisonService}
			}
			if assessmentClosureReportService != nil {
				handlers[cycleuc.AssessmentClosureReportJobKind] = assessmentClosureReportJobHandler{svc: assessmentClosureReportService}
			}
		} else {
			log.Info("vulnerability inline worker ENABLED", "handlers", "vulnerability-sync,vulnerability-reconcile")
		}
		vulnerabilityWorker = worker.New(vulnerabilityQueue, handlers, worker.Config{Visibility: 2 * time.Minute, Poll: 100 * time.Millisecond, MaxAttempts: 3}, log)
	}
	router.SetAITriageReviews(aiTriageReviewService)
	projectService.SetScanner(scaService)
	bitbucketCommits, err := bitbucketintegration.NewCommitResolver(scmConnectorStore)
	if err != nil {
		log.Error("configure Bitbucket commit resolution", "error", err)
		os.Exit(1)
	}
	projectService.SetBitbucketCommitResolver(bitbucketCommits)
	scaService.SetProjectSourceProjects(projectRepo)
	scaService.SetProjectAnalysisRecorder(projectService)
	scaService.SetProjectAnalysisCompletionTimeout(cfg.ProjectAnalysisCompletionTimeout)
	projectService.SetProjectAnalysisCompletionTimeout(cfg.ProjectAnalysisCompletionTimeout)
	scaService.SetLogger(log)
	// Captured source is written where SYNAPSE_PROJECT_SOURCE_STORE says and read from whichever backend
	// each analysis records, so captures stay readable across a move (#1559 section 3).
	sourceStores, sourceErr := projectcompose.NewSourceStores(cfg, sourceObjects, true)
	if sourceErr != nil {
		log.Error("project source store init failed", "err", sourceErr)
		os.Exit(1)
	}
	projectService.SetSourceArtifactStore(sourceStores.Writer)
	for _, reader := range sourceStores.Readers {
		projectService.AddSourceArtifactReader(reader)
	}
	scaService.SetProjectSourceArtifactStore(sourceStores.Writer)
	scaService.SetProjectComparisonSource(&gitdiff.ComparisonSource{})
	if cfg.ProjectSourceRetention > 0 {
		// The object sweep lists every capture, so startup does not wait for it.
		for _, reader := range sourceStores.Readers {
			reader := reader
			// topology: exempt=one-shot startup retention sweep of captured source; no loop
			go func() {
				if err := reader.CleanupExpired(context.Background(), time.Now().Add(-cfg.ProjectSourceRetention)); err != nil {
					log.Warn("source artifact retention cleanup failed", "backend", reader.Backend(), "err", err)
				}
			}()
		}
	}
	log.Info("immutable project source capture ENABLED", "store", sourceStores.Writer.Backend(), "retention", cfg.ProjectSourceRetention)
	router.SetProjects(projectService)
	// Source-control connectors: tenant-scoped git-host + PAT bindings so a server-initiated scan can
	// clone a PRIVATE repository. The same store is the acquirer's clone-time credential resolver.
	if scmConnectorStore != nil {
		connectorSvc, connErr := scmconnectoruc.NewService(scmConnectorStore, ids, clock)
		if connErr != nil {
			log.Error("source-control connector service init failed", "err", connErr)
			os.Exit(1)
		}
		// A connector's self-hosted API base (GHES, self-managed GitLab) must be on the operator's
		// integration host allowlist, the same rules the decorator re-checks on every call.
		connectorSvc.SetSelfHostedRules(integrationRules)
		router.SetConnectors(connectorSvc)
		log.Info("source-control connectors ENABLED (manage at /api/v1/connectors; private-repo clone auth)")
	}
	router.SetQualityGates(qualityGateService)
	router.SetLocalTargetCheck(targetFloor.CheckLocal)
	engService.SetLocalScopeCheck(targetFloor.CheckLocalScope)
	transferService.SetLocalScopeCheck(targetFloor.CheckLocalScope)
	router.SetQualityProfiles(qualityProfileService)
	if memoryAssets, ok := assetStore.(*memory.AssetStore); ok {
		memoryAssets.SetEngagementRepository(repo)
	}
	businessAssetStore, ok := assetStore.(ports.BusinessAssetRepository)
	if !ok {
		log.Error("asset repository does not support business Asset Management")
		os.Exit(1)
	}
	businessAssetService, err := businessassetuc.NewService(businessAssetStore, shownFindings, importedFindingStore, judgmentStore, retestRepo, auditLog, clock, ids)
	if err != nil {
		log.Error("business asset service init failed", "err", err)
		os.Exit(1)
	}
	businessAssetService.SetAssessmentCycleReader(assessmentCycleStore)
	router.SetBusinessAssets(businessAssetService)
	if cfg.AssessmentCycleAPIEnabled || cfg.AssessmentCycleDualWriteEnabled {
		cycleService, cycleErr := cycleuc.NewService(assessmentCycleStore, repo, businessAssetStore, projectRepo, assessmentCycleTransactions, ids, clock, auditLog)
		if cycleErr != nil {
			log.Error("assessment cycle service init failed", "err", cycleErr)
			os.Exit(1)
		}
		cycleAPI, cycleErr := cycleuc.NewAPIService(cycleService, assessmentCycleStore, assessmentCycleRequests, engService, assessmentCycleTransactions, clock, auditLog)
		if cycleErr != nil {
			log.Error("assessment cycle API init failed", "err", cycleErr)
			os.Exit(1)
		}
		if assessmentComparisonService != nil {
			relationshipTokenKey := make([]byte, 32)
			if cfg.MeasureCursorSecret != "" {
				digest := sha256.Sum256([]byte("synapse:assessment-relationship-preview:v1\x00" + cfg.MeasureCursorSecret))
				relationshipTokenKey = digest[:]
			} else if _, keyErr := rand.Read(relationshipTokenKey); keyErr != nil {
				log.Error("assessment relationship preview key generation failed", "err", keyErr)
				os.Exit(1)
			}
			if cycleErr := cycleAPI.SetRelationshipChangeDependencies(assessmentSnapshotStore, assessmentComparisonStore, findingLineageStore, scanJobStore, assessmentComparisonService, relationshipTokenKey); cycleErr != nil {
				log.Error("assessment relationship change service init failed", "err", cycleErr)
				os.Exit(1)
			}
		}
		if cfg.AssessmentClosureEnabled {
			closureTokenKey := make([]byte, 32)
			if cfg.MeasureCursorSecret != "" {
				digest := sha256.Sum256([]byte("synapse:assessment-closure-preview:v1\x00" + cfg.MeasureCursorSecret))
				closureTokenKey = digest[:]
			} else if _, keyErr := rand.Read(closureTokenKey); keyErr != nil {
				log.Error("assessment closure preview key generation failed", "err", keyErr)
				os.Exit(1)
			}
			if cycleErr := cycleAPI.SetClosureDependencies(assessmentCycleStore, assessmentSnapshotStore, assessmentComparisonStore, closureDecisionReader, assessmentClosureReportService, vulnerabilityQueue, closureTokenKey); cycleErr != nil {
				log.Error("assessment closure service init failed", "err", cycleErr)
				os.Exit(1)
			}
			if metrics != nil {
				cycleAPI.SetClosureReportObserver(metrics)
			}
		}
		router.SetAssessmentCycles(cycleAPI, cfg.AssessmentCycleAPIEnabled, cfg.AssessmentCycleDualWriteForTenant)
		log.Info("assessment cycle services configured", "api_enabled", cfg.AssessmentCycleAPIEnabled, "dual_write_enabled", cfg.AssessmentCycleDualWriteEnabled, "dual_write_tenant_count", len(cfg.AssessmentCycleDualWriteTenants))
	}
	if snapshotService != nil {
		router.SetAssessmentSnapshots(snapshotService)
		log.Info("assessment snapshot API configured")
	}
	var relationshipObserver ports.AssessmentRelationshipObserver
	if metrics != nil {
		relationshipObserver = metrics
	}
	assessmentRelationshipService, relationshipErr := relationshipuc.NewService(assessmentRelationshipStore, assessmentCycleStore, assessmentSnapshotStore, findingLineageStore, assessmentCycleTransactions, ids, clock, auditLog, relationshipObserver)
	if relationshipErr != nil {
		log.Error("assessment relationship review service init failed", "err", relationshipErr)
		os.Exit(1)
	}
	router.SetAssessmentRelationships(assessmentRelationshipService)
	router.SetExploitation(exploitationService) // evidence-gated finding verify endpoint
	// Read-only code-quality dashboard. The API remains a pure-Go binary: complexity is delegated to the
	// synapse-ast sidecar and Git history to git, and both are enabled only through the confined runner.
	// Their absence leaves behavioral hotspots explicitly unavailable without changing findings or gates.
	codeQualityService := scacompose.CodeQuality(cfg, scaSandbox, log)
	scaService.SetCodeQuality(codeQualityService)
	if rulesSvc, rerr := rules.NewService(ruleCatalog); rerr != nil {
		log.Error("rules service init failed", "err", rerr)
		os.Exit(1)
	} else {
		router.SetRules(rulesSvc)
	}
	if tmSvc, terr := threatmodeluc.NewService(threatModelStore, auditLog, clock); terr != nil { // architecture threat-model ingest/read
		log.Error("threat-model service init failed", "err", terr)
		os.Exit(1)
	} else {
		router.SetThreatModel(tmSvc)
	}
	var judgmentSvc *analysisuc.Service                   // shared by the HTTP verify/accept routes + the agent propose tool
	var promotionRunner *promotionuc.ReconciliationRunner // server-only promotion recovery
	if cfg.JudgmentsEnabled {                             // AI judgment lifecycle (verify/accept/list); on by default
		promotionScopes, ok := repo.(ports.PromotionReconciliationScopeReader)
		if !ok {
			log.Error("promotion reconciliation scope reader is not configured")
			os.Exit(1)
		}
		probeApprovals, ok := approvalStore.(ports.DASTProbeApprovalReader)
		if !ok && cfg.DBDSN != "" {
			log.Error("DAST finding recovery requires persisted probe approvals")
			os.Exit(1)
		}
		// The control worker composes the same graph when it owns the periodic reconciliation (#1559).
		promotionGraph, perr := promotioncompose.New(promotioncompose.Deps{
			Judgments: judgmentStore, Evidence: evidenceService, DASTProofs: dastProofReviewer, ProbeApprovals: probeApprovals, Findings: findingsService, Promotions: promotionStore,
			FindingRepo: findingRepo, Engagements: repo, Scopes: promotionScopes, AttackPaths: attackPathStore,
			Assets: assetStore, Detections: detectionRecordStore, Audit: auditLog, Clock: clock, IDs: ids, Log: log,
		})
		if perr != nil {
			log.Error("judgment and promotion init failed", "err", perr)
			os.Exit(1)
		}
		judgmentSvc, promotionRunner = promotionGraph.Judgments, promotionGraph.Runner
		router.SetJudgments(judgmentSvc)
		// Automated LLM judgment-verifier: when SYNAPSE_VERIFIER_MODEL names a model DIFFERENT from the
		// agent's model, a distinct verifier independently scores each proposed gated judgment and seals a
		// verdict via the same gate a human uses (verifier identity "llm:<model>", never the proposer, so
		// it can never confirm its own claim). POST .../judgments/auto-verify triggers it. Best-effort.
		if strings.TrimSpace(cfg.VerifierModel) != "" && !llmverifier.ConfiguredModelsDistinct(cfg.LLMModel, cfg.VerifierModel) {
			log.Warn("automated LLM judgment-verifier DISABLED (model independence cannot be established)",
				"proposer_model", cfg.LLMModel, "verifier_model", cfg.VerifierModel,
				"proposer_canonical", agent.CanonicalModelID(cfg.LLMModel),
				"verifier_canonical", agent.CanonicalModelID(cfg.VerifierModel))
		} else if llmverifier.ConfiguredModelsDistinct(cfg.LLMModel, cfg.VerifierModel) {
			if vllm, verr := openai.New(cfg.VerifierBaseURL, cfg.VerifierAPIKey, cfg.VerifierModel, cfg.LLMTimeout); verr != nil {
				log.Warn("automated LLM judgment-verifier DISABLED (LLM unavailable)", "err", verr)
			} else {
				router.SetAutoVerifier(llmverifier.New(vllm, cfg.LLMModel, cfg.VerifierModel, judgmentSvc, judgmentStore))
				log.Info("automated LLM judgment-verifier ENABLED (distinct verifier seals verdicts)", "model", cfg.VerifierModel)
			}
		}
		if runtimeVerifierSvc, rerr := dastverifieruc.NewService(judgmentSvc); rerr != nil {
			log.Error("runtime verifier service init failed", "err", rerr)
			os.Exit(1)
		} else {
			router.SetRuntimeVerifier(runtimeVerifierSvc)
			if dastWiring.VerificationRoutes() {
				// DAST actively probes a URL. Unlike typed runtime-verifier result ingestion,
				// the workflow must never run on the plain ExecRunner because ExecRunner ignores
				// ToolSpec.EgressPolicy. Dispatch-only exposes these routes only with the
				// durable queue and independent verifier grant authority; its runner refuses execution.
				dastRunnerSvc, derr := dastrunneruc.NewService(reconRunner, evidenceService, runtimeVerifierSvc, "curl", 10*time.Second, cfg.ReconMaxOutput)
				if derr != nil {
					log.Error("DAST safe verifier runner init failed", "err", derr)
					os.Exit(1)
				}
				dastWorkflowSvc, werr := dastworkflowuc.NewService(safetyGate, approvalSvc, approvalStore, dastRunnerSvc, evidenceService, clock, ids)
				if werr != nil {
					log.Error("DAST verifier workflow init failed", "err", werr)
					os.Exit(1)
				}
				// The approval consumption and its receipt commit as one unit, so the in-memory stores
				// get the in-memory transaction runner when there is no Postgres one.
				dastTransactions := vulnerabilityTransactions
				if dastTransactions == nil {
					dastTransactions = memory.NewTenantTransactionRunner()
				}
				if err := dastWorkflowSvc.SetTransactionRunner(dastTransactions); err != nil {
					log.Error("DAST custody transaction init failed", "err", err)
					os.Exit(1)
				}
				router.SetDASTWorkflow(dastWorkflowSvc)
				// #823 durable DAST verification: with the Postgres job queue, the run route enqueues a
				// worker job (executed by synapse-worker's dast_run handler) instead of running the probe
				// on the request thread, and a status route polls it. Without the queue (in-memory dev)
				// the run stays synchronous. The submit-side service carries no prober; only the worker
				// executes.
				if reconQueue != nil {
					dastRunSvc, drerr := dastrunuc.NewService(dastRunStore, nil, auditLog, clock, ids)
					if drerr != nil {
						log.Error("DAST durable run service init failed", "err", drerr)
						os.Exit(1)
					}
					dastRunSvc.SetCustodyReader(evidenceService)
					if owners, ok := approvalStore.(ports.DASTApprovalOwnershipReader); ok {
						dastRunSvc.SetApprovalOwnershipReader(owners)
					}
					router.SetDASTRunner(dastRunSvc)
					log.Info("DAST verification runs execute on the worker (durable)", "route", "POST .../runtime-verification/proposals/{aid}/run")
				}
				if dastWiring.ScanRoutes() {
					engine, eerr := dastengine.New(reconRunner, cfg.DASTHelperBin, cfg.DASTMaxWallClock, cfg.ReconMaxOutput)
					if eerr != nil {
						log.Error("authenticated DAST engine init failed", "err", eerr)
						os.Exit(1)
					}
					sessionSvc, serr := dastsessionuc.NewService(engine, reconGuard, evidenceService)
					if serr != nil {
						log.Error("authenticated DAST session init failed", "err", serr)
						os.Exit(1)
					}
					ceilings := dastworkflowuc.DefaultScanCeilings()
					ceilings.MaxReauth, ceilings.RatePerSec, ceilings.Concurrency = cfg.DASTMaxReauth, cfg.DASTRatePerSec, cfg.DASTConcurrency
					ceilings.Limits.Depth, ceilings.Limits.Pages, ceilings.Limits.Requests, ceilings.Limits.WallClock = cfg.DASTMaxDepth, cfg.DASTMaxPages, cfg.DASTMaxRequests, cfg.DASTMaxWallClock
					if err := dastWorkflowSvc.SetScan(sessionSvc, cfg.DASTHelperBin, evidenceService, dastchecks.NewEvaluator(), dastchecks.NewEvaluator(), judgmentSvc, runtimeVerifierSvc, ceilings); err != nil {
						log.Error("authenticated DAST scan workflow init failed", "err", err)
						os.Exit(1)
					}
					// Active checks send payloads. ADR 0008 keeps DAST execution out of production until it
					// has an authoritative issuer branch, so production composition never enables them.
					if cfg.DASTActiveChecksAllowed() {
						if err := dastWorkflowSvc.SetActiveChecks(sessionSvc, dastactive.Verifier{}); err != nil {
							log.Error("active DAST check suite init failed", "err", err)
							os.Exit(1)
						}
						log.Info("active DAST checks ENABLED (non-production; every scan needs human approval)")
					} else {
						log.Info("active DAST checks DISABLED: they need SYNAPSE_DAST_ACTIVE_ENABLED=true outside production (ADR 0008)")
					}
					router.SetDASTScan(dastWorkflowSvc)
					observeCapability("dast", capabilitiesuc.ReadinessAvailable, "DAST routes are wired with egress-enforced sandboxing in this API process.")
					log.Info("DAST verifier and authenticated scan workflows ENABLED (sandbox egress-enforced)")
				} else {
					// Routes are wired, but every probe runs on synapse-worker: the catalog default
					// (unknown, no worker record) is the honest answer, so no observation is recorded.
					log.Info("durable DAST verifier ENABLED; authenticated scanner remains unavailable")
				}
			} else {
				observeCapability("dast", capabilitiesuc.ReadinessUnavailable, "DAST routes are not wired: this process has neither enforced sandbox egress nor a durable verifier.")
				log.Warn("DAST execution workflows DISABLED: authoritative signed DAST grants are unavailable in this process posture")
			}
		}
		exportService.SetJudgments(judgmentStore) // OpenVEX justification-by-tier from confirmed not_reachable judgments
		reportService.SetJudgments(judgmentStore) // ACCEPTED risk-narrative + correlation → closed report tokens (LLM-free)
		log.Info("AI judgment lifecycle ENABLED (verify/accept/list)")
	}
	// AI-proposed, human-gated finding write-up drafts. The service is shared by the agent's
	// propose_writeup_draft tool (below) and, in a later increment, the human sign-off HTTP routes. Off by
	// default; opt-in. The store is always selected above (a harmless empty table until enabled).
	var writeupDraftSvc *writeupdraftuc.Service
	if cfg.WriteupDraftsEnabled {
		svc, derr := writeupdraftuc.NewService(writeupDraftStore, auditLog, clock, ids)
		if derr != nil {
			log.Error("writeup draft service init failed", "err", derr)
			os.Exit(1)
		}
		writeupDraftSvc = svc
		writeupDraftSvc.SetFindingWriteupApplier(findingsService) // on accept, apply the draft's prose to its finding (validated finding∈engagement + audited)
		router.SetWriteupDrafts(writeupDraftSvc)                  // human sign-off HTTP routes (list/edit/accept/reject; PermReview + SoD + withEngTenant)
		log.Info("writeup draft proposals ENABLED (agent proposes prose; a distinct human signs off)")
	}
	if cfg.CSPMEnabled && !cfg.FleetAssetsEnabled {
		log.Error("SYNAPSE_CSPM_ENABLED requires SYNAPSE_FLEET_ASSETS_ENABLED")
		os.Exit(1)
	}
	if cfg.CSPMEnabled && cfg.DBDSN == "" {
		log.Error("SYNAPSE_CSPM_ENABLED requires PostgreSQL durable execution")
		os.Exit(1)
	}
	var assetSvc *assetuc.Service
	// Offensive policy register (#823): the binary, not a document, decides which techniques are prohibited.
	// An invalid register is a startup failure; the validated register is exposed read-only to operators.
	offensiveRegister, oerr := offensivepolicy.Load()
	if oerr != nil {
		log.Error("offensive policy register failed validation; refusing to start", "err", oerr)
		os.Exit(1)
	}
	router.SetOffensivePolicy(offensiveRegister)
	log.Info("offensive policy register loaded", "techniques", len(offensiveRegister.TechniqueIDs()), "counsel_reviewed", offensiveRegister.LegalReview.CounselReviewed, "route", "GET /api/v1/redteam/policy")

	// The offensive governance SERVICE (not just the register): it authorizes one technique against one
	// target under an engagement's rules of engagement, sealing the authorization as evidence. It gates the
	// offensive pillar (adversary emulation now, exploitation chains next), so an incomplete RoE refuses.
	offensiveSealer := offensivepolicyuc.NewEvidenceChainSealer(func(ctx context.Context, engagementID shared.ID, kind string, content []byte, createdBy string) (shared.ID, error) {
		ev, serr := evidenceService.Seal(ctx, engagementID, kind, content, createdBy)
		if serr != nil {
			return "", serr
		}
		return ev.ID, nil
	})
	offensivePolicySvc, operr := offensivepolicyuc.NewService(offensiveRegister, offensiveSealer, auditLog)
	if operr != nil {
		log.Error("offensive policy service init failed", "err", operr)
		os.Exit(1)
	}

	// The correlator handle detection ingest uses so an incident exists as soon as its detections are
	// sealed. Incident alerts reach tenants through incident.created notification rules (#1347, #1792).
	var incidentCorrelator *correlationuc.Service
	if cfg.FleetAssetsEnabled {
		svc, derr := assetuc.NewService(assetStore, auditLog, clock, ids)
		if derr != nil {
			log.Error("asset service init failed", "err", derr)
			os.Exit(1)
		}
		assetSvc = svc
		router.SetAssets(assetSvc)
		attributor, aerr := attackpathuc.NewRecorder(assetStore, attackPathStore, repo)
		if aerr != nil {
			log.Error("attack path recorder init failed", "err", aerr)
			os.Exit(1)
		}
		findingsService.SetAttributor(attributor)
		exploitationService.SetAttributor(attributor)
		if err := scaService.SetFindingAttribution(assetStore, attributor); err != nil {
			log.Error("SCA finding attribution setup failed", "err", err)
			os.Exit(1)
		}
		judgments, ok := judgmentStore.(ports.JudgmentStore)
		if !ok {
			log.Error("judgment store does not support attack-path reads")
			os.Exit(1)
		}
		attackPathSvc, aerr := attackpathuc.NewService(assetStore, attackPathStore, shownFindings, importedFindingStore, judgments, repo, ap.Limits{
			MaxLength: cfg.AttackPathMaxLen, MaxPaths: cfg.AttackPathMaxPaths, MaxDuration: cfg.AttackPathWallClock,
		})
		if aerr != nil {
			log.Error("attack path service init failed", "err", aerr)
			os.Exit(1)
		}
		router.SetAttackPaths(attackPathSvc)
		log.Info("fleet asset model ENABLED (multi-tenant, Postgres RLS-enforced)")
		log.Info("attack-path query ENABLED (tenant-scoped, bounded, evidence-carrying)")

		if cfg.CSPMEnabled {
			connectors := make(map[cloudposture.Provider]ports.CloudConnector, len(cfg.CSPMProviders))
			for _, name := range cfg.CSPMProviders {
				provider := cloudposture.Provider(strings.ToLower(strings.TrimSpace(name)))
				if !provider.Valid() {
					log.Error("unknown CSPM provider", "provider", provider)
					os.Exit(1)
				}
				connectors[provider] = cspm.Evaluator{}
			}
			cspmSvc, cerr := cspm.NewService(connectors, assetSvc, findingRepo, repo, auditLog, clock)
			if cerr == nil {
				if reconQueue == nil {
					cerr = fmt.Errorf("CSPM requires Postgres durable queue")
				} else {
					cerr = cspmSvc.SetDurableExecution(cloudRunStore, reconQueue, ids)
				}
			}
			if cerr == nil {
				attributor, aerr := attackpathuc.NewRecorder(assetStore, attackPathStore, repo)
				if aerr != nil {
					cerr = aerr
				} else {
					cspmSvc.SetAttributor(attributor)
					expectationSource, eerr := cspm.NewExpectationSource(repo, projectAnalysisStore, sourcestore.New(sourceStores.Readers...))
					if eerr != nil {
						cerr = eerr
					} else {
						cspmSvc.SetExpectationSource(expectationSource)
						evidenceSealer, serr := cspm.NewEvidenceSealer(evidenceService)
						if serr != nil {
							cerr = serr
						} else {
							cspmSvc.SetEvidenceSealer(evidenceSealer)
							cspmSvc.SetObservationStore(cloudObservationStore)
						}
					}
				}
			}
			if cerr != nil {
				log.Error("CSPM service init failed", "err", cerr)
				os.Exit(1)
			}
			router.SetCSPM(cspmSvc)
			log.Info("CSPM ENABLED (read-only live cloud posture)", "providers", cfg.CSPMProviders, "rate", cfg.CSPMRate)
		}

		// Fleet coverage + agent-health views (#413): a read projection over agents, work orders and
		// the asset model. Needs the fleet transport (agent + work-order stores); enabled when both the
		// asset model and the transport are on.
		if cfg.FleetEnabled {
			covSvc, cerr := coverageuc.NewService(fleetAgentStore, workOrderStore, assetStore, clock, cfg.FleetAgentStaleAfter, cfg.FleetCoverageFreshnessTarget)
			if cerr != nil {
				log.Error("fleet coverage service init failed", "err", cerr)
				os.Exit(1)
			}
			router.SetFleetCoverage(covSvc)
			log.Info("fleet coverage + agent-health views ENABLED (no default-to-clean; tenant-scoped)")
		}
	}
	// Third-party SARIF ingest (#415). External findings join the same asset model, prioritisation and
	// governance path as first-party ones, but stay structurally distinguishable and carry NO promotion
	// authority: an external tool's confidence is not a distinct verifier's sealed verdict.
	{
		sarifSvc, serr := sarifingest.NewService(importedFindingStore, findingRepo, repo, auditLog, clock, ids)
		if assetSvc != nil {
			attributor, aerr := attackpathuc.NewRecorder(assetStore, attackPathStore, repo)
			if aerr != nil {
				log.Error("sarif attribution recorder init failed", "err", aerr)
				os.Exit(1)
			}
			sarifSvc.SetAttributor(attributor)
		}
		if serr != nil {
			log.Error("sarif ingest init failed", "err", serr)
			os.Exit(1)
		}
		// Durable import receipts (#1183). The receipt and the rows it counts commit together, which is
		// what makes a finalized receipt trustworthy, and that holds only where the transaction is real.
		// PostgreSQL gives it: every adapter underneath joins the transaction bound to the context. The
		// in-memory stores register no compensation, so a rollback there would leave rows behind a
		// pending receipt; the ledger is left unwired in that mode and ingestion behaves as before.
		if databasePool != nil {
			if lerr := sarifSvc.SetRunLedger(postgres.NewImportReceiptRepository(databasePool), postgres.NewTenantTransactionRunner(databasePool)); lerr != nil {
				log.Error("sarif import receipt ledger init failed", "err", lerr)
				os.Exit(1)
			}
			log.Info("sarif import run ledger ENABLED (durable receipts; run id in X-Synapse-Import-Run-Id)")
		} else {
			log.Info("sarif import run ledger DISABLED (no database: the in-memory stores cannot roll back with the receipt)")
		}
		router.SetSARIFIngest(sarifSvc)
		router.SetImportedFindings(importedFindingStore)
		// Approved observation-to-finding bindings (#1184). Without this the imported-finding read reports
		// every deduplicator match as the candidate it is, which is the honest answer when no decision
		// record exists. The store is only durable on PostgreSQL, so that is where it is wired.
		if databasePool != nil {
			bindingSvc, berr := observationbindinguc.NewService(
				postgres.NewObservationBindingRepository(databasePool), importedFindingStore, findingRepo, repo, auditLog, clock, ids)
			if berr != nil {
				log.Error("observation binding service init failed", "err", berr)
				os.Exit(1)
			}
			router.SetObservationBindings(bindingSvc)
			log.Info("approved observation-to-finding bindings ENABLED (a deduplicator match stays a candidate until adopted)")
		}
		// #423 detection ledger READ routes. The read surface needs only the record store, so it is wired
		// here (inside the asset-model gate) independently of the agent transport plane. The WRITE/ingest
		// path (detectledger.NewService → SealOnce into the evidence chain) is wired under FleetEnabled below
		// (A4 #625), because it needs the agent-plane transport, the A0.2 signing-key resolver, and the
		// evidenceService SealOnce bridge — see the FleetDetectionIngestEnabled block.
		if detectionReader, drerr := detectledger.NewReader(detectionRecordStore); drerr != nil {
			log.Error("detection ledger reader init failed", "err", drerr)
			os.Exit(1)
		} else {
			router.SetDetectionReader(detectionReader)
		}
		if provenanceReader, prerr := detectledger.NewProvenanceReader(detectionProvenanceStore); prerr != nil {
			log.Error("detection provenance reader init failed", "err", prerr)
			os.Exit(1)
		} else {
			router.SetDetectionProvenanceReader(provenanceReader)
		}
		// #427 unified per-asset risk story. A read-model assembler that correlates the records ALREADY
		// produced by the pillars above (assets/edges, findings, attack-path bindings, reachability
		// judgments, and the detection ledger) into one deterministic, tenant-scoped story per asset. It
		// creates no data and persists no table; staleness uses the same freshness target as fleet
		// coverage (#413). No LLM is in this path (asserted by an arch test).
		// #860 D8.6: the engine detection-accuracy trend. The API only READS recent runs; the worker
		// (leader-gated nightly job) WRITES them. Read-only here, so the store is the reader directly.
		if accuracyRunStore != nil {
			router.SetAccuracyReader(accuracyRunStore)
		}
		if riskStorySvc, rserr := riskstoryuc.NewService(assetStore, shownFindings, attackPathStore, judgmentStore, detectionRecordStore, cfg.FleetCoverageFreshnessTarget, clock.Now); rserr != nil {
			log.Error("risk story assembler init failed", "err", rserr)
			os.Exit(1)
		} else {
			router.SetRiskStoryReader(riskStorySvc)
		}
		// #426 purple coverage: join each emulated ATT&CK technique against the detections actually
		// observed on that asset inside the run's window, so the report answers "did we see it?"
		// rather than "did we run it?". The domain, the use case and the route already existed and
		// were tested; the composition root never built the service, so the route was registered
		// against a nil reader and did not exist on a running server.
		if purpleSvc, perr := purplecoverage.NewService(purpleCoverageStore, detectionRecordStore, auditLog, clock); perr != nil {
			log.Error("purple coverage init failed", "err", perr)
			os.Exit(1)
		} else {
			router.SetPurpleCoverageReader(purpleSvc)
			// #426 producer: run the governed adversary-emulation catalogue and compute the coverage the
			// reader above serves, so the purple panel shows measured coverage instead of an empty store.
			// Emulation runs through a no-host SimulationExecutor; the real host executor stays a deliberate
			// extension point.
			if emulationRunStore != nil {
				ptSvc, pterr := purpleteamuc.NewService(repo, offensivePolicySvc, exploitationuc.SimulationExecutor{}, emulationRunStore, purpleSvc, auditLog, clock, ids)
				if pterr != nil {
					log.Error("purple-team emulation producer init failed", "err", pterr)
					os.Exit(1)
				}
				router.SetPurpleTeam(ptSvc)
				log.Info("adversary emulation ENABLED (governed, no-host simulation)", "route", "POST /api/v1/engagements/{id}/emulation")
			}
		}
		// The ingest writes an append-only audit entry asserting that N external results entered an
		// engagement. Without Postgres those rows live only in this process, so the banner says so
		// rather than letting the audit trail imply a durability the deployment does not have.
		if cfg.DBDSN != "" {
			log.Info("third-party SARIF ingest ENABLED (durable; provenance mandatory; imported findings cannot self-promote)")
		} else {
			log.Warn("third-party SARIF ingest ENABLED but NOT DURABLE - imported findings and their ingest history live in memory and are lost on restart; configure SYNAPSE_DB_DSN for a durable store")
		}
	}

	// Phase-C incident read + analyst-triage surface (#594 C7/C5). The event-sourced incident store
	// (append-only log + projection) is always present (memory or Postgres selected above); the read
	// service projects it, and the triage service records each analyst mutation as an attributable
	// event on that log + the tamper-evident audit trail. RBAC + tenant scoping are enforced at the
	// HTTP edge (router). No agent transport needed — this is an operator surface.
	{
		incidentSvc, ierr := incidentuc.NewService(incidentEventStore)
		if ierr != nil {
			log.Error("incident read service init failed", "err", ierr)
			os.Exit(1)
		}
		router.SetIncidents(incidentSvc)
		agentIncidentSvc = incidentSvc
		incidentResponseCoordinator, responseRunner, ierr = responsecompose.NewRunner(responseService, incidentSvc, tenantLister, clock, log)
		if ierr != nil {
			log.Error("response reconciliation init failed", "err", ierr)
			os.Exit(1)
		}
		triageSvc, terr := incidenttriage.NewService(incidentSvc, auditLog, func() time.Time { return clock.Now().UTC() })
		if terr != nil {
			log.Error("incident triage service init failed", "err", terr)
			os.Exit(1)
		}
		if cfg.NotificationEnabled {
			if err := triageSvc.SetNotifications(postgres.NewTenantTransactionRunner(databasePool), postgres.NewNotificationOutbox(databasePool), postgres.NewNotificationLifecycleFactsReader(databasePool)); err != nil {
				log.Error("incident notification producers init failed", "err", err)
				os.Exit(1)
			}
		}
		router.SetIncidentTriage(triageSvc)
		// Behavioral baseline (#594 D): learn each asset's normal running-process profile at report time and
		// score the current profile read-only at risk-assessment time (the assembler's Behavior factor). It
		// is the ONLY place a behavior anomaly becomes a risk factor, and stays a factor (never sets Risk).
		// Fold the host's recent per-class detection rate into the behavior baseline (#822): the detection
		// ledger already stores each detection with its asset and telemetry class, so the network,
		// privilege and file features the process snapshot cannot carry are read from it. Optional: a
		// detection store that does not implement the reader (or none) leaves those features at 0.
		behaviorSvc, bhErr := detectioncompose.Behavior(baselineStore, endpointProcessStore, detectionRecordStore, auditLog, clock)
		if bhErr != nil {
			log.Error("behavioral baseline init failed", "err", bhErr)
			os.Exit(1)
		}
		router.SetEndpointProcesses(endpointProcessStore) // #594 B5: running-process report/read + Exposure running-vs-installed
		router.SetProcessLearner(behaviorSvc)             // #594 D: learn the process profile on each report
		router.SetBehaviorRebaseliner(behaviorSvc)        // #594 D: re-baseline a drifted/poisoned baseline instead of abstaining forever
		router.SetHostAssetVerifier(assetStore)           // refuse operator process/rebaseline on a non-host or unknown asset id
		// Close the input gap the baseline had (#594 D): the shipped agent reported host packages but
		// never its processes, so the statistical baseline never saw an observation. This ingests the
		// agent's running-process report on the transport plane, resolving the host asset server-side from
		// the authenticated agent, and folds it into the same learner. The route is registered after
		// SetFleet (below) because it lives on the agent transport plane.
		if prSvc, prErr := processreport.NewService(telemetryTransportStore, endpointProcessStore, behaviorSvc, clock); prErr != nil {
			log.Error("process report service init failed", "err", prErr)
			os.Exit(1)
		} else {
			fleetProcessReportSvc = prSvc
		}
		// B7 State Timeline + retro-hunt (#594): the timeline projects accepted telemetry per host (fed by
		// the telemetry-ingest fan-out, wired where telemetrySvc is built), and retro-hunt re-hunts a window
		// of it. Read-only surfaces (PermView).
		esSvc, esErr := endpointstate.NewService(endpointTimelineStore)
		if esErr != nil {
			log.Error("endpoint state-timeline service init failed", "err", esErr)
			os.Exit(1)
		}
		endpointStateSvc = esSvc
		router.SetEndpointTimeline(esSvc)
		huntSvc, hErr := retrohunt.NewService(endpointTimelineStore)
		if hErr != nil {
			log.Error("retro-hunt service init failed", "err", hErr)
			os.Exit(1)
		}
		router.SetRetroHunter(huntSvc)
		// Desired-vs-observed (#633): declare an asset's desired capabilities + list gaps against the
		// observed agent fleet. Needs an asset reader (GetAssetByID) and the agent→asset binding list; both
		// are read-only type assertions on stores already in the composition. If either is unavailable the
		// surface is simply not registered (the routes 404) rather than booting a half-wired feature.
		assetReader, assetReaderOK := assetStore.(desired.AssetReader)
		bindingLister, bindingOK := telemetryTransportStore.(interface {
			ListTelemetryAssetBindings(context.Context) ([]ports.TelemetryAssetBinding, error)
		})
		if assetReaderOK && bindingOK {
			desiredSvc, derr := desired.NewService(fleetDesiredStore, assetReader, telemetryBindingReader{list: bindingLister.ListTelemetryAssetBindings}, fleetAgentStore, auditLog, clock, ids, cfg.FleetAgentStaleAfter)
			if derr != nil {
				log.Error("desired-vs-observed service init failed", "err", derr)
				os.Exit(1)
			}
			router.SetDesiredCapabilities(desiredSvc)
			log.Info("desired-vs-observed ENABLED (#633) - /api/v1/fleet/assets/{id}/desired-capabilities + /api/v1/fleet/desired-capabilities/gaps")
		} else {
			log.Warn("desired-vs-observed NOT wired: asset reader or telemetry binding list unavailable", "asset_reader", assetReaderOK, "binding_list", bindingOK)
		}
		if cfg.DBDSN != "" {
			log.Info("incident read + analyst-triage surface ENABLED (durable; append-only event log; tenant-scoped; RBAC-gated)")
		} else {
			log.Warn("incident read + analyst-triage surface ENABLED but NOT DURABLE - incidents and their triage history live in memory and are lost on restart; configure SYNAPSE_DB_DSN for a durable store")
		}
		// The tri-score assembler is shared: it backs both the manual reassess route and the auto-reassess
		// pass in correlation. It stays nil unless tri-score is enabled, in which case correlation passes it
		// as a real reassessor (a nil *Service must NOT be boxed into the interface, so guard on the pointer).
		var triScore *riskscoreuc.Service
		if cfg.TriScoreReassessEnabled {
			// Tri-score assembler (#594 C3/D/X5): the deterministic Scorer, run live on an incident's factors.
			// Threat comes from the incident's own correlated severity (DefaultPolicy treats it as dominant);
			// Exposure is the real X5 producer; Behavior/Coverage abstain honestly until their producers
			// (baselineuc / coveragewindow) are wired — an abstaining factor contributes 0 and records its
			// reason in the CoverageVector, never fabricating risk. incidentSvc satisfies the IncidentStore.
			assembler, aerr := detectioncompose.TriScore(detectioncompose.TriScoreDeps{
				Incidents: incidentSvc, Behavior: behaviorSvc, Coverage: coverageWindowStore,
				Memberships: businessAssetStore, Contexts: repo, Occurrences: vulnerabilityOccurrences,
				Risk: vulnerabilityAssessments, Processes: endpointProcessStore, Components: vulnerabilityInventory,
				Audit: auditLog, IDs: ids, Clock: clock, Log: log,
			})
			if aerr != nil {
				log.Error("tri-score assembler init failed", "err", aerr)
				os.Exit(1)
			}
			triScore = assembler
			router.SetIncidentRiskReassessor(assembler)
			log.Warn("tri-score risk reassessment ENABLED (all four factors live: Threat + Exposure + Behavior + Coverage) - POST /api/v1/fleet/incidents/{id}/risk/reassess")
		}
		if cfg.FleetCorrelationEnabled {
			// Correlation orchestration (#594 C2/C3): fold an engagement's sealed detections into incidents,
			// and — when tri-score is enabled — auto-score each freshly created incident. This is the caller
			// that turns detection ingest → incident → risk into a running pipeline.
			corr, cerr := detectioncompose.NewCorrelator(cfg, detectioncompose.CorrelatorDeps{
				Detections: detectionRecordStore, Provenance: detectionProvenanceStore, Timeline: endpointTimelineStore,
				State: correlationStateStore, Incidents: incidentSvc, Reassessor: triScore,
				Transactions: correlationTransactions, Audit: auditLog, Clock: clock, Log: log,
			})
			if cerr != nil {
				log.Error("correlation service init failed", "err", cerr)
				os.Exit(1)
			}
			incidentCorrelator = corr
			router.SetIncidentCorrelator(corr)
			log.Warn("fleet correlation ENABLED (detections -> incidents on every sealed batch; auto-reassess=" + strconv.FormatBool(triScore != nil) + ") - POST /api/v1/fleet/engagements/{id}/correlate")
		}
	}

	if cfg.FleetEnabled {
		// Offensive kill switch (#418, offensive policy document 8): one operator action halts every
		// in-flight offensive work order. Wired only where a work order store exists, because a halt
		// endpoint that accepts a request and stops nothing is the worst possible failure for this
		// control -- an unwired route 404s instead, which an operator can see.
		// Governed defensive response (#425): the SAME admission gate exploitation and DAST use, an
		// append-only ledger, independent telemetry verification, and durable reconciliation. The
		// executor remains the no-host-effect simulation unless live fleet execution is explicitly enabled.
		router.SetResponse(responseService, ids)
		if incidentResponseCoordinator != nil {
			router.SetIncidentResponseCoordinator(incidentResponseCoordinator)
		}
		responseExecutorMode := "simulation (no host effect)"
		if cfg.ResponseExecutionEnabled {
			responseExecutorMode = "signed fleet response"
		}
		log.Info("governed defensive response ENABLED", "routes", "POST /api/v1/blueteam/engagements/{id}/response/{plan,apply}, POST /api/v1/blueteam/response/{id}/{decide,revert}", "executor", responseExecutorMode)
		if killSwitch, kerr := offensivepolicyuc.NewKillSwitch(workOrderStore, auditLog, nil, func() time.Time { return clock.Now().UTC() }); kerr != nil {
			log.Error("offensive kill switch init failed", "err", kerr)
			os.Exit(1)
		} else {
			// Second layer of the kill switch (#418 follow-up on #420): an in-process registry of running
			// exploitation chains, so a halt reaches a chain executing in memory and not only a work order.
			// A chain driver registers its Machine here (via RunTracked); the registry is process-scoped,
			// which for this single-process deployment is the whole control plane.
			chainRegistry := exploitationuc.NewChainRegistry()
			killSwitch.SetChainHalter(chainRegistry)
			// Chain driver: rehearse a governed exploitation chain as a no-host SIMULATION and register its
			// Machine here (via RunTracked) so the kill switch can halt it mid-run. This fills the registry
			// the switch guards and makes chained exploitation reachable; the real host executor and an
			// independent verifier stay a deliberate, review-gated extension point.
			chainSealer := chainrehearsaluc.SealerFunc(func(ctx context.Context, engagementID shared.ID, kind string, content []byte, createdBy string) (shared.ID, error) {
				ev, serr := evidenceService.Seal(ctx, engagementID, kind, content, createdBy)
				if serr != nil {
					return "", serr
				}
				return ev.ID, nil
			})
			if rehearsalSvc, rherr := chainrehearsaluc.NewService(repo, offensivePolicySvc, offensiveRegister, chainRegistry, exploitChainStore, chainSealer, auditLog, clock, ids); rherr != nil {
				log.Error("exploitation chain rehearsal init failed", "err", rherr)
				os.Exit(1)
			} else {
				router.SetChainRehearsal(rehearsalSvc)
				log.Info("exploitation chain rehearsal ENABLED (governed, no-host simulation)", "route", "POST /api/v1/engagements/{id}/exploitation/rehearsals")
			}
			// Third layer: the LLM agent loop. A run holds no work order and is not a chain, so without
			// this the halt stopped everything except the thing actively choosing the next action.
			killSwitch.SetAgentHalter(agentRunRegistry)
			// Fourth layer: pending defensive-response actions. A halt cancels admitted-but-not-applied
			// responses so the switch stops the whole estate, offensive and defensive, in one action.
			killSwitch.SetResponseHalter(responseService)
			router.SetOffensiveKillSwitch(killSwitch)
			log.Info("offensive kill switch ENABLED", "route", "POST /api/v1/redteam/halt", "bound", offensivepolicyuc.HaltBound.String(), "chain_registry", true, "agent_registry", true, "response_registry", true)
		}
		// Certificate identity (#408): when a control-plane CA is configured, enrolment with a CSR
		// issues a client certificate. Production posture validation requires this configuration.
		if cfg.FleetCACertPEM != "" && cfg.FleetCAKeyPEM != "" {
			ca, cerr := fleetca.New([]byte(cfg.FleetCACertPEM), []byte(cfg.FleetCAKeyPEM), cfg.FleetCertTTL)
			if cerr != nil {
				log.Error("fleet CA configured but invalid – check SYNAPSE_FLEET_CA_CERT/KEY", "err", cerr)
				os.Exit(1)
			}
			agentSvc.SetCA(ca)
			log.Info("fleet agent certificate identity ENABLED (CSR enrolment issues client certs)")
		}
		router.SetFleet(agentSvc, workSvc, clock.Now, cfg.FleetClientCertHeader)
		router.SetFleetClientCertHost(cfg.FleetClientCertHost)
		router.SetFleetEnrollmentHost(cfg.FleetEnrollmentHost)
		if fleetProcessReportSvc != nil {
			router.SetFleetProcessReport(fleetProcessReportSvc)
			log.Info("agent process reporting ENABLED", "route", "POST /api/v1/fleet/processes", "baseline_learn", true)
		}
		router.SetFleetResponseObserverBindings(responseObserverBindingStore)
		router.SetResponseObserverAdmin(responseObserverSvc)
		if cfg.ResponseExecutionEnabled {
			router.SetFleetResponseHaltReader(responseStore)
		}
		router.SetFleetPrivacyPolicyReader(privacyPolicySvc)
		router.SetFleetAdmin(agentSvc)

		// Operator-controlled update rollout (#412 req 9). Wiring it is what makes an update offer
		// possible at all: with no rollout service the heartbeat offers nothing, because the absence
		// of a decider must never read as permission to replace a binary on someone's host.
		rolloutSvc, rerr := fleetrolloutuc.NewService(fleetRolloutStore, auditLog, clock)
		if rerr != nil {
			log.Error("fleet rollout service init failed", "err", rerr)
			os.Exit(1)
		}
		router.SetFleetRollout(rolloutSvc)
		router.SetFleetRolloutAdmin(rolloutSvc)
		log.Info("fleet update rollout ENABLED (operator-controlled; canary then promote, never fleet-wide by default)")
		// Version skew (#412): refuse work below the configured minimum agent version and advertise the
		// control-plane version + floor to agents. Empty floor = disabled.
		router.SetFleetVersionPolicy(cfg.FleetMinAgentVersion, buildinfo.App())
		if cfg.FleetMinAgentVersion != "" {
			log.Info("fleet version skew ENABLED", "min_supported_agent_version", cfg.FleetMinAgentVersion)
		}
		log.Info("fleet agent transport ENABLED (agent-auth plane; operator agent-admin routes)")

		// Cluster snapshot ingest (#446): agents POST a collected cluster inventory which is persisted
		// into the asset model. Gated by its own flag AND requires the asset model (persistence target).
		if cfg.FleetClusterIngestEnabled {
			if assetSvc == nil {
				log.Error("SYNAPSE_FLEET_CLUSTER_INGEST_ENABLED requires the fleet asset model – set SYNAPSE_FLEET_ASSETS_ENABLED")
				os.Exit(1)
			}
			ciSvc, cierr := clusterinventoryuc.NewService(assetSvc, auditLog, clock)
			if cierr != nil {
				log.Error("cluster inventory ingest init failed", "err", cierr)
				os.Exit(1)
			}
			// Correlate running image digests with prior scans (#446): an unscanned running digest is a
			// coverage gap rather than every digest reported unscanned.
			ciSvc.SetScannedImages(scannedImageStore)
			router.SetFleetClusterInventory(ciSvc)
			log.Info("fleet cluster inventory ingest ENABLED (agents persist snapshots into the asset model)")
		}

		// VM host snapshot ingest (#446): agents POST a collected host inventory persisted as a
		// Kind=host asset. Gated by its own flag AND requires the asset model.
		if cfg.FleetHostIngestEnabled {
			if assetSvc == nil {
				log.Error("SYNAPSE_FLEET_HOST_INGEST_ENABLED requires the fleet asset model – set SYNAPSE_FLEET_ASSETS_ENABLED")
				os.Exit(1)
			}
			hiSvc, hierr := hostinventoryuc.NewService(assetSvc, auditLog, clock)
			if hierr != nil {
				log.Error("host inventory ingest init failed", "err", hierr)
				os.Exit(1)
			}
			// A3 binding: a host-inventory sync establishes the reporting agent's canonical telemetry
			// asset binding, without which telemetry ingest (and therefore the detection pipeline)
			// cannot resolve the agent's asset. The transport store owns that binding.
			if telemetryTransportStore != nil {
				hiSvc.SetTelemetryBinder(telemetryTransportStore)
			}
			// #820: the reported OS packages become the host's SBOM in a hidden per-host engagement and
			// run through the SCA imported-SBOM pipeline, so host CVEs reach the console per asset.
			hvSvc, hverr := hostvulnuc.NewService(repo, assetStore, findingsService, scaService, importedSBOMStore, scanJobStore, ids, clock, auditLog)
			if hverr != nil {
				log.Error("host vulnerability init failed", "err", hverr)
				os.Exit(1)
			}
			if summaries, ok := findingRepo.(ports.FindingSummaryReader); ok {
				hvSvc.SetFindingSummaries(summaries)
			}
			if toolExecution == config.ToolExecutionDispatchOnly || scaWorker != nil {
				if reader, ok := scanJobStore.(ports.HostScanReader); ok {
					hvSvc.SetQueuedScans(reader)
				}
			}
			hiSvc.SetVulnerabilityRecorder(hvSvc)
			router.SetHostVulnerabilities(hvSvc)
			router.SetFleetHostInventory(hiSvc)
			log.Info("fleet host inventory ingest ENABLED (VM agents persist host inventories into the asset model; packages are correlated with advisories per host)")

			// #1060/#1061: runtime-reachability evidence. A host agent reports the shared libraries it
			// observed loaded plus the OS packages that own them; the server joins them to the host's SCA
			// findings by PACKAGE OWNERSHIP and raises (never suppresses) the finding for a vulnerable library
			// that actually loaded. Judgment-gated like every reachability coordinator, and idempotent, so a
			// re-report re-attributes against the now-populated findings without churn.
			if requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_FLEET_HOST_INGEST_ENABLED", "runtime reachability") {
				rrCoord, rrErr := runtimereachuc.NewCoordinator(judgmentSvc, auditLog, clock)
				if rrErr != nil {
					log.Error("runtime reachability coordinator init failed", "err", rrErr)
					os.Exit(1)
				}
				rrSvc, rrErr := runtimereachuc.NewService(findingRepo, rrCoord)
				if rrErr != nil {
					log.Error("runtime reachability join service init failed", "err", rrErr)
					os.Exit(1)
				}
				reSvc, reErr := runtimeevidenceuc.NewService(telemetryTransportStore, repo, rrSvc)
				if reErr != nil {
					log.Error("runtime evidence ingest init failed", "err", reErr)
					os.Exit(1)
				}
				router.SetFleetRuntimeEvidence(reSvc)
				log.Info("fleet runtime-reachability evidence ingest ENABLED (agents report observed shared-library loads; a loaded vulnerable library raises its finding, raise-only)")
			}
		}

		// Agent→control-plane telemetry batch ingest (A3, #624): an enrolled agent ships a signed
		// TelemetryBatchManifest which the control plane verifies (identity + signing key + schema,
		// fail-closed), sequences idempotently per incarnation, derives gaps from the ACK snapshot, and acks.
		// Gated by its own flag; the signing-key resolver is the A0.2 registry, durable when Postgres is set.
		if cfg.FleetTelemetryIngestEnabled {
			var terr error
			telemetrySvc, terr = telemetryingest.NewService(telemetryTransportStore, agentSigningKeyStore, privacyPolicyStore, auditLog, clock)
			if terr != nil {
				log.Error("fleet telemetry ingest init failed", "err", terr)
				os.Exit(1)
			}
			telemetrySvc.SetAssetBindingResolver(observerAwareBindings)

			telemetrySvc.SetSensorStateStore(sensorStateStore)
			telemetrySvc.SetCoverageReconciler(coverageReconciler)
			if endpointStateSvc != nil { // #594 B7: project accepted telemetry into the State Timeline
				telemetrySvc.SetEndpointTimeline(endpointStateSvc)
			}
			router.SetFleetTelemetry(telemetrySvc)
			responseVerificationSvc, responseVerificationErr := responseverificationingest.NewService(
				responseVerificationStore, responseVerificationStore, responseStore, workOrderStore, observerAwareBindings, agentSigningKeyStore, auditLog, clock,
			)
			if responseVerificationErr != nil {
				log.Error("fleet response-verification ingest init failed", "err", responseVerificationErr)
				os.Exit(1)
			}

			router.SetFleetResponseVerification(responseVerificationSvc)
			if cfg.DBDSN != "" {
				log.Info("fleet telemetry ingest ENABLED (durable; server-side identity/key/schema verification, idempotent, acked)")
			} else {
				log.Warn("fleet telemetry ingest ENABLED but NOT DURABLE - transport state lives in memory and is lost on restart; configure SYNAPSE_DB_DSN")
			}
		}
		// Agent signing-key registration + operator key management (A4, #625, A0.2): an agent registers its
		// Ed25519 signing key with a proof-of-possession bound to its authenticated id; operators list and
		// revoke. This is what makes the batch signing-key resolver used by telemetry/detection ingest fillable
		// over the wire. Same durable store (agentSigningKeyStore) either plane resolves against.
		if cfg.FleetKeyRegistrationEnabled {
			keyRegSvc, kerr := keyregistry.NewService(agentSigningKeyStore, auditLog, clock)
			if kerr != nil {
				log.Error("fleet key registration init failed", "err", kerr)
				os.Exit(1)
			}
			// Operator list and revoke name an agent of the caller's tenant, or answer not-found (#1702).
			keyRegSvc.SetAgentDirectory(fleetAgentStore)
			router.SetFleetKeyRegistration(keyRegSvc)
			router.SetFleetKeyAdmin(keyRegSvc)
			log.Info("fleet signing-key registration ENABLED (proof-of-possession required; operator list/revoke)")
		}
		// Agent→control-plane detection batch ingest (A4, #625): an enrolled agent ships a signed AgentBatch;
		// the ledger verifies identity (A0.1: batch agent MUST be the authenticated agent) + the named signing
		// key + each detection's content digest (fail-closed), then seals each detection ONCE into the shared
		// evidence chain and persists the projection. The EvidenceChain is bridged onto evidenceService:
		// SealOnce is idempotent on (engagement, detection id) via a deterministic reserved id over the
		// crash-recoverable reserved-append path (closes D3 for detections — a seal-then-crash retry returns
		// the first link, never a second); VerifyChainError translates evidence.Verify's Intact=false into an
		// ErrChainBroken-wrapping error. Gated by its own flag; requires the A0.2 key registry above.
		if cfg.FleetDetectionIngestEnabled {
			tenantStore, ok := repo.(ports.DetectionReconciliationTenantStore)
			if !ok {
				log.Error("fleet detection ingest requires tenant enumeration for provenance reconciliation")
				os.Exit(1)
			}
			engagementTenants, ok := repo.(ports.EngagementTenantChecker)
			if !ok {
				log.Error("fleet detection ingest requires an engagement tenant check")
				os.Exit(1)
			}
			// Correlate on ingest: the batch that seals new detections folds them into incidents at once.
			// The control worker composes the same ledger when it owns the periodic repair (#1559).
			var correlator detectioncompose.Correlator
			if incidentCorrelator != nil {
				correlator = incidentCorrelator
			}
			ledger, derr := detectioncompose.NewLedger(detectioncompose.LedgerDeps{
				Records: detectionRecordStore, Provenance: detectionProvenanceStore, Telemetry: observerAwareBindings,
				Evidence: evidenceService, Keys: agentSigningKeyStore, LegalHolds: legalHoldStore, Tenants: tenantStore, Engagements: engagementTenants,
				Correlator: correlator, Audit: auditLog, Clock: clock, IDs: ids, Log: log,
			})
			if derr != nil {
				log.Error("fleet detection ingest init failed", "err", derr)
				os.Exit(1)
			}
			detectSvc, detectionRunner = ledger.Service, ledger.Runner
			router.SetFleetDetectionIngest(detectSvc)
			// Data governance (#635): legal hold, subject-access export and on-demand erasure over the
			// detection projection this ledger owns. All three existed down to the migration and the
			// dashboard tab, and no composition root ever built them, so the Data Governance tab could
			// only report the feature as switched off. They ride the detection ledger because that is
			// the data they govern.
			// Retention expiry and erasure both consult the hold before deleting, fail-closed.
			legalHoldSvc := ledger.LegalHolds
			router.SetLegalHolds(legalHoldSvc)
			router.SetDataPurge(detectSvc)
			privacyExportSvc, peerr := privacyexport.NewService(detectionRecordStore, legalHoldSvc, auditLog, clock.Now)
			if peerr != nil {
				log.Error("privacy export service init failed", "err", peerr)
				os.Exit(1)
			}
			router.SetPrivacyExport(privacyExportSvc)
			log.Info("data governance ENABLED (legal hold, subject-access export, on-demand erasure)")
			if cfg.DBDSN != "" {
				log.Info("fleet detection ingest ENABLED (durable; server-side identity/key/content verification, sealed once into the evidence chain)")
			} else {
				log.Warn("fleet detection ingest ENABLED but NOT DURABLE - detection ledger + evidence chain live in memory and are lost on restart; configure SYNAPSE_DB_DSN")
			}
		}
	}
	reachabilityLock := reconRunLock
	if reachabilityLock == nil {
		reachabilityLock = memory.NewRunLock()
	}
	// deterministic Tier-2 reachability proof in the scan pipeline (opt-in). It mints reachability
	// judgments, so it requires the judgment lifecycle. The govulncheck builder shares the SCA sandbox when
	// enabled (so it never runs unsandboxed in production); a no-coverage/un-buildable target is best-effort
	// (the prior tier stands). Injected here at the composition root only – never on an agent-reachable
	// surface (the reachproof architecture tripwire enforces it).
	if cfg.ReachabilityEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_REACHABILITY_ENABLED", "reachability") {
		// Select the Go Tier-2 call-graph producer. Both builders satisfy ports.CallGraphBuilder and emit the
		// same normalized "importPath.Symbol" callgraph.Graph, so reachability.Service consumes either
		// unchanged. "owned" (the default) runs Synapse's own go/ssa builder through the sandboxed
		// synapse-callgraph binary, dropping the last third-party engine from the default scan; its CHA graph
		// over-approximates the call set, which is sound for reachability (never a false not-reachable).
		var reachBuilder ports.CallGraphBuilder
		switch cfg.ReachabilityBuilder {
		case "owned":
			ownedBuilder := taintcallgraph.New(cfg.TaintCallgraphBin)
			if scaSandbox != nil {
				ownedBuilder = ownedBuilder.WithRunner(scaSandbox)
			}
			reachBuilder = ownedBuilder
		case "govulncheck":
			gvBuilder := govulncheck.New(cfg.GovulncheckBin)
			if scaSandbox != nil {
				gvBuilder = gvBuilder.WithRunner(scaSandbox) // same containment as syft/grype; required in production
			}
			reachBuilder = gvBuilder
		default:
			log.Error("invalid SYNAPSE_REACHABILITY_BUILDER (want owned or govulncheck)", "value", cfg.ReachabilityBuilder)
			os.Exit(1)
		}
		if scaSandbox == nil {
			// dev only (prod forces the sandbox above): the builder does a real build/load of the target
			// unsandboxed – make that posture explicit rather than silent.
			log.Warn("reachability: call-graph builder runs UNSANDBOXED (sandbox off; dev only) – it builds the target")
		}
		reachSvc, rerr := reachability.NewService(reachBuilder)
		if rerr != nil {
			log.Error("reachability service init failed", "err", rerr)
			os.Exit(1)
		}
		coord, cerr := reachproof.NewCoordinator(reachSvc, judgmentSvc, auditLog, clock)
		if cerr != nil {
			log.Error("reachability coordinator init failed", "err", cerr)
			os.Exit(1)
		}
		// Read-through whole-graph cache (EPIC #1042, 0.7): a re-scan of an unchanged tree reuses the call
		// graph instead of rebuilding it. The key binds the source-tree Merkle hash + build env (via the
		// fingerprinter) and the builder identity + coverage-model version, so a changed source, a switched
		// builder, or a changed toolchain misses. It is verdict-preserving (the coordinator always re-derives
		// per-subject verdicts from the cached graph), so it is always safe to enable.
		coord = coord.WithCache(reachproof.NewInMemoryCache(), reachcache.NewTreeFingerprinter(),
			"callgraph/"+cfg.ReachabilityBuilder+"/v1", "reach-coverage/v1")
		goRecorder, gerr := reachproof.NewGoRecorder(coord.WithObservationLock(reachabilityLock))
		if gerr != nil {
			log.Error("go reachability recorder init failed", "err", gerr)
			os.Exit(1)
		}
		scaService.SetReachability(goRecorder)
		log.Info("Tier-2 reachability proof ENABLED (deterministic overrides LLM Tier-1.5)", "builder", cfg.ReachabilityBuilder)
	}

	// D4.4: record the coarse JVM class-reachability tags (the tagger is wired in scacompose) as auditable
	// Tier-1.5 judgments, so the JVM signal feeds VEX + the SLA scorer, not just an ephemeral finding tag.
	// Needs the judgment lifecycle. Tier-1.5 is never a promotable proof, so a JVM not-reachable verdict only
	// deprioritizes, never suppresses (correct for the coarse, reflection-blind signal).
	if cfg.JVMReachabilityEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_JVM_REACHABILITY_ENABLED", "jvm reachability recorder") {
		jvmCoord, cerr := reachproof.NewJVMVerdictCoordinator(judgmentSvc, auditLog, clock)
		if cerr != nil {
			log.Error("jvm reachability recorder init failed", "err", cerr)
			os.Exit(1)
		}
		scaService.SetJVMReachabilityRecorder(jvmCoord)
		log.Info("JVM class-reachability judgments ENABLED (Tier-1.5, deprioritize-only)")
	}

	// The import provers below see only first-party source. A package that another package depends on can run without
	// an import there, so they give no not-reachable verdict for it.
	scaService.SetPackageDependents(lockdeps.Reader{})
	// Nor does a package that a container command, a script or a setting names.
	scaService.SetPackageMentions(pkgmentions.New(), packagenames.Other)

	// Deterministic Tier-1 Python import-reachability, opt-in. A SOURCE-ONLY scanner (no compile/execute, so
	// in-process like the lockfile parsers) determines which declared PyPI packages first-party code imports;
	// a dead dependency becomes a not_reachable judgment → an OpenVEX not_affected justification. Requires the
	// judgment lifecycle. Never on an agent-reachable surface (composition-root only).
	if cfg.PyReachabilityEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_PYREACH_ENABLED", "python reachability") {
		pyAnalyzer, perr := pyreach.New(pyimports.New(), func(ctx context.Context, dir string) (map[string]bool, bool) {
			return srcimports.DirectDependencies(ctx, dir, "pypi")
		})
		if perr != nil {
			log.Error("python reachability analyzer init failed", "err", perr)
			os.Exit(1)
		}
		pyCoord, cerr := reachproof.NewCoordinatorForTier(pyAnalyzer, judgmentSvc, auditLog, clock, judgment.Tier1)
		if cerr != nil {
			log.Error("python reachability coordinator init failed", "err", cerr)
			os.Exit(1)
		}
		scaService.SetPyReachability(pyCoord.WithObservationLock(reachabilityLock))
		log.Info("Tier-1 Python import-reachability ENABLED (source-only dead-dependency detection → OpenVEX not_affected; best-effort)")

		// Tier-2 rides on Tier-1: incomplete parsing/resolution mints nothing and leaves the package-level
		// judgment standing. The sidecar never imports or executes target Python and uses the SCA sandbox
		// when one is configured.
		if cfg.PySemanticReachabilityEnabled {
			factsProvider := asttool.New(cfg.ASTBin)
			if scaSandbox != nil {
				factsProvider = factsProvider.WithRunner(scaSandbox)
			} else {
				log.Warn("python tier-2: synapse-ast runs unsandboxed (dev only); target code is parsed but never executed")
			}
			pyTier2, terr := pyreach.NewTier2Recorder(factsProvider, judgmentSvc, auditLog, clock)
			if terr != nil {
				log.Error("python tier-2 reachability init failed", "err", terr)
				os.Exit(1)
			}
			scaService.SetPySymbolReachability(pyTier2.WithObservationLock(reachabilityLock))
			log.Info("Python TIER-2 semantic reachability ENABLED (affected-symbol call paths; incomplete negatives leave Tier-1 standing)")
		}
	} else if cfg.PySemanticReachabilityEnabled {
		log.Warn("SYNAPSE_PYREACH_TIER2_ENABLED is set but tier-1 Python reachability is off - tier-2 is SKIPPED, because a refusal must leave a tier-1 judgment standing")
	}

	// Deterministic Tier-1 JavaScript/TypeScript import-reachability, opt-in. Source-only like the Python
	// path (the scanner only lexes text, so it needs no sandbox), and it answers only for DIRECT
	// dependencies: a first-party import graph cannot prove a TRANSITIVE package unused, because that
	// package is loaded by its parent. Requires the judgment lifecycle. Composition-root only.
	if cfg.JSReachabilityEnabled && judgmentSvc == nil {
		// The switch defaults on, so an unset SYNAPSE_JSREACH_ENABLED with judgments off is skipped
		// below rather than refused; the catalog must not call the skipped recorder ready.
		observeCapability("js_reachability", capabilitiesuc.ReadinessUnavailable, "Skipped at startup: it mints judgments and the judgment lifecycle is off.")
	}
	if cfg.JSReachabilityEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_JSREACH_ENABLED", "javascript reachability") {
		// One scanner and one resolver serve both tiers: they are stateless, and a second pair would
		// mean a second full lex of the source tree per scan.
		jsScanner, jsResolver := jsimports.NewWithPackageMentions(), jsresolve.NewResolver()
		jsRecorder, jerr := jsreach.NewRecorder(jsScanner, jsResolver, judgmentSvc, auditLog, clock)
		if jerr != nil {
			log.Error("javascript reachability recorder init failed", "err", jerr)
			os.Exit(1)
		}
		scaService.SetJSReachability(jsRecorder.WithObservationLock(reachabilityLock))
		log.Info("Tier-1 JavaScript import-reachability ENABLED (source-only, direct dependencies only → OpenVEX not_affected; best-effort)")

		// Tier-2 rides on Tier-1. It runs by default in RAISE-ONLY mode: it mints only reachable
		// (urgency-raising) affected-export judgments and never a not-reachable one, which is sound because
		// the lexical scanner's positive direction (an observed named/member read of the affected export) is
		// a real reference, while its negative is not (a coarse lex can miss a reference). Setting
		// SYNAPSE_JSREACH_TIER2_ENABLED upgrades it to also mint not-reachable (suppressing → OpenVEX
		// not_affected), which needs the Tier-1 judgment to stand behind an unanswerable subject.
		jsSymbolRecorder, serr := jsreach.NewSymbolRecorder(jsScanner, jsResolver, judgmentSvc, auditLog, clock)
		if serr != nil {
			log.Error("javascript tier-2 reachability init failed", "err", serr)
			os.Exit(1)
		}
		jsSymbolRecorder.WithObservationLock(reachabilityLock)
		if cfg.JSSymbolReachabilityEnabled {
			scaService.SetJSSymbolReachability(jsSymbolRecorder)
			log.Info("javascript TIER-2 affected-export reachability ENABLED (suppressing: a binding that escapes observation yields no conclusion, never not-reachable)")
		} else {
			scaService.SetJSSymbolReachability(jsSymbolRecorder.WithRaiseOnly())
			log.Info("javascript TIER-2 affected-export reachability ENABLED (raise-only: prioritises a reached export, never suppresses; set SYNAPSE_JSREACH_TIER2_ENABLED for not-reachable proofs)")
		}

		// Interprocedural Tier-2 (#1058): the jsprogram call graph proves an affected npm export REACHED
		// through first-party CALL chains (a call-path proof), recovering a reachable verdict the lexical
		// Tier-2 leaves opaque (a whole-module binding that escapes into a reached function). It is RAISE-ONLY
		// (JS default per #1058): it only ADDS a reached-export judgment and never a not-reachable one, so a
		// proven call path is sound without the resolver's Complete flag, and it can never suppress a finding.
		// It reads the same synapse-ast facts the JS taint engine uses (sandboxed when configured) and
		// runs alongside the lexical recorders in the scan pipeline.
		jsFactsProvider := asttool.New(cfg.ASTBin)
		if scaSandbox != nil {
			jsFactsProvider = jsFactsProvider.WithRunner(scaSandbox)
		} else {
			log.Warn("javascript interprocedural tier-2: synapse-ast runs unsandboxed (dev only); target code is parsed but never executed")
		}
		jsInterproc, ierr := jsreach.NewInterprocRecorder(jsFactsProvider, judgmentSvc, auditLog, clock)
		if ierr != nil {
			log.Error("javascript interprocedural reachability init failed", "err", ierr)
			os.Exit(1)
		}
		jsInterproc.WithObservationLock(reachabilityLock)
		jsInterproc.WithSuppression(cfg.JSInterprocSuppressionEnabled)
		scaService.SetJSCallgraphReachability(jsInterproc)
		if cfg.JSInterprocSuppressionEnabled {
			log.Info("javascript INTERPROCEDURAL tier-2 reachability ENABLED with SUPPRESSION (a proven-unreached affected export on a COMPLETE call graph becomes not_affected; positives still raise-only-safe)")
		} else {
			log.Info("javascript INTERPROCEDURAL tier-2 reachability ENABLED (call-graph proof of a reached affected export via first-party wrappers; raise-only, complements the lexical tier-2)")
		}
	} else if cfg.JSSymbolReachabilityEnabled {
		log.Warn("SYNAPSE_JSREACH_TIER2_ENABLED is set but tier-1 javascript reachability is off - tier-2 is SKIPPED, because a tier-2 refusal is only safe when a tier-1 judgment can stand in its place")
	}

	// Deterministic Tier-1 import-reachability for Rust, PHP and Ruby. Each scanner is SOURCE-ONLY: it
	// lexes text and never runs cargo, composer, bundler or a language runtime, so no sandbox is needed
	// and no dependency is resolved over the network. Each refuses a verdict whenever a dynamic
	// construct (a Rust macro, a PHP variable class name, Ruby metaprogramming) could hide a reference.
	// Composition-root only.
	for _, lang := range []struct {
		enabled  bool
		env      string
		label    string
		purlType string
		scanner  ports.SourceImportScanner
		named    srcreach.CandidateNamer
		language reachproof.Language
	}{
		{cfg.RustReachabilityEnabled, "SYNAPSE_REACH_RUST", "rust reachability", "cargo", srcimports.NewRustScanner(), srcimports.RustCandidates, reachproof.LanguageRust},
		{cfg.PHPReachabilityEnabled, "SYNAPSE_REACH_PHP", "php reachability", "composer", srcimports.NewPHPScanner(), srcimports.PHPCandidates, reachproof.LanguagePHP},
		{cfg.RubyReachabilityEnabled, "SYNAPSE_REACH_RUBY", "ruby reachability", "gem", srcimports.NewRubyScanner(), srcimports.RubyCandidates, reachproof.LanguageRuby},
	} {
		if !lang.enabled || !requireJudgmentsOrSkip(log, judgmentSvc != nil, lang.env, lang.label) {
			continue
		}
		purlType := lang.purlType
		reader := func(ctx context.Context, dir string) (map[string]bool, bool) {
			return srcimports.DirectDependencies(ctx, dir, purlType)
		}
		analyzer, aerr := srcreach.New(lang.scanner, lang.named, reader)
		if aerr != nil {
			log.Error(lang.label+" analyzer init failed", "err", aerr)
			os.Exit(1)
		}
		coord, cerr := reachproof.NewCoordinatorForLanguage(analyzer, judgmentSvc, auditLog, clock, judgment.Tier1, lang.language)
		if cerr != nil {
			log.Error(lang.label+" coordinator init failed", "err", cerr)
			os.Exit(1)
		}
		scaService.SetSourceReachability(lang.purlType, coord.WithObservationLock(reachabilityLock))
		log.Info("Tier-1 " + lang.label + " ENABLED (source-only dead-dependency detection → OpenVEX not_affected; best-effort)")
	}

	// Tier-2 Rust affected-symbol reachability (D4.6), raise-only: does first-party Rust source reference the
	// specific vulnerable crate function a RustSec advisory names (not merely import the crate)? It RAISES a
	// finding's urgency on a proven qualified reference and NEVER suppresses (a source scan cannot prove
	// absence without type resolution), so a false result only over-prioritizes, never hides a vuln. It needs
	// the RustSec affected functions, which the owned + live advisory sources now carry. Composition-root only.
	if cfg.RustReachabilityEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_REACH_RUST", "rust symbol reachability") {
		rustSymAnalyzer, aerr := rustsymreach.New(srcimports.NewRustSymbolScanner())
		if aerr != nil {
			log.Error("rust symbol reachability analyzer init failed", "err", aerr)
			os.Exit(1)
		}
		coord, cerr := reachproof.NewCoordinatorForLanguage(rustSymAnalyzer, judgmentSvc, auditLog, clock, judgment.Tier2, reachproof.LanguageRust)
		if cerr != nil {
			log.Error("rust symbol reachability coordinator init failed", "err", cerr)
			os.Exit(1)
		}
		scaService.SetRustSymbolReachability(coord.WithRaiseOnly())
		log.Info("Tier-2 rust affected-symbol reachability ENABLED (raise-only: a qualified reference to a vulnerable crate function raises urgency; never suppresses)")
	}

	// Tier-2 RAISE-ONLY affected-symbol reachability for the curated-DB source ecosystems (PHP/Ruby/.NET):
	// does first-party source REFERENCE the specific curated vulnerable function an advisory names, not
	// merely import the package? It runs alongside each language's Tier-1 prover under the same per-language
	// gate, is source-only (lexes text, runs no package manager), and is raise-only (a qualified reference
	// raises urgency; it never mints not-reachable, so it can never suppress a finding). Its proof actors are
	// excluded from the deterministic set, so a verdict here can never become a VEX not_affected.
	for _, lang := range []struct {
		enabled  bool
		env      string
		purlType string
		scanner  symreach.SymbolReferenceScanner
		canon    symbolcanon.Language
		language reachproof.Language
	}{
		{cfg.PHPReachabilityEnabled, "SYNAPSE_REACH_PHP", "composer", srcimports.NewPHPSymbolScanner(), symbolcanon.PHP, reachproof.LanguagePHP},
		{cfg.RubyReachabilityEnabled, "SYNAPSE_REACH_RUBY", "gem", srcimports.NewRubySymbolScanner(), symbolcanon.Ruby, reachproof.LanguageRuby},
		{cfg.DotNetReachabilityEnabled, "SYNAPSE_REACH_DOTNET", "nuget", srcimports.NewDotNetSymbolScanner(), symbolcanon.DotNet, reachproof.LanguageDotNet},
		{cfg.CppReachabilityEnabled, "SYNAPSE_REACH_CPP", "conan", srcimports.NewCppSymbolScanner(), symbolcanon.Cpp, reachproof.LanguageCPP},
	} {
		if !lang.enabled || !requireJudgmentsOrSkip(log, judgmentSvc != nil, lang.env, lang.purlType+" symbol reachability") {
			continue
		}
		symAnalyzer, aerr := symreach.New(lang.purlType, lang.canon, lang.scanner)
		if aerr != nil {
			log.Error("symbol reachability analyzer init failed", "purl", lang.purlType, "err", aerr)
			os.Exit(1)
		}
		coord, cerr := reachproof.NewCoordinatorForLanguage(symAnalyzer, judgmentSvc, auditLog, clock, judgment.Tier2, lang.language)
		if cerr != nil {
			log.Error("symbol reachability coordinator init failed", "purl", lang.purlType, "err", cerr)
			os.Exit(1)
		}
		coord.WithObservationLock(reachabilityLock)
		scaService.SetSourceSymbolReachability(lang.purlType, coord.WithRaiseOnly())
		log.Info("Tier-2 affected-symbol reachability ENABLED (raise-only)", "ecosystem", lang.purlType)
	}

	// Raise-only Go-binary reachability: a supported Linux/amd64 binary must expose a PCLNTAB-backed direct
	// call path, including linker-recorded inline frames, from main.main to the affected function before it raises
	// the finding. Unsupported formats, indirect calls, malformed metadata, and every unresolved path provide no
	// coverage, never not_reachable.
	// Its proof actors stay out of the deterministic set, so it can raise urgency but can never suppress.
	if err := configureAPIGoBinaryReachability(cfg, scaService, judgmentSvc, auditLog, clock, log); err != nil {
		log.Error("go-binary reachability coordinator init failed", "err", err)
		os.Exit(1)
	}

	// Build-aware .NET (NuGet) reachability. Unlike the source-only import scanners above, it does NOT guess
	// a package's namespace from its id (AWSSDK.S3 ships the Amazon.S3 namespace): it reads each subject
	// package's REAL exported namespaces from its restored assemblies (project.assets.json + the on-disk
	// assembly cache) and concludes a package unreferenced only when it is a declared direct dependency, its
	// full namespace set is known, and none of those namespaces is observed in first-party source. It reads
	// bytes only and runs nothing. It fails closed to "unknown" (mints nothing) on any gap: a dynamic
	// construct in source, no restore graph, an unreadable/incomplete assembly, or a transitive subject.
	if cfg.DotNetReachabilityEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_REACH_DOTNET", "dotnet reachability") {
		reader := func(ctx context.Context, dir string) (map[string]bool, bool) {
			return srcimports.DirectDependencies(ctx, dir, "nuget")
		}
		analyzer, aerr := nugetreach.New(srcimports.NewDotNetScanner(), dotnetreach.Loader{}, reader)
		if aerr != nil {
			log.Error("dotnet reachability analyzer init failed", "err", aerr)
			os.Exit(1)
		}
		coord, cerr := reachproof.NewCoordinatorForLanguage(analyzer, judgmentSvc, auditLog, clock, judgment.Tier1, reachproof.LanguageDotNet)
		if cerr != nil {
			log.Error("dotnet reachability coordinator init failed", "err", cerr)
			os.Exit(1)
		}
		scaService.SetSourceReachability("nuget", coord.WithObservationLock(reachabilityLock))
		log.Info("Tier-1 build-aware dotnet reachability ENABLED (assembly-metadata dead-dependency detection → OpenVEX not_affected; fails closed to unknown)")
	}

	// Deterministic taint-analysis CapSAST proposals, opt-in. Builds the workspace call
	// graph via the sandboxed synapse-callgraph binary, assembles the taint FlowGraph over the injection
	// catalog, and PROPOSES gated CapSAST judgments (propose-only – a distinct verifier gates them).
	// Composition-root only (the taintscan arch tripwire keeps it off the agent surface). Requires the
	// sandbox: synapse-callgraph compiles the GENERAL target source, so there is NO safe unsandboxed dev
	// fallback (contrast govulncheck's vuln-scan) – refuse rather than build untrusted code on the host.
	scacompose.RecordSemanticSelection(scaService, cfg)
	if cfg.TaintEnabled {
		if judgmentSvc == nil {
			log.Error("SYNAPSE_TAINT_ENABLED requires SYNAPSE_JUDGMENTS_ENABLED (taint mints judgments)")
			os.Exit(1)
		}
		if scaSandbox == nil {
			log.Error("SYNAPSE_TAINT_ENABLED requires the SCA sandbox (it compiles untrusted target source); enable the sandbox or disable taint")
			os.Exit(1)
		}
		taintBuilder := taintcallgraph.New(cfg.TaintCallgraphBin).WithRunner(scaSandbox)
		taintCoord, terr := taintscan.NewCoordinator(taintBuilder, judgmentSvc, taint.DefaultCatalog(), auditLog, clock)
		if terr != nil {
			log.Error("taint coordinator init failed", "err", terr)
			os.Exit(1)
		}
		scaService.SetTaint(taintCoord)
		log.Info("taint-analysis CapSAST proposals ENABLED (sandboxed call-graph; propose-only, a distinct verifier gates)")
	}

	// Source-only semantic taint (Python and JS/TS): synapse-ast parses bounded semantic/value facts and never
	// imports, executes, or compiles target code. Both run in the default scan (shared with synapse-worker via
	// scacompose.ConfigureJudgmentScanners, which attaches each language only when its own flag is set);
	// requireJudgmentsOrSkip preserves the loud error when either flag is set explicitly without the judgment
	// lifecycle. Python taint is on by default, so a JS-only deployment still reaches this path.
	if (cfg.PythonTaintEnabled || cfg.JsTaintEnabled || cfg.JavaTaintEnabled || cfg.JVMReachabilityEnabled) && requireJudgmentsOrSkip(log, judgmentSvc != nil, explicitJudgmentScannerEnvKey(cfg), "judgment scanner") {
		if err := scacompose.ConfigureJudgmentScanners(scaService, cfg, scaSandbox, judgmentSvc, auditLog, clock, log); err != nil {
			log.Error("semantic taint coordinator init failed", "err", err)
			os.Exit(1)
		}
	}

	// Cross-check disagreement judgments, opt-in. Like reachability it mints judgments, so it needs
	// the judgment lifecycle. The coordinator proposes ungated CapCorrelation judgments (system identity) for
	// human review where the run detection sources disagree; composition-root only (the crosscheckjudge arch
	// tripwire keeps it off the agent surface). Best-effort: a recorder error never fails the scan.
	if cfg.CrossCheckEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_CROSSCHECK_ENABLED", "cross-check") {
		ccCoord, ccErr := crosscheckjudge.NewCoordinator(judgmentSvc, auditLog, clock)
		if ccErr != nil {
			log.Error("cross-check coordinator init failed", "err", ccErr)
			os.Exit(1)
		}
		scaService.SetCorrelation(ccCoord)
		log.Info("cross-check disagreement judgments ENABLED (owned vs vendor detection sources; ungated, human-reviewed)")
	}

	// SBOM producer cross-check (SBOM side), ON BY DEFAULT (SYNAPSE_SBOM_CROSSCHECK_ENABLED defaults true;
	// set it false to opt out). A SECOND SBOM producer runs alongside
	// the primary and components only one producer emits become ungated CapCorrelation judgments (system
	// identity) for human review – detection independence as a feature. Like the advisory cross-check it mints
	// judgments, so it needs the judgment lifecycle; composition-root only (the sbomcrosscheckjudge arch
	// tripwire keeps it off the agent surface). Best-effort: a 2nd-producer error never fails the scan.
	if cfg.SBOMCrossCheckEnabled && requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_SBOM_CROSSCHECK_ENABLED", "SBOM cross-check") {
		// The cross-check producer is whichever producer is NOT the primary, so two INDEPENDENT producers
		// (owned parsers vs Syft) are diffed. The primary kind is resolved through the same
		// scacompose.ResolveSBOMProducerKind the producer-select switch uses, so an empty (default) value
		// resolves to ownsbom-primary here too and the secondary is Syft, never ownsbom-vs-ownsbom.
		//
		// Reached only when the operator opts in. With the owned parsers as the primary the secondary is
		// always Syft, so this is the one place a default scan would have needed a third-party binary.
		primaryKind, pkErr := scacompose.ResolveSBOMProducerKind(cfg)
		if pkErr != nil {
			log.Error("resolve SBOM producer kind for cross-check", "err", pkErr)
			os.Exit(1)
		}
		var secondary ports.SBOMGenerator
		var secondaryName string
		if primaryKind == scacompose.SBOMProducerOwned {
			secondary, secondaryName = syftGen, "syft"
		} else {
			crossOpts := ownsbom.RegistryOptions{}
			if !cfg.Offline {
				crossOpts.MavenPOMFetcher = ownsbom.NewHTTPPOMFetcher(ownsbom.DefaultPOMCacheDir())
			}
			reg, rerr := ownsbom.DefaultRegistryWith(crossOpts)
			if rerr != nil {
				log.Error("build ownsbom cross-check producer", "err", rerr)
				os.Exit(1)
			}
			secondary, secondaryName = reg, "ownsbom"
		}
		sbomccCoord, sbomccErr := sbomcrosscheckjudge.NewCoordinator(judgmentSvc, auditLog, clock)
		if sbomccErr != nil {
			log.Error("sbom cross-check coordinator init failed", "err", sbomccErr)
			os.Exit(1)
		}
		scaService.SetSBOMCrossCheck(secondary, sbomccCoord)
		log.Info("SBOM producer cross-check ENABLED (component disagreements → ungated judgments, human-reviewed)", "secondary", secondaryName)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if telemetrySvc != nil && detectSvc != nil {
		telemetrySvc.SetDetectionReconciler(ctx, detectSvc)
	}
	if developmentTicketRunner != nil {
		// topology: id=loop:ticket-runner-dev
		go developmentTicketRunner.Run(ctx)
		observeCapability("ticketing", capabilitiesuc.ReadinessAvailable, "The development ticket runner is wired in this API process.")
	}
	// The API stops owning global periodic work once SYNAPSE_SINGLETON_OWNER=control moves it to the control
	// worker's leader (#1559 section 4); barriers and per-replica loops stay here either way.
	apiLoops := apiSingletonLoops(cfg)
	// Under legacy every loop that apiLoops grants, and the elector, run only while no control worker holds
	// the control owner's lease, so a rollback to legacy never keeps them running beside a control leader.
	ownerGate, ownerGateErr := newOwnerGate(ctx, cfg, leaderStore, clock, log)
	if ownerGateErr != nil {
		log.Error("singleton owner gate configuration invalid", "err", ownerGateErr)
		os.Exit(1)
	}
	if databasePool != nil {
		identityMaintenance, identityErr := identitycompose.New(cfg, databasePool, notificationSender, clock, ids, log)
		if identityErr != nil {
			log.Error("identity maintenance initialization failed", "err", identityErr)
		} else {
			// topology: id=loop:identity-heartbeat
			go identityMaintenance.HeartbeatTask()(ctx)
			if apiLoops["loop:identity-maintenance"] {
				// topology: id=loop:identity-maintenance
				go ownerGate.then(identityMaintenance.CleanupTask())(ctx)
			}
			if apiLoops["loop:identity-alert-delivery"] {
				if alerts := identityMaintenance.AlertTask(); alerts != nil {
					// topology: id=loop:identity-alert-delivery
					go ownerGate.then(alerts)(ctx)
				}
			}
		}
	}
	if promotionRunner != nil {
		startupTimeout := cfg.PromotionReconcileInterval
		if startupTimeout <= 0 {
			startupTimeout = time.Minute
		}
		startupCtx, cancelPromotionStartup := context.WithTimeout(ctx, startupTimeout)
		// topology: id=barrier:promotion-reconcile
		if err := promotionRunner.RunOnce(startupCtx); err != nil && startupCtx.Err() == nil {
			log.Warn("promotion reconciliation startup run failed", "err", err)
		}
		cancelPromotionStartup()
		if apiLoops["loop:promotion-reconcile"] {
			// topology: id=loop:promotion-reconcile
			go ownerGate.then(func(ctx context.Context) { promotionRunner.RunPeriodic(ctx, cfg.PromotionReconcileInterval) })(ctx)
		}
	}
	if detectionRunner != nil {
		startupTimeout := cfg.FleetDetectionReconcileInterval
		if startupTimeout <= 0 {
			startupTimeout = time.Minute
		}
		startupCtx, cancelDetectionStartup := context.WithTimeout(ctx, startupTimeout)
		// topology: id=barrier:detection-reconcile
		if err := detectionRunner.RunOnce(startupCtx); err != nil && startupCtx.Err() == nil {
			log.Warn("detection reconciliation startup run failed", "err", err)
		}
		cancelDetectionStartup()
		if apiLoops["loop:detection-reconcile"] {
			// topology: id=loop:detection-reconcile
			go ownerGate.then(func(ctx context.Context) { detectionRunner.RunPeriodic(ctx, cfg.FleetDetectionReconcileInterval) })(ctx)
		}
	}
	if fleetAuditRunner != nil {
		// Startup recovery first: intentions committed before the last shutdown must reach the audit
		// chain before this process starts admitting new fleet state.
		startupCtx, cancelFleetAuditStartup := context.WithTimeout(ctx, fleetaudit.DefaultInterval)
		// topology: id=barrier:fleet-audit-reconcile
		if err := fleetAuditRunner.RunOnce(startupCtx); err != nil && startupCtx.Err() == nil {
			log.Warn("fleet audit reconciliation startup run failed", "err", err)
		}
		cancelFleetAuditStartup()
		if apiLoops["loop:fleet-audit-reconcile"] {
			// topology: id=loop:fleet-audit-reconcile
			go ownerGate.then(func(ctx context.Context) { fleetAuditRunner.RunPeriodic(ctx, fleetaudit.DefaultInterval) })(ctx)
		}
	}
	if responseRunner != nil {
		startupCtx, cancelResponseStartup := context.WithTimeout(ctx, responseuc.DefaultReconciliationInterval)
		// topology: id=barrier:response-reconcile
		startupErr := responseRunner.RunOnce(startupCtx)
		if startupErr == nil {
			startupErr = startupCtx.Err()
		}
		cancelResponseStartup()
		if startupErr != nil {
			if cfg.ResponseExecutionEnabled {
				log.Error("response reconciliation startup run failed with live execution enabled", "err", startupErr)
				os.Exit(1)
			}
			log.Warn("response reconciliation startup run failed", "err", startupErr)
		}
		if apiLoops["loop:response-reconcile"] {
			// topology: id=loop:response-reconcile
			go ownerGate.then(func(ctx context.Context) { responseRunner.RunPeriodic(ctx, responseuc.DefaultReconciliationInterval) })(ctx)
		}
	}
	if apiLoops["loop:approval-sweeper"] {
		// topology: id=loop:approval-sweeper
		go ownerGate.then(func(ctx context.Context) { approvalSvc.RunSweeper(ctx, cfg.ApprovalSweepInterval) })(ctx) // fail-closed HITL approval timeouts for agent + DAST
	}

	// AI agent orchestration. Off unless SYNAPSE_AGENT_ENABLED.
	if cfg.AgentEnabled {
		if cfg.LLMModel == "" {
			log.Error("SYNAPSE_AGENT_ENABLED requires SYNAPSE_LLM_MODEL (and a reachable SYNAPSE_LLM_BASE_URL)")
			os.Exit(1)
		}
		llm, lerr := openai.New(cfg.LLMBaseURL, cfg.LLMAPIKey, cfg.LLMModel, cfg.LLMTimeout)
		if lerr != nil {
			log.Error("llm client init failed", "err", lerr) // never logs the key
			os.Exit(1)
		}
		reconToolList := make([]ports.ReconTool, 0, len(recontools.Registry()))
		for _, t := range recontools.Registry() {
			reconToolList = append(reconToolList, t)
		}
		agentCatalog, cerr := agenttools.New(shownFindings, evidenceStore, reconToolList, auditLog, clock, ids)
		if cerr != nil {
			log.Error("agent catalog init failed", "err", cerr)
			os.Exit(1)
		}
		// Enable the agent's tools through the SHARED toolset helper so the inline (here) and durable
		// (synapse-worker) catalogs advertise an IDENTICAL tool set — the durable/inline parity guarantee
		// (#161). Planning + findings + hypotheses + reachability are always on; judgments + writeup drafts
		// mirror their feature flags (assigned only when the concrete service is non-nil, to avoid a
		// non-nil interface wrapping a typed-nil pointer).
		toolset := agenttools.AgentToolset{
			Findings:     exploitationService, // record unproven findings (score 0)
			Hypotheses:   exploitationService, // propose attack-chain hypotheses (score 0; gated until human-verified)
			Reachability: scanResultStore,     // read dep-graph reachability facts (T0/T1)
		}
		if judgmentSvc != nil { // PROPOSE reachability/critique/… judgments (score 0); verify stays human-only (PermReview)
			toolset.Judgments = judgmentSvc
		}
		if writeupDraftSvc != nil { // PROPOSE finding write-up drafts (prose); edit/accept stays human-only
			toolset.WriteupDrafts = writeupDraftSvc
		}
		if agentIncidentSvc != nil { // READ one incident of the engagement, so a hypothesis can cite what it saw
			toolset.Incidents = agentIncidentSvc
		}
		if terr := agentCatalog.EnableAgentToolset(toolset); terr != nil {
			log.Error("agent toolset wiring failed", "err", terr)
			os.Exit(1)
		}
		// The executor drives recon through the SAME dispatcher-backed recon service (in-process
		// pool), so the inline agent never starves a queue claim. A durable agent-on-worker would
		// need a dedicated dispatcher-backed recon service to avoid a poll/claim self-deadlock.
		agentExec, xerr := orchestrator.NewReconExecutor(reconService, evidenceService, clock, 500*time.Millisecond, cfg.ReconTimeout+time.Minute)
		if xerr != nil {
			log.Error("agent executor init failed", "err", xerr)
			os.Exit(1)
		}
		orch, oerr := orchestrator.New(llm, agentCatalog, safetyGate, agentExec, evidenceService, agentSessionStore, approvalStore, auditLog, clock, ids,
			orchestrator.Config{
				Model: cfg.LLMModel, ProviderBase: cfg.LLMBaseURL,
				MaxSteps: cfg.AgentMaxSteps, TokenBudget: cfg.AgentTokenBudget, MaxDuration: cfg.AgentMaxDuration, MaxParallel: cfg.AgentMaxParallel,
			})
		if oerr != nil {
			log.Error("orchestrator init failed", "err", oerr)
			os.Exit(1)
		}
		if agentRunLock != nil {
			orch.SetRunLock(agentRunLock) // advisory session lock – cannot expire mid-LLM-loop
		}
		// Make this orchestrator's runs reachable by the offensive kill switch.
		orch.SetRunRegistry(agentRunRegistry)
		orch.SetPlanStore(planStore)         // drive a proposed plan DAG (node-CAS idempotency)
		orch.SetDecisionStore(decisionStore) // structured decision-log projection
		// Durable dispatch when SYNAPSE_AGENT_VIA_WORKER (requires the recon worker + Postgres):
		// the API enqueues and synapse-worker drives + survives restart. Otherwise the API runs
		// the agent inline (bounded by AgentConcurrency; NOT durable – a crash strands the run).
		var agentQueue ports.JobQueue
		if cfg.AgentViaWorker || toolExecution == config.ToolExecutionDispatchOnly {
			if reconQueue == nil {
				log.Error("durable agent execution requires Postgres (the durable queue)")
				os.Exit(1)
			}
			agentQueue = reconQueue
		}
		router.EnableAgent(orch, agentSessionStore, approvalSvc, approvalStore, agentQueue, cfg.AgentConcurrency, cfg.AgentQueueDepth)
		router.SetAgentDecisionStore(decisionStore) // GET …/decisions
		router.SetAgentPlanStore(planStore)         // GET …/plan
		router.SetAgentRunContext(ctx)              // inline runs cancel on shutdown
		if agentQueue != nil {
			log.Info("AI agent orchestration ENABLED (durable via synapse-worker)", "model", cfg.LLMModel, "approval_mode", cfg.AgentApprovalMode)
		} else {
			log.Info("AI agent orchestration ENABLED (inline, non-durable; bounded)", "model", cfg.LLMModel, "approval_mode", cfg.AgentApprovalMode, "concurrency", cfg.AgentConcurrency)
		}
	}

	if scaWorker != nil {
		// topology: id=consumer:sca-inline
		go func() { _ = scaWorker.Run(ctx) }() // in-process SCA worker; drains on shutdown
	}
	// Stale-scan sweeper: reclaim scan jobs a crash left `running` with no live owner
	// (stranded without a dead-letter event). Lease-as-liveness, parity with recon.
	//
	// It runs on every Postgres deployment, not only the ones that wire a worker. One
	// stranded row blocks the engagement permanently: scan_jobs_one_running_per_engagement
	// rejects the next scan with a conflict, and under SYNAPSE_SINGLETON_OWNER=legacy the API
	// is the only process that runs when synapse-worker is not deployed. Under control the
	// control worker's leader sweeps instead. Both sweepers share one gate.
	if reconRunLock != nil && apiLoops["loop:sca-stale-scan-sweeper"] {
		// topology: id=loop:sca-stale-scan-sweeper
		go ownerGate.then(func(ctx context.Context) {
			staleFor := cfg.ScanTimeout + 5*time.Minute
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				if n, err := scaService.SweepStaleScans(ctx, staleFor); err != nil && ctx.Err() == nil {
					log.Warn("sca stale-scan sweep failed", "err", err)
				} else if n > 0 {
					log.Info("sca stale-scan sweeper reclaimed stranded scans", "count", n)
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})(ctx)
		// Same reclaim for recon: without it a run the API was executing when it restarted
		// stays `running` in the dashboard forever.
		// topology: id=loop:recon-stale-run-sweeper
		go ownerGate.then(func(ctx context.Context) {
			staleFor := cfg.ReconTimeout + 5*time.Minute
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				if n, err := reconService.SweepStaleRuns(ctx, staleFor); err != nil && ctx.Err() == nil {
					log.Warn("recon stale-run sweep failed", "err", err)
				} else if n > 0 {
					log.Info("recon stale-run sweeper reclaimed stranded runs", "count", n)
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})(ctx)
	}
	if vulnerabilityWorker != nil {
		// topology: id=consumer:vulnerability-inline
		go func() { _ = vulnerabilityWorker.Run(ctx) }()
	}

	var vulnerabilityLeadership vulnerabilityscheduler.Leadership = vulnerabilityscheduler.AlwaysLeader{}
	if cfg.LeaderElectionEnabled && leaderStore == nil {
		log.Warn("leader election enabled but ignored: it requires Postgres (a single in-memory process is trivially the leader)")
	}
	// Under control ownership the obligations above run only while a control worker leads its lease, so the
	// API watches that lease and says so loudly when nobody holds it.
	if apiLoops["loop:control-owner-watch"] && leaderStore != nil {
		if reader, ok := leaderStore.(ports.LeaderLeaseReader); ok {
			resource := cfg.ControlMaintenanceResource()
			// topology: id=loop:control-owner-watch
			go leaderuc.WatchLease(ctx, reader, clock, resource, 2*cfg.LeaderTerm, cfg.LeaderTerm, 10*time.Minute, func(held bool) {
				if held {
					log.Info("control worker holds the singleton lease", "resource", resource)
					return
				}
				log.Error("no control worker holds the singleton lease; approval timeouts, stale-work reclaim, identity cleanup and fleet audit delivery are not running",
					"resource", resource, "owner", cfg.SingletonOwner)
			})
		}
	}
	// The API's elector only gates its vulnerability scheduler; under control ownership that scheduler runs
	// in the control worker, so the API campaigns for nothing.
	if cfg.LeaderElectionEnabled && leaderStore != nil && apiLoops["lease:api-elector"] {
		elector, eerr := leaderuc.NewElector(leaderStore, auditLog, clock, cfg.LeaderResource, ids.NewID().String(), cfg.LeaderTerm, cfg.LeaderRenew)
		if eerr != nil {
			log.Error("leader election enabled but misconfigured (require 0 < renew < term/2)", "err", eerr)
			os.Exit(1)
		}
		vulnerabilityLeadership = elector
		// topology: id=lease:api-elector
		go ownerGate.then(elector.Run)(ctx)
		log.Info("leader election ENABLED", "resource", cfg.LeaderResource, "term", cfg.LeaderTerm, "renew", cfg.LeaderRenew)
	}
	if cfg.VulnerabilitySchedulerEnabled && leaderStore != nil && !cfg.LeaderElectionEnabled {
		log.Error("vulnerability scheduler requires SYNAPSE_LEADER_ENABLED with Postgres")
		os.Exit(1)
	}
	if cfg.VulnerabilitySchedulerEnabled {
		scheduler, serr := vulnerabilityscheduler.New(
			vulnerabilitySourceStore,
			vulnerabilityRunStore,
			repo.(ports.VulnerabilityReconciliationTenantStore),
			vulnerabilityQueue,
			vulnerabilityMonitor,
			clock,
			vulnerabilityLeadership,
			vulnerabilityscheduler.Config{
				PollInterval:  cfg.VulnerabilitySchedulerPollInterval,
				StaleAfter:    cfg.VulnerabilitySchedulerStaleAfter,
				JitterPercent: cfg.VulnerabilitySchedulerJitter,
				DispatchLimit: cfg.VulnerabilitySchedulerDispatch,
				MaxQueueDepth: cfg.VulnerabilitySchedulerQueueDepth,
				RecoveryLimit: cfg.VulnerabilitySchedulerRecovery,
			},
		)
		if serr != nil {
			log.Error("vulnerability scheduler init failed", "err", serr)
			os.Exit(1)
		}
		scheduler.SetLogger(log)
		scheduler.SetRuntimeRecovery(vulnerabilityRuntime)
		// topology: id=loop:vulnerability-scheduler
		go scheduler.Run(ctx)
		log.Info("vulnerability scheduler ENABLED",
			"poll", cfg.VulnerabilitySchedulerPollInterval,
			"stale_after", cfg.VulnerabilitySchedulerStaleAfter,
			"dispatch_limit", cfg.VulnerabilitySchedulerDispatch,
			"max_queue_depth", cfg.VulnerabilitySchedulerQueueDepth,
			"recovery_limit", cfg.VulnerabilitySchedulerRecovery,
		)
	}

	// One bounded check per analysis helper at startup, never per request. A dispatch-only API runs no helper,
	// so it leaves them unknown.
	if toolExecution != config.ToolExecutionDispatchOnly {
		for _, helper := range scacompose.CheckHelpers(ctx, cfg, scaSandbox) {
			observeCapability(helper.Key, helper.State, helper.Reason)
		}
	}

	// Optional-subsystem catalog for GET /api/v1/capabilities: every field is one resolved
	// SYNAPSE_* switch, so a client can tell a disabled subsystem from a broken one.
	capabilitySvc, err := capabilitiesuc.NewService(capabilitiesuc.Flags{
		Fleet:                cfg.FleetEnabled,
		FleetAssets:          cfg.FleetAssetsEnabled,
		FleetHostIngest:      cfg.FleetHostIngestEnabled,
		FleetClusterIngest:   cfg.FleetClusterIngestEnabled,
		FleetTelemetryIngest: cfg.FleetTelemetryIngestEnabled,
		FleetDetectionIngest: cfg.FleetDetectionIngestEnabled,
		CSPM:                 cfg.CSPMEnabled,
		Agent:                cfg.AgentEnabled,
		FPTriage:             cfg.FPTriageEnabled,
		SLA:                  cfg.SLAEnabled,
		Judgments:            cfg.JudgmentsEnabled,
		Sandbox:              cfg.SandboxEnabled,
		WriteupDrafts:        cfg.WriteupDraftsEnabled,
		Taint:                cfg.TaintEnabled,
		JSReachability:       cfg.JSReachabilityEnabled,
		SingleTenant:         cfg.SingleTenant,
		OIDC:                 cfg.OIDCEnabled,
		Ownership:            cfg.OwnershipMode != "off" && databasePool != nil,
		InboundWebhooks:      cfg.InboundWebhooksEnabled,
		Notifications:        cfg.NotificationEnabled,
		Ticketing:            cfg.TicketingEnabled,
		Misconfig:            cfg.MisconfigEnabled,
		ASTHelper:            scacompose.UsesASTHelper(cfg),
		// Document publishing has no feature switch. Its routes are wired above only after a
		// durable PostgreSQL pool exists and all constructors succeed, so advertise the same
		// composition condition rather than telling operators to set a nonexistent boolean.
		DocumentPublishing: databasePool != nil,
		// Read from the driver registry, so a newly registered driver is advertised without a
		// catalog edit; the kill switch then removes the types the operator turned off.
		NotificationChannelTypes:      channelTypeNames(notificationSender.ChannelTypes()),
		NotificationProvidersDisabled: cfg.NotificationProvidersDisabled,
		// Built after every subsystem is wired, so the observations recorded while wiring are
		// complete. Routes are materialized only below, so nothing reads the catalog earlier.
		Observations: capabilityObservations,
		Clock:        clock,
		DAST:         &dastWiring,
	})
	if err != nil {
		log.Error("capability catalog init failed", "err", err)
		os.Exit(1)
	}
	router.SetCapabilities(capabilitySvc)

	var metricsHandler http.Handler
	if metrics != nil {
		metricsHandler = metrics.Handler()
	}
	listeners := []httpserver.Listener{{Name: "http server", Addr: cfg.HTTPAddr, Handler: router.Handler()}}
	if metricsHandler != nil {
		listeners = append(listeners, httpserver.Listener{Name: "metrics server", Addr: cfg.MetricsAddr, Handler: metricsHandler})
	}
	if privateAuthorityHandler != nil {
		listeners = append(listeners, httpserver.Listener{
			Name: "private worker authority", Addr: cfg.EgressGrantAuthorityAddr, Handler: privateAuthorityHandler,
			Timeouts: httpserver.Timeouts{ReadHeader: 5 * time.Second, Write: 15 * time.Second, Idle: 30 * time.Second},
		})
	}
	if err := httpserver.RunListeners(ctx, listeners, log); err != nil {
		log.Error("server error", "err", err)
		os.Exit(1)
	}
}

func configureAPIGoBinaryReachability(cfg config.Config, scaService *scauc.Service, judgmentSvc *analysisuc.Service, auditLog ports.AuditLogger, clock ports.Clock, log *slog.Logger) error {
	if !cfg.GoBinaryReachabilityEnabled || !requireJudgmentsOrSkip(log, judgmentSvc != nil, "SYNAPSE_REACH_GOBIN", "go-binary reachability") {
		return nil
	}
	if err := installGoBinaryReachability(scaService, judgmentSvc, auditLog, clock); err != nil {
		return err
	}
	log.Info("Go-binary affected-symbol reachability ENABLED (raise-only, PCLNTAB calls from main.main)")
	return nil
}

// installGoBinaryReachability wires the API scan pipeline to the raise-only Go-binary proof coordinator.
func installGoBinaryReachability(scaService *scauc.Service, judgmentSvc *analysisuc.Service, auditLog ports.AuditLogger, clock ports.Clock) error {
	if scaService == nil {
		return fmt.Errorf("%w: Go-binary reachability requires an SCA service", shared.ErrValidation)
	}
	coord, err := reachproof.NewCoordinatorForLanguage(gobinreach.NewEntryCallAnalyzer(), judgmentSvc, auditLog, clock, judgment.Tier2, reachproof.LanguageGoBinary)
	if err != nil {
		return err
	}
	scaService.SetGoBinaryReachability(coord.WithRaiseOnly())
	return nil
}

// scaJobHandler binds the SCA service to the worker's Handler + DeadLetterer interfaces:
// running a scan job is RunScanJob; dead-lettering one finalizes the backing ScanJob to a
// terminal failed state (parity with recon + agent), so a stranded scan is operator-visible
// rather than stuck non-terminal with no result.
type scaJobHandler struct{ svc *scauc.Service }

type vulnerabilitySyncJobHandler struct{ svc *vulnerabilitymonitor.Service }

type vulnerabilityReconcileJobHandler struct {
	svc *vulnerabilityreconciliation.Service
}

type integrationJobHandler struct{ svc *integrationuc.Service }

func (handler integrationJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return handler.svc.HandleJob(ctx, job.ID, job.Payload)
}

func (handler integrationJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, _ error) error {
	return handler.svc.OnDeadLetter(ctx, job.Payload)
}

type assessmentComparisonJobHandler struct{ svc *comparisonuc.Service }

type assessmentClosureReportJobHandler struct{ svc *cycleuc.ClosureReportService }

func (handler assessmentClosureReportJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return handler.svc.HandleJob(ctx, job)
}

func (handler assessmentComparisonJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return handler.svc.HandleJob(ctx, job.Payload)
}

func (handler assessmentComparisonJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, _ error) error {
	return handler.svc.OnDeadLetter(ctx, job.Payload)
}
func (h vulnerabilityReconcileJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	_, err := h.svc.ExecuteJob(ctx, job.ID)
	return err
}

func (h vulnerabilityReconcileJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailJob(ctx, job.ID, cause)
}

func (h vulnerabilitySyncJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	_, err := h.svc.ExecuteJob(ctx, job.ID)
	return err
}

func (h vulnerabilitySyncJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailJob(ctx, job.ID, cause)
}

func (h scaJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.RunScanJob(ctx, job.Payload)
}

func (h scaJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailStrandedScanJob(ctx, job.Payload, cause)
}

// channelTypeNames converts the notification registry's channel types to the plain names the
// capability catalog carries.
// oidcHTTPPrincipal maps the BFF principal to the HTTP boundary shape, keeping the session id and
// lineage origin the authorization principal carries.
func oidcHTTPPrincipal(p identitybff.Principal) httpapi.OIDCPrincipal {
	return httpapi.OIDCPrincipal{ID: p.ID, Name: p.Name, Role: p.Role, TenantID: p.TenantID, SessionID: p.SessionID, AuthenticatedAt: p.AuthenticatedAt}
}

func channelTypeNames[T ~string](types []T) []string {
	out := make([]string, len(types))
	for i, channelType := range types {
		out[i] = string(channelType)
	}
	return out
}

// enableAtomicSCACompletion gives the API's in-process SCA worker the same atomic completion the worker
// binary uses (#1559 section 2): a claimed scan refuses to complete through separate writes.
func enableAtomicSCACompletion(svc *scauc.Service, pool *pgxpool.Pool, queue ports.JobQueue, log *slog.Logger) {
	completer, ok := queue.(ports.LeasedJobCompleter)
	if pool == nil || !ok {
		log.Error("in-process SCA worker needs a PostgreSQL queue that supports leased completion")
		os.Exit(1)
	}
	svc.SetAtomicCompletion(postgres.NewTenantTransactionRunner(pool), completer)
}

// apiSingletonLoops lists, by their row in docs/guide/background-ownership.md, the global periodic loops
// this API runs under cfg's SYNAPSE_SINGLETON_OWNER. Under control the control worker's leader runs the
// moved ones and the API watches that worker's lease instead. The promotion, detection and response startup
// barriers stay here under both owners, and the response barrier still fails closed with live execution on.
//
// Response reconciliation is a deliberate exception. With SYNAPSE_RESPONSE_EXECUTION_ENABLED on, this API
// keeps its periodic loop under control too: it holds the live executor posture, which the control worker
// cannot see, and the worker reconciles only the attempts its own executor journaled. The two runs overlap
// safely, as N API replicas always did: attempt claims are compare-and-set, Halt is monotonic, and audit
// delivery is RecordOnce. Follow-up (#1559): publish the executor posture so control can own the loop alone.
func apiSingletonLoops(cfg config.Config) map[string]bool {
	owns := cfg.SingletonOwner != config.SingletonOwnerControl
	return map[string]bool{
		"loop:identity-maintenance":    owns,
		"loop:identity-alert-delivery": owns,
		"loop:fleet-audit-reconcile":   owns,
		"loop:approval-sweeper":        owns,
		"loop:sca-stale-scan-sweeper":  owns,
		"loop:recon-stale-run-sweeper": owns,
		"lease:api-elector":            owns,
		"loop:control-owner-watch":     !owns,
		"loop:promotion-reconcile":     owns,
		"loop:detection-reconcile":     owns,
		"loop:response-reconcile":      owns || cfg.ResponseExecutionEnabled,
	}
}
