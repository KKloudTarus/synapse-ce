// Package scacompose shares SCA execution composition between API and worker roots.
package scacompose

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/taint"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/fptriagecache"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/sbomcache"
	egressinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/egress"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/llm/openai"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/secretverify"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourcesnippet"
	asttool "github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/bincat"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gomodgraph"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gradleresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/grype"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ignorefile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/imageconfig"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jarchecksum"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jarhash"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jarlicense"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jvmreach"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensefile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/manifest"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/manifestresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/mavencoord"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/mavenresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/msi"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/npmresolve"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/nvd"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ospkg"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/osv"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/qualityprofile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/sast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/secretscan"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/syft"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/taintrules"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/vexfile"
	"github.com/KKloudTarus/synapse-ce/internal/platform/binregistry"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fptriage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/taintscan"
)

// Execution holds the concrete SCA execution adapters. Sandbox and SyftGen are
// exposed because the composition root still needs them (taint call-graph, SBOM cross-check).
type Execution struct {
	Sandbox  *sandbox.Runner
	SyftGen  *syft.Generator
	Acquirer ports.Acquirer
	SBOMGen  ports.SBOMGenerator
	Sources  []ports.DetectionSource
}

// BuildExecution constructs the SCA tool adapters: syft, grype, the SCA sandbox
// (fail-closed when SYNAPSE_SANDBOX_ENABLED), sandboxed acquisition, the SBOM producer
// select, and the detection sources.
func validateProductionNetworkedTools(cfg config.Config) error {
	if !cfg.IsProduction() {
		return nil
	}
	var enabled []string
	for name, on := range map[string]bool{
		"SYNAPSE_MAVEN_RESOLVE_ENABLED":    cfg.MavenResolveEnabled,
		"SYNAPSE_GRADLE_RESOLVE_ENABLED":   cfg.GradleResolveEnabled,
		"SYNAPSE_NPM_RESOLVE_ENABLED":      cfg.NPMResolveEnabled,
		"SYNAPSE_MANIFEST_RESOLVE_ENABLED": cfg.ManifestResolveEnabled,
	} {
		if on {
			enabled = append(enabled, name)
		}
	}
	if len(enabled) == 0 {
		return nil
	}
	slices.Sort(enabled)
	return fmt.Errorf("production networked SCA tools require authoritative signed scan grants and are not yet supported: %s", strings.Join(enabled, ", "))
}

// TargetFloor builds the operator's acquisition floor from configuration. The project upload
// directory is the one archive store the server acquires from directly; uploads to an engagement
// are materialized behind acquire.GuardPaths and never meet it.
func TargetFloor(cfg config.Config) (acquire.TargetFloor, error) {
	serverDirs := []string{cfg.EngagementSourceDir, cfg.ProjectSourceArtifactDir, cfg.ScanCacheDir}
	if cfg.AuditFile != "" {
		serverDirs = append(serverDirs, filepath.Dir(cfg.AuditFile))
	}
	floor, err := acquire.NewTargetFloor(cfg.LocalScanRoots, []string{cfg.ProjectUploadDir}, serverDirs, cfg.AllowPrivateAcquisitionOrigins)
	if err != nil {
		return acquire.TargetFloor{}, fmt.Errorf("SYNAPSE_LOCAL_SCAN_ROOTS: %w", err)
	}
	return floor, nil
}

// ProjectArchiveObjects is where uploaded Project archives are copied for workers on other hosts:
// the S3-compatible store when SYNAPSE_BLOB_ENDPOINT is set, otherwise nil. Without an endpoint
// every process already shares one host or one mounted SYNAPSE_PROJECT_UPLOAD_DIR, and a second
// local copy would only double the disk an upload takes.
func ProjectArchiveObjects(cfg config.Config, objects ports.ObjectStore) ports.ObjectStore {
	if strings.TrimSpace(cfg.BlobEndpoint) == "" {
		return nil
	}
	return objects
}

const (
	scaSandboxReadyWait     = 60 * time.Second
	scaSandboxReadyInterval = 250 * time.Millisecond
)

// newSCASandbox builds the SCA sandbox runner, retrying until cgroup limits are enforced like
// the launch gate does. If the readiness window closes without limits it still returns the
// probe-validated runner so the worker can log the absence and withhold scans that need the
// sandbox. A permanently unusable sandbox still fails closed through NewRunner's error.
func newSCASandbox(cfg config.Config, log *slog.Logger) (*sandbox.Runner, error) {
	ctx, cancel := context.WithTimeout(context.Background(), scaSandboxReadyWait)
	defer cancel()
	sb, err := sandbox.NewRunnerReady(ctx, cfg.ScanTimeout, cfg.ReconMaxOutput, cfg.SandboxMemMax, cfg.SandboxPidsMax, scaSandboxReadyInterval)
	if err == nil {
		return sb, nil
	}
	sb, fallbackErr := sandbox.NewRunner(cfg.ScanTimeout, cfg.ReconMaxOutput, cfg.SandboxMemMax, cfg.SandboxPidsMax)
	if fallbackErr != nil {
		return nil, fallbackErr
	}
	if log != nil {
		log.Warn("SCA sandbox cgroup resource limits are NOT enforced; scans that need the sandbox will not be claimed", "err", err)
	}
	return sb, nil
}

func BuildExecution(cfg config.Config, log *slog.Logger, advisoryStore ports.AdvisoryStore, gitCreds ports.GitCredentialResolver) (Execution, error) {
	if err := validateProductionNetworkedTools(cfg); err != nil {
		return Execution{}, err
	}
	if err := cfg.ValidateSASTFindingBudget(); err != nil {
		return Execution{}, err
	}
	floor, err := TargetFloor(cfg)
	if err != nil {
		return Execution{}, err
	}
	// gitCreds authenticates a server-initiated clone of a PRIVATE repository from a tenant
	// source-control connector; nil (no connector store wired) clones public repos only.
	localAcquirer := acquire.New().WithMaxWorkspaceBytes(cfg.MaxWorkspaceBytes).WithImageRootFS(cfg.ImageRootFSEnabled).WithComparisonDepth(cfg.ProjectGitComparisonDepth).WithGitCredentialResolver(gitCreds).WithTargetFloor(floor)
	var acquirer ports.Acquirer = localAcquirer
	var scaSandbox *sandbox.Runner
	var sbomGen ports.SBOMGenerator
	var detectionSources []ports.DetectionSource
	// SCA tool sandboxing (closes audit finding D2): syft + grype are offline, so
	// when the sandbox is enabled they run in an ISOLATED sandbox (read-only FS, no
	// network, dropped caps) – no egress/vault needed. Build/parse output is unchanged.
	syftGen := syft.New(cfg.SyftBin)
	grypeSrc := grype.New(cfg.GrypeBin, cfg.GrypeDBDir).WithOffline(cfg.Offline)
	if cfg.SandboxEnabled {
		sb, serr := newSCASandbox(cfg, log)
		if serr != nil {
			// Fail CLOSED (re-audit fix): the operator explicitly asked for the sandbox
			// (SYNAPSE_SANDBOX_ENABLED=true); if it cannot be built we must NOT silently
			// degrade to a direct host exec of syft/grype/git. Refuse to start –
			// mirrors the worker (which os.Exit's) and the prod-vault-key hardening.
			return Execution{}, fmt.Errorf("SYNAPSE_SANDBOX_ENABLED is set but the sandbox is unavailable – refusing to run SCA/acquisition UNSANDBOXED; install bubblewrap or unset the flag: %w", serr)
		}
		scaSandbox = sb
		// Syft and Grype carry no EgressPolicy, so they remain network-isolated. Remote
		// acquisition is still attached to this exact runner, but its legacy HostNetwork
		// request is rejected before Bubblewrap starts until scan grants have an authoritative
		// execution aggregate and issuer branch.
		scaSandbox.SetBinaryRegistry(binregistry.New(cfg.ToolHashes, true))
		// The manifest resolvers run on this same runner and DO carry an egress policy, because
		// resolving a lockfile-less manifest means asking the registry. Without an applier here the
		// sandbox refused each of them with "egress policy but egress enforcement is not
		// configured", so a project with a manifest and no lockfile resolved to nothing and the
		// scan called it "no recognized dependency manifests".
		//
		// Attaching the applier opens nothing on its own: the egress path engages only for a spec
		// that carries a policy, so syft, grype and git stay in a closed netns exactly as before.
		// Probed rather than assumed, and degraded with a warning, the way recon does it: the
		// applier needs CAP_NET_ADMIN and CAP_SYS_ADMIN, which an unprivileged API lacks.
		if app, aerr := egressinfra.NewApplier(); aerr == nil {
			probeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			perr := app.Probe(probeCtx)
			cancel()
			if perr == nil {
				scaSandbox.SetEgress(app)
				log.Info("manifest resolution can reach its registries (sandboxed, scope-restricted netns)")
			} else {
				log.Warn("sandbox egress not usable here – a manifest without a lockfile cannot be resolved and its components will be missing", "err", perr)
			}
		} else {
			log.Warn("sandbox egress applier unavailable (no ip/iptables) – a manifest without a lockfile cannot be resolved", "err", aerr)
		}
		syftGen = syftGen.WithRunner(scaSandbox)
		grypeSrc = grypeSrc.WithRunner(scaSandbox)
		localAcquirer = localAcquirer.WithSandbox(scaSandbox, false)
		acquirer = localAcquirer
		log.Info("SCA tools (syft/grype) run sandboxed-isolated; network acquisition is fail-closed pending signed scan grants")
	} else {
		// Named syft and grype, which the default configuration no longer runs: the owned parsers are
		// the SBOM producer and the detection sources are advisory data. What the warning is actually
		// about is any external binary the scan shells out to, which is git plus whichever third-party
		// tools an operator has opted back in.
		log.Warn("SANDBOX DISABLED (SYNAPSE_SANDBOX_ENABLED is off) – git and any opted-in external scan tools run UNSANDBOXED with NO seccomp/rootfs/egress/cgroup containment; dev only, never production")
	}
	// SBOM producer select: default ownsbom (the detection-independent owned parsers across 23 ecosystems,
	// emitting dependency-graph edges; pure-Go, no exec, so no sandbox) or the pinned Syft binary as an
	// opt-in cross-check. The kind decision (including empty → owned default) is single-sourced in
	// ResolveSBOMProducerKind. The default flip (EPIC #1034, #1037) was gated on the scabench oracle and Syft
	// dep-graph parity passing.
	producerKind, pkErr := ResolveSBOMProducerKind(cfg)
	if pkErr != nil {
		return Execution{}, pkErr
	}
	switch producerKind {
	case SBOMProducerOwned:
		// POM fetching closes the Maven tree on a machine that has never run Maven, which is what a CI runner
		// is. Under --offline it stays nil, matching what the flag promises for every registry resolver.
		ownOpts := ownsbom.RegistryOptions{}
		if !cfg.Offline {
			ownOpts.MavenPOMFetcher = ownsbom.NewHTTPPOMFetcher(ownsbom.DefaultPOMCacheDir())
		}
		reg, rerr := ownsbom.DefaultRegistryWith(ownOpts)
		if rerr != nil {
			return Execution{}, fmt.Errorf("build ownsbom SBOM producer: %w", rerr)
		}
		sbomGen = reg
		log.Info("SBOM producer = ownsbom (default; detection-independent owned parsers across 23 ecosystems with dep-graph edges; no third-party scanner)")
	case SBOMProducerSyft:
		sbomGen = syftGen
		log.Info("SBOM producer = syft (opt-in cross-check; pinned binary; CycloneDX dep-graph edges)")
	}
	// The owned producer walks a filesystem; unlike Syft it cannot catalog a packed OCI image layout, so an
	// image-target scan yields components only from the materialized rootfs. With rootfs materialization off
	// (SYNAPSE_IMAGE_ROOTFS_ENABLED=false) an image scan under the owned producer would find NO components and
	// silently report zero vulnerabilities. Warn loudly so the incompatibility is never silent; image scans
	// need either rootfs materialization on (the default) or SYNAPSE_SBOM_PRODUCER=syft.
	if producerKind == SBOMProducerOwned && !cfg.ImageRootFSEnabled {
		log.Warn("owned SBOM producer with image rootfs materialization OFF: image-target scans will find NO components and report zero vulnerabilities; set SYNAPSE_IMAGE_ROOTFS_ENABLED=true (default) or SYNAPSE_SBOM_PRODUCER=syft for image targets")
	}
	// Detection sources are config-driven (SYNAPSE_DETECTION_SOURCES). Each name maps to one of
	// Synapse's own source instances; the resolved list is ordered and, when the var is set,
	// authoritative — so an operator can drop Grype entirely (e.g. "osv,advisory-store") and run on
	// the owned advisory store + live OSV for an Anchore-free posture, instead of relying on binary
	// absence. Empty preserves the legacy default derived from the flags.
	var osvSrc ports.DetectionSource // nil under offline: a requested "osv" is then skipped, not run
	if !cfg.Offline {
		osvSrc = osv.New(cfg.OSVBaseURL, nil)
	}
	var advSrc ports.DetectionSource
	if advisoryStore != nil {
		owned := ownadvisory.New(advisoryStore)
		// A curated advisory-id -> affected-symbol overlay enriches findings so non-Go / NVD-CSAF-only
		// advisories can drive symbol reachability. Best-effort: a load error is a warning, not a scan failure.
		if overlay, oerr := ownadvisory.LoadSymbolOverlay(cfg.SymbolOverlayDir); oerr != nil {
			log.Warn("advisory symbol overlay not loaded", "dir", cfg.SymbolOverlayDir, "err", oerr)
		} else if len(overlay) > 0 {
			owned = owned.WithSymbolOverlay(overlay)
			log.Info("advisory symbol overlay loaded", "advisories", len(overlay))
		}
		advSrc = owned
	}
	detectionSources, derr := ResolveDetectionSources(cfg, DetectionCandidates{Grype: grypeSrc, OSV: osvSrc, AdvisoryStore: advSrc}, log)
	if derr != nil {
		return Execution{}, derr
	}
	return Execution{Sandbox: scaSandbox, SyftGen: syftGen, Acquirer: acquirer, SBOMGen: sbomGen, Sources: detectionSources}, nil
}

// DetectionCandidates are the detection-source instances a caller offers. A nil entry means the caller
// does not provide that source in the current posture (e.g. OSV under --offline, or advisory-store with
// no store wired), so a request for it is skipped rather than treated as an error.
type DetectionCandidates struct {
	Grype         ports.DetectionSource
	OSV           ports.DetectionSource
	AdvisoryStore ports.DetectionSource
}

// ResolveDetectionSources turns SYNAPSE_DETECTION_SOURCES (or the legacy default) into the ordered list
// of detection sources, drawing from the caller's candidates. It is shared by the server (BuildExecution)
// and the CLI so the source posture is identical across binaries. Unknown names fail closed at startup;
// a requested name whose candidate is nil is skipped with a log line.
// SBOMProducerKind is the resolved SBOM-producer decision, so every composition root keys off one enum
// rather than re-interpreting the config string (and the meaning of an empty value) independently.
type SBOMProducerKind int

const (
	// SBOMProducerOwned is the owned per-ecosystem parsers, the shipped default (EPIC #1034, #1037).
	SBOMProducerOwned SBOMProducerKind = iota
	// SBOMProducerSyft is the pinned Syft binary, an opt-in cross-check.
	SBOMProducerSyft
)

func (k SBOMProducerKind) String() string {
	if k == SBOMProducerSyft {
		return "syft"
	}
	return "ownsbom"
}

// ResolveSBOMProducerKind is the SINGLE decision for which SBOM producer a config selects: an empty value
// resolves to the owned default (matching config.Load's default), "ownsbom" and "syft" are explicit, and any
// other value is an error. Every producer-selection site (the server and CLI primary producers, and the
// server SBOM cross-check's secondary producer) calls this so they can never disagree on what "" means.
func ResolveSBOMProducerKind(cfg config.Config) (SBOMProducerKind, error) {
	switch cfg.SBOMProducer {
	case "", "ownsbom":
		return SBOMProducerOwned, nil
	case "syft":
		return SBOMProducerSyft, nil
	default:
		return 0, fmt.Errorf("invalid SYNAPSE_SBOM_PRODUCER (want 'ownsbom' or 'syft'): %s", cfg.SBOMProducer)
	}
}

func ResolveDetectionSources(cfg config.Config, c DetectionCandidates, log *slog.Logger) ([]ports.DetectionSource, error) {
	names, err := resolveDetectionSourceNames(cfg)
	if err != nil {
		return nil, err
	}
	byName := map[string]ports.DetectionSource{"grype": c.Grype, "osv": c.OSV, "advisory-store": c.AdvisoryStore}
	out := make([]ports.DetectionSource, 0, len(names))
	for _, name := range names {
		src, known := byName[name]
		if !known {
			return nil, fmt.Errorf("unknown SYNAPSE_DETECTION_SOURCES entry %q (want any of: grype, osv, advisory-store)", name)
		}
		if src == nil {
			if log != nil {
				log.Info("detection source requested but not available in this posture; skipping", "source", name)
			}
			continue
		}
		out = append(out, src)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no detection sources resolved (SYNAPSE_DETECTION_SOURCES=%q); scanning would run zero vulnerability matching", cfg.DetectionSources)
	}
	if log != nil {
		built := make([]string, len(out))
		for i, s := range out {
			built[i] = s.Name()
		}
		log.Info("detection sources wired", "sources", strings.Join(built, ","), "strict", cfg.StrictSources, "owned_advisory_store_must_be_populated", slices.Contains(built, "advisory-store"))
	}
	return out, nil
}

// resolveDetectionSourceNames turns SYNAPSE_DETECTION_SOURCES into an ordered source list. When the
// var is set it is authoritative (lowercased, comma-split, blanks dropped). When empty it selects the
// owned-only default (EPIC #1034, #1037): live OSV first (unless SYNAPSE_OFFLINE), then the owned advisory
// store when SYNAPSE_OWNED_ADVISORY is on (the default), with Grype dropped to an opt-in cross-check. Dropping
// Grype no longer silently lowers OS-package recall: the SCA pipeline's OS-distro coverage guard
// (osDistroCoverageReadiness) marks a scan not-confident when an OS-package's distro ecosystem is not covered
// by the owned advisory store and Grype is absent, so an unsynced distro feed reads as a surfaced gap rather
// than a false clean posture. An operator restores Grype by listing it explicitly
// (SYNAPSE_DETECTION_SOURCES=osv,grype,advisory-store). Offline with the owned advisory store disabled resolves
// to no sources, which fails closed in ResolveDetectionSources.
// DetectionSourceNames is the ordered detection-source list a config selects, the same list
// ResolveDetectionSources builds sources from. The worker launch gate reads it to know whether Grype runs.
func DetectionSourceNames(cfg config.Config) ([]string, error) {
	return resolveDetectionSourceNames(cfg)
}

func resolveDetectionSourceNames(cfg config.Config) ([]string, error) {
	if raw := strings.TrimSpace(cfg.DetectionSources); raw != "" {
		out := make([]string, 0, 4)
		for _, p := range strings.Split(raw, ",") {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("SYNAPSE_DETECTION_SOURCES is set (%q) but lists no sources", raw)
		}
		return out, nil
	}
	names := make([]string, 0, 2)
	if !cfg.Offline {
		names = append(names, "osv")
	}
	if cfg.OwnedAdvisoryEnabled {
		names = append(names, "advisory-store")
	}
	return names, nil
}

// Configure applies every scan-pipeline setting that must match between an in-process
// API scan and a worker-executed scan: license/coord/hash resolvers, severity enrichment,
// transitive resolvers, analyzers, AI false-positive triage, caches, and feature gates.
// The returned cleanup closes the optional offline JAR hash database.
func Configure(svc *scauc.Service, cfg config.Config, sb *sandbox.Runner, log *slog.Logger) func() {
	cleanup := func() {}
	svc.SetGateDecoder(qualityprofile.LoadGateBytes)
	svc.SetSBOMEnricher(manifest.New())
	svc.SetArtifactCataloger(msi.New())           // recover Windows Installer (.msi) product identity into the SBOM
	svc.SetMavenCoordResolver(mavencoord.New())   // recover real Maven coords from JAR pom.properties (offline) before license lookup
	svc.SetJarChecksumResolver(jarchecksum.New()) // capture JAR artifact SHA-1 from the workspace (Syft omits it from CycloneDX)
	// SHA-1 coordinate recovery for shaded/metadata-less JARs: offline trivy-java-db-format
	// index first (if configured), online Maven Central as the fallback. Best-effort.
	var jhResolvers []ports.JarHashResolver
	if cfg.JarHashDBPath != "" {
		if off, err := jarhash.NewOffline(cfg.JarHashDBPath); err != nil {
			log.Warn("JAR SHA-1 offline DB not usable – falling back to online only if enabled", "path", cfg.JarHashDBPath, "err", err)
		} else {
			cleanup = func() { _ = off.Close() } // release the read-only DB handle at shutdown
			jhResolvers = append(jhResolvers, off)
			log.Info("JAR SHA-1 coordinate recovery: OFFLINE index ENABLED (air-gap; no rate limit)", "path", cfg.JarHashDBPath)
		}
	}
	if cfg.JarHashOnlineEnabled {
		// An egress call to Maven Central; on the sandbox it needs search.maven.org in the egress allow-list.
		jhResolvers = append(jhResolvers, jarhash.New(cfg.JarHashBaseURL, nil))
		log.Info("JAR SHA-1 coordinate recovery: ONLINE Maven Central ENABLED (best-effort; fallback after offline)")
	}
	if len(jhResolvers) > 0 {
		svc.SetJarHashResolver(jarhash.NewChain(jhResolvers...))
	}
	// Backfill unknown vuln severities from NVD CVSS (best-effort; set SYNAPSE_NVD_API_KEY for throughput).
	svc.SetSeverityEnricher(nvd.New(cfg.NVDAPIURL, cfg.NVDAPIKey, nil).WithBudget(cfg.NVDBudget))
	svc.SetIgnoreUnfixed(cfg.IgnoreUnfixed) // SYNAPSE_IGNORE_UNFIXED: suppress no-upstream-fix vulns (distro-noise reducer)
	// Offline license-text fallback: JAR-embedded licenses (jarlicense) + workspace LICENSE
	// files for every ecosystem.
	svc.SetLicenseFileResolver(licensefile.NewChain(jarlicense.New(), licensefile.New()))
	// Transitive Go dependency edges via `go mod graph`, opt-in + best-effort. Sandboxed when the
	// SCA sandbox is on (low-risk: go mod graph only reads go.mod files, never compiles); a non-Go target /
	// no module cache adds no edges and never fails the scan.
	if cfg.GoModGraphEnabled && goToolchainPresent(cfg.GoBin, log) {
		gmg := gomodgraph.New(cfg.GoBin)
		if sb != nil {
			gmg = gmg.WithRunner(sb)
		} else {
			// dev only (prod attaches the sandbox above): the direct path still pins GOPROXY=off +
			// GOTOOLCHAIN=local, but runs `go` outside the bwrap confinement – make that explicit.
			log.Warn("go mod graph runs UNSANDBOXED (SCA sandbox off; dev only)")
		}
		svc.SetGraphResolver(gmg)
		log.Info("Go module graph resolution ENABLED (offline, sandboxed when available)")
	} else if cfg.GoModGraphEnabled {
		svc.SetGoToolchainUnavailable()
	}
	// Maven full-tree resolution (`mvn dependency:list`): resolves managed versions + the transitive tree
	// a from-source pom.xml scan can't, so Maven projects stop under-reporting. HIGHER RISK than go mod
	// graph – it RUNS the Maven toolchain (POM + parent-POM + plugin resolution) over UNTRUSTED project
	// config and reaches the Maven repo. The SERVER therefore enables it ONLY when the SCA sandbox is
	// present (egress confined to Maven Central) and FAILS CLOSED otherwise – it never host-execs mvn over
	// an untrusted target. Direct-exec is left to synapse-cli, the trusted-local dogfood path. Opt-in.
	if cfg.MavenResolveEnabled {
		if sb == nil {
			log.Warn("SYNAPSE_MAVEN_RESOLVE_ENABLED ignored: it requires the SCA sandbox (mvn would otherwise run untrusted POM config on the host). Enable the sandbox to use it.")
		} else {
			svc.SetMavenResolver(mavenresolve.New(cfg.MvnBin).WithRunner(sb).
				WithRepoHosts(cfg.MavenRepoHosts).WithLocalRepo(cfg.MavenLocalRepo))
			log.Info("Maven transitive-tree resolution ENABLED (mvn dependency:list, sandbox-confined; best-effort)", "extra_repo_hosts", len(cfg.MavenRepoHosts), "persistent_cache", cfg.MavenLocalRepo != "")
		}
	}
	// Gradle full-tree resolution (`gradle dependencies`): same gap as Maven, but evaluating build.gradle
	// runs arbitrary build logic – so the SERVER enables it ONLY with the SCA sandbox and FAILS CLOSED
	// otherwise (never host-execs gradle over an untrusted target). A pinned gradle, never./gradlew.
	if cfg.GradleResolveEnabled {
		if sb == nil {
			log.Warn("SYNAPSE_GRADLE_RESOLVE_ENABLED ignored: it requires the SCA sandbox (gradle would otherwise run untrusted build logic on the host). Enable the sandbox to use it.")
		} else {
			svc.SetGradleResolver(gradleresolve.New(cfg.GradleBin).WithRunner(sb).
				WithRepoHosts(cfg.MavenRepoHosts).WithGradleHome(cfg.GradleHome))
			log.Info("Gradle transitive-tree resolution ENABLED (gradle dependencies, sandbox-confined; best-effort)", "extra_repo_hosts", len(cfg.MavenRepoHosts), "persistent_cache", cfg.GradleHome != "")
		}
	}
	// npm resolution for a lockfile-less package.json (`npm install --package-lock-only --ignore-scripts`):
	// reaches the registry over an untrusted manifest, so the SERVER enables it ONLY with the SCA sandbox
	// and FAILS CLOSED otherwise (never host-execs npm over an untrusted target). --ignore-scripts + a
	// throwaway copy mean no project code runs and the source is never mutated. Opt-in.
	if cfg.NPMResolveEnabled {
		if sb == nil {
			log.Warn("SYNAPSE_NPM_RESOLVE_ENABLED ignored: it requires the SCA sandbox (npm would otherwise reach the network over an untrusted manifest on the host). Enable the sandbox to use it.")
		} else {
			svc.SetNPMResolver(npmresolve.New(cfg.NPMBin).WithRunner(sb).WithRegistryHosts(cfg.NPMRegistryHosts))
			log.Info("npm resolution ENABLED (npm install --package-lock-only, sandbox-confined; best-effort)", "extra_registry_hosts", len(cfg.NPMRegistryHosts))
		}
	}
	// Lockfile-less manifest resolvers (composer.json / Gemfile / pyproject.toml): each runs its ecosystem
	// tool over an untrusted manifest and reaches the registry, so the SERVER enables them ONLY with the SCA
	// sandbox and FAILS CLOSED otherwise. Lock-only + no-scripts + a throwaway copy mean no project code runs.
	if cfg.ManifestResolveEnabled {
		if sb == nil {
			log.Warn("SYNAPSE_MANIFEST_RESOLVE_ENABLED ignored: it requires the SCA sandbox (composer/bundle/poetry would otherwise reach the network over an untrusted manifest on the host). Enable the sandbox to use it.")
		} else {
			binOf := map[string]string{"composer": cfg.ComposerBin, "gem": cfg.BundleBin, "poetry": cfg.PoetryBin}
			for _, eco := range []string{"composer", "gem", "poetry"} {
				svc.AddManifestResolver(manifestresolve.New(eco, binOf[eco]).WithRunner(sb).WithRegistryHosts(cfg.ManifestRegistryHosts))
			}
			log.Info("lockfile-less manifest resolution ENABLED (composer/gem/poetry, sandbox-confined; best-effort)", "extra_registry_hosts", len(cfg.ManifestRegistryHosts))
		}
	}
	if cfg.JVMReachabilityEnabled {
		// Read-only bytecode parsing (no exec, no ToolRunner needed) – tags JVM components reachable/
		// unreferenced from the app's compiled closure. Best-effort; a not-built target tags nothing.
		svc.SetJVMReachability(jvmreach.New())
		log.Info("coarse JVM class-reachability ENABLED (deprioritizes findings on unreferenced deps)")
	}
	svc.SetSourceEngineSelection(cfg.SASTEnabled, cfg.SecretScanEnabled, cfg.MisconfigEnabled)
	if cfg.SASTEnabled {
		// SYNAPSE_SAST_SOURCE_BUDGET_BYTES raises the source retained for cross-file context. The default
		// never binds on an ordinary repository; on a monorepo the unretained part of the tree is scanned by
		// no rule, and the scan reports how many files that was.
		// SYNAPSE_SAST_MAX_FINDINGS[_PER_FILE] set the finding cap; BuildExecution refused an out-of-range
		// value at startup, so an error here means no execution path will scan and SAST stays unwired.
		analyzerBudget := cfg.SASTFindingBudget()
		analyzer, err := sast.New().WithSourceBudget(cfg.SASTSourceBudgetBytes).WithFindingBudget(analyzerBudget)
		if err != nil {
			log.Error("pattern-SAST NOT wired: invalid finding budget", "error", err)
		} else {
			svc.SetSASTAnalyzer(analyzer)
			log.Info("pattern-SAST ENABLED (weak crypto / hardcoded secrets / insecure config)", "max_findings", analyzerBudget.Total, "max_findings_per_file", analyzerBudget.PerFile)
		}
	}
	if cfg.SecretScanEnabled {
		svc.SetSecretScanner(secretscan.New()) // deterministic, redacted secret scan in the scan pipeline
		if cfg.SecretVerifyEnabled {
			verifier, err := secretverify.NewWithVault(float64(cfg.SecretVerifyRPS), cfg.SecretVerifyVaultAddr)
			if err != nil {
				log.Error("active secret verification DISABLED: invalid configuration", "err", err)
			} else {
				svc.SetSecretVerifier(verifier)
				log.Warn("active secret verification ENABLED: detected credentials are sent to their issuing provider over the network to confirm they are live")
			}
		}
		log.Info("secret scanning ENABLED (hardcoded credentials; matches redacted)")
		if cfg.SecretHistoryEnabled {
			svc.SetSecretHistoryEnabled(true) // also scan git history for committed-then-removed secrets
			log.Info("git-history secret scanning ENABLED (blobs from all refs; best-effort on a git repo)")
		}
	}
	if cfg.ImageRootFSEnabled {
		svc.SetOSPackageCataloger(ospkg.New())         // owned dpkg/apk cataloging from the materialized image rootfs
		svc.SetInstalledPackageCataloger(bincat.New()) // owned Go-binary, Python dist-info, Java jar, Node.js, and Ruby gem cataloging from the rootfs
		log.Info("image-rootfs cataloging ENABLED (dpkg + apk OS packages; Go binaries, Python dist-info, Java jars, Node.js packages, Ruby gems)")
	}
	// Image config + build-history hardening runs for any image target (root user, credential in ENV,
	// sensitive build command). It is pure over the recovered image config and needs no filesystem walk, so it
	// is always wired; it is a no-op for a non-image scan.
	svc.SetImageConfigChecker(imageconfig.New())
	if cfg.MisconfigEnabled {
		// Helm chart rendering shells out `helm template` over an UNTRUSTED chart; like the maven/gradle
		// resolvers it must be sandbox-confined on the API host (a crafted chart's Sprig getHostByName is an
		// SSRF vector). Wire it through the SCA sandbox when present; otherwise leave Helm rendering OFF.
		mc := misconfig.New()
		helmMode := "Helm/Kustomize rendering OFF (no SCA sandbox; a chart/overlay runs untrusted templates on the host)"
		if sb != nil {
			// Kustomize, like Helm, shells out over UNTRUSTED input (an overlay can pull remote bases, an SSRF
			// vector), so it is sandbox-confined the same way when a runner is present.
			mc = mc.WithHelmRunner(sb).WithKustomizeRunner(sb)
			helmMode = "Helm charts + Kustomize overlays rendered sandboxed (egress-denied)"
		}
		svc.SetMisconfigScanner(mc) // deterministic IaC/config misconfig scan in the scan pipeline
		log.Info("misconfig scanning ENABLED (Dockerfile + Kubernetes + Terraform + Bicep); " + helmMode)
	}
	// AI false-positive triage in the scan pipeline (opt-in, best-effort, PROPOSE-ONLY). Independent of
	// the agent: it critiques production-scope source findings. Single-model output is advisory-only; a
	// distinct verifier is required before the deterministic high-risk floor may grant a gate exemption.
	if cfg.FPTriageEnabled && strings.TrimSpace(cfg.FPTriageModel) != "" {
		svc.SetFPTriageMode(cfg.FPTriageMode)
		svc.SetFPTriageMaxFindings(cfg.FPTriageMaxFindings)
		svc.SetFPTriageIndependence(cfg.FPTriageIndependence)
		svc.SetFPTriageAlertPolicy(cfg.FPTriageAlertMinSamples, cfg.FPTriageDisagreeBaseBPS,
			cfg.FPTriageExemptBaseBPS, cfg.FPTriageParseFailBaseBPS, cfg.FPTriageAlertDeltaBPS)
		if tllm, terr := openai.New(cfg.LLMBaseURL, cfg.LLMAPIKey, cfg.FPTriageModel, cfg.LLMTimeout); terr != nil {
			log.Warn("AI false-positive triage DISABLED (LLM unavailable)", "err", terr)
		} else {
			coord := fptriage.NewWithIdentity(tllm, cfg.FPTriageProvider, cfg.FPTriageModel).
				WithConcurrency(cfg.FPTriageConcurrency).
				WithOperationalPolicy(ports.FPTriageOperationalPolicy{
					MaxTokens: cfg.FPTriageMaxTokens, MaxCostMicroUSD: cfg.FPTriageMaxCostMicroUSD,
					ProposerInputMicroUSDPerMillion:  cfg.FPTriageProposerInputRate,
					ProposerOutputMicroUSDPerMillion: cfg.FPTriageProposerOutputRate,
					VerifierInputMicroUSDPerMillion:  cfg.FPTriageVerifierInputRate,
					VerifierOutputMicroUSDPerMillion: cfg.FPTriageVerifierOutputRate,
					CircuitFailureThreshold:          cfg.FPTriageCircuitFailures, CircuitCooldown: cfg.FPTriageCircuitCooldown,
				})
			mode := "advisory-only (distinct verifier required for gate exemption)"
			if strings.TrimSpace(cfg.VerifierModel) != "" {
				if !agent.IndependentLLMs(cfg.FPTriageProvider, cfg.FPTriageModel, cfg.VerifierProvider, cfg.VerifierModel, cfg.FPTriageIndependence) {
					log.Warn("AI FP-triage verifier independence cannot be established; triage remains advisory-only",
						"proposer_provider", cfg.FPTriageProvider, "proposer_model", cfg.FPTriageModel,
						"verifier_provider", cfg.VerifierProvider, "verifier_model", cfg.VerifierModel,
						"independence_policy", cfg.FPTriageIndependence)
				} else if vllm, verr := openai.New(cfg.VerifierBaseURL, cfg.VerifierAPIKey, cfg.VerifierModel, cfg.LLMTimeout); verr == nil {
					coord.WithIndependentVerifier(vllm, cfg.VerifierProvider, cfg.VerifierModel, ports.AIIndependencePolicy(cfg.FPTriageIndependence))
					if coord.VerifierModel() != "" {
						mode = "verified by " + coord.VerifierProvider() + "/" + coord.VerifierModel()
					}
				} else {
					log.Warn("AI FP-triage verifier unavailable; triage remains advisory-only", "err", verr)
				}
			}
			triager := fptriage.NewTriager(coord, func(root string) ports.SourceSnippetReader {
				return sourcesnippet.Reader{Root: root}
			})
			if cfg.ScanCacheEnabled {
				if dir := cfg.ResolveScanCacheDir(); dir != "" {
					cacheDir := filepath.Join(dir, "ai-triage")
					triager.WithCache(fptriagecache.New(cacheDir), scauc.EvaluationPolicyVersion())
					log.Info("AI false-positive triage cache ENABLED", "dir", cacheDir)
				}
			}
			svc.SetFPTriage(triager)
			log.Info("AI false-positive triage ENABLED ("+mode+")", "model", cfg.FPTriageModel,
				"triage_mode", cfg.FPTriageMode, "max_findings", cfg.FPTriageMaxFindings, "max_tokens", cfg.FPTriageMaxTokens,
				"max_cost_micro_usd", cfg.FPTriageMaxCostMicroUSD, "concurrency", cfg.FPTriageConcurrency)
		}
	}
	if cfg.SuppressionEnabled {
		svc.SetSuppressionLoader(ignorefile.New()) // repo-committed .synapseignore accepted-risk policy
		log.Info("suppression ENABLED (.synapseignore; suppressed findings retained + surfaced)")
	}
	if cfg.VEXEnabled {
		svc.SetVEXLoader(vexfile.New()) // in-repo OpenVEX (.synapse.vex.json) accepted-risk assertions
		log.Info("in-scan VEX ENABLED (.synapse.vex.json; not_affected/fixed gate-exempt, still reported + sealed)")
	}
	svc.SetDBMaxAgeDays(cfg.DBMaxAgeDays)   // warn on stale reference DBs (KEV/EPSS/vuln-DB); 0 disables
	svc.SetStrictSources(cfg.StrictSources) // fail-closed on a source error; default degrades (skip + warn)
	// Validate the configured detection priority once at startup: an invalid value would otherwise make
	// EVERY API scan return 400. Warn + fall back to comprehensive rather than crash a long-running server.
	detPriority := cfg.DetectionPriority
	if detPriority != "" {
		if _, err := scauc.NormalizeScanOptions(scauc.ScanOptions{Mode: scauc.ScanModeFull, DetectionPriority: detPriority}); err != nil {
			log.Warn("invalid SYNAPSE_DETECTION_PRIORITY; falling back to comprehensive", "value", detPriority, "err", err)
			detPriority = ""
		}
	}
	svc.SetDetectionPriority(detPriority) // server default (comprehensive|precise); the API scan path has no per-request priority
	if cfg.ScanCacheEnabled {
		if dir := cfg.ResolveScanCacheDir(); dir != "" {
			svc.SetSBOMCache(sbomcache.New(dir)) // content+version-addressed generated-SBOM cache
			log.Info("SBOM cache ENABLED", "dir", dir)
		}
	}
	return cleanup
}

// TaintProposer is the judgment proposer a source-only taint scanner needs to mint gated CapSAST proposals.
// It is satisfied by analysis.Service and matches the proposer the taintscan coordinator consumes, so this
// composition package can wire the coordinator without importing the analysis service concretely.
type TaintProposer interface {
	Propose(ctx context.Context, proposer string, engagementID shared.ID, capability judgment.Capability, subjectKind judgment.SubjectKind, subjectID shared.ID, claim judgment.Claim) (judgment.Judgment, error)
}

// ConfigureJudgmentScanners attaches the source-only, judgment-minting analyzers that run in the DEFAULT scan
// path onto svc, so synapse-api and synapse-worker run the same default-scan analysis rather than a
// regex-only scan. Python semantic value-flow taint is wired today (JS/Java as they land). The synapse-ast
// sidecar it uses only PARSES target source (tree-sitter); it never compiles or executes the target, and it
// degrades to a clean no-op when the sidecar is not installed, so it is safe to attach by default. A nil
// proposer (judgments disabled) attaches nothing. A coordinator init error is returned so a misconfigured
// analyzer is a loud startup failure at the composition root, never a silently degraded scan.
// RecordSemanticSelection records the operator's semantic-engine selection on svc, before any adapter is
// built. The selection is the configured flags; whether this process then manages to build each adapter is
// a separate fact. Recording them separately is what lets a selected engine that could not be constructed,
// or whose prerequisites are missing, report as unavailable instead of as an engine nobody asked for.
func RecordSemanticSelection(svc *scauc.Service, cfg config.Config) {
	svc.SetTaintSelection(scauc.TaintSelection{
		Supported:  true,
		Go:         cfg.TaintEnabled,
		Python:     cfg.PythonTaintEnabled,
		JavaScript: cfg.JsTaintEnabled,
		Java:       cfg.JavaTaintEnabled,
	})
}

func ConfigureJudgmentScanners(svc *scauc.Service, cfg config.Config, sb *sandbox.Runner, proposer TaintProposer, audit ports.AuditLogger, clock ports.Clock, log *slog.Logger) error {
	if err := configureJVMTier2(svc, cfg, proposer, audit, clock, log); err != nil {
		return err
	}
	pythonTaint, err := pythonTaintScanner(cfg, sb, proposer, audit, clock, log)
	if err != nil {
		return err
	}
	if pythonTaint != nil {
		svc.SetPythonTaint(pythonTaint)
		log.Info("Python semantic taint ENABLED (source-only interprocedural value flow; propose-only, a distinct verifier gates)")
	}
	jsTaint, err := jsTaintScanner(cfg, sb, proposer, audit, clock, log)
	if err != nil {
		return err
	}
	if jsTaint != nil {
		svc.SetJsTaint(jsTaint)
		log.Info("JavaScript/TypeScript semantic taint ENABLED (source-only interprocedural value flow; propose-only, a distinct verifier gates)")
	}
	javaTaint, err := javaTaintScanner(cfg, sb, proposer, audit, clock, log)
	if err != nil {
		return err
	}
	if javaTaint != nil {
		svc.SetJavaTaint(javaTaint)
		log.Info("Java semantic taint ENABLED (source-only interprocedural value flow; propose-only, a distinct verifier gates)")
	}
	return nil
}

// javaTaintScanner builds the Java value-flow taint coordinator when Java taint is enabled and a judgment
// proposer is present; it returns (nil, nil) when either is absent. It mirrors jsTaintScanner: the
// synapse-ast sidecar extracts bounded facts (never compiles or executes the target), and a custom-rule file
// additively extends the built-in catalog.
func javaTaintScanner(cfg config.Config, sb *sandbox.Runner, proposer TaintProposer, audit ports.AuditLogger, clock ports.Clock, log *slog.Logger) (ports.TaintScanner, error) {
	if proposer == nil || !cfg.JavaTaintEnabled {
		return nil, nil
	}
	factsProvider := asttool.New(cfg.ASTBin)
	if sb != nil {
		factsProvider = factsProvider.WithRunner(sb)
	} else {
		log.Warn("java taint: synapse-ast runs unsandboxed (dev only); target source is parsed but never executed")
	}
	catalog := taint.DefaultJavaCatalog()
	if cfg.TaintRulesFile != "" {
		custom, found, cerr := taintrules.Load(cfg.TaintRulesFile)
		if cerr != nil {
			return nil, fmt.Errorf("load custom taint rules %q: %w", cfg.TaintRulesFile, cerr)
		}
		if found && !custom.Empty() {
			catalog = catalog.WithCustomJava(custom.Java)
			log.Info("custom java taint rules loaded", "sources", len(custom.Java.Sources), "sinks", len(custom.Java.Sinks))
		}
	}
	coordinator, err := taintscan.NewJavaCoordinator(factsProvider, proposer, catalog, audit, clock)
	if err != nil {
		return nil, fmt.Errorf("java semantic taint coordinator init: %w", err)
	}
	return coordinator, nil
}

// jsTaintScanner builds the JS/TS value-flow taint coordinator when JS taint is enabled and a judgment
// proposer is present; it returns (nil, nil) when either is absent. It mirrors pythonTaintScanner exactly,
// reusing the same synapse-ast sidecar (which only parses target source, never executes it) confined by the
// SCA sandbox when one is set.
func jsTaintScanner(cfg config.Config, sb *sandbox.Runner, proposer TaintProposer, audit ports.AuditLogger, clock ports.Clock, log *slog.Logger) (ports.TaintScanner, error) {
	if proposer == nil || !cfg.JsTaintEnabled {
		return nil, nil
	}
	factsProvider := asttool.New(cfg.ASTBin)
	if sb != nil {
		factsProvider = factsProvider.WithRunner(sb)
	} else {
		log.Warn("js taint: synapse-ast runs unsandboxed (dev only); target source is parsed but never executed")
	}
	catalog := taint.DefaultJsCatalog()
	if cfg.TaintRulesFile != "" {
		custom, found, cerr := taintrules.Load(cfg.TaintRulesFile)
		if cerr != nil {
			return nil, fmt.Errorf("load custom taint rules %q: %w", cfg.TaintRulesFile, cerr)
		}
		if found && !custom.Empty() {
			catalog = catalog.WithCustomJs(custom.JS)
			log.Info("custom js taint rules loaded", "sources", len(custom.JS.Sources), "sinks", len(custom.JS.Sinks))
		}
	}
	coordinator, err := taintscan.NewJsCoordinator(factsProvider, proposer, catalog, audit, clock)
	if err != nil {
		return nil, fmt.Errorf("js semantic taint coordinator init: %w", err)
	}
	return coordinator, nil
}

// pythonTaintScanner builds the Python value-flow taint coordinator when Python taint is enabled and a
// judgment proposer is present; it returns (nil, nil) when either is absent. Split from the svc wiring so the
// attach decision is unit-testable without constructing a full SCA service. The sidecar runs inside the SCA
// sandbox when one is set; without a sandbox it parses target source unsandboxed (dev only, never executed).
func pythonTaintScanner(cfg config.Config, sb *sandbox.Runner, proposer TaintProposer, audit ports.AuditLogger, clock ports.Clock, log *slog.Logger) (ports.TaintScanner, error) {
	if proposer == nil || !cfg.PythonTaintEnabled {
		return nil, nil
	}
	factsProvider := asttool.New(cfg.ASTBin)
	if sb != nil {
		factsProvider = factsProvider.WithRunner(sb)
	} else {
		log.Warn("python taint: synapse-ast runs unsandboxed (dev only); target source is parsed but never executed")
	}
	catalog := taint.DefaultPythonCatalog()
	if cfg.TaintRulesFile != "" {
		custom, found, cerr := taintrules.Load(cfg.TaintRulesFile)
		if cerr != nil {
			return nil, fmt.Errorf("load custom taint rules %q: %w", cfg.TaintRulesFile, cerr)
		}
		if found && !custom.Empty() {
			catalog = catalog.WithCustomPython(custom.Python)
			log.Info("custom python taint rules loaded", "sources", len(custom.Python.Sources), "sinks", len(custom.Python.Sinks))
		}
	}
	coordinator, err := taintscan.NewPythonCoordinator(factsProvider, proposer, catalog, audit, clock)
	if err != nil {
		return nil, fmt.Errorf("python semantic taint coordinator init: %w", err)
	}
	return coordinator, nil
}

// goToolchainPresent reports whether the go binary the transitive-edge resolver would run exists.
//
// SYNAPSE_GOMODGRAPH_ENABLED defaults to true, and neither the control-plane image nor a stock CI
// runner carries a Go toolchain, so wiring the resolver there put a step into every single scan that
// could only fail: `go mod graph "...": exec: "go": executable file not found in $PATH`. The scan
// still succeeded, because the hook is best-effort, and what was lost was the transitive half of the
// Go dependency graph. Deciding once at startup replaces a per-scan failure with one honest line an
// operator can act on, and changes nothing where a toolchain is installed.
func goToolchainPresent(goBin string, log *slog.Logger) bool {
	bin := strings.TrimSpace(goBin)
	if bin == "" {
		bin = "go"
	}
	if _, err := exec.LookPath(bin); err != nil {
		log.Info("Go transitive-edge resolution DISABLED: no Go toolchain on PATH; "+
			"only declared Go requirements will be available (set SYNAPSE_GOMODGRAPH_ENABLED=false to silence, "+
			"or install Go and set SYNAPSE_GO_BIN)", "go_bin", bin)
		return false
	}
	return true
}
