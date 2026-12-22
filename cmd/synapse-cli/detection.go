package main

import (
	"context"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/composition/scacompose"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/grype"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/osv"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// detectionDeps constructs the detection-source candidates on demand, so a run that matches no
// vulnerabilities builds and connects none of them. Tests replace the constructors with counting fakes.
type detectionDeps struct {
	connectAdvisoryStore func(ctx context.Context, dsn string) (ports.DetectionSource, error)
	newOSV               func(cfg config.Config) ports.DetectionSource
	newGrype             func(cfg config.Config) ports.DetectionSource
}

func defaultDetectionDeps() detectionDeps {
	return detectionDeps{
		connectAdvisoryStore: func(ctx context.Context, dsn string) (ports.DetectionSource, error) {
			pool, err := postgres.Connect(ctx, dsn)
			if err != nil {
				return nil, err
			}
			return ownadvisory.New(postgres.NewAdvisoryRepository(pool)), nil
		},
		newOSV: func(cfg config.Config) ports.DetectionSource { return osv.New(cfg.OSVBaseURL, nil) },
		newGrype: func(cfg config.Config) ports.DetectionSource {
			return grype.New(cfg.GrypeBin, cfg.GrypeDBDir).WithOffline(cfg.Offline)
		},
	}
}

// modeMatchesVulnerabilities reports whether a validated --mode runs vulnerability matching. Only
// --mode licenses skips it; full and vulnerabilities both match.
func modeMatchesVulnerabilities(mode string) bool {
	opts, err := scauc.NormalizeScanOptions(scauc.ScanOptions{Mode: mode})
	if err != nil {
		return true // an invalid mode is rejected before run; never relax the source check on one
	}
	return opts.Mode != scauc.ScanModeLicenses
}

// resolveCLIDetectionSources returns the detection sources a scan in this mode needs. A license-only
// scan needs none: it returns nil without constructing a source, opening the advisory database, or
// applying the empty-source check, which stays in force for every mode that matches vulnerabilities.
// osvAllowed is the egress policy's verdict on live OSV.
func resolveCLIDetectionSources(ctx context.Context, cfg config.Config, mode string, osvAllowed bool, deps detectionDeps) ([]ports.DetectionSource, error) {
	if !modeMatchesVulnerabilities(mode) {
		return nil, nil
	}
	var osvSrc ports.DetectionSource
	if osvAllowed {
		osvSrc = deps.newOSV(cfg)
	}
	// advisory-store is Synapse's OWNED matcher over its own advisory corpus; it is available when a
	// populated Postgres corpus is configured (SYNAPSE_DB_DSN, synced via `synapse-cli sync-advisories`).
	// Without it the candidate stays nil and a request for it is skipped, so an owned-only scan needs
	// the corpus present. This is what lets the CLI run first-party (SYNAPSE_DETECTION_SOURCES=advisory-store).
	var advStore ports.DetectionSource
	if cfg.DBDSN != "" {
		src, err := deps.connectAdvisoryStore(ctx, cfg.DBDSN)
		if err != nil {
			return nil, fmt.Errorf("connect owned advisory store: %w", err)
		}
		advStore = src
	}
	sources, err := scacompose.ResolveDetectionSources(cfg, scacompose.DetectionCandidates{
		Grype:         deps.newGrype(cfg),
		OSV:           osvSrc,
		AdvisoryStore: advStore,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("resolve detection sources: %w", err)
	}
	return sources, nil
}
