package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/composition/projectcompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcerelocation"
)

const (
	verifyObjectsCommand = "verify-objects"
	retireLostCommand    = "retire-lost"
)

// errVerificationFailed marks a read-back that found a missing or different object.
var errVerificationFailed = errors.New("some captured source objects are missing or differ from what their analyses record")

type verifyOptions struct {
	tenants     []shared.ID
	resumeAfter string
	batchSize   int
	concurrency int
	timeout     time.Duration
}

type retireOptions struct {
	tenant   shared.ID
	analysis string
	reason   string
	actor    string
	apply    bool
	timeout  time.Duration
}

// runVerifyObjects reads back every analysis whose source is in the object store, tenant by tenant, with
// the API's reader, and writes one JSON line per analysis and a summary per tenant.
func runVerifyObjects(args []string, stdout, stderr io.Writer) error {
	opts, err := parseVerifyOptions(args, stderr)
	if err != nil {
		return err
	}
	ctx, cfg, pool, done, err := openDatabase(opts.timeout)
	if err != nil {
		return err
	}
	defer done()
	objects, closeObjects, err := sourceObjects(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeObjects()
	reader, err := projectcompose.NewSourceObjectVerifier(cfg, objects, opts.concurrency)
	if err != nil {
		return fmt.Errorf("source object reader: %w", err)
	}
	verifier, err := sourcerelocation.NewVerifier(postgres.NewProjectAnalysisStore(pool), reader, idgen.SystemClock{}, cfg.ProjectSourceRetention)
	if err != nil {
		return err
	}
	tenants := opts.tenants
	if len(tenants) == 0 {
		if tenants, err = postgres.NewEngagementRepository(pool).ListTenantIDs(ctx); err != nil {
			return err
		}
	}
	return verifyTenants(ctx, verifier, opts, tenants, stdout)
}

func verifyTenants(ctx context.Context, verifier *sourcerelocation.Verifier, opts verifyOptions, tenants []shared.ID, stdout io.Writer) error {
	encoder := json.NewEncoder(stdout)
	var writeErr error
	emit := func(value any) {
		if writeErr == nil {
			if err := encoder.Encode(value); err != nil {
				writeErr = fmt.Errorf("write report: %w", err)
			}
		}
	}
	failed := false
	for _, tenantID := range tenants {
		report, err := verifier.Run(ctx, sourcerelocation.VerifyRequest{TenantID: tenantID, ResumeAfter: opts.resumeAfter, BatchSize: opts.batchSize},
			func(item sourcerelocation.VerifyItem) { emit(map[string]any{"item": item}) })
		emit(map[string]any{"summary": report})
		if err != nil {
			return errors.Join(fmt.Errorf("tenant %s: %w", tenantID, err), writeErr)
		}
		failed = failed || report.Incomplete()
	}
	if writeErr != nil {
		return writeErr
	}
	if failed {
		return errVerificationFailed
	}
	return nil
}

// runRetireLost checks one analysis's local capture and, with -apply, retires its source.
func runRetireLost(args []string, stdout, stderr io.Writer) error {
	opts, err := parseRetireOptions(args, stderr)
	if err != nil {
		return err
	}
	ctx, cfg, pool, done, err := openDatabase(opts.timeout)
	if err != nil {
		return err
	}
	defer done()
	if err := requireCaptureDirectory(cfg); err != nil {
		return err
	}
	checker, err := projectcompose.NewSourceLocalChecker(cfg, sourceartifact.DefaultRelocationConcurrency)
	if err != nil {
		return err
	}
	retirer, err := sourcerelocation.NewRetirer(postgres.NewProjectAnalysisStore(pool), checker, idgen.SystemClock{})
	if err != nil {
		return err
	}
	return retire(ctx, retirer, opts, stdout)
}

func retire(ctx context.Context, retirer *sourcerelocation.Retirer, opts retireOptions, stdout io.Writer) error {
	item, err := retirer.Retire(ctx, sourcerelocation.RetireRequest{TenantID: opts.tenant, AnalysisID: opts.analysis, Actor: opts.actor, Reason: opts.reason, Apply: opts.apply})
	if item.Outcome != "" {
		if writeErr := json.NewEncoder(stdout).Encode(map[string]any{"item": item, "apply": opts.apply}); writeErr != nil {
			return errors.Join(err, fmt.Errorf("write report: %w", writeErr))
		}
	}
	return err
}

// openDatabase loads the configuration and opens the runtime pool under a timeout and the signal context.
// The pool must enforce row-level security, as the API's does.
func openDatabase(timeout time.Duration) (context.Context, config.Config, *pgxpool.Pool, func(), error) {
	cfg := config.Load()
	if err := cfg.ValidateSettingSyntax(); err != nil {
		return nil, cfg, nil, nil, err
	}
	if cfg.DBDSN == "" {
		return nil, cfg, nil, nil, errors.New("synapse-source-backfill requires SYNAPSE_DB_DSN")
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(signalCtx, timeout)
	release := func() { cancel(); stop() }
	pool, err := postgres.Connect(ctx, cfg.DBDSN)
	if err != nil {
		release()
		return nil, cfg, nil, nil, err
	}
	if err := postgres.CheckRLSRuntimeRole(ctx, pool); err != nil {
		pool.Close()
		release()
		return nil, cfg, nil, nil, err
	}
	return ctx, cfg, pool, func() { pool.Close(); release() }, nil
}

func parseVerifyOptions(args []string, output io.Writer) (verifyOptions, error) {
	flags := flag.NewFlagSet("synapse-source-backfill "+verifyObjectsCommand, flag.ContinueOnError)
	flags.SetOutput(output)
	tenants := flags.String("tenants", "", "comma-separated tenant IDs; empty means every tenant")
	resumeAfter := flags.String("resume-after", "", "skip analyses up to and including this ID; needs exactly one tenant")
	batchSize := flags.Int("batch-size", sourcerelocation.DefaultBatchSize, "analyses scanned per page, 1 to 1000")
	concurrency := flags.Int("concurrency", sourceartifact.DefaultRelocationConcurrency, "objects read at once, 1 to 64")
	timeout := flags.Duration("timeout", 6*time.Hour, "maximum run time")
	if err := flags.Parse(args); err != nil {
		return verifyOptions{}, err
	}
	if flags.NArg() != 0 {
		return verifyOptions{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	opts := verifyOptions{tenants: splitTenants(*tenants), resumeAfter: strings.TrimSpace(*resumeAfter), batchSize: *batchSize, concurrency: *concurrency, timeout: *timeout}
	switch {
	case opts.resumeAfter != "" && len(opts.tenants) != 1:
		return verifyOptions{}, errors.New("-resume-after needs exactly one tenant in -tenants")
	case opts.batchSize < 1 || opts.batchSize > 1000:
		return verifyOptions{}, errors.New("-batch-size must be between 1 and 1000")
	case opts.concurrency < 1 || opts.concurrency > 64:
		return verifyOptions{}, errors.New("-concurrency must be between 1 and 64")
	case opts.timeout <= 0:
		return verifyOptions{}, errors.New("-timeout must be positive")
	}
	return opts, nil
}

func parseRetireOptions(args []string, output io.Writer) (retireOptions, error) {
	flags := flag.NewFlagSet("synapse-source-backfill "+retireLostCommand, flag.ContinueOnError)
	flags.SetOutput(output)
	tenant := flags.String("tenant", "", "tenant ID of the analysis, as a backfill item prints it")
	analysis := flags.String("analysis", "", "analysis ID whose local capture is lost")
	reason := flags.String("reason", "", "why the capture is lost, recorded in the audit entry; one line")
	actor := flags.String("actor", "", "operator recorded in the audit entry")
	apply := flags.Bool("apply", false, "retire the source; without it the command only checks and reports")
	timeout := flags.Duration("timeout", 10*time.Minute, "maximum run time")
	if err := flags.Parse(args); err != nil {
		return retireOptions{}, err
	}
	if flags.NArg() != 0 {
		return retireOptions{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	opts := retireOptions{tenant: shared.ID(strings.TrimSpace(*tenant)), analysis: strings.TrimSpace(*analysis), reason: strings.TrimSpace(*reason), actor: strings.TrimSpace(*actor), apply: *apply, timeout: *timeout}
	if opts.timeout <= 0 {
		return retireOptions{}, errors.New("-timeout must be positive")
	}
	request := sourcerelocation.RetireRequest{TenantID: opts.tenant, AnalysisID: opts.analysis, Actor: opts.actor, Reason: opts.reason}
	if err := request.Validate(); err != nil {
		return retireOptions{}, fmt.Errorf("-tenant, -analysis, -actor and -reason: %w", err)
	}
	return opts, nil
}

// requireCaptureDirectory refuses to judge captures lost against a directory the API does not capture
// into: the default is per-user, and a missing or wrong mount would read every capture as lost.
func requireCaptureDirectory(cfg config.Config) error {
	if strings.TrimSpace(os.Getenv("SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR")) == "" {
		return errors.New("set SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR to the API's local capture directory, mounted here")
	}
	if info, err := os.Stat(cfg.ProjectSourceArtifactDir); err != nil || !info.IsDir() {
		return errors.New("SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR is not a directory here; run retire-lost where the backfill runs")
	}
	// An empty directory is the usual sign of a volume that is not mounted: the API's directory holds at
	// least the captures the backfill has not moved yet.
	entries, err := os.ReadDir(cfg.ProjectSourceArtifactDir)
	if err != nil {
		return fmt.Errorf("read SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR: %w", err)
	}
	captures := 0
	for _, entry := range entries {
		if entry.Name() != "lost+found" {
			captures++
		}
	}
	if captures == 0 {
		return errors.New("SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR is empty here, so the capture volume is not mounted; run retire-lost where the backfill runs")
	}
	return nil
}

func splitTenants(raw string) []shared.ID {
	var out []shared.ID
	seen := map[shared.ID]bool{}
	for _, part := range strings.Split(raw, ",") {
		if tenant := shared.ID(strings.TrimSpace(part)); !tenant.IsZero() && !seen[tenant] {
			seen[tenant] = true
			out = append(out, tenant)
		}
	}
	return out
}
