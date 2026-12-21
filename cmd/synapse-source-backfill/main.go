// Command synapse-source-backfill moves captured Project source from the local capture directory to the
// object store (#1559 section 3). It copies each capture an analysis references, reads it back, and then
// switches the analysis's backend under compare-and-set with an audit entry. It never deletes local bytes,
// so a rerun is safe and the local copy stays for the rollback window.
//
// It writes one JSON line per analysis to stdout as it goes, then one summary line per tenant. Exit status:
// 0 when no listed analysis is left to move; 2 when some are (a dry run's pending ones, or a real run's
// failed, changed, or uncertain ones), so a rerun is needed; 1 on any other error.
//
// Two subcommands serve the cutover runbook (#1559 section 7):
//
//	synapse-source-backfill verify-objects [-tenants ...]
//	synapse-source-backfill retire-lost -tenant <id> -analysis <id> -reason <text> -actor <operator> [-apply]
//
// verify-objects reads every object-backed capture back after a restore and exits 2 when any object is
// missing or differs. retire-lost marks one analysis whose local capture is lost as not retained, with an
// audit entry, so the backfill can finish; it is a dry run unless -apply is given.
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

	"github.com/KKloudTarus/synapse-ce/internal/composition/projectcompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcerelocation"
)

// errIncomplete marks a run that left analyses on the local backend.
var errIncomplete = errors.New("some analyses still reference the local backend and can move; rerun, after fixing the listed reasons")

type options struct {
	tenants     []shared.ID
	actor       string
	resumeAfter string
	batchSize   int
	concurrency int
	dryRun      bool
	timeout     time.Duration
}

func main() {
	err := run(os.Args[1:], os.Stdout, os.Stderr)
	switch {
	case err == nil:
	case errors.Is(err, errIncomplete), errors.Is(err, errVerificationFailed):
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	default:
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case verifyObjectsCommand:
			return runVerifyObjects(args[1:], stdout, stderr)
		case retireLostCommand:
			return runRetireLost(args[1:], stdout, stderr)
		}
	}
	opts, err := parseOptions(args, stderr)
	if err != nil {
		return err
	}
	cfg := config.Load()
	if err := cfg.ValidateSettingSyntax(); err != nil {
		return err
	}
	if cfg.DBDSN == "" {
		return errors.New("synapse-source-backfill requires SYNAPSE_DB_DSN")
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, opts.timeout)
	defer cancel()
	pool, err := postgres.Connect(ctx, cfg.DBDSN)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := postgres.CheckRLSRuntimeRole(ctx, pool); err != nil {
		return err
	}
	objects, closeObjects, err := sourceObjects(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeObjects()
	relocator, err := projectcompose.NewSourceRelocator(ctx, cfg, objects, opts.concurrency)
	if err != nil {
		return fmt.Errorf("source relocation stores: %w", err)
	}
	svc, err := sourcerelocation.NewService(postgres.NewProjectAnalysisStore(pool), relocator, idgen.SystemClock{}, cfg.ProjectSourceRetention)
	if err != nil {
		return err
	}
	tenants := opts.tenants
	if len(tenants) == 0 {
		if tenants, err = postgres.NewEngagementRepository(pool).ListTenantIDs(ctx); err != nil {
			return err
		}
	}
	return runTenants(ctx, svc, opts, tenants, stdout)
}

// runTenants runs one tenant after another, in the given order, and writes each item and then each
// tenant's summary as one JSON line, so the output is deterministic and a killed run keeps what it did.
func runTenants(ctx context.Context, svc *sourcerelocation.Service, opts options, tenants []shared.ID, stdout io.Writer) error {
	encoder := json.NewEncoder(stdout)
	var writeErr error
	emit := func(value any) {
		if writeErr == nil {
			if err := encoder.Encode(value); err != nil {
				writeErr = fmt.Errorf("write report: %w", err)
			}
		}
	}
	incomplete := false
	for _, tenantID := range tenants {
		report, err := svc.Run(ctx, sourcerelocation.Request{TenantID: tenantID, Actor: opts.actor, ResumeAfter: opts.resumeAfter, BatchSize: opts.batchSize, DryRun: opts.dryRun},
			func(item sourcerelocation.Item) { emit(map[string]any{"item": item}) })
		emit(map[string]any{"summary": report})
		if err != nil {
			return errors.Join(fmt.Errorf("tenant %s: %w", tenantID, err), writeErr)
		}
		incomplete = incomplete || report.Incomplete()
	}
	if writeErr != nil {
		return writeErr
	}
	if incomplete {
		return errIncomplete
	}
	return nil
}

// sourceObjects opens the object store the API reads captured source from: MinIO when an endpoint is
// configured, otherwise the filesystem object root under SYNAPSE_ENGAGEMENT_SOURCE_DIR. The directory must
// be set explicitly: its default is per-user, and a copy into a directory the API does not read would
// switch analyses to bytes the API cannot serve.
func sourceObjects(ctx context.Context, cfg config.Config) (ports.ObjectStore, func(), error) {
	if cfg.BlobEndpoint != "" {
		store, err := blob.NewMinIO(ctx, blob.Config{Endpoint: cfg.BlobEndpoint, AccessKey: cfg.BlobAccessKey, SecretKey: cfg.BlobSecretKey, Bucket: cfg.BlobBucket, UseSSL: cfg.BlobUseSSL})
		if err != nil {
			return nil, nil, fmt.Errorf("object store: %w", err)
		}
		return store, func() {}, nil
	}
	if strings.TrimSpace(os.Getenv("SYNAPSE_ENGAGEMENT_SOURCE_DIR")) == "" {
		return nil, nil, errors.New("without SYNAPSE_BLOB_ENDPOINT, set SYNAPSE_ENGAGEMENT_SOURCE_DIR to the API's engagement source directory, mounted here")
	}
	store, err := blob.NewFilesystem(cfg.EngagementSourceDir)
	if err != nil {
		return nil, nil, fmt.Errorf("filesystem object store: %w", err)
	}
	return store, func() { _ = store.Close() }, nil
}

func parseOptions(args []string, output io.Writer) (options, error) {
	flags := flag.NewFlagSet("synapse-source-backfill", flag.ContinueOnError)
	flags.SetOutput(output)
	tenants := flags.String("tenants", "", "comma-separated tenant IDs; empty means every tenant")
	actor := flags.String("actor", "", "operator recorded in each relocation's audit entry; required unless -dry-run")
	resumeAfter := flags.String("resume-after", "", "skip analyses up to and including this ID; needs exactly one tenant")
	batchSize := flags.Int("batch-size", sourcerelocation.DefaultBatchSize, "analyses scanned per page, 1 to 1000")
	concurrency := flags.Int("concurrency", sourceartifact.DefaultRelocationConcurrency, "blobs copied or verified at once, 1 to 64")
	dryRun := flags.Bool("dry-run", false, "list what would move without copying or switching anything")
	timeout := flags.Duration("timeout", 6*time.Hour, "maximum run time")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	opts := options{actor: strings.TrimSpace(*actor), resumeAfter: strings.TrimSpace(*resumeAfter), batchSize: *batchSize, concurrency: *concurrency, dryRun: *dryRun, timeout: *timeout}
	seen := map[shared.ID]bool{}
	for _, raw := range strings.Split(*tenants, ",") {
		if tenant := shared.ID(strings.TrimSpace(raw)); !tenant.IsZero() && !seen[tenant] {
			seen[tenant] = true
			opts.tenants = append(opts.tenants, tenant)
		}
	}
	switch {
	case !opts.dryRun && opts.actor == "":
		return options{}, errors.New("-actor is required unless -dry-run")
	case opts.resumeAfter != "" && len(opts.tenants) != 1:
		return options{}, errors.New("-resume-after needs exactly one tenant in -tenants")
	case opts.batchSize < 1 || opts.batchSize > 1000:
		return options{}, errors.New("-batch-size must be between 1 and 1000")
	case opts.concurrency < 1 || opts.concurrency > 64:
		return options{}, errors.New("-concurrency must be between 1 and 64")
	case opts.timeout <= 0:
		return options{}, errors.New("-timeout must be positive")
	}
	return opts, nil
}
