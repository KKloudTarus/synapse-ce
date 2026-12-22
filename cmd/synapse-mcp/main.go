// Command synapse-mcp exposes Synapse's agent tool catalog to external AI clients over the
// Model Context Protocol. It is a composition root only: it builds the
// read-only catalog over the SAME repos as the API, bearer-locks the endpoint (role "mcp"),
// pins it to one engagement, and serves JSON-RPC over Streamable HTTP. It coexists with the
// API + worker via a role-scoped single-instance lock. The MCP path has no executor and no
// safety gate, so it can only read + propose – never run a tool.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/mcpserver"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/file"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	recontools "github.com/KKloudTarus/synapse-ce/internal/infrastructure/recon"
	"github.com/KKloudTarus/synapse-ce/internal/platform/buildinfo"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/httpserver"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/platform/logging"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/agenttools"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func main() {
	cfg := config.Load()
	log := logging.New(cfg.LogLevel)
	if err := cfg.ValidateSettingSyntax(); err != nil {
		log.Error("invalid setting", "err", err)
		os.Exit(1)
	}
	log.Info("starting synapse-mcp", "env", cfg.Environment)

	// Fail closed: a token + a target engagement are required (no anonymous, no global scope).
	if cfg.MCPToken == "" {
		log.Error("synapse-mcp requires SYNAPSE_MCP_TOKEN (bearer auth, role-locked)")
		os.Exit(1)
	}
	if cfg.MCPEngagementID == "" {
		log.Error("synapse-mcp requires SYNAPSE_MCP_ENGAGEMENT_ID (the engagement it is scoped to)")
		os.Exit(1)
	}
	if err := cfg.ValidateMigrationPosture(); err != nil {
		log.Error("database migration posture invalid", "err", err)
		os.Exit(1)
	}

	clock := idgen.SystemClock{}
	ids := idgen.RandomID{}

	// Read-only catalog dependencies: findings + evidence + audit. Postgres (shared with the
	// API) when configured, else in-memory/file for dev.
	var findingRepo ports.FindingRepository
	var evidenceStore ports.EvidenceStore
	var auditLog ports.AuditLogger
	var judgmentStore analysis.Store // #640 E: lets MCP clients PROPOSE judgments (investigation hypotheses etc.)
	// owner is the tenant recorded on the pinned engagement. Every tool call reads under it, because
	// the tenant-scoped PostgreSQL stores return nothing without a bound tenant.
	owner := shared.DefaultTenant
	if cfg.DBDSN != "" {
		startup, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if cfg.DBAutoMigrate {
			migrationStarted := time.Now()
			if err := postgres.MigrateLocked(startup, cfg.MigrationDSN()); err != nil {
				log.Error("db migrate failed", "err", err)
				os.Exit(1)
			}
			log.Info("db migrations complete", "duration", time.Since(migrationStarted))
		} else {
			log.Info("db auto-migration disabled; readiness requires current migrations")
		}
		pool, err := openPostgres(startup, cfg.DBDSN, !cfg.DBAutoMigrate)
		if err != nil {
			log.Error("synapse-mcp database startup refused", "err", err)
			os.Exit(1)
		}
		defer pool.Close()
		// openPostgres already refused a role that bypasses RLS and, without auto-migration, a
		// database whose migrations are not current. The singleton lock below pins one connection
		// of this pool for the life of the process, so a one-slot pool cannot serve the owner lookup.
		if err := checkLockPoolSize(pool.Config().MaxConns); err != nil {
			log.Error("database pool too small for synapse-mcp", "err", err)
			os.Exit(1)
		}
		lockConn, ok, lerr := postgres.AcquireSingletonLock(startup, pool, "mcp")
		if lerr != nil {
			log.Error("mcp single-instance lock check failed", "err", lerr)
			os.Exit(1)
		}
		if !ok {
			log.Error("another synapse-mcp holds the single-instance lock – run ONE per role")
			os.Exit(1)
		}
		defer lockConn.Release()
		owner, err = resolveEngagementOwner(startup, postgres.NewEngagementRepository(pool), shared.ID(cfg.MCPEngagementID))
		if err != nil {
			log.Error("cannot resolve the owner of SYNAPSE_MCP_ENGAGEMENT_ID", "engagement", cfg.MCPEngagementID, "err", err)
			os.Exit(1)
		}
		findingRepo = postgres.NewFindingRepository(pool)
		evidenceStore = postgres.NewEvidenceStore(pool)
		auditLog = postgres.NewAuditLog(pool)
		judgmentStore = postgres.NewJudgmentRepository(pool)
		log.Info("persistence: postgres")
	} else {
		findingRepo = memory.NewFindingRepository()
		evidenceStore = memory.NewEvidenceStore()
		auditLog = file.NewAuditLog(cfg.AuditFile)
		judgmentStore = memory.NewJudgmentStore()
		log.Warn("persistence: in-memory (set SYNAPSE_DB_DSN to serve the API's data)")
	}

	catalog, judgmentsEnabled, err := buildCatalog(findingRepo, evidenceStore, auditLog, judgmentStore, clock, ids)
	if err != nil {
		log.Error("agent catalog init failed", "err", err)
		os.Exit(1)
	}
	if judgmentsEnabled {
		log.Info("MCP judgment proposals ENABLED (propose-only: reachability/critique/threat; a human accepts). investigation is not on this surface: it needs an incident reader")
	} else {
		log.Warn("MCP judgment proposals disabled: audit log is not idempotent")
	}
	srv, err := mcpserver.New(catalog, shared.ID(cfg.MCPEngagementID), cfg.MCPToken, buildinfo.App(), log, mcpserver.WithTenant(owner))
	if err != nil {
		log.Error("mcp server init failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("synapse-mcp listening", "addr", cfg.MCPAddr, "engagement", cfg.MCPEngagementID, "tenant", owner.String())
	if err := httpserver.Run(ctx, cfg.MCPAddr, srv.Handler(), log); err != nil {
		log.Error("mcp server error", "err", err)
		os.Exit(1)
	}
	log.Info("synapse-mcp stopped")
}

// buildCatalog wires the read-only agent catalog over the given stores and reports whether the
// propose-only judgment tools are enabled.
//
// The judgment tools (reachability / sast / critique / threat / ...) are enabled for external
// MCP clients. The MCP path stays propose-only: analysis.Service exposes ONLY Propose (never
// Verify/Accept), so a client can PROPOSE but a HUMAN must accept; nothing is executed.
//
// propose_investigation is NOT on this surface: it also requires an incident reader, so a
// hypothesis can only bind to an incident the catalog has read and found inside the engagement.
// Wiring a reader here would widen the MCP surface, which is a separate decision.
func buildCatalog(findingRepo ports.FindingRepository, evidenceStore ports.EvidenceStore, auditLog ports.AuditLogger, judgmentStore analysis.Store, clock ports.Clock, ids ports.IDGenerator) (*agenttools.Catalog, bool, error) {
	reconToolList := make([]ports.ReconTool, 0, len(recontools.Registry()))
	for _, t := range recontools.Registry() {
		reconToolList = append(reconToolList, t)
	}
	evidenceSvc, err := evidenceuc.NewService(evidenceStore, nil, auditLog, clock, ids)
	if err != nil {
		return nil, false, fmt.Errorf("evidence service: %w", err)
	}
	// A client reads DAST findings held to their stored proof, as in the findings list.
	proofReviewer, err := dastworkflow.NewProofReviewer(evidenceSvc, dastchecks.NewEvaluator(), dastactive.Verifier{})
	if err != nil {
		return nil, false, fmt.Errorf("DAST proof reviewer: %w", err)
	}
	dastFindings, err := dastworkflow.NewFindingPresenter(judgmentStore, proofReviewer)
	if err != nil {
		return nil, false, fmt.Errorf("DAST finding presenter: %w", err)
	}
	catalog, err := agenttools.New(dastFindings.Reviewed(findingRepo), evidenceStore, reconToolList, auditLog, clock, ids)
	if err != nil {
		return nil, false, err
	}
	idempotentAudit, ok := auditLog.(ports.IdempotentAuditLogger)
	if !ok {
		return catalog, false, nil
	}
	analysisSvc, err := analysis.NewService(judgmentStore, evidenceSvc, idempotentAudit, clock, ids)
	if err != nil {
		return nil, false, fmt.Errorf("analysis service: %w", err)
	}
	catalog.EnableJudgments(analysisSvc)
	return catalog, true, nil
}
