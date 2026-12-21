// Command synapse-migrate applies the embedded PostgreSQL migration set once.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/logging"
)

func main() {
	captureMode, allowPending, err := parseCaptureModeFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeCaptureModeUsage(os.Stderr)
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cfg := config.Load()
	log := logging.New(cfg.LogLevel)
	if err := cfg.ValidateSettingSyntax(); err != nil {
		log.Error("invalid setting", "err", err)
		os.Exit(1)
	}
	if cfg.DBDSN == "" {
		log.Error("synapse-migrate requires SYNAPSE_DB_DSN")
		os.Exit(1)
	}

	migrationDSN := cfg.MigrationDSN()
	if cfg.IsProduction() {
		if cfg.DBMigrationDSN == "" {
			log.Error("SYNAPSE_DB_MIGRATION_DSN is required with SYNAPSE_DB_DSN outside development")
			os.Exit(1)
		}
		if err := postgres.ValidateMigrationRoleSeparation(migrationDSN, cfg.DBDSN); err != nil {
			log.Error("database migration configuration invalid", "err", fmt.Errorf("validate migration and runtime database roles: %w", err))
			os.Exit(1)
		}
	}
	if err := validateHaltWriterRole(cfg.ResponseExecutionEnabled, migrationDSN, cfg.DBDSN, cfg.DBHaltWriterDSN); err != nil {
		log.Error("response database role configuration invalid", "err", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	started := time.Now()
	if err := postgres.MigrateLocked(ctx, migrationDSN); err != nil {
		log.Error("db migrate failed", "err", err)
		os.Exit(1)
	}
	if migrationDSN != cfg.DBDSN {
		if err := postgres.GrantRuntimePrivileges(ctx, migrationDSN, cfg.DBDSN, cfg.DBHaltWriterDSN); err != nil {
			log.Error("db runtime role grant failed", "err", err)
			os.Exit(1)
		}
	}
	log.Info("db migrations complete", "duration", time.Since(started))
	if captureMode != "" {
		pending, err := postgres.SetNotificationCaptureMode(ctx, migrationDSN, captureMode, allowPending)
		if err != nil {
			log.Error("notification capture mode change failed", "err", err)
			os.Exit(1)
		}
		log.Info("notification capture mode changed", "mode", captureMode, "pending_identity_records", pending)
	}
}

// validateHaltWriterRole checks the halt-writer identity before any migration runs. synapse-api opens
// the halt-writer pool whenever it has a database, and the kill switch writes through it whether or not
// live response execution is enabled, so a halt DSN handed to the migrator is granted and must be
// checked apart from the other two roles. Live response execution additionally requires the DSN. When
// the migration and runtime DSNs are the same (development without an owner DSN) no grant runs.
func validateHaltWriterRole(responseExecution bool, migrationDSN, runtimeDSN, haltWriterDSN string) error {
	if haltWriterDSN == "" {
		if responseExecution {
			return errors.New("SYNAPSE_DB_HALT_WRITER_DSN is required when live response execution is enabled")
		}
		return nil
	}
	if !responseExecution && migrationDSN == runtimeDSN {
		return nil
	}
	return postgres.ValidateResponseRoleSeparation(migrationDSN, runtimeDSN, haltWriterDSN)
}

func parseCaptureModeFlags(args []string) (string, bool, error) {
	flags, captureMode, allowPending := captureModeFlagSet(io.Discard)
	if err := flags.Parse(args); err != nil {
		return "", false, err
	}
	if *captureMode != "" && *captureMode != "legacy" && *captureMode != "identity" {
		return "", false, fmt.Errorf("notification-capture-mode must be legacy or identity")
	}
	if *allowPending && *captureMode == "" {
		return "", false, fmt.Errorf("allow-pending requires notification-capture-mode")
	}
	return *captureMode, *allowPending, nil
}

func writeCaptureModeUsage(output io.Writer) {
	flags, _, _ := captureModeFlagSet(output)
	flags.Usage()
}

func captureModeFlagSet(output io.Writer) (*flag.FlagSet, *string, *bool) {
	flags := flag.NewFlagSet("synapse-migrate", flag.ContinueOnError)
	flags.SetOutput(output)
	captureMode := flags.String("notification-capture-mode", "", "switch notification capture to legacy or identity after migrating")
	allowPending := flags.Bool("allow-pending", false, "allow a notification capture mode change while identity records remain pending")
	return flags, captureMode, allowPending
}
