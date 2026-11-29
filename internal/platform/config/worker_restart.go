package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Database wait bounds for worker startup (#1559 section 5, AC14). Every worker shares the database, so
// a worker that cannot reach it retries instead of exiting at once. systemd counts every start of the
// unit toward StartLimitBurst, and a fast exit loop during a fleet-wide outage would exhaust that
// budget on every host together. packaging/systemd/synapse-worker.service sets StartLimitIntervalSec
// and StartLimitBurst so that starts spaced by WorkerDBWaitFloor never reach the burst inside the
// interval; a test in cmd/synapse-worker checks that against the unit.
const (
	DefaultWorkerDBWaitTimeout = 10 * time.Minute
	// WorkerDBWaitFloor is the shortest wait production accepts.
	WorkerDBWaitFloor = 10 * time.Minute
	// MaxWorkerDBWaitTimeout bounds the wait so a worker that will never reach its database exits.
	MaxWorkerDBWaitTimeout = time.Hour
)

// ValidateWorkerDBWait bounds SYNAPSE_WORKER_DB_WAIT_TIMEOUT. Zero tries once, outside production.
func (c Config) ValidateWorkerDBWait() error {
	if c.WorkerDBWaitTimeout < 0 || c.WorkerDBWaitTimeout > MaxWorkerDBWaitTimeout {
		return fmt.Errorf("SYNAPSE_WORKER_DB_WAIT_TIMEOUT must be between 0 and %s (got %s)", MaxWorkerDBWaitTimeout, c.WorkerDBWaitTimeout)
	}
	if c.IsProduction() && c.WorkerDBWaitTimeout < WorkerDBWaitFloor {
		return fmt.Errorf("SYNAPSE_WORKER_DB_WAIT_TIMEOUT=%s is below the %s production floor: a shorter wait lets a shared database outage exhaust every host's restart limit", c.WorkerDBWaitTimeout, WorkerDBWaitFloor)
	}
	return nil
}

// validateLaunchReadyFile accepts an empty value or a clean absolute path that names a file.
func validateLaunchReadyFile(path string) error {
	if path == "" {
		return nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) || filepath.Dir(path) == path {
		return fmt.Errorf("SYNAPSE_WORKER_LAUNCH_READY_FILE %q must be a clean absolute file path", path)
	}
	return nil
}
