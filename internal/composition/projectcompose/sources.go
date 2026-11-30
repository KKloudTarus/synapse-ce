package projectcompose

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceartifact"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// SourceObjectPrefix is the object-store key prefix of captured Project source.
const SourceObjectPrefix = "project-source"

// SourceStores are the stores a binary uses for captured Project source (#1559 section 3).
type SourceStores struct {
	// Writer is where new captures go, chosen by SYNAPSE_PROJECT_SOURCE_STORE; nil when the binary cannot
	// write there (a worker has no local directory the API reads).
	Writer ports.ProjectSourceArtifactStore
	// Readers serve captures already held in each backend, keyed by backend.
	Readers []ports.ProjectSourceArtifactStore
}

// NewSourceStores builds the local store and, when objects can list and create-if-absent, the object
// store, both under the configured limits and retention. local reports whether this binary owns the
// local capture directory: the API does; a worker does not, since nothing the API serves lives on it.
func NewSourceStores(cfg config.Config, objects ports.ObjectStore, local bool) (SourceStores, error) {
	if err := cfg.ValidateProjectSourceStore(); err != nil {
		return SourceStores{}, err
	}
	var out SourceStores
	var localStore, objectStore ports.ProjectSourceArtifactStore
	if local {
		store := sourceartifact.New(cfg.ProjectSourceArtifactDir, cfg.ProjectSourceMaxFileBytes, cfg.ProjectSourceMaxFiles, cfg.ProjectSourceMaxBytes)
		store.SetRetention(cfg.ProjectSourceRetention)
		localStore = store
		out.Readers = append(out.Readers, store)
	}
	if objects != nil {
		store, err := sourceartifact.NewObjects(objects, SourceObjectPrefix, cfg.ProjectSourceMaxFileBytes, cfg.ProjectSourceMaxFiles, cfg.ProjectSourceMaxBytes)
		if err == nil {
			store.SetRetention(cfg.ProjectSourceRetention)
			store.SetSweepErrorHandler(func(err error) {
				slog.Default().Warn("project source retention sweep failed; the next write past the interval retries it", "err", err)
			})
			objectStore = store
			out.Readers = append(out.Readers, store)
		} else if cfg.ProjectSourceStore == config.ProjectSourceStoreObject {
			return SourceStores{}, fmt.Errorf("SYNAPSE_PROJECT_SOURCE_STORE=object: %w", err)
		}
	}
	switch cfg.ProjectSourceStore {
	case config.ProjectSourceStoreObject:
		if objectStore == nil {
			return SourceStores{}, fmt.Errorf("SYNAPSE_PROJECT_SOURCE_STORE=object needs an object store")
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := objectStore.(*sourceartifact.Objects).VerifyCreateIfAbsent(probeCtx)
		cancel()
		if err != nil {
			return SourceStores{}, fmt.Errorf("SYNAPSE_PROJECT_SOURCE_STORE=object: %w", err)
		}
		out.Writer = objectStore
	default:
		out.Writer = localStore
	}
	return out, nil
}

// NewSourceRelocator builds the copier the source backfill uses: the configured local store as the
// source and the object store, which must create-if-absent, as the destination. Both apply the configured
// limits and retention, as in NewSourceStores, and the copier moves at most concurrency blobs at once.
func NewSourceRelocator(ctx context.Context, cfg config.Config, objects ports.ObjectStore, concurrency int) (*sourceartifact.Relocator, error) {
	if objects == nil {
		return nil, fmt.Errorf("source relocation needs an object store")
	}
	local := sourceartifact.New(cfg.ProjectSourceArtifactDir, cfg.ProjectSourceMaxFileBytes, cfg.ProjectSourceMaxFiles, cfg.ProjectSourceMaxBytes)
	local.SetRetention(cfg.ProjectSourceRetention)
	store, err := sourceartifact.NewObjects(objects, SourceObjectPrefix, cfg.ProjectSourceMaxFileBytes, cfg.ProjectSourceMaxFiles, cfg.ProjectSourceMaxBytes)
	if err != nil {
		return nil, err
	}
	store.SetRetention(cfg.ProjectSourceRetention)
	if err := store.VerifyCreateIfAbsent(ctx); err != nil {
		return nil, err
	}
	return sourceartifact.NewRelocator(local, store, concurrency)
}

// NewSourceObjectVerifier builds the read-back the restore check uses: the object store the API reads,
// under the same prefix and limits, reading at most concurrency blobs at once. It writes nothing, so it
// needs no create-if-absent probe.
func NewSourceObjectVerifier(cfg config.Config, objects ports.ObjectStore, concurrency int) (*sourceartifact.ObjectVerifier, error) {
	if objects == nil {
		return nil, fmt.Errorf("source verification needs an object store")
	}
	store, err := sourceartifact.NewObjects(objects, SourceObjectPrefix, cfg.ProjectSourceMaxFileBytes, cfg.ProjectSourceMaxFiles, cfg.ProjectSourceMaxBytes)
	if err != nil {
		return nil, err
	}
	return sourceartifact.NewObjectVerifier(store, concurrency)
}

// NewSourceLocalChecker builds the read-only check of the local capture directory that a retirement runs
// before it declares a capture lost.
func NewSourceLocalChecker(cfg config.Config, concurrency int) (*sourceartifact.LocalChecker, error) {
	local := sourceartifact.New(cfg.ProjectSourceArtifactDir, cfg.ProjectSourceMaxFileBytes, cfg.ProjectSourceMaxFiles, cfg.ProjectSourceMaxBytes)
	return sourceartifact.NewLocalChecker(local, concurrency)
}
