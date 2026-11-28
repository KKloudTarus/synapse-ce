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
