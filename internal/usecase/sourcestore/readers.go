// Package sourcestore selects the store that holds an analysis's captured source (#1559 section 3).
package sourcestore

import (
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Readers maps a backend to the store that reads it.
type Readers map[string]ports.ProjectSourceArtifactStore

// New indexes stores by their backend.
func New(stores ...ports.ProjectSourceArtifactStore) Readers {
	out := Readers{}
	for _, store := range stores {
		out.Add(store)
	}
	return out
}

// Add registers a store for its backend.
func (r Readers) Add(store ports.ProjectSourceArtifactStore) {
	if store != nil {
		r[store.Backend()] = store
	}
}

// For returns the store of the backend the analysis records, or nil when none is configured. It never
// substitutes another backend: bytes missing from the recorded one are not elsewhere by design.
func (r Readers) For(analysis projectanalysis.Analysis) ports.ProjectSourceArtifactStore {
	return r[analysis.SourceBackendOrLocal()]
}
