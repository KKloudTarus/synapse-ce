package projectcompose

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestNewSourceStoresChoosesTheWriterAndReadsBoth: the writer follows SYNAPSE_PROJECT_SOURCE_STORE, the API
// reads both backends, and a worker writes only where the API can read.
func TestNewSourceStoresChoosesTheWriterAndReadsBoth(t *testing.T) {
	cfg := config.Config{ProjectSourceArtifactDir: t.TempDir(), ProjectSourceStore: config.ProjectSourceStoreLocal}
	api, err := NewSourceStores(cfg, blob.NewMemory(), true)
	if err != nil || api.Writer.Backend() != projectanalysis.SourceBackendLocal || len(api.Readers) != 2 {
		t.Fatalf("api local = %+v, %v", api, err)
	}
	worker, err := NewSourceStores(cfg, blob.NewMemory(), false)
	if err != nil || worker.Writer != nil {
		t.Fatalf("a worker in local mode must not capture to a directory the API cannot read: %+v, %v", worker, err)
	}
	cfg.ProjectSourceStore = config.ProjectSourceStoreObject
	worker, err = NewSourceStores(cfg, blob.NewMemory(), false)
	if err != nil || worker.Writer == nil || worker.Writer.Backend() != projectanalysis.SourceBackendObject {
		t.Fatalf("worker object = %+v, %v", worker, err)
	}
	if _, err := NewSourceStores(cfg, nil, true); err == nil {
		t.Fatal("object mode without an object store must be refused")
	}
	cfg.ProjectSourceStore = "nfs"
	if _, err := NewSourceStores(cfg, blob.NewMemory(), true); err == nil {
		t.Fatal("an unknown store must be refused")
	}
}

// overwritingStore accepts a second create of one key, as an S3-compatible server that ignores
// If-None-Match does.
type overwritingStore struct{ *blob.Memory }

func (s overwritingStore) CreateObject(ctx context.Context, key string, src io.Reader, size int64) error {
	return s.PutObject(ctx, key, src, size)
}

// TestObjectModeRefusesAStoreWithoutCreateIfAbsent: a store that overwrites on create cannot hold
// Project source, because a capture's manifest is its only claim.
func TestObjectModeRefusesAStoreWithoutCreateIfAbsent(t *testing.T) {
	cfg := config.Config{ProjectSourceArtifactDir: t.TempDir(), ProjectSourceStore: config.ProjectSourceStoreObject}
	if _, err := NewSourceStores(cfg, overwritingStore{blob.NewMemory()}, false); err == nil || !strings.Contains(err.Error(), "does not refuse a second create") {
		t.Fatalf("overwriting store accepted: %v", err)
	}
}
