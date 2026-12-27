package memory

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestWithheldAdvisoryDoesNotRetainSyncRun(t *testing.T) {
	type store interface {
		ports.AdvisoryWithheldRecorder
		ports.AdvisoryWithheldStore
	}
	ctx := context.Background()
	obs := sharedAliasRecord("GHSA-B", "B", "CVE-2099-0001").Observation
	for _, s := range []store{NewAdvisoryMaterializer(), NewAdvisoryStore()} {
		if err := s.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{
			SourceID: obs.SourceID, RecordID: obs.RecordID, Advisory: obs.Advisory, SyncRunID: "private-run",
		}); err != nil {
			t.Fatal(err)
		}
		got, err := s.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Go", Package: "example.com/pkg"}})
		if err != nil || len(got) != 1 || got[0].SyncRunID != "" {
			t.Errorf("%T returned %+v, err=%v, want one record without sync run", s, got, err)
		}
	}
}
