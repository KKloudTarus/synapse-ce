package memory

import (
	"context"
	"sort"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var (
	_ ports.AdvisoryWithheldRecorder = (*AdvisoryStore)(nil)
	_ ports.AdvisoryWithheldStore    = (*AdvisoryStore)(nil)
)

// RecordWithheldAdvisory keeps a withheld record, replacing an earlier entry for the same (source, record).
// It mirrors the Postgres adapter for tests: an Upsert of an advisory whose id is the record id deletes the
// entry, as a later successful import does there.
func (s *AdvisoryStore) RecordWithheldAdvisory(_ context.Context, withheld ports.WithheldAdvisory) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.withheld == nil {
		s.withheld = map[[2]string]ports.WithheldAdvisory{}
	}
	s.withheld[[2]string{withheld.SourceID, withheld.RecordID}] = withheld
	return nil
}

// WithheldAdvisories returns each withheld record naming one of the keys, ordered by (source, record).
func (s *AdvisoryStore) WithheldAdvisories(_ context.Context, keys []ports.AdvisoryPackageKey) ([]ports.WithheldAdvisory, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	want := make(map[ports.AdvisoryPackageKey]struct{}, len(keys))
	for _, key := range keys {
		want[key] = struct{}{}
	}
	var out []ports.WithheldAdvisory
	for _, record := range s.withheld {
		for _, affected := range record.Advisory.Affected {
			if _, ok := want[ports.AdvisoryPackageKey{Ecosystem: affected.Ecosystem, Package: affected.Package}]; ok {
				out = append(out, record)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceID != out[j].SourceID {
			return out[i].SourceID < out[j].SourceID
		}
		return out[i].RecordID < out[j].RecordID
	})
	return out, nil
}

// clearWithheld drops every withheld entry for record id (caller holds the write lock).
func (s *AdvisoryStore) clearWithheld(id string) {
	for key := range s.withheld {
		if key[1] == id {
			delete(s.withheld, key)
		}
	}
}
