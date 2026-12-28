package memory

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var (
	_ ports.AdvisoryWithheldRecorder = (*AdvisoryStore)(nil)
	_ ports.AdvisoryWithheldStore    = (*AdvisoryStore)(nil)
	_ ports.AdvisoryWithheldRecorder = (*AdvisoryMaterializer)(nil)
	_ ports.AdvisoryWithheldStore    = (*AdvisoryMaterializer)(nil)
)

// RecordWithheldAdvisory keeps a withheld record for the materializer, replacing an earlier entry for
// the same (source, record), or what the same document contributed to it. The record is normalized the way a materialized observation is, so its
// package keys and advisory fields match whichever import path withheld it.
func (m *AdvisoryMaterializer) RecordWithheldAdvisory(ctx context.Context, withheld ports.WithheldAdvisory) error {
	runID := withheld.SyncRunID
	withheld.SyncRunID = "" // Run ownership is private to the writer, not part of the shared catalog.
	normalized, err := normalizeWithheldAdvisory(withheld)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if m.runs != nil {
		m.runs.mu.Lock()
		defer m.runs.mu.Unlock()
		if err := m.runs.checkWriterLocked(ctx, runID, normalized.SourceID); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	defer m.mu.Unlock()
	m.putWithheldLocked(normalized, false)
	return nil
}

func (m *AdvisoryMaterializer) putWithheldLocked(withheld ports.WithheldAdvisory, displaced bool) {
	if m.withheld == nil {
		m.withheld = map[[2]string]ports.WithheldAdvisory{}
	}
	key := [2]string{withheld.SourceID, withheld.RecordID}
	stored, found := m.withheld[key]
	// A newer refusal can arrive between the alias conflict and this write.
	if found && stored.Advisory.CheckReplacement(withheld.Advisory) != nil {
		return
	}
	// What is withheld was refused after the displaced observation had been accepted.
	if displaced && found && len(withheld.Advisory.Documents) == 0 {
		return
	}
	m.withheld[key] = stored.JoinDocuments(withheld)
}

// clearWithheldLocked ends the withheld state of accepted records. Outside a snapshot the entry stays while another
// document of the same advisory is withheld.
func (m *AdvisoryMaterializer) clearWithheldLocked(records []advisory.ObservationRecord, snapshot bool) {
	for _, record := range records {
		key := [2]string{record.Observation.SourceID, record.Observation.RecordID}
		stored := m.withheld[key]
		if document := record.Observation.Advisory.Document; document != "" && !snapshot {
			if rest, left := stored.WithoutDocument(document); left {
				m.withheld[key] = rest
				continue
			}
		}
		delete(m.withheld, key)
	}
}

// WithheldAdvisories returns each withheld record naming one of the keys, ordered by (source, record).
func (m *AdvisoryMaterializer) WithheldAdvisories(_ context.Context, keys []ports.AdvisoryPackageKey) ([]ports.WithheldAdvisory, error) {
	want := make(map[ports.AdvisoryPackageKey]struct{}, len(keys))
	for _, key := range keys {
		want[key] = struct{}{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ports.WithheldAdvisory
	for _, record := range m.withheld {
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

func normalizeWithheldAdvisory(withheld ports.WithheldAdvisory) (ports.WithheldAdvisory, error) {
	withheld.SourceID = strings.TrimSpace(withheld.SourceID)
	withheld.RecordID = strings.TrimSpace(withheld.RecordID)
	withheld.Reason = strings.TrimSpace(withheld.Reason)
	if withheld.SourceID == "" || withheld.RecordID == "" {
		return ports.WithheldAdvisory{}, fmt.Errorf("%w: withheld advisory needs a source and record id", shared.ErrValidation)
	}
	if withheld.Reason == "" {
		withheld.Reason = "unclassified"
	}
	record, err := advisory.ObservationRecord{Observation: advisory.Observation{
		SourceID: withheld.SourceID,
		RecordID: withheld.RecordID,
		Advisory: withheld.Advisory,
		Status:   advisory.StatusActive,
	}}.Normalize()
	if err != nil {
		return ports.WithheldAdvisory{}, fmt.Errorf("%w: withheld advisory %s: %w", shared.ErrValidation, withheld.RecordID, err)
	}
	withheld.Advisory = record.Observation.Advisory
	seen := map[string]struct{}{}
	identities := make([]string, 0, len(withheld.Identities))
	for _, id := range withheld.Identities {
		id = strings.ToUpper(strings.TrimSpace(id))
		if _, dup := seen[id]; id == "" || dup {
			continue
		}
		seen[id] = struct{}{}
		identities = append(identities, id)
	}
	sort.Strings(identities)
	withheld.Identities = identities
	return withheld, nil
}

// RecordWithheldAdvisory keeps a withheld record, replacing an earlier entry for the same (source, record).
// It mirrors the Postgres adapter for tests: an Upsert of an advisory whose id is the record id deletes the
// entry, as a later successful import does there.
func (s *AdvisoryStore) RecordWithheldAdvisory(_ context.Context, withheld ports.WithheldAdvisory) error {
	withheld.SyncRunID = "" // Run ownership is private to the writer, not part of the shared catalog.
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
