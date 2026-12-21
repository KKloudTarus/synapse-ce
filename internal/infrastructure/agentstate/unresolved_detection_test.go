package agentstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestRetainUnresolvedAcrossRestartAndSaturation(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	record := ports.SpoolRecord{Kind: ports.SpoolRecordDetection, SchemaVersion: 1,
		Position:    fleetagent.StreamPosition{Priority: fleetagent.PriorityP1, Epoch: 1, Sequence: 2, Session: "session", Boot: "boot"},
		ContentType: "application/json", Payload: []byte("redacted"), ObservedAt: time.Now().UTC(), MustNotShed: true, EventID: "old"}
	save := func() error { return NewDetectionStore(dir).RetainUnresolved(ctx, "eng", record, "legacy") }
	if err := save(); err != nil {
		t.Fatal(err)
	}
	if err := save(); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "unresolved-detections")
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) != 1 {
		t.Fatalf("retained=%d err=%v", len(entries), err)
	}
	info, err := entries[0].Info()
	if err != nil || (fssecurity.UnixModeEnforced() && info.Mode().Perm() != 0o600) {
		t.Fatalf("unprotected record: %v", err)
	}
	path := filepath.Join(base, entries[0].Name())
	record.Payload = []byte("changed")
	if err := save(); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("conflicting retry: %v", err)
	}
	body, err := os.ReadFile(path)
	var stored struct {
		Engagement shared.ID
		Reason     string
		Record     ports.SpoolRecord
	}
	if err != nil || json.Unmarshal(body, &stored) != nil || stored.Reason != "legacy" || stored.Engagement != "eng" || stored.Record.EventID != "old" || !bytes.Equal(stored.Record.Payload, []byte("redacted")) {
		t.Fatalf("original disposition changed: %v", err)
	}
	for i := 1; i < maxUnresolvedDetections; i++ {
		if err := os.WriteFile(filepath.Join(base, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	record.EventID = "tail"
	if err := save(); !errors.Is(err, shared.ErrSaturated) {
		t.Fatalf("at capacity: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, body) {
		t.Fatal("unresolved record evicted")
	}
}
