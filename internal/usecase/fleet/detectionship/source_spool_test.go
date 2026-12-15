package detectionship

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A queue that mixes records from the previous release (bare detection JSON) with records that carry
// their evidence sources must deliver every record, and the transported detection must be the same
// bytes either way: the recorded sources are queue state, not part of the detection contract.
func TestDeliverOnceShipsLegacyAndSourceRecordedDetectionsTogether(t *testing.T) {
	sourced := func(sequence uint64, id shared.ID, source detection.EventSource) ports.SpoolRecord {
		record := spoolDetection(sequence, id)
		value := validDetection()
		value.Evidence[0].Source = source
		spooled, err := fleetagent.NewDetectionSpoolV1(value)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(spooled)
		if err != nil {
			t.Fatal(err)
		}
		record.Payload = body
		return record
	}
	spool := &memorySpool{records: []ports.SpoolRecord{
		spoolDetection(1, "det-legacy"),
		sourced(2, "det-attributed", detection.EventSource{EventID: "evt-1", Digest: "d1"}),
		sourced(3, "det-gap", detection.EventSource{Gap: detection.SourceGapNotDurable}),
	}}
	transport := &captureTransport{}
	service, err := NewService(spool, transport, &memoryState{}, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if delivered, err := service.DeliverOnce(context.Background()); err != nil || !delivered {
		t.Fatalf("delivered=%v err=%v", delivered, err)
	}
	if len(transport.items) != 1 || len(transport.items[0]) != 3 {
		t.Fatalf("delivered items = %v, want all three records in one batch", transport.items)
	}
	want, _ := json.Marshal(validDetection())
	for i, item := range transport.items[0] {
		got, _ := json.Marshal(item.Detection)
		if string(got) != string(want) {
			t.Fatalf("item %d transported detection changed:\n got %s\nwant %s", i, got, want)
		}
	}
	if spool.acked != 3 || len(spool.records) != 0 {
		t.Fatalf("WAL ack=%d records=%d, want every record acknowledged", spool.acked, len(spool.records))
	}
}
