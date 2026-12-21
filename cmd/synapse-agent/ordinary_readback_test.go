package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/agentspool"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/endpoint"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/incident"
	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/agentstate"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/spool"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detect"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detectionship"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type observationTime time.Time

func (at observationTime) Now() time.Time { return time.Time(at) }

type observationWorkload struct {
	events     [48]detection.Event
	observed   time.Time
	raw        fleetagent.TelemetryBatchManifest
	batch      fleetagent.AgentBatchV2
	detections []shared.ID
	triggers   []shared.ID
	incident   shared.ID
}

func TestEnrolledOrdinaryReadback(t *testing.T) {
	t.Run("normal", func(t *testing.T) { runOrdinaryReadback(t, false) })
	t.Run("interrupted", func(t *testing.T) { runOrdinaryReadback(t, true) })
}

func runOrdinaryReadback(t *testing.T, interrupted bool) {
	tenant, eid := shared.ID("observations-"+rand.Text()), shared.ID(rand.Text())
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), tenant), 2*time.Minute)
	defer cancel()
	connect := observationDatabase(t, tenant)
	api := openObservationAPI(t, connect(), tenant, eid, true, nil)
	r, cred, signer := api.enroll(t, tenant)
	dir := r.cfg.stateDir
	agent, asset := shared.ID(cred.AgentID), shared.ID(cred.AssetID)
	wal, identity, err := r.openTelemetrySpool(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if wal != nil {
			if err := wal.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	priority, err := fleetagent.TelemetryPriority(detection.ClassProcess)
	if err != nil {
		t.Fatal(err)
	}
	openShipper := func() *detectionship.Service {
		t.Helper()
		s, err := detectionship.NewService(wal, api.client, agentstate.NewDetectionStore(dir), detectionship.Config{
			AgentID: agent, AssetID: asset, EngagementID: eid, Token: cred.Token,
			Receipts: newTelemetryBatchJournalStore(dir), Retry: detectionRetry(spool.DefaultRetryPolicy()),
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// Freeze the inputs and matching slots before observation. Sessions are an hour
	// apart on the same host, with a 30-minute correlation window.
	var groups [3]observationWorkload
	start := time.Date(2025, 1, 2, 9, 0, 0, 0, time.UTC)
	for n := range groups {
		g := &groups[n]
		at := start.Add(time.Duration(n) * time.Hour)
		g.observed = at.Add(time.Minute)
		for i := range g.events {
			comm := "sample"
			if (i+1)%6 == 0 {
				comm = "ps"
			}
			pid := 1000 + n*len(g.events) + i
			g.events[i] = detection.Event{
				Class: detection.ClassProcess, Host: agent, At: at.Add(time.Duration(i) * time.Second), AtFromKernel: true,
				Process: &detection.ProcessEvent{Kind: "exec", PID: pid, PPID: 1, StartTimeNanos: uint64(pid), Comm: comm, Path: "/usr/bin/" + comm, UID: 1000},
			}
		}
	}
	ship := openShipper()
	journal := newTelemetryBatchJournalStore(dir)
	for n := range groups {
		g := &groups[n]
		source := make(sampleObservations, len(g.events))
		for _, event := range g.events {
			source <- event
		}
		// One causal event per trigger makes each timeline assignment unambiguous.
		produceObservations(t, ctx, wal, identity, source, detect.Options{
			Classes: []detection.Class{detection.ClassProcess}, ContextWindow: 1, Clock: observationTime(g.observed),
		})
		if sent, err := ship.DeliverOnce(ctx); sent || !errors.Is(err, ports.ErrDetectionPending) {
			t.Fatalf("group %d before raw ACK: sent=%v err=%v", n, sent, err)
		}
		state, ok, err := agentstate.NewDetectionStore(dir).Load()
		if err != nil || !ok || state.Key == nil || state.Pending != nil {
			t.Fatalf("group %d detection registration: %v", n, err)
		}
		g.batch = fleetagent.AgentBatchV2{
			Context: "synapse-agent-detection-batch:v3", Version: 3, AgentID: agent, EngagementID: eid,
			Sequence: uint64(n + 1), KeyID: state.Key.Key.KeyID,
		}
		raw, err := wal.PeekPriority(ctx, priority, ports.PeekSpoolRequest{})
		if err != nil {
			t.Fatal(err)
		}
		queued, err := wal.PeekPriority(ctx, fleetagent.PriorityP1, ports.PeekSpoolRequest{})
		if err != nil {
			t.Fatal(err)
		}
		g.freeze(t, identity, cred, signer, raw, queued)
		if sent, _, err := r.shipTelemetryPriority(ctx, wal, api.client, cred, signer, journal, priority); err != nil || !sent {
			t.Fatalf("group %d raw delivery: sent=%v err=%v", n, sent, err)
		}
		g.deliver(t, ctx, api, ship, interrupted && n == len(groups)-1, false)
	}
	last := &groups[len(groups)-1]
	verify := func(pending bool) map[shared.ID]shared.ID {
		t.Helper()
		state, ok, err := agentstate.NewDetectionStore(dir).Load()
		if err != nil || !ok || state.Key == nil {
			t.Fatalf("read detection state: %v", err)
		}
		var wantPending []shared.ID
		if pending {
			wantPending = last.detections
			if state.Pending == nil || state.Pending.Manifest == nil || state.NextSequence != last.batch.Sequence ||
				!slices.Equal(state.Pending.EventIDs, wantPending) || !slices.Equal(fleetagent.DetectionBatchManifestDigest(*state.Pending.Manifest), fleetagent.DetectionBatchManifestDigest(last.batch)) {
				t.Fatal("lost reply did not retain the signed pending batch")
			}
		} else if state.Pending != nil || state.NextSequence != last.batch.Sequence+1 {
			t.Fatal("confirmed batch still pending or sequence did not advance")
		}
		queued, err := wal.PeekPriority(ctx, fleetagent.PriorityP1, ports.PeekSpoolRequest{})
		if err != nil {
			t.Fatal(err)
		}
		var pendingIDs []shared.ID
		for _, record := range queued {
			pendingIDs = append(pendingIDs, record.EventID)
		}
		checkObservationIDs(t, "pending detections", pendingIDs, wantPending)
		if raw, err := wal.PeekPriority(ctx, priority, ports.PeekSpoolRequest{}); err != nil || len(raw) != 0 {
			t.Fatalf("pending raw=%d err=%v", len(raw), err)
		}
		t.Logf("local pending=%d ids=%v", len(pendingIDs), pendingIDs)
		return api.verifyReadback(t, ctx, tenant, groups[:], newTelemetryBatchJournalStore(dir), state.Key.Key)
	}
	before := verify(interrupted)
	t.Logf("evidence_by_detection=%v", before)
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	wal = nil
	api.close()
	api = openObservationAPI(t, connect(), tenant, eid, false, nil)
	r = &runner{api: api.client, store: fleetclient.NewCredentialStore(dir), cfg: config{stateDir: dir, spoolBytes: r.cfg.spoolBytes}}
	cred, err = r.ensureEnrolled(ctx)
	if err != nil || shared.ID(cred.AgentID) != agent || shared.ID(cred.AssetID) != asset {
		t.Fatalf("restart lost the enrolled agent or inventory binding: %v", err)
	}
	wal, _, err = r.openTelemetrySpool(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	ship = openShipper()
	if !maps.Equal(before, verify(interrupted)) {
		t.Fatal("evidence links changed across restart")
	}
	if interrupted {
		last.deliver(t, ctx, api, ship, false, true)
		if !maps.Equal(before, verify(false)) {
			t.Fatal("evidence links changed on replay")
		}
	}
	if sent, err := ship.DeliverOnce(ctx); sent || err != nil {
		t.Fatalf("unexpected work after confirmation: sent=%v err=%v", sent, err)
	}
}

func (g *observationWorkload) freeze(t *testing.T, identity agentspool.SensorIdentity, cred fleetclient.Credential, signer fleetclient.TelemetrySigner, raw, queued []ports.SpoolRecord) {
	t.Helper()
	if len(raw) != len(g.events) || len(queued) != 8 {
		t.Fatalf("batch %d queued raw=%d detections=%d, want 48 and 8", g.batch.Sequence, len(raw), len(queued))
	}
	request, err := buildTelemetryIngestRequest(cred, signer, raw, g.batch.Sequence)
	if err != nil {
		t.Fatal(err)
	}
	g.raw = request.Manifest
	if err := fleetagent.VerifyTelemetryManifest(signer.Key.PublicKey, g.raw); err != nil {
		t.Fatal(err)
	}
	// The durable sensor mints a fresh stream ID. Bind each generated ID to
	// its predeclared input before the first batch can leave the agent.
	var stream shared.ID
	var rawIDs []shared.ID
	for i, record := range raw {
		var env telemetry.TelemetryEnvelope
		if err := json.Unmarshal(record.Payload, &env); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			stream = env.StreamID
		}
		event := g.events[i]
		id := telemetry.DeriveEventID(identity.AssetID, identity.BootID, stream, uint64(i+1), event.Class, event.At.UnixNano())
		if env.AgentID != identity.AgentID || env.AssetID != identity.AssetID || env.AgentSessionID != identity.AgentSession ||
			env.BootID != identity.BootID || env.StreamID != stream || env.Sequence != uint64(i+1) || env.EventID != id || record.EventID != id ||
			env.Event.Process == nil || env.Event.Process.PID != event.Process.PID || env.Event.Process.Comm != event.Process.Comm || !env.OccurredAt.Equal(event.At) {
			t.Fatalf("raw identity mismatch at batch %d input %d: %s", g.batch.Sequence, i, record.EventID)
		}
		rawIDs = append(rawIDs, id)
		if (i+1)%6 != 0 {
			continue
		}
		q := queued[len(g.detections)]
		d, err := fleetagent.DecodeDetectionSpoolV1(q.Payload)
		sum := sha256.Sum256(q.Payload)
		if err != nil || q.SchemaVersion != 1 || q.EventID != shared.ID(fmt.Sprintf("det_%x", sum[:16])) ||
			d.Disposition != fleetagent.SourceDispositionAttributed || d.Rulepack == nil || d.RedactionPolicyDigest != privacy.RedactionPolicyDigest(privacy.DefaultPolicy()) ||
			d.Detection.RuleID != "det.process_enumeration" || d.Detection.HostID != identity.AgentID || !d.Detection.Observed.Equal(g.observed) ||
			len(d.Sources) != 1 || d.Sources[0].EventID != id || d.Sources[0].Digest != g.raw.Events[i].Digest ||
			len(d.Detection.Evidence) != 1 || d.Detection.Evidence[0].Process == nil || d.Detection.Evidence[0].Process.PID != event.Process.PID {
			t.Fatalf("ordinary detection %s does not match trigger %s: %v", q.EventID, id, err)
		}
		ref, err := (fleetagent.DetectionBatchItemV2{
			ID: q.EventID, AssetID: identity.AssetID, Detection: d.Detection, Rulepack: *d.Rulepack, RedactionPolicyDigest: d.RedactionPolicyDigest,
			TelemetryRefs: []fleetagent.TelemetryReference{g.reference(i)},
		}).Reference()
		if err != nil {
			t.Fatal(err)
		}
		g.batch.Detections = append(g.batch.Detections, ref)
		g.detections = append(g.detections, q.EventID)
		g.triggers = append(g.triggers, id)
	}
	// The first causal event precedes every detection in this session. Derive
	// the expected incident independently of the correlator and database.
	h := sha256.New()
	first := "timeline:" + g.detections[0].String() + ":" + g.triggers[0].String()
	for _, part := range []string{"correlation:incident:v1", identity.AssetID.String(), identity.AgentID.String(), first} {
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		_, _ = io.WriteString(h, part)
	}
	g.incident = shared.ID(fmt.Sprintf("inc_%x", h.Sum(nil)[:16]))
	t.Logf("batch=%d raw_ids=%v", g.batch.Sequence, rawIDs)
	t.Logf("batch=%d incident=%s detections=%v triggers=%v", g.batch.Sequence, g.incident, g.detections, g.triggers)
}

func (g *observationWorkload) reference(i int) fleetagent.TelemetryReference {
	event := g.raw.Events[i]
	return fleetagent.TelemetryReference{
		StreamID: g.raw.StreamID, Epoch: g.raw.Position.Epoch, Sequence: g.batch.Sequence, EventID: event.ID, Digest: event.Digest,
	}
}

func (g *observationWorkload) deliver(t *testing.T, ctx context.Context, api *observationAPI, ship *detectionship.Service, lose, replay bool) {
	t.Helper()
	api.receipt.Store(nil)
	api.lose.Store(lose)
	sent, err := ship.DeliverOnce(ctx)
	if (lose && (sent || !errors.Is(err, io.EOF))) || (!lose && (!sent || err != nil)) {
		t.Fatalf("batch %d delivery: lost=%v replay=%v sent=%v err=%v", g.batch.Sequence, lose, replay, sent, err)
	}
	ack := api.receipt.Load()
	ack.check(t, g.batch.EngagementID, hex.EncodeToString(fleetagent.DetectionBatchManifestDigest(g.batch)), g.detections, replay)
	api.ledger.WaitCorrelation()
	t.Logf("batch=%d lost_reply=%v replay=%v sealed=%d skipped=%d pending=%v unresolved=%v", g.batch.Sequence, lose, replay, ack.Sealed, ack.Skipped, ack.Pending, ack.Unresolved)
}

func checkObservationIDs(t *testing.T, stage string, got, want []shared.ID) {
	t.Helper()
	expected, seen := make(map[shared.ID]bool), make(map[shared.ID]bool)
	for _, id := range want {
		if id.IsZero() || expected[id] {
			t.Fatalf("%s invalid expected identity %q", stage, id)
		}
		expected[id] = true
	}
	var duplicates, unexpected, missing []shared.ID
	for _, id := range got {
		if seen[id] {
			duplicates = append(duplicates, id)
		}
		if !expected[id] {
			unexpected = append(unexpected, id)
		}
		seen[id] = true
	}
	for _, id := range want {
		if !seen[id] {
			missing = append(missing, id)
		}
	}
	if len(duplicates)+len(unexpected)+len(missing) != 0 {
		t.Fatalf("%s duplicate_ids=%v missing_ids=%v unexpected_ids=%v", stage, duplicates, missing, unexpected)
	}
}

func (a *observationAPI) read(t *testing.T, ctx context.Context, path string, dst any) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.server.URL+"/api/v1/"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.viewer)
	resp, err := a.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("operator GET %s status=%d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("operator GET %s: %v", path, err)
	}
}

func (a *observationAPI) verifyReadback(t *testing.T, ctx context.Context, tenant shared.ID, groups []observationWorkload, journal *telemetryBatchJournalStore, key fleetagent.AgentSigningKey) map[shared.ID]shared.ID {
	t.Helper()
	agent, asset, eid := groups[0].batch.AgentID, groups[0].raw.AssetID, groups[0].batch.EngagementID
	lane := groups[0].raw.Position
	cursor, err := journal.Load(lane.Priority)
	if err != nil || cursor.Pending != nil || cursor.ReceiptCount != uint64(len(groups)) || cursor.LastCommitted != cursor.ReceiptCount || cursor.Epoch != lane.Epoch {
		t.Fatalf("raw ACK cursor mismatch: %v", err)
	}
	stream, err := a.transport.StreamState(ctx, agent, groups[0].raw.StreamID, lane.Epoch)
	if err != nil || stream.Contiguous != cursor.LastCommitted || len(stream.Pending) != 0 {
		t.Fatalf("server raw ACK=%d pending=%v err=%v", stream.Contiguous, stream.Pending, err)
	}
	events := make(map[shared.ID]time.Time)
	expected := make(map[shared.ID]fleetagent.DetectionRefV2)
	session := make(map[shared.ID]*observationWorkload)
	assignments := make(map[shared.ID]shared.ID)
	var rawIDs, detectionIDs, incidentIDs []shared.ID
	for i := range groups {
		g := &groups[i]
		receipt, err := journal.loadTelemetryReceipt(lane.Priority, g.batch.Sequence)
		if err != nil || receipt.BatchID != g.raw.BatchID || receipt.AgentID != agent || receipt.AssetID != asset ||
			receipt.StreamID != g.raw.StreamID || receipt.Epoch != lane.Epoch || receipt.Sequence != g.batch.Sequence || len(receipt.byEvent) != len(g.events) {
			t.Fatalf("batch %d invalid raw receipt: %v", g.batch.Sequence, err)
		}
		var refs []fleetagent.TelemetryReference
		for k, event := range g.raw.Events {
			if receipt.byEvent[event.ID] != event.Digest {
				t.Fatalf("raw receipt missing or changed event %s", event.ID)
			}
			events[event.ID] = g.events[k].At
			rawIDs = append(rawIDs, event.ID)
			refs = append(refs, g.reference(k))
		}
		if status, err := a.transport.ResolveTelemetryReferences(ctx, agent, asset, privacy.RedactionPolicyDigest(privacy.DefaultPolicy()), refs); err != nil || status != ports.TelemetryReferencesDurable {
			t.Fatalf("batch %d stored raw references=%s err=%v", g.batch.Sequence, status, err)
		}
		for k, ref := range g.batch.Detections {
			expected[ref.ID] = ref
			session[ref.ID] = g
			assignments[ref.ID] = g.incident
			assignments["timeline:"+ref.ID+":"+g.triggers[k]] = g.incident
		}
		session[g.incident] = g
		detectionIDs = append(detectionIDs, g.detections...)
		incidentIDs = append(incidentIDs, g.incident)
	}
	var stored, assigned []shared.ID
	err = postgres.WithContextTenant(ctx, a.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT event_id FROM telemetry_batch_events WHERE tenant_id=$1 AND agent_id=$2", tenant, agent)
		if err != nil {
			return err
		}
		stored, err = pgx.CollectRows(rows, pgx.RowTo[shared.ID])
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT signal_id,incident_id,asset_id,entity_id,outcome FROM correlation_assignments
			WHERE tenant_id=$1 AND engagement_id=$2`, tenant, eid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var signal, id, host, entity shared.ID
			var outcome string
			if err := rows.Scan(&signal, &id, &host, &entity, &outcome); err != nil {
				return err
			}
			if assignments[signal] != id || host != asset || entity != agent || outcome != "attached" {
				return fmt.Errorf("signal %s assigned to %s (%s), want %s on enrolled host", signal, id, outcome, assignments[signal])
			}
			assigned = append(assigned, signal)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	checkObservationIDs(t, "durable raw events", stored, rawIDs)
	checkObservationIDs(t, "incident assignments", assigned, slices.Sorted(maps.Keys(assignments)))
	if err := a.chain.VerifyChainError(ctx, eid); err != nil {
		t.Fatal(err)
	}
	links, err := a.seals.ListByEngagement(ctx, eid)
	if err != nil {
		t.Fatal(err)
	}
	evidenceIDs := make(map[shared.ID]shared.ID)
	var sealed []shared.ID
	for _, link := range links {
		doc, err := fleetagent.DecodeDetectionEvidenceEnvelopeV2(link.Content)
		ref, ok := expected[doc.DetectionID]
		if err != nil || !ok || doc.TenantID != tenant || doc.EngagementID != eid || doc.AgentID != agent || doc.AssetID != asset ||
			doc.BatchSequence != session[doc.DetectionID].batch.Sequence || doc.KeyID != key.KeyID || doc.ContentSHA256 != ref.ContentSHA256 ||
			doc.Rulepack != ref.Rulepack || doc.RedactionPolicyDigest != ref.RedactionPolicyDigest || !slices.Equal(doc.TelemetryRefs, ref.TelemetryRefs) {
			t.Fatalf("evidence %s disagrees with queued detection %s: %v", link.ID, doc.DetectionID, err)
		}
		evidenceIDs[doc.DetectionID] = link.ID
		sealed = append(sealed, doc.DetectionID)
	}
	checkObservationIDs(t, "evidence", sealed, detectionIDs)
	records, err := a.records.ListDetections(ctx, eid)
	if err != nil {
		t.Fatal(err)
	}
	var recorded []shared.ID
	for _, record := range records {
		content, err := json.Marshal(record.Detection)
		if err != nil || record.AssetID != asset || record.AgentID != agent || record.EvidenceID != evidenceIDs[record.ID] ||
			fleetagent.DetectionContentHash(content, asset) != expected[record.ID].ContentSHA256 {
			t.Fatalf("stored detection %s differs from signed content or sealed link: %v", record.ID, err)
		}
		recorded = append(recorded, record.ID)
	}
	checkObservationIDs(t, "stored detections", recorded, detectionIDs)
	current, err := a.provenance.ListCurrent(ctx, eid)
	if err != nil {
		t.Fatal(err)
	}
	var confirmed, pending []shared.ID
	for _, c := range current {
		if c.Status != detectionprovenance.StatusComplete {
			pending = append(pending, c.DetectionID)
			continue
		}
		p, err := fleetagent.DecodePendingDetectionV2(c.PendingInput)
		g := session[c.DetectionID]
		if err != nil || g == nil || p.Item.ID != c.DetectionID || c.EvidenceID != evidenceIDs[c.DetectionID] ||
			fleetagent.VerifyBatchV2(key.PublicKey, p.Batch) != nil || !slices.Equal(fleetagent.DetectionBatchManifestDigest(p.Batch), fleetagent.DetectionBatchManifestDigest(g.batch)) {
			t.Fatalf("detection %s signed membership or evidence mismatch: %v", c.DetectionID, err)
		}
		confirmed = append(confirmed, c.DetectionID)
	}
	if len(pending) != 0 {
		t.Fatalf("incomplete provenance ids=%v", pending)
	}
	checkObservationIDs(t, "complete provenance", confirmed, detectionIDs)
	var ledger struct {
		Detections []detection.Record
		FieldScope string `json:"field_scope"`
	}
	a.read(t, ctx, "engagements/"+eid.String()+"/detections", &ledger)
	if ledger.FieldScope != "restricted" {
		t.Fatalf("unexpected operator field scope %q", ledger.FieldScope)
	}
	var visible []shared.ID
	for _, rec := range ledger.Detections {
		g := session[rec.ID]
		if g == nil || rec.AgentID != agent || rec.AssetID != asset || rec.TenantID != tenant || rec.EngagementID != eid ||
			rec.EvidenceID != evidenceIDs[rec.ID] || rec.BatchSeq != g.batch.Sequence || rec.Detection.RuleID != "det.process_enumeration" || !rec.Detection.Observed.Equal(g.observed) {
			t.Fatalf("operator ledger binding mismatch for %s", rec.ID)
		}
		visible = append(visible, rec.ID)
	}
	checkObservationIDs(t, "operator ledger", visible, detectionIDs)
	var timeline struct{ Entries []endpoint.TimelineEntry }
	a.read(t, ctx, "fleet/assets/"+asset.String()+"/timeline", &timeline)
	var projected []shared.ID
	for _, entry := range timeline.Entries {
		if entry.TenantID != tenant || entry.AssetID != asset || entry.SourceAgentID != agent || entry.SourceAgentSessionID != shared.ID(lane.Session) ||
			entry.Kind != endpoint.TimelineProcessExec || !entry.OccurredAt.Equal(events[entry.EventID]) {
			t.Fatalf("operator timeline mismatch for %s", entry.EventID)
		}
		projected = append(projected, entry.EventID)
	}
	checkObservationIDs(t, "operator timeline", projected, rawIDs)
	var cases struct {
		Incidents []incident.Incident
		Truncated bool
	}
	a.read(t, ctx, "fleet/incidents?asset="+asset.String(), &cases)
	var incidents []shared.ID
	for _, inc := range cases.Incidents {
		g := session[inc.ID]
		if g == nil || inc.AssetID != asset || inc.EngagementID != eid || inc.IsMerged() {
			t.Fatalf("unexpected incident %s on asset %s", inc.ID, inc.AssetID)
		}
		var triggers []shared.ID
		for _, ref := range inc.Timeline {
			if !ref.OccurredAt.Equal(events[ref.EventID]) || ref.Kind != string(endpoint.TimelineProcessExec) {
				t.Fatalf("incident %s timeline mismatch for %s", inc.ID, ref.EventID)
			}
			triggers = append(triggers, ref.EventID)
		}
		checkObservationIDs(t, "incident "+inc.ID.String()+" detections", inc.DetectionIDs, g.detections)
		checkObservationIDs(t, "incident "+inc.ID.String()+" timeline", triggers, g.triggers)
		incidents = append(incidents, inc.ID)
	}
	if cases.Truncated {
		t.Fatal("operator incident page truncated")
	}
	checkObservationIDs(t, "operator incidents", incidents, incidentIDs)
	t.Logf("raw=%d confirmed=%d evidence=%d ledger=%d incidents=%d assignments=%d timeline=%d duplicate_ids=[] missing_ids=[] unexpected_ids=[] server_pending=%v",
		len(stored), len(confirmed), len(sealed), len(visible), len(incidents), len(assigned), len(projected), pending)
	return evidenceIDs
}
