package correlationuc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/endpoint"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/incident"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The documented wait for a timeline event, repeated here so that a change of the rule fails a test.
const documentedWait = time.Minute

// cite adds a detection of the agent, received at the time, whose provenance names provenanceAgent and
// cites the events in this order. It stores no timeline event.
func (e *fanoutEngagement) cite(t *testing.T, id, agent, provenanceAgent shared.ID, at time.Time, events ...shared.ID) {
	t.Helper()
	record := rec(id.String(), "host-"+id.String(), at)
	record.AgentID, record.RecordedAt = agent, at
	e.records = append(e.records, record)
	e.refs[id] = events
	refs := make([]fleetagent.TelemetryReference, len(events))
	for i, event := range events {
		refs[i] = fleetagent.TelemetryReference{StreamID: "stream-1", Epoch: 1, Sequence: uint64(len(e.records)*1000 + i), EventID: event, Digest: "digest"}
	}
	transition := detectionprovenance.SealTransition(detectionprovenance.Transition{TenantID: "tenant-1", EngagementID: "eng-1", DetectionID: id, Sequence: 1, Kind: detectionprovenance.Received, Status: detectionprovenance.StatusPending, AgentID: provenanceAgent, AssetID: record.AssetID, OccurredAt: at, TelemetryRefs: refs}, "")
	current := detectionprovenance.Current{TenantID: "tenant-1", EngagementID: "eng-1", DetectionID: id, Status: detectionprovenance.StatusPending, PendingInput: []byte("x"), UpdatedAt: at}
	if err := e.provenance.AdmitPending(testCtx(), current, transition); err != nil {
		t.Fatal(err)
	}
}

// store adds timeline events of the agent on the asset.
func (e *fanoutEngagement) store(t *testing.T, asset, agent shared.ID, at time.Time, events ...shared.ID) {
	t.Helper()
	for _, event := range events {
		entry := endpoint.TimelineEntry{TenantID: "tenant-1", AssetID: asset, SourceAgentID: agent, EntityID: "process-1", EventID: event, OccurredAt: at, Kind: endpoint.TimelineProcessExit, Summary: "exit " + event.String()}
		if err := e.timeline.AppendTimeline(testCtx(), []endpoint.TimelineEntry{entry}); err != nil {
			t.Fatal(err)
		}
	}
}

// at returns the engagement's service with its clock at the time, and its log.
func (e *fanoutEngagement) at(t *testing.T, now time.Time) (*Service, *bytes.Buffer) {
	t.Helper()
	svc, logs := e.service(t, stockCorrelation()), &bytes.Buffer{}
	svc.now = func() time.Time { return now }
	svc.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
	return svc, logs
}

func (e *fanoutEngagement) checkpoint(t *testing.T) correlation.Checkpoint {
	t.Helper()
	state, err := e.state.LoadCorrelationState(testCtx(), "eng-1", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return state.Checkpoint
}

// A detection of one agent whose timeline cannot be used sits between two detections of another agent.
// All three reach an incident, the two keep their timeline, and the skip is counted and logged once.
func TestUnusableTimelineDoesNotHoldBackOtherDetections(t *testing.T) {
	received := fanoutBase.Add(time.Second)
	cases := []struct {
		name  string
		after time.Duration // the correlation runs this long after the detection was received
		want  string
		setup func(t *testing.T, e *fanoutEngagement)
	}{
		{name: "no cited event is stored", after: documentedWait, want: "reason=missing_event references=3", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-2", received, "ev-a", "ev-b", "ev-c")
		}},
		{name: "one of three cited events is missing", after: documentedWait, want: "reason=missing_event references=3", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-2", received, "ev-a", "ev-b", "ev-c")
			e.store(t, "asset-1", "agent-2", received, "ev-a", "ev-c")
		}},
		{name: "the event belongs to another asset", after: documentedWait, want: "reason=missing_event references=1", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-2", received, "ev-a")
			e.store(t, "asset-2", "agent-2", received, "ev-a")
		}},
		// Waiting cannot repair the following, so they are not held back at all.
		{name: "one event is cited twice", want: "reason=contradictory references=3", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-2", received, "ev-a", "ev-b", "ev-a")
			e.store(t, "asset-1", "agent-2", received, "ev-a", "ev-b")
		}},
		{name: "one event belongs to another agent", want: "reason=contradictory references=2", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-2", received, "ev-a", "ev-b")
			e.store(t, "asset-1", "agent-2", received, "ev-a")
			e.store(t, "asset-1", "agent-3", received, "ev-b")
		}},
		{name: "one event belongs to another agent and one is missing", want: "reason=contradictory references=2", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-2", received, "ev-a", "ev-b")
			e.store(t, "asset-1", "agent-3", received, "ev-a")
		}},
		{name: "an earlier release stored the event without its agent", want: "reason=contradictory references=1", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-2", received, "ev-a")
			e.store(t, "asset-1", "", received, "ev-a")
		}},
		{name: "the provenance under the detection id is of another agent", want: "reason=contradictory references=1", setup: func(t *testing.T, e *fanoutEngagement) {
			e.cite(t, "d2", "agent-2", "agent-3", received, "ev-a")
			e.store(t, "asset-1", "agent-3", received, "ev-a")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFanoutEngagement(t, nil)
			e.cite(t, "d1", "agent-1", "agent-1", fanoutBase, "ev-1")
			tc.setup(t, e)
			e.cite(t, "d3", "agent-1", "agent-1", received, "ev-3")
			e.store(t, "asset-1", "agent-1", fanoutBase, "ev-1", "ev-3")
			svc, logs := e.at(t, received.Add(tc.after))
			e.correlateUntilIdle(t, svc)
			e.requireCorrelated(t, "d2")
			if n := e.audit.timelineSkipped(); n != 1 {
				t.Fatalf("audit counts %d skipped timelines, want 1", n)
			}
			if strings.Count(logs.String(), "level=WARN") != 1 || !strings.Contains(logs.String(), `msg="correlation staged a detection without its causal timeline" engagement=eng-1 detection=d2 `+tc.want+"\n") {
				t.Fatalf("log = %s\nwant one warning for d2 with %q", logs.String(), tc.want)
			}
		})
	}
}

// A detection waits for a missing event until a minute after its receipt. An event that arrives in that time
// is used; at the end of it the detection goes on without its timeline.
func TestMissingTimelineEventIsAwaitedForABoundedTime(t *testing.T) {
	setup := func(t *testing.T) *fanoutEngagement {
		e := newFanoutEngagement(t, nil)
		e.cite(t, "d1", "agent-1", "agent-1", fanoutBase, "ev-1", "ev-2")
		e.store(t, "asset-1", "agent-1", fanoutBase, "ev-1")
		svc, _ := e.at(t, fanoutBase)
		if _, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1"); err != nil {
			t.Fatal(err)
		}
		begun := e.checkpoint(t)
		svc, logs := e.at(t, fanoutBase.Add(documentedWait-time.Nanosecond))
		if _, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1"); !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "detection d1 cites 2, 1 are stored; waiting until 2023-11-14T22:14:20Z") {
			t.Fatalf("a step within the wait = %v, want a conflict that names the detection and the end of the wait", err)
		}
		if e.checkpoint(t) != begun || e.audit.timelineSkipped() != 0 || logs.Len() != 0 {
			t.Fatalf("a step within the wait changed the checkpoint or reported a skip: %+v\n%s", e.checkpoint(t), logs)
		}
		return e
	}
	t.Run("the event arrives", func(t *testing.T) {
		e := setup(t)
		e.store(t, "asset-1", "agent-1", fanoutBase, "ev-2")
		svc, _ := e.at(t, fanoutBase.Add(documentedWait-time.Nanosecond))
		e.correlateUntilIdle(t, svc)
		e.requireCorrelated(t)
		if n := e.audit.timelineSkipped(); n != 0 {
			t.Fatalf("audit counts %d skipped timelines, want none", n)
		}
	})
	t.Run("the event does not arrive", func(t *testing.T) {
		e := setup(t)
		svc, _ := e.at(t, fanoutBase.Add(documentedWait))
		e.correlateUntilIdle(t, svc)
		e.requireCorrelated(t, "d1")
	})
}

// A receipt time from an API process whose clock is a day ahead does not extend the wait: it then counts from
// the start of the snapshot.
func TestTimelineWaitIsBoundedForAReceiptTimeInTheFuture(t *testing.T) {
	e := newFanoutEngagement(t, nil)
	e.cite(t, "d1", "agent-1", "agent-1", fanoutBase.Add(24*time.Hour), "ev-1")
	svc, _ := e.at(t, fanoutBase)
	for range 2 {
		_, _ = svc.CorrelateEngagement(testCtx(), "operator", "eng-1")
	}
	if cp := e.checkpoint(t); cp.Phase != correlation.PhaseSource || !cp.SourceCursor.RecordedAt.IsZero() {
		t.Fatalf("checkpoint = %+v, want a snapshot that waits", cp)
	}
	svc, _ = e.at(t, fanoutBase.Add(documentedWait))
	e.correlateUntilIdle(t, svc)
	e.requireCorrelated(t, "d1")
}

// One agent reports a detection with a missing event every 10 seconds for half an hour. Another agent's
// detections are still correlated within two waits: at most the rest of the open snapshot's wait and the wait
// of the next snapshot, plus the 10 seconds until the next run.
func TestSteadyMissingTimelineEventsDoNotAddUp(t *testing.T) {
	const every, bound = 10 * time.Second, 2*documentedWait + 10*time.Second
	e := newFanoutEngagement(t, nil)
	source := &mutableDetections{}
	clock := fanoutBase
	svc := e.build(t, stockCorrelation(), source, e.provenance)
	svc.now = func() time.Time { return clock }
	svc.SetLogger(slog.New(slog.DiscardHandler))
	waiting := map[shared.ID]time.Time{}
	var longest time.Duration
	seen := 0
	for i := range 180 {
		clock = fanoutBase.Add(time.Duration(i) * every)
		e.cite(t, shared.ID(fmt.Sprintf("bad-%03d", i)), "agent-2", "agent-2", clock, shared.ID(fmt.Sprintf("never-%03d", i)))
		if i%7 == 3 && i < 160 {
			good, event := shared.ID(fmt.Sprintf("good-%03d", i)), shared.ID(fmt.Sprintf("ev-%03d", i))
			e.cite(t, good, "agent-1", "agent-1", clock, event)
			e.store(t, "asset-1", "agent-1", clock, event)
			waiting[good] = clock
		}
		source.recs = e.records
		for range 100 { // a run after each batch
			result, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1")
			if err != nil && !errors.Is(err, shared.ErrConflict) {
				t.Fatal(err)
			}
			if err != nil || (result.Phase == "" && !result.HasMore) {
				break
			}
		}
		for _, event := range e.incidents.events[seen:] {
			if since, ok := waiting[event.DetectionID]; ok {
				longest = max(longest, clock.Sub(since))
				delete(waiting, event.DetectionID)
			}
		}
		seen = len(e.incidents.events)
	}
	if len(waiting) != 0 || longest > bound {
		t.Fatalf("%d detections of the other agent still wait, longest delay %s, want none and at most %s", len(waiting), longest, bound)
	}
	if longest <= documentedWait {
		t.Fatalf("longest delay %s: the fixture does not reach the wait of a second snapshot", longest)
	}
}

// The outcome of a correlated detection is final. An event stored after its detection was correlated without
// it is not added by a later snapshot, which reads the detection again: far behind the watermark it would open
// an incident of its own. The skip is not counted or logged again either.
func TestEventStoredAfterItsDetectionWasCorrelatedIsNotAdded(t *testing.T) {
	for name, gap := range map[string]time.Duration{"within the allowed lateness": 2 * time.Minute, "behind the watermark": 2 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			e := newFanoutEngagement(t, nil)
			e.cite(t, "d1", "agent-1", "agent-1", fanoutBase, "ev-1")
			svc, logs := e.at(t, fanoutBase.Add(gap))
			e.correlateUntilIdle(t, svc)
			e.store(t, "asset-1", "agent-1", fanoutBase, "ev-1")
			for i, id := range []shared.ID{"d2", "d3"} { // each starts a snapshot from the first detection
				e.cite(t, id, "agent-1", "agent-1", fanoutBase.Add(gap+time.Duration(i)*time.Second), "ev-"+id)
				e.store(t, "asset-1", "agent-1", fanoutBase.Add(gap), "ev-"+id)
				svc = e.service(t, stockCorrelation())
				svc.SetLogger(slog.New(slog.NewTextHandler(logs, nil)))
				e.correlateUntilIdle(t, svc)
			}
			e.requireCorrelated(t, "d1")
			created := 0
			for _, event := range e.incidents.events {
				if event.Kind == incident.EventCreated {
					created++
				}
			}
			if created != 3 {
				t.Fatalf("%d incidents for 3 detections on 3 hosts: %+v", created, e.incidents.events)
			}
			if n := e.audit.timelineSkipped(); n != 1 || strings.Count(logs.String(), "without its causal timeline") != 1 {
				t.Fatalf("skip counted %d times over three snapshots, want once\n%s", n, logs)
			}
		})
	}
}

// answeringTimeline replaces what the timeline store answers.
type answeringTimeline struct {
	ports.EndpointTimelineStore
	answer func(ctx context.Context, assetID shared.ID, eventIDs []shared.ID) ([]endpoint.TimelineEntry, error)
}

func (a answeringTimeline) LoadTimelineEntries(ctx context.Context, assetID shared.ID, eventIDs []shared.ID) ([]endpoint.TimelineEntry, error) {
	return a.answer(ctx, assetID, eventIDs)
}

// A failed read or a wrong answer of the store is not a skip, also long after the wait: the step fails and
// stages nothing, and a later step uses the timeline.
func TestTimelineStoreFailureIsRetriedAndNotSkipped(t *testing.T) {
	entry := func(event shared.ID) endpoint.TimelineEntry {
		return endpoint.TimelineEntry{TenantID: "tenant-1", AssetID: "asset-1", SourceAgentID: "agent-1", EntityID: "process-1", EventID: event, OccurredAt: fanoutBase, Kind: endpoint.TimelineProcessExit, Summary: "exit"}
	}
	down := errors.New("connection reset")
	cases := []struct {
		name    string
		entries []endpoint.TimelineEntry
		err     error
		want    error
	}{
		{name: "read failed", err: down, want: down},
		{name: "context ended", err: context.DeadlineExceeded, want: context.DeadlineExceeded},
		{name: "read conflicted", err: fmt.Errorf("%w: serialization failure", shared.ErrConflict), want: shared.ErrConflict},
		{name: "read failed after some rows", entries: []endpoint.TimelineEntry{entry("ev-1")}, err: down, want: down},
		{name: "event was not requested", entries: []endpoint.TimelineEntry{entry("ev-1"), entry("ev-9")}, want: shared.ErrConflict},
		{name: "event returned twice", entries: []endpoint.TimelineEntry{entry("ev-1"), entry("ev-1")}, want: shared.ErrConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newFanoutEngagement(t, nil)
			e.cite(t, "d1", "agent-1", "agent-1", fanoutBase, "ev-1", "ev-2")
			e.store(t, "asset-1", "agent-1", fanoutBase, "ev-1", "ev-2")
			svc, logs := e.at(t, fanoutBase.Add(time.Hour))
			if _, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1"); err != nil {
				t.Fatal(err)
			}
			begun := e.checkpoint(t)
			svc.timeline = answeringTimeline{answer: func(context.Context, shared.ID, []shared.ID) ([]endpoint.TimelineEntry, error) {
				return tc.entries, tc.err
			}}
			if _, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1"); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if e.checkpoint(t) != begun || e.audit.timelineSkipped() != 0 || logs.Len() != 0 {
				t.Fatalf("a failed read advanced the snapshot or was reported as a skip: %+v\n%s", e.checkpoint(t), logs)
			}
			svc.timeline = e.timeline
			e.correlateUntilIdle(t, svc)
			e.requireCorrelated(t)
		})
	}
}

// Whatever the store answers, an event of another tenant or asset is never attached.
func TestTimelineOfAnotherTenantOrAssetIsNeverUsed(t *testing.T) {
	for name, change := range map[string]func(*endpoint.TimelineEntry){
		"tenant": func(entry *endpoint.TimelineEntry) { entry.TenantID = "tenant-2" },
		"asset":  func(entry *endpoint.TimelineEntry) { entry.AssetID = "asset-2" },
	} {
		t.Run(name, func(t *testing.T) {
			e := newFanoutEngagement(t, nil)
			e.cite(t, "d1", "agent-1", "agent-1", fanoutBase, "ev-1")
			entry := endpoint.TimelineEntry{TenantID: "tenant-1", AssetID: "asset-1", SourceAgentID: "agent-1", EntityID: "process-1", EventID: "ev-1", OccurredAt: fanoutBase, Kind: endpoint.TimelineProcessExit, Summary: "foreign"}
			change(&entry)
			svc, logs := e.at(t, fanoutBase)
			svc.timeline = answeringTimeline{answer: func(context.Context, shared.ID, []shared.ID) ([]endpoint.TimelineEntry, error) {
				return []endpoint.TimelineEntry{entry}, nil
			}}
			e.correlateUntilIdle(t, svc)
			e.requireCorrelated(t, "d1")
			if !strings.Contains(logs.String(), "reason=contradictory") {
				t.Fatalf("log = %s", logs)
			}
		})
	}
}

// An earlier release staged the first page of a snapshot and then refused the next page on every step,
// because of a missing event. The digests are what those releases stored for the stock settings, computed
// outside Go. The snapshot goes on from its cursor with the first step after the upgrade.
func TestSnapshotBlockedByAnEarlierReleaseGoesOn(t *testing.T) {
	for name, digest := range map[string]string{
		"with 64 references per detection": "7fdf95d667cba61fc72bc30f15780d2f13ac56cc72f7d815c57819e8a2cf12ef",
		"with 32 references per detection": earlierStockPolicyDigest,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := testCtx()
			e := newFanoutEngagement(t, make([]int, 100))
			e.cite(t, "d101", "agent-2", "agent-2", fanoutBase.Add(200*time.Second), "never")
			e.cite(t, "d102", "agent-1", "agent-1", fanoutBase.Add(201*time.Second), "ev-102")
			e.store(t, "asset-1", "agent-1", fanoutBase, "ev-102")
			last := e.records[len(e.records)-1]
			begun, err := e.state.BeginCorrelationSnapshot(ctx, "eng-1", 0, correlation.SourcePosition{RecordedAt: last.RecordedAt, ID: last.ID}, last.RecordedAt, digest)
			if err != nil {
				t.Fatal(err)
			}
			staged := begun
			staged.Revision++
			staged.SourceCursor = correlation.SourcePosition{RecordedAt: e.records[99].RecordedAt, ID: e.records[99].ID}
			if err := e.state.StageCorrelationSignals(ctx, "eng-1", begun.Revision, staged, signalsFromDetections(e.records[:100])); err != nil {
				t.Fatal(err)
			}
			svc, _ := e.at(t, last.RecordedAt.Add(time.Hour))
			run := e.correlateUntilIdle(t, svc)
			if len(run.parts) != 1 || run.parts[0] != "d102" {
				t.Fatalf("source steps ended at %v, want one that reaches d102", run.parts)
			}
			e.requireCorrelated(t, "d101")
			if n := e.audit.timelineSkipped(); n != 1 {
				t.Fatalf("audit counts %d skipped timelines, want 1", n)
			}
		})
	}
}

// Two processes stage the same page at the end of the wait. The event is stored between their reads, so one
// skips the timeline and the other has it. The first commit decides; the other step drops its result.
func TestProcessesThatDisagreeOnAMissingEventStageItOnce(t *testing.T) {
	ctx := testCtx()
	e := newFanoutEngagement(t, nil)
	e.cite(t, "d1", "agent-1", "agent-1", fanoutBase, "ev-1")
	first, _ := e.at(t, fanoutBase.Add(documentedWait))
	second, logs := e.at(t, fanoutBase.Add(documentedWait))
	if _, err := first.CorrelateEngagement(ctx, "operator", "eng-1"); err != nil {
		t.Fatal(err)
	}
	raced := false
	second.timeline = answeringTimeline{answer: func(ctx context.Context, assetID shared.ID, eventIDs []shared.ID) ([]endpoint.TimelineEntry, error) {
		if !raced {
			raced = true
			if _, err := first.CorrelateEngagement(ctx, "operator", "eng-1"); err != nil {
				return nil, err
			}
			e.store(t, "asset-1", "agent-1", fanoutBase, "ev-1")
		}
		return e.timeline.LoadTimelineEntries(ctx, assetID, eventIDs)
	}}
	e.correlateUntilIdle(t, second)
	e.requireCorrelated(t, "d1")
	if n := e.audit.timelineSkipped(); !raced || n != 1 || logs.Len() != 0 {
		t.Fatalf("raced=%v, skip counted %d times, want once by the first process\n%s", raced, n, logs)
	}
}

// The agent chooses the detection id, so the warning names at most 128 characters of it.
func TestTimelineSkipWarningBoundsTheDetectionID(t *testing.T) {
	id := shared.ID(strings.Repeat("x", 4096))
	e := newFanoutEngagement(t, nil)
	e.cite(t, id, "agent-1", "agent-1", fanoutBase, "never")
	svc, logs := e.at(t, fanoutBase.Add(documentedWait))
	e.correlateUntilIdle(t, svc)
	if !strings.Contains(logs.String(), "detection="+id.String()[:128]+" reason") {
		t.Fatalf("log of %d bytes = %.400s", logs.Len(), logs)
	}
}
