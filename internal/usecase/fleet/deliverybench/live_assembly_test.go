package deliverybench

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/deliverytrial"
)

// TestTrialSkeletonMatchesRunTrial checks that the skeleton a live study starts from is the trial
// RunTrial records before any send: same identity, windows and offered events.
func TestTrialSkeletonMatchesRunTrial(t *testing.T) {
	r, _, _, _ := newFixture(3, 2)
	p := baseProtocol()
	for _, spec := range p.Plan() {
		tr, err := r.RunTrial(context.Background(), p, spec)
		if err != nil {
			t.Fatalf("RunTrial(%s) = %v", spec.ID, err)
		}
		sk := TrialSkeleton(p, spec, tr.Start)
		got := tr
		got.Attempts, got.Stored, got.Failure = nil, nil, ""
		if !reflect.DeepEqual(sk, got) {
			t.Fatalf("TrialSkeleton(%s) differs from the recorded trial", spec.ID)
		}
		for _, c := range spec.Clients {
			events := ClientEvents(sk, c.Client)
			if len(events) != c.Events {
				t.Fatalf("ClientEvents(%s, %s) = %d events, want %d", spec.ID, c.Client, len(events), c.Events)
			}
			for i, e := range events {
				if e.Client != c.Client || (i > 0 && e.ScheduledAt.Before(events[i-1].ScheduledAt)) {
					t.Fatalf("ClientEvents(%s, %s) is not this client's schedule in order", spec.ID, c.Client)
				}
			}
		}
	}
}

// TestPerPeerAssemblySummarizes builds every trial the way a live study does, one DriveClient per
// peer with its own clock, then merges the logs into the skeleton. Summarize must accept it.
func TestPerPeerAssemblySummarizes(t *testing.T) {
	_, ing, store, _ := newFixture(1000, 1000)
	p := baseProtocol()
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{Protocol: p, ProtocolVersion: ProtocolVersion, ProtocolDigest: digest}
	start := epoch
	for _, spec := range p.Plan() {
		tr := TrialSkeleton(p, spec, start)
		sender, err := ing.Open(context.Background(), spec.Arm, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range spec.Clients {
			clock := &virtualClock{now: start}
			attempts, err := DriveClient(context.Background(), c, ClientEvents(tr, c.Client), p.Retry, tr.DrainDeadline, sender, clock)
			if err != nil {
				t.Fatalf("DriveClient(%s, %s) = %v", spec.ID, c.Client, err)
			}
			tr.Attempts = append(tr.Attempts, attempts...)
		}
		stored, err := store.StoredEvents(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		tr.Stored = OwnStored(tr.Offered, stored)
		if len(tr.Stored) != len(tr.Offered) {
			t.Fatalf("trial %s stored %d of %d offered events", spec.ID, len(tr.Stored), len(tr.Offered))
		}
		rec.Trials = append(rec.Trials, tr)
		start = tr.DrainDeadline.Add(time.Second)
	}
	cmp, evals, err := Summarize(rec)
	if err != nil {
		t.Fatalf("Summarize() = %v", err)
	}
	if len(cmp.Pairs) != p.Pairs || len(evals) != 2*len(p.Clients) {
		t.Fatalf("summary has %d pairs and %d verdicts, want %d and %d", len(cmp.Pairs), len(evals), p.Pairs, 2*len(p.Clients))
	}
	for _, ev := range evals {
		if ev.Verdict == deliverytrial.VerdictNotMet {
			t.Fatalf("%s %s verdict not met with an unthrottled ingress: %v", ev.Client, ev.Arm, ev.Conditions)
		}
	}
}
