package deliverybench

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/deliverytrial"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Record is everything one study recorded: the frozen protocol with its version and digest, the
// optional calibration trial and the paired trials in run order, failed ones included.
type Record struct {
	Protocol        Protocol
	ProtocolVersion string
	ProtocolDigest  string
	Calibration     *deliverytrial.Trial
	Trials          []deliverytrial.Trial
}

// Runner drives trials through an arrangement and reads the store after each drain deadline.
type Runner struct {
	arrangement ports.DeliveryArrangement
	store       ports.DeliveryStoreReader
	clock       ports.DeliveryClock
}

// NewRunner validates its dependencies.
func NewRunner(arrangement ports.DeliveryArrangement, store ports.DeliveryStoreReader, clock ports.DeliveryClock) (*Runner, error) {
	if arrangement == nil || store == nil || clock == nil {
		return nil, errors.New("delivery runner needs an arrangement, a store reader and a clock")
	}
	return &Runner{arrangement: arrangement, store: store, clock: clock}, nil
}

// Run validates and freezes the protocol, runs the calibration trial when one is configured,
// then every paired trial in plan order. A trial that fails keeps its failure evidence in the
// record; only a cancelled context stops the study early.
func (r *Runner) Run(ctx context.Context, p Protocol) (Record, error) {
	if err := p.Validate(); err != nil {
		return Record{}, err
	}
	digest, err := p.Digest()
	if err != nil {
		return Record{}, err
	}
	rec := Record{Protocol: p, ProtocolVersion: ProtocolVersion, ProtocolDigest: digest}
	if spec, ok := p.CalibrationSpec(); ok {
		t, err := r.RunTrial(ctx, p, spec)
		if err != nil {
			return rec, err
		}
		rec.Calibration = &t
	}
	for _, spec := range p.Plan() {
		t, err := r.RunTrial(ctx, p, spec)
		if err != nil {
			return rec, err
		}
		rec.Trials = append(rec.Trials, t)
	}
	return rec, nil
}

// RunTrial drives one trial and returns its record. It returns an error only when ctx ends; any
// other failure (an arrangement that cannot open, a store that cannot be read) is recorded in
// Trial.Failure so the study discloses it.
//
// The in-process coordinator steps the peers one send at a time in schedule order. That is exact
// for an arrangement whose sends return at once, such as the offline fake. A live study with
// independent peer processes runs DriveClient in each process instead and merges the logs.
func (r *Runner) RunTrial(ctx context.Context, p Protocol, spec TrialSpec) (deliverytrial.Trial, error) {
	t := TrialSkeleton(p, spec, r.clock.Now())
	clients := make([]string, len(spec.Clients))
	drivers := make([]*clientDriver, len(spec.Clients))
	for i, c := range spec.Clients {
		clients[i] = c.Client
		drivers[i] = newClientDriver(c, ClientEvents(t, c.Client), p.Retry, t.DrainDeadline)
	}

	sender, err := r.arrangement.Open(ctx, spec.Arm, clients)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return t, ctxErr
		}
		t.Failure = fmt.Sprintf("open %s ingress: %v", spec.Arm, err)
		return t, nil
	}
	var failures []string
	for {
		d := nextDriver(drivers)
		if d == nil {
			break
		}
		if err := r.clock.WaitUntil(ctx, d.due); err != nil {
			_ = r.arrangement.Close(context.WithoutCancel(ctx))
			return t, err
		}
		if err := d.step(ctx, sender, r.clock); err != nil {
			_ = r.arrangement.Close(context.WithoutCancel(ctx))
			return t, err
		}
	}
	for _, d := range drivers {
		t.Attempts = append(t.Attempts, d.attempts...)
	}
	if err := r.clock.WaitUntil(ctx, t.DrainDeadline); err != nil {
		_ = r.arrangement.Close(context.WithoutCancel(ctx))
		return t, err
	}
	stored, err := r.store.StoredEvents(ctx, clients)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return t, ctxErr
		}
		failures = append(failures, fmt.Sprintf("read store after drain: %v", err))
	} else {
		t.Stored = ownStored(t.Offered, stored)
	}
	if err := r.arrangement.Close(ctx); err != nil {
		failures = append(failures, fmt.Sprintf("close %s ingress: %v", spec.Arm, err))
	}
	if len(failures) > 0 {
		t.Failure = failures[0]
		for _, f := range failures[1:] {
			t.Failure += "; " + f
		}
	}
	return t, nil
}

// DriveClient runs one peer's schedule against its sender until the schedule is shipped or the
// drain deadline passes, and returns the peer's attempt log. A live study runs it in each
// independently enrolled peer process, so peers never wait on one another.
//
// It is called outside Protocol.Validate, so it checks what the driver relies on: a batch size of
// at least one (zero would never advance through the schedule), a retry policy that bounds each
// batch, and events that all belong to the plan's client (an attempt names one client, so a
// foreign event would be attributed to the wrong peer).
func DriveClient(ctx context.Context, plan ClientPlan, events []deliverytrial.OfferedEvent, retry RetryPolicy, drainDeadline time.Time, sender ports.DeliverySender, clock ports.DeliveryClock) ([]deliverytrial.Attempt, error) {
	if plan.Client == "" || plan.BatchSize < 1 {
		return nil, fmt.Errorf("%w: client plan needs a name and batch size >= 1", ErrInvalidProtocol)
	}
	if retry.Backoff <= 0 || retry.MaxAttempts < 1 {
		return nil, fmt.Errorf("%w: retry backoff must be > 0 and max attempts >= 1", ErrInvalidProtocol)
	}
	if sender == nil || clock == nil {
		return nil, errors.New("delivery driver needs a sender and a clock")
	}
	for _, e := range events {
		if e.Client != plan.Client {
			return nil, fmt.Errorf("%w: event %s belongs to %s, not %s", ErrInvalidProtocol, e.EventID, e.Client, plan.Client)
		}
	}
	d := newClientDriver(plan, events, retry, drainDeadline)
	for !d.done() {
		if err := clock.WaitUntil(ctx, d.due); err != nil {
			return d.attempts, err
		}
		if err := d.step(ctx, sender, clock); err != nil {
			return d.attempts, err
		}
	}
	return d.attempts, nil
}

// TrialSkeleton is the record RunTrial starts from for spec when the trial begins at start: its
// identity, its observation and drain windows, and every offered event. A live study whose peers
// run DriveClient in their own processes builds each trial from it, then fills Attempts from the
// peers' logs and Stored through OwnStored, so Summarize sees exactly the planned trial.
func TrialSkeleton(p Protocol, spec TrialSpec, start time.Time) deliverytrial.Trial {
	t := deliverytrial.Trial{
		ID:             spec.ID,
		Order:          spec.Order,
		Pair:           spec.Pair,
		Arm:            spec.Arm,
		Workload:       p.Workload,
		Start:          start,
		ObservationEnd: start.Add(p.Observation),
		DrainDeadline:  start.Add(p.Observation + p.Drain),
	}
	for _, c := range spec.Clients {
		t.Offered = append(t.Offered, offered(spec.ID, start, p.Warmup, c)...)
	}
	return t
}

// ClientEvents returns the offered events of one client in schedule order: the events that
// client's DriveClient ships.
func ClientEvents(t deliverytrial.Trial, client string) []deliverytrial.OfferedEvent {
	var out []deliverytrial.OfferedEvent
	for _, e := range t.Offered {
		if e.Client == client {
			out = append(out, e)
		}
	}
	return out
}

// OwnStored keeps the stored rows whose identity the trial offered, ordered by event identity.
func OwnStored(offered []deliverytrial.OfferedEvent, stored []deliverytrial.StoredEvent) []deliverytrial.StoredEvent {
	return ownStored(offered, stored)
}

// ownStored keeps the stored rows whose identity this trial offered.
func ownStored(offered []deliverytrial.OfferedEvent, stored []deliverytrial.StoredEvent) []deliverytrial.StoredEvent {
	ids := make(map[string]bool, len(offered))
	for _, o := range offered {
		ids[o.EventID] = true
	}
	out := make([]deliverytrial.StoredEvent, 0, len(offered))
	for _, s := range stored {
		if ids[s.EventID] {
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EventID < out[j].EventID })
	return out
}

// nextDriver returns the driver with the earliest pending send, ties broken by plan order so the
// coordinator is deterministic. It returns nil when every driver is done.
func nextDriver(drivers []*clientDriver) *clientDriver {
	var best *clientDriver
	for _, d := range drivers {
		if d.done() {
			continue
		}
		if best == nil || d.due.Before(best.due) {
			best = d
		}
	}
	return best
}

// clientDriver ships one peer's batches in order. A refused batch is resent after the retry wait
// before the next batch ships, which is how the agent's shipper keeps a lane in order.
type clientDriver struct {
	client   string
	batches  [][]deliverytrial.OfferedEvent
	retry    RetryPolicy
	deadline time.Time

	next      int
	due       time.Time
	sends     int
	retryWait time.Duration
	attempts  []deliverytrial.Attempt
}

func newClientDriver(plan ClientPlan, events []deliverytrial.OfferedEvent, retry RetryPolicy, deadline time.Time) *clientDriver {
	d := &clientDriver{client: plan.Client, retry: retry, deadline: deadline}
	for i := 0; i < len(events); i += plan.BatchSize {
		end := min(i+plan.BatchSize, len(events))
		d.batches = append(d.batches, events[i:end])
	}
	d.armBatch()
	return d
}

func (d *clientDriver) done() bool { return d.next >= len(d.batches) }

// armBatch schedules the current batch at the time its last event is due.
func (d *clientDriver) armBatch() {
	d.sends, d.retryWait = 0, 0
	if d.done() {
		return
	}
	b := d.batches[d.next]
	d.due = b[len(b)-1].ScheduledAt
	if d.due.After(d.deadline) {
		d.next = len(d.batches)
	}
}

func (d *clientDriver) advance() {
	d.next++
	d.armBatch()
}

func (d *clientDriver) step(ctx context.Context, sender ports.DeliverySender, clock ports.DeliveryClock) error {
	batch := d.batches[d.next]
	ids := make([]string, len(batch))
	for i, e := range batch {
		ids[i] = e.EventID
	}
	sent := clock.Now()
	res, err := sender.Send(ctx, d.client, ids)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		res = ports.DeliverySendResult{Outcome: deliverytrial.OutcomeFailed, Detail: err.Error()}
	}
	switch res.Outcome {
	case deliverytrial.OutcomeAccepted, deliverytrial.OutcomeRateLimited, deliverytrial.OutcomeFailed:
	default:
		res = ports.DeliverySendResult{Outcome: deliverytrial.OutcomeFailed, Detail: fmt.Sprintf("unknown outcome %q", res.Outcome)}
	}
	d.attempts = append(d.attempts, deliverytrial.Attempt{
		Client:      d.client,
		EventIDs:    ids,
		SentAt:      sent,
		RespondedAt: clock.Now(),
		Outcome:     res.Outcome,
		RetryWait:   d.retryWait,
	})
	d.sends++
	if res.Outcome == deliverytrial.OutcomeAccepted || d.sends >= d.retry.MaxAttempts {
		d.advance()
		return nil
	}
	wait := d.retry.Backoff
	if d.retry.HonorRetryAfter && res.RetryAfter > wait {
		wait = res.RetryAfter
	}
	d.retryWait = wait
	d.due = clock.Now().Add(wait)
	if d.due.After(d.deadline) {
		// The lane is still blocked on this batch at the drain deadline, so nothing behind it
		// ships either. Its events stay unresolved unless the store already holds them.
		d.next = len(d.batches)
	}
	return nil
}

// Summarize reduces every paired trial and compares the pairs under the protocol's frozen
// criteria. It ignores Record.Calibration, so the calibration never enters the comparison; reduce
// it with deliverytrial.Reduce to report it on its own. A record whose protocol was edited after
// the run, or whose paired trials are not exactly the planned ones, is refused with
// ErrProtocolMismatch.
func Summarize(rec Record) (deliverytrial.Comparison, []deliverytrial.Evaluation, error) {
	if err := rec.checkFrozen(); err != nil {
		return deliverytrial.Comparison{}, nil, err
	}
	results := make([]deliverytrial.TrialResult, 0, len(rec.Trials))
	for _, t := range rec.Trials {
		r, err := deliverytrial.Reduce(t)
		if err != nil {
			return deliverytrial.Comparison{}, nil, err
		}
		results = append(results, r)
	}
	cmp, err := deliverytrial.Compare(results)
	if err != nil {
		return deliverytrial.Comparison{}, nil, err
	}
	return cmp, deliverytrial.Evaluate(cmp, rec.Protocol.Criteria), nil
}

// checkFrozen refuses a record whose protocol no longer digests to the frozen value, or whose
// paired trials differ from the plan: a dropped pair, an added trial, a rewritten run order, a
// moved observation or drain window, or offered events the protocol does not schedule would
// otherwise change the comparison without disclosing it.
func (rec Record) checkFrozen() error {
	if err := rec.Protocol.Validate(); err != nil {
		return err
	}
	digest, err := rec.Protocol.Digest()
	if err != nil {
		return err
	}
	if rec.ProtocolVersion != ProtocolVersion || rec.ProtocolDigest != digest {
		return fmt.Errorf("%w: frozen as %q %q, protocol is now %q %q", ErrProtocolMismatch, rec.ProtocolVersion, rec.ProtocolDigest, ProtocolVersion, digest)
	}
	plan := rec.Protocol.Plan()
	if len(rec.Trials) != len(plan) {
		return fmt.Errorf("%w: record holds %d paired trials, protocol plans %d", ErrProtocolMismatch, len(rec.Trials), len(plan))
	}
	for i, spec := range plan {
		t := rec.Trials[i]
		if t.ID != spec.ID || t.Order != spec.Order || t.Pair != spec.Pair || t.Arm != spec.Arm || t.Workload != rec.Protocol.Workload {
			return fmt.Errorf("%w: trial %d is %s (order %d, pair %d, %s), protocol plans %s (order %d, pair %d, %s)",
				ErrProtocolMismatch, i+1, t.ID, t.Order, t.Pair, t.Arm, spec.ID, spec.Order, spec.Pair, spec.Arm)
		}
		p := rec.Protocol
		if !t.ObservationEnd.Equal(t.Start.Add(p.Observation)) || !t.DrainDeadline.Equal(t.Start.Add(p.Observation+p.Drain)) {
			return fmt.Errorf("%w: trial %s windows do not follow the protocol's observation and drain", ErrProtocolMismatch, t.ID)
		}
		var want []deliverytrial.OfferedEvent
		for _, c := range spec.Clients {
			want = append(want, offered(spec.ID, t.Start, p.Warmup, c)...)
		}
		if !slices.EqualFunc(t.Offered, want, func(a, b deliverytrial.OfferedEvent) bool {
			return a.Client == b.Client && a.EventID == b.EventID && a.ScheduledAt.Equal(b.ScheduledAt)
		}) {
			return fmt.Errorf("%w: trial %s offers %d events, protocol schedules %d", ErrProtocolMismatch, t.ID, len(t.Offered), len(want))
		}
	}
	return nil
}
