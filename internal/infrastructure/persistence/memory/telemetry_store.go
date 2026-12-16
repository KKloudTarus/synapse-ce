package memory

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TelemetryStore is the in-memory columnar-tier twin used inline/in dev and in tests. It upholds the same
// contract as the Postgres tier: tenant-bucketed, tiered retention (hot -> warm-at-reduced-resolution ->
// expiry), sampling recorded with the data, and sequence-gap visibility. It is reached only through
// ports.TelemetryStore.
type TelemetryStore struct {
	mu     sync.Mutex
	rows   map[shared.ID][]telemetryRow        // tenant -> rows
	losses map[shared.ID][]ports.TelemetryLoss // tenant -> first-class loss records (A0.6)
	hot    time.Duration
	warm   time.Duration

	// thinned holds the rowKey of every event a warm down-sample deleted, per tenant. It is the twin of
	// the Postgres Sampled loss's dropped_idx column.
	thinned map[shared.ID]map[string]struct{}

	// expired keeps, per tenant and batch, what the sweep removed from a batch that had no Sampled loss when
	// its warm survivors expired. It is the twin of the Postgres telemetry_expired_survivors table.
	expired map[shared.ID]map[telemetryBatchKey]*expiredBatch
}

// expiredBatch is a batch whose warm survivors expired before the batch had a Sampled loss. carried is the
// count the batch's first loss still owes when no row of the batch was left to hold it (zero when a
// remaining row holds it), idx the indexes that expired, and at the sweep that last wrote the record.
// Ingest refuses those indexes on a later delivery, whether a longer prefix or a replay of the whole batch,
// and the batch's first loss adds carried, so the totals match a schedule with no expiry between.
type expiredBatch struct {
	carried int
	idx     map[int]struct{}
	at      time.Time
}

type telemetryRow struct {
	host, asset, agent shared.ID
	class              detection.Class
	seq                uint64
	idx                int // event index within its batch, for idempotency + deterministic downsample
	sampleRate         int
	event              detection.Event
	warm               bool

	// carried counts warm survivors of this row's batch that expired before the batch had a Sampled
	// loss. The batch's first loss adds them to its kept count. The Postgres twin keeps the same count
	// in telemetry_events.carried_kept.
	carried int
}

var _ ports.TelemetryStore = (*TelemetryStore)(nil)

// NewTelemetryStore constructs the store with the hot/warm tier boundaries (the config in ADR 0001).
func NewTelemetryStore(hot, warm time.Duration) *TelemetryStore {
	return &TelemetryStore{
		rows: map[shared.ID][]telemetryRow{}, losses: map[shared.ID][]ports.TelemetryLoss{},
		thinned: map[shared.ID]map[string]struct{}{}, expired: map[shared.ID]map[telemetryBatchKey]*expiredBatch{},
		hot: hot, warm: warm,
	}
}

// RecordLoss persists a Truncated/Dropped loss record for the ctx tenant, idempotent on
// (host, class, seq, disposition) so a re-ingest of the same over-budget batch records one loss.
func normalizeTelemetryLoss(loss ports.TelemetryLoss) ports.TelemetryLoss {
	loss.FromAt = loss.FromAt.UTC().Truncate(time.Microsecond)
	loss.ToAt = loss.ToAt.UTC().Truncate(time.Microsecond)
	return loss
}

func sameTelemetryLoss(a, b ports.TelemetryLoss) bool {
	a = normalizeTelemetryLoss(a)
	b = normalizeTelemetryLoss(b)
	return a.HostID == b.HostID &&
		a.AssetID == b.AssetID &&
		a.Class == b.Class &&
		a.Sequence == b.Sequence &&
		a.Disposition == b.Disposition &&
		a.ObservedCount == b.ObservedCount &&
		a.KeptCount == b.KeptCount &&
		a.DroppedCount == b.DroppedCount &&
		a.Reason == b.Reason &&
		a.FromAt.Equal(b.FromAt) &&
		a.ToAt.Equal(b.ToAt)
}

func (s *TelemetryStore) RecordLoss(ctx context.Context, loss ports.TelemetryLoss) error {
	if err := loss.Validate(); err != nil {
		return err
	}
	tenant, err := requireTelemetryTenant(ctx)
	if err != nil {
		return err
	}
	loss = normalizeTelemetryLoss(loss)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.losses[tenant] {
		if existing.HostID != loss.HostID || existing.Class != loss.Class || existing.Sequence != loss.Sequence || existing.Disposition != loss.Disposition {
			continue
		}
		if sameTelemetryLoss(existing, loss) {
			return nil
		}
		return fmt.Errorf("%w: telemetry loss identity is already committed to different immutable facts", shared.ErrConflict)
	}
	s.losses[tenant] = append(s.losses[tenant], loss)
	return nil
}

// Ingest appends the batch's events, idempotent on (host, class, seq, event index). The bucket is the
// AUTHENTICATED ctx tenant (fail-closed), never the wire batch's self-declared tenant.
func (s *TelemetryStore) Ingest(ctx context.Context, batch ports.TelemetryBatch) error {
	tenant, err := requireTelemetryTenant(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing := make(map[string]struct{}, len(s.rows[tenant]))
	for _, r := range s.rows[tenant] {
		existing[rowKey(r.host, r.class, r.seq, r.idx)] = struct{}{}
	}
	for i, ev := range batch.Events {
		if _, dup := existing[rowKey(batch.HostID, batch.Class, batch.Sequence, i)]; dup {
			continue
		}
		if _, thinned := s.thinned[tenant][rowKey(batch.HostID, batch.Class, batch.Sequence, i)]; thinned {
			continue
		}
		if s.expiredIndex(tenant, telemetryBatchKey{host: batch.HostID, class: batch.Class, seq: batch.Sequence}, i) {
			continue
		}
		s.rows[tenant] = append(s.rows[tenant], telemetryRow{
			host: batch.HostID, asset: batch.AssetID, agent: batch.AgentID, class: batch.Class,
			seq: batch.Sequence, idx: i, sampleRate: batch.SampleRate, event: ev,
		})
	}
	return nil
}

// LastSequence returns the highest sequence stored for a (host, class) in the ctx tenant.
func (s *TelemetryStore) LastSequence(ctx context.Context, hostID shared.ID, class detection.Class) (uint64, error) {
	tenant, err := requireTelemetryTenant(ctx)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var last uint64
	for _, r := range s.rows[tenant] {
		if r.host == hostID && r.class == class && r.seq > last {
			last = r.seq
		}
	}
	return last, nil
}

// Query runs a retro-hunt over the window and reports completeness honestly.
func (s *TelemetryStore) Query(ctx context.Context, q ports.HuntQuery) (ports.HuntResult, error) {
	tenant, err := requireTelemetryTenant(ctx)
	if err != nil {
		return ports.HuntResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var res ports.HuntResult
	res.MaxSampleRate = 1
	seqsByHostClass := map[string]map[uint64]struct{}{}
	for _, r := range s.rows[tenant] {
		if !matchesQuery(r, q) {
			continue
		}
		res.Events = append(res.Events, r.event)
		if r.sampleRate > 1 {
			res.Sampled = true
			if r.sampleRate > res.MaxSampleRate {
				res.MaxSampleRate = r.sampleRate
			}
		}
		k := r.host.String() + "\x00" + string(r.class)
		if seqsByHostClass[k] == nil {
			seqsByHostClass[k] = map[uint64]struct{}{}
		}
		seqsByHostClass[k][r.seq] = struct{}{}
	}
	res.SequenceGaps = detectSeqGaps(seqsByHostClass)
	// First-class losses intersecting the window (by host/asset/class/time, like the events). Any loss
	// makes the window incomplete — including on an asset pivot, since losses carry an AssetID.
	for _, l := range s.losses[tenant] {
		if matchesLossQuery(l, q) {
			res.Losses = append(res.Losses, l)
		}
	}
	sort.Slice(res.Losses, func(i, j int) bool { return res.Losses[i].FromAt.Before(res.Losses[j].FromAt) })
	markThinnedWindowSampled(&res)
	res.Complete = !res.Sampled && len(res.SequenceGaps) == 0 && len(res.Losses) == 0
	res.RowsScanned = len(res.Events) // rows matched/returned, consistent with the Postgres twin
	sort.Slice(res.Events, func(i, j int) bool { return res.Events[i].At.Before(res.Events[j].At) })
	if q.Limit > 0 && len(res.Events) > q.Limit {
		res.Events = res.Events[:q.Limit]
	}
	return res, nil
}

// RetentionSweep down-samples the warm window (reduced resolution) and expires past-warm rows for the
// ctx tenant (tenant-scoped, matching the RLS-scoped Postgres tier).
func (s *TelemetryStore) RetentionSweep(ctx context.Context, now time.Time) (ports.SweepReport, error) {
	tenant, err := requireTelemetryTenant(ctx)
	if err != nil {
		return ports.SweepReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	hotCut := now.Add(-s.hot)
	warmCut := now.Add(-s.warm)
	rep := ports.SweepReport{At: now}
	thinned := map[telemetryBatchKey]*ports.TelemetryLoss{}
	keptInWindow := map[telemetryBatchKey]int{}
	alreadyWarm := map[telemetryBatchKey]int{}
	expiringKept := map[telemetryBatchKey]int{}
	expiringIdx := map[telemetryBatchKey][]int{}
	{
		rows := s.rows[tenant]
		kept := rows[:0]
		for _, r := range rows {
			key := telemetryBatchKey{host: r.host, class: r.class, seq: r.seq}
			// Survivors carried by any row of the batch, the rows dropped or expired below included, count
			// toward the batch's first loss.
			alreadyWarm[key] += r.carried
			switch {
			case !r.event.At.After(warmCut):
				// Past the warm window -> expired. A survivor that turned warm in an earlier sweep is still
				// counted for its batch first: the batch's first loss may be recorded in this very sweep, and
				// without it the totals would depend on whether a sweep ran between promotion and expiry.
				if r.warm {
					alreadyWarm[key]++
					expiringKept[key]++
				}
				expiringKept[key] += r.carried
				expiringIdx[key] = append(expiringIdx[key], r.idx)
				rep.Expired++
				continue
			case !r.event.At.After(hotCut):
				// Entered the warm window: reduce resolution by dropping every other event (deterministic
				// by index), and mark the survivors warm.
				// Classes telemetry.MustNotShed protects are never dropped and keep their rate.
				if r.warm {
					alreadyWarm[key]++
				}
				protected := telemetry.MustNotShed(r.class)
				if !r.warm && !protected && r.idx%2 == 1 {
					rep.WarmDownsampled++
					recordThinnedEvent(thinned, key, r)
					s.markThinned(tenant, r)
					continue
				}
				if !r.warm {
					keptInWindow[key]++
					// A warm row stands for itself and the dropped row next to it: record the reduced
					// resolution WITH the data so a hunt reports the window as sampled. Only the hot->warm
					// transition doubles it, so a rerun never compounds the factor.
					if !protected {
						r.sampleRate = warmSampleRate(r.sampleRate)
					}
					r.warm = true
				}
			}
			kept = append(kept, r)
		}
		s.rows[tenant] = kept
	}
	// Each thinned batch gets a Sampled loss spanning its dropped events, so a hunt over that span is
	// reported sampled even when no survivor falls inside the hunt window. A batch thinned again by a
	// later sweep extends its one record. The counts follow each event once, as the Postgres twin's do: a
	// batch that straddles hotCut can turn a survivor warm in a sweep that drops nothing from it. The first
	// loss of a batch also counts the survivors that turned warm before it, including those that expire in
	// this sweep and those that expired in an earlier sweep (carried by a remaining row or by the batch's
	// expiredBatch record), and a batch that already has a loss adds survivors that turn warm in a sweep
	// without drops.
	for key, loss := range thinned {
		loss.KeptCount = keptInWindow[key]
		if !s.hasSampledLoss(tenant, key) {
			loss.KeptCount += alreadyWarm[key] + s.takeExpiredCarry(tenant, key)
		}
		loss.ObservedCount = loss.KeptCount + loss.DroppedCount
		s.mergeThinnedLoss(tenant, *loss)
	}
	for key, kept := range keptInWindow {
		if _, ok := thinned[key]; ok || !s.hasSampledLoss(tenant, key) {
			continue
		}
		s.extendSampledLoss(tenant, key, kept)
	}
	s.carryExpiredSurvivors(tenant, expiringKept, expiringIdx, now)
	s.pruneExpiredBatches(tenant, warmCut)
	return rep, nil
}

// carryExpiredSurvivors keeps the count of warm survivors that expired before their batch had a Sampled
// loss. A batch's events can sit on both sides of the warm window: one survivor can expire before the
// sweep that drops its neighbour records the batch's first loss. The count moves to the batch's oldest
// remaining row, which passes it on again if it expires first, so the first loss counts every survivor
// whatever the sweep schedule. A batch with no remaining row keeps the count in an expiredBatch: a later
// delivery can extend the accepted prefix, and the sweep that drops one of the new events then records the
// batch's first loss. Either way the expiredBatch lists the indexes that expired, so neither a longer
// prefix nor a replay of the whole batch stores an expired event again. Classes telemetry.MustNotShed
// protects never record a Sampled loss, so they are not carried. One pass over the tenant's rows: O(rows).
func (s *TelemetryStore) carryExpiredSurvivors(tenant shared.ID, expiringKept map[telemetryBatchKey]int, expiringIdx map[telemetryBatchKey][]int, now time.Time) {
	pending := map[telemetryBatchKey]int{}
	for key, n := range expiringKept {
		if n > 0 && !telemetry.MustNotShed(key.class) && !s.hasSampledLoss(tenant, key) {
			pending[key] = n
		}
	}
	if len(pending) == 0 {
		return
	}
	rows := s.rows[tenant]
	heir := map[telemetryBatchKey]int{}
	for i, r := range rows {
		key := telemetryBatchKey{host: r.host, class: r.class, seq: r.seq}
		if _, ok := pending[key]; !ok {
			continue
		}
		j, ok := heir[key]
		if !ok || r.event.At.Before(rows[j].event.At) || (r.event.At.Equal(rows[j].event.At) && r.idx < rows[j].idx) {
			heir[key] = i
		}
	}
	for key, n := range pending {
		if i, ok := heir[key]; ok {
			// The remaining row holds the count; the record still lists the indexes that expired, so a
			// replay of the whole batch cannot store them again.
			rows[i].carried += n
			s.recordExpiredBatch(tenant, key, 0, expiringIdx[key], now)
			continue
		}
		s.recordExpiredBatch(tenant, key, n, expiringIdx[key], now)
	}
}

// recordExpiredBatch adds a batch's expired survivors and indexes to its expiredBatch record.
func (s *TelemetryStore) recordExpiredBatch(tenant shared.ID, key telemetryBatchKey, carried int, idx []int, now time.Time) {
	if s.expired[tenant] == nil {
		s.expired[tenant] = map[telemetryBatchKey]*expiredBatch{}
	}
	e := s.expired[tenant][key]
	if e == nil {
		e = &expiredBatch{idx: map[int]struct{}{}}
		s.expired[tenant][key] = e
	}
	e.carried += carried
	for _, i := range idx {
		e.idx[i] = struct{}{}
	}
	e.at = now
}

// takeExpiredCarry returns the survivors a batch's expiredBatch still owes its first loss, and clears
// them. The expired indexes stay, so a redelivery cannot bring an expired event back.
func (s *TelemetryStore) takeExpiredCarry(tenant shared.ID, key telemetryBatchKey) int {
	e := s.expired[tenant][key]
	if e == nil {
		return 0
	}
	n := e.carried
	e.carried = 0
	return n
}

// expiredIndex reports whether idx of the batch is listed as expired in the batch's expiredBatch.
func (s *TelemetryStore) expiredIndex(tenant shared.ID, key telemetryBatchKey, idx int) bool {
	e := s.expired[tenant][key]
	if e == nil {
		return false
	}
	_, ok := e.idx[idx]
	return ok
}

// pruneExpiredBatches drops the expiredBatch records last written at or before warmCut. A record lives
// one warm period after the sweep that wrote it, so a batch whose events span less than the warm window
// still has it when a later delivery's events are thinned. The bound keeps the records from growing with
// every batch that ever expired: there is at most one per batch expired within the last warm period.
func (s *TelemetryStore) pruneExpiredBatches(tenant shared.ID, warmCut time.Time) {
	for key, e := range s.expired[tenant] {
		if !e.at.After(warmCut) {
			delete(s.expired[tenant], key)
		}
	}
}

// hasSampledLoss reports whether the batch already has a Sampled loss in tenant.
func (s *TelemetryStore) hasSampledLoss(tenant shared.ID, key telemetryBatchKey) bool {
	for _, l := range s.losses[tenant] {
		if l.HostID == key.host && l.Class == key.class && l.Sequence == key.seq && l.Disposition == telemetry.Sampled {
			return true
		}
	}
	return false
}

// extendSampledLoss adds survivors that turned warm in a sweep that dropped nothing from their batch.
func (s *TelemetryStore) extendSampledLoss(tenant shared.ID, key telemetryBatchKey, kept int) {
	for i, l := range s.losses[tenant] {
		if l.HostID == key.host && l.Class == key.class && l.Sequence == key.seq && l.Disposition == telemetry.Sampled {
			s.losses[tenant][i].KeptCount += kept
			s.losses[tenant][i].ObservedCount += kept
			return
		}
	}
}

// markThinned remembers that the sweep deleted r, so Ingest refuses a redelivered copy of that event and
// the next sweep cannot drop and count it again. Only deleted indexes are remembered: the service can admit
// a prefix of a batch and a later delivery a longer one, and an index the store never held is stored and
// thinned normally. The Postgres twin keeps the same indexes in the Sampled loss's dropped_idx column.
func (s *TelemetryStore) markThinned(tenant shared.ID, r telemetryRow) {
	if s.thinned[tenant] == nil {
		s.thinned[tenant] = map[string]struct{}{}
	}
	s.thinned[tenant][rowKey(r.host, r.class, r.seq, r.idx)] = struct{}{}
}

type telemetryBatchKey struct {
	host  shared.ID
	class detection.Class
	seq   uint64
}

// recordThinnedEvent widens the batch's sampled loss to cover one dropped event. The span keeps the
// event's own precision: this store keeps event times and hunt boundaries at full nanosecond precision,
// so a span cut to microseconds could end before a boundary that still admits the dropped event, and a
// hunt over that window would read as complete. The Postgres twin stores events, boundaries and the
// span at the same microsecond precision, so both twins compare like with like.
func recordThinnedEvent(thinned map[telemetryBatchKey]*ports.TelemetryLoss, key telemetryBatchKey, r telemetryRow) {
	at := r.event.At.UTC()
	loss, ok := thinned[key]
	if !ok {
		thinned[key] = &ports.TelemetryLoss{
			HostID: r.host, AssetID: r.asset, Class: r.class, Sequence: r.seq, Disposition: telemetry.Sampled,
			DroppedCount: 1, Reason: telemetry.WarmDownsampleReason, FromAt: at, ToAt: at,
		}
		return
	}
	loss.DroppedCount++
	if at.Before(loss.FromAt) {
		loss.FromAt = at
	}
	if at.After(loss.ToAt) {
		loss.ToAt = at
	}
	if r.asset < loss.AssetID {
		loss.AssetID = r.asset // min(asset_id), as the Postgres twin records it
	}
}

// mergeThinnedLoss adds one sweep's thinning of a batch to the batch's Sampled loss, the way the Postgres
// twin's ON CONFLICT clause does: counts add up and the span widens.
func (s *TelemetryStore) mergeThinnedLoss(tenant shared.ID, loss ports.TelemetryLoss) {
	for i, existing := range s.losses[tenant] {
		if existing.HostID != loss.HostID || existing.Class != loss.Class || existing.Sequence != loss.Sequence || existing.Disposition != telemetry.Sampled {
			continue
		}
		existing.ObservedCount += loss.ObservedCount
		existing.KeptCount += loss.KeptCount
		existing.DroppedCount += loss.DroppedCount
		if loss.FromAt.Before(existing.FromAt) {
			existing.FromAt = loss.FromAt
		}
		if loss.ToAt.After(existing.ToAt) {
			existing.ToAt = loss.ToAt
		}
		s.losses[tenant][i] = existing
		return
	}
	s.losses[tenant] = append(s.losses[tenant], loss)
}

// markThinnedWindowSampled reports a window that overlaps a retention-thinned span as sampled at no less
// than the warm 1-in-2 rate, even when no surviving row inside the window carries the doubled rate.
func markThinnedWindowSampled(res *ports.HuntResult) {
	for _, l := range res.Losses {
		if l.Disposition != telemetry.Sampled {
			continue
		}
		res.Sampled = true
		if res.MaxSampleRate < 2 {
			res.MaxSampleRate = 2
		}
		return
	}
}

// warmSampleRate doubles a row's sample rate for the 1-in-2 warm down-sample, capped at the Postgres INT
// range. It computes exactly what the Postgres twin's LEAST(GREATEST(rate, 1)::bigint * 2, 2147483647)
// does, so both twins agree on every agent-reported rate, including the boundary 1073741823 -> 2147483646.
func warmSampleRate(rate int) int {
	const maxRate = 2147483647
	if rate < 1 {
		rate = 1
	}
	if rate > maxRate/2 {
		return maxRate
	}
	return rate * 2
}

// Footprint reports the GLOBAL store size (all tenants) — an operator spend metric, not a per-tenant
// figure — with an approximate byte estimate (the Postgres tier reports real on-disk bytes). It carries
// only counts/bytes, never tenant data, so a global scope leaks nothing.
func (s *TelemetryStore) Footprint(_ context.Context) (ports.TelemetryFootprint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var rows int64
	for _, rs := range s.rows {
		rows += int64(len(rs))
	}
	return ports.TelemetryFootprint{Rows: rows, Bytes: rows * 256}, nil
}

func matchesQuery(r telemetryRow, q ports.HuntQuery) bool {
	if q.HostID != "" && r.host != q.HostID {
		return false
	}
	if q.AssetID != "" && r.asset != q.AssetID {
		return false
	}
	if q.Class != "" && r.class != q.Class {
		return false
	}
	if !q.Since.IsZero() && r.event.At.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && r.event.At.After(q.Until) {
		return false
	}
	return true
}

// matchesLossQuery windows a loss record by the hunt's host/asset/class/time — the SAME dimensions the
// events matcher uses, so an asset-pivot hunt surfaces losses (a truncated/dropped window is never
// presented as complete on an asset pivot). Losses carry an AssetID for exactly this reason.
func matchesLossQuery(l ports.TelemetryLoss, q ports.HuntQuery) bool {
	if q.HostID != "" && l.HostID != q.HostID {
		return false
	}
	if q.AssetID != "" && l.AssetID != q.AssetID {
		return false
	}
	if q.Class != "" && l.Class != q.Class {
		return false
	}
	// Overlap, not point containment: the loss surfaces if its dropped-event span [FromAt, ToAt] intersects
	// the hunt window — so a window starting INSIDE the span still sees the loss.
	if !q.Since.IsZero() && l.ToAt.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && l.FromAt.After(q.Until) {
		return false
	}
	return true
}

func detectSeqGaps(seqsByHostClass map[string]map[uint64]struct{}) []ports.TelemetrySequenceGap {
	var gaps []ports.TelemetrySequenceGap
	for k, set := range seqsByHostClass {
		var seqs []uint64
		for s := range set {
			seqs = append(seqs, s)
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		host, class := splitHostClass(k)
		for i := 1; i < len(seqs); i++ {
			if seqs[i] > seqs[i-1]+1 {
				gaps = append(gaps, ports.TelemetrySequenceGap{
					HostID: host, Class: class, Missing: seqs[i] - seqs[i-1] - 1, LastSeen: seqs[i-1], Incoming: seqs[i],
				})
			}
		}
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i].LastSeen < gaps[j].LastSeen })
	return gaps
}

func rowKey(host shared.ID, class detection.Class, seq uint64, idx int) string {
	return host.String() + "\x00" + string(class) + "\x00" + fmtUint(seq) + "\x00" + fmtInt(idx)
}

func splitHostClass(k string) (shared.ID, detection.Class) {
	for i := 0; i < len(k); i++ {
		if k[i] == 0 {
			return shared.ID(k[:i]), detection.Class(k[i+1:])
		}
	}
	return shared.ID(k), ""
}

// requireTelemetryTenant binds the tenant from the authenticated context and fails closed if absent —
// matching the Postgres twin's WithContextTenant, so neither backend silently serves the default bucket.
func requireTelemetryTenant(ctx context.Context) (shared.ID, error) {
	if t, ok := shared.TenantFrom(ctx); ok && t != "" {
		return t, nil
	}
	return "", fmt.Errorf("%w: telemetry operation requires a tenant in context", shared.ErrValidation)
}

func fmtUint(u uint64) string { return fmtInt(int(u)) }
func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
