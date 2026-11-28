// Package aftercommit lets code that runs inside a database transaction defer side effects that must not
// run inside it: network calls, and best-effort writes whose failure would abort the transaction. The
// caller that owns the transaction collects them and runs them after commit (#1559 section 2).
package aftercommit

import (
	"context"
	"sync"
)

type collectorKey struct{}

// Collector holds deferred side effects in registration order, and compensations to run if the
// transaction rolls back.
type Collector struct {
	mu        sync.Mutex
	fns       []func(context.Context)
	rollbacks []func(context.Context)
}

// WithCollector returns a context whose Defer calls are collected instead of run.
func WithCollector(ctx context.Context) (context.Context, *Collector) {
	c := &Collector{}
	return context.WithValue(ctx, collectorKey{}, c), c
}

// Run executes the collected side effects in order and drops the compensations. Call it only after the
// transaction committed.
func (c *Collector) Run(ctx context.Context) {
	c.mu.Lock()
	fns := c.fns
	c.fns, c.rollbacks = nil, nil
	c.mu.Unlock()
	for _, fn := range fns {
		fn(ctx)
	}
}

// Rollback drops the side effects and runs the compensations in reverse order. Call it when the
// transaction rolled back or its outcome is unknown; a compensation must check what is durable before it
// undoes anything. ctx must not carry the rolled-back transaction.
func (c *Collector) Rollback(ctx context.Context) {
	c.mu.Lock()
	rollbacks := c.rollbacks
	c.fns, c.rollbacks = nil, nil
	c.mu.Unlock()
	for i := len(rollbacks) - 1; i >= 0; i-- {
		rollbacks[i](ctx)
	}
}

// OnRollback registers a compensation with the collector on ctx. It reports false when ctx has no
// collector, so the caller compensates on its own error path as before.
func OnRollback(ctx context.Context, fn func(context.Context)) bool {
	c, ok := ctx.Value(collectorKey{}).(*Collector)
	if !ok {
		return false
	}
	c.mu.Lock()
	c.rollbacks = append(c.rollbacks, fn)
	c.mu.Unlock()
	return true
}

// Do runs fn now, or defers it when ctx carries a collector.
func Do(ctx context.Context, fn func(context.Context)) {
	if c, ok := ctx.Value(collectorKey{}).(*Collector); ok {
		c.mu.Lock()
		c.fns = append(c.fns, fn)
		c.mu.Unlock()
		return
	}
	fn(ctx)
}
