package ports

import (
	"context"
	"sync"
)

// AITriageCitationDiagnostics collects, for offline evaluation only, the evidence identifiers each
// proposer reply contained before the reply parser trimmed, de-duplicated or rejected them. The
// parser's production decision rules are unchanged: a scan never installs a collector, and the
// collector is never read by gate policy. An evaluator installs one in the context to score the
// citations the model actually wrote, including those in a reply the parser rejected.
type AITriageCitationDiagnostics struct {
	mu  sync.Mutex
	raw map[string][]string
}

// NewAITriageCitationDiagnostics returns an empty collector.
func NewAITriageCitationDiagnostics() *AITriageCitationDiagnostics {
	return &AITriageCitationDiagnostics{raw: map[string][]string{}}
}

// Record keeps a copy of the raw citations from the proposer reply for one finding. A nil list is
// stored as empty, so a reply without decodable citations still reads as recorded.
func (d *AITriageCitationDiagnostics) Record(dedupKey string, raw []string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.raw[dedupKey] = append(make([]string, 0, len(raw)), raw...)
}

// Raw returns a copy of the recorded citations for one finding and whether a reply was recorded.
func (d *AITriageCitationDiagnostics) Raw(dedupKey string) ([]string, bool) {
	if d == nil {
		return nil, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	raw, ok := d.raw[dedupKey]
	if !ok {
		return nil, false
	}
	return append(make([]string, 0, len(raw)), raw...), true
}

type aiTriageCitationDiagnosticsKey struct{}

// WithAITriageCitationDiagnostics installs an offline citation collector in ctx.
func WithAITriageCitationDiagnostics(ctx context.Context, d *AITriageCitationDiagnostics) context.Context {
	return context.WithValue(ctx, aiTriageCitationDiagnosticsKey{}, d)
}

// AITriageCitationDiagnosticsFrom returns the collector installed in ctx, or nil.
func AITriageCitationDiagnosticsFrom(ctx context.Context) *AITriageCitationDiagnostics {
	d, _ := ctx.Value(aiTriageCitationDiagnosticsKey{}).(*AITriageCitationDiagnostics)
	return d
}
