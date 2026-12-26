package reachproof

import (
	"context"
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// GoRecorder gives the Go call graph the findings that it can answer. The scan passes it the findings of every
// ecosystem, and a symbol of another language is never in the graph.
type GoRecorder struct {
	inner *Coordinator
}

var _ ports.ReachabilityRecorder = (*GoRecorder)(nil)

// NewGoRecorder wraps the coordinator of the Go call graph.
func NewGoRecorder(c *Coordinator) (*GoRecorder, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: the go recorder is missing its coordinator", shared.ErrValidation)
	}
	return &GoRecorder{inner: c}, nil
}

// Record withdraws what earlier scans said about the findings of other ecosystems. A finding without a package URL can
// be reached, and gets no negative.
func (r *GoRecorder) Record(ctx context.Context, engagementID shared.ID, targetRef string, subjects []ports.ReachabilitySubject) (int, error) {
	answerable := make([]ports.ReachabilitySubject, 0, len(subjects))
	for _, sub := range subjects {
		purl := strings.ToLower(strings.TrimSpace(sub.PackagePURL))
		if purl != "" && !strings.HasPrefix(purl, "pkg:golang/") || purl == "" && len(sub.Symbols) == 0 {
			continue
		}
		sub.UsedByPackages = sub.UsedByPackages || purl == ""
		answerable = append(answerable, sub)
	}
	return r.inner.RecordAnswerable(ctx, engagementID, targetRef, subjects, answerable, nil)
}
