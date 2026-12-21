package dastworkflow

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
)

// EvidenceKindStoppedCrawl is the sealed record of a passive phase whose crawl stopped early.
// It carries the stop reason and counts only: no observation content and no claim.
const EvidenceKindStoppedCrawl = "dast_passive_incomplete"

// passiveStopReasons is the closed set of crawl stop reasons a passive record may store. Any other
// value is stored as unrecognized, so no free text from the helper reaches evidence.
// The certificate codes name a connection the client rejected during verification; they are kept
// apart from authentication_failed, which only means a login response missed its success signal.
var passiveStopReasons = map[string]bool{
	"page_or_request_limit":     true,
	"wall_clock":                true,
	"context_cancelled":         true,
	"authentication_failed":     true,
	"login_request_failed":      true,
	"request_not_authorized":    true,
	"request_failed":            true,
	"session_lost":              true,
	"certificate_expired":       true,
	"certificate_not_yet_valid": true,
	"certificate_mismatched":    true,
	"certificate_untrusted":     true,
}

// passiveIncompleteRecord is the sealed content. Incomplete is a pointer on the read side so a
// record that omits it reads as unreadable.
type passiveIncompleteRecord struct {
	Incomplete bool   `json:"incomplete"`
	Reason     string `json:"reason"`
	Requests   int    `json:"requests"`
	Skipped    int    `json:"skipped"`
}

func passiveStopReason(reason string) string {
	switch {
	case reason == "":
		return "unknown"
	case passiveStopReasons[reason]:
		return reason
	default:
		return "unrecognized"
	}
}

// passiveIncompleteSealTimeout bounds the write of a stopped crawl's record. A crawl often stops
// because its request context was cancelled after the partial result already existed. That record
// is written on a context detached from the cancellation, and this bound keeps that write from
// running without a deadline.
const passiveIncompleteSealTimeout = 10 * time.Second

func (s *Service) sealPassiveIncomplete(ctx context.Context, engagementID shared.ID, result dastcrawl.Result, decidedBy string) (shared.ID, error) {
	skipped := 0
	for _, entry := range result.Coverage.Entries {
		if entry.Status != dastsurface.CoverageRequested {
			skipped++
		}
	}
	payload, err := json.Marshal(passiveIncompleteRecord{
		Incomplete: true, Reason: passiveStopReason(result.Reason), Requests: len(result.Surface.Requests), Skipped: skipped,
	})
	if err != nil {
		return "", fmt.Errorf("marshal incomplete DAST passive phase: %w", err)
	}
	// Only this write runs past a cancellation: it persists the result the crawl already returned,
	// keeps the context values that carry the tenant, and stops at passiveIncompleteSealTimeout.
	sealCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), passiveIncompleteSealTimeout)
	defer cancel()
	sealed, err := s.evidence.Seal(sealCtx, engagementID, EvidenceKindStoppedCrawl, payload, decidedBy)
	if err != nil {
		return "", fmt.Errorf("seal incomplete DAST passive phase: %w", err)
	}
	return sealed.ID, nil
}
