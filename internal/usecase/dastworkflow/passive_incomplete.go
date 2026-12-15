package dastworkflow

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
)

// EvidenceKindStoppedCrawl is the sealed record of a passive phase whose crawl stopped early.
// It carries the stop reason and counts only: no observation content and no claim.
const EvidenceKindStoppedCrawl = "dast_passive_incomplete"

// passiveStopReasons is the closed set of crawl stop reasons a passive record may store. Any other
// value is stored as unrecognized, so no free text from the helper reaches evidence.
var passiveStopReasons = map[string]bool{
	"page_or_request_limit":  true,
	"wall_clock":             true,
	"context_cancelled":      true,
	"authentication_failed":  true,
	"request_not_authorized": true,
	"request_failed":         true,
	"session_lost":           true,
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

func (s *Service) sealPassiveIncomplete(ctx context.Context, engagementID shared.ID, result dastcrawl.Result, decidedBy string) error {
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
		return fmt.Errorf("marshal incomplete DAST passive phase: %w", err)
	}
	if _, err := s.evidence.Seal(ctx, engagementID, EvidenceKindStoppedCrawl, payload, decidedBy); err != nil {
		return fmt.Errorf("seal incomplete DAST passive phase: %w", err)
	}
	return nil
}
