package main

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// advisoryDisposition renders the disposition of one bulk record the store refused to merge. It names the
// record, the reason class, the identities involved and every range set the record carried, so a reviewer
// can recover the ranges that did not reach the catalog. The output is one line, deterministic for a given record.
func advisoryDisposition(a advisory.Advisory, cause error) string {
	// Invalid text may include secrets or arbitrarily long fields. Only
	// valid conflicts need the full identity and range report.
	if errors.Is(cause, advisory.ErrUnstorableText) {
		return fmt.Sprintf("unresolved advisory %s: reason=invalid_record", advisory.InvalidRecordLabel(a.ID))
	}
	reason := string(advisory.ConflictReasonOf(cause))
	switch {
	case reason != "":
	case errors.Is(cause, advisory.ErrAliasConflict):
		reason = "alias_conflict"
	case errors.Is(cause, shared.ErrConflict):
		reason = "duplicate_record"
	case errors.Is(cause, shared.ErrValidation):
		reason = "invalid_record"
	default:
		reason = "unclassified"
	}
	identities := advisory.ConflictIdentities(cause)
	if len(identities) == 0 {
		identities = recordIdentities(a)
	}
	return printable(fmt.Sprintf("unresolved advisory %s: reason=%s identities=%s ranges=%s",
		strings.TrimSpace(a.ID), reason, strings.Join(identities, ","), recordRanges(a)))
}

// advisorySyncSummary reports the ingest totals. Any skipped or unresolved record makes the status
// partial, so a run that dropped input never reads as a complete catalog. The same holds for unassociated:
// a CSAF record listed Red Hat packages that did not reach the catalog.
func advisorySyncSummary(ingested, unparseable, unresolved, displaced int, unassociated bool, src string) string {
	status := "complete"
	if unparseable > 0 || unresolved > 0 || displaced > 0 || unassociated {
		status = "partial"
	}
	detail := ""
	if displaced > 0 {
		detail = fmt.Sprintf("; displaced %d previously stored", displaced)
	}
	return fmt.Sprintf("synapse-cli: ingested %d advisories, skipped %d unparseable, %d conflicting%s (from %s); status: %s",
		ingested, unparseable, unresolved, detail, printable(src), status)
}

func recordIdentities(a advisory.Advisory) []string {
	seen := map[string]struct{}{}
	for _, id := range append([]string{a.ID}, a.Aliases...) {
		if id = strings.ToUpper(strings.TrimSpace(id)); id != "" {
			seen[id] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func recordRanges(a advisory.Advisory) string {
	parts := make([]string, 0, len(a.Affected))
	for _, affected := range a.Affected {
		ranges := make([]string, 0, len(affected.Ranges)+1)
		for _, current := range affected.Ranges {
			events := make([]string, 0, len(current.Events))
			for _, event := range current.Events {
				switch {
				case strings.TrimSpace(event.Introduced) != "":
					events = append(events, "introduced="+strings.TrimSpace(event.Introduced))
				case strings.TrimSpace(event.Fixed) != "":
					events = append(events, "fixed="+strings.TrimSpace(event.Fixed))
				case strings.TrimSpace(event.LastAffected) != "":
					events = append(events, "last_affected="+strings.TrimSpace(event.LastAffected))
				}
			}
			ranges = append(ranges, strings.ToUpper(strings.TrimSpace(current.Type))+" "+strings.Join(events, " "))
		}
		if fixed := strings.TrimSpace(affected.FixedVersion); fixed != "" && len(affected.Ranges) == 0 {
			ranges = append(ranges, "fixed="+fixed)
		}
		sort.Strings(ranges)
		parts = append(parts, fmt.Sprintf("%s/%s[%s]", strings.TrimSpace(affected.Ecosystem), strings.TrimSpace(affected.Package), strings.Join(ranges, "; ")))
	}
	if len(parts) == 0 {
		return "none"
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}
