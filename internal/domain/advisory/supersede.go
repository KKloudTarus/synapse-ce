package advisory

import (
	"errors"
	"fmt"
	"strings"
)

// Subsumes reports whether successor carries existingID as its own id or one of its aliases. A canonical
// that a merge would re-key (a GHSA-only canonical that later gains a CVE through another record) is
// subsumed by the merged canonical: every observation behind it shares an identity with the merge, so the
// merge already holds its ranges. Any other alias owner is a genuine conflict.
func Subsumes(successor Canonical, existingID string) bool {
	existingID = normalizeID(existingID)
	if existingID == "" {
		return false
	}
	if normalizeID(successor.Advisory.ID) == existingID {
		return true
	}
	for _, alias := range successor.Advisory.Aliases {
		if normalizeID(alias) == existingID {
			return true
		}
	}
	return false
}

// Supersede returns the retirement revision for previous once successorID absorbed its identity. The
// retired canonical gives its aliases to the successor and is withdrawn, so a scan-time read skips it. It
// keeps its affected packages: reconciling the retirement walks them and moves each existing occurrence
// under the retired id to withdrawn, while the successor raises the same components under its own id.
//
// Aliases is an empty slice rather than nil so the stored revision carries a JSON array: readers that
// expand the alias list in SQL fail on a JSON null. The content hash is unchanged either way, because
// canonicalJSON normalizes both to an empty array.
func Supersede(previous Canonical, successorID string) Canonical {
	return Canonical{
		Advisory: Advisory{ID: normalizeID(previous.Advisory.ID), Aliases: []string{}, Summary: previous.Advisory.Summary,
			Affected: previous.Advisory.Affected, CPEs: previous.Advisory.CPEs},
		Status:       StatusWithdrawn,
		PublishedAt:  previous.PublishedAt,
		ModifiedAt:   previous.ModifiedAt,
		Sources:      uniqueSorted(previous.Sources),
		SupersededBy: normalizeID(successorID),
	}
}

// LostIDs returns, sorted, the identities a record had and no longer has. Another record that was joined to it only
// through one of them needs a canonical of its own.
func LostIDs(previous, current []string) []string {
	if len(previous) == 0 {
		return nil
	}
	present := make(map[string]bool, len(current))
	for _, id := range current {
		present[id] = true
	}
	var lost []string
	for _, id := range previous {
		if !present[id] {
			lost = append(lost, id)
		}
	}
	return uniqueSorted(lost)
}

// Displace returns the retirement revision for a canonical that lost a shared-alias conflict to a
// stable winner. It has no successor and gives up its aliases and packages, so scans disclose the
// withheld record instead of matching the loser. Its id remains queryable as a withdrawn canonical.
func Displace(previous Canonical) Canonical {
	return Canonical{
		Advisory:    Advisory{ID: normalizeID(previous.Advisory.ID), Aliases: []string{}, Summary: previous.Advisory.Summary},
		Status:      StatusWithdrawn,
		PublishedAt: previous.PublishedAt,
		ModifiedAt:  previous.ModifiedAt,
		Sources:     uniqueSorted(previous.Sources),
	}
}

// ConflictReason classifies why a set of observations cannot be merged into one canonical.
type ConflictReason string

const (
	ConflictMissingID    ConflictReason = "missing_id"
	ConflictDisconnected ConflictReason = "disconnected_identity"
	ConflictMultipleCVEs ConflictReason = "multiple_cve_identities"
	ConflictAliasOwned   ConflictReason = "alias_owned_by_other_canonical"
)

// ConflictError is an ErrAliasConflict that keeps its reason and the identities involved, so an importer
// can report a disposition for the rejected record instead of a bare count.
type ConflictError struct {
	Reason     ConflictReason
	Identities []string
	detail     string
}

// NewConflictError builds a ConflictError with sorted, normalized identities.
func NewConflictError(reason ConflictReason, detail string, identities ...string) *ConflictError {
	return &ConflictError{Reason: reason, Identities: uniqueSortedIDs(identities, ""), detail: detail}
}

func (e *ConflictError) Error() string { return fmt.Sprintf("%v: %s", ErrAliasConflict, e.detail) }

func (e *ConflictError) Unwrap() error { return ErrAliasConflict }

// ConflictReasonOf returns the reason carried by err, or "" when err is not a classified conflict.
func ConflictReasonOf(err error) ConflictReason {
	var conflict *ConflictError
	if errors.As(err, &conflict) {
		return conflict.Reason
	}
	return ""
}

// ConflictIdentities returns the identities carried by err, or nil.
func ConflictIdentities(err error) []string {
	var conflict *ConflictError
	if errors.As(err, &conflict) {
		return append([]string(nil), conflict.Identities...)
	}
	return nil
}

func joinIDs(ids []string) string { return strings.Join(ids, ", ") }
