package advisory

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// DocumentRecord is a record that a document contributes to. Released is when the newest revision that contributed was
// released, zero if unknown. Verified tells that the signature of that revision was verified.
type DocumentRecord struct {
	ID       string
	Released time.Time
	Verified bool
	// SignedBefore retains the latest verified release when an unsigned or undated revision supplies the content.
	SignedBefore time.Time
	Retracted    bool // A signed empty revision blocks stale listings without contributing packages.
}

// DocumentRecords collects current contributions from one source.
type DocumentRecords map[string][]DocumentRecord

// Add uses only persisted document identities. A withheld decision remains
// actionable until it is cleared, even if the advisory itself is empty.
func (records DocumentRecords) Add(recordID string, a Advisory, withheld bool) {
	for _, part := range a.Documents {
		if part.Document == "" {
			continue
		}
		contribution := part.Advisory
		if contribution == nil && len(a.Documents) == 1 {
			contribution = &a
		}
		// Only listings carry an earlier verified date. An otherwise empty
		// listing with that evidence is not an omission.
		retracted := !withheld && (contribution == nil || part.SignedBefore.IsZero() && !contribution.hasDocumentContent())
		if !retracted || (contribution != nil && part.SignatureVerified && !part.Released.IsZero()) {
			records[part.Document] = append(records[part.Document], DocumentRecord{ID: recordID, Released: part.Released, Verified: part.SignatureVerified, SignedBefore: part.SignedBefore, Retracted: retracted})
		}
	}
}

// An accepted retraction retains its ID, document and signature evidence.
func (a *Advisory) hasDocumentContent() bool {
	return len(a.Aliases) > 0 || len(a.Affected) > 0 || len(a.CPEs) > 0 ||
		len(a.CWEs) > 0 || len(a.References) > 0 || a.Summary != "" || a.Severity != "" ||
		a.CVSSVector != "" || a.CVSSScore != 0 || a.Withdrawn || a.KEV ||
		a.EPSS != 0 || a.EPSSPercentile != 0 || a.PublicExploit
}

// Outdates reports whether a signed revision that contributed is newer than released, so a signed revision of that date
// must not replace it.
func (r DocumentRecord) Outdates(released time.Time) bool { return r.SignedRelease().After(released) }

// AllowsOmission requires a known contribution date and an omission newer
// than both that contribution and any verified date it carries.
func (r DocumentRecord) AllowsOmission(released time.Time) bool {
	return !r.Released.IsZero() && released.After(latest(r.Released, r.SignedBefore))
}

// SignedRelease returns the latest verified date, independently of unsigned revisions.
func (r DocumentRecord) SignedRelease() time.Time {
	if r.Verified {
		return latest(r.Released, r.SignedBefore)
	}
	return r.SignedBefore
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Sorted joins the accepted and the withheld contribution to one record. The later release and its signature count, so
// that only a revision that is newer than both can drop them. The release is unknown if one of the two is.
func (records DocumentRecords) Sorted() DocumentRecords {
	for name, entries := range records {
		slices.SortFunc(entries, func(a, b DocumentRecord) int { return strings.Compare(a.ID, b.ID) })
		joined := entries[:0]
		for _, entry := range entries {
			last := len(joined) - 1
			if last < 0 || joined[last].ID != entry.ID {
				joined = append(joined, entry)
				continue
			}
			stored := &joined[last]
			retracted := stored.Retracted && entry.Retracted
			signed := latest(stored.SignedRelease(), entry.SignedRelease())
			switch {
			case stored.Released.Equal(entry.Released):
				stored.Verified = stored.Verified && entry.Verified
			case entry.Released.IsZero() || !stored.Released.IsZero() && entry.Released.After(stored.Released):
				*stored = entry
			}
			stored.Retracted = retracted
			if stored.SignedBefore = (time.Time{}); signed.After(stored.SignedRelease()) {
				stored.SignedBefore = signed
			}
		}
		records[name] = joined
	}
	return records
}

// IncompleteDocument shares a refusal with the streaming reader, because
// skipping a damaged record does not return an error to the provider.
type IncompleteDocument struct{ refused atomic.Bool }

func (d *IncompleteDocument) Refused() bool { return d.refused.Load() }

// CheckReplacement runs under the accepted and withheld record locks.
// An incomplete revision may add a new listing but cannot empty or replace
// a prior one. Legacy contributions have no document key to distinguish them.
func (a Advisory) CheckReplacement(incoming Advisory) error {
	if incoming.DocumentIncomplete == nil {
		return nil
	}
	if len(incoming.Affected) == 0 || a.ID != "" && len(a.Documents) == 0 || slices.ContainsFunc(a.Documents, func(part DocumentAdvisory) bool { return part.Document == incoming.Document }) {
		incoming.DocumentIncomplete.refused.Store(true)
		return fmt.Errorf("%w: incomplete advisory replacement: %w", shared.ErrValidation, ErrUnstorableText)
	}
	return nil
}

// ErrStaleDocument means a concurrent revision has made an omission obsolete.
var ErrStaleDocument = errors.New("advisory document has a newer or undated contribution")

// BlocksOmission checks the stored contribution again at write time. A
// concurrent revision may have changed it since the source was read.
func (a Advisory) BlocksOmission(incoming Advisory, withheld bool) bool {
	if !incoming.DocumentOmission || incoming.Document == "" {
		return false
	}
	for _, part := range a.Documents {
		if part.Document != incoming.Document {
			continue
		}
		contribution := part.Advisory
		if contribution == nil && len(a.Documents) == 1 {
			contribution = &a
		}
		if withheld || (contribution != nil && (contribution.hasDocumentContent() || !part.SignedBefore.IsZero() || part.SignatureVerified && !part.Released.IsZero())) {
			record := DocumentRecord{Released: part.Released, SignedBefore: part.SignedBefore}
			return !record.AllowsOmission(incoming.DocumentReleased)
		}
	}
	return false
}
