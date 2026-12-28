package advisory

import (
	"sort"
	"time"
)

// DocumentAdvisory is what one source document says about an advisory. Advisory is nil when the document is the only
// one of its record, because the record is then the same as the contribution.
type DocumentAdvisory struct {
	Document          string
	Released          time.Time `json:",omitzero"` // of the revision that contributed, zero if unknown
	SignatureVerified bool      `json:",omitempty"`
	SignedBefore      time.Time `json:",omitzero"` // prior signed release for an unsigned or undated contribution
	Advisory          *Advisory `json:",omitempty"`
}

// DocumentConflict keeps the evidence of one withholding decision once,
// shared by the documents still subject to it. Accepted records omit it.
type DocumentConflict struct {
	Documents  []string
	Reason     string
	Identities []string
}

// contributions returns the parts of an advisory by document, each with its advisory. An advisory that was just read
// is its own only part. An advisory of a feed without documents has none.
func (a Advisory) contributions() []DocumentAdvisory {
	documents := a.Documents
	if len(documents) == 0 && a.Document != "" {
		documents = []DocumentAdvisory{{Document: a.Document, Released: a.DocumentReleased}}
	}
	parts := make([]DocumentAdvisory, 0, len(documents))
	for _, part := range documents {
		if part.Advisory == nil {
			whole := a
			whole.Document, whole.DocumentReleased, whole.Documents, whole.WithheldConflicts = "", time.Time{}, nil, nil
			whole.DocumentOmission, whole.DocumentIncomplete = false, nil
			part.Advisory = &whole
		}
		parts = append(parts, part)
	}
	return parts
}

// JoinDocuments returns the record of a source after it has read incoming. A document replaces what it contributed
// before and leaves the contributions of other documents alone, so their order does not matter. If documents bound the
// same package differently, every range counts: a wrong or outdated document must not hide what another one reports. A stored record that
// does not know its documents is replaced, as is every record of a feed without documents.
func JoinDocuments(stored, incoming Advisory) Advisory {
	return joinDocuments(stored, incoming, incoming.contributions())
}

func joinDocuments(stored, incoming Advisory, parts []DocumentAdvisory) Advisory {
	if len(parts) == 0 {
		return incoming
	}
	replaced := make(map[string]int, len(parts))
	for i, part := range parts {
		replaced[part.Document] = i
	}
	for _, part := range stored.contributions() {
		i, found := replaced[part.Document]
		if !found {
			parts = append(parts, part)
			continue
		}
		// Unsigned or undated replacements do not establish a new verified
		// release. Keep the previous date separately from the current one.
		if (!parts[i].SignatureVerified || parts[i].Released.IsZero()) && !incoming.DocumentOmission {
			parts[i].SignedBefore = latest(parts[i].SignedBefore, part.SignedBefore)
			if part.SignatureVerified {
				parts[i].SignedBefore = latest(parts[i].SignedBefore, part.Released)
			}
		}
		if released := parts[i].Released; !released.IsZero() && part.Released.After(released) &&
			(part.SignatureVerified || !parts[i].SignatureVerified && part.Advisory.hasDocumentContent()) {
			// Preserve the later listing for omission checks, but never attach an
			// unsigned date to a verified revision.
			parts[i].Released = part.Released
		}
	}
	out := combineDocuments(incoming.ID, parts)
	out.Document = incoming.Document
	return out
}

// JoinObservation returns the observation of a source after it has read incoming, see JoinDocuments. The result counts
// as verified only if the signature of every document in it was.
func JoinObservation(stored, incoming Observation) Observation {
	verified := incoming.SignatureVerified
	// The unsigned omission date guards this write only. Retaining it on
	// the empty record would date a later reimport of an older listing.
	if incoming.Advisory.DocumentOmission && !verified {
		incoming.Advisory.DocumentReleased = time.Time{}
	}
	parts := incoming.Advisory.contributions()
	for i := range parts {
		if parts[i].Document == incoming.Advisory.Document {
			parts[i].SignatureVerified = verified
		}
	}
	incoming.Advisory = joinDocuments(stored.Advisory, incoming.Advisory, parts)
	for _, part := range incoming.Advisory.Documents {
		incoming.SignatureVerified = incoming.SignatureVerified && part.SignatureVerified
	}
	return incoming
}

// JoinAll joins what different documents say about one advisory. It needs at least one.
func JoinAll(advisories []Advisory) Advisory {
	parts := make([]DocumentAdvisory, 0, len(advisories))
	for _, current := range advisories {
		parts = append(parts, current.contributions()...)
	}
	if len(parts) == 0 {
		return advisories[0]
	}
	return combineDocuments(advisories[0].ID, parts)
}

// WithoutDocument returns the advisory without the contribution of one document. It reports false when nothing is left.
func (a Advisory) WithoutDocument(document string) (Advisory, bool) {
	rest := make([]DocumentAdvisory, 0, len(a.Documents))
	for _, part := range a.contributions() {
		if part.Document != document {
			rest = append(rest, part)
		}
	}
	if len(rest) == 0 {
		return Advisory{}, false
	}
	return combineDocuments(a.ID, rest), true
}

func combineDocuments(id string, parts []DocumentAdvisory) Advisory {
	if len(parts) == 1 {
		out := *parts[0].Advisory
		part := parts[0]
		part.Advisory = nil
		out.Documents = []DocumentAdvisory{part}
		return out
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Document < parts[j].Document })
	observations := make([]Observation, 0, len(parts))
	aliases := []string{}
	for _, part := range parts {
		observations = append(observations, Observation{RecordID: part.Document, Advisory: *part.Advisory, Status: StatusActive})
		aliases = append(aliases, part.Advisory.Aliases...)
	}
	out := Advisory{
		ID:         id,
		Aliases:    uniqueSortedIDs(aliases, normalizeID(id)),
		Summary:    selectSummary(observations),
		Severity:   selectSeverityBand(observations),
		Affected:   mergeAffected(observations),
		CPEs:       mergeCPEs(observations),
		CWEs:       mergeAdvisoryStrings(observations, func(o Observation) []string { return o.Advisory.CWEs }),
		References: mergeAdvisoryStrings(observations, func(o Observation) []string { return o.Advisory.References }),
		Documents:  parts,
	}
	out.CVSSVector, out.CVSSScore = selectCVSS(observations)
	return out
}
