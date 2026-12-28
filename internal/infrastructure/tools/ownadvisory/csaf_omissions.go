package ownadvisory

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// CSAFRevisions tracks one source's streaming imports. Keys in the store are
// case-sensitive, although a CVE has one identity regardless of spelling.
type CSAFRevisions struct {
	records  advisory.DocumentRecords
	pending  map[string]advisory.DocumentRecord // unsigned removals awaiting the current document's writer
	partial  map[string]map[string][]advisory.DocumentRecord
	complete map[string]time.Time    // document -> release of the newest complete revision that was read
	read     map[[2]string]time.Time // document and CVE -> release of the newest revision that was read and lists it
}

// NewCSAFRevisions takes ownership of the source's accepted and withheld
// records by document. Use a fresh tracker for each import.
func NewCSAFRevisions(previous advisory.DocumentRecords) *CSAFRevisions {
	if previous == nil {
		previous = make(advisory.DocumentRecords)
	}
	return &CSAFRevisions{records: previous, partial: make(map[string]map[string][]advisory.DocumentRecord), complete: make(map[string]time.Time), read: make(map[[2]string]time.Time)}
}

// OmissionRelease returns the release of the complete revision that produced
// the omissions returned by Prepare.
func (r *CSAFRevisions) OmissionRelease(document string) time.Time { return r.complete[document] }

// Records returns the contributions after the revisions that were read.
func (r *CSAFRevisions) Records() advisory.DocumentRecords {
	for document, keys := range r.partial {
		r.records[document] = flattenRecords(keys, func(string, *advisory.DocumentRecord) bool { return true })
	}
	return r.records
}

func flattenRecords(keys map[string][]advisory.DocumentRecord, keep func(id string, record *advisory.DocumentRecord) bool) []advisory.DocumentRecord {
	out := make([]advisory.DocumentRecord, 0, len(keys))
	for id, group := range keys {
		for i := range group {
			if keep(id, &group[i]) {
				out = append(out, group[i])
			}
		}
	}
	slices.SortFunc(out, func(a, b advisory.DocumentRecord) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Prepare returns the listed items at their existing record keys, then the
// keys to retract. Call it after a successful parse and before filtering
// inert items. Only a complete list (including an explicit []) proves absence,
// and only in a revision released after the one that contributed. An older
// revision can be read last, for example from an archive or an outdated mirror,
// also with a valid signature. What it lists is left out if a newer one of this
// import lists or omits the CVE, or if the stored contribution is newer and its
// signature was verified. Without a signature, anyone who can add a document
// could date it ahead and keep the next revisions out, so the stored date alone
// does not refuse one.
func (r *CSAFRevisions) Prepare(data []byte, items []advisory.Advisory) (listed []advisory.Advisory, document string, omitted []string) {
	return r.PrepareRevision(data, items, false)
}

// PrepareRevision also retains the release of a verified omission for a
// previously known CVE. A later signed omission advances that date so stale
// listings cannot restore a retracted package after a restart.
func (r *CSAFRevisions) PrepareRevision(data []byte, items []advisory.Advisory, verified bool) (listed []advisory.Advisory, document string, omitted []string) {
	r.pending = nil
	var revision struct {
		Document        csafDocument `json:"document"`
		Vulnerabilities []struct {
			CVE string `json:"cve"`
		} `json:"vulnerabilities"`
	}
	marked, damaged := markInvalidText(data)
	if damaged || bytes.Contains(data, []byte(escapedNUL)) {
		var doc csafDoc
		var err error
		if damaged, err = unmarshalCSAF(data, &doc); err != nil {
			return items, "", nil
		}
	}
	if json.Unmarshal(marked, &revision) != nil || revision.Vulnerabilities == nil {
		return items, "", nil
	}
	document, err := revision.Document.identity()
	if err != nil {
		return items, "", nil
	}
	released := revision.Document.released(time.Now())
	// An empty repeat cannot retract anything else. Avoid rebuilding the
	// complete set of signed retractions for each copy in an archive.
	if len(revision.Vulnerabilities) == 0 && !released.IsZero() && !released.After(r.complete[document]) && r.partial[document] == nil {
		return nil, document, nil
	}
	// Reuse the index while receiving partial revisions. Scanning all prior
	// IDs on each fragment would make a long series of fragments quadratic.
	keys := r.partial[document]
	if keys == nil {
		keys = make(map[string][]advisory.DocumentRecord)
		for _, stored := range r.records[document] {
			if id, err := normalizedCSAFCVE(stored.ID); err == nil {
				keys[id] = append(keys[id], stored)
			}
		}
		// A legacy spelling is a separate storage key, but a signed date
		// applies to every spelling of the same CVE in this document.
		for _, group := range keys {
			if len(group) < 2 {
				continue
			}
			var signed time.Time
			for _, key := range group {
				if at := key.SignedRelease(); at.After(signed) {
					signed = at
				}
			}
			for i := range group {
				if signed.After(group[i].SignedRelease()) {
					group[i].SignedBefore = signed
				}
			}
		}
	}
	// Without a publisher, another document can have the same tracking ID.
	complete := !released.IsZero() && strings.TrimSpace(revision.Document.Publisher.Namespace) != "" &&
		strings.TrimSpace(revision.Document.Tracking.ID) != "" &&
		!damaged // damaged text can hide what a revision lists
	outdated := !released.IsZero() && r.complete[document].After(released)
	listed = make([]advisory.Advisory, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		id, err := normalizedCSAFCVE(item.ID)
		// An invalid entry is delivered for skip accounting, but cannot
		// advance its release date or prove that another CVE was omitted.
		if err != nil || item.Document != document || item.HasUnstorableIdentityOrTitle() || item.HasUnstorablePackage() {
			complete = false
			listed = append(listed, item)
			continue
		}
		seen[id] = true
		if len(keys[id]) == 0 {
			if outdated {
				continue
			}
			keys[id] = []advisory.DocumentRecord{{ID: id}}
		}
		member := [2]string{document, id}
		superseded := !released.IsZero() && r.read[member].After(released)
		if released.After(r.read[member]) {
			r.read[member] = released
		}
		// A conflict can quarantine a delivery. Updating every existing key
		// preserves the last accepted contribution in that case.
		for i := range keys[id] {
			key := &keys[id][i]
			if key.Retracted && (outdated || !released.After(key.Released)) {
				continue
			}
			if superseded || !released.IsZero() && key.Outdates(released) {
				continue
			}
			// The previous signed date may exist only in a withheld row
			// that this listing clears. Keep it even if the new signature
			// verifies but the release date is unknown.
			if !verified || released.IsZero() {
				key.SignedBefore = key.SignedRelease()
				if !key.SignedBefore.IsZero() {
					item.Documents = []advisory.DocumentAdvisory{{Document: document, Released: released, SignatureVerified: verified, SignedBefore: key.SignedBefore}}
				}
			}
			// Match JoinDocuments: a verified listing supersedes a later unsigned date.
			if verified || released.IsZero() || released.After(key.Released) {
				key.Released, key.Verified = released, verified
			}
			key.Retracted = false
			item.ID = key.ID
			listed = append(listed, item)
		}
	}
	for _, member := range revision.Vulnerabilities {
		id, err := normalizedCSAFCVE(member.CVE)
		if err != nil || !seen[id] {
			complete = false
			break
		}
	}
	if !complete || outdated {
		r.partial[document] = keys
		return listed, document, nil
	}
	delete(r.partial, document)
	r.complete[document] = released
	r.records[document] = flattenRecords(keys, func(id string, record *advisory.DocumentRecord) bool {
		if seen[id] || !record.AllowsOmission(released) || (record.Retracted && !verified) {
			return true
		}
		omitted = append(omitted, record.ID)
		if verified {
			record.Released, record.Verified, record.Retracted = released, true, true
		} else {
			if r.pending == nil {
				r.pending = make(map[string]advisory.DocumentRecord)
			}
			r.pending[record.ID] = *record
		}
		return verified
	})
	slices.Sort(omitted)
	return listed, document, omitted
}

// A concurrent listing can make a removal stale. Keep the exact record key
// eligible for a later revision in this walk. The writer rechecks its date.
func (r *CSAFRevisions) restoreOmission(document, id string) {
	if record, ok := r.pending[id]; ok {
		r.records[document] = append(r.records[document], record)
		delete(r.pending, id)
	}
}
