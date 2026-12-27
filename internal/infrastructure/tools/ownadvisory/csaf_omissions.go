package ownadvisory

import (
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

// Records returns the contributions after the revisions that were read.
func (r *CSAFRevisions) Records() advisory.DocumentRecords {
	for document, keys := range r.partial {
		r.records[document] = flattenRecords(keys, func(string, advisory.DocumentRecord) bool { return true })
	}
	return r.records
}

func flattenRecords(keys map[string][]advisory.DocumentRecord, keep func(id string, record advisory.DocumentRecord) bool) []advisory.DocumentRecord {
	out := make([]advisory.DocumentRecord, 0, len(keys))
	for id, group := range keys {
		for _, record := range group {
			if keep(id, record) {
				out = append(out, record)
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
	var revision struct {
		Document        csafDocument `json:"document"`
		Vulnerabilities []struct {
			CVE string `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(data, &revision) != nil || revision.Vulnerabilities == nil {
		return items, "", nil
	}
	document, err := revision.Document.identity()
	if err != nil {
		return items, "", nil
	}
	released := revision.Document.released(time.Now())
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
	}
	// Without a publisher, another document can have the same tracking ID.
	complete := !released.IsZero() && strings.TrimSpace(revision.Document.Publisher.Namespace) != "" &&
		strings.TrimSpace(revision.Document.Tracking.ID) != "" && len(items) == len(revision.Vulnerabilities)
	outdated := !released.IsZero() && r.complete[document].After(released)
	listed = make([]advisory.Advisory, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		id, err := normalizedCSAFCVE(item.ID)
		if err != nil || item.Document != document {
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
			if superseded || !released.IsZero() && key.Verified && key.Released.After(released) {
				continue
			}
			// The store keeps the later release too, see advisory.JoinDocuments.
			if released.IsZero() || released.After(key.Released) {
				key.Released, key.Verified = released, false
			}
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
	r.records[document] = flattenRecords(keys, func(id string, record advisory.DocumentRecord) bool {
		if seen[id] || record.Released.IsZero() || !released.After(record.Released) {
			return true
		}
		omitted = append(omitted, record.ID)
		return false
	})
	slices.Sort(omitted)
	return listed, document, omitted
}
