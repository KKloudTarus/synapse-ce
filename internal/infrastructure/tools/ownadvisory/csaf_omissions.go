package ownadvisory

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// CSAFRevisions tracks one source's streaming imports. Keys in the store are
// case-sensitive, although a CVE has one identity regardless of spelling.
type CSAFRevisions struct {
	records map[string][]string
	partial map[string]map[string][]string
}

// NewCSAFRevisions takes ownership of the source's accepted and withheld
// record IDs by document. Use a fresh tracker for each import.
func NewCSAFRevisions(previous map[string][]string) *CSAFRevisions {
	if previous == nil {
		previous = make(map[string][]string)
	}
	return &CSAFRevisions{records: previous, partial: make(map[string]map[string][]string)}
}

// Prepare returns the listed items at their existing record keys, then the
// keys to retract. Call it after a successful parse and before filtering
// inert items. Only a complete list (including an explicit []) proves absence.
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
	// Reuse the index while receiving partial revisions. Scanning all prior
	// IDs on each fragment would make a long series of fragments quadratic.
	keys := r.partial[document]
	if keys == nil {
		keys = make(map[string][]string)
		for _, stored := range r.records[document] {
			if id, err := normalizedCSAFCVE(stored); err == nil {
				keys[id] = append(keys[id], stored)
			}
		}
		for id, group := range keys {
			slices.Sort(group)
			keys[id] = slices.Compact(group)
		}
	}
	complete := strings.TrimSpace(revision.Document.Tracking.ID) != "" && len(items) == len(revision.Vulnerabilities)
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
			keys[id] = []string{id}
			r.records[document] = append(r.records[document], id)
		}
		// A conflict can quarantine a delivery. Updating every existing key
		// preserves the last accepted contribution in that case.
		for _, key := range keys[id] {
			item.ID = key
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
	if !complete {
		r.partial[document] = keys
		return listed, document, nil
	}
	delete(r.partial, document)
	current := make([]string, 0, len(seen))
	for id, group := range keys {
		if seen[id] {
			current = append(current, group...)
		} else {
			omitted = append(omitted, group...)
		}
	}
	slices.Sort(current)
	r.records[document] = current
	slices.Sort(omitted)
	return listed, document, omitted
}
