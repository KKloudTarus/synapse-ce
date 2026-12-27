package advisory

import "slices"

// DocumentRecords collects current contributions from one source.
type DocumentRecords map[string][]string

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
		if withheld || (contribution != nil && contribution.hasDocumentContent()) {
			records[part.Document] = append(records[part.Document], recordID)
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

// Sorted removes duplicate memberships shared by accepted and withheld records.
func (records DocumentRecords) Sorted() map[string][]string {
	for name, ids := range records {
		slices.Sort(ids)
		records[name] = slices.Compact(ids)
	}
	return records
}
