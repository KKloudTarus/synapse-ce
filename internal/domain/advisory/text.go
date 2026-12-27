package advisory

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrUnstorableText marks a record with a value that PostgreSQL refuses in an id, a package, a version or another place
// that identifies something: a NUL character, invalid UTF-8, or more than an index can hold. A replacement there would
// name something else.
var ErrUnstorableText = errors.New("advisory has a value with a NUL character, invalid UTF-8 or too many bytes")

// storableText replaces what PostgreSQL refuses in a text that only describes the advisory, so it does not cost the record.
func storableText(text string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(text, "\x00", "\uFFFD"), "\uFFFD")
}

func unstorable(text string) bool { return strings.ContainsRune(text, 0) || !utf8.ValidString(text) }

func storableTexts(texts []string) []string {
	if !slices.ContainsFunc(texts, unstorable) {
		return texts
	}
	out := make([]string, len(texts))
	for i, text := range texts {
		out[i] = storableText(text)
	}
	return out
}

// withStorableTexts returns the advisory with descriptive texts that PostgreSQL stores, also in what each document
// contributed to it. An alias that PostgreSQL refuses is left out: the advisory is still valid without it, and with a
// replaced character it could name another advisory.
func (a Advisory) withStorableTexts() Advisory {
	refused := func(id string) bool { return len(id) > maxIDBytes || unstorable(id) }
	if slices.ContainsFunc(a.Aliases, refused) {
		a.Aliases = slices.DeleteFunc(slices.Clone(a.Aliases), refused)
	}
	a.Summary = storableText(a.Summary)
	a.CVSSVector = storableText(a.CVSSVector)
	a.CWEs = storableTexts(a.CWEs)
	a.References = storableTexts(a.References)
	if len(a.Documents) > 0 {
		a.Documents = slices.Clone(a.Documents)
	}
	for i, part := range a.Documents {
		if part.Advisory != nil {
			described := part.Advisory.withStorableTexts()
			a.Documents[i].Advisory = &described
		}
	}
	return a
}

// encodesNUL reports whether a JSON document has a string with a NUL character. An escaped backslash can stand before the
// same letters, so the number of backslashes decides.
func encodesNUL(document []byte) bool {
	for {
		i := bytes.Index(document, []byte(`\u0000`))
		if i < 0 {
			return false
		}
		before := len(document[:i]) - len(bytes.TrimRight(document[:i], `\`))
		if before%2 == 0 {
			return true
		}
		document = document[i+len(`\u0000`):]
	}
}

// PostgreSQL refuses an index entry of more than about 2,700 bytes. The longest key has a source, a record id, an
// ecosystem and a package. Real values are far shorter.
const (
	maxIDBytes      = 512 // also of an ecosystem
	maxPackageBytes = 1024
	maxCPEBytes     = 2048
)

// hasUnstorableKey reports whether a value of the record that a table column or an index holds is not valid UTF-8 or is
// too long. json.Marshal replaces invalid UTF-8 in the rest.
func (o Observation) hasUnstorableKey() bool {
	refused := func(text string, limit int) bool { return len(text) > limit || !utf8.ValidString(text) }
	return refused(o.SourceID, maxIDBytes) || refused(o.RecordID, maxIDBytes) || refused(o.Advisory.ID, maxIDBytes) ||
		slices.ContainsFunc(o.Advisory.Affected, func(a AffectedPackage) bool {
			return refused(a.Ecosystem, maxIDBytes) || refused(a.Package, maxPackageBytes) || a.hasInvalidVersion()
		}) ||
		slices.ContainsFunc(o.Advisory.CPEs, func(c CPEMatch) bool {
			return refused(c.Criteria, maxCPEBytes) || !validTexts(c.VersionStartIncluding, c.VersionStartExcluding, c.VersionEndIncluding, c.VersionEndExcluding)
		})
}

// hasInvalidVersion reports a version that is not valid UTF-8. Its replacement would be another version.
func (a AffectedPackage) hasInvalidVersion() bool {
	return !validTexts(a.FixedVersion) || !validTexts(a.Versions...) || !validTexts(a.Architectures...) ||
		slices.ContainsFunc(a.Ranges, func(r Range) bool {
			return slices.ContainsFunc(r.Events, func(e Event) bool { return !validTexts(e.Introduced, e.Fixed, e.LastAffected, e.Limit) })
		})
}

func validTexts(texts ...string) bool {
	return !slices.ContainsFunc(texts, func(text string) bool { return !utf8.ValidString(text) })
}
