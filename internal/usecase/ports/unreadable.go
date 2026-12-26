package ports

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
)

// MaxUnreadablePaths bounds how many unreadable paths one engine report names. Total still counts every one.
const MaxUnreadablePaths = 20

// maxUnreadablePathBytes bounds one named path, so a deeply nested or hostile tree cannot turn one warning
// line into kilobytes.
const maxUnreadablePathBytes = 256

// UnreadablePaths records what a source walk would have read below the scan root and could not: a directory
// it could not list, or a file it could not open. The engine still reports what it did read, and a non-zero
// Total makes its coverage partial. The scan root itself is never recorded here: an unreadable root fails the
// engine. Paths holds the first MaxUnreadablePaths in walk order, relative to the scan root, slash-separated
// and display-safe (see DisplayPath), so the absolute workspace path of a server scan never leaves it.
type UnreadablePaths struct {
	Paths []string `json:"paths,omitempty"`
	Total int      `json:"total,omitempty"`
}

// Add records one unreadable entry; rel is its path relative to the scan root.
func (u *UnreadablePaths) Add(rel string) {
	u.Total++
	if len(u.Paths) < MaxUnreadablePaths {
		u.Paths = append(u.Paths, DisplayPath(rel))
	}
}

// OversizedWarning names the source files over the size limit and says what the reader can do, because no
// setting raises that limit.
func (r SASTSourceReport) OversizedWarning() string {
	names := strings.Join(r.OversizedFiles.Paths, ", ")
	if more := r.OversizedFiles.Total - len(r.OversizedFiles.Paths); more > 0 {
		names += fmt.Sprintf(", and %d more", more)
	}
	return fmt.Sprintf("static analysis did not scan %d file(s) over its size limit (1 MiB of source, 16 MiB for a notebook), so no rule ran over them: %s. "+
		"No setting raises this limit. Split the file, or, if a tool generates it, let the first lines say \"Code generated ... DO NOT EDIT\"", r.OversizedFiles.Total, names)
}

// SkippedWarning reports how many vendored, minified or generated files static analysis skipped,
// or "" when none were skipped.
func (r SASTSourceReport) SkippedWarning() string {
	if r.SkippedFiles <= 0 {
		return ""
	}
	return fmt.Sprintf("static analysis skipped %d vendored, minified or generated file(s)", r.SkippedFiles)
}

// DisplayPath makes a path from the scanned tree safe to print in a report, a warning or a log line. A name
// holding a control character, a format character such as a bidi override, or invalid UTF-8 is quoted with
// Go escapes, so a directory name cannot forge a line or reorder the text around it. A name holding a comma
// is quoted too, so it cannot pose as two entries of a comma-separated list. The result is at most
// maxUnreadablePathBytes plus the truncation marker. Absolute or escaping paths are withheld and
// recognized credentials in a filename are redacted before the result is stored or displayed.
func DisplayPath(rel string) string {
	return formatDisplayPath(filepath.ToSlash(rel))
}

func formatDisplayPath(s string) string {
	if _, err := measure.CanonicalPath(s); s == "" || err != nil {
		return "(path withheld)"
	}
	// Probe quoted assignments with their quotes removed and JSON field boundaries separated.
	// Withhold the whole path when the value can contain spaces or path separators.
	if strings.ContainsAny(s, "'\"") {
		probe := strings.Map(func(r rune) rune {
			switch r {
			case '\'', '"':
				return -1
			case '{', '[':
				return ' '
			}
			return r
		}, s)
		if strings.Contains(privacy.ScrubSecretPatterns(probe), privacy.RedactionPlaceholder) {
			return "(path withheld)"
		}
	}
	s = privacy.ScrubSecretPatterns(s)
	if privacy.HasUnredactedFilenameAssignment(s) {
		return "(path withheld)"
	}
	// A filename has no field boundary after an assignment. A suffix can be the rest of a
	// passphrase, including in historical names that already contain a redaction marker.
	if _, tail, found := strings.Cut(s, privacy.RedactionPlaceholder); found && tail != "" {
		return "(path withheld)"
	}
	if quotePath(s) {
		encoded := strconv.Quote(s)
		if len(encoded) <= maxUnreadablePathBytes || len(encoded) <= maxUnreadablePathBytes+3 && strings.HasSuffix(s, "...") {
			return encoded
		}
		// Reserve room for the marker and closing quote. Never split a Go escape sequence.
		original := s
		out := []byte{'"'}
		for len(s) > 0 {
			_, n := utf8.DecodeRuneInString(s)
			quoted := strconv.Quote(s[:n])
			piece := quoted[1 : len(quoted)-1]
			if len(out)+len(piece)+1 > maxUnreadablePathBytes {
				break
			}
			out = append(out, piece...)
			s = s[n:]
		}
		prefix := original[:len(original)-len(s)]
		if !quotePath(prefix) {
			return prefix + "..."
		}
		return string(append(out, '.', '.', '.', '"'))
	}
	if len(s) <= maxUnreadablePathBytes || len(s) <= maxUnreadablePathBytes+3 && strings.HasSuffix(s, "...") {
		return s
	}
	cut := maxUnreadablePathBytes
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// NormalizeDisplayPath validates a display name returned by a scanner or read from a stored result.
// Literal quotes in new names are escaped, so decoding and re-encoding a display name is unambiguous.
func NormalizeDisplayPath(display string) string {
	if strings.HasPrefix(display, "\"") {
		if raw, err := strconv.Unquote(display); err == nil {
			if safe := formatDisplayPath(raw); quotePath(raw) || safe != raw {
				return safe
			}
			// Older scans stored printable filenames with literal surrounding quotes verbatim.
			return formatDisplayPath(display)
		}
	}
	return formatDisplayPath(display)
}

func quotePath(s string) bool { return !printable(s) || strings.ContainsAny(s, ",\"\\") }

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
