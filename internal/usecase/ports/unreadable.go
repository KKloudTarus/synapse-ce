package ports

import (
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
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

// DisplayPath makes a path from the scanned tree safe to print in a report, a warning or a log line. A name
// holding a control character, a format character such as a bidi override, or invalid UTF-8 is quoted with
// Go escapes, so a directory name cannot forge a line or reorder the text around it. A name holding a comma
// is quoted too, so it cannot pose as two entries of a comma-separated list. The result is at most
// maxUnreadablePathBytes long, cut on a rune boundary and marked with "...".
func DisplayPath(rel string) string {
	s := filepath.ToSlash(rel)
	if !printable(s) || strings.Contains(s, ",") {
		s = strconv.Quote(s)
	}
	if len(s) <= maxUnreadablePathBytes {
		return s
	}
	cut := maxUnreadablePathBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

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
