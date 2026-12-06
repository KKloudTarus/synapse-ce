package ports

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDisplayPath(t *testing.T) {
	long := strings.Repeat("é", 300) // 600 bytes of two-byte runes
	tests := []struct {
		name, in, want string
	}{
		{"plain", "src/private", "src/private"},
		{"unicode name stays readable", "src/données", "src/données"},
		{"newline cannot forge a report line", "src/a\nsynapse-cli: engine coverage complete", `"src/a\nsynapse-cli: engine coverage complete"`},
		{"escape sequence is quoted", "src/\x1b[2Jx", `"src/\x1b[2Jx"`},
		{"bidi override is quoted", "src/\u202egnp.exe", `"src/\u202egnp.exe"`},
		{"invalid utf-8 is quoted", "src/\xff", `"src/\xff"`},
		{"comma cannot pose as a second entry", "a, b, and 99 more", `"a, b, and 99 more"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DisplayPath(tc.in); got != tc.want {
				t.Fatalf("DisplayPath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
	got := DisplayPath(long)
	if len(got) > maxUnreadablePathBytes+len("...") || !strings.HasSuffix(got, "...") || !utf8.ValidString(got) {
		t.Fatalf("a long path must be cut on a rune boundary and marked: %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}

// Paths is bounded and Total is not, so a tree with thousands of unreadable directories names the first
// MaxUnreadablePaths and still counts every one.
func TestUnreadablePathsAddIsBounded(t *testing.T) {
	var u UnreadablePaths
	for i := range MaxUnreadablePaths + 5 {
		u.Add(fmt.Sprintf("dir%02d", i))
	}
	if len(u.Paths) != MaxUnreadablePaths || u.Total != MaxUnreadablePaths+5 || u.Paths[0] != "dir00" {
		t.Fatalf("paths=%d total=%d first=%q", len(u.Paths), u.Total, u.Paths[0])
	}
}
