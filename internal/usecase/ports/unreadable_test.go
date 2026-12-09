package ports

import (
	"fmt"
	"strconv"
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
		{"absolute", "/private/workspace/file", "(path withheld)"},
		{"Windows drive", "C:\\private\\workspace", "(path withheld)"},
		{"UNC", "\\\\server\\share", "(path withheld)"},
		{"traversal", "build/../private", "(path withheld)"},
		{"credential", "src/token=internal-only", "src/token=[redacted]"},
		{"multiword credential", "config/token=first second part/file", "(path withheld)"},
		{"legacy partial redaction", "config/token=[redacted] second part/file", "(path withheld)"},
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

func TestNormalizeDisplayPathIsStableAtEveryEscapedBoundary(t *testing.T) {
	for _, special := range []string{",", "\n", "\x00", `"`, "é", "\u202e", `\`} {
		for n := 230; n < 270; n++ {
			raw := "s/" + strings.Repeat("a", n) + special + strings.Repeat("z", 40)
			got := DisplayPath(raw)
			if changed := NormalizeDisplayPath(got); changed != got || len(got) > maxUnreadablePathBytes+3 {
				t.Fatalf("n=%d, %q -> %q -> %q", n, raw, got, changed)
			}
		}
	}
}

func TestQuotedLegacyDisplayCannotExposeAnAbsolutePath(t *testing.T) {
	for _, raw := range []string{`"/private/scan"`, `"../outside"`, `"C:\\private\\scan"`} {
		if got := NormalizeDisplayPath(raw); got != "(path withheld)" {
			t.Errorf("%q -> %q", raw, got)
		}
	}
}

func TestDisplayPathWithholdsCredentialBearingObjectNames(t *testing.T) {
	for _, raw := range []string{
		`src/{"token":"sample value"}/file`,
		`src/{"config":{"kit":[{"api_key" : "a value with spaces"}]}}/file`,
		`{"user":"sample","client_secret":"a value"}.json`,
	} {
		if got := DisplayPath(raw); got != "(path withheld)" {
			t.Fatalf("credential-bearing object filename was not withheld")
		}
		if got := NormalizeDisplayPath(strconv.Quote(raw)); got != "(path withheld)" {
			t.Fatal("legacy object display name was not withheld")
		}
	}
	clean := `src/{"team":"public"}/file`
	if got := DisplayPath(clean); got != strconv.Quote(clean) || NormalizeDisplayPath(got) != got {
		t.Fatalf("benign object lost: %q", got)
	}
}

func TestDisplayPathWithholdsDelimitedAssignments(t *testing.T) {
	const private = "synthetic-private-value"
	for _, name := range []string{
		"src/export?token=" + private + ".txt",
		"src/data&api_key=" + private,
		"prefix+secret:" + private + " value",
		"state[password]=" + private,
		"src/notes#client_secret=" + private,
		"src/config|keyStorePassword=" + private,
		"src/config★access_key=" + private,
		"src/‘credential’ : " + private,
		"src/?token=!?$&",
		"src/log?--token " + private,
		"src/--auth=" + private,
		"src/notes|--AUTH:" + private + " second word",
		"src/--auth\t" + private,
		"src/‘--auth’ " + private,
		"s/\"--auth\" " + private,
		"config/--access-key=" + private,
		"s/" + strings.Repeat("x", 245) + "/--auth=" + private,
		"src/--auth=[redacted] trailing value",
		"src/mixed?token=" + private + ";password=[redacted]",
	} {
		t.Run(name, func(t *testing.T) {
			for _, got := range []string{DisplayPath(name), NormalizeDisplayPath(name)} {
				if got != "(path withheld)" && (!strings.HasSuffix(got, "[redacted]") || strings.Contains(got, private)) {
					t.Errorf("unsafe assignment survived: %q", got)
				}
			}
		})
	}
	for _, name := range []string{"src/export?tokenizer=public", "ops+password-policy.md", "scripts/--authorize=feature", "docs/auth=method", "status[team]=public", "docs/★login-help"} {
		if got := DisplayPath(name); got != name || NormalizeDisplayPath(got) != name {
			t.Errorf("ordinary name %q changed to %q", name, got)
		}
	}
}
