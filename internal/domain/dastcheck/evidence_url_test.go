package dastcheck

import (
	"strings"
	"testing"
)

func TestEvidenceURLKeepsNoPrivateValue(t *testing.T) {
	for _, tc := range []struct{ name, raw, want string }{
		{"path parameter", "http://app.test/a;jsessionid=INERT", "http://app.test/a"},
		{"parameter in a middle segment", "http://app.test/a;v=INERT/b;w=INERT/c", "http://app.test/a/b/c"},
		{"parameter without a name", "http://app.test/;INERT", "http://app.test/"},
		{"encoded delimiter", "http://app.test/a%3Bjsessionid=INERT", "http://app.test/a"},
		{"encoded twice", "http://app.test/a%253bjsessionid%253DINERT", "http://app.test/a"},
		{"encoded semicolon in a file name", "http://app.test/dl/report%3Bv2.js.map", "http://app.test/dl/report%3Bv2.js.map"},
		{"file name and a real parameter", "http://app.test/dl/report%3Bv2.js.map;s=INERT", "http://app.test/dl/report%3Bv2.js.map"},
		{"encoded slash inside the value", "http://app.test/a;s=x%2FINERT/b", "http://app.test/a/b"},
		{"encoded path is preserved", "http://app.test/a%2Fb%20c;s=INERT", "http://app.test/a%2Fb%20c"},
		{"query, fragment and user info", "http://u:INERT@app.test/a?x=INERT&x=INERT#INERT", "http://app.test/a?x=%5BREDACTED%5D"},
		{"unparsable", "http://app.test/%zz;s=INERT", ""},
		{"opaque", "http:INERT:pw@app.test", ""},
		{"nothing private", "https://app.test/a/b.map", "https://app.test/a/b.map"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvidenceURL(tc.raw)
			if got != tc.want {
				t.Fatalf("EvidenceURL = %q, want %q", got, tc.want)
			}
			if again := EvidenceURL(got); again != got {
				t.Fatalf("not idempotent: %q -> %q", got, again)
			}
		})
	}
}

func TestInterpretPolicyDropsPathParameters(t *testing.T) {
	for _, raw := range []string{"http://app.test/a;jsessionid=INERT", "http://app.test/a%3Bjsessionid=INERT?q=INERT"} {
		if got := InterpretPolicy(raw, true, nil).Endpoint; got != "http://app.test/a" || strings.Contains(got, "INERT") {
			t.Fatalf("InterpretPolicy(%q).Endpoint = %q", raw, got)
		}
	}
}

func TestRedactPathParametersKeepsEveryOtherByte(t *testing.T) {
	for raw, want := range map[string]string{
		"https://app.test/a;jsessionid=INERT":              "https://app.test/a;[REDACTED]",
		"https://app.test/a;v=INERT/b;w=INERT?x=1;y=2#f;g": "https://app.test/a;[REDACTED]/b;[REDACTED]?x=1;y=2#f;g",
		"https://app.test/a%253bsid%253DINERT/b":           "https://app.test/a;[REDACTED]/b",
		"https://app.test/a;s=x%2FINERT/b":                 "https://app.test/a;[REDACTED]/b",
		"https://app.test/app/..;/admin":                   "https://app.test/app/..;[REDACTED]/admin",
		"https://app.test/%zz;s=INERT":                     "https://app.test/%zz;[REDACTED]",
		"/a;s=INERT":                                       "/a;[REDACTED]",
		"https://app.test/a;[REDACTED]":                    "https://app.test/a;[REDACTED]",
		"https://user;x@app.test/A%2fb%20c/?q=a%3Bb=c":     "https://user;x@app.test/A%2fb%20c/?q=a%3Bb=c",
		"https://app.test/dl/report%3Bv2.js.map":           "https://app.test/dl/report%3Bv2.js.map",
		"app.test/a;s=INERT?u=https://x.test/":             "app.test/a;[REDACTED]?u=https://x.test/",
		`https://app.test\a;s=INERT`:                       `https://app.test\a;[REDACTED]`,
		"https://app.test?next=/a;b=c":                     "https://app.test?next=/a;b=c",
		"https://app.test":                                 "https://app.test",
		"":                                                 "",
	} {
		if got := RedactPathParameters(raw); got != want {
			t.Errorf("RedactPathParameters(%q) = %q, want %q", raw, got, want)
		}
	}
}

// The inputs are several megabytes, so a match that is not linear does not finish in test time.
func TestDropPathParametersOnHostilePaths(t *testing.T) {
	for name, path := range map[string]string{
		"encoded percent signs":           strings.Repeat("%25", 1_000_000),
		"encoded semicolons without '='":  strings.Repeat("%3b", 1_000_000),
		"one per segment without '='":     strings.Repeat("%3ba/", 600_000),
		"a parameter in every segment":    strings.Repeat("a%3bs=INERT/", 300_000),
		"many encodings of one semicolon": strings.Repeat("%"+strings.Repeat("25", 50)+"3b", 30_000) + "=INERT",
	} {
		t.Run(name, func(t *testing.T) {
			if got := EvidenceURL("http://app.test/" + path); got == "" || strings.Contains(got, "INERT") {
				t.Fatalf("EvidenceURL = %.80q (%d bytes)", got, len(got))
			}
		})
	}
}
