package sast

import (
	"context"
	"sort"
	"strings"
	"testing"
)

func TestOnlyNonSecurityHashlibCalls(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{`h = hashlib.md5(data, usedforsecurity=False)`, true},
		{`h = hashlib.sha1(data, usedforsecurity = False).hexdigest()`, true},
		{`h = hashlib.new("md5", data, usedforsecurity=False)`, true},
		{`h = hashlib.new('sha1', usedforsecurity=False)`, true},
		{`a, b = hashlib.md5(x, usedforsecurity=False), hashlib.sha1(y, usedforsecurity=False)`, true},
		{`h = hashlib.md5(data,`, false},
		{`h = hashlib.md5(data, usedforsecurity=True)`, false},
		{`h = hashlib.md5(data)`, false},
		{`h = hashlib.md5(data, usedforsecurity=flag)`, false},
		{`h = hashlib.md5(data, usedforsecurity=False_)`, false},
		{`h = hashlib.md5(x, usedforsecurity=False); g = hashlib.sha1(y)`, false},
		{`h = hashlib.md5(x, usedforsecurity=False); g = hashlib.new("sha1", y)`, false},
		{`h = hashlib.md5(x); note = "usedforsecurity=False"`, false},
		{`h = hashlib.md5(")", usedforsecurity=False)`, true},
		{`h = hashlib.md5(data, usedforsecurity=False  # checksum only`, false},
		{`h = hashlib.md5(data, usedforsecurity=False,  # checksum only`, true},
		{`usedforsecurity=False`, false},
		{`h = hashlib.md5(data, usedforsecurity=False if fast else True)`, false},
		{`h = hashlib.md5(data, usedforsecurity=False or strict)`, false},
		{`h = hashlib.md5(wrap(data, usedforsecurity=False))`, false},
		{`h = hashlib.md5("usedforsecurity=False")`, false},
		{`h = hashlib.md5(data,  # usedforsecurity=False`, false},
		{`h = hashlib.md5(data, **opts)`, false},
		{`h = hashlib.new("md5", wrap(data), usedforsecurity=False)`, true},
		{`h = hashlib.md5(data, usedforsecurity=False`, false},
		{`h = hashlib.md5(hashlib.md5(pw).digest(), usedforsecurity=False)`, false},
		{`h = hashlib.new("md5", hashlib.sha1(pw).digest(), usedforsecurity=False)`, false},
		{`h = hashlib.new("sha256", md5.new(pw).digest(), usedforsecurity=False)`, false},
		{`h = hashlib.md5(hashlib.sha1(pw, usedforsecurity=False).digest(), usedforsecurity=False)`, true},
	} {
		if got := onlyNonSecurityHashlibCalls(tc.line); got != tc.want {
			t.Errorf("onlyNonSecurityHashlibCalls(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

// The analyzer reports the weak digests a reviewer must act on and leaves the ones the code
// declares as non-security, across every CWE-327 hash rule that matches a hashlib call.
func TestAnalyzerHonoursUsedForSecurityFalse(t *testing.T) {
	src := strings.Join([]string{
		"import hashlib", // 1
		"",               // 2
		"etag = hashlib.md5(body, usedforsecurity=False).hexdigest()",           // 3
		"key = hashlib.sha1(body, usedforsecurity=False)",                       // 4
		`fp = hashlib.new("md5", body, usedforsecurity=False)`,                  // 5
		`fp2 = hashlib.new("sha1", body, usedforsecurity=False)`,                // 6
		"sig = hashlib.md5(body)",                                               // 7
		"tok = hashlib.sha1(body, usedforsecurity=True)",                        // 8
		`mac = hashlib.new("md5", body)`,                                        // 9
		"mixed = hashlib.md5(a, usedforsecurity=False), hashlib.sha1(b)",        // 10
		"pw = hashlib.md5(password, usedforsecurity=False)",                     // 11
		"fast = hashlib.md5(body, usedforsecurity=False if quick else True)",    // 12
		"wrapped = hashlib.sha1(prep(body, usedforsecurity=False))",             // 13
		"nested = hashlib.md5(hashlib.md5(pw).digest(), usedforsecurity=False)", // 14
		"cont = hashlib.md5(body, usedforsecurity=False",                        // 15
		"    if quick else True)",                                               // 16
		"",
	}, "\n")
	root := t.TempDir()
	writeFile(t, root, "app.py", src)
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	got := map[int][]string{}
	for _, f := range report.Findings {
		if f.CWE == "CWE-327" || f.CWE == "CWE-916" {
			got[f.Line] = append(got[f.Line], f.RuleID)
		}
	}
	for line := range got {
		sort.Strings(got[line])
	}
	want := map[int][]string{
		7:  {"python-hashlib-md5", "weak-hash-md5"},
		8:  {"python-hashlib-sha1", "weak-hash-sha1"},
		9:  {"python-hashlib-new-md5"},
		10: {"python-hashlib-md5", "python-hashlib-sha1", "weak-hash-md5", "weak-hash-sha1"},
		11: {"password-md5-hash"},
		12: {"python-hashlib-md5", "weak-hash-md5"},
		13: {"python-hashlib-sha1", "weak-hash-sha1"},
		14: {"python-hashlib-md5", "weak-hash-md5"},
		15: {"python-hashlib-md5", "weak-hash-md5"},
	}
	for line := 3; line <= 16; line++ {
		if strings.Join(got[line], ",") != strings.Join(want[line], ",") {
			t.Errorf("line %d rules = %v, want %v", line, got[line], want[line])
		}
	}
}

// The non-security exemption is Python-only: the same keyword text on a Go or Java line does not
// silence a Go or Java weak digest.
func TestUsedForSecurityTextDoesNotExemptOtherLanguages(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", "package main\n\nimport \"crypto/md5\" // usedforsecurity=False\n")
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	found := false
	for _, f := range report.Findings {
		if f.RuleID == "weak-hash-md5" {
			found = true
		}
	}
	if !found {
		t.Fatalf("crypto/md5 import with the keyword in a comment was not reported: %+v", report.Findings)
	}
}
