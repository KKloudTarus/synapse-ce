package sca

import "testing"

func TestGoStdlibUnassessedWarning(t *testing.T) {
	for _, tc := range []struct {
		total int
		paths []string
		want  string
	}{
		{1, []string{"/usr/bin/app"}, "Go standard library not assessed in 1 binary: the build information records a development, custom or missing Go version, so standard library advisories were not matched (/usr/bin/app)"},
		{3, []string{"/a", "/b"}, "Go standard library not assessed in 3 binaries: the build information records a development, custom or missing Go version, so standard library advisories were not matched (/a, /b, and 1 more)"},
		{2, nil, "Go standard library not assessed in 2 binaries: the build information records a development, custom or missing Go version, so standard library advisories were not matched"},
	} {
		if got := goStdlibUnassessedWarning(tc.total, tc.paths); got != tc.want {
			t.Errorf("goStdlibUnassessedWarning(%d, %q) = %q, want %q", tc.total, tc.paths, got, tc.want)
		}
	}
}
