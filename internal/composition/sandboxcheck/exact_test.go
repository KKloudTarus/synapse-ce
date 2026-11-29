package sandboxcheck

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func exactReport() Report {
	r := Report{Mode: "full", Strict: true, CgroupLimitsEnforced: true}
	for _, name := range FullCheckNames() {
		r.Checks = append(r.Checks, PassResult(name, "test", "passed"))
	}
	return r
}

func TestExact(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Report)
		want   string
	}{
		{"every check passed", func(*Report) {}, ""},
		{"startup mode", func(r *Report) { r.Mode = "startup" }, "want full"},
		{"not strict", func(r *Report) { r.Strict = false }, "strict"},
		{"cgroup limits unenforced", func(r *Report) { r.CgroupLimitsEnforced = false }, "cgroup limits"},
		{"one check failed", func(r *Report) { r.Checks[2] = FailResult("network", "network", "reachable") }, `"network" is fail`},
		{"one check unenforced", func(r *Report) { r.Checks[7] = UnenforcedResult("memory-limit", "resource", "off") }, `"memory-limit" is unenforced`},
		{"one check missing", func(r *Report) { r.Checks = r.Checks[1:] }, `"runner-ready" did not run`},
		{"unexpected check", func(r *Report) { r.Checks = append(r.Checks, PassResult("extra", "test", "x")) }, `unexpected check "extra"`},
		{"duplicate check", func(r *Report) { r.Checks = append(r.Checks, r.Checks[0]) }, "reported twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := exactReport()
			tt.mutate(&r)
			err := Exact(r)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Exact() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Exact() = %v, want an error containing %q", err, tt.want)
			}
		})
	}
}

// TestFullCheckNamesMatchSource keeps FullCheckNames equal to the check names this package builds,
// so a new conformance check cannot be skipped by the launch gate's exactness rule.
func TestFullCheckNamesMatchSource(t *testing.T) {
	source, err := os.ReadFile("sandboxcheck.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, pattern := range []string{
		`(?:Fail|Unenforced)Result\("([a-z-]+)"`,
		`probeSpec\(self, "([a-z]+)"`,
	} {
		for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(string(source), -1) {
			found[m[1]] = true
		}
	}
	var got []string
	for name := range found {
		got = append(got, name)
	}
	want := append([]string(nil), FullCheckNames()...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("checks built in sandboxcheck.go = %v, FullCheckNames = %v", got, want)
	}
}
