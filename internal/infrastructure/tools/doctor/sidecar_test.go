package doctor

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A sidecar that exists but does not work must not read as full code-quality coverage.
func TestProbeCodeQualityFollowsWhatTheSidecarDoes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("doctor accepts a sidecar path only with an execute bit, which Windows does not report")
	}
	const works = "#!/bin/sh\necho '{\"functions\":[]}'\n"
	for _, tc := range []struct {
		name, body, tmp string
		want            Status
		reason, next    string
	}{
		{"works", works, "", StatusFull, "synapse-ast sidecar was found for", ""},
		{"cannot run", "not an executable image\n", "", StatusPartial, "found but failed its check on this host", "SYNAPSE_AST_BIN"},
		{"too slow", "#!/bin/sh\nexec sleep 30\n", "", StatusPartial, "found but did not answer within 2s", "less busy"},
		{"no parser", "#!/bin/sh\necho 'secret output' >&2\nexit 3\n", "", StatusPartial, "found but was built without its parser", "SYNAPSE_AST_BIN"},
		{"no temporary directory", works, "/nonexistent", StatusPartial, "could not be checked", "TMPDIR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, sidecar := t.TempDir(), filepath.Join(t.TempDir(), "synapse-ast")
			if err := os.WriteFile(sidecar, []byte(tc.body), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.tmp != "" {
				t.Setenv("TMPDIR", tc.tmp)
			}
			rep, err := Probe(t.Context(), dir, Options{SidecarPath: sidecar, LookPath: fakeLookPath(nil), JavaHomePath: filepath.Join(dir, "none")})
			if err != nil {
				t.Fatal(err)
			}
			tool, got := toolByName(rep.Tools, "synapse-ast"), dimension(rep, "code-quality")
			if !tool.Found || tool.Path != sidecar || (tool.Detail == "") != (tc.want == StatusFull) {
				t.Fatalf("tool = %+v, want it found, with a detail only for a fault", tool)
			}
			if got.Status != tc.want || !strings.Contains(got.Reason, tc.reason) || !strings.Contains(got.NextStep, tc.next) || (got.NextStep == "") != (tc.next == "") {
				t.Fatalf("code-quality = %+v, want %s with %q and next step %q", got, tc.want, tc.reason, tc.next)
			}
			if strings.Contains(tool.Detail+got.Reason+got.NextStep, "secret output") {
				t.Fatal("sidecar output leaked into the report")
			}
		})
	}
}
