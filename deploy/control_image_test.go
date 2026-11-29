// Package deploy holds static checks over the deployment artefacts in this directory.
package deploy

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// controlBinaries is every executable the control image may carry (#1559 section 6): the API, the
// worker for its control role, the migrator for the one-shot Job, and the trusted operator utilities
// that run against the same database. Adding one is a deliberate, reviewed change to this list.
var controlBinaries = []string{
	"synapse-api",
	"synapse-worker",
	"synapse-migrate",
	"synapse-assessment-backfill",
	"synapse-assessment-snapshot-backfill",
	"synapse-assessment-comparison-backfill",
	"synapse-assessment-rollout-gate",
	"synapse-finding-lineage-backfill",
	"synapse-identity-backfill",
	"synapse-source-backfill",
	"synapse-assessment-integrity",
	"synapse-verify-restore",
}

// executionOnly names what belongs to the execution tier and must never reach the control image: the
// egress broker, the sandbox conformance check, the sandboxed helpers, the scanner CLI and the pinned
// third-party scanners.
var executionOnly = []string{
	"synapse-egress-broker",
	"synapse-sandbox-check",
	"synapse-dast-helper",
	"synapse-callgraph",
	"synapse-cspm",
	"synapse-ast",
	"synapse-cli",
	"syft",
	"grype",
}

type dockerStage struct {
	name         string
	base         string   // the image or stage named by FROM
	instructions []string // one entry per instruction, continuation lines joined, keyword upper-cased
}

// parseStages splits a Dockerfile into its named stages. Comments are dropped and backslash
// continuations are joined, so each instruction is one string.
func parseStages(t *testing.T, path string) map[string]dockerStage {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	stages := map[string]dockerStage{}
	var current *dockerStage
	var pending strings.Builder
	flush := func() {
		instruction := strings.TrimSpace(pending.String())
		pending.Reset()
		if instruction == "" {
			return
		}
		fields := strings.Fields(instruction)
		if strings.EqualFold(fields[0], "FROM") {
			if current != nil {
				stages[current.name] = *current
			}
			name := ""
			if len(fields) >= 4 && strings.EqualFold(fields[len(fields)-2], "AS") {
				name = fields[len(fields)-1]
			}
			base := ""
			for _, field := range fields[1:] {
				if !strings.HasPrefix(field, "--") {
					base = field
					break
				}
			}
			current = &dockerStage{name: name, base: base}
			return
		}
		if current != nil {
			// Docker keywords are case-insensitive; normalize so `copy` is checked like `COPY`.
			keyword, rest, _ := strings.Cut(instruction, " ")
			current.instructions = append(current.instructions, strings.ToUpper(keyword)+" "+rest)
		}
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			pending.WriteString(strings.TrimSuffix(line, "\\"))
			pending.WriteString(" ")
			continue
		}
		pending.WriteString(line)
		flush()
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	flush()
	if current != nil {
		stages[current.name] = *current
	}
	return stages
}

var copyFromPattern = regexp.MustCompile(`^COPY\s+--from=(\S+)\s+(?:--\S+\s+)*(\S+)\s+(\S+)$`)

func TestControlImageCarriesOnlyControlBinaries(t *testing.T) {
	stages := parseStages(t, "Dockerfile")
	control, ok := stages["control"]
	if !ok {
		t.Fatal("deploy/Dockerfile has no control target")
	}

	var copied []string
	for _, instruction := range control.instructions {
		if !strings.HasPrefix(instruction, "COPY") {
			continue
		}
		if !strings.Contains(instruction, "--from=") {
			// Repository content: only the font licence notice belongs here.
			if !strings.Contains(instruction, "LiberationSans-LICENSE.txt") {
				t.Errorf("control target copies repository content other than the licence notice: %q", instruction)
			}
			continue
		}
		m := copyFromPattern.FindStringSubmatch(instruction)
		if m == nil {
			t.Errorf("control target COPY line is not in the reviewed form: %q", instruction)
			continue
		}
		if m[1] != "build" {
			t.Errorf("control target copies from stage %q; only the pure-Go build stage is allowed: %q", m[1], instruction)
		}
		name := filepath.Base(m[2])
		if filepath.Base(m[3]) != name || filepath.Dir(m[3]) != "/opt/synapse" {
			t.Errorf("control target installs %s at %s; want /opt/synapse/%s", m[2], m[3], name)
		}
		copied = append(copied, name)
	}

	for _, name := range copied {
		if slices.Contains(executionOnly, name) {
			t.Errorf("control target copies execution-only binary %s", name)
		} else if !slices.Contains(controlBinaries, name) {
			t.Errorf("control target copies %s, which is not in controlBinaries", name)
		}
	}
	for _, name := range controlBinaries {
		if !slices.Contains(copied, name) {
			t.Errorf("control target is missing %s", name)
		}
	}
}

func TestControlImageHasNoExecutionDependencies(t *testing.T) {
	control, ok := parseStages(t, "Dockerfile")["control"]
	if !ok {
		t.Fatal("deploy/Dockerfile has no control target")
	}
	// The base must be a plain distribution image: a FROM on a build stage would carry its binaries.
	if control.base != "debian:trixie-slim" {
		t.Errorf("control target is based on %q, want debian:trixie-slim", control.base)
	}
	forbiddenPackages := []string{"bubblewrap", "bwrap", "git", "curl", "wget", "openssh"}
	var entrypoint, user string
	for _, instruction := range control.instructions {
		fields := strings.Fields(instruction)
		switch fields[0] {
		case "RUN":
			for _, word := range fields[1:] {
				if strings.HasPrefix(word, "--mount") {
					t.Errorf("control target mounts into a RUN step, which can import another stage: %q", instruction)
				}
				// A package may carry a version pin (bubblewrap=0.11.0-2) or a variant suffix (git-core).
				name, _, _ := strings.Cut(word, "=")
				for _, forbidden := range forbiddenPackages {
					if name == forbidden || strings.HasPrefix(name, forbidden+"-") {
						t.Errorf("control target installs %s: %q", name, instruction)
					}
				}
			}
		case "ENV":
			// Tool locations would invite a control process to look for a scanner.
			for _, field := range fields[1:] {
				key, _, _ := strings.Cut(field, "=")
				if strings.HasSuffix(key, "_BIN") {
					t.Errorf("control target sets tool path %s", key)
				}
			}
		case "ENTRYPOINT":
			entrypoint = instruction
		case "USER":
			user = instruction
		}
		for _, name := range executionOnly {
			if strings.Contains(instruction, "/"+name+" ") || strings.HasSuffix(instruction, "/"+name) {
				t.Errorf("control target references execution-only %s: %q", name, instruction)
			}
		}
	}
	if !strings.Contains(entrypoint, "/opt/synapse/synapse-api") {
		t.Errorf("control target entrypoint = %q, want the API", entrypoint)
	}
	if user != "USER synapse:synapse" {
		t.Errorf("control target user = %q, want the non-root synapse user", user)
	}
}

// TestProductionStaysTheDefaultTarget keeps `docker build` without --target (make docker) on the
// all-in-one image, which is the last stage.
func TestProductionStaysTheDefaultTarget(t *testing.T) {
	raw, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	last := ""
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "FROM" && strings.EqualFold(fields[len(fields)-2], "AS") {
			last = fields[len(fields)-1]
		}
	}
	if last != "production" {
		t.Fatalf("last Dockerfile stage = %q, want production", last)
	}
}

// TestControlBinariesAreBuilt keeps the allowlist honest: each entry is a command in cmd/ and the
// build stage compiles it to the /out path the control target copies.
func TestControlBinariesAreBuilt(t *testing.T) {
	build, ok := parseStages(t, "Dockerfile")["build"]
	if !ok {
		t.Fatal("deploy/Dockerfile has no build stage")
	}
	compiled := strings.Join(build.instructions, "\n")
	for _, name := range controlBinaries {
		if _, err := os.Stat(filepath.Join("..", "cmd", name)); err != nil {
			t.Errorf("controlBinaries names %s, which is not a command under cmd/: %v", name, err)
		}
		if !strings.Contains(compiled, "-o /out/"+name+" ./cmd/"+name) {
			t.Errorf("the build stage does not compile %s to /out/%s", name, name)
		}
	}
}

// TestChartCommandsExistInControlImage ties the Helm chart to the image: every /opt/synapse command a
// control workload runs must be in the control image.
func TestChartCommandsExistInControlImage(t *testing.T) {
	for _, tc := range []struct{ template, binary string }{
		{"worker.yaml", "synapse-worker"},
		{"migration.yaml", "synapse-migrate"},
	} {
		raw, err := os.ReadFile(filepath.Join("helm", "synapse", "templates", tc.template))
		if err != nil {
			t.Fatalf("read %s: %v", tc.template, err)
		}
		if !strings.Contains(string(raw), "/opt/synapse/"+tc.binary) {
			t.Errorf("%s no longer runs /opt/synapse/%s; update this check", tc.template, tc.binary)
		}
		if !slices.Contains(controlBinaries, tc.binary) {
			t.Errorf("%s runs %s, which the control image does not carry", tc.template, tc.binary)
		}
	}
}
