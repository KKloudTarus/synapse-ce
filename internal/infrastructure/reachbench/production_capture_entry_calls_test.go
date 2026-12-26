package reachbench

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	measurement "github.com/KKloudTarus/synapse-ce/internal/usecase/reachbench"
)

func TestGoBinaryProductionCaptureUsesRaiseOnlyEntrypointCallProof(t *testing.T) {
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain unavailable")
	}
	// The fixture depends on the same x/net and x/text versions as this repository, so the
	// module cache that `go mod download` fills for the repository is enough to build it with
	// GOPROXY=off. A version pinned here independently would need its own download.
	netVersion, netSum := repositoryModuleSum(t, goPath, "golang.org/x/net")
	textVersion, textSum := repositoryModuleSum(t, goPath, "golang.org/x/text")
	build := func(t *testing.T, source string) (MaterializedFixture, string) {
		t.Helper()
		root := t.TempDir()
		for name, body := range map[string]string{
			"go.mod": "module example.invalid/capture-fixture\n\ngo 1.27\n\nrequire (\n\tgolang.org/x/net " + netVersion +
				"\n\tgolang.org/x/text " + textVersion + " // indirect\n)\n",
			"go.sum":  netSum + textSum,
			"main.go": source,
		} {
			if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		output := filepath.Join(root, "capture-binary")
		command := exec.Command(goPath, "build", "-trimpath", "-o", output, ".")
		command.Dir = root
		// The entry-call proof reads linux/amd64 ELF images only, so the fixture is always built
		// for linux/amd64 whatever the host is. Static analysis of that image works on any host.
		command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOPROXY=off", "GOTOOLCHAIN=local")
		if buildOutput, err := command.CombinedOutput(); err != nil {
			t.Fatalf("build versioned Go-binary capture fixture: %v: %s", err, buildOutput)
		}
		buildInfo, err := exec.Command(goPath, "version", "-m", output).CombinedOutput()
		if err != nil || !strings.Contains(string(buildInfo), "dep\tgolang.org/x/net\t"+netVersion+"\t") {
			t.Fatalf("fixture lacks pinned x/net build identity: %v: %s", err, buildInfo)
		}
		return MaterializedFixture{Root: root}, output
	}
	fixture, _ := build(t, "package main\nimport \"golang.org/x/net/idna\"\n"+
		"func main() { _, _ = idna.ToASCII(\"example.test\") }\n")
	positive := measurement.ResolvedFixtureSubject{Subject: measurement.FixtureSubject{
		ID:              "versioned-dependency-positive",
		PackageIdentity: "golang:golang.org/x/net@" + netVersion,
		Locator: measurement.FixtureLocator{
			Kind:   measurement.FixtureLocatorSourceSymbol,
			Symbol: "golang.org/x/net/idna.ToASCII",
		},
	}}
	lifecycle, err := newCaptureLifecycle()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runGoBinary(context.Background(), nil, fixture, positive, lifecycle); err != nil {
		t.Fatal(err)
	}
	judgments, err := lifecycle.judgments.List(context.Background(), productionCaptureEngagementID)
	if err != nil {
		t.Fatal(err)
	}
	claim, found := judgment.WinningReachabilityClaims(judgments)[positive.Subject.ID]
	if !found || claim.Reachable != judgment.Reachable || claim.SuppressesFinding() {
		t.Fatalf("versioned Go-binary capture claim = %#v, want a non-suppressing reachable claim", claim)
	}

	unreached := positive
	unreached.Subject.ID = "versioned-dependency-absent"
	unreached.Subject.Locator.Symbol = "golang.org/x/net/idna.NotCalled"
	unreachedLifecycle, err := newCaptureLifecycle()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runGoBinary(context.Background(), nil, fixture, unreached, unreachedLifecycle); err != nil {
		t.Fatal(err)
	}
	unreachedJudgments, err := unreachedLifecycle.judgments.List(context.Background(), productionCaptureEngagementID)
	if err != nil {
		t.Fatal(err)
	}
	if len(unreachedJudgments) != 0 {
		t.Fatalf("unproven Go-binary symbol minted judgments: %#v", unreachedJudgments)
	}

	for _, tc := range []struct {
		name   string
		source string
		output string
	}{
		{
			name: "retained but uncalled",
			source: "package main\nimport \"golang.org/x/net/idna\"\n" +
				"var retained = []func(){controlUnreached}\n" +
				"func main() { if retained[0] == nil { panic(\"missing control\") } }\n" +
				"//go:noinline\nfunc controlUnreached() { _, _ = idna.ToASCII(\"example.test\") }\n",
		},
		{
			name: "indirect function value call",
			source: "package main\nimport (\n\"fmt\"\n\"os\"\n\"golang.org/x/net/idna\"\n)\n" +
				"var indirectEntry = func() { value, _ := idna.ToASCII(\"bücher.example\"); fmt.Println(value) }\n" +
				"func main() { if len(os.Args) == 2 && os.Args[1] == \"invoke\" { invoke(indirectEntry) } }\n" +
				"//go:noinline\nfunc invoke(call func()) { call() }\n",
			output: "xn--bcher-kva.example\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, binary := build(t, tc.source)
			if tc.name == "retained but uncalled" {
				symbols, err := exec.Command(goPath, "tool", "nm", binary).CombinedOutput()
				if err != nil || !strings.Contains(string(symbols), " T main.controlUnreached") {
					t.Fatalf("retained control symbol missing: %v", err)
				}
			}
			// The runtime check executes the linux/amd64 fixture, which only a linux/amd64 host
			// can run. On other hosts it is skipped; the static assertions below still run.
			if tc.output != "" && runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
				output, err := exec.Command(binary, "invoke").CombinedOutput()
				if err != nil || string(output) != tc.output {
					t.Fatalf("indirect runtime call = %q, error %v; want %q", output, err, tc.output)
				}
			}
			control := positive
			control.Subject.ID = tc.name
			lifecycle, err := newCaptureLifecycle()
			if err != nil {
				t.Fatal(err)
			}
			executed, err := runGoBinary(context.Background(), nil, fixture, control, lifecycle)
			if err != nil {
				t.Fatal(err)
			}
			observation, err := (&ProductionCapture{}).observation(context.Background(), CaptureRequest{
				Cell: ExecutionCell{CaseID: tc.name, BindingID: "worker", AnalyzerID: "entry-call", SubjectID: control.Subject.ID},
			}, lifecycle, executed)
			if err != nil {
				t.Fatal(err)
			}
			if observation.Outcome != measurement.OutcomeNoAnalysis || observation.Coverage.Status != measurement.CoverageUnavailable {
				t.Fatalf("unproven call observation = %s/%s, want no_analysis/unavailable", observation.Outcome, observation.Coverage.Status)
			}
			judgments, err := lifecycle.judgments.List(context.Background(), productionCaptureEngagementID)
			if err != nil {
				t.Fatal(err)
			}
			if len(judgments) != 0 {
				t.Fatalf("unproven call minted judgments: %#v", judgments)
			}
		})
	}
}

// repositoryModuleSum returns the version this repository selects for module and the two
// go.sum lines (content and go.mod) that pin it, read from the repository's own go.sum.
func repositoryModuleSum(t *testing.T, goPath, module string) (string, string) {
	t.Helper()
	listed, err := exec.Command(goPath, "list", "-m", "-f", "{{.Version}}\t{{.GoMod}}", module).Output()
	if err != nil {
		t.Fatalf("resolve repository version of %s: %v", module, err)
	}
	version, _, _ := strings.Cut(strings.TrimSpace(string(listed)), "\t")
	goModPath, err := exec.Command(goPath, "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("locate repository go.mod: %v", err)
	}
	sums, err := os.ReadFile(filepath.Join(filepath.Dir(strings.TrimSpace(string(goModPath))), "go.sum"))
	if err != nil {
		t.Fatalf("read repository go.sum: %v", err)
	}
	var lines strings.Builder
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == module && (fields[1] == version || fields[1] == version+"/go.mod") {
			lines.WriteString(line + "\n")
		}
	}
	if version == "" || strings.Count(lines.String(), "\n") != 2 {
		t.Fatalf("repository go.sum lacks the content and go.mod sums for %s %s", module, version)
	}
	return version, lines.String()
}

func fixtureSubjectByID(t *testing.T, specification measurement.FixtureSpecification, id string) measurement.ResolvedFixtureSubject {
	t.Helper()
	for _, subject := range specification.Subjects {
		if subject.ID == id {
			return measurement.ResolvedFixtureSubject{Specification: specification, Subject: subject}
		}
	}
	t.Fatalf("fixture %q has no subject %q", specification.ID, id)
	return measurement.ResolvedFixtureSubject{}
}
