package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// fullHelpers is what the `full` image must carry so `synapse-cli scan` inside it can run the
// code-quality and IaC engines without host-mounted helpers: the tree-sitter AST helper, and the
// Helm and Kustomize renderers for charts and overlays. Each entry names the stage that produces the
// binary and the path the image installs it at.
var fullHelpers = []struct {
	name, stage, source, dest string
}{
	{"synapse-ast", "ast-build-full", "/out/synapse-ast", "/usr/local/bin/synapse-ast"},
	{"helm", "iac-render", "/out/helm", "/usr/local/bin/helm"},
	{"kustomize", "iac-render", "/out/kustomize", "/usr/local/bin/kustomize"},
}

var (
	pinnedVersion = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
	sha256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// debianRelease names the Debian release an image tag is built on, or "" when the tag names none.
func debianRelease(base string) string {
	for _, release := range []string{"bullseye", "bookworm", "trixie", "forky"} {
		if strings.Contains(base, release) {
			return release
		}
	}
	return ""
}

// stageArgs returns the default value of every ARG a stage declares.
func stageArgs(stage dockerStage) map[string]string {
	args := map[string]string{}
	for _, instruction := range stage.instructions {
		rest, ok := strings.CutPrefix(instruction, "ARG ")
		if !ok {
			continue
		}
		name, value, _ := strings.Cut(strings.TrimSpace(rest), "=")
		args[name] = value
	}
	return args
}

func TestFullImageShipsItsAnalysisHelpers(t *testing.T) {
	stages := parseStages(t, "Dockerfile")
	full, ok := stages["full"]
	if !ok {
		t.Fatal("deploy/Dockerfile has no full target")
	}
	for _, helper := range fullHelpers {
		t.Run(helper.name, func(t *testing.T) {
			found := false
			for _, instruction := range full.instructions {
				m := copyFromPattern.FindStringSubmatch(instruction)
				if m == nil || m[3] != helper.dest {
					continue
				}
				found = true
				if m[1] != helper.stage || m[2] != helper.source {
					t.Errorf("full installs %s from %s:%s, want %s:%s", helper.dest, m[1], m[2], helper.stage, helper.source)
				}
			}
			if !found {
				t.Fatalf("full target does not install %s at %s", helper.name, helper.dest)
			}
			if _, ok := stages[helper.stage]; !ok {
				t.Fatalf("full copies %s from stage %q, which the Dockerfile does not define", helper.name, helper.stage)
			}
		})
	}

	env := ""
	for _, instruction := range full.instructions {
		if strings.HasPrefix(instruction, "ENV ") {
			env += " " + instruction
		}
	}
	if !strings.Contains(env, "SYNAPSE_AST_BIN=/usr/local/bin/synapse-ast") {
		t.Errorf("full target does not point SYNAPSE_AST_BIN at the helper it ships; ENV: %s", env)
	}
}

// TestFullASTHelperMatchesTheFullRuntime guards the glibc contract: synapse-ast is cgo-linked, and a
// binary built on a newer Debian release than the one it runs on does not start. The production helper
// stays on its own stage so the production target is unaffected by the full image.
func TestFullASTHelperMatchesTheFullRuntime(t *testing.T) {
	stages := parseStages(t, "Dockerfile")
	full, astFull, production := stages["full"], stages["ast-build-full"], stages["production"]
	want := debianRelease(full.base)
	if want == "" {
		t.Fatalf("cannot read the Debian release of the full base %q", full.base)
	}
	if got := debianRelease(astFull.base); got != want {
		t.Errorf("ast-build-full builds on %q (%s), but full runs on %q (%s)", got, astFull.base, want, full.base)
	}
	if !strings.Contains(strings.Join(astFull.instructions, "\n"), "CGO_ENABLED=1 go build -trimpath -o /out/synapse-ast ./cmd/synapse-ast") {
		t.Error("ast-build-full does not compile ./cmd/synapse-ast with cgo to /out/synapse-ast")
	}
	for _, instruction := range production.instructions {
		m := copyFromPattern.FindStringSubmatch(instruction)
		if m != nil && strings.HasSuffix(m[3], "/synapse-ast") && m[1] != "ast-build" {
			t.Errorf("production copies synapse-ast from %q; it must keep its own ast-build stage", m[1])
		}
	}
}

// TestIACRenderersArePinnedAndVerified requires an exact version and a published SHA-256 per
// architecture for each renderer, and a checksum verification before each archive is unpacked.
func TestIACRenderersArePinnedAndVerified(t *testing.T) {
	stage, ok := parseStages(t, "Dockerfile")["iac-render"]
	if !ok {
		t.Fatal("deploy/Dockerfile has no iac-render stage")
	}
	args := stageArgs(stage)
	run := ""
	for _, instruction := range stage.instructions {
		if strings.HasPrefix(instruction, "RUN ") && strings.Contains(instruction, "sha256sum") {
			run = instruction
		}
	}
	if run == "" {
		t.Fatal("iac-render has no RUN step that verifies checksums")
	}
	for _, tool := range []string{"HELM", "KUSTOMIZE"} {
		if v := args[tool+"_VERSION"]; !pinnedVersion.MatchString(v) {
			t.Errorf("%s_VERSION = %q, want an exact vX.Y.Z", tool, v)
		}
		for _, arch := range []string{"AMD64", "ARM64"} {
			if sum := args[tool+"_SHA256_"+arch]; !sha256Hex.MatchString(sum) {
				t.Errorf("%s_SHA256_%s = %q, want a 64-character SHA-256", tool, arch, sum)
			}
		}
	}
	for _, archive := range []string{"/tmp/helm.tar.gz", "/tmp/kustomize.tar.gz"} {
		verify := strings.Index(run, "  "+archive+"\" | sha256sum -c -")
		unpack := strings.Index(run, "tar -xzf "+archive)
		if verify < 0 {
			t.Errorf("iac-render does not verify %s with sha256sum -c", archive)
		}
		if unpack < 0 || (verify >= 0 && unpack < verify) {
			t.Errorf("iac-render unpacks %s before verifying it", archive)
		}
	}
}

func TestDebianRelease(t *testing.T) {
	for _, tc := range []struct{ base, want string }{
		{"debian:bookworm-slim", "bookworm"},
		{"golang:1.27.3-bookworm", "bookworm"},
		{"golang:1.27.3-trixie", "trixie"},
		{"debian:trixie-slim", "trixie"},
		{"golang:1.27.3-alpine", ""},
		{"gcr.io/distroless/static-debian12:nonroot", ""},
	} {
		if got := debianRelease(tc.base); got != tc.want {
			t.Errorf("debianRelease(%q) = %q, want %q", tc.base, got, tc.want)
		}
	}
}

// TestIACRenderTakesArchFromTheStage pins that iac-render picks the download architecture with
// iac-render-arch.sh, copied into the stage, and never falls back to a default such as
// ${TARGETARCH:-amd64}, which installs amd64 binaries on an arm64 image when the builder supplies no
// platform arguments.
func TestIACRenderTakesArchFromTheStage(t *testing.T) {
	stage, ok := parseStages(t, "Dockerfile")["iac-render"]
	if !ok {
		t.Fatal("deploy/Dockerfile has no iac-render stage")
	}
	copied, selects := false, false
	for _, instruction := range stage.instructions {
		if strings.Contains(instruction, "TARGETARCH:-") {
			t.Errorf("iac-render defaults TARGETARCH: %q", instruction)
		}
		if strings.HasPrefix(instruction, "COPY ") && strings.Contains(instruction, "deploy/iac-render-arch.sh /usr/local/bin/iac-render-arch") {
			copied = true
		}
		if strings.HasPrefix(instruction, "RUN ") && strings.Contains(instruction, `arch="$(sh /usr/local/bin/iac-render-arch)"`) {
			selects = true
		}
	}
	if !copied || !selects {
		t.Errorf("iac-render must copy and run iac-render-arch.sh to choose the architecture (copied=%v, run=%v)", copied, selects)
	}
}

// TestIACRenderArchScriptIsLF pins the build-context bytes of iac-render-arch.sh. The iac-render stage runs
// it with sh, and a checkout that converts it to CRLF fails there with "set: Illegal option -". The
// .gitattributes rule keeps a CRLF checkout from rewriting it, and the bytes are checked on every
// platform, Windows included, where the conversion would happen.
func TestIACRenderArchScriptIsLF(t *testing.T) {
	attrs, err := os.ReadFile(filepath.Join("..", ".gitattributes"))
	if err != nil {
		t.Fatal(err)
	}
	pinned := false
	for _, line := range strings.Split(string(attrs), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "deploy/iac-render-arch.sh" {
			continue
		}
		for _, attr := range fields[1:] {
			if attr == "eol=lf" {
				pinned = true
			}
		}
	}
	if !pinned {
		t.Error(".gitattributes must pin deploy/iac-render-arch.sh to eol=lf")
	}
	script, err := os.ReadFile("iac-render-arch.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), "\r") {
		t.Error("iac-render-arch.sh contains a carriage return; sh in the iac-render stage rejects it")
	}
	if !strings.HasPrefix(string(script), "#!/bin/sh\n") {
		t.Errorf("iac-render-arch.sh must start with an LF-terminated #!/bin/sh line, got %q", strings.SplitN(string(script), "\n", 2)[0])
	}
}

// TestIACRenderArchSelection runs iac-render-arch.sh against a stub dpkg for an absent, matching and
// mismatching TARGETARCH, and for an architecture without pinned checksums.
func TestIACRenderArchSelection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("iac-render-arch.sh is a POSIX sh script for the Linux build stage")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	script, err := filepath.Abs("iac-render-arch.sh")
	if err != nil {
		t.Fatal(err)
	}
	stub := t.TempDir()
	dpkg := "#!/bin/sh\n[ \"$1\" = --print-architecture ] || exit 2\nprintf '%s\\n' \"$STUB_DPKG_ARCH\"\n"
	if err := os.WriteFile(filepath.Join(stub, "dpkg"), []byte(dpkg), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, stage, target string
		targetSet           bool
		want                string // "" means the script must fail
	}{
		{name: "absent TARGETARCH on an arm64 stage", stage: "arm64", want: "arm64"},
		{name: "absent TARGETARCH on an amd64 stage", stage: "amd64", want: "amd64"},
		{name: "empty TARGETARCH on an arm64 stage", stage: "arm64", targetSet: true, want: "arm64"},
		{name: "explicit amd64", stage: "amd64", target: "amd64", targetSet: true, want: "amd64"},
		{name: "explicit arm64", stage: "arm64", target: "arm64", targetSet: true, want: "arm64"},
		{name: "TARGETARCH disagrees with the stage", stage: "arm64", target: "amd64", targetSet: true},
		{name: "no pinned checksum", stage: "riscv64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(sh, script)
			env := []string{"PATH=" + stub + string(os.PathListSeparator) + os.Getenv("PATH"), "STUB_DPKG_ARCH=" + tc.stage}
			if tc.targetSet {
				env = append(env, "TARGETARCH="+tc.target)
			}
			cmd.Env = env
			out, err := cmd.Output()
			if tc.want == "" {
				if err == nil {
					t.Fatalf("selected %q, want a build failure", strings.TrimSpace(string(out)))
				}
				return
			}
			if err != nil {
				t.Fatalf("selection failed: %v", err)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Fatalf("selected %q, want %q", got, tc.want)
			}
		})
	}
}
