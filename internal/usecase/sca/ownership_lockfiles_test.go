package sca

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ownershipcapture"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

const ownershipMinimistIntegrity = "sha512-FM9nNUYrRBAELZQT3xeZQ7fmMOBg6nWNmJKTcgsJeaLstP/UbvMxqb39pjHt9Jw6l6XLpIpt9Tke0i/xUxMiGq0=="

// Two services lock the same package version. Ownership routes a vulnerability in it to the lockfile of
// each service, not only to the lockfile the producer walked first.
func TestOwnershipRoutesToEveryLockfileThatPinsTheVersion(t *testing.T) {
	npmLock := func(service string) string {
		return `{"name":"` + service + `","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
			`"":{"name":"` + service + `","version":"1.0.0","dependencies":{"minimist":"1.2.5"}},` +
			`"node_modules/minimist":{"version":"1.2.5","integrity":"` + ownershipMinimistIntegrity + `"}}}`
	}
	bunLock := func(service string) string {
		return `{"lockfileVersion": 1, "workspaces": {"": {"name": "` + service + `", "dependencies": {"minimist": "1.2.5"}}},` +
			` "packages": {"minimist": ["minimist@1.2.5", "", {}, "` + ownershipMinimistIntegrity + `"]}}`
	}
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			name: "npm",
			files: map[string]string{
				"svc-a/package-lock.json": npmLock("svc-a"),
				"svc-b/package-lock.json": npmLock("svc-b"),
			},
			want: []string{"svc-a/package-lock.json", "svc-b/package-lock.json"},
		},
		{
			name: "bun with a root lock",
			files: map[string]string{
				"bun.lock":       bunLock("root"),
				"svc-a/bun.lock": bunLock("svc-a"),
				"svc-b/bun.lock": bunLock("svc-b"),
			},
			want: []string{"bun.lock", "svc-a/bun.lock", "svc-b/bun.lock"},
		},
	}
	reg, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range tc.files {
				full := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			doc, err := reg.Generate(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, c := range doc.Components {
				if c.Name == "minimist" {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("minimist components = %d, want 1", count)
			}
			svc := &Service{ownershipReader: ownershipcapture.New(nil)}
			evidence := svc.ownershipManifestPaths(root, newOwnershipManifestIndex(doc), vulnerability.Vulnerability{Component: "minimist", Version: "1.2.5", PackagePURL: "pkg:npm/minimist@1.2.5"})
			if evidence.Invalid {
				t.Fatalf("evidence invalid: %+v", evidence)
			}
			for _, path := range tc.want {
				if !slices.Contains(evidence.Paths, path) {
					t.Fatalf("ownership paths %v miss %s", evidence.Paths, path)
				}
			}
		})
	}
}

// Only a manifest's synthetic parent is exempt from the known-half rule. An introducer that is neither a
// component nor a project root still makes the evidence invalid.
func TestOwnershipStillRefusesAnUnknownIntroducer(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"svc-a/package-lock.json", "svc-b/package-lock.json"} {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const purl = "pkg:npm/minimist@1.2.5"
	component := sbom.Component{Name: "minimist", Version: "1.2.5", PURL: purl, Location: "svc-a/package-lock.json", Locations: []string{"svc-a/package-lock.json", "svc-b/package-lock.json"}}
	v := vulnerability.Vulnerability{Component: "minimist", Version: "1.2.5", PackagePURL: purl}
	svc := &Service{ownershipReader: ownershipcapture.New(nil)}
	roots := &sbom.SBOM{Components: []sbom.Component{component}, Dependencies: []sbom.Dependency{
		{Ref: "svc-a@1.0.0", DependsOn: []string{purl}, ProjectRoot: true},
		{Ref: "svc-b@1.0.0", DependsOn: []string{purl}, ProjectRoot: true},
	}}
	if got := svc.ownershipManifestPaths(root, newOwnershipManifestIndex(roots), v); got.Invalid || len(got.Paths) != 2 {
		t.Fatalf("project roots: %+v", got)
	}
	unknown := &sbom.SBOM{Components: []sbom.Component{component}, Dependencies: []sbom.Dependency{
		{Ref: "svc-a@1.0.0", DependsOn: []string{purl}, ProjectRoot: true},
		{Ref: "pkg:npm/unknown@1.0.0", DependsOn: []string{purl}},
	}}
	if got := svc.ownershipManifestPaths(root, newOwnershipManifestIndex(unknown), v); !got.Invalid {
		t.Fatalf("unknown introducer accepted: %+v", got)
	}
}
