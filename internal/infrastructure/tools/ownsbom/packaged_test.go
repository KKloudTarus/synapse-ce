package ownsbom

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensefile"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

type archiveMember struct{ name, text string }

func writePackageArchive(t *testing.T, dir, file string, members ...archiveMember) {
	t.Helper()
	var data bytes.Buffer
	if strings.HasSuffix(file, ".tgz") {
		g := gzip.NewWriter(&data)
		tarw := tar.NewWriter(g)
		for _, m := range members {
			if err := tarw.WriteHeader(&tar.Header{Name: m.name, Mode: 0600, Size: int64(len(m.text))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tarw.Write([]byte(m.text)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tarw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		z := zip.NewWriter(&data)
		for _, m := range members {
			w, err := z.Create(m.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(m.text)); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, file), data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func catalogPackages(t *testing.T, dir string) *sbom.SBOM {
	t.Helper()
	r, err := DefaultRegistryWith(RegistryOptions{MavenBuild: &MavenBuildConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := r.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

const (
	wheelInfo       = "blue_box-1.2.dist-info/METADATA"
	wheelHeader     = "Metadata-Version: 2.4\nName: Blue.Box\nVersion: 1.2\n"
	mavenDir        = "META-INF/maven/org.example/blue/"
	mavenProperties = "groupId=org.example\nartifactId=blue\nversion=1.2\n"
)

func TestPackagedDeclarations(t *testing.T) {
	for _, tc := range []struct {
		file, member, purl, name, license string
		entries                           []archiveMember
	}{
		{"blue.tgz", "package/package.json", "pkg:npm/%40org/blue@1.2", "@org/blue", "MIT OR ISC", []archiveMember{{"package/package.json", `{"name":"@org/blue","version":"1.2","license":"MIT OR ISC"}`}, {"package/other/package.json", `{"name":"extra","version":"1.2","license":"MIT"}`}}},
		{"empty.tgz", "package/package.json", "pkg:npm/blank@1.2", "blank", "", []archiveMember{{"package/package.json", `{"name":"blank","version":"1.2"}`}}},
		{"blue.jar", mavenDir + "pom.xml", "pkg:maven/org.example/blue@1.2", "org.example:blue", "MIT License", []archiveMember{{mavenDir + "pom.xml", "<project><licenses><license><name>MIT License</name></license></licenses></project>"}, {mavenDir + "pom.properties", mavenProperties}}},
		{"blank.jar", "", "pkg:maven/org.example/blue@1.2", "org.example:blue", "", []archiveMember{{mavenDir + "pom.properties", mavenProperties}}},
		{"blue.whl", wheelInfo, "pkg:pypi/blue-box@1.2", "blue-box", "MIT OR Apache-2.0", []archiveMember{{wheelInfo, wheelHeader + "License-Expression: MIT OR Apache-2.0\n\nLicense: bogus"}}},
		{"legacy.whl", wheelInfo, "pkg:pypi/blue-box@1.2", "blue-box", "MIT", []archiveMember{{wheelInfo, wheelHeader + "License: MIT\n"}}},
		{"blank.whl", wheelInfo, "pkg:pypi/blue-box@1.2", "blue-box", "", []archiveMember{{wheelInfo, wheelHeader + "Classifier: License :: BSD License\n\nLicense: MIT"}}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			writePackageArchive(t, dir, tc.file, tc.entries...)
			d := catalogPackages(t, dir)
			if len(d.Components) != 1 {
				t.Fatalf("components = %+v, warnings = %v", d.Components, d.Warnings)
			}
			c := d.Components[0]
			if c.Name != tc.name || c.Version != "1.2" || c.PURL != tc.purl {
				t.Fatalf("identity = %+v", c)
			}
			checkPackageExport(t, d, tc.license, tc.file+"!"+tc.member)
			if tc.license == "" {
				if len(c.Licenses) != 0 || c.UnknownReason != sbom.ReasonNoLicenseDeclared {
					t.Fatalf("missing declaration = %+v", c)
				}
				return
			}
			if len(c.Licenses) != 1 || c.Licenses[0].RawValue != tc.license || c.LicenseSource != sbom.LicenseSourceManifest {
				t.Fatalf("declaration = %+v", c)
			}
			want := sbom.LicenseEvidence{Value: tc.license, Source: sbom.LicenseSourceManifest, Path: tc.file + "!" + tc.member}
			if len(c.LicenseEvidence) != 1 || c.LicenseEvidence[0].Path != want.Path || c.LicenseEvidence[0].Value != want.Value || c.LicenseEvidence[0].Source != want.Source {
				t.Fatalf("evidence = %+v, want %+v", c.LicenseEvidence, want)
			}
		})
	}
}

func TestUnidentifiedArchives(t *testing.T) {
	for _, tc := range []struct {
		file, reason string
		entries      []archiveMember
	}{
		{"empty.jar", "empty", nil},
		{"no-manifest.whl", "metadata", []archiveMember{{"module.py", "pass"}}},
		{"indirect.tgz", "manifest", []archiveMember{{"other/package.json", `{"name":"other","version":"1.0","license":"MIT"}`}}},
		{"invalid-name.tgz", "identity", []archiveMember{{"package/package.json", `{"name":"@org/blue/other","version":"1.2","license":"MIT"}`}}},
		{"duplicate-key.tgz", "ambiguous", []archiveMember{{"package/package.json", `{"name":"a","name":"b","version":"1.0","license":"MIT"}`}}},
		{"duplicate.tgz", "ambiguous", []archiveMember{{"package/package.json", `{"name":"a","version":"1.0","license":"MIT"}`}, {"package/package.json", `{"name":"b","version":"1.0"}`}}},
		{"ambiguous.jar", "ambiguous", []archiveMember{{mavenDir + "pom.properties", mavenProperties}, {"META-INF/maven/com.other/blue/pom.properties", "groupId=com.other\nartifactId=blue\nversion=1.2\n"}, {"META-INF/MANIFEST.MF", "Bundle-License: MIT\n"}}},
		{"ambiguous.whl", "ambiguous", []archiveMember{{wheelInfo, wheelHeader + "License: MIT\n"}, {"other-1.dist-info/METADATA", "Name: other\nVersion: 1\n"}}},
		{"mismatch.whl", "identity", []archiveMember{{wheelInfo, "Name: blue_box\nVersion: 2.0\nLicense: MIT\n"}}},
		{"mismatch.jar", "identity", []archiveMember{{mavenDir + "pom.properties", mavenProperties}, {mavenDir + "pom.xml", "<project><version>2.0</version><licenses><license><name>ISC</name></license></licenses></project>"}}},
		{"oversize.whl", "limit", []archiveMember{{wheelInfo, wheelHeader + "License: MIT\n\n" + strings.Repeat("x", 1<<20)}}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			writePackageArchive(t, dir, tc.file, tc.entries...)
			d := catalogPackages(t, dir)
			if len(d.Components) != 0 || len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], tc.file) || !strings.Contains(d.Warnings[0], tc.reason) {
				t.Fatalf("components = %+v, warnings = %v", d.Components, d.Warnings)
			}
			if coverage := sbom.ComputeLicenseCoverage(d.Components); coverage.Total != 0 || coverage.Pct != 0 {
				t.Fatalf("unidentified archive implied license coverage %+v", coverage)
			}
		})
	}
}

// Check the same declaration before and after policy normalization.
func checkPackageExport(t *testing.T, doc *sbom.SBOM, raw, member string) {
	t.Helper()
	d := *doc
	d.Components = append([]sbom.Component(nil), doc.Components...)
	if _, err := license.New().Scan(context.Background(), &d); err != nil {
		t.Fatal(err)
	}
	encoded, err := sca.MarshalCycloneDX(&d, "packages", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Components []struct {
			PURL, Version, Name string
			Licenses            []struct {
				Expression string
				License    struct{ ID, Name string }
			}
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(encoded, &out); err != nil || len(out.Components) != 1 {
		t.Fatalf("export: %v %s", err, encoded)
	}
	c, got := doc.Components[0], out.Components[0]
	if got.PURL != c.PURL || got.Name != c.Name || got.Version != c.Version {
		t.Fatalf("exported identity %+v", got)
	}
	var evidence []sbom.LicenseEvidence
	for _, p := range got.Properties {
		if p.Name != "synapse:license:evidence" {
			continue
		}
		var e sbom.LicenseEvidence
		if err := json.Unmarshal([]byte(p.Value), &e); err != nil {
			t.Fatal(err)
		}
		evidence = append(evidence, e)
	}
	if raw == "" {
		if len(got.Licenses)+len(evidence) != 0 {
			t.Fatalf("fabricated declaration %+v", got)
		}
		return
	}
	if len(evidence) != 1 || evidence[0].Path != member || evidence[0].Value != raw || evidence[0].Source != sbom.LicenseSourceManifest || len(got.Licenses) != 1 {
		t.Fatalf("lost declaration %+v", got)
	}
	l := got.Licenses[0]
	if strings.Contains(raw, " OR ") {
		if l.Expression != raw {
			t.Fatalf("lost expression %+v", l)
		}
	} else if l.License.ID != "MIT" {
		t.Fatalf("expected MIT, got %+v", l)
	}
}

func TestPackageConflictAndVersionBinding(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "requirements.txt"), "blue-box==1.2\nblue-box==1.3\n")
	writePackageArchive(t, dir, "z.whl", archiveMember{wheelInfo, wheelHeader + "License-Expression: ISC\nLicense: MIT\n"})
	d := catalogPackages(t, dir)
	if len(d.Components) != 2 {
		t.Fatalf("components %+v", d.Components)
	}
	for _, c := range d.Components {
		switch c.Version {
		case "1.2":
			if c.LicenseConfidence != "review" || len(c.LicenseEvidence) != 2 || c.LicenseEvidence[0].Value != "ISC" || c.LicenseEvidence[1].Value != "MIT" {
				t.Fatalf("lost conflict %+v", c)
			}
		case "1.3":
			if len(c.Licenses)+len(c.LicenseEvidence) != 0 {
				t.Fatalf("wrong version %+v", c)
			}
		default:
			t.Fatalf("unexpected version %q", c.Version)
		}
	}
}

func TestPackageWarningsSurviveRepeatedScans(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "bad.whl"), "unsupported")
	r, err := DefaultRegistryWith(RegistryOptions{MavenBuild: &MavenBuildConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, cacheable, err := r.SBOMProducerIdentity(context.Background(), dir); err != nil || cacheable {
		t.Fatalf("package diagnostics would disappear on cache hit, err=%v", err)
	}
	for range 2 {
		d, err := r.Generate(context.Background(), dir)
		if err != nil || len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "unreadable package archive") || len(d.Components) > 0 {
			t.Fatalf("inventory = %+v, error = %v", d, err)
		}
	}
}

func TestPackageBundleEvidence(t *testing.T) {
	dir := t.TempDir()
	writePackageArchive(t, dir, "blue.jar",
		archiveMember{mavenDir + "pom.properties", mavenProperties},
		archiveMember{mavenDir + "pom.xml", "<project><licenses><license><name>MIT</name></license></licenses></project>"},
		archiveMember{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nBundle-License: Apach\r\n e-2.0\r\n\r\nName: unrelated\r\nBundle-License: ISC\r\n"})
	d := catalogPackages(t, dir)
	if len(d.Components) != 1 {
		t.Fatal(d.Components, d.Warnings)
	}
	c := d.Components[0]
	if c.LicenseConfidence != "review" || len(c.LicenseEvidence) != 2 || c.LicenseEvidence[0].Value != "MIT" || c.LicenseEvidence[1].Value != "Apache-2.0" || c.LicenseEvidence[1].Path != "blue.jar!META-INF/MANIFEST.MF" {
		t.Fatalf("wrong declaration: %+v", c)
	}
}

func TestPackageCorruptTarTrailer(t *testing.T) {
	dir := t.TempDir()
	writePackageArchive(t, dir, "blue.tgz", archiveMember{"package/package.json", `{"name":"blue","version":"1.2","license":"MIT"}`})
	file := filepath.Join(dir, "blue.tgz")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-8] ^= 1
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	d := catalogPackages(t, dir)
	if len(d.Components) != 0 || len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "unreadable") {
		t.Fatalf("accepted corrupt package %+v", d)
	}
}

func TestPackagedNoticeOwnership(t *testing.T) {
	for _, tc := range []struct{ file, value string }{
		{"blue.whl", wheelHeader},
		{"package/package.json", `{"name":"blue-box","version":"1.2"}`},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"package", "node_modules/blue-box"} {
				if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if strings.HasSuffix(tc.file, ".whl") {
				writePackageArchive(t, dir, tc.file, archiveMember{wheelInfo, tc.value})
			} else {
				mustWrite(t, filepath.Join(dir, tc.file), tc.value)
			}
			mustWrite(t, filepath.Join(dir, "node_modules/blue-box/package.json"), `{"name":"blue-box","version":"6.0.0"}`)
			mustWrite(t, filepath.Join(dir, "node_modules/blue-box/LICENSE"), "SPDX-License-Identifier: MIT\n")
			d := catalogPackages(t, dir)
			if len(d.Components) != 1 || d.Components[0].Version != "1.2" {
				t.Fatal(d.Components, d.Warnings)
			}
			if n := licensefile.New().Resolve(t.Context(), dir, d.Components); n != 0 || len(d.Components[0].Licenses) != 0 || len(d.Components[0].LicenseEvidence) != 0 {
				t.Fatal("unrelated package notice", d.Components)
			}
		})
	}
}

func TestPackagedWheelRespectsInstalledCatalog(t *testing.T) {
	p := packaged("pypi")
	for _, dir := range []string{"usr/lib/python3/", "app.whl-unpacked/", "usr/lib/python3/site-packages/"} {
		if p.MatchesPath(dir + wheelInfo) {
			t.Fatal("matched installed or staged copy", dir)
		}
	}
	for _, dir := range []string{"", "site-packages/"} {
		if !p.MatchesPath(dir + wheelInfo) {
			t.Fatal("missed wheel layout", dir)
		}
	}
}
