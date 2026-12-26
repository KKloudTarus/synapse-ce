package main

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Two services lock the same lodash version. Through the real CLI, the JSON inventory and the CycloneDX
// export both list the two lockfiles on one component, and the advisory on it is reported once.
func TestCLIListsEveryLockfileThatPinsAVersion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	osvSrv := fakeOSV(t)
	work := t.TempDir()
	project := filepath.Join(work, "repo")
	writeLodashProject(t, filepath.Join(project, "svc-b"))
	writeLodashProject(t, filepath.Join(project, "svc-a"))
	want := []string{
		filepath.Join(project, "svc-a", "package-lock.json"),
		filepath.Join(project, "svc-b", "package-lock.json"),
	}

	out, err := scanCommand(bin, work, project, osvSrv.URL).Output()
	if err != nil && !strings.Contains(err.Error(), "exit status") {
		t.Fatalf("scan --json: %v", err)
	}
	var report struct {
		SBOM struct {
			Components []struct {
				Name      string
				Version   string
				Location  string
				Locations []string
			}
		} `json:"sbom"`
		Findings []struct {
			Title string `json:"title"`
			Kind  string `json:"kind"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json: %v\n%s", err, out)
	}
	lodash := 0
	for _, c := range report.SBOM.Components {
		if c.Name != "lodash" {
			continue
		}
		lodash++
		if !reflect.DeepEqual(c.Locations, want) {
			t.Fatalf("lodash locations = %v, want %v", c.Locations, want)
		}
	}
	if lodash != 1 {
		t.Fatalf("lodash components = %d, want 1", lodash)
	}
	advisories := 0
	for _, f := range report.Findings {
		if strings.Contains(f.Title, "CVE-2021-23337") || strings.Contains(f.Title, "GHSA-35jh-r3h4-6jhm") || strings.Contains(strings.ToLower(f.Title), "command injection in lodash") {
			advisories++
		}
	}
	if advisories != 1 {
		t.Fatalf("lodash advisory findings = %d, want 1: %+v", advisories, report.Findings)
	}

	cmd := scanCommand(bin, work, project, osvSrv.URL)
	cmd.Args = []string{bin, "scan", project, "--sbom"}
	sbomOut, err := cmd.Output()
	if err != nil && !strings.Contains(err.Error(), "exit status") {
		t.Fatalf("scan --sbom: %v", err)
	}
	var bom struct {
		Components []struct {
			Name     string `json:"name"`
			Evidence *struct {
				Occurrences []struct {
					Location string `json:"location"`
				} `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(sbomOut, &bom); err != nil {
		t.Fatalf("decode CycloneDX: %v\n%s", err, sbomOut)
	}
	exported := 0
	for _, c := range bom.Components {
		if c.Name != "lodash" {
			continue
		}
		exported++
		var got []string
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				got = append(got, o.Location)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("CycloneDX lodash occurrences = %v, want %v", got, want)
		}
	}
	if exported != 1 {
		t.Fatalf("CycloneDX lodash components = %d, want 1", exported)
	}
}
