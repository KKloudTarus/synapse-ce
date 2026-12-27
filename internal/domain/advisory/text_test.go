package advisory

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func nulTestRecord() ObservationRecord {
	return ObservationRecord{Observation: Observation{SourceID: "source", RecordID: "CVE-2099-0001", Advisory: Advisory{
		ID: "CVE-2099-0001", Aliases: []string{"GHSA-1"}, Summary: "summary", CWEs: []string{"CWE-1"}, References: []string{"https://a.example"},
		Affected: []AffectedPackage{{Ecosystem: "npm", Package: "flask", Versions: []string{"1.0"}, FixedVersion: "2.0",
			Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "2.0"}}}}}},
	}}}
}

// A NUL character in a reference does not cost the record, and the caller keeps its own values.
func TestNormalizeReplacesNULInDescriptiveText(t *testing.T) {
	record := nulTestRecord()
	a := &record.Observation.Advisory
	a.Summary, a.CVSSVector, record.RawReference = "a\xffb", "v\x00", "r\x00"
	a.CWEs, a.References = []string{"CWE-1\x00"}, []string{"https://a.example/\x00"}
	normalized, err := record.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	got := normalized.Observation.Advisory
	if got.Summary != "a\uFFFDb" || got.CVSSVector != "v\uFFFD" || normalized.RawReference != "r\uFFFD" ||
		!reflect.DeepEqual(got.Aliases, []string{"GHSA-1"}) || !reflect.DeepEqual(got.CWEs, []string{"CWE-1\uFFFD"}) ||
		!reflect.DeepEqual(got.References, []string{"https://a.example/\uFFFD"}) || len(got.Affected) != 1 {
		t.Errorf("normalized %+v", normalized)
	}
	if a.CWEs[0] != "CWE-1\x00" || a.References[0] != "https://a.example/\x00" {
		t.Errorf("the input changed: %+v", *a)
	}
}

func TestNormalizeRefusesAnUnstorableIdentifier(t *testing.T) {
	long := strings.Repeat("x", 3000)
	for name, set := range map[string]func(r *ObservationRecord, text string){
		"source": func(r *ObservationRecord, text string) { r.Observation.SourceID += text },
		"record": func(r *ObservationRecord, text string) { r.Observation.RecordID += text },
		"id":     func(r *ObservationRecord, text string) { r.Observation.Advisory.ID += text },
		"alias": func(r *ObservationRecord, text string) {
			r.Observation.Advisory.Aliases = append(r.Observation.Advisory.Aliases, text)
		},
		"nested alias": func(r *ObservationRecord, text string) {
			r.Observation.Advisory.Documents = []DocumentAdvisory{{Document: "D", Advisory: &Advisory{Aliases: []string{text}}}}
		},
		"ecosystem": func(r *ObservationRecord, text string) { r.Observation.Advisory.Affected[0].Ecosystem += text },
		"package":   func(r *ObservationRecord, text string) { r.Observation.Advisory.Affected[0].Package += text },
		"cpe": func(r *ObservationRecord, text string) {
			r.Observation.Advisory.CPEs = []CPEMatch{{Criteria: "cpe:2.3:a:x" + text}}
		},
		"version": func(r *ObservationRecord, text string) { r.Observation.Advisory.Affected[0].Versions[0] += text },
		"range": func(r *ObservationRecord, text string) {
			r.Observation.Advisory.Affected[0].Ranges[0].Events[1].Fixed += text
		},
	} {
		for _, text := range []string{"\x00", "\xff", long} {
			record := nulTestRecord()
			set(&record, text)
			_, err := record.Normalize()
			if text == long && (name == "version" || name == "range") { // not in an index
				if err != nil {
					t.Errorf("long %s: err = %v", name, err)
				}
			} else if !errors.Is(err, ErrUnstorableText) || !errors.Is(err, shared.ErrValidation) {
				t.Errorf("%s with %.4q: err = %v", name, text, err)
			}
		}
	}
	// The letters of the escape are ordinary text.
	record := nulTestRecord()
	for _, name := range []string{`a\u0000`, `a\ufffd`, "a\uFFFD"} {
		record.Observation.Advisory.Affected[0].Package = name
		if _, err := record.Normalize(); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestEncodesNUL(t *testing.T) {
	for document, want := range map[string]bool{
		`""`: false, `"\u0000"`: true, `"\\u0000"`: false, `"\\\u0000"`: true, `"\\u0000\u0000"`: true, `"\u0001"`: false,
	} {
		if got := encodesNUL([]byte(document)); got != want {
			t.Errorf("encodesNUL(%s) = %v", document, got)
		}
	}
}

// A record can hold what several documents say. Their texts are cleaned too, and the caller keeps its own values.
func TestNormalizeReplacesInvalidUTF8InDocuments(t *testing.T) {
	first, second := nulTestRecord().Observation.Advisory, nulTestRecord().Observation.Advisory
	first.Document, second.Document, second.Summary, second.Aliases = "D-1", "D-2", "a\xffb", []string{"GHSA-2"}
	record := nulTestRecord()
	record.Observation.Advisory = JoinAll([]Advisory{first, second})
	normalized, err := record.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if got := normalized.Observation.Advisory.Documents[1].Advisory; got.Summary != "a\uFFFDb" || !reflect.DeepEqual(got.Aliases, []string{"GHSA-2"}) {
		t.Errorf("normalized %+v", got)
	}
	if kept := record.Observation.Advisory.Documents[1].Advisory; kept.Summary != "a\xffb" || kept.Aliases[0] != "GHSA-2" {
		t.Errorf("the input changed: %+v", kept)
	}
}

func TestNormalizeKeepsABlockWithoutAUsableArchitecture(t *testing.T) {
	record := nulTestRecord()
	record.Observation.Advisory.Affected[0].Architectures = []string{" "}
	normalized, err := record.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if got := normalized.Observation.Advisory.Affected; len(got) != 1 || ArchitectureApplies(got[0].Architectures, "x86_64") {
		t.Errorf("affected %+v", got)
	}
}

// Some aliases grow in bytes when converted to upper case.
func TestNormalizeRefusesOversizedUppercaseAlias(t *testing.T) {
	r := nulTestRecord()
	r.Observation.Advisory.Aliases = []string{strings.Repeat("ȿ", 200)}
	if _, err := r.Normalize(); !errors.Is(err, ErrUnstorableText) {
		t.Fatalf("oversized normalized alias: %v", err)
	}
}

func TestNormalizeKeepsARecordWithOtherUnstorableTexts(t *testing.T) {
	record := nulTestRecord()
	a := &record.Observation.Advisory
	a.Summary = "a\xffb"
	normalized, err := record.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	got := normalized.Observation.Advisory
	if got.Summary != "a\uFFFDb" || !reflect.DeepEqual(got.Aliases, []string{"GHSA-1"}) || len(got.Affected) != 1 || len(a.Aliases) != 1 {
		t.Errorf("normalized %+v, input %+v", got, *a)
	}
}
