package advisory

import (
	"encoding/json"
	"reflect"
	"testing"
)

func fromDocument(document string, affected ...AffectedPackage) Advisory {
	return Advisory{ID: "CVE-2099-0001", Document: document, Summary: document, Affected: affected}
}

func rhelPackage(release, name string, end ...Event) AffectedPackage {
	return AffectedPackage{Ecosystem: "Red Hat:" + release, Package: name,
		Ranges: []Range{{Type: "ECOSYSTEM", Events: append([]Event{{Introduced: "0"}}, end...)}}}
}

// stored returns an advisory as a store returns it, without the fields that are not kept.
func stored(t *testing.T, a Advisory) Advisory {
	t.Helper()
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var out Advisory
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func packageNames(a Advisory) []string {
	out := []string{}
	for _, affected := range a.Affected {
		out = append(out, affected.Ecosystem+"/"+affected.Package)
	}
	return out
}

func TestJoinDocumentsKeepsEveryDocumentInAnyOrder(t *testing.T) {
	documents := []Advisory{
		fromDocument("RHSA-1", rhelPackage("9.9", "kernel", Event{Fixed: "5.14.0-1.el9"})),
		fromDocument("RHSA-2", rhelPackage("10.3", "kernel", Event{Fixed: "6.12.0-1.el10"})),
		fromDocument("RHSA-3", rhelPackage("9.4", "kernel", Event{Fixed: "5.14.0-0.el9"})),
	}
	var first Advisory
	for i, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 2, 0, 1}} {
		var record Advisory
		for _, index := range order {
			record = stored(t, JoinDocuments(record, documents[index]))
		}
		if i == 0 {
			first = record
			if want := []string{"Red Hat:10.3/kernel", "Red Hat:9.4/kernel", "Red Hat:9.9/kernel"}; !reflect.DeepEqual(packageNames(record), want) {
				t.Fatalf("packages = %v, want %v", packageNames(record), want)
			}
		} else if !reflect.DeepEqual(record, first) {
			t.Errorf("order %v gives %+v, want %+v", order, record, first)
		}
	}
}

func TestJoinDocumentsReplacesARevision(t *testing.T) {
	record := JoinDocuments(Advisory{}, fromDocument("RHSA-1", rhelPackage("9.9", "kernel"), rhelPackage("9.9", "perf")))
	record = JoinDocuments(stored(t, record), fromDocument("RHSA-2", rhelPackage("10.3", "kernel")))
	record = JoinDocuments(stored(t, record), fromDocument("RHSA-1", rhelPackage("9.9", "kernel")))
	if want := []string{"Red Hat:10.3/kernel", "Red Hat:9.9/kernel"}; !reflect.DeepEqual(packageNames(record), want) {
		t.Fatalf("packages = %v, want %v", packageNames(record), want)
	}
}

func TestJoinDocumentsReplacesARecordWithoutDocuments(t *testing.T) {
	legacy := Advisory{ID: "CVE-2099-0001", Affected: []AffectedPackage{rhelPackage("8.8", "kernel")}}
	incoming := fromDocument("RHSA-1", rhelPackage("9.9", "kernel"))
	if got := packageNames(JoinDocuments(legacy, incoming)); !reflect.DeepEqual(got, []string{"Red Hat:9.9/kernel"}) {
		t.Errorf("packages = %v", got)
	}
	// A feed without documents replaces its record, as before.
	plain := Advisory{ID: "CVE-2099-0001", Affected: []AffectedPackage{rhelPackage("9.4", "kernel")}}
	if got := JoinDocuments(JoinDocuments(Advisory{}, incoming), plain); !reflect.DeepEqual(got, plain) {
		t.Errorf("record = %+v, want %+v", got, plain)
	}
}

func TestSingleDocumentIsNotStoredTwice(t *testing.T) {
	record := JoinDocuments(Advisory{}, fromDocument("RHSA-1", rhelPackage("9.9", "kernel")))
	if len(record.Documents) != 1 || record.Documents[0].Advisory != nil {
		t.Fatalf("documents = %+v, want only the name", record.Documents)
	}
}

func TestWithoutDocument(t *testing.T) {
	record := JoinDocuments(Advisory{}, fromDocument("RHSA-1", rhelPackage("9.9", "kernel")))
	if _, left := record.WithoutDocument("RHSA-1"); left {
		t.Error("the only document was removed and something is left")
	}
	record = stored(t, JoinDocuments(record, fromDocument("RHSA-2", rhelPackage("10.3", "kernel"))))
	rest, left := record.WithoutDocument("RHSA-1")
	if !left || !reflect.DeepEqual(packageNames(rest), []string{"Red Hat:10.3/kernel"}) || rest.Summary != "RHSA-2" {
		t.Errorf("rest = %+v, left = %v", rest, left)
	}
	if _, left := (Advisory{ID: "CVE-2099-0001"}).WithoutDocument("RHSA-1"); left {
		t.Error("a record without documents has something left")
	}
}

// A wrong or outdated document must not hide what another one reports, in either order.
func TestJoinDocumentsKeepsEveryRange(t *testing.T) {
	low := fromDocument("RHSA-1", rhelPackage("9.4", "kernel", Event{Fixed: "5.14.0-400.el9_4"}))
	high := fromDocument("RHSA-2", rhelPackage("9.4", "kernel", Event{Fixed: "5.14.0-427.el9_4"}))
	for _, order := range [][2]Advisory{{low, high}, {high, low}} {
		record := JoinDocuments(JoinDocuments(Advisory{}, order[0]), order[1])
		for version, want := range map[string]bool{"5.14.0-399.el9_4": true, "5.14.0-410.el9_4": true, "5.14.0-427.el9_4": false} {
			if got, _ := record.Match("Red Hat:9.4", "kernel", version, ""); got != want {
				t.Errorf("%s first: %s affected = %v, want %v", order[0].Document, version, got, want)
			}
		}
	}
}

func TestJoinObservationIsVerifiedOnlyWithEveryDocument(t *testing.T) {
	read := func(document string, verified bool) Observation {
		return Observation{Advisory: fromDocument(document, rhelPackage("9.4", document)), SignatureVerified: verified}
	}
	var record Observation
	for i, step := range []struct {
		incoming Observation
		want     bool
	}{
		{read("RHSA-1", false), false},
		{read("RHSA-2", true), false},
		{read("RHSA-1", true), true},
		{read("RHSA-2", false), false},
	} {
		record.Advisory = stored(t, record.Advisory)
		if record = JoinObservation(record, step.incoming); record.SignatureVerified != step.want {
			t.Errorf("step %d: verified = %v, want %v", i, record.SignatureVerified, step.want)
		}
	}
}
