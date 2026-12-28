package ownadvisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

func TestCSAFInvalidTextInRecord(t *testing.T) {
	const good = "CVE-2099-0001"
	base := revisionDocument("n", "r", 1, good)
	for _, tc := range []struct {
		name, from, to string
		reject         bool
	}{
		{"id", good, good + "\xff", true},
		{"package", "/kernel@", "/kernel\xff@", true},
		{"version", "@5.14", "@5.14\xff", true},
		{"encoded package", "/kernel@", "/kernel%ff@", true},
		{"encoded version", "@5.14", "@5.14%ff", true},
		{"half surrogate in id", good, good + `\ud83d`, true},
		{"half surrogate in package", "/kernel@", `/kernel\uDE00@`, true},
		{"surrogate pair", "/kernel@", `/kernel\ud83d\ude00@`, false},
		{"escaped replacement", "/kernel@", `/kernel\ufffd@`, false},
		{"NUL in title", `"title":"kernel"`, `"title":"a\u0000b"`, true},
		{"title", `"title":"kernel"`, `"title":"kernel` + "\xff" + `"`, false},
		{"literal replacement", "/kernel@", "/kernel\uFFFD@", false},
		{"invalid alias", `"cve":`, `"ids":[{"text":"GHSA-` + "\xff" + `"}],"cve":`, true},
		{"alias", `"cve":`, `"ids":[{"text":"` + strings.Repeat("x", 1000) + `"}],"cve":`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(base, tc.from, tc.to, 1)
			items, _, _, err := ParseCSAFCounted([]byte(data))
			if err != nil || len(items) != 1 || len(items[0].Affected) == 0 {
				t.Fatalf("parse: %v count %d", err, len(items))
			}
			a := items[0]
			record := advisory.ObservationRecord{Observation: advisory.Observation{SourceID: "source", SourceType: "csaf", RecordID: a.ID, Advisory: a}}
			result, err := record.Normalize()
			if errors.Is(err, advisory.ErrUnstorableText) != tc.reject || !tc.reject && err != nil {
				t.Errorf("parsed %q %q %q / %d aliases: %v", a.ID, a.Affected[0].Package, a.Affected[0].FixedVersion, len(a.Aliases), err)
			}
			if tc.name == "title" && result.Observation.Advisory.Summary != "kernel\uFFFD" {
				t.Errorf("summary %q", result.Observation.Advisory.Summary)
			}
		})
	}
}

// Skipping an invalid inert record cannot clear that CVE, or prove that a
// different CVE has disappeared. Both API and directory imports share this tracker.
func TestCSAFInvalidEntryCannotRetractEarlierListing(t *testing.T) {
	const cve, other, doc = "CVE-2099-0001", "CVE-2099-0002", `"n" "r"`
	for name, field := range map[string]string{"title": `"title":"bad\u0000title"`, "oversized alias": `"ids":[{"text":"` + strings.Repeat("x", 1000) + `"}]`, "invalid alias": `"ids":[{"text":"a\u0000b"}]`} {
		t.Run(name, func(t *testing.T) {
			data := strings.Replace(revisionDocument("n", "r", 2, cve), `"cve":`, field+`,"cve":`, 1)
			data = strings.Replace(data, `"fixed":`, `"known_not_affected":`, 1)
			items, err := ParseCSAF([]byte(data))
			if err != nil || len(items) != 1 || len(items[0].Affected) != 0 {
				t.Fatalf("inert record: %+v, %v", items, err)
			}
			tracker := NewCSAFRevisions(recordsOf(doc, 1, cve, other))
			listed, _, omitted := tracker.PrepareRevision([]byte(data), items, true)
			if len(listed) != 1 || len(omitted) != 0 || len(tracker.Records()[doc]) != 2 || !tracker.Records()[doc][0].Released.Equal(time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("tracked %+v, listed %d, omitted %v", tracker.Records(), len(listed), omitted)
			}
			if snapshot, err := ParseCSAFSnapshot([][]byte{[]byte(data)}); !errors.Is(err, advisory.ErrUnstorableText) || len(snapshot) != 0 {
				t.Errorf("snapshot accepted %s: %v", name, err)
			}
			dir := t.TempDir()
			writeFile(t, dir, "bad.json", data)
			feed := NewCSAFDirFeed(dir)
			feed.SetDocumentRecords(recordsOf(doc, 1, cve, other))
			feed.OnInert(func(context.Context, string, string) error {
				t.Error("invalid entry triggered a retraction")
				return nil
			})
			skipped, err := feed.Each(t.Context(), func(advisory.Advisory) error { t.Error("unexpected delivery"); return nil })
			if err != nil || skipped != 1 {
				t.Fatalf("skipped=%d err=%v", skipped, err)
			}
		})
	}
}

// Joining before validation can hide a bad title or attach a bad alias to a
// valid sibling. Either order must keep the usable entry and count the other.
func TestCSAFInvalidSiblingOfRepeatedCVE(t *testing.T) {
	const id, other, document = "CVE-2099-0001", "CVE-2099-0002", `"n" "r"`
	const good = `{"cve":"CVE-2099-0001","title":"good","product_status":{"known_affected":["good"]}}`
	for _, tc := range []struct{ name, field, product string }{
		{"title", `"title":"bad\u0000title",`, "django:2.0"},
		{"alias", `"ids":[{"text":"` + strings.Repeat("x", 513) + `"}],`, "django:2.0"},
		{"oversized package", "", strings.Repeat("x", 1025) + ":2.0"},
		{"NUL package", "", `djan\u0000go:2.0`},
		{"invalid version", "", "django:2.0\xff"},
	} {
		bad := `{"cve":"CVE-2099-0001",` + tc.field + `"product_status":{"known_affected":["bad"]}}`
		for order, entries := range map[string]string{"first": bad + "," + good, "last": good + "," + bad} {
			t.Run(tc.name+"/"+order, func(t *testing.T) {
				data := `{"document":{"publisher":{"namespace":"n"},"tracking":{"id":"r","current_release_date":"2019-01-02T00:00:00Z"}},
 "product_tree":{"full_product_names":[
 {"product_id":"good","product_identification_helper":{"cpe":"cpe:2.3:a:x:flask:1.0:*:*:*:*:python:*:*"}},
 {"product_id":"bad","product_identification_helper":{"cpe":"cpe:2.3:a:x:` + tc.product + `:*:*:*:*:python:*:*"}}]},
 "vulnerabilities":[` + entries + `]}`
				if result, err := ParseCSAFSnapshot([][]byte{[]byte(data)}); !errors.Is(err, advisory.ErrUnstorableText) || len(result) != 0 {
					t.Errorf("snapshot count=%d err=%v", len(result), err)
				}
				dir := t.TempDir()
				writeFile(t, dir, "repeated.json", data)
				feed := NewCSAFDirFeed(dir)
				feed.SetDocumentRecords(recordsOf(document, 1, id, other))
				feed.OnInert(func(context.Context, string, string) error {
					t.Error("invalid revision retracted a record")
					return nil
				})
				accepted, invalid := 0, 0
				skipped, err := feed.Each(t.Context(), func(a advisory.Advisory) error {
					record := advisory.ObservationRecord{Observation: advisory.Observation{SourceID: "source", SourceType: "csaf", RecordID: a.ID, Advisory: a}}
					if _, err := record.Normalize(); errors.Is(err, advisory.ErrUnstorableText) {
						invalid++
						return nil
					} else if err != nil {
						return err
					}
					accepted++
					if a.Summary != "good" || len(a.Affected) != 1 || a.Affected[0].Package != "flask" {
						t.Errorf("valid sibling gained invalid data: %+v", a.Affected)
					}
					return nil
				})
				if err != nil || accepted != 1 || invalid+skipped != 1 {
					t.Errorf("accepted=%d invalid=%d skipped=%d err=%v", accepted, invalid, skipped, err)
				}
			})
		}
	}
}

func TestMarkInvalidText(t *testing.T) {
	for text, want := range map[string]string{
		`a`:                    "a",
		"a\xffb":               "a\x00b",
		"\xe2\x82":             "\x00\x00", // cut off
		"\uFFFD":               "\uFFFD",
		`\ufffd`:               "\uFFFD",
		"\u00e9\U0001F600\xff": "\u00e9\U0001F600\x00",
		`\ud83d\ude00`:         "\U0001F600",
		`\uD83D\uDE00\ud83d`:   "\U0001F600\x00",
		`\ud83d\ud83d\ude00`:   "\x00\U0001F600",
		`\ude00\ud83dx`:        "\x00\x00x",
		`\ud83d\u0041`:         "\x00A",
		`\\ud83d`:              `\ud83d`, // an escaped backslash before ordinary letters
		`\\\ud83d`:             "\\\x00",
		"\\\\u0000\xff":        `\u0000` + "\x00",
	} {
		marked, damaged := markInvalidText([]byte(`"` + text + `"`))
		var got string
		if err := json.Unmarshal(marked, &got); err != nil || got != want || damaged != strings.Contains(want, "\x00") {
			t.Errorf("%q = %q, damaged = %v, err = %v, want %q", text, got, damaged, err, want)
		}
	}
	// What is not JSON stays so.
	for _, document := range []string{"\xff", "\"\\\xff\"", "\"\\\xc3\xa9\"", "\"\\u12\xff\"", "{\xff}", `"\ud8"`, `"\ud83d\u12"`} {
		marked, _ := markInvalidText([]byte(document))
		if json.Valid(marked) {
			t.Errorf("%q became %q", document, marked)
		}
	}
}

// Damage in any part of the identity of a product can make the parser drop it or read another package, version or
// epoch. The entry is refused, whatever else it lists, and neither its CVE nor another one is retracted.
func TestCSAFDamagedProductRefusesItsEntry(t *testing.T) {
	const cve, other, document = "CVE-2099-0001", "CVE-2099-0002", `"n" "r"`
	const rpm = "pkg:rpm/redhat/openssl@3.0.7-1.el9?arch=x86_64&epoch=1"
	const cpe = "cpe:2.3:a:x:flask:1.0:*:*:*:*:python:*:*"
	build := func(rpm, cpe, pypi, reference, category, platform, status string) string {
		return `{"document":{"publisher":{"namespace":"n"},"tracking":{"id":"r","current_release_date":"2019-01-02T00:00:00Z"}},"product_tree":{"full_product_names":[
			{"product_id":"os","name":"` + platform + `","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9"}},
			{"product_id":"rpm","product_identification_helper":{"purl":"` + rpm + `"}},
			{"product_id":"cpe","product_identification_helper":{"cpe":"` + cpe + `"}},
			{"product_id":"pypi","product_identification_helper":{"purl":"` + pypi + `"}},
			{"product_id":"good","name":"caf\u00e9","product_identification_helper":{"purl":"pkg:npm/good@1.0"}}],
			"relationships":[{"category":"` + category + `","product_reference":"rpm","relates_to_product_reference":"os","full_product_name":{"product_id":"os:rpm"}}]},
			"vulnerabilities":[{"cve":"` + cve + `","product_status":{"known_affected":["good"],"` + status + `":["` + reference + `"]}}]}`
	}
	const component = "default_component_of"
	for name, test := range map[string]struct {
		data   string
		refuse bool
	}{
		"valid rpm":            {build(rpm, cpe, "pkg:pypi/django@1.0", "os:rpm", component, "RHEL 9", "fixed"), false},
		"valid cpe":            {build(rpm, cpe, "pkg:pypi/django@1.0", "cpe", component, "RHEL 9", "first_affected"), false},
		"damage elsewhere":     {build(rpm, "cpe:2.3:a:x:fl\xffask:1.0:*:*:*:*:python:*:*", "pkg:pypi/fl%ffask@1.0", "os:rpm", component, "RHEL 9", "fixed"), false},
		"escaped replacement":  {build(rpm, cpe, "pkg:pypi/fl%EF%BF%BDask@1.0?x=%zz", "pypi", component, "RHEL 9", "last_affected"), false},
		"long cpe":             {build(rpm, "cpe:2.3:a:x:flask:"+strings.Repeat("1", maxCSAFProductText)+":*:*:*:*:python:*:*", "", "cpe", component, "RHEL 9", "last_affected"), true},
		"long rpm":             {build(rpm+"&x="+strings.Repeat("1", maxCSAFProductText), cpe, "", "os:rpm", component, "RHEL 9", "fixed"), true},
		"long platform name":   {build(rpm, cpe, "", "os:rpm", component, strings.Repeat("9", maxCSAFProductText+1), "fixed"), true},
		"rpm namespace":        {build(strings.Replace(rpm, "redhat", "red\xffat", 1), cpe, "", "os:rpm", component, "RHEL 9", "fixed"), true},
		"rpm release":          {build(strings.Replace(rpm, "el9", "el9%ff2", 1), cpe, "", "os:rpm", component, "RHEL 9", "fixed"), true},
		"rpm separator":        {build(strings.Replace(rpm, "&", "\xff", 1), cpe, "", "os:rpm", component, "RHEL 9", "fixed"), true},
		"rpm epoch":            {build(strings.Replace(rpm, "epoch", "epo\xffh", 1), cpe, "", "os:rpm", component, "RHEL 9", "fixed"), true},
		"rpm architecture":     {build(strings.Replace(rpm, "x86_64", "s%00c", 1), cpe, "", "os:rpm", component, "RHEL 9", "fixed"), true},
		"cpe target":           {build(rpm, strings.Replace(cpe, "python", "pyth\xffn", 1), "", "cpe", component, "RHEL 9", "known_not_affected"), true},
		"cpe separator":        {build(rpm, strings.Replace(cpe, "flask:", "flask\xff", 1), "", "cpe", component, "RHEL 9", "first_fixed"), true},
		"pypi type":            {build(rpm, cpe, "pkg:pyp\xff/flask@1.0", "pypi", component, "RHEL 9", "last_affected"), true},
		"pypi name":            {build(rpm, cpe, "pkg:pypi/Fl%ffask@1.0", "pypi", component, "RHEL 9", "last_affected"), true},
		"pypi with bad escape": {build(rpm, cpe, "pkg:pypi/Fl%ffask@1.0?x=%zz", "pypi", component, "RHEL 9", "last_affected"), true},
		"reference":            {build(rpm, cpe, "", "caf\xff", component, "RHEL 9", "last_affected"), true},
		"undefined, intact":    {build(rpm, cpe, "", "missing", component, "RHEL 9", "last_affected"), false},
		"category":             {build(rpm, cpe, "", "os:rpm", component+"\xff", "RHEL 9", "fixed"), true},
		"platform name":        {build(rpm, cpe, "", "os:rpm", component, "RHEL 9.\xff", "fixed"), true},
	} {
		t.Run(name, func(t *testing.T) {
			items, _, withoutCVE, err := ParseCSAFCounted([]byte(test.data))
			if err != nil || withoutCVE != 0 || len(items) != 1 {
				t.Fatalf("%d items, %d without a CVE, err = %v", len(items), withoutCVE, err)
			}
			record := advisory.ObservationRecord{Observation: advisory.Observation{SourceID: "source", SourceType: "csaf", RecordID: cve, Advisory: items[0]}}
			if _, err := record.Normalize(); errors.Is(err, advisory.ErrUnstorableText) != test.refuse || !test.refuse && err != nil {
				t.Errorf("%+v: %v", items[0].Affected, err)
			}
			if _, err := ParseCSAFSnapshot([][]byte{[]byte(test.data)}); errors.Is(err, advisory.ErrUnstorableText) != test.refuse || !test.refuse && err != nil {
				t.Errorf("snapshot: %v", err)
			}
			_, _, omitted := NewCSAFRevisions(recordsOf(document, 1, cve, other)).PrepareRevision([]byte(test.data), items, true)
			if damaged := test.refuse || name == "damage elsewhere"; damaged != (len(omitted) == 0) {
				t.Errorf("omitted %v", omitted)
			}
		})
	}
}

// Damage refuses only the entries that it can change. Text that the parser does not read, or that only describes,
// changes nothing.
func TestCSAFDamageElsewhereKeepsAnInertEntry(t *testing.T) {
	const entry = `{"document":{"notes":[{"text":"note"}]},"product_tree":{"full_product_names":[
		{"product_id":"p","product_identification_helper":{"purl":"pkg:npm/a@1.0"}},{"product_id":"q","product_identification_helper":{"purl":"pkg:npm/b@1.0"}}]},
		"vulnerabilities":[{"cve":"CVE-2099-0001","title":"title","product_status":{"known_not_affected":["p"]}}]}`
	for name, test := range map[string]struct {
		from, to string
		inert    bool
	}{
		"intact": {"note", "note", true}, "note": {`"note"`, `"\ud83d"`, true}, "title": {"title\",\"pro", "\xff\",\"pro", true}, "other product": {"npm/b", "npm/\xff", true}, "this product": {"npm/a", "npm/\xff", false},
	} {
		data := strings.Replace(entry, test.from, test.to, 1)
		items, err := ParseCSAF([]byte(data))
		if err != nil || len(items) != 1 || (len(items[0].Affected) == 0) != test.inert {
			t.Errorf("%s: %+v, %v", name, items, err)
		}
	}
}

// Each byte of a document is damaged in turn. Whatever the parser then reads differently must be refused, and nothing
// may be retracted.
func TestCSAFDamagedByteIsNeverSilent(t *testing.T) {
	const cve, other, dropped, document = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004", `"n" "r"`
	const intact = `{"document":{"title":"t","publisher":{"namespace":"n"},"tracking":{"id":"r","current_release_date":"2019-01-02T00:00:00Z"},"notes":[{"text":"x"}]},
"product_tree":{"branches":[{"category":"product_name","name":"RHEL 9","product":{"product_id":"os","name":"RHEL 9","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:9::baseos"}}}],
"full_product_names":[{"product_id":"rpm","product_identification_helper":{"purl":"pkg:rpm/redhat/openssl@3.0.7-1.el9?arch=x86_64&epoch=1"}},
{"product_id":"a","product_identification_helper":{"cpe":"cpe:2.3:a:x:flask:*:*:*:*:*:python:*:*"}},
{"product_id":"b","product_identification_helper":{"cpe":"cpe:2.3:a:x:flask:2.0:*:*:*:*:python:*:*"}},
{"product_id":"c","product_identification_helper":{"purl":"pkg:npm/left@1.0"}}],
"relationships":[{"category":"default_component_of","product_reference":"rpm","relates_to_product_reference":"os","full_product_name":{"product_id":"os:rpm"}}]},
"vulnerabilities":[{"cve":"CVE-2099-0001","title":"one","scores":[{"cvss_v3":{"baseScore":7.5,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}],"ids":[{"text":"GHSA-1"}],"product_status":{"known_affected":["a","c"],"fixed":["os:rpm"]},"remediations":[{"category":"vendor_fix","product_ids":["b"]}]},
{"cve":"CVE-2099-0002","title":"two","product_status":{"known_affected":["c"],"known_not_affected":["os:rpm"]}},
{"cve":"CVE-2099-0003","title":"three","product_status":{"fixed":["os:rpm","b"]}}]}`
	type stored struct {
		Document string
		Aliases  []string
		Affected []advisory.AffectedPackage
		Score    float64
		Released time.Time
	}
	// read returns the records that are stored and the CVEs that are refused. A nil map stands for a refused document.
	read := func(data []byte) (records map[string]stored, refused, omitted []string) {
		items, _, _, err := ParseCSAFCounted(data)
		if err != nil {
			return nil, nil, nil
		}
		listed, _, omitted := NewCSAFRevisions(recordsOf(document, 1, cve, other, dropped)).PrepareRevision(data, items, true)
		records = map[string]stored{}
		for _, item := range listed {
			record, err := advisory.ObservationRecord{Observation: advisory.Observation{SourceID: "source", SourceType: "csaf", RecordID: item.ID, Advisory: item}}.Normalize()
			if err != nil {
				refused = append(refused, item.ID)
				continue
			}
			a := record.Observation.Advisory
			records[a.ID] = stored{a.Document, a.Aliases, a.Affected, a.CVSSScore, item.DocumentReleased}
		}
		return records, refused, omitted
	}
	want, refused, omitted := read([]byte(intact))
	if len(want) != 3 || len(refused) != 0 || !slices.Equal(omitted, []string{dropped}) {
		t.Fatalf("intact: %+v, refused %v, omitted %v", want, refused, omitted)
	}
	refusals := 0
	for _, damage := range []string{"\xff", `\ud800`, `\u0000`, "%ff"} {
		for i := range len(intact) {
			if text := intact[strings.LastIndexByte(intact[:i], '"')+1:]; damage == "%ff" && !strings.HasPrefix(text, "pkg:") {
				continue // an escape means a byte only in a package URL
			}
			for _, rest := range []string{intact[i:], intact[i+1:]} { // inserted, and in place of a byte
				got, refused, omitted := read([]byte(intact[:i] + damage + rest))
				if got == nil {
					refusals++
					continue
				}
				at := fmt.Sprintf("%q between %q and %q", damage, intact[max(0, i-30):i], rest[:min(10, len(rest))])
				damagedID := slices.ContainsFunc(refused, func(id string) bool { return want[id].Document == "" })
				for id, record := range want {
					if stored, kept := got[id]; kept && !reflect.DeepEqual(stored, record) {
						t.Errorf("%s changes %s: %+v", at, id, stored)
					} else if !kept && !slices.Contains(refused, id) && !damagedID {
						t.Errorf("%s loses %s", at, id)
					}
				}
				if slices.ContainsFunc(omitted, func(id string) bool { return id != dropped || len(refused) > 0 }) {
					t.Errorf("%s retracts %v, refused %v", at, omitted, refused)
				}
			}
		}
	}
	if refusals > 7*len(intact)*9/10 {
		t.Errorf("%d documents are refused as a whole", refusals)
	}
}

// Two damaged identities could be equal after decoding, and one document would then replace the other.
func TestCSAFDamagedIdentityRefusesTheDocument(t *testing.T) {
	data := revisionDocument("n", "RHSA-\xff", 1, "CVE-2099-0001")
	if items, err := ParseCSAF([]byte(data)); err == nil {
		t.Errorf("items %+v", items)
	}
	if _, document, omitted := NewCSAFRevisions(nil).PrepareRevision([]byte(data), nil, true); document != "" || omitted != nil {
		t.Errorf("document %q, omitted %v", document, omitted)
	}
}

// Without its last definition, the product would be read from an earlier one, or be missing.
func TestCSAFDamagedDefinitionRefusesTheDocument(t *testing.T) {
	product := func(id string) string {
		return `{"product_id":"` + id + `","product_identification_helper":{"purl":"pkg:npm/foo@2.0"}}`
	}
	for name, test := range map[string]struct {
		tree   string
		refuse bool
	}{
		"intact":       {`"branches":[{"product":` + product("a") + `}]`, false},
		"branch":       {`"branches":[{"product":` + product(`\ud83da`) + `}]`, true},
		"relationship": {`"relationships":[{"category":"default_component_of","product_reference":"a","relates_to_product_reference":"a","full_product_name":{"product_id":"b\xff"}}]`, true},
	} {
		data := `{"product_tree":{"full_product_names":[{"product_id":"a","product_identification_helper":{"purl":"pkg:npm/foo@1.0"}}],` + test.tree +
			`},"vulnerabilities":[{"cve":"CVE-2099-0001","product_status":{"known_affected":["a"]}}]}`
		if items, err := ParseCSAF([]byte(data)); (err != nil) != test.refuse {
			t.Errorf("%s: %+v, %v", name, items, err)
		}
	}
}

// Every entry without its own title repeats the one of the document.
func TestCSAFLongTitleIsBounded(t *testing.T) {
	title := strings.Repeat("x", maxCSAFTitle-1) + "\u00e9" + strings.Repeat("y", 100)
	for suffix, refuse := range map[string]bool{"": false, `\u0000`: true, "\xff": false} {
		data := `{"document":{"title":"` + title + suffix + `"},"product_tree":{"full_product_names":[{"product_id":"p","product_identification_helper":{"purl":"pkg:npm/a@1.0"}}]},
			"vulnerabilities":[{"cve":"CVE-2099-0001","product_status":{"known_affected":["p"]}}]}`
		items, err := ParseCSAF([]byte(data))
		if err != nil || len(items) != 1 || len(items[0].Summary) > maxCSAFTitle+1 {
			t.Fatalf("%d items, err = %v", len(items), err)
		}
		if got := items[0].HasUnstorableIdentityOrTitle(); got != refuse {
			t.Errorf("suffix %q: refused = %v", suffix, got)
		}
	}
}

func TestCSAFDamagedCVSSVector(t *testing.T) {
	const valid = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	const later = `,{"cvss_v3":{"vectorString":"` + valid + `"}}`
	for _, tc := range []struct {
		name, scores, vector string
		score                float64
	}{
		{"no score", `{"cvss_v3":{"vectorString":"CVSS:3.1/AV:\u0000"}}`, "", 0},
		{"zero then valid", `{"cvss_v3":{"vectorString":"CVSS:3.1/AV:\u0000","baseScore":0}}` + later, valid, 9.8},
		{"positive score", `{"cvss_v3":{"vectorString":"CVSS:3.1/AV:\u0000","baseScore":7.5}}`, "", 7.5},
		{"other version then valid", `{"cvss_v3":{"vectorString":"CVSS:4.0/AV:\u0000","baseScore":6.5}}` + later, valid, 9.8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(csafFixture, `{"cvss_v3": {"vectorString": "`+valid+`", "baseScore": 9.8}}`, tc.scores, 1)
			items, err := ParseCSAF([]byte(data))
			if err != nil || len(items) != 2 || len(items[0].Affected) != 1 {
				t.Fatalf("parsed %d items: %v", len(items), err)
			}
			a := items[0]
			record := advisory.ObservationRecord{Observation: advisory.Observation{SourceID: "source", SourceType: "csaf", RecordID: a.ID, Advisory: a}}
			if _, err := record.Normalize(); err != nil {
				t.Fatalf("normalize: %v", err)
			}
			if a.CVSSVector != tc.vector || a.CVSSScore != tc.score {
				t.Errorf("got (%q, %v), want (%q, %v)", a.CVSSVector, a.CVSSScore, tc.vector, tc.score)
			}
		})
	}
}
