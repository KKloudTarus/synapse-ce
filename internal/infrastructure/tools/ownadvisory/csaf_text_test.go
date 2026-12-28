package ownadvisory

import (
	"context"
	"errors"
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
