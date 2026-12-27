package postgres

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestAdvisoryDocumentRecords(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	second := documentCVE(suffix)
	first := strings.Replace(second, "2099-", "2098-", 1)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=ANY($1)`, []string{first, second})
	})
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "membership-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	pkg := "kernel-" + suffix
	day, later := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2019, 1, 2, 0, 0, 0, 0, time.UTC)
	released := func(a advisory.Advisory, at time.Time) advisory.Advisory {
		a.DocumentReleased = at
		return a
	}
	for _, a := range []advisory.Advisory{
		released(documentAdvisory("A", second, "Red Hat:9.9", pkg), later),
		released(documentAdvisory("A", second, "Red Hat:9.9", pkg), day), // the older revision is read again
		released(documentAdvisory("A", first, "Red Hat:9.9", pkg), day),
		{ID: first, Document: "B", Summary: "metadata only"},
	} {
		if err := writer.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	for doc, at := range map[string]time.Time{"A": {}, "C": day} {
		if err := writer.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: writer.sourceID, RecordID: first, Reason: string(advisory.ConflictAliasOwned), Identities: []string{first, "GHSA-2222-2222-2222"}, Advisory: released(documentAdvisory(doc, first, "Red Hat:9.9", pkg), at)}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := writer.materializer.AdvisoryDocumentRecords(ctx, "other-"+suffix); err != nil || len(got) != 0 {
		t.Fatalf("other source %v, err=%v", got, err)
	}
	check := func(want advisory.DocumentRecords) {
		t.Helper()
		got, err := writer.DocumentRecords(ctx)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("membership %v, want %v, err=%v", got, want, err)
		}
	}
	check(advisory.DocumentRecords{"A": {{ID: first}, {ID: second, Released: later}}, "B": {{ID: first}}, "C": {{ID: first, Released: day}}})
	for _, id := range []string{first, second} {
		if err := writer.RetractDocument(ctx, id, "A"); err != nil {
			t.Fatal(err)
		}
	}
	check(advisory.DocumentRecords{"B": {{ID: first}}, "C": {{ID: first, Released: day}}})
	if err := writer.Upsert(ctx, documentAdvisory("", first, "Red Hat:9.9", pkg)); err != nil {
		t.Fatal(err)
	}
	check(advisory.DocumentRecords{})
}

// The query and advisory.DocumentRecords.Add decide in the same way whether a document contributes something. A new field
// of the advisory has to count in both.
func TestAdvisoryDocumentRecordsCountsEveryField(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "fields-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	inGo, id := advisory.DocumentRecords{}, documentCVE(suffix)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, id)
	})
	store := func(document string, a advisory.Advisory) {
		t.Helper()
		record := document + "-" + suffix
		a.ID, a.Documents = id, []advisory.DocumentAdvisory{{Document: document}}
		payload, err := json.Marshal(advisory.Observation{SourceID: writer.sourceID, RecordID: record, Advisory: a, Status: advisory.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO advisory_observations(id, source_id, record_id, content_hash, identity_ids, normalized_payload, is_current, observed_at)
			VALUES($1,$2,$3,$1,$4,$5,TRUE,now())`, record, writer.sourceID, record, []string{id}, payload); err != nil {
			t.Fatal(err)
		}
		inGo.Add(record, a, false)
	}
	store("empty", advisory.Advisory{})
	fields := reflect.TypeOf(advisory.Advisory{})
	for i := range fields.NumField() {
		field := fields.Field(i)
		if name := field.Name; name == "ID" || name == "Documents" || name == "WithheldConflicts" || field.Tag.Get("json") == "-" {
			continue
		}
		var a advisory.Advisory
		value := reflect.ValueOf(&a).Elem().Field(i)
		switch value.Kind() {
		case reflect.String:
			value.SetString("text")
		case reflect.Bool:
			value.SetBool(true)
		case reflect.Float64:
			value.SetFloat(0.5)
		case reflect.Slice:
			value.Set(reflect.MakeSlice(value.Type(), 1, 1))
		default:
			t.Fatalf("no value for the field %s", field.Name)
		}
		store(field.Name, a)
	}
	got, err := writer.DocumentRecords(ctx)
	if err != nil || !reflect.DeepEqual(got, inGo.Sorted()) || len(got) < 10 || len(got["empty"]) != 0 {
		t.Fatalf("the query lists %v, want %v, err=%v", got, inGo, err)
	}
}

// The displaced record is returned with what its documents said and where it came from. A stored row that no version of
// the code writes does not end the import of the whole source.
func TestDisplacedRecordAndMalformedRows(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	high := documentCVE(suffix)
	low := strings.Replace(high, "2099-", "2098-", 1)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=ANY($1)`, []string{low, high})
	})
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "displaced-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	var displaced *advisory.DisplacedObservation
	for _, current := range []struct{ document, id string }{{"D-1", high}, {"D-2", high}, {"D-3", low}} {
		a := documentAdvisory(current.document, current.id, "Red Hat:9.9", "kernel-"+suffix)
		a.Aliases = []string{"GHSA-" + suffix}
		result, err := writer.materializer.Materialize(ctx, []advisory.ObservationRecord{{RawReference: current.document, Observation: advisory.Observation{
			SourceType: "csaf", SourceID: writer.sourceID, RecordID: current.id, Advisory: a, Status: advisory.StatusActive, SignatureVerified: current.document == "D-1"}}})
		if err != nil {
			t.Fatal(err)
		}
		displaced = result.Displaced
	}
	if displaced == nil || displaced.RawReference != "D-2" {
		t.Fatalf("displaced %+v", displaced)
	}
	parts := displaced.Contributions()
	if len(parts) != 2 || !parts[0].SignatureVerified || parts[1].SignatureVerified {
		t.Fatalf("contributions %+v", parts)
	}
	for i, part := range parts {
		if want := []string{"D-1", "D-2"}[i]; part.Advisory.ID != high || part.Advisory.Document != want || len(part.Advisory.Affected) != 1 {
			t.Errorf("contribution %d: %+v", i, part.Advisory)
		}
	}
	for i, documents := range []string{`null`, `"text"`, `{}`, `[{"Document":"x","Advisory":null}]`, `[{"Document":"bad date","Released":"text"}]`} {
		id := suffix + string(rune('a'+i))
		if _, err := pool.Exec(ctx, `INSERT INTO advisory_observations(id, source_id, record_id, content_hash, identity_ids, normalized_payload, is_current, observed_at)
			VALUES($1,$2,$1,$1,$3,jsonb_build_object('Advisory', jsonb_build_object('Summary', 'text', 'Documents', $4::jsonb)),TRUE,now())`, id, writer.sourceID, []string{id}, documents); err != nil {
			t.Fatal(err)
		}
	}
	got, err := writer.DocumentRecords(ctx)
	if err != nil || len(got["x"]) != 0 || len(got["bad date"]) != 1 || !got["bad date"][0].Released.IsZero() || len(got["D-3"]) != 1 {
		t.Errorf("records %v, err=%v", got, err)
	}
}

func TestDocumentRecordsRememberVerifiedRetractions(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "retraction-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := documentCVE(suffix)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, id) })
	day := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, doc := range []string{"unsigned", "signed"} {
		a := advisory.Advisory{ID: id, Document: doc, DocumentReleased: day}
		record := advisory.ObservationRecord{Observation: advisory.Observation{SourceType: "csaf", SourceID: writer.sourceID, RecordID: id, Status: advisory.StatusActive, Advisory: a, SignatureVerified: doc == "signed"}}
		if _, err := writer.materializer.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	want := advisory.DocumentRecords{"signed": {{ID: id, Released: day, Verified: true, Retracted: true}}}
	if got, err := writer.DocumentRecords(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v, err=%v", got, want, err)
	}
}

// When a signed observation is displaced, its date still protects the
// record even if a later unsigned revision of that document is withheld.
func TestDisplacedSignedDocumentDate(t *testing.T) {
	type store interface {
		Materialize(context.Context, []advisory.ObservationRecord) (advisory.MaterializationResult, error)
		ports.AdvisoryWithheldRecorder
		ports.AdvisoryDocumentStore
	}
	check := func(t *testing.T, m store, source, id, winner, alias string) {
		ctx := t.Context()
		day := func(n int) time.Time { return time.Date(2019, 1, n, 0, 0, 0, 0, time.UTC) }
		deliver := func(document, cve string) advisory.MaterializationResult {
			a := documentAdvisory(document, cve, "Red Hat:9.9", "kernel", alias)
			a.DocumentReleased = day(25)
			result, err := m.Materialize(ctx, []advisory.ObservationRecord{{Observation: advisory.Observation{SourceID: source, SourceType: "csaf", RecordID: cve, Status: advisory.StatusActive, SignatureVerified: true, Advisory: a}}})
			if err != nil {
				t.Fatal(err)
			}
			return result
		}
		deliver("D", id)
		held := documentAdvisory("D", id, "Red Hat:10.1", "kernel")
		held.DocumentReleased = day(28)
		if err := m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: source, RecordID: id, Advisory: held, Reason: string(advisory.ConflictAliasOwned), Identities: []string{id, alias}}); err != nil {
			t.Fatal(err)
		}
		for _, step := range []string{"before", "after"} {
			if step == "after" && deliver("other", winner).Displaced == nil {
				t.Fatal("expected displacement")
			}
			records, err := m.AdvisoryDocumentRecords(ctx, source)
			if err != nil {
				t.Fatal(err)
			}
			entries := records["D"]
			if len(entries) != 1 || entries[0].Verified || !entries[0].Released.Equal(day(28)) || !entries[0].Outdates(day(15)) || entries[0].Outdates(day(26)) {
				t.Fatalf("%s displacement: %+v", step, entries)
			}
		}
	}
	t.Run("memory", func(t *testing.T) {
		check(t, memory.NewAdvisoryMaterializer(), "source", "CVE-2099-0002", "CVE-2099-0001", "GHSA-AAAA-AAAA-AAAA")
	})
	t.Run("postgres", func(t *testing.T) {
		pool, suffix := withheldTestPool(t)
		id := documentCVE(suffix)
		winner := strings.Replace(id, "2099-", "2098-", 1)
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=ANY($1)`, []string{id, winner})
		})
		writer, err := NewMaterializingAdvisoryWriter(t.Context(), pool, "membership-"+suffix, "feed", "csaf", nil)
		if err != nil {
			t.Fatal(err)
		}
		check(t, writer.materializer, writer.sourceID, id, winner, "ALIAS-"+suffix)
	})
}

func TestDocumentRecordsKeepUndatedBareListing(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := t.Context()
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "undated-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := documentCVE(suffix)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, id) })
	day := time.Date(2019, 1, 25, 0, 0, 0, 0, time.UTC)
	for _, a := range []advisory.Advisory{
		{ID: id, Document: "doc", DocumentReleased: day, Summary: "version one"},
		{ID: id, Document: "doc"},
	} {
		record := advisory.ObservationRecord{Observation: advisory.Observation{SourceType: "csaf", SourceID: writer.sourceID, RecordID: id, Status: advisory.StatusActive, Advisory: a, SignatureVerified: true}}
		if _, err := writer.materializer.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	want := advisory.DocumentRecords{"doc": {{ID: id, Verified: true, SignedBefore: day}}}
	if got, err := writer.DocumentRecords(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v, err=%v", got, want, err)
	}
}
