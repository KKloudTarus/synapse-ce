package recon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/logstream"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// archiveHistory is a sanitized stand-in for the twelve archived httpx records: nine completed
// records without a certificate verdict, then three valid-certificate controls. Hosts are
// example.com only. The controls carry a certificate section with no failure flag; httpx output has
// no field that states verification succeeded, so the saved metadata holds no verdict for them.
const archiveHistory = `{"url":"https://www.example.com","scheme":"https","status_code":200}
{"url":"https://login.example.com","scheme":"https","status_code":302}
{"url":"https://shop.example.com","scheme":"https","status_code":200,"tls":{"subject_cn":"shop.example.com"}}
{"url":"https://api.example.com","scheme":"https","status_code":401,"tls":{"subject_cn":"api.example.com"}}
{"url":"http://legacy.example.com","scheme":"http","status_code":301}
{"url":"https://docs.example.com","scheme":"https","status_code":404}
{"url":"https://status.example.com","scheme":"https","status_code":503,"tls":{"issuer_cn":"Example CA"}}
{"url":"http://intranet.example.com","scheme":"http","status_code":200}
{"url":"https://media.example.com","scheme":"https","status_code":403,"tls":{}}
{"url":"https://portal.example.com","scheme":"https","status_code":200,"tls":{"subject_cn":"portal.example.com","issuer_cn":"Example Trusted CA","not_after":"2027-01-01T00:00:00Z"}}
{"url":"https://app.example.com","scheme":"https","status_code":200,"tls":{"subject_cn":"app.example.com","issuer_cn":"Example Trusted CA","not_after":"2027-01-01T00:00:00Z"}}
{"url":"https://cdn.example.com","scheme":"https","status_code":204,"tls":{"subject_cn":"cdn.example.com","issuer_cn":"Example Trusted CA","not_after":"2027-01-01T00:00:00Z"}}
`

// archiveGolden is the detail view's fixture. The console test renders the same file, so the
// sealed bytes, the service read-back, its JSON and the rendered rows are compared on one record set.
var archiveGolden = filepath.Join("..", "..", "..", "web", "src", "pages", "EngagementDetail", "testdata", "recon-archive-results.json")

func loadArchiveGolden(t *testing.T) []recon.Result {
	t.Helper()
	raw, err := os.ReadFile(archiveGolden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	var want []recon.Result
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if len(want) != 12 {
		t.Fatalf("golden holds %d records, want the 12 archived records", len(want))
	}
	return want
}

// roundTrip serializes a read-back as the HTTP handler does and decodes it again.
func roundTrip(t *testing.T, got RunResults) RunResults {
	t.Helper()
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("encode results: %v", err)
	}
	var back RunResults
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("decode results: %v", err)
	}
	return back
}

func assertArchive(t *testing.T, stage string, got RunResults, want []recon.Result) {
	t.Helper()
	if !got.Available || got.Reason != "" {
		t.Fatalf("%s: available = %v reason = %q, want results read from sealed output", stage, got.Available, got.Reason)
	}
	if !reflect.DeepEqual(got.Results, want) {
		t.Fatalf("%s: results differ from the archive golden\n got: %+v\nwant: %+v", stage, got.Results, want)
	}
	for i, r := range got.Results {
		if r.HTTPStatus == 0 {
			t.Errorf("%s: record %d (%s) lost its recorded HTTP status", stage, i, r.Value)
		}
		if r.Certificate == nil || r.Certificate.Trust != recon.CertificateUnchecked {
			t.Errorf("%s: record %d (%s) certificate = %+v, want unchecked: no record states a verdict", stage, i, r.Value, r.Certificate)
		}
	}
}

func TestArchivedRecordsKeepStatusAndUncheckedTrust(t *testing.T) {
	want := loadArchiveGolden(t)
	h := newHarness(t, fakeRunner{res: ports.ToolResult{Stdout: []byte(archiveHistory)}}, httpxFake(), false)
	h.seedEngagement(t, true)
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	run, err := h.svc.Start(ctx, "alice", "e1", "httpx", "example.com")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	stored, err := h.runs.Get(ctx, run.ID)
	if err != nil || stored.Status != recon.StatusSucceeded || stored.EvidenceID == "" {
		t.Fatalf("run = %+v, err = %v; want a succeeded run with sealed output", stored, err)
	}
	if stored.ResultCount != len(want) {
		t.Fatalf("run counted %d results, want %d", stored.ResultCount, len(want))
	}

	got, err := h.svc.Results(ctx, "e1", run.ID)
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	assertArchive(t, "service read-back", got, want)
	assertArchive(t, "serialized read-back", roundTrip(t, got), want)

	restarted, err := NewService(h.svc.guard, fakeRunner{}, h.runs, h.ev, h.eng, logstream.NewBroker(0), syncDispatcher{},
		h.svc.clock, &seqIDs{}, map[string]ports.ReconTool{"httpx": httpxFake()}, h.svc.timeout, h.svc.maxOut, false)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	again, err := restarted.Results(ctx, "e1", run.ID)
	if err != nil {
		t.Fatalf("results after restart: %v", err)
	}
	assertArchive(t, "reconstructed service", again, want)
	assertArchive(t, "serialized after restart", roundTrip(t, again), want)
}
