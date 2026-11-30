package sca

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// warningSBOM is a producer whose document carries this generation's warnings, the way the owned producer
// reports a Maven range it could not resolve.
type warningSBOM struct{ warnings []string }

func (g warningSBOM) Generate(_ context.Context, ref string) (*sbom.SBOM, error) {
	return &sbom.SBOM{TargetRef: ref, Warnings: append([]string(nil), g.warnings...)}, nil
}

// cachedSBOM always hits, returning a document that still holds warnings from the generation that stored it.
type cachedSBOM struct{ doc *sbom.SBOM }

func (c cachedSBOM) Load(context.Context, string, string) (*sbom.SBOM, bool, error) {
	return c.doc, true, nil
}
func (cachedSBOM) Store(context.Context, string, string, *sbom.SBOM) error { return nil }

type identifiedWarningSBOM struct{ warningSBOM }

func (identifiedWarningSBOM) SBOMProducerIdentity(context.Context, string) (string, bool, error) {
	return "test/1", true, nil
}

func scanWithProducer(t *testing.T, gen ports.SBOMGenerator, cache ports.SBOMCache) *ScanResult {
	t.Helper()
	svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil, ports.Provenance{},
		fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, &fakeAcquirer{dir: t.TempDir()}, &fakeDetector{},
		gen, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil)
	if cache != nil {
		svc.SetSBOMCache(cache)
	}
	result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// A generation's own warnings reach the scan's source warnings, so an unresolved Maven range is stated in
// the report rather than read as a smaller project.
func TestProducerDocumentWarningsReachTheScan(t *testing.T) {
	note := "maven: g:lib declares version range [1.0,2.0) and the scan has no repository metadata to resolve it"
	result := scanWithProducer(t, warningSBOM{warnings: []string{note}}, nil)
	found := false
	for _, w := range result.SourceWarnings {
		if strings.Contains(w, "g:lib declares version range") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the producer's warning must reach the scan, got %q", result.SourceWarnings)
	}
}

// A cached document is not this scan's generation, so warnings it happens to hold are not replayed.
func TestCachedDocumentWarningsAreNotReplayed(t *testing.T) {
	stale := &sbom.SBOM{TargetRef: "myrepo", Warnings: []string{"stale-generation-note"}}
	result := scanWithProducer(t, identifiedWarningSBOM{}, cachedSBOM{doc: stale})
	for _, w := range result.SourceWarnings {
		if strings.Contains(w, "stale-generation-note") {
			t.Fatalf("a cache hit must not replay a stored generation's warnings, got %q", result.SourceWarnings)
		}
	}
}
