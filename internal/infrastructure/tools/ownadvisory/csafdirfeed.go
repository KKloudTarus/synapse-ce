package ownadvisory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// CSAFDirFeed is an AdvisoryFeed over a local directory of OASIS CSAF 2.0 advisory JSON files: the
// offline ingestion path for vendor security advisories (RedHat/SUSE/Cisco-style). Each *.json is parsed
// via ParseCSAF (which yields MANY advisories per document) over the same hardened walkJSONAdvisories core
// as DirFeed.
//
// Beyond the file-level skipping the shared walk does, this feed also drops INERT advisories – ones whose
// products did not resolve to any owned (ecosystem, package) key (the CPE↔ecosystem gap; see cpe.go), so
// they carry no Affected block and could never match. They are counted into the returned skip total so the
// CLI can surface honest coverage (how much of a CSAF feed actually maps to a matchable ecosystem) rather
// than silently storing rows that never fire. The Red Hat bindings behind that gap are explained by
// Coverage after Each returns.
//
// Replay rule: files are walked in lexical path order. Documents with different tracking ids add to the record of
// an advisory id, in any order. Files with the same tracking id are revisions of one document, and each revision of
// an id is delivered in path order. The writer may skip a conflicting delivery and continue, so the current
// contribution of a document is the last revision the writer accepted, which need not be the last one in path
// order. An advisory identical to the most recent delivery of its id and document (the same file present twice) is
// not delivered again, because it would hand the writer the same record twice. It is not a skip. So the delivery
// count can exceed the distinct ids; Delivery reports both.
type CSAFDirFeed struct {
	dir      string
	retract  func(ctx context.Context, id, document string) error
	coverage CSAFCoverage
	delivery CSAFDelivery
}

// CSAFDelivery separates what the last Each run handed to the writer from what a store keyed by advisory id
// keeps afterwards.
type CSAFDelivery struct {
	Delivered   int // advisories passed to the callback, one per change to what a document says about an id
	DistinctIDs int // distinct advisory ids among the deliveries; the writer decides which of them it persists
}

// NewCSAFDirFeed returns a feed over the given directory of CSAF 2.0 JSON advisories.
func NewCSAFDirFeed(dir string) *CSAFDirFeed { return &CSAFDirFeed{dir: dir} }

// OnInert sets a function that Each calls for an advisory without a matchable package, so that a store can drop what an
// earlier revision of the same document contributed to it.
func (f *CSAFDirFeed) OnInert(retract func(ctx context.Context, id, document string) error) {
	f.retract = retract
}

var _ ports.AdvisoryFeed = (*CSAFDirFeed)(nil)

// Each walks the directory, parses every *.json CSAF document via ParseCSAF, and invokes fn for each
// advisory that resolved to at least one matchable package and differs from the latest delivery of its id and document. It returns the total skipped
// (unparseable/oversized/unreadable FILES + vulnerabilities without a CVE + inert advisories with no resolvable
// package) and a fatal error.
func (f *CSAFDirFeed) Each(ctx context.Context, fn func(a advisory.Advisory) error) (int, error) {
	f.coverage = CSAFCoverage{}
	f.delivery = CSAFDelivery{}
	inert := 0
	type contribution struct{ id, document string }
	// The 32-byte digest of the most recent delivery of each id and document. ParseCSAF output is sorted, so identical input
	// yields an identical encoding. Comparing against the latest delivery only, and not against every earlier
	// one, keeps A/B/A delivering the final A, so the writer sees every change in path order and decides
	// which revision it accepts.
	latest := map[contribution][sha256.Size]byte{}
	ids := map[string]struct{}{}
	parse := func(data []byte) ([]advisory.Advisory, error) {
		advisories, coverage, withoutCVE, err := parseCSAFDocument(data, false)
		if err != nil {
			return nil, err
		}
		inert += withoutCVE
		f.coverage.Merge(coverage)
		return advisories, nil
	}
	fileSkipped, err := walkJSONAdvisories(ctx, f.dir, parse, func(adv advisory.Advisory) error {
		key := contribution{id: adv.ID, document: adv.Document}
		if len(adv.Affected) == 0 {
			inert++ // no product mapped to a comparable ecosystem – inert in the store, so don't persist it
			delete(latest, key)
			if f.retract == nil {
				return nil
			}
			return f.retract(ctx, adv.ID, adv.Document)
		}
		encoded, err := json.Marshal(adv)
		if err != nil {
			return fmt.Errorf("encode advisory %s: %w", adv.ID, err)
		}
		digest := sha256.Sum256(encoded)
		if previous, seen := latest[key]; seen && previous == digest {
			return nil
		}
		latest[key] = digest
		ids[adv.ID] = struct{}{}
		f.delivery.DistinctIDs = len(ids)
		f.delivery.Delivered++
		return fn(adv)
	})
	return fileSkipped + inert, err
}

// Delivery reports how many advisories the last Each run delivered and how many distinct advisory ids they
// carry.
func (f *CSAFDirFeed) Delivery() CSAFDelivery { return f.delivery }

// Coverage reports the Red Hat package bindings the last Each run read but could not associate, grouped by
// platform and reason. Bindings are counted once however many documents repeat them.
func (f *CSAFDirFeed) Coverage() CSAFCoverage { return f.coverage }
