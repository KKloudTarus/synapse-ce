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
// Replay rule: documents are walked in lexical path order, and each revision of an id is delivered in that
// order. The store keeps one current record per advisory id, and the writer may skip a conflicting delivery
// and continue, so the current record is the last revision the writer accepted, which need not be the last
// one in path order. An advisory identical to the most recent delivery of its id (the same document present
// twice, or two documents that project the same record) is not delivered again, because it would hand the
// writer the same record twice. It is not a skip. An id whose revisions differ is delivered once per change,
// so the delivery count can exceed the distinct ids; Delivery reports both.
type CSAFDirFeed struct {
	dir      string
	coverage CSAFCoverage
	delivery CSAFDelivery
}

// CSAFDelivery separates what the last Each run handed to the writer from what a store keyed by advisory id
// keeps afterwards.
type CSAFDelivery struct {
	Delivered   int // advisories passed to the callback, one per change to an id's current record
	DistinctIDs int // distinct advisory ids among the deliveries; the writer decides which of them it persists
}

// NewCSAFDirFeed returns a feed over the given directory of CSAF 2.0 JSON advisories.
func NewCSAFDirFeed(dir string) *CSAFDirFeed { return &CSAFDirFeed{dir: dir} }

var _ ports.AdvisoryFeed = (*CSAFDirFeed)(nil)

// Each walks the directory, parses every *.json CSAF document via ParseCSAF, and invokes fn for each
// advisory that resolved to at least one matchable package and differs from the latest delivery of its id. It returns the total skipped
// (unparseable/oversized/unreadable FILES + vulnerabilities without a CVE + inert advisories with no resolvable
// package) and a fatal error.
func (f *CSAFDirFeed) Each(ctx context.Context, fn func(a advisory.Advisory) error) (int, error) {
	f.coverage = CSAFCoverage{}
	f.delivery = CSAFDelivery{}
	inert := 0
	// The 32-byte digest of each id's most recent delivery. ParseCSAF output is sorted, so identical input
	// yields an identical encoding. Comparing against the latest delivery only, and not against every earlier
	// one, keeps A/B/A delivering the final A, so the writer sees every change in path order and decides
	// which revision it accepts.
	latest := map[string][sha256.Size]byte{}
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
		if len(adv.Affected) == 0 {
			inert++ // no product mapped to a comparable ecosystem – inert in the store, so don't persist it
			return nil
		}
		encoded, err := json.Marshal(adv)
		if err != nil {
			return fmt.Errorf("encode advisory %s: %w", adv.ID, err)
		}
		digest := sha256.Sum256(encoded)
		previous, seen := latest[adv.ID]
		if seen && previous == digest {
			return nil
		}
		if !seen {
			f.delivery.DistinctIDs++
		}
		latest[adv.ID] = digest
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
