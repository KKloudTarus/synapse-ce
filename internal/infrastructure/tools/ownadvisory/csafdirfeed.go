package ownadvisory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"time"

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
// Files are read in lexical path order. A publisher namespace and tracking ID
// identify one document. Each document contributes independently to a CVE.
// A complete revision that is newer than a contribution retracts it through OnInert
// if it omits the CVE, after delivering the listed items. Exact repeats of a delivery are suppressed until it changes
// or is retracted. Delivery counts records handed to the writer, including
// those the writer subsequently rejects.
type CSAFDirFeed struct {
	dir      string
	previous advisory.DocumentRecords
	retract  func(ctx context.Context, id, document string, omittedAt time.Time) (bool, error)
	coverage CSAFCoverage
	delivery CSAFDelivery
}

// CSAFDelivery separates what the last Each run handed to the writer from what a store keyed by advisory id
// keeps afterwards.
type CSAFDelivery struct {
	Delivered   int // advisories passed to the callback, one per change to what a document says about an id
	DistinctIDs int // distinct advisory ids among the deliveries; the writer decides which of them it persists
	Omitted     int // pairs of document and advisory id that a newer revision no longer lists
}

// NewCSAFDirFeed returns a feed over the given directory of CSAF 2.0 JSON advisories.
func NewCSAFDirFeed(dir string) *CSAFDirFeed { return &CSAFDirFeed{dir: dir} }

// SetDocumentRecords seeds the feed with accepted and withheld IDs from earlier
// imports. Each advances the feed’s membership only after a successful walk.
func (f *CSAFDirFeed) SetDocumentRecords(previous advisory.DocumentRecords) {
	f.previous = previous
}

// OnInert registers a callback to retract a document's contribution when a
// revision omits an advisory or leaves it without a matchable package.
func (f *CSAFDirFeed) OnInert(retract func(ctx context.Context, id, document string) error) {
	if retract == nil {
		f.retract = nil
		return
	}
	f.retract = func(ctx context.Context, id, document string, _ time.Time) (bool, error) {
		return true, retract(ctx, id, document)
	}
}

// OnInertWithRelease passes the release that omitted a CVE. A zero time
// denotes an explicitly listed inert advisory. Returning false means the
// contribution changed before it could be retracted.
func (f *CSAFDirFeed) OnInertWithRelease(retract func(ctx context.Context, id, document string, omittedAt time.Time) (bool, error)) {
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
	revisions := NewCSAFRevisions(maps.Clone(f.previous)) // keep the last successful membership for retries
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
		for _, item := range advisories {
			if len(item.Affected) == 0 {
				inert++
			}
		}
		listed, document, omitted := revisions.Prepare(data, advisories)
		// Send omissions after listed items without charging them as skips.
		for _, id := range omitted {
			listed = append(listed, advisory.Advisory{ID: id, Document: document, DocumentOmission: true, DocumentReleased: revisions.OmissionRelease(document)})
		}
		return listed, nil
	}
	fileSkipped, err := walkJSONAdvisories(ctx, f.dir, parse, func(adv advisory.Advisory) error {
		key := contribution{id: adv.ID, document: adv.Document}
		if len(adv.Affected) == 0 {
			delete(latest, key)
			// The parser already counted this inert entry. An invalid
			// entry cannot authorize removal of an earlier contribution.
			if f.retract == nil || adv.DocumentIncomplete != nil || adv.HasUnstorableIdentityOrTitle() {
				return nil
			}
			var omittedAt time.Time
			if adv.DocumentOmission {
				omittedAt = adv.DocumentReleased
			}
			applied, err := f.retract(ctx, adv.ID, adv.Document, omittedAt)
			if err == nil && adv.DocumentOmission {
				if applied {
					f.delivery.Omitted++
				} else {
					revisions.restoreOmission(adv.Document, adv.ID)
				}
			}
			return err
		}
		// An incomplete delivery must not suppress a later repair with
		// the same otherwise valid payload and release date.
		if adv.DocumentIncomplete == nil {
			encoded, err := json.Marshal(adv)
			if err != nil {
				return fmt.Errorf("encode advisory %s: %w", adv.ID, err)
			}
			digest := sha256.Sum256(adv.DocumentReleased.AppendFormat(encoded, time.RFC3339Nano))
			if previous, seen := latest[key]; seen && previous == digest {
				return nil
			}
			latest[key] = digest
		}
		ids[adv.ID] = struct{}{}
		f.delivery.DistinctIDs = len(ids)
		f.delivery.Delivered++
		return fn(adv)
	})
	if err == nil && f.retract != nil {
		f.previous = revisions.Records()
	}
	return fileSkipped + inert, err
}

// Delivery reports how many advisories the last Each run delivered and how many distinct advisory ids they
// carry.
func (f *CSAFDirFeed) Delivery() CSAFDelivery { return f.delivery }

// Coverage reports the Red Hat package bindings the last Each run read but could not associate, grouped by
// platform and reason. Bindings are counted once however many documents repeat them.
func (f *CSAFDirFeed) Coverage() CSAFCoverage { return f.coverage }
