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
// An advisory identical to one already delivered in the same run (the same document present twice, or two
// documents that project the same record) is delivered once, so the ingest count matches the distinct
// records the store keeps. It is not a skip.
type CSAFDirFeed struct {
	dir      string
	coverage CSAFCoverage
}

// NewCSAFDirFeed returns a feed over the given directory of CSAF 2.0 JSON advisories.
func NewCSAFDirFeed(dir string) *CSAFDirFeed { return &CSAFDirFeed{dir: dir} }

var _ ports.AdvisoryFeed = (*CSAFDirFeed)(nil)

// Each walks the directory, parses every *.json CSAF document via ParseCSAF, and invokes fn once for each
// distinct advisory that resolved to at least one matchable package. It returns the total skipped
// (unparseable/oversized/unreadable FILES + inert advisories with no resolvable package) and a fatal error.
func (f *CSAFDirFeed) Each(ctx context.Context, fn func(a advisory.Advisory) error) (int, error) {
	f.coverage = CSAFCoverage{}
	inert := 0
	// One 32-byte digest per delivered advisory. ParseCSAF output is sorted, so identical input yields an
	// identical encoding.
	delivered := map[[sha256.Size]byte]struct{}{}
	parse := func(data []byte) ([]advisory.Advisory, error) {
		advisories, coverage, err := ParseCSAFWithCoverage(data)
		if err != nil {
			return nil, err
		}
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
		if _, seen := delivered[digest]; seen {
			return nil
		}
		delivered[digest] = struct{}{}
		return fn(adv)
	})
	return fileSkipped + inert, err
}

// Coverage reports the Red Hat package bindings the last Each run read but could not associate, grouped by
// platform and reason. Bindings are counted once however many documents repeat them.
func (f *CSAFDirFeed) Coverage() CSAFCoverage { return f.coverage }
