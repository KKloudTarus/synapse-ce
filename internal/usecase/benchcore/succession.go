package benchcore

import (
	"fmt"
	"strings"
)

// ValidateSuccession checks that next may replace prev: it is the next revision, it names prev's digest,
// and every profile it removes or downgrades is listed in its changes with a rationale. A reduced scope
// is never presented as completion of the original one.
func ValidateSuccession(prev, next ClosureManifest) error {
	if err := next.Validate(); err != nil {
		return err
	}
	prevDigest, err := DigestManifest(prev)
	if err != nil {
		return err
	}
	if next.Supersedes == nil {
		return fmt.Errorf("%w: revision %d names no predecessor", ErrInvalidManifest, next.Revision)
	}
	if next.Revision != prev.Revision+1 || next.Supersedes.Revision != prev.Revision || next.Supersedes.Digest != prevDigest {
		return fmt.Errorf("%w: revision %d must supersede revision %d at %s", ErrInvalidManifest, next.Revision, prev.Revision, prevDigest)
	}
	if strings.TrimSpace(next.Supersedes.ScopeChangeRationale) == "" {
		return fmt.Errorf("%w: a new revision needs a scope change rationale", ErrInvalidManifest)
	}
	disclosed, protocolDisclosed := map[string]bool{}, map[string]bool{}
	for _, change := range next.Supersedes.Changes {
		for _, p := range prev.Profiles {
			if strings.Contains(change, p.ID) {
				disclosed[p.ID] = true
				// A protocol change needs its own line: a line about the scorer or the truth names the
				// profile too, and must not disclose a loosened protocol in passing.
				protocolDisclosed[p.ID] = protocolDisclosed[p.ID] || strings.Contains(change, "operational protocol")
			}
		}
	}
	// A control suite validates every scorecard bound to the manifest, so dropping one narrows what a
	// valid result means, exactly as dropping a profile narrows the scope.
	for _, before := range prev.ControlSuites {
		kept := false
		for _, after := range next.ControlSuites {
			kept = kept || (after.ID == before.ID)
		}
		if kept {
			continue
		}
		disclosed := false
		for _, change := range next.Supersedes.Changes {
			disclosed = disclosed || strings.Contains(change, before.ID)
		}
		if !disclosed {
			return fmt.Errorf("%w: control suite %s was removed without being listed in changes", ErrInvalidManifest, before.ID)
		}
	}
	rank := map[string]int{DispositionRequired: 3, DispositionConditional: 2, DispositionOptional: 1}
	for _, before := range prev.Profiles {
		after, ok := next.Profile(before.ID)
		switch {
		case !ok:
			if !disclosed[before.ID] {
				return fmt.Errorf("%w: profile %s was removed without being listed in changes", ErrInvalidManifest, before.ID)
			}
		case rank[after.Disposition] < rank[before.Disposition]:
			if !disclosed[before.ID] {
				return fmt.Errorf("%w: profile %s was downgraded from %s to %s without being listed in changes", ErrInvalidManifest, before.ID, before.Disposition, after.Disposition)
			}
		case operationalChanged(before, after) && !protocolDisclosed[before.ID]:
			// A protocol published before evaluation binds its criteria, budget and order; removing or
			// changing it after results is a scope change like any other.
			return fmt.Errorf("%w: profile %s changed or removed its operational protocol without a change line naming the profile and its operational protocol", ErrInvalidManifest, before.ID)
		}
	}
	return nil
}

// operationalChanged reports whether a profile's published operational protocol was removed or changed.
// Adding one where there was none narrows nothing.
func operationalChanged(before, after Profile) bool {
	if before.Operational == nil {
		return false
	}
	if after.Operational == nil {
		return true
	}
	b, errB := DigestProtocol(*before.Operational)
	a, errA := DigestProtocol(*after.Operational)
	return errB != nil || errA != nil || a != b
}
