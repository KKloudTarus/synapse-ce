package advisory

// MatchUnresolved reports whether the advisory matches version for (ecosystem, name) only because a range
// bound could not be ordered against it. Such a bound never clears a version (pep440_local.go), so the
// match stands, but it rests on an order the contract does not support: a PyPI build "1.0+abd" against a
// range that closes at "1.0+abc.10", or the public "1.0" against that bound.
//
// The match counts as supported, and this reports false, when any applicable block includes the version
// through its explicit versions list or through ranges whose every bound the contract can order. It
// reports true only when every including block reached the version through an unresolved bound.
func (a Advisory) MatchUnresolved(ecosystem, name, version, architecture string) bool {
	unresolvedHit := false
	for _, aff := range a.Affected {
		if aff.Ecosystem != ecosystem || aff.Package != name || !ArchitectureApplies(aff.Architectures, architecture) {
			continue
		}
		if AffectedVersionList(ecosystem, version, aff.Versions) {
			return false
		}
		if !affectedRanges(ecosystem, version, aff.Ranges) {
			continue
		}
		if !BoundRelationUnresolved(ecosystem, version, aff.Ranges) {
			return false
		}
		unresolvedHit = true
	}
	return unresolvedHit
}
