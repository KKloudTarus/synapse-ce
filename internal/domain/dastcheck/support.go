package dastcheck

// ClaimSupport states whether a stored passive proof carries enough recorded evidence to present its
// claim as established. It is read from the closed proof alone, so a replay of archived proofs gives
// the same answer without network access or the response body.
type ClaimSupport string

const (
	// SupportStructural: the proof records a structural evidence reference that was validated when
	// the observation was evaluated.
	SupportStructural ClaimSupport = "supported"
	// SupportUnverified: the proof records only a keyword match, with no structural evidence. The
	// claim stays a proposal until a verifier reviews the sealed proof.
	SupportUnverified ClaimSupport = "unverified"
	// SupportUnknown: the stored proof predates the structural check or carries tokens this version
	// does not recognize, so whether the structure was checked cannot be told from the record.
	SupportUnknown ClaimSupport = "unknown"
)

// StructureSourceMapDocument names the structural evidence behind a supported source-map claim: the
// captured excerpt had the source-map document shape and the response body was nonempty.
const StructureSourceMapDocument = "source_map_document"

// artifactStructureVersion is the first sensitive-public-artifact proof version that is only ever
// produced after the source-map shape and nonempty-body checks. Earlier versions were produced by
// evaluators with and without the shape check, and the proof does not say which.
const artifactStructureVersion = 3

// ClassifyClaim reports the support for one stored proof and, when supported, the structural
// evidence reference it rests on. Checks other than sensitive-public-artifact assert a closed
// predicate over recorded metadata (a missing header, a cookie flag, a configured marker), so their
// predicate is itself the evidence and they classify as supported.
func ClassifyClaim(checkID string, version int, predicateTokens []string) (ClaimSupport, string) {
	if checkID != "sensitive-public-artifact" {
		return SupportStructural, ""
	}
	switch {
	case len(predicateTokens) == 1 && predicateTokens[0] == "source_map_path":
		if version >= artifactStructureVersion {
			return SupportStructural, StructureSourceMapDocument
		}
		return SupportUnknown, ""
	case len(predicateTokens) >= 1 && predicateTokens[0] == "well_known_path":
		// A /.well-known/ path whose body contains a keyword is a keyword match: ordinary public
		// documents (security.txt, OpenID discovery) contain "source" or "private" routinely.
		return SupportUnverified, ""
	default:
		return SupportUnknown, ""
	}
}
