package ownadvisory

import (
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// packageLookup is one (ecosystem, package) key a component is matched under, with the version and
// architecture the match evaluates.
type packageLookup struct {
	ecosystem    string
	name         string
	version      string
	architecture string
}

// packageLookups returns every package key the owned store is queried with for one component, in query
// order. Scan matches advisories under these keys and WithheldAdvisoryNotices looks up withheld records
// under the same keys, so the two cannot disagree about which packages a scan covered. A component with no
// mapped ecosystem, no name or no resolvable version yields nothing: it cannot be soundly matched.
func packageLookups(c sbom.Component) []packageLookup {
	eco := osvEcosystem(purlType(c.PURL))
	if eco == "" {
		// OS-package PURL (deb/apk/rpm): derive the release-versioned OSV ecosystem
		// ("Debian:9", "Alpine:v3.18") from the distro qualifier (Epic B).
		eco = sbom.DistroEcosystemForComponent(c)
	}
	// For rpm components, fold the PURL "epoch=" qualifier into the version and percent-decode it so it
	// matches the feed's canonical EVR (the RedHat CSAF feed does the same). Decoding is idempotent for an
	// already-decoded version and guards against a producer that carries the encoded PURL version verbatim
	// (e.g. a module build's "%2B"). An AppStream module build's stream is a parallel version line, so it is
	// excluded from the linear-range distro matcher (the feed emits no modular range either); it can still
	// match via CPE. Other ecosystems compare the version as-is.
	matchVersion := c.Version
	if purlType(c.PURL) == "rpm" {
		matchVersion = rpmCanonicalEVR(decodePURLSegment(c.Version), decodePURLSegment(purlQualifier(c.PURL, "epoch")))
		if isModularEVR(matchVersion) {
			return nil
		}
	}
	if eco == "" || c.Name == "" || !sbom.IsResolvedVersion(c.Version) {
		return nil
	}
	// The component's own architecture, from the PURL "arch=" qualifier. It is decoded for the same reason
	// the version is, and it gates architecture-scoped affected blocks in MatchDetails. An absent qualifier
	// stays empty, which cannot satisfy an architecture-scoped block: we would be unable to prove the
	// installed package is inside the vendor's architecture set, and assuming it is would reintroduce the
	// cross-architecture over-match. Architecture-blind sources carry no constraint at all and keep matching
	// exactly as before.
	componentArch := decodePURLSegment(purlQualifier(c.PURL, "arch"))
	var out []packageLookup
	lookupEcosystems := []string{eco}
	if exact := redHatMinorEcosystem(c.PURL); exact != "" && exact != eco {
		// Red Hat VEX relationships can be minor-scoped even though the normal distro ecosystem remains
		// major-scoped. Query the exact release first, then the major key for compatible bounded data.
		lookupEcosystems = append([]string{exact}, lookupEcosystems...)
	}
	for _, lookupEco := range lookupEcosystems {
		name := canonicalName(lookupEco, c.Name)
		if lookupEco == "Maven" {
			purlIdentity, coherent := coherentPURLIdentity(c)
			if !coherent || purlIdentity.Ecosystem != "Maven" {
				continue
			}
			name = purlIdentity.Package
		}
		out = append(out, packageLookup{ecosystem: lookupEco, name: name, version: matchVersion, architecture: componentArch})
	}
	// A Debian/Ubuntu security advisory is keyed by the SOURCE package (one openssl advisory covers
	// the libssl1.1, libcrypto1.1, … binaries built from it), so a binary package never matches it by
	// its own name. Also match the binary by its source-package name, which Syft records in the deb
	// PURL "upstream=" qualifier as "<source>" or "<source>@<version>". Match against the SOURCE
	// version when the qualifier carries one: a binNMU gives the binary a "<src>+bN" version while the
	// source stays "<src>", and the advisory ranges are in source-version space, so using the binary
	// version could cross a nonzero introduced/fixed boundary the source does not (a false result).
	// Fall back to the binary version only for a name-only upstream (Syft omits the version when they
	// are equal). The emit map dedups a binary+source double hit.
	//
	// apk is the same shape: Alpine's secdb is keyed by the ORIGIN package (one openssl advisory
	// covers libcrypto3 and libssl3), the apk DB records it in the "o" field, and the origin carries no
	// separate version because every subpackage of an origin ships the origin's version. Not rpm: its
	// upstream is a source-RPM filename needing NEVRA parsing, and the owned RedHat CSAF feed is
	// binary-keyed.
	if t := purlType(c.PURL); t == "deb" || t == "apk" {
		name := canonicalName(eco, c.Name)
		// Decode the qualifier BEFORE splitting: PURL encodes the name/version "@" separator as %40
		// (and an epoch ":" as %3A), so "openssl%401.1.1k" decodes to "openssl@1.1.1k" first.
		upstreamName, upstreamVer, _ := strings.Cut(decodePURLSegment(purlQualifier(c.PURL, "upstream")), "@")
		if src := canonicalName(eco, strings.TrimSpace(upstreamName)); src != "" && src != name {
			srcVersion := matchVersion
			if v := strings.TrimSpace(upstreamVer); v != "" {
				srcVersion = v // the source version, in the space the source-keyed advisory ranges use
			}
			out = append(out, packageLookup{ecosystem: eco, name: src, version: srcVersion, architecture: componentArch})
		}
	}
	return out
}
