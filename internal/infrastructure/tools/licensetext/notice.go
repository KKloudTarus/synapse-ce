package licensetext

import (
	"path"
	"regexp"
	"strings"
)

var noticePrefixes = []string{"license", "licence", "copying", "unlicense"}

// textExt are the extensions a license notice is published with. They never narrow its scope.
var textExt = map[string]bool{"": true, ".md": true, ".txt": true, ".markdown": true, ".rst": true, ".html": true, ".htm": true, ".adoc": true, ".rtf": true}

// nonCodeSuffix names notices that cover documentation, artwork or an aggregate of other
// projects. Their text is evidence, but it does not license the package's code.
var nonCodeSuffix = map[string]bool{
	"docs": true, "doc": true, "documentation": true,
	"logo": true, "logos": true, "artwork": true, "art": true, "images": true, "assets": true,
	"notices": true,
}

// aggregateSuffix names a collection of third-party notices or licenses, as in
// LICENSE-THIRD-PARTY-NOTICES.txt. A longer name such as THIRD-PARTY-SQLITE names one part.
var aggregateSuffix = regexp.MustCompile(`^(?:third|3rd)[-_.]?part(?:y|ies)(?:[-_.]?(?:software|dependenc(?:y|ies)|notices?|licen[cs]es?))*$`)

// licenseSuffix names a license or a license version rather than a bundled part, as in
// LICENSE-MIT, COPYING.LESSER or LICENSE-2.0.txt. Such a file covers the whole package.
var licenseSuffix = regexp.MustCompile(`^(?:v?\d+(?:\.\d+)*|(?:mit|apache|bsd|isc|mpl|lgpl|agpl|gpl|zlib|cc0|0bsd|wtfpl|artistic|epl|cddl|boost|bsl|psf|python|x11|openssl|ofl|unicode|unlicense|public[-_]?domain|lesser|lib|library)(?:[-_.]?v?\d[\w.-]*)?)$`)

// NoticeName classifies a license notice by its file name. ok reports a license text name:
// LICENSE, LICENCE, COPYING or UNLICENSE, alone, with a text extension, or with a dotted or
// hyphenated suffix. scope is the bundled part the suffix names (LICENSE-SQLITE_VEC covers
// SQLITE_VEC), empty when the notice covers the whole package. code is false for documentation,
// artwork and aggregate third-party notices. A hyphenated name must end in a text extension or
// none, so a source file such as license-checker.js is not a notice.
func NoticeName(name string) (ok bool, scope string, code bool) {
	base := name[strings.LastIndexAny(name, `/\!`)+1:]
	lower := strings.ToLower(base)
	for _, prefix := range noticePrefixes {
		rest, found := strings.CutPrefix(lower, prefix)
		if !found {
			continue
		}
		if rest == "" {
			return true, "", true
		}
		sep := rest[0]
		if sep != '.' && sep != '-' {
			continue
		}
		rest = rest[1:]
		if rest == "" {
			continue
		}
		if sep == '.' && textExt["."+rest] {
			return true, "", true
		}
		stem := rest
		if ext := path.Ext(rest); textExt[ext] {
			stem = strings.TrimSuffix(rest, ext)
		} else if sep == '-' {
			continue
		}
		switch {
		case stem == "" || licenseSuffix.MatchString(stem):
			return true, "", true
		case nonCodeSuffix[stem] || aggregateSuffix.MatchString(stem):
			return true, "", false
		}
		if len(lower) == len(base) {
			start := len(prefix) + 1
			return true, base[start : start+len(stem)], true
		}
		return true, stem, true
	}
	return false, "", false
}
