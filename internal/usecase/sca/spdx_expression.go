package sca

import (
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// maxLicenseExpression bounds the text read as an expression; a longer value is one unresolved license.
const maxLicenseExpression = 4096

// spdxExpression renders a recorded license value as a valid SPDX license expression. The operators OR, AND
// and WITH and the grouping are kept, a listed identifier gets its listed spelling, and any other operand
// becomes a LicenseRef-, so "proprietary OR MIT" stays a choice without naming a license SPDX does not list.
// refs, when not nil, receives the recorded text of every LicenseRef-.
func spdxExpression(value string, refs map[string]string) string {
	value = strings.TrimSpace(value)
	if len(value) > maxLicenseExpression || !balancedParens(value) {
		return spdxLicenseRef(value, refs)
	}
	for _, op := range []string{" OR ", " AND "} {
		parts := splitOutsideParens(value, op)
		if len(parts) == 1 {
			continue
		}
		for i, part := range parts {
			if strings.TrimSpace(part) == "" {
				return spdxLicenseRef(value, refs)
			}
			parts[i] = spdxExpression(part, refs)
		}
		return strings.Join(parts, op)
	}
	// With no operator left outside parentheses, an enclosing pair is a group. "Foo (Bar)" is a name.
	if isLicenseGroup(value) {
		inner := spdxExpression(value[1:len(value)-1], refs)
		if strings.Contains(inner, " ") {
			return "(" + inner + ")"
		}
		return inner
	}
	if base, exception, ok := strings.Cut(value, " WITH "); ok {
		id, listed := spdxLicenseID(strings.TrimSpace(base))
		exceptionID, known := spdxExceptionIDs[strings.ToLower(strings.TrimSpace(exception))]
		if listed && known {
			return id + " WITH " + exceptionID
		}
		return spdxLicenseRef(value, refs)
	}
	if id, ok := spdxLicenseID(value); ok {
		return id
	}
	return spdxLicenseRef(value, refs)
}

// spdxLicenseID returns the listed spelling of an SPDX license identifier, with an "or later" plus kept.
func spdxLicenseID(value string) (string, bool) {
	if id, ok := spdxLicenseIDs[strings.ToLower(value)]; ok {
		return id, true
	}
	if base, plus := strings.CutSuffix(value, "+"); plus {
		if id, ok := spdxLicenseIDs[strings.ToLower(base)]; ok {
			return id + "+", true
		}
	}
	return "", false
}

// spdxLicenseRef names a value that is not an SPDX identifier. A valid LicenseRef- is kept, and "acme" shares
// it with "LicenseRef-acme", which is how SPDX spells that same name. A value that an identifier cannot spell
// out gets a digest too, so two different names never share a reference.
func spdxLicenseRef(value string, refs map[string]string) string {
	text := strings.TrimPrefix(value, "LicenseRef-")
	id := spdx3IDString(text)
	if id != text || id == "" {
		id = strings.TrimPrefix(id+"-"+hash12(text), "-")
	}
	ref := "LicenseRef-" + id
	if refs != nil && refs[ref] == "" {
		refs[ref] = value
	}
	return ref
}

// recordedLicense is the value every export reads for one license, or "" for a no-assertion placeholder.
func recordedLicense(l sbom.License) string {
	for _, value := range []string{l.SPDXID, l.Name, l.RawValue} {
		if value = strings.TrimSpace(value); value != "" {
			if spdx3NoAssertion(value) {
				return ""
			}
			return value
		}
	}
	return ""
}

// recordedLicenses lists the values every export reads for a component. License policy judges the parts of
// "MIT/GPL-3.0-only" separately, but the package never said how they combine, so those parts are exported as
// the one value it recorded.
func recordedLicenses(c sbom.Component) []string {
	parts := map[string]int{}
	for _, l := range c.Licenses {
		if raw := strings.TrimSpace(l.RawValue); strings.Contains(raw, "/") && !strings.Contains(raw, "://") {
			parts[raw]++
			// One part is left when another statement already recorded the rest.
			if slices.ContainsFunc(strings.Split(raw, "/"), func(part string) bool {
				return strings.EqualFold(strings.TrimSpace(part), l.SPDXID)
			}) {
				parts[raw]++
			}
		}
	}
	var out []string
	for _, l := range c.Licenses {
		value := recordedLicense(l)
		if raw := strings.TrimSpace(l.RawValue); parts[raw] > 1 {
			value = raw
		}
		if value != "" && !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

// spdxLicenseTerms renders each distinct license recorded on a component.
func spdxLicenseTerms(c sbom.Component, refs map[string]string) []string {
	var terms []string
	for _, value := range recordedLicenses(c) {
		if term := spdxExpression(value, refs); !slices.Contains(terms, term) {
			terms = append(terms, term)
		}
	}
	return terms
}

// joinLicenseTerms combines terms that all apply. A compound term keeps its own precedence inside the AND.
func joinLicenseTerms(terms []string) string {
	grouped := make([]string, len(terms))
	for i, term := range terms {
		if strings.Contains(term, " ") && !isLicenseGroup(term) {
			term = "(" + term + ")"
		}
		grouped[i] = term
	}
	return strings.Join(grouped, " AND ")
}

// isLicenseGroup reports whether one pair of parentheses encloses all of s.
func isLicenseGroup(s string) bool {
	return len(s) > 1 && s[0] == '(' && s[len(s)-1] == ')' && balancedParens(s[1:len(s)-1])
}

func balancedParens(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// splitOutsideParens splits s on sep where no parenthesis is open.
func splitOutsideParens(s, sep string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '(':
			depth++
		case s[i] == ')':
			depth--
		case depth == 0 && strings.HasPrefix(s[i:], sep):
			parts = append(parts, s[start:i])
			start = i + len(sep)
			i = start - 1
		}
	}
	return append(parts, s[start:])
}
