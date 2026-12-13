package licensetext

import (
	"bytes"
	"regexp"
	"strings"
	"sync"

	"github.com/google/licensecheck"
)

// Grant identifies a license and its 1-based, inclusive evidence range in the
// supplied notice. An empty Scope means no narrower scope was identified.
// Expression is set only for an explicit relationship, including exceptions.
// Ambiguous indicates distinct terms for the same scope with no stated link.
type Grant struct {
	SPDXID, Scope, Expression string
	StartLine, EndLine        int
	Confidence                float64
	Ambiguous                 bool
}

// Grants returns distinct grants in source order. Named sections use coverage
// of the matched grant text so unrelated material cannot dilute it. Unscoped
// matches use file coverage as in Classify. Exact declarations score 100.
func Grants(data []byte, minConfidence float64) []Grant {
	if len(data) == 0 || minConfidence > 100 {
		return nil
	}
	if minConfidence <= 0 {
		minConfidence = DefaultMinConfidence
	}
	cov := licensecheck.Scan(data)
	var grants []Grant
	type key struct{ scope, id, expr string }
	seen := make(map[key]bool)
	terms := make(map[string]string)
	add := func(g Grant) {
		k := key{g.Scope, g.SPDXID, g.Expression}
		if seen[k] {
			return
		}
		seen[k] = true
		term := g.Expression
		if term == "" {
			term = g.SPDXID
		}
		if prior, ok := terms[g.Scope]; ok && prior != term {
			term = ""
		}
		terms[g.Scope] = term
		grants = append(grants, g)
	}

	// Walk each gap once. licensecheck's disjoint byte spans can start in
	// the middle of a line or absorb a copyright preamble and its file list.
	prev, line := 0, 1
	declared := map[string]bool{}
	// A final empty match also visits declarations after the last text.
	for _, m := range append(cov.Match, licensecheck.Match{Start: len(data), End: len(data)}) {
		if m.IsURL {
			continue
		}
		var scope []string
		first, listLine, listOffset := 0, 0, 0
		var lastDeclaration string
		gap := data[prev:m.Start]
		n, offset := line, prev
		for raw := range strings.Lines(string(gap)) {
			heading := strings.TrimSpace(raw)
			if s := scopeHeading(heading); s != "" {
				if lastDeclaration != "" {
					scope, first = nil, 0
				}
				lastDeclaration = ""
				if first == 0 {
					first = n
				}
				scope = append(scope, s)
				clear(declared)
			}
			if strings.HasPrefix(strings.ToLower(heading), "the following files") {
				listLine, listOffset = n, offset
			}
			if ids, expr := declaration(heading); len(ids) > 0 && lastDeclaration != heading {
				lastDeclaration = heading
				start := n
				if first != 0 {
					start = first
				}
				for _, id := range ids {
					add(Grant{SPDXID: id, Scope: strings.Join(scope, " "), Expression: expr, StartLine: start, EndLine: n, Confidence: 100})
					declared[strings.TrimSuffix(strings.TrimSuffix(id, "-only"), "-or-later")] = true
				}
			}
			n++
			offset += len(raw)
		}
		if listLine != 0 {
			if files := fileList(data[listOffset:m.End]); files != "" {
				first, scope = listLine, []string{files}
				clear(declared)
			}
		}
		line += bytes.Count(gap, []byte{'\n'})
		body := data[m.Start:m.End]
		if m.ID != "" && !declared[m.ID] {
			confidence := cov.Percent
			if first != 0 {
				confidence = licensecheck.Scan(body).Percent
			} else {
				indent := len(body) - len(bytes.TrimLeft(body, " \r\n\t"))
				first = line + bytes.Count(body[:indent], []byte{'\n'})
			}
			if confidence >= minConfidence {
				last := line + bytes.Count(bytes.TrimRight(body, " \r\n\t"), []byte{'\n'})
				add(Grant{SPDXID: m.ID, Scope: strings.Join(scope, " "), StartLine: first, EndLine: last, Confidence: confidence})
			}
		}
		line += bytes.Count(body, []byte{'\n'})
		prev = m.End
	}
	for i, g := range grants {
		grants[i].Ambiguous = terms[g.Scope] == ""
	}
	return grants
}

var fileHeading = regexp.MustCompile("(?i)^(?:files?|scope|section):[ \t]+(.+)$")
var scopedTerms = regexp.MustCompile("(?i)^(.+?) (?:licensed under:|are covered by .+ license:|is covered by an?)$")

func scopeHeading(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "#"))
	if m := fileHeading.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	if m := scopedTerms.FindStringSubmatch(s); m != nil {
		if strings.HasSuffix(s, " files licensed under:") {
			return strings.TrimSuffix(m[1], " files")
		}
		label, _, _ := strings.Cut(m[1], " under ")
		return label
	}
	return ""
}

func fileList(section []byte) string {
	var files []string
	for raw := range strings.Lines(string(section)) {
		if strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t") {
			fields := strings.Fields(raw)
			for _, name := range fields {
				if !strings.ContainsAny(name, "./*") || strings.Contains(name, "://") {
					return strings.Join(files, " ")
				}
				files = append(files, name)
			}
		} else if len(files) > 0 {
			break
		}
	}
	return strings.Join(files, " ")
}

var knownIDs = sync.OnceValue(func() map[string]bool {
	ids := map[string]bool{}
	for _, l := range licensecheck.BuiltinLicenses() {
		ids[l.ID] = true
	}
	for _, family := range []string{"GPL-2.0", "GPL-3.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0"} {
		ids[family+"-only"], ids[family+"-or-later"] = true, true
	}
	return ids
})

var explicitChoice = regexp.MustCompile("(?i)^(?:(?:this|the) (?:software|project|library|file) is )?(?:dual-)?licensed under (?:either )?([a-z0-9.-]+) or ([a-z0-9.-]+?)(?:,? at your (?:choice|option))?[.]?$")

// Only accept a complete declaration using known IDs. Unrecognized or
// nested expressions cannot safely be reduced to a subset of their terms.
func declaration(s string) (ids []string, expr string) {
	raw, ok := strings.CutPrefix(s, "SPDX-License-Identifier:")
	if !ok {
		m := explicitChoice.FindStringSubmatch(s)
		if m == nil {
			return nil, ""
		}
		raw = m[1] + " OR " + m[2]
	}
	f := strings.Fields(raw)
	if len(f) == 0 || !knownIDs()[f[0]] {
		return nil, ""
	}
	if len(f) == 1 {
		return f, ""
	}
	if len(f) != 3 {
		return nil, ""
	}
	switch f[1] {
	case "OR", "AND":
		if knownIDs()[f[2]] {
			return []string{f[0], f[2]}, strings.Join(f, " ")
		}
	case "WITH":
		switch f[2] {
		case "Classpath-exception-2.0", "LLVM-exception", "GCC-exception-3.1", "Autoconf-exception-3.0":
			return f[:1], strings.Join(f, " ")
		}
	}
	return nil, ""
}
