// Package gosum reads the module content checksums a go.sum file records, for lookups by exact module path
// and version. It never fetches, unpacks or hashes a module: a value it returns is what the file declares,
// not a verification of the module contents.
package gosum

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// contentAlgorithm is the only go.sum hash scheme Go defines: a SHA-256 over the sorted list of file
// hashes in the module (dirhash Hash1). It is not a digest of the module zip bytes or of any single file.
const contentAlgorithm = "h1:"

// ContentSums maps "path@version" to the h1: module content checksum that go.sum records for exactly that
// module version. A "/go.mod" line covers only the module's manifest and is skipped. A malformed line or
// value yields no entry. A path and version declared with two different content checksums maps to "". Line
// order never changes the result.
func ContentSums(data []byte) map[string]string {
	sums := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 {
			continue
		}
		path, version, sum := f[0], f[1], f[2]
		if strings.HasSuffix(version, "/go.mod") || !strings.HasPrefix(version, "v") || path == "" || !validContentSum(sum) {
			continue
		}
		key := path + "@" + version
		if prev, ok := sums[key]; ok && prev != sum {
			sum = ""
		}
		sums[key] = sum
	}
	// A scanner error means a line longer than any real go.sum line; what was read stays usable, and
	// every module whose line was not reached simply has no recorded checksum.
	return sums
}

// validContentSum accepts only "h1:" followed by the standard base64 encoding of a 32-byte SHA-256.
func validContentSum(sum string) bool {
	encoded, ok := strings.CutPrefix(sum, contentAlgorithm)
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	return err == nil && len(raw) == 32
}

// Replacement is the target of one replace directive. Versioned is true only when the target is an
// unambiguous module path and a "v"-prefixed version; a local path, a malformed target or conflicting
// duplicate directives leave it false, so the effective source stays unknown.
type Replacement struct {
	Path      string
	Version   string
	Versioned bool
}

// Replacements records the replace directives of one go.mod: module path to the replaced versions, where
// the empty version means every version of that path.
type Replacements map[string]map[string]Replacement

// ParseReplacements reads the replace directives of a go.mod, in both the single-line and block forms.
func ParseReplacements(gomod []byte) Replacements {
	out := make(Replacements)
	inBlock := false
	sc := bufio.NewScanner(bytes.NewReader(gomod))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "//")
		line = strings.TrimSpace(line)
		// Go separates the keyword with any whitespace, so match it as a field, not a fixed prefix.
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case len(f) == 1 && f[0] == "replace(", len(f) == 2 && f[0] == "replace" && f[1] == "(":
			inBlock = true
		case inBlock && line == ")":
			inBlock = false
		case !inBlock && len(f) > 1 && f[0] == "replace":
			out.add(line[len("replace"):])
		case inBlock:
			out.add(line)
		}
	}
	return out
}

func (r Replacements) add(directive string) {
	old, target, found := strings.Cut(directive, "=>")
	if !found {
		return
	}
	left, ok := replacementTokens(old)
	if !ok || len(left) == 0 || len(left) > 2 {
		return
	}
	path, version := left[0], ""
	if len(left) == 2 {
		version = left[1]
	}
	if path == "" {
		return
	}
	// An unreadable target still replaces the module; it only leaves the source unknown.
	right, ok := replacementTokens(target)
	if version != module.CanonicalVersion(version) {
		// Go resolves such a version as a query, so any version of this path may be the replaced one.
		version, ok = "", false
	}
	var replacement Replacement
	if ok && len(right) == 2 && right[0] != "" && strings.HasPrefix(right[1], "v") && !localReplacementPath(right[0]) {
		replacement = Replacement{Path: right[0], Version: right[1], Versioned: true}
	}
	r.record(path, version, replacement)
}

func (r Replacements) record(path, version string, replacement Replacement) {
	if r[path] == nil {
		r[path] = make(map[string]Replacement)
	}
	if previous, exists := r[path][version]; exists {
		if previous != replacement {
			r[path][version] = Replacement{}
		}
		return
	}
	r[path][version] = replacement
}

// replacementTokens splits a replace directive on whitespace and decodes a quoted path the way go.mod does,
// so a path with spaces or escapes stays one token. It reports false for a malformed quote.
func replacementTokens(s string) ([]string, bool) {
	const space = " \t\r\n"
	var out []string
	for s = strings.TrimLeft(s, space); s != ""; s = strings.TrimLeft(s, space) {
		if s[0] == '"' || s[0] == '`' {
			quoted, err := strconv.QuotedPrefix(s)
			if err != nil {
				return nil, false
			}
			token, err := strconv.Unquote(quoted)
			if err != nil {
				return nil, false
			}
			out = append(out, token)
			s = s[len(quoted):]
			continue
		}
		end := strings.IndexAny(s, space)
		if end < 0 {
			end = len(s)
		}
		if strings.ContainsAny(s[:end], "\"`") {
			return nil, false
		}
		out = append(out, s[:end])
		s = s[end:]
	}
	return out, true
}

// localReplacementPath reports a filesystem target, which has no module coordinate and no recorded sum.
func localReplacementPath(path string) bool {
	if path == "." || path == ".." || strings.HasPrefix(path, "./") || strings.HasPrefix(path, "../") ||
		strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`) {
		return true
	}
	if len(path) >= 2 && path[1] == ':' {
		drive := path[0]
		return drive >= 'a' && drive <= 'z' || drive >= 'A' && drive <= 'Z'
	}
	return false
}

// ParseWorkspace indexes one go.work's replacements by member directory relative
// to the workspace. No path from the file is opened.
func ParseWorkspace(data []byte, dir string) (map[string]Replacements, bool, error) {
	work, err := modfile.ParseWork("go.work", data, nil)
	if err != nil {
		return nil, false, err
	}
	r := make(Replacements)
	for _, rep := range work.Replace {
		r.record(rep.Old.Path, rep.Old.Version, Replacement{
			Path: rep.New.Path, Version: rep.New.Version, Versioned: rep.New.Version != "",
		})
	}
	members := make(map[string]Replacements, len(work.Use))
	if len(work.Use) == 0 {
		members["."] = r
	}
	absolute := false
	for _, use := range work.Use {
		member := filepath.Clean(use.Path)
		if filepath.IsAbs(member) {
			absolute = true
			base, err := filepath.Abs(dir)
			if err != nil {
				return nil, true, err
			}
			member, err = filepath.Rel(base, member)
			if err != nil {
				return nil, true, err
			}
		}
		members[member] = r
	}
	return members, absolute, nil
}

// Match returns the exact replacement if present, then the wildcard.
func (r Replacements) Match(path, version string) (Replacement, bool) {
	replacement, ok := r[path][version]
	if !ok {
		replacement, ok = r[path][""]
	}
	return replacement, ok
}

// Effective returns the "<path>@<version>" that supplies path at version once the directives apply, or "" for
// a local or unresolved replacement.
func (r Replacements) Effective(path, version string) string {
	replacement, ok := r.Match(path, version)
	switch {
	case !ok:
		return path + "@" + version
	case !replacement.Versioned:
		return ""
	}
	return replacement.Path + "@" + replacement.Version
}

// Lookup returns the recorded content checksum for path at version and, when a versioned replace directive
// supplied a different module, the effective "<path>@<version>" that checksum covers. A local or
// unresolved replacement has no demonstrated source, so both stay empty: a sum recorded under the original
// coordinate says nothing about the content actually used.
func Lookup(sums map[string]string, replaced Replacements, path, version string) (h1, contentModule string) {
	source := replaced.Effective(path, version)
	h1 = sums[source]
	if h1 == "" || source == path+"@"+version {
		return h1, ""
	}
	return h1, source
}
