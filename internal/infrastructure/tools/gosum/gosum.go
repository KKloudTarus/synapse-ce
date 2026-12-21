// Package gosum reads the module content checksums a go.sum file records, for lookups by exact module path
// and version. It never fetches, unpacks or hashes a module: a value it returns is what the file declares,
// not a verification of the module contents.
package gosum

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"strings"
)

// contentAlgorithm is the only go.sum hash scheme Go defines: a SHA-256 over the sorted list of file
// hashes in the module (dirhash Hash1). It is not a digest of the module zip bytes or of any single file.
const contentAlgorithm = "h1:"

// ContentSums maps "path@version" to the h1: module content checksum that go.sum records for exactly that
// module version. A "/go.mod" line covers only the module's manifest and is skipped. A malformed line or
// value, and a path and version declared with two different content checksums, yield no entry. Line order
// never changes the result.
func ContentSums(data []byte) map[string]string {
	sums := make(map[string]string)
	conflicting := make(map[string]bool)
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
		if conflicting[key] {
			continue
		}
		if prev, ok := sums[key]; ok && prev != sum {
			delete(sums, key)
			conflicting[key] = true
			continue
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

// Replacements records the replace directives of one go.mod: module path to the replaced versions, where
// the empty version means every version of that path.
type Replacements map[string]map[string]bool

// ParseReplacements reads the replace directives of a go.mod, in both the single-line and block forms.
// Only the main module's go.mod replaces anything in a build, so callers pass the root manifest.
func ParseReplacements(gomod []byte) Replacements {
	out := make(Replacements)
	inBlock := false
	sc := bufio.NewScanner(bytes.NewReader(gomod))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "//")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "replace (") || line == "replace(":
			inBlock = true
		case inBlock && line == ")":
			inBlock = false
		case strings.HasPrefix(line, "replace "):
			out.add(strings.TrimPrefix(line, "replace "))
		case inBlock:
			out.add(line)
		}
	}
	return out
}

func (r Replacements) add(directive string) {
	old, _, found := strings.Cut(directive, "=>")
	if !found {
		return
	}
	f := strings.Fields(old)
	if len(f) == 0 || len(f) > 2 {
		return
	}
	version := ""
	if len(f) == 2 {
		version = f[1]
	}
	if r[f[0]] == nil {
		r[f[0]] = make(map[string]bool)
	}
	r[f[0]][version] = true
}

// Replaced reports whether a replace directive applies to path at version.
func (r Replacements) Replaced(path, version string) bool {
	versions := r[path]
	return versions[""] || versions[version]
}

// Lookup returns the recorded content checksum for path at version, or "" when go.sum records none or
// when the module is replaced. A replacement builds from another source, so a checksum recorded under the
// original path and version says nothing about the content actually used; it stays unknown.
func Lookup(sums map[string]string, replaced Replacements, path, version string) string {
	if replaced.Replaced(path, version) {
		return ""
	}
	return sums[path+"@"+version]
}
