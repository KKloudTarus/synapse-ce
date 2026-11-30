package sbom

import (
	"path"
	"strings"
)

// RootRelative returns location as a slash-separated path relative to the scan root, and whether location
// lies inside that root. Scope heuristics classify only this part of a path: the directories above the root
// describe where the project was checked out (a CI runner at /home/runner/work/demo/app, a server workspace
// under a temp dir), and a demo/ or test/ there says nothing about the project's own code.
//
// Both arguments accept '/' and '\' separators, so a Windows path classifies the same way on any host. The
// prefix match ignores case only for a Windows-style root (drive letter or UNC share), where the file system
// does; a POSIX root matches exactly, so /work/APP is not inside /work/app. Root and location must be spelled
// the same way: a symlinked or differently anchored spelling of the root (/private/tmp/x for /tmp/x) reads
// as outside, which keeps only the file name and can only make a scope more production, never less. The
// rules:
//
//   - root == "": location is already project-relative and is returned cleaned. An absolute location has
//     no known root, so it is reported outside.
//   - location under root (or equal to it): the remainder below root.
//   - location absolute, or escaping with "..", and not under root: outside.
//   - location relative and root given: location is taken to be relative to root already.
func RootRelative(root, location string) (string, bool) {
	loc := cleanSlashPath(location)
	if loc == "" {
		return "", true
	}
	r := cleanSlashPath(root)
	if r != "" && r != "." {
		same := func(a, b string) bool { return a == b }
		if isWindowsSlashPath(r) {
			same = strings.EqualFold
		}
		switch {
		case same(loc, r):
			return "", true
		case r == "/":
			if strings.HasPrefix(loc, "/") {
				return strings.TrimPrefix(loc, "/"), true
			}
		case len(loc) > len(r) && same(loc[:len(r)], r) && loc[len(r)] == '/':
			return loc[len(r)+1:], true
		}
	}
	if isAbsSlashPath(loc) || loc == ".." || strings.HasPrefix(loc, "../") {
		return "", false
	}
	return strings.TrimPrefix(loc, "./"), true
}

// cleanSlashPath converts separators to '/' and cleans the path. The empty string stays empty.
func cleanSlashPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	unc := strings.HasPrefix(p, "//")
	p = path.Clean(p)
	if unc && !strings.HasPrefix(p, "//") {
		p = "/" + p // keep a UNC share (\\server\share) absolute and distinct from a rooted path
	}
	return p
}

// isWindowsSlashPath reports whether a slash-normalized path carries a drive letter or is a UNC share, the
// spellings whose file systems compare names without case.
func isWindowsSlashPath(p string) bool {
	return strings.HasPrefix(p, "//") || (isAbsSlashPath(p) && !strings.HasPrefix(p, "/"))
}

// isAbsSlashPath reports whether a slash-normalized path is absolute on any supported OS: rooted at '/'
// (POSIX, UNC after normalization) or carrying a Windows drive letter.
func isAbsSlashPath(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	if len(p) >= 2 && p[1] == ':' {
		c := p[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return false
}
