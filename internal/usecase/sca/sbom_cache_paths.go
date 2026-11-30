package sca

import (
	"path/filepath"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// The SBOM cache is keyed by workspace content and producer identity, not by where the workspace sits: a CI
// runner that checks the same commit out into a new directory, or a server workspace under a fresh temp dir,
// is a hit. The generated document carries the scan root in TargetRef and in every manifest Location, so a
// hit must not hand back the directory of the scan that stored it. The cache therefore stores those paths
// relative to the scan root, behind cacheRootToken, and a load rebases them onto the current root.
//
// Only a path under the scan root is rewritten. A producer that reports locations rooted at its own source
// (Syft's "/package.json") or outside the workspace keeps them verbatim, since they do not name the root.

// cacheRootToken stands for the scan root in a cached path. It cannot begin a real path: absolute paths start
// with a separator or a drive letter, and relative locations never start with a NUL byte.
const cacheRootToken = "\x00scan-root\x00"

// cacheLayoutVersion joins the cache identity so an entry stored before paths were rebased (absolute
// locations of another directory, and scopes classified on them) is a miss, never a stale hit.
const cacheLayoutVersion = "sbom-cache-layout/2"

// sbomForCache returns a copy of doc with every path under dir rewritten relative to cacheRootToken. doc
// itself is left untouched: the scan in progress keeps using it.
func sbomForCache(doc *sbom.SBOM, dir string) *sbom.SBOM {
	if doc == nil {
		return nil
	}
	enc := newCachePathEncoder(dir)
	out := *doc
	out.TargetRef = enc.encode(doc.TargetRef)
	out.Components = make([]sbom.Component, len(doc.Components))
	for i, c := range doc.Components {
		c.Location = enc.encode(c.Location)
		if len(c.Locations) > 0 {
			locs := make([]string, len(c.Locations))
			for j, l := range c.Locations {
				locs[j] = enc.encode(l)
			}
			c.Locations = locs
		}
		out.Components[i] = c
	}
	return &out
}

// rebaseCachedSBOM rewrites the cacheRootToken paths of a cached document onto dir, the root of the scan
// that loaded it. It mutates doc, which the cache handed over fresh. It reports false when any tokenised
// path would leave dir once rebased: sbomForCache never writes such a path, so the entry was altered on
// disk and the caller treats it as a miss rather than serving locations outside the scanned project.
func rebaseCachedSBOM(doc *sbom.SBOM, dir string) (*sbom.SBOM, bool) {
	if doc == nil {
		return nil, false
	}
	var ok bool
	if doc.TargetRef, ok = fromCachePath(doc.TargetRef, dir); !ok {
		return nil, false
	}
	for i := range doc.Components {
		c := &doc.Components[i]
		if c.Location, ok = fromCachePath(c.Location, dir); !ok {
			return nil, false
		}
		for j, l := range c.Locations {
			if c.Locations[j], ok = fromCachePath(l, dir); !ok {
				return nil, false
			}
		}
	}
	return doc, true
}

// cachePathEncoder maps paths under one root to cacheRootToken + their slash-separated remainder. The root
// and its prefix are computed once per document.
type cachePathEncoder struct {
	dir, root, prefix string
}

func newCachePathEncoder(dir string) cachePathEncoder {
	if dir == "" {
		return cachePathEncoder{}
	}
	root := filepath.Clean(dir)
	prefix := root
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return cachePathEncoder{dir: dir, root: root, prefix: prefix}
}

// encode compares on the cleaned path, so a spelling such as root/../other is judged by where it points
// and is never stored as an in-root path carrying "..".
func (e cachePathEncoder) encode(p string) string {
	if p == "" || e.dir == "" {
		return p
	}
	clean := filepath.Clean(p)
	if p == e.dir || clean == e.root {
		return cacheRootToken
	}
	if !strings.HasPrefix(clean, e.prefix) {
		return p
	}
	return cacheRootToken + filepath.ToSlash(strings.TrimPrefix(clean, e.prefix))
}

// fromCachePath reverses cachePathEncoder.encode for the current root. filepath.Join produces the same spelling the
// producer's directory walk does (it joins the root with each entry name), so a rebased Location is the
// path a fresh generation in dir would have reported. A remainder with a ".." element, or an absolute one,
// cannot come from the encoder and is refused.
func fromCachePath(p, dir string) (string, bool) {
	rest, ok := strings.CutPrefix(p, cacheRootToken)
	if !ok {
		return p, true
	}
	if rest == "" {
		return dir, true
	}
	if strings.HasPrefix(rest, "/") {
		return "", false
	}
	for _, elem := range strings.Split(rest, "/") {
		if elem == ".." {
			return "", false
		}
	}
	return filepath.Join(dir, filepath.FromSlash(rest)), true
}
