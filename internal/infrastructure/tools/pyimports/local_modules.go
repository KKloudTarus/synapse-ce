package pyimports

import (
	"context"
	"strings"
)

// Under normal root invocation, only regular modules beside a root script are reliable.
// For nested files, direct execution and python -m can search different directories.
type localModules struct {
	providers     map[string]bool
	candidates    map[string]bool
	externalNames map[string]bool
	remaining     int
}

func newLocalModules() *localModules {
	return &localModules{providers: map[string]bool{}, candidates: map[string]bool{}, externalNames: map[string]bool{}, remaining: 32 * 1024 * 1024}
}

func (m *localModules) add(rel string, imports map[string]bool, shared bool) {
	root, rest, nested := strings.Cut(rel, "/")
	self := ""
	if !nested && strings.HasSuffix(root, ".py") {
		self = strings.TrimSuffix(root, ".py")
		m.providers[self] = true
	} else if rest == "__init__.py" && !shared {
		m.providers[root] = true
	}
	for name := range imports {
		m.remaining -= len(name) + 64
		if m.remaining < 0 {
			return
		}
		if nested || name == self {
			m.externalNames[strings.Clone(name)] = true
		} else {
			m.candidates[strings.Clone(name)] = true
		}
	}
}

func (m *localModules) external(ctx context.Context) (map[string]bool, error) {
	for name := range m.candidates {
		if !m.providers[name] {
			m.externalNames[name] = true
		}
	}
	return m.externalNames, ctx.Err()
}
