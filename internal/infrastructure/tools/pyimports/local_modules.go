package pyimports

import (
	"context"
	"path"
	"strings"
)

// localModules tells which imported modules the scanned tree provides. It holds the tree of the directories with
// Python files, so that a look at a parent directory costs the same at any depth.
type localModules struct {
	root  *moduleNode
	users []importingFile
	names map[string]string // one copy of each module name, so that no source line stays in memory
	steps int               // of all searches
}

// maxModuleSteps bounds the searches. Without them no module counts as one of the tree.
const maxModuleSteps = 100_000_000

func newLocalModules() *localModules {
	return &localModules{root: &moduleNode{}, names: map[string]string{}}
}

// moduleNode is a directory, a module, or both when a directory and a file beside it share the name.
type moduleNode struct {
	name     string
	parent   *moduleNode
	children map[string]*moduleNode
	regular  bool // a file, or a directory with an __init__.py that does not share its name with other packages
	pkg      bool // a directory with an __init__.py
	imported bool // a directory that the code imports as a package, which needs no __init__.py
}

func (n *moduleNode) child(name string) *moduleNode {
	next := n.children[name]
	if next == nil {
		next = &moduleNode{name: strings.Clone(name), parent: n}
		if n.children == nil {
			n.children = map[string]*moduleNode{}
		}
		n.children[next.name] = next
	}
	return next
}

// index adds everything below n to byName.
func (n *moduleNode) index(byName map[string][]*moduleNode) {
	for open := []*moduleNode{n}; len(open) > 0; {
		n, open = open[len(open)-1], open[:len(open)-1]
		for name, child := range n.children {
			byName[name] = append(byName[name], child)
			open = append(open, child)
		}
	}
}

type importingFile struct {
	dir     *moduleNode
	module  *moduleNode // nil for a file that cannot be imported
	imports []string
}

func (m *localModules) dir(rel string) *moduleNode {
	node := m.root
	if rel = path.Dir(rel); rel != "." {
		for name := range strings.SplitSeq(rel, "/") {
			node = node.child(name)
		}
	}
	return node
}

// add records the Python file at rel and what it imports, in the form that importedNames gives. shared is true when the
// file says that other distributions add modules to its package.
func (m *localModules) add(rel string, imports map[string]bool, shared bool) {
	file := importingFile{dir: m.dir(rel)}
	base := path.Base(rel)
	if ext := path.Ext(base); ext == ".py" || ext == ".pyw" {
		name := strings.TrimSuffix(base, ext)
		file.module = file.dir.child(name)
		file.module.regular = true
		if name == "__init__" {
			file.dir.pkg = true
			file.dir.regular = !shared
		}
	}
	for name := range imports {
		known, ok := m.names[name]
		if !ok {
			known = strings.Clone(name)
			m.names[known] = known
		}
		file.imports = append(file.imports, known)
	}
	if len(file.imports) > 0 {
		m.users = append(m.users, file)
	}
}

// external returns the imported top-level modules that no file of the tree provides to the file that imports them.
func (m *localModules) external(ctx context.Context) (map[string]bool, error) {
	byName := map[string][]*moduleNode{}
	m.root.index(byName)
	checked := 0 // the steps at the last look at ctx
	cancelled := func(i int) bool {
		if i%1024 != 0 && m.steps-checked < 1_000_000 {
			return false
		}
		checked = m.steps
		return ctx.Err() != nil
	}
	// What is a package has to be known before the first search.
	for _, file := range m.users {
		tops := map[string][]*moduleNode{}
		for i, name := range file.imports {
			if cancelled(i) {
				return nil, ctx.Err()
			}
			if m.steps > maxModuleSteps {
				break
			}
			if strings.HasPrefix(name, ".") {
				m.markRelative(file, name)
				continue
			}
			top, rest, _ := strings.Cut(name, ".")
			part, _, _ := strings.Cut(rest, ".")
			if len(byName[part]) == 0 {
				continue // a function, or a module from elsewhere
			}
			found := false
			for _, module := range m.find(file, tops, top, false) {
				if module.children[part] != nil && m.follow(module, rest, true) {
					found = true
				}
			}
			if found {
				continue
			}
			// It can be a package of another project in the tree.
			m.steps += len(byName[part])
			for _, module := range byName[part] {
				if module.parent.name == top {
					m.follow(module.parent, rest, true)
				}
			}
		}
	}
	out := map[string]bool{}
	for _, file := range m.users {
		tops := map[string][]*moduleNode{}
		for i, name := range file.imports {
			if cancelled(i) {
				return nil, ctx.Err()
			}
			top, rest, _ := strings.Cut(name, ".")
			if top == "" || out[top] {
				continue
			}
			provided := false
			if len(byName[top]) == 0 || m.steps > maxModuleSteps { // what is a package is not known then
				out[top] = true
				continue
			}
			for _, module := range m.find(file, tops, top, true) {
				provided = provided || m.follow(module, rest, false)
			}
			if !provided {
				out[top] = true
			}
		}
	}
	return out, nil
}

// find returns the modules called top where Python finds the ones of an application: in a directory above the file, or
// in the src or lib of one. It does not search the directory of a package, so in app/redis.py of the package app, redis is
// another module. marked tells whether the directories without __init__.py are marked already. known keeps the answers for
// the file.
func (m *localModules) find(f importingFile, known map[string][]*moduleNode, top string, marked bool) []*moduleNode {
	modules, ok := known[top]
	if ok {
		return modules
	}
	for dir := f.dir; dir != nil; dir = dir.parent {
		m.steps++
		for _, root := range []*moduleNode{dir, dir.children["src"], dir.children["lib"]} {
			if root != nil && !root.pkg && !(marked && root.imported) {
				if module := root.children[top]; module != nil && module != f.module {
					modules = append(modules, module)
				}
			}
		}
	}
	known[top] = modules
	return modules
}

// markRelative marks the directories that a relative import goes through.
func (m *localModules) markRelative(f importingFile, name string) {
	rest := strings.TrimLeft(name, ".")
	dir := f.dir
	for range len(name) - len(rest) - 1 {
		dir.imported = true
		if dir = dir.parent; dir == nil {
			return
		}
	}
	dir.imported = true
	m.follow(dir, rest, true)
}

// follow reports whether n has what an import names after it. An installed package goes before a directory without
// __init__.py, so such a directory must have each part of the name, up to a module that is a file or a package. mark
// marks the directories on the way, which the code imports as packages.
func (m *localModules) follow(n *moduleNode, rest string, mark bool) bool {
	m.steps++
	for rest != "" && rest != "*" {
		m.steps++
		if n.regular && !mark {
			return true
		}
		var name string
		name, rest, _ = strings.Cut(rest, ".")
		next := n.children[name]
		if next == nil {
			return n.regular
		}
		if mark {
			n.imported = true
			next.imported = true
		}
		n = next
	}
	return n.regular
}
