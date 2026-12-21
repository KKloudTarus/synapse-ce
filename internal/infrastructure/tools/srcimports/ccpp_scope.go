package srcimports

import (
	"regexp"
	"sort"
	"strings"
)

// C/C++ name bindings scoped to the block that declares them.
//
// A namespace alias, a using-declaration, an alias declaration or a typedef applies only inside the class,
// namespace or block that declares it, from its declaration on. A use resolves against the innermost
// enclosing scope that declares the name and falls back outward to file scope:
//
//   - a plain block (function body, statement block) and file scope apply a binding declared earlier in it;
//   - a namespace applies a binding declared earlier in any block of the same namespace, so a reopened
//     namespace sees its earlier aliases; an anonymous or inline namespace adds no scope of its own, since its
//     members are visible in the enclosing one;
//   - a class body applies a binding declared earlier in it; one declared later in the same class body stops
//     the lookup with no result, because a member function body would see it and an outer binding of the same
//     name must not stand in for it;
//   - an out-of-line definition (`void S::go() {`, `R S::operator+(...) {`) applies, after its own block, the
//     bindings of every class or namespace named S in the file; when they disagree the lookup stops with no
//     result.
//
// Only blocks that can change a lookup are recorded: namespaces, classes, out-of-line definitions and blocks
// that declare a binding. Each lookup walks at most cppMaxScopeSteps recorded blocks and considers at most
// cppMaxAliasDecls declarations of one name; past either bound it stops with no result, which only withholds
// a reference. The record is built in one pass over the file.

const (
	cppBlockPlain = iota
	cppBlockNamespace
	cppBlockClass
	cppBlockMember
	// cppBlockTransparent is an anonymous or inline namespace, whose names belong to the enclosing scope.
	cppBlockTransparent
)

const (
	// cppMaxScopeSteps bounds the recorded blocks one lookup walks, including the blocks it climbs to find
	// the innermost one that encloses a position.
	cppMaxScopeSteps = 64
	// cppMaxAliasDecls bounds the declarations of one name a lookup considers.
	cppMaxAliasDecls = 32
)

var (
	// `namespace a {`, `namespace a::b {`, `inline namespace v1 {` or an anonymous `namespace {`, at the end
	// of a brace head.
	cppNamespaceHeadRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])namespace\s*((?:[A-Za-z_][A-Za-z0-9_]*)(?:\s*::\s*(?:inline\s+)?[A-Za-z_][A-Za-z0-9_]*)*)?\s*(?:\[\[[^\]]*\]\]\s*)?$`)
	// The name a class head declares: `class Name`, `struct ns::Name : Base`, `enum class Color`.
	cppClassNameRE = regexp.MustCompile(`\b(?:class|struct|union)\s+(?:(?:\[\[[^\]]*\]\]|alignas\s*\([^)]*\))\s*)*((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)`)
	// A leading `template <...>` parameter list, whose `class T` parameters name no class.
	cppTemplateHeadRE = regexp.MustCompile(`^\s*template\s*<`)
	// The `inline` keyword of a nested inline namespace (`namespace a::inline v1`).
	cppInlineRE = regexp.MustCompile(`\binline\s+`)
	// `inline namespace v1 {`, whose members are visible in the enclosing namespace.
	cppInlineNamespaceRE = regexp.MustCompile(`\binline\s+namespace\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:\[\[[^\]]*\]\]\s*)?$`)
)

// cppBlock is one recorded brace scope.
type cppBlock struct {
	open, close int
	parent      int    // nearest recorded enclosing block, -1 for file scope
	kind        int    // cppBlockPlain, cppBlockNamespace, cppBlockClass or cppBlockMember
	key         string // the qualified path of a namespace block
	name        string // last segment of a namespace or class name, or the qualifier of an out-of-line definition
}

// cppAlias is one name binding the file states.
type cppAlias struct {
	pos   int
	block int      // index of the innermost recorded block that declares it, -1 for file scope
	segs  []string // the qualified target
	space bool     // a namespace alias, which applies only as the leading segment of a longer name
}

// cppNames holds the name bindings that make an unqualified spelling resolvable, scoped to their blocks.
type cppNames struct {
	blocks []cppBlock
	byName map[string][]cppAlias // declarations per bound name, in position order
	types  map[string]bool       // qualified targets of alias declarations and typedefs, which name types
	opened []string              // namespaces a `using namespace` directive opens, aliases expanded, sorted
	deep   bool                  // nesting passed cppMaxNesting, so no scope is trusted for a bound name
}

// cppBraceHead returns the text between the previous `;`, `{` or `}` and the brace at open, and whether that
// text is longer than cppMaxScopeHead (in which case the returned head is truncated).
func cppBraceHead(body string, open int) (string, bool) {
	start := open
	for start > 0 && body[start-1] != ';' && body[start-1] != '{' && body[start-1] != '}' {
		if open-start >= cppMaxScopeHead {
			return body[start:open], true
		}
		start--
	}
	return body[start:open], false
}

// cppIsClassHead reports whether a brace head opens a class, struct, union or scoped enum body.
func cppIsClassHead(head string) bool {
	return cppClassHeadRE.MatchString(head) && !strings.Contains(head, "(")
}

// cppClassifyBlock reports the kind of the brace scope at open and its name: the namespace path, the class
// name, or the qualifier of an out-of-line definition.
func cppClassifyBlock(body string, open int) (int, string) {
	head, long := cppBraceHead(body, open)
	if long {
		return cppBlockPlain, ""
	}
	if m := cppNamespaceHeadRE.FindStringSubmatch(head); m != nil {
		if m[1] == "" || cppInlineNamespaceRE.MatchString(head) {
			return cppBlockTransparent, ""
		}
		path := strings.Join(strings.Fields(cppInlineRE.ReplaceAllString(m[1], "")), "")
		return cppBlockNamespace, path
	}
	if cppIsClassHead(head) {
		if loc := cppTemplateHeadRE.FindStringIndex(head); loc != nil {
			head = cppSkipTemplateHead(head, loc[1]-1)
		}
		if m := cppClassNameRE.FindStringSubmatch(head); m != nil {
			segs := splitCppName(m[1])
			return cppBlockClass, segs[len(segs)-1]
		}
		return cppBlockClass, ""
	}
	// A lambda passed to a qualified call (`ns::run([&]{`) leaves a parenthesis open: its body belongs to the
	// enclosing function, not to a member of ns.
	if m := cppMemberHeadRE.FindStringSubmatch(head); m != nil && strings.Count(head, "(") == strings.Count(head, ")") {
		return cppBlockMember, m[1]
	}
	return cppBlockPlain, ""
}

// cppSkipTemplateHead returns head after the template parameter list whose `<` is at lt.
func cppSkipTemplateHead(head string, lt int) string {
	depth := 0
	for i := lt; i < len(head); i++ {
		switch head[i] {
		case '<':
			depth++
		case '>':
			if depth--; depth == 0 {
				return head[i+1:]
			}
		}
	}
	return ""
}

// collectCppNames records the file's name bindings and the scopes that declare them.
func collectCppNames(body string) cppNames {
	n := cppNames{byName: map[string][]cppAlias{}, types: map[string]bool{}}
	var decls []struct {
		pos  int
		name string
		a    cppAlias
	}
	add := func(pos int, name string, segs []string, space bool) {
		decls = append(decls, struct {
			pos  int
			name string
			a    cppAlias
		}{pos, name, cppAlias{pos: pos, segs: segs, space: space}})
	}
	for _, m := range cppNamespaceAliasRE.FindAllStringSubmatchIndex(body, -1) {
		add(m[0], body[m[2]:m[3]], splitCppName(body[m[4]:m[5]]), true)
	}
	for _, m := range cppUsingDeclRE.FindAllStringSubmatchIndex(body, -1) {
		segs := splitCppName(body[m[2]:m[3]])
		add(m[0], segs[len(segs)-1], segs, false)
	}
	for _, m := range cppUsingAliasRE.FindAllStringSubmatchIndex(body, -1) {
		segs := splitCppName(body[m[4]:m[5]])
		add(m[0], body[m[2]:m[3]], segs, false)
		n.types[strings.Join(segs, "::")] = true
	}
	for _, m := range cppTypedefRE.FindAllStringSubmatchIndex(body, -1) {
		segs := splitCppName(body[m[2]:m[3]])
		add(m[0], body[m[4]:m[5]], segs, false)
		n.types[strings.Join(segs, "::")] = true
	}
	sort.SliceStable(decls, func(a, b int) bool { return decls[a].pos < decls[b].pos })

	// Which blocks directly hold a declaration is found first, with a stack of brace offsets only, so the
	// second pass records just the plain blocks that matter.
	holds := map[int]bool{}
	var opens []int
	overflow := 0 // braces opened past cppMaxNesting, which are not tracked
	k := 0
	for i := 0; i < len(body) && k < len(decls); i++ {
		for k < len(decls) && decls[k].pos <= i {
			if len(opens) > 0 {
				holds[opens[len(opens)-1]] = true
			}
			k++
		}
		switch body[i] {
		case '{':
			if len(opens) < cppMaxNesting {
				opens = append(opens, i)
			} else {
				overflow++
			}
		case '}':
			if overflow > 0 {
				overflow--
			} else if len(opens) > 0 {
				opens = opens[:len(opens)-1]
			}
		}
	}

	type frame struct {
		rec     int    // recorded index of this block, or -1
		nearest int    // nearest recorded block at or above this one, -1 for file scope
		ns      string // qualified namespace path at this block
	}
	var stack []frame
	top := func() frame {
		if len(stack) == 0 {
			return frame{rec: -1, nearest: -1}
		}
		return stack[len(stack)-1]
	}
	k, overflow = 0, 0
	place := func(i int) {
		for k < len(decls) && decls[k].pos <= i {
			d := decls[k]
			d.a.block = top().nearest
			n.byName[d.name] = append(n.byName[d.name], d.a)
			k++
		}
	}
	if len(decls) > 0 {
		for i := 0; i < len(body); i++ {
			place(i)
			switch body[i] {
			case '{':
				if len(stack) >= cppMaxNesting {
					n.deep = true
					overflow++
					continue
				}
				parent := top()
				kind, name := cppBlockPlain, ""
				if containsWordBefore(body, i) {
					kind, name = cppClassifyBlock(body, i)
				}
				f := frame{rec: -1, nearest: parent.nearest, ns: parent.ns}
				if kind != cppBlockTransparent && (kind != cppBlockPlain || holds[i]) {
					b := cppBlock{open: i, close: len(body), parent: parent.nearest, kind: kind}
					switch kind {
					case cppBlockNamespace:
						f.ns = parent.ns + "::" + name
						b.key = f.ns
						segs := strings.Split(name, "::")
						b.name = segs[len(segs)-1]
					case cppBlockClass, cppBlockMember:
						b.name = name
					}
					n.blocks = append(n.blocks, b)
					f.rec = len(n.blocks) - 1
					f.nearest = f.rec
				}
				stack = append(stack, f)
			case '}':
				if overflow > 0 {
					overflow--
				} else if len(stack) > 0 {
					if f := stack[len(stack)-1]; f.rec >= 0 {
						n.blocks[f.rec].close = i
					}
					stack = stack[:len(stack)-1]
				}
			}
		}
		place(len(body))
	}

	opened := map[string]bool{}
	for _, m := range cppUsingNamespaceRE.FindAllStringSubmatchIndex(body, -1) {
		segs := splitCppName(body[m[2]:m[3]])
		if a, ok, _ := n.lookup(segs[0], true, m[0]); ok {
			segs = append(append([]string(nil), a.segs...), segs[1:]...)
		}
		opened[strings.Join(segs, "::")] = true
	}
	n.opened = sortedKeys(opened)
	return n
}

// containsWordBefore reports whether the brace at open has an identifier character among the bytes just
// before it, so a run of bare punctuation (`{{{`, `}{`) skips the head classification.
func containsWordBefore(body string, open int) bool {
	for i := open - 1; i >= 0 && open-i <= cppMaxScopeHead; i-- {
		switch c := body[i]; {
		case c == ';' || c == '{' || c == '}':
			return false
		case cppIdentByte(c):
			return true
		}
	}
	return false
}

// innermost returns the innermost recorded block that encloses pos, -1 for file scope, and false when the
// climb passes cppMaxScopeSteps.
func (n cppNames) innermost(pos int) (int, bool) {
	i := sort.Search(len(n.blocks), func(i int) bool { return n.blocks[i].open >= pos }) - 1
	for steps := 0; i >= 0 && n.blocks[i].close < pos; steps++ {
		if steps >= cppMaxScopeSteps {
			return -1, false
		}
		i = n.blocks[i].parent
	}
	return i, true
}

// lookup finds the binding of name that applies at pos. space admits namespace aliases, which apply only as
// the leading segment of a longer name. stop is true when a scope makes the answer ambiguous; the caller then
// resolves nothing rather than fall back to an outer binding.
func (n cppNames) lookup(name string, space bool, pos int) (cppAlias, bool, bool) {
	decls := n.byName[name]
	if len(decls) == 0 {
		return cppAlias{}, false, false
	}
	if n.deep || len(decls) > cppMaxAliasDecls {
		return cppAlias{}, false, true
	}
	b, ok := n.innermost(pos)
	if !ok {
		return cppAlias{}, false, true
	}
	for steps := 0; ; steps++ {
		if steps >= cppMaxScopeSteps {
			return cppAlias{}, false, true
		}
		if a, found, stop := n.lookupIn(decls, b, space, pos); found || stop {
			return a, found, stop
		}
		if b < 0 {
			return cppAlias{}, false, false
		}
		b = n.blocks[b].parent
	}
}

// lookupIn applies the rule of block b (or file scope, b < 0) to the declarations of one name.
func (n cppNames) lookupIn(decls []cppAlias, b int, space bool, pos int) (cppAlias, bool, bool) {
	applies := func(a cppAlias) bool { return space || !a.space }
	latest := func(match func(cppAlias) bool) (cppAlias, bool) {
		var out cppAlias
		found := false
		for _, a := range decls {
			if a.pos < pos && applies(a) && match(a) {
				out, found = a, true
			}
		}
		return out, found
	}
	own := func(a cppAlias) bool { return a.block == b }
	if b < 0 {
		a, ok := latest(own)
		return a, ok, false
	}
	blk := n.blocks[b]
	switch blk.kind {
	case cppBlockNamespace:
		a, ok := latest(func(a cppAlias) bool {
			return a.block >= 0 && n.blocks[a.block].kind == cppBlockNamespace && n.blocks[a.block].key == blk.key
		})
		return a, ok, false
	case cppBlockClass:
		if a, ok := latest(own); ok {
			return a, true, false
		}
		for _, a := range decls {
			if own(a) && applies(a) {
				return cppAlias{}, false, true // declared later in this class body
			}
		}
		return cppAlias{}, false, false
	case cppBlockMember:
		if a, ok := latest(own); ok {
			return a, true, false
		}
		if blk.name == "" {
			return cppAlias{}, false, false
		}
		var out cppAlias
		found := false
		for _, a := range decls {
			if a.block < 0 || !applies(a) {
				continue
			}
			scope := n.blocks[a.block]
			if scope.name != blk.name || scope.kind != cppBlockClass && scope.kind != cppBlockNamespace {
				continue
			}
			if found && strings.Join(out.segs, "::") != strings.Join(a.segs, "::") {
				return cppAlias{}, false, true // two scopes of that name disagree
			}
			out, found = a, true
		}
		return out, found, false
	default:
		a, ok := latest(own)
		return a, ok, false
	}
}

// resolveAt expands a namespace alias or a bound leading name as it applies at pos and reports the qualified
// spelling. ok is false when the result still has fewer than two segments, or when the scope that binds the
// leading name makes it ambiguous.
func (n cppNames) resolveAt(name string, pos int) (string, bool) {
	segs := splitCppName(name)
	if len(segs) == 0 {
		return "", false
	}
	a, found, stop := n.lookup(segs[0], len(segs) > 1, pos)
	if stop {
		return "", false
	}
	if found {
		segs = append(append([]string(nil), a.segs...), segs[1:]...)
	}
	if len(segs) < 2 {
		return "", false
	}
	return strings.Join(segs, "::"), true
}

// declaredAt reports whether a binding of the single name applies at pos (bound), and whether some scope
// around pos declares the name at all (declared), which includes a binding the lookup cannot settle.
func (n cppNames) declaredAt(name string, pos int) (bound, declared bool) {
	_, found, stop := n.lookup(name, false, pos)
	return found, found || stop
}
