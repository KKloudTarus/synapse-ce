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
	// cppMaxName bounds the qualified names that the scan builds, in bytes. An alias or a nested namespace puts a
	// long text into every name that uses it, so without a bound the names of a file can take the square of its
	// size. Past the bound a name is not resolved, and the file counts as not completely read.
	cppMaxName = 256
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
	// cppMemberHeadRE with template arguments nested at most one level (`S<std::vector<X>>::`), so an argument
	// list cannot run across the return type into the qualifier (`ns::Box<X> S<X>::go(`).
	cppMemberQualsRE = regexp.MustCompile(`^[^(]*?((?:[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^()<>]*(?:<[^()<>]*>[^()<>]*)*>)?\s*::\s*)+)` + cppMemberNameRE)
	// `inline namespace v1 {`, whose members are visible in the enclosing namespace.
	cppInlineNamespaceRE = regexp.MustCompile(`\binline\s+namespace\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:\[\[[^\]]*\]\]\s*)?$`)
)

// cppBlock is one recorded brace scope.
type cppBlock struct {
	open, close int
	parent      int      // nearest recorded enclosing block, -1 for file scope
	kind        int      // cppBlockPlain, cppBlockNamespace, cppBlockClass or cppBlockMember
	key         string   // the qualified path of a namespace block
	name        string   // last segment of a namespace or class name, or the qualifier of an out-of-line definition
	quals       []string // every qualifier of an out-of-line definition, outermost first
	bases       bool     // a class head with a base clause, whose bases may declare any name
}

// cppAlias is one name binding the file states.
type cppAlias struct {
	pos   int
	block int      // index of the innermost recorded block that declares it, -1 for file scope
	segs  []string // the qualified target, nil when it is longer than cppMaxName
	space bool     // a namespace alias, which applies only as the leading segment of a longer name
}

// cppNames holds the name bindings that make an unqualified spelling resolvable, scoped to their blocks.
type cppNames struct {
	blocks []cppBlock
	byName map[string][]cppAlias // declarations per bound name, in position order
	types  map[string]bool       // qualified targets of alias declarations and typedefs, which name types
	opened []string              // namespaces a `using namespace` directive opens, aliases expanded, sorted
	deep   bool                  // nesting passed cppMaxNesting, so no scope is trusted for a bound name
	long   *bool                 // set when a name passed cppMaxName
	based  map[string]bool       // class names with a base clause in some head of that name
}

// cppBraceHead returns the text between the previous `;`, `{` or `}` and the brace at open, and whether that
// text is longer than cppMaxScopeHead (in which case the returned head is truncated). For a constructor body,
// the head ends where its member initializers start (`F::F()` for `F::F() : b_{1} {`).
func cppBraceHead(body string, open int) (string, bool) {
	if colon := cppInitListColon(body, open); colon >= 0 {
		open = colon
	}
	start := open
	for start > 0 && body[start-1] != ';' && body[start-1] != '{' && body[start-1] != '}' {
		if open-start >= cppMaxScopeHead {
			return body[start:open], true
		}
		start--
	}
	return body[start:open], false
}

// cppInitListColon returns the `:` that starts the member initializers before the constructor body brace at
// open (`F::F() : b_{1}, c_([]{ return 2; }()) {`), or -1. The walk back crosses only initializers: what is
// inside parentheses and each initializer's braces are skipped, and anything else that ends a statement
// stops it, so the regular expressions that classify a head never see the initializers.
func cppInitListColon(body string, open int) int {
	p := cppPrevByte(body, open)
	if p < 0 || body[p] != ')' && body[p] != '}' {
		return -1
	}
	depth := 0
	for i := p; i >= 0 && open-i < cppMaxScopeHead; i-- {
		switch c := body[i]; {
		case c == ')':
			depth++
		case c == '(':
			if depth == 0 {
				return -1
			}
			depth--
		case depth > 0:
		case c == '}':
			lb := cppInitializerOpen(body, i, open)
			if lb < 0 {
				return -1
			}
			i = lb
		case c == ';' || c == '{':
			return -1
		case c == ':' && (i == 0 || body[i-1] != ':') && (i+1 == len(body) || body[i+1] != ':'):
			if cppStartsInitList(body, i) {
				return i
			}
			return -1
		}
	}
	return -1
}

// cppInitializerOpen returns the opening brace of the member initializer (`: b_{1}`, `, Base<T>{x}`) that the
// `}` at close ends, or -1 when that brace is anything else. The walk back stays within cppMaxScopeHead of open.
func cppInitializerOpen(body string, close, open int) int {
	depth, lb := 0, -1
	for i := close; i >= 0 && open-i < cppMaxScopeHead && lb < 0; i-- {
		switch body[i] {
		case '}':
			depth++
		case '{':
			if depth--; depth == 0 {
				lb = i
			}
		}
	}
	if lb < 0 {
		return -1
	}
	p := cppPrevByte(body, lb)
	if p >= 0 && body[p] == '>' {
		angle := 0
		for ; p >= 0 && open-p < cppMaxScopeHead; p-- {
			if body[p] == '>' {
				angle++
			} else if body[p] == '<' {
				if angle--; angle == 0 {
					break
				}
			}
		}
		p = cppPrevByte(body, p)
	}
	if p < 0 || !cppIdentByte(body[p]) {
		return -1
	}
	for p >= 0 && cppIdentByte(body[p]) {
		p--
	}
	q := cppPrevByte(body, p+1)
	if q >= 0 && (body[q] == ',' || body[q] == ':' && (q == 0 || body[q-1] != ':')) {
		return lb
	}
	return -1
}

// cppIsClassHead reports whether a brace head opens a class, struct, union or scoped enum body.
func cppIsClassHead(head string) bool {
	return cppClassHeadRE.MatchString(head) && !strings.Contains(head, "(")
}

// cppClassifyBlock reports the kind of the brace scope at open and its name: the namespace path, the class
// name, or the qualifiers of an out-of-line definition (`A::B` for `void A::B::f() {`). bases reports a class
// head with a base clause.
func cppClassifyBlock(body string, open int) (kind int, name string, quals []string, bases bool) {
	head, long := cppBraceHead(body, open)
	if long {
		return cppBlockPlain, "", nil, false
	}
	if m := cppNamespaceHeadRE.FindStringSubmatch(head); m != nil {
		if m[1] == "" || cppInlineNamespaceRE.MatchString(head) {
			return cppBlockTransparent, "", nil, false
		}
		path := strings.Join(strings.Fields(cppInlineRE.ReplaceAllString(m[1], "")), "")
		return cppBlockNamespace, path, nil, false
	}
	if cppIsClassHead(head) {
		if loc := cppTemplateHeadRE.FindStringIndex(head); loc != nil {
			head = cppSkipTemplateHead(head, loc[1]-1)
		}
		if m := cppClassNameRE.FindStringSubmatchIndex(head); m != nil {
			segs := splitCppName(head[m[2]:m[3]])
			return cppBlockClass, segs[len(segs)-1], nil, cppHasBaseClause(head[m[3]:])
		}
		return cppBlockClass, "", nil, cppHasBaseClause(head)
	}
	if quals, ok := cppMemberHead(head); ok {
		name := ""
		if len(quals) > 0 {
			name = quals[len(quals)-1]
		}
		return cppBlockMember, name, quals, false
	}
	return cppBlockPlain, "", nil, false
}

// cppHasBaseClause reports whether the text after a class name holds a single `:` (`final : public Base`).
func cppHasBaseClause(rest string) bool {
	for i := 0; i < len(rest); i++ {
		if rest[i] == ':' && (i == 0 || rest[i-1] != ':') && (i+1 == len(rest) || rest[i+1] != ':') {
			return true
		}
	}
	return false
}

// cppMemberHead matches an out-of-line definition head and returns its qualifiers, after any leading template
// parameter lists. Template arguments in a qualifier are read to one nested level (`S<std::vector<X>>::`). A
// head that only the looser cppMemberHeadRE matches, such as one with deeper template arguments, is still a
// definition, but with no qualifiers, so its body withholds every name it does not declare.
func cppMemberHead(head string) ([]string, bool) {
	for {
		loc := cppTemplateHeadRE.FindStringIndex(head)
		if loc == nil {
			break
		}
		head = cppSkipTemplateHead(head, loc[1]-1)
	}
	head = cppBlankLeadingGroups(head)
	if m := cppMemberQualsRE.FindStringSubmatchIndex(head); m != nil {
		if !cppDefinitionHead(head, m) {
			return nil, false
		}
		quals := cppQualifiers(head[m[2]:m[3]])
		return quals, len(quals) > 0
	}
	if m := cppMemberHeadRE.FindStringSubmatchIndex(head); m != nil && cppDefinitionHead(head, m) {
		return nil, true
	}
	return nil, false
}

// cppBlankLeadingGroups returns head with each balanced parenthesized group before the parameter list replaced by
// spaces, offsets kept, so a return type or attribute with parentheses (`decltype(auto) S::get(`,
// `std::function<void(int)> S::handler(`, `__attribute__((x)) void S::f(`) does not hide the qualifier. The
// parameter list is the first group that follows a qualified name (`S::get(`, `S::~S(`); nothing from a qualified
// `::operator` on is blanked, and an unbalanced group stops the blanking. Each byte is visited at most twice.
func cppBlankLeadingGroups(head string) string {
	stop := len(head)
	for from := 0; from < len(head); {
		k := strings.Index(head[from:], "operator")
		if k < 0 {
			break
		}
		k += from
		if q := cppPrevByte(head, k); q >= 1 && head[q] == ':' && head[q-1] == ':' &&
			(k+8 == len(head) || !cppIdentByte(head[k+8])) {
			stop = k
			break
		}
		from = k + 8
	}
	var b []byte
	for i := 0; i < stop; i++ {
		if head[i] != '(' {
			continue
		}
		if cppFollowsQualifiedName(head, i) {
			break
		}
		depth, j := 0, i
		for ; j < len(head); j++ {
			if head[j] == '(' {
				depth++
			} else if head[j] == ')' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		if j == len(head) {
			break
		}
		if b == nil {
			b = []byte(head)
		}
		for k := i; k <= j; k++ {
			b[k] = ' '
		}
		i = j
	}
	if b == nil {
		return head
	}
	return string(b)
}

// cppFollowsQualifiedName reports whether the parenthesis at open follows a qualified name (`S::get(`, `S::~S(`).
func cppFollowsQualifiedName(head string, open int) bool {
	p := cppPrevByte(head, open)
	s := p
	for s >= 0 && cppIdentByte(head[s]) {
		s--
	}
	if s == p {
		return false
	}
	q := cppPrevByte(head, s+1)
	if q >= 0 && head[q] == '~' {
		q = cppPrevByte(head, q)
	}
	return q >= 1 && head[q] == ':' && head[q-1] == ':'
}

// cppDefinitionHead reports whether a member-head match m ends the head as a definition does: with the parameter
// list, its specifiers or a constructor's member initializers. A lambda passed to a qualified call
// (`ns::run([&]{`) or a call followed by another declarator (`auto a = ns::make(1), b{`) is not a definition.
func cppDefinitionHead(head string, m []int) bool {
	depth, end := 0, -1
	for i := m[1] - 1; i < len(head) && end < 0; i++ {
		switch head[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				end = i
			}
		}
	}
	if end < 0 {
		return false
	}
	// Before the name, a conditional operator (`c ? ns::pick() : [&]{`), a statement keyword (`case ns::kind(): {`,
	// `while (x) ns::g() {`), a preprocessor directive (`#define BEGIN(x) ns::f(x) {`) or an unclosed `<`
	// (`ASSERT_TRUE(ok) << ns::f() {`) makes it an expression.
	prefix := head[:m[2]]
	if strings.IndexByte(prefix, '?') >= 0 || strings.HasPrefix(strings.TrimLeft(prefix, " \t\r\n"), "#") ||
		strings.Count(prefix, "<") > strings.Count(prefix, ">") || cppHasStatementKeyword(prefix) {
		return false
	}
	rest := head[end+1:]
	depth, parens := 0, 0
scan:
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
			parens++
		case '<':
			depth++
		case ')':
			depth--
			parens--
		case '>':
			if i == 0 || rest[i-1] != '-' {
				depth--
			}
		case ':':
			if depth == 0 && (i == 0 || rest[i-1] != ':') && (i+1 == len(rest) || rest[i+1] != ':') {
				break scan // member initializers follow
			}
		case ',', '=', '?', ']':
			if depth == 0 {
				return false // another declarator, an initializer or an operand (`int buf[ns::size()] {`)
			}
		}
	}
	return parens <= 0 // a call still open, as in `ns::async(job).then([&]{`, is not a definition
}

// cppStatementKeywords are keywords that start or continue a statement, so a qualified call after one is an
// expression, not a definition head. decltype and requires are not here: they appear in definition heads.
var cppStatementKeywords = map[string]bool{
	"case": true, "if": true, "while": true, "for": true, "switch": true, "return": true, "else": true, "do": true,
	"throw": true, "goto": true, "new": true, "delete": true, "co_return": true, "co_await": true, "co_yield": true,
}

// cppHasStatementKeyword reports whether text holds a word in cppStatementKeywords.
func cppHasStatementKeyword(text string) bool {
	for i := 0; i < len(text); {
		if !cppIdentByte(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && cppIdentByte(text[j]) {
			j++
		}
		if cppStatementKeywords[text[i:j]] {
			return true
		}
		i = j
	}
	return false
}

// cppQualifiers returns the names of a qualifier spelling such as `ns::S<T>::`, without template arguments.
func cppQualifiers(q string) []string {
	var segs []string
	depth := 0
	for i := 0; i < len(q); {
		switch c := q[i]; {
		case c == '<':
			depth++
			i++
		case c == '>':
			depth--
			i++
		case depth == 0 && cppIdentByte(c):
			j := i
			for j < len(q) && cppIdentByte(q[j]) {
				j++
			}
			segs = append(segs, q[i:j])
			i = j
		default:
			i++
		}
	}
	return segs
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
	n := cppNames{byName: map[string][]cppAlias{}, types: map[string]bool{}, based: map[string]bool{}, long: new(bool)}
	var decls []struct {
		pos  int
		name string
		a    cppAlias
	}
	add := func(pos int, name string, segs []string, space bool) {
		if cppNameLen(segs) > cppMaxName {
			*n.long = true
			segs = nil
		}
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
		if cppNameLen(segs) <= cppMaxName {
			n.types[strings.Join(segs, "::")] = true
		}
	}
	for _, m := range cppTypedefRE.FindAllStringSubmatchIndex(body, -1) {
		segs := splitCppName(body[m[2]:m[3]])
		add(m[0], body[m[4]:m[5]], segs, false)
		if cppNameLen(segs) <= cppMaxName {
			n.types[strings.Join(segs, "::")] = true
		}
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
				kind, name, quals, bases := cppBlockPlain, "", []string(nil), false
				if containsWordBefore(body, i) {
					kind, name, quals, bases = cppClassifyBlock(body, i)
				}
				f := frame{rec: -1, nearest: parent.nearest, ns: parent.ns}
				if kind != cppBlockTransparent && (kind != cppBlockPlain || holds[i]) {
					b := cppBlock{open: i, close: len(body), parent: parent.nearest, kind: kind}
					switch kind {
					case cppBlockNamespace:
						if len(parent.ns)+len("::")+len(name) > cppMaxName {
							n.deep, *n.long = true, true
							name, f.ns = "", parent.ns
						} else {
							f.ns = parent.ns + "::" + name
						}
						b.key = f.ns
						segs := strings.Split(name, "::")
						b.name = segs[len(segs)-1]
					case cppBlockClass:
						b.name, b.bases = name, bases
						if bases {
							n.based[name] = true
						}
					case cppBlockMember:
						b.name, b.quals = name, quals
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
			segs = cppExpand(a, segs)
		}
		if name, ok := n.joined(segs); ok {
			opened[name] = true
		}
	}
	n.opened = sortedKeys(opened)
	return n
}

// containsWordBefore reports whether the brace at open has an identifier character among the bytes just
// before it, or follows a member initializer, so a run of bare punctuation (`{{{`, `}{`) skips the head
// classification.
func containsWordBefore(body string, open int) bool {
	for i := open - 1; i >= 0 && open-i <= cppMaxScopeHead; i-- {
		switch c := body[i]; {
		case cppIdentByte(c):
			return true
		case c == '}':
			return cppInitListColon(body, open) >= 0
		case c == ';' || c == '{':
			return false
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
	// A base class may declare any type or member name; only a namespace alias cannot be a class member.
	typed := false
	for _, a := range decls {
		typed = typed || applies(a) && !a.space
	}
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
		return cppAlias{}, false, blk.bases && typed
	case cppBlockMember:
		if a, ok := latest(own); ok {
			return a, true, false
		}
		if len(blk.quals) == 0 {
			return cppAlias{}, false, true // a definition whose qualifiers were not read
		}
		// The qualifiers are searched innermost first (`void A::B::f()` looks in B, then A), each as every class
		// or namespace of that name; a class with a base clause stops the lookup, and so does a scope of that
		// name that is not directly inside the next qualifier out, which may be an unrelated one.
		for i := len(blk.quals) - 1; i >= 0; i-- {
			q := blk.quals[i]
			var out cppAlias
			found := false
			for _, a := range decls {
				if a.block < 0 || !applies(a) {
					continue
				}
				scope := n.blocks[a.block]
				if scope.name != q || scope.kind != cppBlockClass && scope.kind != cppBlockNamespace {
					continue
				}
				if i > 0 && !n.nestedIn(scope, blk.quals[i-1]) {
					return cppAlias{}, false, true
				}
				if found && strings.Join(out.segs, "::") != strings.Join(a.segs, "::") {
					return cppAlias{}, false, true // two scopes of that name disagree
				}
				out, found = a, true
			}
			if found {
				return out, true, false
			}
			if typed && n.based[q] {
				return cppAlias{}, false, true
			}
		}
		return cppAlias{}, false, false
	default:
		a, ok := latest(own)
		return a, ok, false
	}
}

// nestedIn reports whether a class or namespace scope sits directly inside a class or namespace named outer.
func (n cppNames) nestedIn(scope cppBlock, outer string) bool {
	if scope.kind == cppBlockNamespace {
		return strings.HasSuffix(strings.TrimSuffix(scope.key, "::"+scope.name), "::"+outer)
	}
	if scope.parent < 0 {
		return false
	}
	p := n.blocks[scope.parent]
	return p.name == outer && (p.kind == cppBlockClass || p.kind == cppBlockNamespace)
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
		segs = cppExpand(a, segs)
	}
	if len(segs) < 2 {
		return "", false
	}
	return n.joined(segs)
}

// cppExpand replaces the leading segment, which a binds, with its target. The result is nil when the target is too
// long to be used.
func cppExpand(a cppAlias, segs []string) []string {
	if a.segs == nil {
		return nil
	}
	return append(append([]string(nil), a.segs...), segs[1:]...)
}

// joined spells a qualified name, unless it is empty or longer than cppMaxName.
func (n cppNames) joined(segs []string) (string, bool) {
	if cppNameLen(segs) > cppMaxName {
		*n.long = true
		return "", false
	}
	return strings.Join(segs, "::"), len(segs) > 0
}

// cppNameLen returns the length of the segments joined with "::".
func cppNameLen(segs []string) int {
	size := 2 * max(len(segs)-1, 0)
	for _, seg := range segs {
		size += len(seg)
	}
	return size
}

// declaredAt reports whether a binding of the single name applies at pos (bound), and whether some scope
// around pos declares the name at all (declared), which includes a binding the lookup cannot settle.
func (n cppNames) declaredAt(name string, pos int) (bound, declared bool) {
	_, found, stop := n.lookup(name, false, pos)
	return found, found || stop
}
