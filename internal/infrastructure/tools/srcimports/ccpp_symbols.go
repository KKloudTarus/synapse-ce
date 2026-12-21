package srcimports

import (
	"bytes"
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
)

// C/C++ curated symbol-reference scanner, the SOURCE track of C/C++ reachability. It
// observes FULLY-QUALIFIED (namespace/class-scoped) symbol references in first-party C/C++ source and returns
// them for symreach's raise-only tail-match against the curated affected symbols. It is source-only (no
// build, no DWARF) and captures only references whose qualified identity the source itself states:
//
//   - a scope-qualified call or instantiation (`ns::Class::method(`, `ns::func<T>(`, `new ns::Class`);
//   - the same through a namespace alias (`namespace ce = curl::easy; ce::perform(`) or a using-declaration
//     (`using curl::easy::perform; perform(`);
//   - a member call whose receiver is a variable declared in an enclosing scope of the same file with a
//     qualified type (`curl::easy::Session s; s.setopt(` reports `curl::easy::Session::setopt`), including a
//     parameter, a pointer or reference, `auto p = new ns::Class`, `auto v = ns::Class{}`, a
//     `std::unique_ptr`/`std::shared_ptr` of the type, and a type named by a using-declaration, an alias
//     declaration or a typedef.
//
// Everything else stays unresolved and is never guessed into a qualified reference: macros, function
// pointers, dlopen/dlsym, string literals, an unqualified call that only `using namespace` could resolve, a
// member call whose receiver type is not declared in scope (`auto x = make(); x.close()`), a field reached
// through another member (`a.b.close()`), and a bare declaration (`ns::Options o;`), which names a type
// without calling it. The three call forms among them (using-namespace, unknown receiver, chained member)
// are reported separately as unresolved references with their file and line, so the missing compiler
// information stays visible instead of reading as "not referenced". That is sound because the consumer is RAISE-ONLY: a missed reference forgoes an urgency raise,
// it never hides a finding, and the C/C++ proof actors are excluded from the deterministic-reachability set
// so a verdict here can never become a VEX not_affected.
var (
	// A scope-qualified call `ns::Class::method(` or `ns::func(` (>=2 `::` segments), tolerating an optional
	// template argument list before the paren (`ns::func<int>(`). The template args are bounded by
	// [^;{}()] so a `<` comparison operator cannot be swallowed across a statement.
	cppQualifiedCallRE = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\s*(?:<[^;{}()]*>)?\s*\(`)
	// A scope-qualified instantiation `new ns::Class` (paren- or brace-initialized), captured by name.
	cppNewRE = regexp.MustCompile(`\bnew\s+([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)`)
	// An unqualified instantiation `new Class`, resolved only through a using-declaration or type alias.
	cppNewBareRE = regexp.MustCompile(`\bnew\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	// An unqualified call `name(`, resolved only through a using-declaration.
	cppBareCallRE = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{}()]*>)?\s*\(`)

	// `namespace ce = curl::easy;`
	cppNamespaceAliasRE = regexp.MustCompile(`\bnamespace\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:::)?([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*;`)
	// `using curl::easy::perform;` (a using-declaration; `using namespace x;` does not match).
	cppUsingDeclRE = regexp.MustCompile(`\busing\s+(?:typename\s+)?(?:::)?([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\s*;`)
	// `using namespace curl::easy;` (a using-directive, which opens every name in the namespace).
	cppUsingNamespaceRE = regexp.MustCompile(`\busing\s+namespace\s+(?:::)?([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*;`)
	// `using Pool = sql::Pool;`
	cppUsingAliasRE = regexp.MustCompile(`\busing\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:typename\s+)?(?:::)?([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\s*(?:<[^;]*>)?\s*;`)
	// `typedef sql::Result Res;`
	cppTypedefRE = regexp.MustCompile(`\btypedef\s+(?:(?:const|struct|class)\s+)*(?:::)?([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\s*(?:<[^;]*>)?\s*[*&]*\s*([A-Za-z_][A-Za-z0-9_]*)\s*;`)

	// A variable or parameter declaration `Type name` followed by its terminator. The type may be qualified,
	// templated, const, a pointer or a reference. Unqualified types bind only when an alias resolves them.
	// The template list is bounded: `,` and `=` end a match without ending a template list, so an unbounded
	// list would keep every earlier attempt alive to the end of the file and make the scan quadratic.
	cppDeclRE = regexp.MustCompile(`((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*(<[^;{}()]{0,128}>)?\s*(?:const\s*)?[*&]*\s*\b([A-Za-z_][A-Za-z0-9_]*)\s*([;=({,)\[])`)
	// `auto name = new Type`, `auto name = Type{` or `auto name = std::make_unique<Type>(`.
	cppAutoDeclRE = regexp.MustCompile(`\bauto\s*[*&]*\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(new\s+)?((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*(<[^;{}()]*>)?\s*([({])`)
	// A member call `recv.method(` or `recv->method(`.
	cppMemberCallRE = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\.|->)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{}()]*>)?\s*\(`)
)

// cppSmartPointers are the owning wrappers whose single template argument names the receiver's type.
var cppSmartPointers = map[string]bool{"std::unique_ptr": true, "std::shared_ptr": true}

// cppMakeHelpers are the factories whose single template argument names the constructed type.
var cppMakeHelpers = map[string]bool{"std::make_unique": true, "std::make_shared": true}

// cppSkipDir are build-output, dependency, and tooling directories that hold no first-party source.
var cppSkipDir = map[string]bool{
	"build": true, "_build": true, "out": true, "cmake-build-debug": true, "cmake-build-release": true,
	"CMakeFiles": true, ".deps": true, "third_party": true, "3rdparty": true, "extern": true,
	"vendor": true, "node_modules": true, ".git": true, ".idea": true, ".vs": true,
}

// cppExts are the C/C++ source and header extensions the scanner reads.
var cppExts = []string{".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp", ".inl", ".tcc"}

// CppSymbolScanner observes qualified C/C++ symbol references for raise-only reachability.
type CppSymbolScanner struct{ limits scanLimits }

var _ symreach.UnresolvedSymbolReferenceScanner = (*CppSymbolScanner)(nil)

// NewCppSymbolScanner returns a C/C++ symbol-reference scanner with the default source-walk limits.
func NewCppSymbolScanner() *CppSymbolScanner { return &CppSymbolScanner{limits: defaultScanLimits()} }

// ScanSymbolRefs walks dir and returns the scope-qualified C/C++ symbol references it observed.
func (s *CppSymbolScanner) ScanSymbolRefs(ctx context.Context, dir string) ([]string, error) {
	refs, _, err := s.ScanUnresolvedSymbolRefs(ctx, dir)
	return refs, err
}

// ScanUnresolvedSymbolRefs walks dir and returns the scope-qualified references, plus every call it saw but
// could not qualify. Unresolved references are de-duplicated by reason, called name and opened namespaces;
// each keeps its first location in path and line order, so the output does not depend on walk order.
func (s *CppSymbolScanner) ScanUnresolvedSymbolRefs(ctx context.Context, dir string) ([]string, []symreach.UnresolvedReference, error) {
	seen := map[string]bool{}
	unresolved := map[string]symreach.UnresolvedReference{}
	walker := newSourceWalker(s.limits, cppExts, cppSkipDir)
	_, err := walker.walk(ctx, dir, func(path string, content []byte, _ *scanAccumulator) {
		body := stripCppSource(string(content))
		lines := newLineIndex(body)
		cppFileRefs(body, func(ref string) {
			if ref = strings.TrimSpace(ref); ref != "" {
				seen[ref] = true
			}
		}, func(member, reason string, namespaces []string, pos int) {
			ref := symreach.UnresolvedReference{Member: member, Namespaces: namespaces, Reason: reason, ModulePath: path, Line: lines.line(pos)}
			key := reason + "\x00" + member + "\x00" + strings.Join(namespaces, ",")
			if prior, ok := unresolved[key]; !ok || ref.ModulePath < prior.ModulePath || ref.ModulePath == prior.ModulePath && ref.Line < prior.Line {
				unresolved[key] = ref
			}
		})
	})
	if err != nil {
		return nil, nil, err
	}
	out := make([]symreach.UnresolvedReference, 0, len(unresolved))
	for _, ref := range unresolved {
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Reason != b.Reason {
			return a.Reason < b.Reason
		}
		if a.Member != b.Member {
			return a.Member < b.Member
		}
		return strings.Join(a.Namespaces, ",") < strings.Join(b.Namespaces, ",")
	})
	return sortedKeys(seen), out, nil
}

// lineIndex maps a byte offset to its one-based line number.
type lineIndex []int

func newLineIndex(body string) lineIndex {
	idx := lineIndex{}
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			idx = append(idx, i)
		}
	}
	return idx
}

func (l lineIndex) line(pos int) int { return sort.SearchInts(l, pos) + 1 }

// cppMiss records a call the scanner saw but could not qualify: the called name, the reason, the namespaces
// a using-directive opened (for a using-namespace call only), and the byte offset of the call.
type cppMiss func(member, reason string, namespaces []string, pos int)

// stripCppSource removes C/C++ `//` line and `/* */` block comments, then blanks string and character
// literals so a quoted name (`dlsym(h, "SSL_read")`, `"ns::f("`) is never read as a reference.
func stripCppSource(body string) string {
	return blankCppLiterals(stripCppComments(body))
}

// stripCppComments removes C/C++ `//` line and `/* */` block comments (identical grammar to .NET/C#).
func stripCppComments(body string) string {
	return stripRustBlockComments(stripLineComments(body, "//"))
}

// blankCppLiterals replaces the contents of "..." and '...' literals with spaces, keeping the quotes and
// newlines so offsets and line numbers are unchanged. A raw string R"d(...)d" is blanked up to its own
// delimiter, across lines and embedded quotes; an unterminated raw string runs to the end of the file, as a
// compiler lexes it. An apostrophe inside a number (C++14 digit separators such as 1'000 or 0xFF'FF) opens
// no literal, so the code after it on the same line stays visible.
//
// The walk is one forward pass: the token a separator belongs to is tracked as it is read, and the closing
// delimiter of a raw string is searched once from its opener, so adversarial input stays linear.
func blankCppLiterals(body string) string {
	b := []byte(body)
	inToken, numeric := false, false // inside an identifier or number token, and whether it began with a digit
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case cppIdentByte(c):
			if !inToken {
				inToken, numeric = true, c >= '0' && c <= '9'
			}
			continue
		case c == '.':
			if !inToken {
				inToken, numeric = true, false
			}
			continue
		case c == '\'' && inToken && numeric && i+1 < len(b) && cppIdentByte(b[i+1]):
			continue // a digit separator stays part of its number
		case c != '"' && c != '\'':
			inToken = false
			continue
		}
		inToken = false
		if c == '"' {
			if end, ok := cppRawStringEnd(b, i); ok {
				for j := i + 1; j < end; j++ {
					if b[j] != '\n' {
						b[j] = ' '
					}
				}
				i = end
				continue
			}
		}
		for j := i + 1; j < len(b); j++ {
			if b[j] == '\\' && j+1 < len(b) {
				b[j], b[j+1] = ' ', ' '
				j++
				i = j
				continue
			}
			if b[j] == c || b[j] == '\n' {
				i = j
				break
			}
			b[j] = ' '
			i = j
		}
	}
	return string(b)
}

// cppRawStringEnd reports, for a '"' at i preceded by a raw-string prefix (R, u8R, uR, UR, LR), the index of
// the closing quote of )delim". When the raw string never closes, the end is the end of the input. ok is
// false when i does not open a well-formed raw string.
func cppRawStringEnd(b []byte, i int) (int, bool) {
	if i == 0 || b[i-1] != 'R' {
		return 0, false
	}
	p := i - 1 // the R
	switch {
	case p >= 2 && b[p-2] == 'u' && b[p-1] == '8':
		p -= 2
	case p >= 1 && (b[p-1] == 'u' || b[p-1] == 'U' || b[p-1] == 'L'):
		p--
	}
	if p > 0 && cppIdentByte(b[p-1]) {
		return 0, false // part of a longer identifier, such as FOOR"x"
	}
	open := -1
	for j := i + 1; j < len(b) && j <= i+17; j++ {
		if b[j] == '(' {
			open = j
			break
		}
		if b[j] == ')' || b[j] == '\\' || b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '"' {
			return 0, false
		}
	}
	if open < 0 {
		return 0, false
	}
	delim := b[i+1 : open]
	for k := open + 1; k < len(b); {
		r := bytes.IndexByte(b[k:], ')')
		if r < 0 {
			break
		}
		r += k
		if r+len(delim)+1 < len(b) && bytes.Equal(b[r+1:r+1+len(delim)], delim) && b[r+1+len(delim)] == '"' {
			return r + 1 + len(delim), true
		}
		k = r + 1
	}
	return len(b), true
}

func cppIdentByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// cppNames holds the file-level name bindings that make an unqualified spelling resolvable.
type cppNames struct {
	namespaces map[string][]string // namespace alias -> target segments
	names      map[string][]string // using-declared name, alias declaration or typedef -> qualified segments
	types      map[string]bool     // qualified targets of alias declarations and typedefs, which name types
	opened     []string            // namespaces a `using namespace` directive opens, aliases expanded, sorted
}

func collectCppNames(body string) cppNames {
	n := cppNames{namespaces: map[string][]string{}, names: map[string][]string{}, types: map[string]bool{}}
	for _, m := range cppNamespaceAliasRE.FindAllStringSubmatch(body, -1) {
		n.namespaces[m[1]] = splitCppName(m[2])
	}
	for _, m := range cppUsingDeclRE.FindAllStringSubmatch(body, -1) {
		segs := splitCppName(m[1])
		n.names[segs[len(segs)-1]] = segs
	}
	for _, m := range cppUsingAliasRE.FindAllStringSubmatch(body, -1) {
		n.names[m[1]] = splitCppName(m[2])
		n.types[strings.Join(splitCppName(m[2]), "::")] = true
	}
	for _, m := range cppTypedefRE.FindAllStringSubmatch(body, -1) {
		n.names[m[2]] = splitCppName(m[1])
		n.types[strings.Join(splitCppName(m[1]), "::")] = true
	}
	opened := map[string]bool{}
	for _, m := range cppUsingNamespaceRE.FindAllStringSubmatch(body, -1) {
		segs := splitCppName(m[1])
		if target, ok := n.namespaces[segs[0]]; ok {
			segs = append(append([]string(nil), target...), segs[1:]...)
		}
		opened[strings.Join(segs, "::")] = true
	}
	n.opened = sortedKeys(opened)
	return n
}

// resolve expands a namespace alias or a using-declared leading name and reports the qualified spelling.
// ok is false when the result still has fewer than two segments.
func (n cppNames) resolve(name string) (string, bool) {
	segs := splitCppName(name)
	if len(segs) == 0 {
		return "", false
	}
	if target, ok := n.namespaces[segs[0]]; ok && len(segs) > 1 {
		segs = append(append([]string(nil), target...), segs[1:]...)
	} else if target, ok := n.names[segs[0]]; ok {
		segs = append(append([]string(nil), target...), segs[1:]...)
	}
	if len(segs) < 2 {
		return "", false
	}
	return strings.Join(segs, "::"), true
}

func splitCppName(name string) []string {
	name = strings.TrimPrefix(strings.Join(strings.Fields(name), ""), "::")
	if name == "" {
		return nil
	}
	return strings.Split(name, "::")
}

// cppFileRefs reports the qualified references one translation unit states, and passes every call it saw but
// could not qualify to miss. Name bindings are per file, so the result does not depend on the order files are
// walked in.
func cppFileRefs(body string, add func(string), miss cppMiss) {
	names := collectCppNames(body)
	emit := func(name string) {
		if q, ok := names.resolve(name); ok {
			add(q)
		}
	}
	for _, m := range cppQualifiedCallRE.FindAllStringSubmatch(body, -1) {
		emit(m[1])
	}
	for _, m := range cppNewRE.FindAllStringSubmatch(body, -1) {
		emit(m[1])
	}
	for _, m := range cppNewBareRE.FindAllStringSubmatch(body, -1) {
		if _, ok := names.names[m[1]]; ok {
			emit(m[1])
		}
	}
	bare := cppBareCallRE.FindAllStringSubmatchIndex(body, -1)
	defined := map[string]bool{}
	for _, m := range bare {
		if cppStandsAlone(body, m[2]) && cppDeclaresName(body, m[2]) {
			defined[body[m[2]:m[3]]] = true
		}
	}
	for _, m := range bare {
		name := body[m[2]:m[3]]
		if !cppStandsAlone(body, m[2]) || cppDeclaresName(body, m[2]) {
			continue
		}
		if _, ok := names.names[name]; ok {
			emit(name)
			continue
		}
		// Only a using-directive could resolve this name. A name the file defines itself, or a keyword that
		// takes parentheses, is not a call into a namespace.
		if len(names.opened) > 0 && !defined[name] && !cppParenKeywords[name] {
			miss(name, symreach.UnresolvedUsingNamespace, names.opened, m[2])
		}
	}
	cppMemberRefs(body, names, add, miss)
}

// cppParenKeywords are keywords and operators written like a call (`if (`, `sizeof(`), which name nothing.
var cppParenKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "sizeof": true,
	"alignof": true, "alignas": true, "decltype": true, "typeid": true, "noexcept": true, "static_assert": true,
	"defined": true, "throw": true, "new": true, "delete": true, "operator": true, "co_await": true,
	"co_return": true, "co_yield": true, "requires": true, "explicit": true, "_Pragma": true, "__attribute__": true,
	"static_cast": true, "dynamic_cast": true, "const_cast": true, "reinterpret_cast": true,
}

// cppCallKeywords may directly precede a call expression. Any other identifier before `name(` makes it a
// declaration or definition (`void init() {}`), which names a function without calling it.
var cppCallKeywords = map[string]bool{
	"return": true, "throw": true, "co_return": true, "co_await": true, "co_yield": true,
	"case": true, "else": true, "do": true, "sizeof": true, "decltype": true,
}

// cppDeclaresName reports whether the identifier starting at start is preceded by a type or other
// identifier that is not a call keyword, as in `void init(` or `int init(`.
func cppDeclaresName(body string, start int) bool {
	i := start - 1
	for i >= 0 && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r' || body[i] == '*' || body[i] == '&') {
		i--
	}
	end := i + 1
	for i >= 0 && cppIdentByte(body[i]) {
		i--
	}
	word := body[i+1 : end]
	if word == "" || word[0] >= '0' && word[0] <= '9' {
		return false
	}
	return !cppCallKeywords[word]
}

// cppStandsAlone reports whether the identifier starting at start is not itself reached through another
// expression (`a.b`, `a->b`, `ns::b`), so its name is the whole receiver or callee.
func cppStandsAlone(body string, start int) bool {
	i := start - 1
	for i >= 0 && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
		i--
	}
	if i < 0 {
		return true
	}
	switch body[i] {
	case '.', ':', ')', ']':
		return false
	case '>':
		return i == 0 || body[i-1] != '-'
	}
	return true
}

// cppEvent is one ordered step of the member-call scope walk.
type cppEvent struct {
	pos      int
	kind     int // cppOpen, cppClose, cppEnd, cppDecl, cppCall
	name     string
	typ      string
	param    bool
	receiver string
	method   string
}

const (
	cppOpen = iota
	cppClose
	cppEnd
	cppDecl
	cppCall
)

// cppMemberRefs walks the file in order, tracking the declared type of each variable by brace scope, and
// reports `Type::method` for a member call whose receiver is bound in an enclosing scope. A parameter
// (a declaration ended by `,` or `)`) is bound only inside the body that follows it. A member call whose
// receiver is not bound, other than `this`, and a member call reached through another member go to miss.
func cppMemberRefs(body string, names cppNames, add func(string), miss cppMiss) {
	known := cppKnownTypes(body, names)
	var events []cppEvent
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '{':
			events = append(events, cppEvent{pos: i, kind: cppOpen})
		case '}':
			events = append(events, cppEvent{pos: i, kind: cppClose})
		case ';':
			events = append(events, cppEvent{pos: i, kind: cppEnd})
		}
	}
	// A declaration whose type does not resolve still binds its name, to the unknown type "", so a call
	// through it stops the scope lookup instead of borrowing the type of an outer variable of the same name.
	autoTyped := map[int]bool{}
	for _, m := range cppAutoDeclRE.FindAllStringSubmatchIndex(body, -1) {
		typ, ok := cppAutoType(body, m, names, known)
		if !ok {
			typ = ""
		}
		autoTyped[m[2]] = true
		events = append(events, cppEvent{pos: m[2], kind: cppDecl, name: body[m[2]:m[3]], typ: typ})
	}
	for _, m := range cppDeclRE.FindAllStringSubmatchIndex(body, -1) {
		raw := body[m[2]:m[3]]
		if cppNotAType[raw] || raw == "auto" && autoTyped[m[6]] {
			continue
		}
		typ, ok := cppDeclaredType(body, m, names)
		if !ok {
			typ = ""
		}
		term := body[m[8]:m[9]]
		events = append(events, cppEvent{pos: m[6], kind: cppDecl, name: body[m[6]:m[7]], typ: typ, param: term == "," || term == ")"})
	}
	for _, m := range cppMemberCallRE.FindAllStringSubmatchIndex(body, -1) {
		if !cppStandsAlone(body, m[2]) {
			miss(body[m[4]:m[5]], symreach.UnresolvedChainedMember, nil, m[2])
			continue
		}
		events = append(events, cppEvent{pos: m[2], kind: cppCall, receiver: body[m[2]:m[3]], method: body[m[4]:m[5]]})
	}
	sort.SliceStable(events, func(a, b int) bool { return events[a].pos < events[b].pos })

	scopes := []map[string]string{{}}
	pending := map[string]string{}
	for _, ev := range events {
		switch ev.kind {
		case cppOpen:
			scopes = append(scopes, pending)
			pending = map[string]string{}
		case cppClose:
			if len(scopes) > 1 {
				scopes = scopes[:len(scopes)-1]
			}
		case cppEnd:
			pending = map[string]string{}
		case cppDecl:
			if ev.param {
				pending[ev.name] = ev.typ
			} else {
				scopes[len(scopes)-1][ev.name] = ev.typ
			}
		case cppCall:
			bound := false
			for i := len(scopes) - 1; i >= 0; i-- {
				if typ, ok := scopes[i][ev.receiver]; ok {
					if typ != "" {
						add(typ + "::" + ev.method)
						bound = true
					}
					break
				}
			}
			if !bound && ev.receiver != "this" {
				miss(ev.method, symreach.UnresolvedUnknownReceiver, nil, ev.pos)
			}
		}
	}
}

// cppNotAType lists the words cppDeclRE can take for a type although they declare nothing: `return s;`,
// `throw e;`, `delete p;` or `else x = y;` must not shadow an outer binding of the name that follows.
var cppNotAType = map[string]bool{
	"return": true, "throw": true, "delete": true, "else": true, "goto": true, "case": true, "do": true,
	"co_return": true, "co_yield": true, "co_await": true, "sizeof": true, "new": true, "typedef": true,
	"using": true, "namespace": true, "struct": true, "class": true, "enum": true, "union": true,
	"operator": true, "template": true, "typename": true, "public": true, "private": true, "protected": true,
	"default": true, "friend": true, "virtual": true, "static": true, "inline": true, "extern": true,
}

// cppDeclaredType resolves the type of a cppDeclRE match. A smart pointer binds its template argument; an
// unqualified type binds only through an alias.
func cppDeclaredType(body string, m []int, names cppNames) (string, bool) {
	raw := body[m[2]:m[3]]
	typ, ok := names.resolve(raw)
	if !ok {
		return "", false
	}
	if cppSmartPointers[typ] {
		if m[4] < 0 {
			return "", false
		}
		return names.resolve(strings.TrimSpace(strings.Trim(body[m[4]:m[5]], "<>")))
	}
	return typ, true
}

// cppAutoType resolves the type an `auto` declaration constructs. `new T`, `T{...}` and
// `std::make_unique<T>(...)` name a type directly; `T(...)` binds only when T is a type the file declares
// elsewhere, since it is otherwise indistinguishable from a function call returning an unknown type.
func cppAutoType(body string, m []int, names cppNames, known map[string]bool) (string, bool) {
	typ, ok := names.resolve(body[m[6]:m[7]])
	if !ok {
		return "", false
	}
	if cppMakeHelpers[typ] {
		if m[8] < 0 {
			return "", false
		}
		return names.resolve(strings.TrimSpace(strings.Trim(body[m[8]:m[9]], "<>")))
	}
	if m[4] >= 0 || body[m[10]:m[11]] == "{" || known[typ] {
		return typ, true
	}
	return "", false
}

// cppKnownTypes is the set of qualified types the file declares a variable of, instantiates with new, or
// names in an alias declaration or typedef. A using-declaration may name a function, so it does not count.
func cppKnownTypes(body string, names cppNames) map[string]bool {
	known := map[string]bool{}
	for _, m := range cppDeclRE.FindAllStringSubmatchIndex(body, -1) {
		if typ, ok := cppDeclaredType(body, m, names); ok {
			known[typ] = true
		}
	}
	for _, m := range cppNewRE.FindAllStringSubmatch(body, -1) {
		if typ, ok := names.resolve(m[1]); ok {
			known[typ] = true
		}
	}
	for typ := range names.types {
		known[typ] = true
	}
	return known
}
