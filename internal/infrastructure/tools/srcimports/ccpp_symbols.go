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
//   - a scope-qualified call or instantiation (`ns::Class::method(`, `ns::func<T>(`, `new ns::Class`), with
//     template arguments dropped from the name (`std::numeric_limits<T>::max(` reports `std::numeric_limits::max`);
//   - the same through a namespace alias (`namespace ce = curl::easy; ce::perform(`) or a using-declaration
//     (`using curl::easy::perform; perform(`);
//   - a member call whose receiver is a variable declared in an enclosing scope of the same file with a
//     qualified type (`curl::easy::Session s; s.setopt(` reports `curl::easy::Session::setopt`), including a
//     parameter, a pointer or reference, `auto p = new ns::Class`, `auto v = ns::Class{}`, a
//     `std::unique_ptr`/`std::shared_ptr` of the type, and a type named by a using-declaration, an alias
//     declaration or a typedef.
//
// Every such name binding applies only in the class, namespace or block that declares it (see ccpp_scope.go),
// so two classes that reuse an alias name keep their own types.
//
// Everything else stays unresolved and is never guessed into a qualified reference: macros, function
// pointers, dlopen/dlsym, string literals, an unqualified call that only `using namespace` could resolve, a
// member call whose receiver type is not declared in scope (`auto x = make(); x.close()`), a field reached
// through another member (`a.b.close()`), and a bare declaration (`ns::Options o;`), which names a type
// without calling it. An unqualified call to a name the file neither declares nor defines (`deflateEnd(&s)`)
// is unresolved too: the source does not say which included header declares it, whether it is a macro there,
// or which library provides it. The four call forms among them (using-namespace, unknown receiver, chained
// member, unqualified call) are reported separately as unresolved references with their file and line, so the
// missing compiler information stays visible instead of reading as "not referenced". That is sound because the
// consumer is RAISE-ONLY: a missed reference forgoes an urgency raise, it never hides a finding, and the C/C++
// proof actors are excluded from the deterministic-reachability set so a verdict here can never become a VEX
// not_affected.
var (
	// A scope-qualified call `ns::Class::method(` or `ns::func(` (>=2 `::` segments), tolerating an optional
	// template argument list before the paren (`ns::func<int>(`). The template args are bounded by
	// [^;{}()] so a `<` comparison operator cannot be swallowed across a statement.
	cppQualifiedCallRE = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\s*(?:<[^;{}()]*>)?\s*\(`)
	// A call whose qualifier carries template arguments (`ns::Class<T>::method(`). Each argument list is
	// balanced to one nested level, so it ends at its own `>`; `|` never appears in one.
	cppTemplateCallRE = regexp.MustCompile(`\b(` + cppNameRE + `(?:::` + cppNameRE + `)*` + cppTemplateArgsRE + `(?:::` + cppNameRE + `(?:` + cppTemplateArgsRE + `)?)*::` + cppNameRE + `)\s*(?:` + cppTemplateArgsRE + `)?\s*\(`)
	// A `#define NAME`, whose uses are not calls to a function of that name.
	cppDefineRE = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*define[ \t]+([A-Za-z_][A-Za-z0-9_]*)`)
	// A function pointer declared or called through its pointer, `(*name)(`.
	cppFuncPointerRE = regexp.MustCompile(`\(\s*\*\s*(?:const\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\(`)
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
	// The template list (which may hold `std::function<void()>`) is bounded: `,` and `=` end a match without
	// ending a template list, so an unbounded list would keep every earlier attempt alive to the end of the
	// file and make the scan quadratic.
	cppDeclRE = regexp.MustCompile(`((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*(<[^;{}]{0,128}>)?\s*(?:const\s*)?[*&]*\s*\b([A-Za-z_][A-Za-z0-9_]*)\s*([;=({,)\[]|:[^:])`)
	// A structured binding `auto [a, b]`, whose names have no type the file states.
	cppStructuredBindingRE = regexp.MustCompile(`\bauto\s*[*&]*\s*\[([^\[\];{}()]{1,256})\]`)
	// A lambda init-capture `[name = expr]` or `[a, name = expr]`, bound in the lambda body.
	cppInitCaptureRE = regexp.MustCompile(`[\[,]\s*&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=[^=]`)
	// A further declarator `, name` of a declaration statement (`Other s, t;`).
	cppMoreDeclRE = regexp.MustCompile(`,\s*[*&]*\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:[;,=\[{(]|:[^:])`)
	// A declaration whose type the file does not spell: `decltype(x) name` or a function pointer `(*name)(`.
	cppOpaqueDeclRE = regexp.MustCompile(`(?:\bdecltype\s*\([^;{}]{0,256}\)\s*[*&]*\s*|\(\s*[*&^]\s*)([A-Za-z_][A-Za-z0-9_]*)\s*([;=({,)\[]|:[^:])`)
	cppIdentRE      = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	// `auto name = new Type`, `auto name = Type{` or `auto name = std::make_unique<Type>(`.
	cppAutoDeclRE = regexp.MustCompile(`\bauto\s*[*&]*\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(new\s+)?((?:::)?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*(<[^;{}()]*>)?\s*([({])`)
	// A member call `recv.method(` or `recv->method(`.
	cppMemberCallRE = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*(\.|->)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{}()]*>)?\s*\(`)
	// A member call on an array element `recv[i].method(` or `recv[i]->method(`, with a bounded index.
	cppIndexedCallRE = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\[[^\[\];{}]{0,64}\]\s*(\.|->)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{}()]*>)?\s*\(`)
)

// cppNameRE is an identifier, and cppTemplateArgsRE a template argument list with one nested level.
const (
	cppNameRE         = `[A-Za-z_][A-Za-z0-9_]*`
	cppTemplateArgsRE = `<[^;{}()<>|]*(?:<[^;{}()<>|]*>[^;{}()<>|]*)*>`
)

// cppSmartPointers are the owning wrappers whose single template argument names the receiver's type.
var cppSmartPointers = map[string]bool{"std::unique_ptr": true, "std::shared_ptr": true}

// cppMakeHelpers are the factories whose single template argument names the constructed type.
var cppMakeHelpers = map[string]bool{"std::make_unique": true, "std::make_shared": true}

// cppSkip names build-output, dependency, and tooling directories that hold no first-party source.
var cppSkip = skipRules{dirs: map[string]bool{
	"build": true, "_build": true, "out": true, "cmake-build-debug": true, "cmake-build-release": true,
	"CMakeFiles": true, ".deps": true, "third_party": true, "3rdparty": true, "extern": true,
	"vendor": true, "node_modules": true, ".git": true, ".idea": true, ".vs": true,
}}

// cppExts are the C/C++ source and header extensions the scanner reads.
var cppExts = []string{".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp", ".inl", ".tcc"}

// defaultMaxCppRecords bounds the distinct references that a scan keeps, and separately the distinct calls that it
// could not qualify. A call takes few bytes of source and a record takes a few hundred bytes of memory, so the limits
// on the source alone let a hostile tree fill the memory.
const defaultMaxCppRecords = 250_000

// defaultMaxCppNamespaceBytes bounds the lists of opened namespaces that a scan keeps, one for each distinct list.
const defaultMaxCppNamespaceBytes = 16 << 20

// CppSymbolScanner observes qualified C/C++ symbol references for raise-only reachability.
type CppSymbolScanner struct {
	limits            scanLimits
	maxRecords        int
	maxNamespaceBytes int
}

var _ symreach.UnresolvedSymbolReferenceScanner = (*CppSymbolScanner)(nil)

// NewCppSymbolScanner returns a C/C++ symbol-reference scanner with the default source-walk limits.
func NewCppSymbolScanner() *CppSymbolScanner {
	return &CppSymbolScanner{limits: defaultScanLimits(), maxRecords: defaultMaxCppRecords, maxNamespaceBytes: defaultMaxCppNamespaceBytes}
}

// ScanSymbolRefs walks dir and returns the scope-qualified C/C++ symbol references it observed.
func (s *CppSymbolScanner) ScanSymbolRefs(ctx context.Context, dir string) ([]string, error) {
	refs, _, err := s.ScanUnresolvedSymbolRefs(ctx, dir)
	if err != nil {
		return nil, err
	}
	symbols := make([]string, 0, len(refs))
	for _, ref := range refs {
		symbols = append(symbols, ref.Symbol)
	}
	return symbols, nil
}

// ScanUnresolvedSymbolRefs walks dir and returns the scope-qualified references, plus every call it saw but
// could not qualify. References are de-duplicated by symbol, unresolved ones by reason, called name and opened
// namespaces; each keeps its first location in path and line order, so the output does not depend on walk order.
func (s *CppSymbolScanner) ScanUnresolvedSymbolRefs(ctx context.Context, dir string) ([]symreach.SymbolReference, []symreach.UnresolvedReference, error) {
	refs, unresolved, _, err := s.ScanSymbolRefsWithCoverage(ctx, dir)
	return refs, unresolved, err
}

// ScanSymbolRefsWithCoverage is ScanUnresolvedSymbolRefs that also says whether it read every source file. A file
// that it skipped, or a limit that it reached, makes the scan partial.
func (s *CppSymbolScanner) ScanSymbolRefsWithCoverage(ctx context.Context, dir string) ([]symreach.SymbolReference, []symreach.UnresolvedReference, bool, error) {
	type missKey struct {
		reason, member string
		namespaces     int // index into opened
	}
	seen := map[string]symreach.SymbolReference{}
	unresolved := map[missKey]symreach.UnresolvedReference{}
	opened, openedIndex := []string{""}, map[string]int{"": 0} // each distinct namespace list, joined once per file
	openedBytes := 0
	walker := newSourceWalker(s.limits, cppExts, cppSkip)
	complete := true
	coverage, err := walker.walk(ctx, dir, func(path string, content []byte, _ *scanAccumulator) {
		body := stripCppSource(string(content))
		lines := newLineIndex(body)
		var fileNamespaces []string // copies, so a record does not keep the file text in memory
		fileIndex := 0
		dropped := false // the namespaces of this file did not fit, so its unqualified calls are not kept
		fileComplete := cppFileRefs(body, func(ref string, pos int) {
			if ref = strings.TrimSpace(ref); ref == "" {
				return
			}
			line := lines.line(pos)
			prior, ok := seen[ref]
			if !ok && len(seen) >= s.maxRecords {
				complete = false
				return
			}
			if !ok || path < prior.ModulePath || path == prior.ModulePath && line < prior.Line {
				ref = strings.Clone(ref) // it can be a part of the file text
				seen[ref] = symreach.SymbolReference{Symbol: ref, ModulePath: path, Line: line}
			}
		}, func(member, reason string, namespaces []string, pos int) {
			key := missKey{reason: reason, member: member}
			if dropped {
				return
			}
			if len(namespaces) > 0 {
				if fileNamespaces == nil {
					joined := strings.Join(namespaces, ",")
					if _, ok := openedIndex[joined]; !ok {
						if openedBytes += len(joined); openedBytes > s.maxNamespaceBytes {
							complete, dropped = false, true
							return
						}
					}
					fileNamespaces = strings.Split(strings.Clone(joined), ",")
					index, ok := openedIndex[joined]
					if !ok {
						joined = strings.Join(fileNamespaces, ",")
						index = len(opened)
						opened = append(opened, joined)
						openedIndex[joined] = index
					}
					fileIndex = index
				}
				key.namespaces = fileIndex
			}
			line := lines.line(pos)
			prior, ok := unresolved[key]
			if !ok && len(unresolved) >= s.maxRecords {
				complete = false
				return
			}
			if !ok || path < prior.ModulePath || path == prior.ModulePath && line < prior.Line {
				key.member = strings.Clone(member)
				ref := symreach.UnresolvedReference{Member: key.member, Reason: reason, ModulePath: path, Line: line}
				if len(namespaces) > 0 {
					ref.Namespaces = fileNamespaces
				}
				unresolved[key] = ref
			}
		})
		complete = complete && fileComplete
	})
	if err != nil {
		return nil, nil, false, err
	}
	keys := make([]missKey, 0, len(unresolved))
	for key := range unresolved {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.reason != b.reason {
			return a.reason < b.reason
		}
		if a.member != b.member {
			return a.member < b.member
		}
		return opened[a.namespaces] < opened[b.namespaces]
	})
	out := make([]symreach.UnresolvedReference, 0, len(keys))
	for _, key := range keys {
		out = append(out, unresolved[key])
	}
	refs := make([]symreach.SymbolReference, 0, len(seen))
	for _, ref := range seen {
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Symbol < refs[j].Symbol })
	return refs, out, complete && len(coverage.reasons) == 0, nil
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

// stripCppComments removes C/C++ `//` line and `/* */` block comments in one pass that knows string and
// character literals (including raw strings), keeping every newline.
func stripCppComments(body string) string {
	return stripComments(body, cppCommentDialect)
}

// blankCppLiterals replaces the contents of "..." and '...' literals with spaces, keeping the quotes and
// newlines and line-continuation backslashes so offsets and directive state are unchanged. A raw string R"d(...)d" is blanked up to its own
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
				switch b[j+1] {
				case '\n':
					j++
				case '\r':
					j++
					if j+1 < len(b) && b[j+1] == '\n' {
						j++
					}
				default:
					b[j], b[j+1] = ' ', ' '
					j++
				}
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
func cppFileRefs(body string, add func(string, int), miss cppMiss) bool {
	names := collectCppNames(body)
	emit := func(m []int) {
		if q, ok := names.resolveAt(body[m[2]:m[3]], m[2]); ok {
			add(q, m[2])
		}
	}
	for _, m := range cppQualifiedCallRE.FindAllStringSubmatchIndex(body, -1) {
		if !cppDefinitionName(body, m) {
			emit(m)
		}
	}
	for _, m := range cppNewRE.FindAllStringSubmatchIndex(body, -1) {
		emit(m)
	}
	for _, m := range cppNewBareRE.FindAllStringSubmatchIndex(body, -1) {
		if bound, _ := names.declaredAt(body[m[2]:m[3]], m[2]); bound {
			emit(m)
		}
	}
	bare := cppBareCallRE.FindAllStringSubmatchIndex(body, -1)
	free, defined, complete := cppScopeRefs(body, names, bare, add, miss)
	for _, re := range []*regexp.Regexp{cppDefineRE, cppFuncPointerRE} {
		for _, m := range re.FindAllStringSubmatchIndex(body, -1) {
			defined[body[m[2]:m[3]]] = true
		}
	}
	for i, m := range bare {
		name := body[m[2]:m[3]]
		// A name the file defines itself, or a keyword that takes parentheses, is not a call to report.
		if defined[name] || cppParenKeywords[name] {
			continue
		}
		if len(names.opened) == 0 {
			if free[i] {
				miss(name, symreach.UnresolvedUnqualifiedCall, nil, m[2])
			}
			continue
		}
		// A using-directive may resolve this name, also in a position the scope walk does not count as a call.
		if !free[i] {
			if !cppStandsAlone(body, m[2]) || cppDeclaresName(body, m[2]) {
				continue
			}
			if _, declared := names.declaredAt(name, m[2]); declared {
				continue // resolved by the scope walk, which skips a name bound as a variable or local function
			}
		}
		miss(name, symreach.UnresolvedUsingNamespace, names.opened, m[2])
	}
	return complete && !*names.long
}

// cppDefinitionName reports whether a cppQualifiedCallRE match names a function being declared or defined,
// not called: a type stands before it (`void S::go(`, `ns::A ns::make(`), or its parameter list is followed
// by a body (`Foo::Foo() {`) or, for a constructor, by member initializers (`Foo::Foo() : a_(1)`).
func cppDefinitionName(body string, m []int) bool {
	if cppDeclaresName(body, m[2]) {
		return !cppMacroBody(body, m[2])
	}
	open := m[1] - 1 // the match ends with the opening parenthesis
	depth, end := 0, -1
	for i := open; i < len(body) && i < open+cppMaxInitializer; i++ {
		switch body[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return false
	}
	rest := strings.TrimLeft(body[end+1:min(len(body), end+1+cppMaxScopeHead)], " \t\r\n")
	for _, word := range []string{"const", "noexcept", "override", "final"} {
		if strings.HasPrefix(rest, word) && (len(rest) == len(word) || !cppIdentByte(rest[len(word)])) {
			rest = strings.TrimLeft(rest[len(word):], " \t\r\n")
		}
	}
	if strings.HasPrefix(rest, "{") {
		return true
	}
	if !strings.HasPrefix(rest, ":") || strings.HasPrefix(rest, "::") {
		return false
	}
	segs := splitCppName(body[m[2]:m[3]])
	return len(segs) >= 2 && segs[len(segs)-1] == segs[len(segs)-2] // a constructor with member initializers
}

// cppMacroBody reports whether the word before start is the name a `#define` introduces, so the text at start
// is the macro's replacement (`#define OPEN ns::open()`), not a function being declared.
func cppMacroBody(body string, start int) bool {
	i := start - 1
	for i >= 0 && (body[i] == ' ' || body[i] == '\t') {
		i--
	}
	for i >= 0 && cppIdentByte(body[i]) {
		i--
	}
	for i >= 0 && (body[i] == ' ' || body[i] == '\t') {
		i--
	}
	if i < 5 || body[i-5:i+1] != "define" {
		return false
	}
	i -= 6
	for i >= 0 && (body[i] == ' ' || body[i] == '\t') {
		i--
	}
	return i >= 0 && body[i] == '#'
}

// cppParenKeywords are keywords and operators written like a call (`if (`, `sizeof(`), which name nothing.
var cppParenKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "sizeof": true,
	"alignof": true, "alignas": true, "decltype": true, "typeid": true, "noexcept": true, "static_assert": true,
	"defined": true, "throw": true, "new": true, "delete": true, "operator": true, "co_await": true,
	"co_return": true, "co_yield": true, "requires": true, "explicit": true, "_Pragma": true, "__attribute__": true,
	"asm": true, "__asm__": true, "typeof": true, "__typeof__": true, "_Alignof": true, "_Alignas": true,
	"_Generic": true, "_Static_assert": true, "void": true, "bool": true, "char": true, "short": true,
	"int": true, "long": true, "float": true, "double": true, "signed": true, "unsigned": true, "auto": true,
	"static_cast": true, "dynamic_cast": true, "const_cast": true, "reinterpret_cast": true,
}

// cppCallKeywords may directly precede a call expression. Any other identifier before `name(` makes it a
// declaration or definition (`void init() {}`), which names a function without calling it. Before
// `name;` they likewise start an expression, not a declaration of name.
var cppCallKeywords = map[string]bool{
	"return": true, "throw": true, "co_return": true, "co_await": true, "co_yield": true,
	"case": true, "else": true, "do": true, "sizeof": true, "decltype": true,
	"delete": true, "new": true, "goto": true, "not": true, "and": true, "or": true,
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

// cppFreeCallee reports whether the identifier starting at start is a whole callee inside a function body.
// Unlike cppStandsAlone it accepts a `)` before the name, which there ends a cast or a condition
// (`(void)close(fd)`, `if (x) close(fd)`), and the `:` of a label or a conditional operator.
func cppFreeCallee(body string, start int) bool {
	i := cppPrevByte(body, start)
	if i < 0 {
		return true
	}
	if body[i] == ')' || body[i] == ':' && (i == 0 || body[i-1] != ':') {
		return true
	}
	return cppStandsAlone(body, start)
}

// cppOperandCall reports whether cppDeclaresName takes the name at start for a declaration although it may be
// an operand: an operator with blanks on both sides or on neither stands before it (`mask & f(`, `ok && f(`).
// sure is true when it cannot be a declaration, after `&&` or a member access (`p->n * f(`).
func cppOperandCall(body string, start int) (operand, sure bool) {
	i := start - 1
	for i >= 0 && strings.IndexByte(" \t\r\n*&", body[i]) >= 0 {
		i--
	}
	between := body[i+1 : start]
	if !strings.ContainsAny(between, "*&") || !cppOperandSpacing(between) {
		return false, false
	}
	for i >= 0 && cppIdentByte(body[i]) {
		i--
	}
	return true, strings.Contains(between, "&&") || i >= 1 && body[i] == '>' && body[i-1] == '-'
}

// cppTemplateCallContext reports whether a call may stand after the byte at p outside a function body: after an
// operator, an opening bracket, or a comma inside parentheses. Anything else there (`>`, a name, `;`, `}`, `*`,
// `&`, `)`) also precedes an out-of-line definition.
func cppTemplateCallContext(body string, p int, inParens bool) bool {
	return p >= 0 && (strings.IndexByte("=(?+-/%!|~^[<", body[p]) >= 0 || body[p] == ',' && inParens)
}

// cppCallScope reports whether the brace at open starts a function body or a block inside one. It decides only
// what cppCodeScope must not: which unqualified and template-qualified calls are reported. It is stricter for a
// namespace head with an attribute, and it reads the end of a head longer than cppMaxScopeHead.
func cppCallScope(body string, open int, parentCalls, inParens bool) bool {
	head, long := cppBraceHead(body, open)
	if cppNamespaceWordRE.MatchString(head) || !long && cppIsClassHead(head) {
		return false
	}
	if parentCalls || inParens {
		return true
	}
	if !long {
		return strings.Contains(head, ")")
	}
	head = strings.TrimRight(head, " \t\r\n")
	if !strings.HasSuffix(head, ")") {
		return false
	}
	depth := 0
	for i := len(head) - 1; i >= 0; i-- {
		switch head[i] {
		case ')':
			depth++
		case '(':
			if depth--; depth == 0 {
				return !cppClassHeadRE.MatchString(head[:i]) // `class S ATTR(x) {`
			}
		}
	}
	return false
}

// cppBinding is what a name is bound to in the scope walk. An empty typ is a name declared with a type the
// file cannot resolve: it shadows outer bindings and resolves nothing. smart marks a std::unique_ptr or
// std::shared_ptr of typ, whose own members (`p.reset()`) are reached with `.` and typ's with `->`.
type cppBinding struct {
	typ    string
	smart  bool
	callee bool // a using-declared or alias name; typ is the qualified name it stands for
	array  bool // declared as an array (`T a[4]`), so its elements are reached by index
	ptr    bool // declared through `*`, so a plain array holds pointers to typ
	pos    int  // where the name was declared
}

// cppEvent is one ordered step of the scope walk, at the position of the name it concerns.
type cppEvent struct {
	pos     int
	kind    int
	name    string // the declared name, the receiver, or the bare callee
	typ     string // the declared type, or the bare callee's qualified name
	method  string
	index   int  // the bare-call match of a cppFree event
	start   int  // where a declaration statement starts
	term    byte // the byte that ended a declaration
	smart   bool // a smart-pointer declaration, or a call through `->`
	capture bool // a lambda init-capture, bound in the body that follows
	array   bool // a declaration of an array
	ptr     bool // a declaration through `*`
}

const (
	cppDecl         = iota // a declaration; typ is "" when the type is not resolved
	cppMore                // `, name`, which may continue a declaration statement
	cppCall                // `recv.method(` or `recv->method(`
	cppBare                // `name(` for a using-declared name
	cppUsing               // a using-declaration, alias declaration or typedef, bound in its own scope
	cppFree                // `name(` for a name no using-declaration or alias binds
	cppUncertain           // `name(` whose binding exceeded the scope limit
	cppTemplateCall        // `ns::Class<T>::method(`
	cppIndex               // `recv[i].method(` or `recv[i]->method(`
)

// cppParen is one open parenthesis, or the brace of a member initializer `m_{x}`, which the walk treats the
// same way. A declaration inside an expression parenthesis (a call's arguments, a member initializer, a
// grouping) declares nothing: `run(ns::kRate *s)` multiplies, it does not declare s.
type cppParen struct {
	kind  uint8
	close byte
}

const (
	cppParenDecl    = iota // a parameter list, or the parenthesis of a declaration
	cppParenControl        // the condition of if, while, for or switch
	cppParenExpr           // an expression: call arguments, a member initializer, a grouping
)

// cppMaxNesting bounds the brace and parenthesis nesting the walk tracks. Deeper input is not real code, and
// the walk stops there, so such a file can only lose references.
const cppMaxNesting = 1024

// cppMaxInitializer bounds how far an `auto` initializer is followed to find where the declaration ends.
const cppMaxInitializer = 512

// cppControlKeywords open a parenthesized condition, where a declaration needs an initializer.
var cppControlKeywords = map[string]bool{"if": true, "while": true, "for": true, "switch": true, "constexpr": true}

// cppScopeFrame is one brace scope: its own bindings, and the enclosing statement state restored on `}`.
// opaque marks a class body or an out-of-line member function body, where an unqualified call may name a
// member, so a using-declaration from outside it does not resolve a call inside it.
type cppScopeFrame struct {
	vars      map[string]cppBinding
	parenBase int
	control   int
	multi     bool
	opaque    bool
	code      bool // a function body or a block inside one, where `name(` is a call
	calls     bool // the same, as cppCallScope decides it
}

// cppMaxScopeHead bounds how far back the text that opens a brace scope is read.
const cppMaxScopeHead = 512

var (
	cppNamespaceWordRE = regexp.MustCompile(`\bnamespace\b`)
	cppClassHeadRE     = regexp.MustCompile(`\b(?:class|struct|union)\b`)
	// An out-of-line definition head `R S::go(`, `S::~S(` or `R ns::S::operator+(`, read loosely: a template
	// argument list may span anything but a parenthesis. cppMemberQualsRE reads the qualifiers themselves.
	cppMemberHeadRE = regexp.MustCompile(`^[^(]*?((?:[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^()]*>)?\s*::\s*)+)` + cppMemberNameRE)
)

// cppMemberNameRE is the defined name of an out-of-line definition head and its opening parenthesis: `go(`,
// `~S(`, `operator+(`, `operator()(`, `operator bool(`.
const cppMemberNameRE = `(?:~?[A-Za-z_][A-Za-z0-9_]*|operator\s*(?:\(\s*\)|\[\s*\]|[^\sA-Za-z0-9_(][^\s(]*|[A-Za-z_][A-Za-z0-9_:<>*& ]*?))\s*\(`

// cppOpaqueScope reports whether the brace at open starts a class body or an out-of-line member function
// body (`void S::go() {`). A head longer than cppMaxScopeHead counts as opaque, which only withholds
// using-declared names.
func cppOpaqueScope(body string, open int) bool {
	head, long := cppBraceHead(body, open)
	if long || cppIsClassHead(head) {
		return true
	}
	_, member := cppMemberHead(head)
	return member
}

// cppScopeRefs walks the file in order, tracking the declared type of each variable by brace scope. It reports
// `Type::method` for a member call whose receiver is bound to a resolved type in the nearest scope that binds
// it, and a using-declared name called where no variable or local function of that name is bound. Any
// ambiguous shape binds the name as unresolved or not at all, so a doubtful call stays unreported:
//
//   - a declaration inside parentheses (a parameter, or a condition or init-statement) is bound only in the
//     body that follows; inside a condition only `T x = ...`, `T x{...}`, `T x : range` and `T x;` declare;
//   - a structured binding, a lambda init-capture, a declarator after a comma, and a declaration whose type is
//     not resolved shadow outer bindings and resolve nothing;
//   - a smart pointer resolves its pointee only through `->`, and a pointer to one resolves nothing;
//   - a declarator spaced like an operand (`ns::kRate * s`, `a & b`) and a declaration that is the brace-less
//     body of a control statement bind nothing typed;
//   - a using-declaration, alias declaration or typedef is bound in its own scope, and a call does not use one
//     bound outside an enclosing class body or out-of-line member function, where the name may be a member;
//   - a declaration inside a call's arguments or a constructor's member initializers is an operand, and binds
//     nothing (`Foo::Foo(Other s) : rate_(ns::kRate *s)` leaves s an Other);
//   - an array of smart pointers reaches the pointee only through an element (`a[0]->go()`); `a->` reaches
//     the first wrapper, which resolves nothing.
//
// A member call that is not resolved this way, other than through `this`, and a member call reached through
// another member go to miss, so the missing information stays visible.
//
// It also returns which bare matches are calls in a function body to a name no scope binds, and the names
// declared outside every function body. A declaration may follow the call (a class member), so the caller
// combines the two.
func cppScopeRefs(body string, names cppNames, bare [][]int, add func(string, int), miss cppMiss) (free []bool, defined map[string]bool, complete bool) {
	free, defined = make([]bool, len(bare)), map[string]bool{}
	var decls [][]int
	for _, m := range cppDeclRE.FindAllStringSubmatchIndex(body, -1) {
		if !cppExpressionBefore(body, m[2]) {
			decls = append(decls, m)
		}
	}
	known := cppKnownTypes(body, names, decls)
	var events []cppEvent
	for _, m := range decls {
		raw := body[m[2]:m[3]]
		if cppNotAType[raw] || cppCallKeywords[raw] {
			continue
		}
		typ, smart, _ := cppDeclaredType(body, m, names)
		afterType := m[3]
		if m[4] >= 0 {
			afterType = m[5]
		}
		declarator := body[afterType:m[6]]
		if strings.ContainsAny(declarator, "*&") {
			if cppOperandSpacing(declarator) || smart && strings.Contains(declarator, "*") {
				typ, smart = "", false
			}
		}
		term := body[m[8]]
		events = append(events, cppEvent{pos: m[6], kind: cppDecl, name: body[m[6]:m[7]], typ: typ, smart: smart, start: m[2], term: term,
			array: term == '[', ptr: strings.Contains(declarator, "*")})
	}
	// Appended after the declarations above, so the stable sort lets a resolved `auto` type win over the
	// unresolved declaration cppDeclRE records at the same position.
	for _, m := range cppAutoDeclRE.FindAllStringSubmatchIndex(body, -1) {
		if typ, smart, ok := cppAutoType(body, m, names, known); ok {
			events = append(events, cppEvent{pos: m[2], kind: cppDecl, name: body[m[2]:m[3]], typ: typ, smart: smart, start: m[0], term: '='})
		}
	}
	for _, m := range cppStructuredBindingRE.FindAllStringSubmatchIndex(body, -1) {
		for _, n := range cppIdentRE.FindAllStringIndex(body[m[2]:m[3]], -1) {
			events = append(events, cppEvent{pos: m[2] + n[0], kind: cppDecl, name: body[m[2]+n[0] : m[2]+n[1]], start: m[0], term: '='})
		}
	}
	for _, m := range cppOpaqueDeclRE.FindAllStringSubmatchIndex(body, -1) {
		events = append(events, cppEvent{pos: m[2], kind: cppDecl, name: body[m[2]:m[3]], term: body[m[4]]})
	}
	for _, m := range cppInitCaptureRE.FindAllStringSubmatchIndex(body, -1) {
		events = append(events, cppEvent{pos: m[2], kind: cppDecl, name: body[m[2]:m[3]], capture: true})
	}
	for _, m := range cppMoreDeclRE.FindAllStringSubmatchIndex(body, -1) {
		events = append(events, cppEvent{pos: m[2], kind: cppMore, name: body[m[2]:m[3]]})
	}
	for _, m := range cppMemberCallRE.FindAllStringSubmatchIndex(body, -1) {
		if !cppStandsAlone(body, m[2]) {
			miss(body[m[6]:m[7]], symreach.UnresolvedChainedMember, nil, m[2])
			continue
		}
		events = append(events, cppEvent{pos: m[2], kind: cppCall, name: body[m[2]:m[3]], method: body[m[6]:m[7]], smart: body[m[4]:m[5]] == "->"})
	}
	for _, m := range cppIndexedCallRE.FindAllStringSubmatchIndex(body, -1) {
		if !cppStandsAlone(body, m[2]) {
			miss(body[m[6]:m[7]], symreach.UnresolvedChainedMember, nil, m[2])
			continue
		}
		events = append(events, cppEvent{pos: m[2], kind: cppIndex, name: body[m[2]:m[3]], method: body[m[6]:m[7]], smart: body[m[4]:m[5]] == "->"})
	}
	for i, m := range bare {
		name := body[m[2]:m[3]]
		bound, declared := names.declaredAt(name, m[2])
		if bound && cppStandsAlone(body, m[2]) && !cppDeclaresName(body, m[2]) {
			events = append(events, cppEvent{pos: m[2], kind: cppBare, name: name})
		} else if !cppParenKeywords[name] && cppFreeCallee(body, m[2]) {
			if !declared {
				events = append(events, cppEvent{pos: m[2], kind: cppFree, name: name, index: i})
			} else if names.deep && !cppDeclaresName(body, m[2]) {
				events = append(events, cppEvent{pos: m[2], kind: cppUncertain, name: name})
			}
		}
	}
	for _, m := range cppTemplateCallRE.FindAllStringSubmatchIndex(body, -1) {
		if name := body[m[2]:m[3]]; !strings.Contains(name, "&&") { // `i<n && m>::go(x)` compares
			events = append(events, cppEvent{pos: m[2], kind: cppTemplateCall, name: name})
		}
	}
	usingEvent := func(pos int, name, target string) {
		if q, ok := names.resolveAt(target, pos); ok {
			events = append(events, cppEvent{pos: pos, kind: cppUsing, name: name, typ: q})
		}
	}
	for _, m := range cppUsingDeclRE.FindAllStringSubmatchIndex(body, -1) {
		segs := splitCppName(body[m[2]:m[3]])
		usingEvent(m[0], segs[len(segs)-1], body[m[2]:m[3]])
	}
	for _, m := range cppUsingAliasRE.FindAllStringSubmatchIndex(body, -1) {
		usingEvent(m[0], body[m[2]:m[3]], body[m[4]:m[5]])
	}
	for _, m := range cppTypedefRE.FindAllStringSubmatchIndex(body, -1) {
		usingEvent(m[0], body[m[4]:m[5]], body[m[2]:m[3]])
	}
	sort.SliceStable(events, func(a, b int) bool { return events[a].pos < events[b].pos })

	frames := []cppScopeFrame{{}}
	var pending map[string]cppBinding // bindings for the next brace scope: parameters, conditions, captures
	var parens []cppParen             // open parentheses and member-initializer braces
	control, multi := 0, false        // open conditions in this scope; a declaration statement is in progress
	controlClose := -2                // where the last control-statement condition closed; -2 is none
	initList := false                 // inside a constructor's member initializer list
	inExpr := func() bool {
		return len(parens) > frames[len(frames)-1].parenBase && parens[len(parens)-1].kind == cppParenExpr
	}
	bind := func(m *map[string]cppBinding, name string, b cppBinding) {
		if *m == nil {
			*m = map[string]cppBinding{}
		}
		(*m)[name] = b
	}
	// lookup finds the nearest binding of name, and whether an opaque scope lies between it and the walk.
	lookup := func(name string) (cppBinding, bool, bool) {
		if b, ok := pending[name]; ok {
			return b, false, true
		}
		crossed := false
		for i := len(frames) - 1; i >= 0; i-- {
			if b, ok := frames[i].vars[name]; ok {
				return b, crossed, true
			}
			crossed = crossed || frames[i].opaque
		}
		return cppBinding{}, false, false
	}
	directive, directiveEnd := false, -1 // inside a preprocessor line, and where the last one ended
	lineStart := true                    // only blanks since the last newline
	sureCalls := map[int]bool{}          // calls that cppDeclRE reads as declarations
	handle := func(ev cppEvent) {
		top := &frames[len(frames)-1]
		inParens := len(parens) > top.parenBase
		switch ev.kind {
		case cppDecl:
			declared := cppBinding{typ: ev.typ, smart: ev.smart, array: ev.array, ptr: ev.ptr, pos: ev.pos}
			if ev.term == '(' && (directive || ev.start > 0 && ev.start < directiveEnd) {
				sureCalls[ev.pos] = true // the type is preprocessor text: `#define OK(s) (n && f(s))`, `#endif` before `M(x)`
			}
			switch {
			case ev.capture:
				bind(&pending, ev.name, cppBinding{})
			case inParens && inExpr():
				// An operand of a call or a member initializer, not a declaration.
			case inParens:
				// `if (mask & s)` is an expression: a condition declares only with an initializer.
				if control > 0 && strings.IndexByte("=:{;", ev.term) < 0 {
					return
				}
				bind(&pending, ev.name, declared)
			case cppPrevByte(body, ev.start) == controlClose:
				// `if (x) ns::A s = mk();`: the declaration ends with its statement.
			case ev.term == ',':
				bind(&top.vars, ev.name, cppBinding{})
				multi = true
			default:
				bind(&top.vars, ev.name, declared)
				multi = multi || strings.IndexByte("={[", ev.term) >= 0
			}
		case cppMore:
			if inParens && parens[len(parens)-1].kind == cppParenControl {
				bind(&pending, ev.name, cppBinding{})
			} else if !inParens && multi {
				bind(&top.vars, ev.name, cppBinding{})
			}
		case cppCall:
			b, _, ok := lookup(ev.name)
			resolved := ok && b.typ != "" && !b.callee
			if resolved && b.array {
				// An array decays to a pointer to its first element: only `a->m` on an array of typ reaches typ.
				resolved = ev.smart && !b.smart && !b.ptr
			} else if resolved {
				resolved = !b.smart || ev.smart
			}
			if resolved {
				add(b.typ+"::"+ev.method, ev.pos)
			} else if ev.name != "this" {
				miss(ev.method, symreach.UnresolvedUnknownReceiver, nil, ev.pos)
			}
		case cppIndex:
			// An element of an array: a smart pointer or a pointer reaches typ through `->`, a value through `.`.
			if b, _, ok := lookup(ev.name); ok && b.typ != "" && !b.callee && b.array && ev.smart == (b.smart || b.ptr) {
				add(b.typ+"::"+ev.method, ev.pos)
			} else {
				miss(ev.method, symreach.UnresolvedUnknownReceiver, nil, ev.pos)
			}
		case cppBare:
			if b, crossed, ok := lookup(ev.name); ok && b.callee && !crossed {
				add(b.typ, ev.pos)
			}
		case cppFree:
			declares, prev := cppDeclaresName(body, ev.pos), cppPrevByte(body, ev.pos)
			if !top.calls {
				if !directive && prev >= directiveEnd && (declares || prev >= 0 && body[prev] == '>') { // `int name(`, `std::vector<T> name(`
					defined[ev.name] = true
				}
				return
			}
			if declares {
				operand, sure := cppOperandCall(body, ev.pos)
				sure = sure || !directive && prev < directiveEnd // the word before is part of a preprocessor line
				if !operand && !sure {
					return
				}
				if sure {
					sureCalls[ev.pos] = true
				}
			}
			shadows := func(vars map[string]cppBinding) bool {
				b, ok := vars[ev.name]
				return ok && !sureCalls[b.pos]
			}
			if shadows(pending) {
				return
			}
			for i := range frames {
				if shadows(frames[i].vars) {
					return
				}
			}
			free[ev.index] = true
		case cppTemplateCall:
			at := ev.pos
			prev := cppPrevByte(body, at)
			for directive && prev >= 0 && body[prev] == '\\' { // a continued line
				at, prev = prev, cppPrevByte(body, prev)
			}
			accept := cppTemplateCallContext(body, prev, inParens) ||
				directive && (cppMacroBody(body, at) || prev >= 0 && body[prev] == ')')
			if !accept && top.calls {
				operand, _ := cppOperandCall(body, ev.pos)
				closes := prev > 0 && body[prev] == '>' && at-prev > 1 && strings.IndexByte(" \t\r\n-", body[prev-1]) < 0 // `std::vector<T> A<T>::f(`
				accept = operand || !closes && !cppDeclaresName(body, ev.pos)
			}
			segs := cppQualifiers(ev.name)
			if !accept || segs[len(segs)-1] == segs[len(segs)-2] { // `A<T>::A(` names a constructor, which is never called
				return
			}
			if q, ok := names.resolveAt(strings.Join(segs, "::"), ev.pos); ok {
				add(q, ev.pos)
			}
		case cppUsing:
			bind(&top.vars, ev.name, cppBinding{typ: ev.typ, callee: true})
		}
	}
	k := 0
	for i := 0; i < len(body); i++ {
		for k < len(events) && events[k].pos <= i {
			handle(events[k])
			k++
		}
		switch c := body[i]; {
		case c == '\n':
			if directive && !strings.HasSuffix(strings.TrimSuffix(body[max(0, i-2):i], "\r"), "\\") {
				directive, directiveEnd = false, i
			}
			lineStart = true
		case c == '#' && lineStart:
			directive, lineStart = true, false
		case c != ' ' && c != '\t' && c != '\r':
			lineStart = false
		}
		top := &frames[len(frames)-1]
		atBase := len(parens) == top.parenBase
		switch body[i] {
		case '(':
			kind := cppParenKind(body, i, top.code, initList && atBase, inExpr())
			parens = append(parens, cppParen{kind: kind, close: ')'})
			if kind == cppParenControl {
				control++
			}
		case ')':
			if !atBase && parens[len(parens)-1].close == ')' {
				if parens[len(parens)-1].kind == cppParenControl {
					control--
					controlClose = i
				}
				parens = parens[:len(parens)-1]
			}
		case ':':
			// `) :` or `) noexcept :` at class or namespace scope starts a constructor's member initializers.
			if atBase && !top.code && (i+1 >= len(body) || body[i+1] != ':') && (i == 0 || body[i-1] != ':') && cppStartsInitList(body, i) {
				initList = true
			}
		case '{':
			if initList && atBase && cppInitializerBrace(body, i) {
				parens = append(parens, cppParen{kind: cppParenExpr, close: '}'})
				continue
			}
			inParens := !atBase
			frames = append(frames, cppScopeFrame{vars: pending, parenBase: len(parens), control: control, multi: multi,
				opaque: cppOpaqueScope(body, i), code: cppCodeScope(body, i, top.code, inParens),
				calls: cppCallScope(body, i, top.calls, inParens)})
			pending, control, multi, initList = nil, 0, false, false
		case '}':
			if !atBase && parens[len(parens)-1].close == '}' {
				parens = parens[:len(parens)-1]
				continue
			}
			if len(frames) > 1 {
				f := frames[len(frames)-1]
				frames = frames[:len(frames)-1]
				pending, parens, control, multi, initList = nil, parens[:f.parenBase], f.control, f.multi, false
			}
		case ';':
			if atBase {
				pending, multi, initList = nil, false, false
			}
		}
		if len(frames) > cppMaxNesting || len(parens) > cppMaxNesting {
			// Track enclosing function depth without retaining additional scope frames.
			depth, callDepth := len(frames)-1, -1
			for n := 1; n < len(frames); n++ {
				if frames[n].calls {
					callDepth = n
					break
				}
			}
			lastDeclaration, pos := -1, i+1
			for ; k < len(events); k++ {
				ev := events[k]
				for ; pos < ev.pos; pos++ {
					switch body[pos] {
					case '{':
						depth++
						if callDepth < 0 && cppCallScope(body, pos, false, false) {
							callDepth = depth
						}
					case '}':
						if depth == callDepth {
							callDepth = -1
						}
						depth = max(0, depth-1)
					}
				}
				switch {
				case ev.kind == cppDecl && ev.term == '(':
					lastDeclaration = ev.pos
				case ev.kind == cppIndex || ev.kind == cppCall && ev.name != "this":
					miss(ev.method, symreach.UnresolvedUnknownReceiver, nil, ev.pos)
				case ev.kind == cppBare || ev.kind == cppUncertain:
					if callDepth < 0 && lastDeclaration == ev.pos {
						continue
					}
					miss(ev.name, symreach.UnresolvedUnqualifiedCall, nil, ev.pos)
				case ev.kind == cppFree:
					if callDepth < 0 && lastDeclaration == ev.pos {
						continue
					}
					operand := !cppDeclaresName(body, ev.pos)
					if !operand {
						operand, _ = cppOperandCall(body, ev.pos)
					}
					free[ev.index] = operand // not a prototype or a definition
				}
			}
			return free, defined, false
		}
	}
	for ; k < len(events); k++ {
		handle(events[k])
	}
	return free, defined, true
}

// cppParenKind classifies the parenthesis at open. In a function body a parenthesis is a call or a grouping
// unless it follows a lambda introducer, `catch`, or a declared name (`ns::A s(`, `void g(`). At class,
// namespace or file scope it is a parameter list, except in a constructor's member initializers.
func cppParenKind(body string, open int, code, initList, inExpr bool) uint8 {
	if cppControlParen(body, open) {
		return cppParenControl
	}
	p := cppPrevByte(body, open)
	if p >= 0 && (body[p] == ']' || body[p] == '>' && cppLambdaTemplateHead(body, p)) {
		return cppParenDecl // lambda parameters
	}
	if inExpr || initList {
		return cppParenExpr
	}
	if !code {
		return cppParenDecl
	}
	if p < 0 || !cppIdentByte(body[p]) {
		return cppParenExpr
	}
	s := p
	for s > 0 && cppIdentByte(body[s-1]) {
		s--
	}
	if body[s:p+1] == "catch" || cppStandsAlone(body, s) && cppDeclaresName(body, s) {
		return cppParenDecl
	}
	return cppParenExpr
}

// cppLambdaTemplateHead reports whether the `>` at gt closes a lambda's template parameters (`[]<class T>(`).
// The walk back stops at a parenthesis, brace or `;`, so it stays within one head.
func cppLambdaTemplateHead(body string, gt int) bool {
	depth := 0
	for i := gt; i >= 0 && gt-i < cppMaxScopeHead; i-- {
		switch body[i] {
		case '>':
			depth++
		case '<':
			if depth--; depth == 0 {
				q := cppPrevByte(body, i)
				return q >= 0 && body[q] == ']'
			}
		case '(', ')', ';', '{', '}':
			return false
		}
	}
	return false
}

// cppStartsInitList reports whether the `:` at colon follows a parameter list, directly or after
// `noexcept`, so it opens a constructor's member initializers.
func cppStartsInitList(body string, colon int) bool {
	p := cppPrevByte(body, colon)
	if p < 0 {
		return false
	}
	if body[p] == ')' {
		return true
	}
	return p >= 7 && body[p-7:p+1] == "noexcept" && (p < 8 || !cppIdentByte(body[p-8]))
}

// cppInitializerBrace reports whether the brace at open initializes a member (`m_{x}`, `Base<T>{x}`) rather
// than opening the constructor body, which follows a `)`, a `}` or `noexcept`.
func cppInitializerBrace(body string, open int) bool {
	p := cppPrevByte(body, open)
	return p >= 0 && (cppIdentByte(body[p]) || body[p] == '>') && !(p >= 7 && body[p-7:p+1] == "noexcept")
}

// cppCodeScope reports whether the brace at open starts a scope where `name(` is a call: a block inside a
// function body or inside parentheses (a lambda body), or a body whose head has a parameter list and is not a
// class head.
func cppCodeScope(body string, open int, parentCode, inParens bool) bool {
	head, long := cppBraceHead(body, open)
	if !long && cppIsClassHead(head) {
		return false
	}
	return parentCode || inParens || !long && strings.Contains(head, ")")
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

// cppExpressionBefore reports whether the text before a cppDeclRE match at start makes it an operand rather
// than a declaration: an operator (`y = ns::kScale * s`) or an expression keyword (`return a * s`).
func cppExpressionBefore(body string, start int) bool {
	i := start - 1
	for i >= 0 && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
		i--
	}
	if i < 0 {
		return false
	}
	if strings.IndexByte("=+-*/%&|^!~?.[", body[i]) >= 0 {
		return true
	}
	end := i + 1
	for i >= 0 && cppIdentByte(body[i]) {
		i--
	}
	return cppCallKeywords[body[i+1:end]]
}

// cppOperandSpacing reports whether a `*` or `&` declarator is spaced like a binary operator, with blanks on
// both sides or on neither (`T * s`, `T&s`), so the match may be an operand rather than a declaration.
func cppOperandSpacing(declarator string) bool {
	blank := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
	return blank(declarator[0]) == blank(declarator[len(declarator)-1])
}

// cppPrevByte returns the index of the last non-blank byte before start, or -1.
func cppPrevByte(body string, start int) int {
	i := start - 1
	for i >= 0 && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
		i--
	}
	return i
}

// cppControlParen reports whether the parenthesis at open starts the condition of if, while, for or switch.
func cppControlParen(body string, open int) bool {
	i := open - 1
	for i >= 0 && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
		i--
	}
	end := i + 1
	for i >= 0 && cppIdentByte(body[i]) {
		i--
	}
	return cppControlKeywords[body[i+1:end]]
}

// cppDeclaredType resolves the type of a cppDeclRE match. A smart pointer binds its template argument and
// reports smart; an unqualified type binds only through an alias.
func cppDeclaredType(body string, m []int, names cppNames) (string, bool, bool) {
	typ, ok := names.resolveAt(body[m[2]:m[3]], m[2])
	if !ok {
		return "", false, false
	}
	if cppSmartPointers[typ] {
		if m[4] < 0 {
			return "", false, false
		}
		typ, ok = names.resolveAt(strings.TrimSpace(strings.Trim(body[m[4]:m[5]], "<>")), m[4])
		return typ, ok, ok
	}
	return typ, false, true
}

// cppAutoType resolves the type an `auto` declaration constructs. `new T`, `T{...}` and
// `std::make_unique<T>(...)` name a type directly; `T(...)` binds only when T is a type the file declares
// elsewhere, since it is otherwise indistinguishable from a function call returning an unknown type. The
// declaration must end right after the initializer, so `auto c = T{}.build()` does not bind c to T.
func cppAutoType(body string, m []int, names cppNames, known map[string]bool) (string, bool, bool) {
	typ, ok := names.resolveAt(body[m[6]:m[7]], m[6])
	if !ok || !cppInitializerEnds(body, m[10]) {
		return "", false, false
	}
	if cppMakeHelpers[typ] {
		if m[8] < 0 {
			return "", false, false
		}
		typ, ok = names.resolveAt(strings.TrimSpace(strings.Trim(body[m[8]:m[9]], "<>")), m[8])
		return typ, ok, ok
	}
	if m[4] >= 0 || body[m[10]] == '{' || known[typ] {
		return typ, false, true
	}
	return "", false, false
}

// cppInitializerEnds reports whether the bracket at open closes within cppMaxInitializer bytes and is
// followed by the end of the declaration (`;`, `,` or `)`).
func cppInitializerEnds(body string, open int) bool {
	depth := 0
	for i := open; i < len(body) && i < open+cppMaxInitializer; i++ {
		switch body[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth--; depth == 0 {
				rest := strings.TrimLeft(body[i+1:], " \t\r\n")
				return rest != "" && strings.IndexByte(";,)", rest[0]) >= 0
			}
		}
	}
	return false
}

// cppKnownTypes is the set of qualified types the file declares a variable of, instantiates with new, or
// names in an alias declaration or typedef. A using-declaration may name a function, so it does not count.
func cppKnownTypes(body string, names cppNames, decls [][]int) map[string]bool {
	known := map[string]bool{}
	for _, m := range decls {
		if typ, _, ok := cppDeclaredType(body, m, names); ok {
			known[typ] = true
		}
	}
	for _, m := range cppNewRE.FindAllStringSubmatchIndex(body, -1) {
		if typ, ok := names.resolveAt(body[m[2]:m[3]], m[2]); ok {
			known[typ] = true
		}
	}
	for typ := range names.types {
		known[typ] = true
	}
	return known
}
