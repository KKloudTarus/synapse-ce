package srcimports

import (
	"regexp"
	"strings"
)

var rustModRE = regexp.MustCompile(`\bmod\s+(?:r#)?(\w+)`)

// rustNames is what one file says about the names of crates.
type rustNames struct {
	// unknown are the names that the file uses as crates and does not explain itself, by a module or by an import. The
	// value is the path of the module of the project that an import brings in under this name, if it is a module.
	unknown map[string]string
	roots   []string        // the first names of all paths, also those that the file explains
	modules map[string]bool // the paths of the modules that the file declares
}

// readRustNames reads source without comments. An import or a module counts for the block that it is in, as it does for
// the compiler. The work is linear, however deep blocks and groups nest. module is the path of the file, such as crate::a.
func readRustNames(body, module string) rustNames {
	r := rustNameReader{lexer: rustLexer{src: body}, names: rustNames{unknown: map[string]string{}, modules: map[string]bool{}}, scopes: []rustScope{{module: module}}, local: map[string]bool{}}
	for _, m := range rustModRE.FindAllStringSubmatch(body, -1) {
		r.local[m[1]] = true
	}
	r.read()
	for len(r.scopes) > 0 {
		r.close()
	}
	return r.names
}

// rustScope is a block, or the body of a module.
type rustScope struct {
	declared map[string]string // names that it brings into scope. One that is perhaps no module has the path of it.
	pending  map[string]string // names that it uses, with the values of rustNames.unknown
	types    map[string]string // the same for names with a capital letter
	module   string            // the path of the module, or "?" if no path leads into it
	block    bool              // in a module. Only a block sees the names of the scopes above,
	above    bool              // and a module that imports them.
	all      bool              // it imports all names of a module or a crate
}

type rustNameReader struct {
	lexer    rustLexer
	names    rustNames
	scopes   []rustScope
	local    map[string]bool // the modules that the file declares anywhere
	params   map[string]bool // the type parameters of the item that begins
	previous rustToken
	brackets int // open brackets of an attribute
}

func (r *rustNameReader) read() {
	inPath := false // the next name continues a path
	leading := false
	for {
		t := r.lexer.next()
		switch t.kind {
		case rustEnd:
			return
		case rustSeparator:
			inPath = r.previous.kind == rustName && (r.previous.raw || !rustKeywords[r.previous.text] || r.previous.text == "crate") ||
				r.previous.kind == '>' && !t.spaced // <A as B>::c, and not impl<T> ::a::B
			leading = !inPath
			r.previous = t
			continue
		case '{':
			scope := rustScope{module: r.scope().module, block: true}
			for name := range r.params {
				scope.declare(name, "")
			}
			r.scopes, r.params = append(r.scopes, scope), nil
		case ';':
			r.params = nil
		case '}':
			if len(r.scopes) > 1 {
				r.close()
			}
		case '[':
			if r.brackets > 0 || r.previous.kind == '#' || r.previous.kind == '!' {
				r.brackets++
			}
		case ']':
			r.brackets = max(r.brackets-1, 0)
		case rustString: // #[serde(with = "a::b")]
			if root, rest, ok := strings.Cut(t.text, "::"); ok && r.brackets > 0 && isRustName(root) && rest != "" {
				r.uses(root, false, false)
			}
		case rustName:
			afterPath, absolute := inPath, leading
			inPath, leading = false, false
			if !t.raw && !afterPath && !absolute && r.item(t.text) {
				r.previous = rustToken{kind: ';'}
				continue
			}
			ahead := r.lexer
			if afterPath || !t.raw && rustKeywords[t.text] || r.previous.kind == '.' || r.previous.kind == '$' || ahead.next().kind != rustSeparator || ahead.next().kind == '<' {
				break // not the start of a path, or the type arguments of a function
			}
			r.uses(t.text, absolute, false)
		}
		inPath, leading = false, false
		r.previous = t
	}
}

// item reads the start of an item that declares names, and reports whether word begins one.
func (r *rustNameReader) item(word string) bool {
	ahead := r.lexer
	switch word {
	case "enum", "struct", "union", "trait", "type":
		name := ahead.next()
		if name.kind != rustName {
			return false
		}
		r.scope().declare(name.text, "")
		r.lexer = ahead
		r.params = nil
		r.typeParams(ahead)
		return true
	case "fn":
		ahead.next()
		r.typeParams(ahead)
		return false
	case "impl":
		r.typeParams(ahead)
		return false
	case "mod":
		name := ahead.next()
		if name.kind != rustName {
			return false
		}
		r.lexer = ahead
		path := "?"
		if scope := r.scope(); !scope.block {
			path = rustModulePath(scope.module, name.text)
		}
		r.names.modules[path] = true
		r.scope().declare(name.text, "")
		if ahead.next().kind == '{' {
			r.lexer = ahead
			r.scopes = append(r.scopes, rustScope{module: path})
		}
		return true
	case "extern":
		crate, name := ahead.next(), ahead.next()
		if crate.kind != rustName || crate.text != "crate" || name.kind != rustName {
			return false
		}
		r.lexer = ahead
		switch name.text {
		case "self", "std", "core", "alloc", "proc_macro", "test": // of the project or the toolchain
		default: // always a crate, also with the name of a type
			r.names.roots = append(r.names.roots, name.text)
			r.names.unknown[name.text] = ""
		}
		if as, alias := ahead.next(), ahead.next(); as.kind == rustName && as.text == "as" && alias.kind == rustName {
			r.lexer = ahead
			r.scope().declare(alias.text, "")
		}
		return true
	case "use":
		if first := ahead.next(); first.kind == '<' { // impl Trait + use<'a>
			return false
		}
		r.use()
		return true
	}
	return false
}

// rustPath is the part of a use tree that is read.
type rustPath struct {
	first, last string
	text        string // of the whole path
	parts       int
	absolute    bool // it begins with ::
	itself      bool // it ends with self, which stands for the module before
	done        bool // its group is closed
}

func (r *rustNameReader) use() {
	var groups []rustPath // the paths before the open groups
	var path rustPath
	alias, renamed, macro := "", false, false
	finish := func() {
		if !path.done && path.parts > 0 {
			r.imports(path, alias)
		}
		alias, renamed = "", false
	}
	for {
		t := r.lexer.next()
		switch t.kind {
		case rustEnd:
			return
		case ';':
			finish()
			return
		case rustSeparator:
			path.absolute = path.absolute || path.parts == 0
		case '$':
			macro = true
			continue
		case rustName, '*':
			name := t.text
			switch {
			case t.kind == '*':
				name = "*"
			case macro:
				name = "self" // unknown here, and known where the macro is used
			case renamed:
				alias = name
				continue
			case name == "as" && !t.raw:
				renamed = true
				continue
			}
			if path.parts == 0 {
				path.first = name
			}
			if path.parts++; name == "self" && path.parts > 1 {
				path.itself = true
			} else {
				path.last = name
				if path.parts == 1 {
					path.text = name
				} else {
					path.text = rustModulePath(path.text, name)
				}
			}
		case '{':
			groups = append(groups, path)
		case ',', '}':
			finish()
			if len(groups) == 0 {
				return // no use statement
			}
			path = groups[len(groups)-1]
			if t.kind == '}' {
				groups = groups[:len(groups)-1]
				path.done = true
			}
		default:
			return
		}
		macro = false
	}
}

// imports records one name of a use statement.
func (r *rustNameReader) imports(path rustPath, alias string) {
	r.uses(path.first, path.absolute, true)
	scope := r.scope()
	if path.last == "*" {
		scope.above = scope.above || path.first == "super" && path.parts == 2
		scope.all = true
		return
	}
	name := path.last
	if alias != "" {
		name = alias
	}
	if name == path.first || name == "_" {
		return // use md5::md5 brings in md5, and still names the crate md5
	}
	// What a module of the project has can be a function, which hides no crate. With a capital letter it is a type.
	local := path.first == "crate" || path.first == "self" || path.first == "super" || r.local[path.first]
	if !local || path.itself || startsUpper(path.last) {
		scope.declare(name, "")
	} else {
		scope.declare(name, r.absolute(path.text))
	}
}

// absolute returns the path from the root of the crate, or "?" if it is not known.
func (r *rustNameReader) absolute(path string) string {
	if strings.HasPrefix(path, "crate::") {
		return path
	}
	module := r.scope().module
	if rest, ok := strings.CutPrefix(path, "self::"); ok {
		return rustModulePath(module, rest)
	}
	for {
		rest, ok := strings.CutPrefix(path, "super::")
		if !ok {
			return rustModulePath(module, path)
		}
		if path = rest; !strings.Contains(module, "::") {
			return "?"
		}
		module = module[:strings.LastIndex(module, "::")]
	}
}

// rustModulePath returns "?" for a path that is not known, or longer than source has, so that the work stays linear.
func rustModulePath(module, name string) string {
	if module == "?" || name == "?" || len(module)+len(name) > 512 {
		return "?"
	}
	return module + "::" + name
}

func (r *rustNameReader) scope() *rustScope { return &r.scopes[len(r.scopes)-1] }

func (s *rustScope) declare(name, module string) {
	if s.declared == nil {
		s.declared = map[string]string{}
	}
	if known, ok := s.declared[name]; !ok || known != "" {
		s.declared[name] = module
	}
}

// typeParams notes the names of the type parameters that begin at l. The reader still reads their bounds.
func (r *rustNameReader) typeParams(l rustLexer) {
	if l.next().kind != '<' {
		return
	}
	r.params = nil
	first := true // a parameter can begin here
	for depth, tokens := 1, 0; depth > 0 && tokens < 256; tokens++ {
		t := l.next()
		switch t.kind {
		case rustEnd, '{', '}', ';':
			return
		case '<', '(', '[':
			depth++
		case '>', ')', ']':
			depth--
		case rustName:
			if first && depth == 1 && t.text != "const" {
				if r.params == nil {
					r.params = map[string]bool{}
				}
				r.params[t.text] = true
			}
		}
		first = t.kind == ','
	}
}

// uses records that a path starts with name. An absolute one starts with a crate, whatever is in scope.
func (r *rustNameReader) uses(name string, absolute, imported bool) {
	if name == "" || rustToolchain[name] || !absolute && !imported && (rustBuiltin[name] || r.params[name]) {
		return
	}
	// Uppercase expressions may name a type. Retain uncertainty without asserting a crate match.
	if absolute || imported || !startsUpper(name) {
		r.names.roots = append(r.names.roots, name)
	}
	if absolute {
		r.names.unknown[name] = ""
		return
	}
	scope := r.scope()
	names := &scope.pending
	if startsUpper(name) && !imported {
		names = &scope.types
	}
	if *names == nil {
		*names = map[string]string{}
	}
	(*names)[name] = ""
}

// close ends the current scope. What it does not explain goes to the one above, or to the result.
func (r *rustNameReader) close() {
	scope := *r.scope()
	r.scopes = r.scopes[:len(r.scopes)-1]
	if scope.all {
		scope.types = nil // a type of the module, because crates have small letters
	}
	for name, module := range scope.declared {
		for _, names := range []map[string]string{scope.pending, scope.types} {
			if _, used := names[name]; used && module != "" {
				names[name] = module
			} else if used {
				delete(names, name)
			}
		}
	}
	if len(r.scopes) == 0 || !scope.block && !scope.above {
		r.names.unknown = mergeRustNames(mergeRustNames(r.names.unknown, scope.pending), scope.types)
		return
	}
	above := r.scope()
	above.pending, above.types = mergeRustNames(above.pending, scope.pending), mergeRustNames(above.types, scope.types)
}

// mergeRustNames moves the smaller set, which keeps the work low in deep nests.
func mergeRustNames(a, b map[string]string) map[string]string {
	if len(a) < len(b) {
		a, b = b, a
	}
	for name, module := range b {
		if other, ok := a[name]; ok && other != module {
			module = ""
		}
		a[name] = module
	}
	return a
}

// rustKeywords are the words that can stand before a path that begins with ::.
var rustKeywords = words(`as async await box break const continue crate do dyn else enum extern fn for if impl in let loop
	match mod move mut pub ref return static struct trait type union unsafe use where while yield`)

func words(text string) map[string]bool {
	set := map[string]bool{}
	for word := range strings.FieldsSeq(text) {
		set[word] = true
	}
	return set
}

// The kind of a token is its character, or one of these.
const (
	rustEnd rune = -1 - iota
	rustName
	rustString
	rustSeparator // ::
	rustArrow     // -> and =>
	rustRange     // ..
)

type rustToken struct {
	kind   rune
	text   string // of an identifier or a string
	raw    bool   // r#name
	spaced bool   // white space stands before the separator
}

type rustLexer struct {
	src string
	pos int
}

func isRustName(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < 0x80 && !isRustIdentByte(byte(r)) }) < 0
}

func isRustWordByte(b byte) bool { return isRustIdentByte(b) || b >= 0x80 }

func (l *rustLexer) next() rustToken {
	start := l.pos
	for l.pos < len(l.src) && (l.src[l.pos] == ' ' || l.src[l.pos] >= '\t' && l.src[l.pos] <= '\r') {
		l.pos++
	}
	if l.pos >= len(l.src) {
		return rustToken{kind: rustEnd}
	}
	rest := l.src[l.pos:]
	switch c := rest[0]; {
	case isRustWordByte(c):
		return l.word()
	case c == '"':
		l.pos++
		return l.str(-1)
	case c == '\'':
		l.quote()
		return rustToken{kind: '\''}
	case strings.HasPrefix(rest, "::"):
		spaced := l.pos > start
		l.pos += 2
		return rustToken{kind: rustSeparator, spaced: spaced}
	case strings.HasPrefix(rest, "->"), strings.HasPrefix(rest, "=>"):
		l.pos += 2
		return rustToken{kind: rustArrow}
	case strings.HasPrefix(rest, ".."):
		l.pos += 2
		return rustToken{kind: rustRange}
	default:
		l.pos++
		return rustToken{kind: rune(c)}
	}
}

// word reads an identifier, or the string that a prefix such as br begins.
func (l *rustLexer) word() rustToken {
	start := l.pos
	for l.pos < len(l.src) && isRustWordByte(l.src[l.pos]) {
		l.pos++
	}
	word := l.src[start:l.pos]
	raw := word == "r" || word == "br" || word == "cr"
	if !raw && word != "b" && word != "c" || l.pos >= len(l.src) {
		return rustToken{kind: rustName, text: word}
	}
	hashes := 0
	for raw && l.pos+hashes < len(l.src) && l.src[l.pos+hashes] == '#' {
		hashes++
	}
	if at := l.pos + hashes; at < len(l.src) && l.src[at] == '"' {
		l.pos = at + 1
		if !raw {
			hashes = -1
		}
		return l.str(hashes)
	}
	if at := l.pos + 1; word == "r" && hashes == 1 && at < len(l.src) && isRustWordByte(l.src[at]) {
		for l.pos = at; l.pos < len(l.src) && isRustWordByte(l.src[l.pos]); {
			l.pos++
		}
		return rustToken{kind: rustName, text: l.src[at:l.pos], raw: true}
	}
	return rustToken{kind: rustName, text: word}
}

// str reads the rest of a string. A raw one ends with a quote and hashes, and hashes is -1 for one with escapes.
func (l *rustLexer) str(hashes int) rustToken {
	start := l.pos
	if hashes >= 0 {
		end := strings.Index(l.src[start:], `"`+strings.Repeat("#", hashes))
		if end < 0 {
			end = len(l.src) - start
		}
		l.pos = min(start+end+1+hashes, len(l.src))
		return rustToken{kind: rustString, text: l.src[start : start+end]}
	}
	for ; l.pos < len(l.src); l.pos++ {
		switch l.src[l.pos] {
		case '\\':
			l.pos++
		case '"':
			l.pos++
			return rustToken{kind: rustString, text: l.src[start : l.pos-1]}
		}
	}
	l.pos = len(l.src)
	return rustToken{kind: rustString, text: l.src[start:]}
}

// quote reads a character literal, or only the quote of a lifetime.
func (l *rustLexer) quote() {
	l.pos++
	rest := l.src[l.pos:]
	if strings.HasPrefix(rest, `\`) {
		if end := strings.IndexByte(rest[min(2, len(rest)):], '\''); end >= 0 {
			l.pos += 2 + end + 1
		}
		return
	}
	for i := range rest {
		if i > 0 {
			if rest[i] == '\'' {
				l.pos += i + 1
			}
			return
		}
	}
}
