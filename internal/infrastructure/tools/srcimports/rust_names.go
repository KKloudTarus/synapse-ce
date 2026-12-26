package srcimports

import (
	"regexp"
	"strings"
)

var rustModRE = regexp.MustCompile(`\bmod\s+(?:r#)?(\w+)`)

// rustNames is what one file says about the names of crates.
type rustNames struct {
	// unknown are the names that the file uses as crates and does not explain itself, by a module or by an import. The
	// value is true for one that a module of the project explains.
	unknown map[string]bool
	roots   []string // the first names of all paths, also those that the file explains
	modules []string // that the file declares
}

// readRustNames reads source without comments. An import or a module counts for the block that it is in, as it does for
// the compiler. The work is linear, however deep blocks and groups nest.
func readRustNames(body string) rustNames {
	r := rustNameReader{lexer: rustLexer{src: body}, names: rustNames{unknown: map[string]bool{}}, scopes: []rustScope{{module: true}}, local: map[string]bool{}}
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
	declared map[string]bool // names that it brings into scope. True for one that is perhaps no module.
	pending  map[string]bool // names that it uses, with the values of rustNames.unknown
	module   bool            // names of the scopes above are not visible
	above    bool            // unless it imports them
}

type rustNameReader struct {
	lexer    rustLexer
	names    rustNames
	scopes   []rustScope
	local    map[string]bool // the modules that the file declares anywhere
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
			r.scopes = append(r.scopes, rustScope{})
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
			if afterPath || r.previous.kind == '.' || r.previous.kind == '$' || ahead.next().kind != rustSeparator || ahead.next().kind == '<' {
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
		r.declare(name.text, false)
		r.lexer = ahead
		return true
	case "mod":
		name := ahead.next()
		if name.kind != rustName {
			return false
		}
		r.lexer = ahead
		r.names.modules = append(r.names.modules, strings.Clone(strings.ToLower(name.text)))
		r.declare(name.text, false)
		if ahead.next().kind == '{' {
			r.lexer = ahead
			r.scopes = append(r.scopes, rustScope{module: true})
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
			r.names.unknown[name.text] = false
		}
		if as, alias := ahead.next(), ahead.next(); as.kind == rustName && as.text == "as" && alias.kind == rustName {
			r.lexer = ahead
			r.declare(alias.text, false)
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
	scope := &r.scopes[len(r.scopes)-1]
	if path.last == "*" {
		scope.above = scope.above || path.first == "super" && path.parts == 2
		return
	}
	name := path.last
	if alias != "" {
		name = alias
	}
	if name == path.first || name == "_" {
		return // use md5::md5 brings in md5, and still names the crate md5
	}
	// What a module of the project has can be a function, which hides no crate.
	local := path.first == "crate" || path.first == "self" || path.first == "super" || r.local[path.first]
	r.declare(name, local && !path.itself)
}

func (r *rustNameReader) declare(name string, unsure bool) {
	scope := &r.scopes[len(r.scopes)-1]
	if scope.declared == nil {
		scope.declared = map[string]bool{}
	}
	if known, ok := scope.declared[name]; !ok || known {
		scope.declared[name] = unsure
	}
}

// uses records that a path starts with name. An absolute one starts with a crate, whatever is in scope.
func (r *rustNameReader) uses(name string, absolute, imported bool) {
	if name == "" || rustBuiltin[name] {
		return
	}
	// Uppercase expressions may name a type. Retain uncertainty without asserting a crate match.
	if absolute || imported || !startsUpper(name) {
		r.names.roots = append(r.names.roots, name)
	}
	if absolute {
		r.names.unknown[name] = false
		return
	}
	scope := &r.scopes[len(r.scopes)-1]
	if scope.pending == nil {
		scope.pending = map[string]bool{}
	}
	scope.pending[name] = false
}

// close ends the current scope. What it does not explain goes to the one above, or to the result.
func (r *rustNameReader) close() {
	scope := r.scopes[len(r.scopes)-1]
	r.scopes = r.scopes[:len(r.scopes)-1]
	for name, unsure := range scope.declared {
		if _, used := scope.pending[name]; used && unsure {
			scope.pending[name] = true
		} else if used {
			delete(scope.pending, name)
		}
	}
	above := &r.names.unknown
	if len(r.scopes) > 0 && (!scope.module || scope.above) {
		above = &r.scopes[len(r.scopes)-1].pending
	}
	// Moving the smaller set keeps the work low in deep nests.
	small, large := scope.pending, *above
	if len(small) > len(large) {
		small, large = large, small
	}
	for name, module := range small {
		other, ok := large[name]
		large[name] = module && (!ok || other)
	}
	if large != nil {
		*above = large
	}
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
