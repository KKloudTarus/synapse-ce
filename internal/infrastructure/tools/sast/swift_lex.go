package sast

import (
	"regexp"
	"strings"
)

// swiftBooleanPreferenceRe matches a UserDefaults write or an @AppStorage property whose stored value
// is a true/false literal, and a setValue call or a write through a variable that clears its key with
// nil. A flag such as "didShowPasswordHint" names a credential but holds none.
var swiftBooleanPreferenceRe = regexp.MustCompile(`\.set(?:Value)?\s*\(\s*(?:true|false)\s*,|\.setValue\s*\(\s*nil\s*,|\b\w*[dD]efaults[!?]?\.set\s*\(\s*nil\s*,|@AppStorage\s*\([^)\n]*\)\s*(?:(?:private|fileprivate|internal|public)\s+)?var\s+\w+\s*(?::\s*Bool\s*)?=\s*(?:true|false)\b`)

// skipSwiftBooleanPreference keeps the UserDefaults credential rule off comment lines and off
// writes that can only store a boolean or clear the key.
func skipSwiftBooleanPreference(line string) bool {
	return commentOnlyLine(line) || swiftBooleanPreferenceRe.MatchString(line)
}

// swiftExpectedSQLRe matches a line that is only a test assertion comparing a name with a one-line
// literal. A second literal, such as a query run inside an interpolation, keeps it from matching.
var swiftExpectedSQLRe = regexp.MustCompile(`^\s*XCTAssertEqual\s*\(\s*[\w.]+\s*,\s*"(?:[^"\\]|\\.)*"\s*\)\s*$`)

// skipSwiftExpectedSQL keeps the SQL rule off comment lines and off SQL text that is only compared.
func skipSwiftExpectedSQL(line string) bool {
	return commentOnlyLine(line) || swiftExpectedSQLRe.MatchString(line)
}

// swiftCodeTokenRules are the Swift pack rules that name an API token (a CommonCrypto constant, a
// CryptoKit type, a Keychain class). They match only code: a string literal that mentions the token,
// such as a migration note or an error message, is not a call. The remaining swift- rules look INSIDE a
// literal (an interpolated SQL statement, an http:// URL, a UserDefaults key), so they keep the literal.
var swiftCodeTokenRules = map[string]bool{
	"swift-cryptokit-insecure-hash":    true,
	"swift-commoncrypto-weak-hash":     true,
	"swift-commoncrypto-weak-cipher":   true,
	"swift-commoncrypto-ecb":           true,
	"swift-server-trust-credential":    true,
	"swift-webview-script-bridge":      true,
	"swift-keychain-accessible-always": true,
}

// swiftStatementRules are the Swift pack rules whose expression is often split over lines: a query in a
// multi-line literal, or a format string below the call that takes it. They read the whole statement.
var swiftStatementRules = []string{"swift-sql-interpolation", "swift-nspredicate-interpolation"}

// swiftStatementBytes is where a statement stops taking further lines. It bounds what one match can
// read, so an unclosed literal cannot make a scan of the file quadratic.
const swiftStatementBytes = 8192

// swiftSource is a Swift file as the pack's rules read it.
type swiftSource struct {
	views []swiftLineView
	// statementHits holds, per statement rule, the lines its matches start on.
	statementHits map[string]map[int]bool
}

func (a *Analyzer) swiftSource(lines []string) swiftSource {
	src := swiftSource{views: swiftLineViews(lines), statementHits: map[string]map[int]bool{}}
	for _, id := range swiftStatementRules {
		if r := a.byID[id]; r != nil {
			src.statementHits[id] = swiftStatementHits(r, src.views)
		}
	}
	return src
}

// matches evaluates a Swift pack rule on line i. Comments and the text of multi-line literals never
// count. Token rules additionally see the line with string literal contents blanked. A statement is
// reported on the line its match starts on. A line of a multi-line literal is read on its own as well, which
// finds a query inside an interpolation.
func (src swiftSource) matches(r *rule, i int) bool {
	v := &src.views[i]
	if hits, ok := src.statementHits[r.id]; ok {
		nested := i > 0 && src.views[i-1].openLiteral && r.re.MatchString(v.code)
		return (hits[i] || nested) && !r.skip(v.code)
	}
	if swiftCodeTokenRules[r.id] {
		return r.re.MatchString(v.blanked) && !r.skip(v.code)
	}
	return r.re.MatchString(v.code) && !r.skip(v.code)
}

// swiftStatementHits matches r once per statement and returns the lines the matches start on.
func swiftStatementHits(r *rule, views []swiftLineView) map[int]bool {
	hits := map[int]bool{}
	for first := 0; first < len(views); {
		statement, starts := swiftStatement(views, first)
		if !strings.Contains(statement, `"`) {
			first += len(starts) // every statement rule needs a literal
			continue
		}
		line := 0
		for _, at := range r.re.FindAllStringIndex(statement, -1) {
			// A match that begins with the separator between two lines belongs to the later one.
			for line+1 < len(starts) && starts[line+1] <= at[0]+1 {
				line++
			}
			hits[first+line] = true
		}
		first += len(starts)
	}
	return hits
}

// swiftStatement joins line first with the lines its expression continues on: the rest of a multi-line
// literal, the arguments below an opening bracket, and operands of a + at a line break. It also returns
// where each joined line starts. Lines are joined with a newline, or with a space inside a literal.
func swiftStatement(views []swiftLineView, first int) (string, []int) {
	var b strings.Builder
	b.WriteString(views[first].text)
	starts := []int{0}
	for i := first + 1; i < len(views) && b.Len() < swiftStatementBytes; i++ {
		prev, next := strings.TrimSpace(views[i-1].text), strings.TrimSpace(views[i].text)
		if len(views[i].text) > maxLineBytes || !views[i-1].openLiteral && !strings.HasPrefix(next, "+") &&
			!strings.HasSuffix(prev, "+") && !strings.HasSuffix(prev, "(") {
			break
		}
		if views[i-1].openLiteral {
			b.WriteByte(' ')
		} else {
			b.WriteByte('\n')
		}
		starts = append(starts, b.Len())
		b.WriteString(next)
	}
	return b.String(), starts
}

// swiftLineView is one source line as the pack's rules read it. All three texts leave comments out and
// keep column positions.
type swiftLineView struct {
	code    string // single-line literals intact, the text of a multi-line literal blanked
	blanked string // the text of every literal blanked; code inside \( ) stays
	text    string // every literal intact; a quote anywhere inside a multi-line literal becomes '
	// openLiteral reports that the line ends inside a multi-line literal.
	openLiteral bool
}

// swiftFrame is an open string literal, or the \( ) interpolation inside one.
type swiftFrame struct {
	literal bool
	multi   bool // literal: delimited by """
	hashes  int  // literal: the number of # around a raw string's quotes
	depth   int  // interpolation: brackets still open
}

// swiftLexState is what one line leaves open for the next: nested block comments, a regex literal over
// several lines, and multi-line literals with their interpolations.
type swiftLexState struct {
	comment int
	regex   int // the number of # that end the open regex literal
	frames  []swiftFrame
}

func swiftLineViews(lines []string) []swiftLineView {
	views := make([]swiftLineView, len(lines))
	var state swiftLexState
	for i, line := range lines {
		views[i] = state.view(line)
	}
	return views
}

// view reads one line and advances the state. Only a regex literal between #/ and /# is recognised: in
// a plain /.../ a quote opens a string that ends with the line.
func (s *swiftLexState) view(line string) swiftLineView {
	code, blanked, text := []byte(line), []byte(line), []byte(line)
	end, commentStart := len(line), 0
	// singleAt is the index of the first single-line literal opened here; it and everything above it
	// cannot outlive the line.
	singleAt := -1
	unclosed := len(line) + 1 // no regex literal with this many # or more ends on the rest of the line
	blank := func(from, to int, views ...[]byte) {
		for _, view := range views {
			for k := from; k < to && k < len(view); k++ {
				view[k] = ' '
			}
		}
	}
	// requote keeps quotes inside a multi-line literal, also those of a literal nested in one of its
	// interpolations, from reading as the ends of the literal itself.
	requote := func(from, to int) {
		if len(s.frames) == 0 || !s.frames[0].multi {
			return
		}
		for k := from; k < to && k < len(text); k++ {
			if text[k] == '"' {
				text[k] = '\''
			}
		}
	}
	start := 0
	if s.regex > 0 {
		// The end of a regex literal over several lines stands first on its line.
		closing := "/" + strings.Repeat("#", s.regex)
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if !strings.HasPrefix(line[indent:], closing) {
			return swiftLineView{openLiteral: len(s.frames) > 0}
		}
		s.regex, start = 0, indent+len(closing)
	}
scan:
	for i := start; i < len(line); {
		rest := line[i:]
		if s.comment > 0 {
			width := 1
			if strings.HasPrefix(rest, "/*") {
				s.comment++
				width = 2
			} else if strings.HasPrefix(rest, "*/") {
				s.comment--
				width = 2
			}
			blank(i, i+width, code, blanked, text)
			i += width
			continue
		}
		var top *swiftFrame
		if len(s.frames) > 0 {
			top = &s.frames[len(s.frames)-1]
		}
		if top != nil && top.literal {
			quote := 1
			if top.multi {
				quote = 3
			}
			if (!top.multi || strings.HasPrefix(rest, `"""`)) && rest[0] == '"' && swiftHashes(rest[quote:], top.hashes) == top.hashes {
				s.frames = s.frames[:len(s.frames)-1]
				if len(s.frames) == singleAt {
					singleAt = -1
				}
				requote(i, i+quote)
				i += quote + top.hashes
				continue
			}
			width := 1
			if rest[0] == '\\' && swiftHashes(rest[1:], top.hashes) == top.hashes {
				width += top.hashes
				if strings.HasPrefix(rest[width:], "(") {
					s.frames = append(s.frames, swiftFrame{depth: 1})
					i += width + 1
					continue
				}
				width++ // the escaped character
			}
			blank(i, i+width, blanked)
			if top.multi {
				blank(i, i+width, code)
			}
			requote(i, i+width)
			i += width
			continue
		}
		switch rest[0] {
		case '\\':
			i++ // an escape in a regex literal, such as \/*, opens nothing
		case '/':
			if strings.HasPrefix(rest, "//") {
				end = i
				break scan
			}
			if strings.HasPrefix(rest, "/*") {
				s.comment, commentStart = 1, i
				blank(i, i+2, code, blanked, text)
				i++
			}
		case '#', '"':
			hashes := swiftHashes(rest, len(rest))
			i += hashes
			// Behind other characters, the # can belong to a plain regex such as /^#/.
			opens := i == hashes || strings.IndexByte(" \t([{,:=!", line[i-hashes-1]) >= 0
			if opens && hashes > 0 && hashes < unclosed && strings.HasPrefix(line[i:], "/") {
				closing := "/" + strings.Repeat("#", hashes)
				if at := strings.Index(line[i+1:], closing); at >= 0 {
					blank(i+1, i+1+at, blanked)
					requote(i+1, i+1+at)
					i += 1 + at + len(closing)
				} else if strings.TrimLeft(line[i+1:], " \t\r") == "" && !strings.Contains(line[start:i-hashes], "/") {
					// With a slash before it, this can be the end of a plain regex such as /a #/.
					s.regex, i = hashes, len(line)
				} else {
					unclosed = hashes
				}
				continue
			}
			if i == len(line) || line[i] != '"' {
				continue
			}
			// The text of a multi-line literal begins on the next line; #"""# is a raw string holding a quote.
			multi := strings.HasPrefix(line[i:], `"""`) && strings.TrimLeft(line[i+3:], " \t\r") == ""
			quote := i
			if multi {
				i += 2
			} else if singleAt < 0 {
				singleAt = len(s.frames)
			}
			requote(quote, i+1)
			s.frames = append(s.frames, swiftFrame{literal: true, multi: multi, hashes: hashes})
		case '(':
			if top != nil {
				top.depth++
			}
		case ')':
			if top != nil {
				if top.depth--; top.depth == 0 {
					s.frames = s.frames[:len(s.frames)-1]
					i++
					continue
				}
			}
		}
		i++
	}
	if singleAt >= 0 {
		s.frames = s.frames[:singleAt]
	}
	if s.comment > 0 {
		end = commentStart
	}
	return swiftLineView{
		code: string(code[:end]), blanked: string(blanked[:end]), text: string(text[:end]),
		openLiteral: len(s.frames) > 0,
	}
}

// swiftHashes counts the # that text starts with, up to limit.
func swiftHashes(text string, limit int) int {
	n := 0
	for n < limit && n < len(text) && text[n] == '#' {
		n++
	}
	return n
}
