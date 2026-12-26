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
	comment   int
	line      int // the index of the line to read
	regexLine int // the index of the line that ends the last regex literal over several lines
	regexEnds []swiftRegexEnd
	frames    []swiftFrame
}

func swiftLineViews(lines []string) []swiftLineView {
	views := make([]swiftLineView, len(lines))
	state := swiftLexState{regexEnds: swiftRegexEnds(lines)}
	for i, line := range lines {
		state.line = i
		views[i] = state.view(line)
	}
	return views
}

// view reads one line and advances the state. In code, #/ always starts a regex literal; a plain /.../ is
// one only where it cannot be an operator.
func (s *swiftLexState) view(line string) swiftLineView {
	code, blanked, text := []byte(line), []byte(line), []byte(line)
	end, commentStart := len(line), 0
	// singleAt is the index of the first single-line literal opened here; it and everything above it
	// cannot outlive the line.
	singleAt := -1
	// unclosed reports a #/ without an end on the line. The rest can be its text, so nothing in it stays
	// open for later lines.
	unclosed := false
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
	if s.line < s.regexLine {
		return swiftLineView{openLiteral: len(s.frames) > 0}
	}
	if s.line > 0 && s.line == s.regexLine {
		at, hashes := swiftRegexClose(line, 0, 1)
		start = at + 1 + hashes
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
				if !unclosed {
					s.comment, commentStart = 1, i
					blank(i, i+2, code, blanked, text)
				}
				i++
			} else if width := swiftPlainRegex(line, i); width > 0 {
				blank(i+1, i+width-1, blanked)
				requote(i+1, i+width-1)
				i += width
				continue
			}
		case '#', '"':
			hashes := swiftHashes(rest, len(rest))
			i += hashes
			if hashes > 0 && strings.HasPrefix(line[i:], "/") {
				i++
				if strings.TrimLeft(line[i:], " \t\r") == "" {
					s.regexLine = s.regexEndLine(hashes)
				} else if unclosed {
					continue // a second search would read the same text again
				} else if at, closing := swiftRegexClose(line, i, hashes); at >= 0 {
					blank(i, at, blanked)
					requote(i, at)
					i = at + 1 + closing
				} else {
					unclosed = true
				}
				continue
			}
			if i == len(line) || line[i] != '"' {
				continue
			}
			// The text of a multi-line literal begins on the next line; #"""# is a raw string holding a quote.
			multi := !unclosed && strings.HasPrefix(line[i:], `"""`) && strings.TrimLeft(line[i+3:], " \t\r") == ""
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

// swiftRegexClose finds the first / at or after from that at least hashes # follow, and counts them. A
// backslash escapes the next character, also in a literal with #. It returns -1 if there is none.
func swiftRegexClose(line string, from, hashes int) (int, int) {
	for i := from; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '/':
			if n := swiftHashes(line[i+1:], len(line)); n >= hashes {
				return i, n
			}
		}
	}
	return -1, 0
}

// swiftRegexEnd is how a line can end a regex literal that a line above it starts.
type swiftRegexEnd struct {
	first int // the number of # behind the / that the line starts with, or 0
	most  int // the largest number of # behind any / on the line
	next  int // the index of the next line with a larger most
}

func swiftRegexEnds(lines []string) []swiftRegexEnd {
	ends := make([]swiftRegexEnd, len(lines))
	for i := len(lines) - 1; i >= 0; i-- {
		line, end := lines[i], &ends[i]
		first := len(line) - len(strings.TrimLeft(line, " \t"))
		for at, n := swiftRegexClose(line, 0, 1); at >= 0; at, n = swiftRegexClose(line, at+1+n, 1) {
			if at == first {
				end.first = n
			}
			end.most = max(end.most, n)
		}
		end.next = i + 1
		for end.next < len(lines) && ends[end.next].most <= end.most {
			end.next = ends[end.next].next
		}
	}
	return ends
}

// regexEndLine returns the index of the line that ends a regex literal starting at the end of the current
// line, or 0. Swift diagnoses a mid-line closing delimiter and resumes code immediately after it; it
// never skips it to find a later end. Keep that invalid literal visible as code so recovery cannot hide
// following calls. A valid end follows only spaces or tabs. Each step finds more #, so there are at most hashes steps.
func (s *swiftLexState) regexEndLine(hashes int) int {
	i := s.line + 1
	for i < len(s.regexEnds) && s.regexEnds[i].most < hashes {
		i = s.regexEnds[i].next
	}
	if i < len(s.regexEnds) && s.regexEnds[i].first >= hashes {
		return i
	}
	return 0
}

// swiftPlainRegex returns the length of the plain regex literal that starts with the / at index at, or 0
// if the / is an operator. As in the compiler, the literal starts where an operand can, has no space at
// either end and no unbalanced closing parenthesis. The compiler reads /A.b,/C.d as a regex or as two
// prefix operators, depending on the language mode. It counts as code here.
func swiftPlainRegex(line string, at int) int {
	before := strings.TrimRight(line[:at], "!~?&|=<>+-%^")
	if before != "" && !strings.ContainsRune(" \t([{,;:", rune(before[len(before)-1])) ||
		strings.HasSuffix(strings.TrimRight(before, " \t"), "func") {
		return 0
	}
	if rest := line[at+1:]; rest == "" || rest[0] == ' ' || rest[0] == '\t' {
		return 0
	}
	groups, classes := 0, 0
	for i := at + 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '[':
			classes++
		case ']':
			classes = max(classes-1, 0)
		case '(':
			if classes == 0 {
				groups++
			}
		case ')':
			if classes > 0 {
				continue
			}
			if groups--; groups < 0 {
				return 0
			}
		case '/':
			// Swift can recover at the comment that starts on this slash. When comment
			// starts overlap, prefer the later one so subsequent code stays visible.
			if (line[i-1] == ' ' || line[i-1] == '\t') && line[i-2] != '\\' ||
				i+1 < len(line) && !strings.ContainsRune(" \t\r()[]},;:.!?+-=<>%&|^~", rune(line[i+1])) &&
					!strings.HasPrefix(line[i+1:], "/*") && !strings.HasPrefix(line[i+1:], "//") {
				return 0
			}
			return i + 1 - at
		}
	}
	return 0
}
