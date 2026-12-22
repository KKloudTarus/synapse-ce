package sast

import (
	"regexp"
	"strings"
)

// The Java SQL concatenation rules are line patterns: `stmt.executeQuery("SELECT name FROM " + TABLE)`
// matches `"..." +` whether TABLE is a request parameter or a compile-time constant. A query built only
// from string literals and `static final String` fields initialised with literals carries no input, so
// it is not SQL injection. This filter answers that one question with the whole file in view; any
// operand it cannot prove constant (a parameter, a non-final field, a method call, a qualified name, a
// shadowed constant) keeps the finding.

// javaSQLConstantRules are the rules the filter applies to, on Java files only.
var javaSQLConstantRules = map[string]bool{
	"java-sql-string-concat":      true,
	"generic-sql-dynamic-execute": true,
}

// javaSQLSinkRe locates each SQL execution call the two rules can match, with or without a receiver
// and in any case, as generic-sql-dynamic-execute matches; the match ends on the '(' that opens its
// arguments.
var javaSQLSinkRe = regexp.MustCompile(`(?i)\b(?:execute(?:Query|Update|LargeUpdate)?|addBatch)\s*\(`)

// javaStringConstantRe captures a `static final String NAME = <expr>;` field declaration on one line.
var javaStringConstantRe = regexp.MustCompile(`^\s*(?:(?:public|protected|private)\s+)?(?:static\s+final|final\s+static)\s+String\s+([A-Za-z_]\w*)\s*=\s*(.+?);\s*(?://.*)?$`)

// javaUndecidedLexRe matches what Java translates before it reads tokens and javaCodeLines does not: a
// unicode escape for an ASCII character, which can open or close a comment or a literal or spell a name,
// and a carriage return inside a line, which ends a `//` comment. Declarations in such a file are not
// decided. An escaped backslash (`\\u0022`) is not a unicode escape.
var javaUndecidedLexRe = regexp.MustCompile(`(?:^|[^\\])(?:\\\\)*\\u+00(?:0[9aAcCdD]|[2-7][0-9a-fA-F])|\r.`)

// javaTypedNameRe captures a type and the name it declares, on one line or two: `Name table ->` in a
// switch label, `Name table when`, `Pair(Name table, int id)`, `instanceof Name table &&`. An arrow before
// the name is not the end of a generic type.
var javaTypedNameRe = regexp.MustCompile(`(?:([\w$[:^ascii:]]+)\s+|[^-]>\s*|\]\s*)([A-Za-z_]\w*)\s*(?:[;,):&?]|->|when\b)`)

// javaStringConstants returns the file's `static final String` fields whose initialiser is built only
// from string literals and other such fields. A name that is also declared or assigned anywhere else in
// the file (a parameter, a local, a reassignment) is left out, because a use of it may not refer to the
// constant.
func javaStringConstants(lines []string) map[string]bool {
	type decl struct {
		name, expr string
		line       int
	}
	var decls []decl
	for i, line := range lines {
		if len(line) > maxLineBytes {
			continue
		}
		if m := javaStringConstantRe.FindStringSubmatch(line); m != nil {
			decls = append(decls, decl{name: m[1], expr: m[2], line: i})
		}
	}
	if len(decls) == 0 || javaUndecidedLexRe.MatchString(strings.Join(lines, "\n")) {
		return nil
	}
	declLine := map[string]int{}
	for _, d := range decls {
		if _, dup := declLine[d.name]; dup {
			declLine[d.name] = -1 // declared twice (nested classes): ambiguous
			continue
		}
		declLine[d.name] = d.line
	}
	consts := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for _, d := range decls {
			if consts[d.name] || declLine[d.name] != d.line {
				continue
			}
			if javaConstantExpr(d.expr, consts) {
				consts[d.name] = true
				changed = true
			}
		}
	}
	if len(consts) == 0 {
		return consts
	}
	code := javaCodeLines(lines)
	declared := javaLambdaParamNames(code)
	for _, m := range javaTypedNameRe.FindAllStringSubmatch(strings.Join(code, "\n"), -1) {
		if !javaNonDeclaringWords[m[1]] {
			declared[m[2]] = true
		}
	}
	for name := range consts {
		if declared[name] || javaNameRebound(lines, name, declLine[name]) || javaNameRedeclared(lines, name, declLine[name]) {
			delete(consts, name)
		}
	}
	return consts
}

// javaNameRebound reports whether name is declared or assigned on any line other than its constant
// declaration: `String name`, `var name`, `name =`, `name +=`.
func javaNameRebound(lines []string, name string, declAt int) bool {
	re := regexp.MustCompile(`(?:\b(?:String|CharSequence|Object|var)\s+` + regexp.QuoteMeta(name) + `\b|(?:^|[^\w.])` + regexp.QuoteMeta(name) + `\s*(?:\+=|=[^=]))`)
	for i, line := range lines {
		if i == declAt || len(line) > maxLineBytes || commentOnlyLine(line) {
			continue
		}
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

// javaNonDeclaringWords precede a name without declaring it: `return NAME;`, `case NAME:`.
var javaNonDeclaringWords = map[string]bool{"return": true, "case": true, "yield": true, "throw": true}

// javaNameRedeclared reports whether name is declared with any type on a line other than its constant
// declaration (`StringBuilder name)`, `List<String> name,`). Such a declaration shadows the constant
// inside its scope.
func javaNameRedeclared(lines []string, name string, declAt int) bool {
	typed := regexp.MustCompile(`(\w+|[>\]])\s+` + regexp.QuoteMeta(name) + `\s*(?:[=;,):]|$)`)
	for i, line := range lines {
		if i == declAt || len(line) > maxLineBytes || commentOnlyLine(line) {
			continue
		}
		for _, m := range typed.FindAllStringSubmatch(line, -1) {
			if !javaNonDeclaringWords[m[1]] {
				return true
			}
		}
	}
	return false
}

const javaSpace = " \t\r\n\f"

// javaLambdaParamNames returns the parameter names of every lambda in the file, wherever a name sits in
// its parameter list and whether or not the list declares types: `(name, id) ->`, `(id, name) ->`,
// `(final String name, int id) ->`, `name ->`, or a list split across lines. It reads code with literals
// and comments removed, so an arrow or a name inside a string does not count.
//
// The arrow of a switch rule is not a lambda: `case Name n when eq(table, n) -> 1` only declares n, which
// javaTypedNameRe finds. A switch-rule arrow is the first arrow at parenthesis depth 0 in a statement that
// starts with `case` or `default`; a later arrow in the same rule (`case X -> () -> y`) and any arrow
// inside parentheses (a lambda in a guard or in the rule's body) is a lambda. An old-style `case X:` ends the label, so arrows after it are lambdas.
//
// One forward pass over the file. A parameter list holds no arrow, so each arrow reads back at most to
// the one before it, and the cost is linear in the file size however long a list is.
func javaLambdaParamNames(code []string) map[string]bool {
	text := strings.Join(code, "\n")
	names := map[string]bool{}
	afterArrow := 0      // first byte after the last arrow
	depth := 0           // parenthesis depth since the last ';', '{' or '}'
	seenToken := false   // a non-space byte has been read since then
	caseLabel := false   // the statement starts with `case` or `default`
	labelClosed := false // the statement already passed its switch-rule arrow or a ':' at depth 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !seenToken && !strings.ContainsRune(javaSpace, rune(c)) {
			seenToken = true
			caseLabel = javaKeywordAt(text, i, "case") || javaKeywordAt(text, i, "default")
		}
		switch c {
		case ';', '{', '}':
			depth, seenToken, caseLabel, labelClosed = 0, false, false, false
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 && caseLabel {
				labelClosed = true
			}
		case '-':
			if i+1 >= len(text) || text[i+1] != '>' {
				continue
			}
			if caseLabel && depth == 0 && !labelClosed {
				labelClosed = true // the switch rule's own arrow
			} else {
				for _, p := range javaLambdaParams(text[afterArrow:i]) {
					names[p] = true
				}
			}
			i++
			afterArrow = i + 1
		}
	}
	return names
}

// javaKeywordAt reports whether text holds the keyword word at i, followed by a byte that cannot continue
// an identifier.
func javaKeywordAt(text string, i int, word string) bool {
	if !strings.HasPrefix(text[i:], word) {
		return false
	}
	end := i + len(word)
	return end == len(text) || !javaIdentByte(text[end])
}

// javaIdentByte reports whether b can appear in a Java identifier (ASCII letters, digits, '_' and '$').
func javaIdentByte(b byte) bool {
	return b == '_' || b == '$' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// javaTrailingIdent returns the identifier that ends s, or "" when s does not end in one: the name after
// any modifiers, annotations and type of a lambda parameter.
func javaTrailingIdent(s string) string {
	start := len(s)
	for start > 0 && javaIdentByte(s[start-1]) {
		start--
	}
	if start == len(s) || s[start] >= '0' && s[start] <= '9' {
		return ""
	}
	return s[start:]
}

// javaLambdaParams returns the parameter names of the lambda whose arrow follows head: the names in
// the parenthesised list that ends head, or the single bare name that ends it. Commas inside generic
// type arguments (`Map<String, Integer> m`) do not split parameters.
func javaLambdaParams(head string) []string {
	head = strings.TrimRight(head, javaSpace)
	if !strings.HasSuffix(head, ")") {
		if m := javaTrailingIdent(head); m != "" {
			return []string{m}
		}
		return nil
	}
	depth := 0
	open := -1
	for i := len(head) - 1; i >= 0 && open < 0; i-- {
		switch head[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				open = i
			}
		}
	}
	if open < 0 {
		return nil
	}
	var names []string
	angle, start := 0, open+1
	inner := head[:len(head)-1]
	for i := open + 1; i <= len(inner); i++ {
		if i < len(inner) {
			switch inner[i] {
			case '<':
				angle++
				continue
			case '>':
				angle--
				continue
			case ',':
				if angle > 0 {
					continue
				}
			default:
				continue
			}
		}
		part := strings.TrimRight(inner[start:i], "[]."+javaSpace)
		if m := javaTrailingIdent(part); m != "" {
			names = append(names, m)
		}
		start = i + 1
	}
	return names
}

// javaConstantExpr reports whether expr is a `+` chain whose every operand is a string literal or a
// name in consts. Parentheses around the whole chain or an operand are accepted.
func javaConstantExpr(expr string, consts map[string]bool) bool {
	operands, ok := splitJavaConcat(strings.TrimSpace(expr))
	if !ok || len(operands) == 0 {
		return false
	}
	for _, op := range operands {
		op = strings.TrimSpace(op)
		for len(op) >= 2 && op[0] == '(' && op[len(op)-1] == ')' {
			inner := strings.TrimSpace(op[1 : len(op)-1])
			if !javaConstantExpr(inner, consts) {
				return false
			}
			op = ""
		}
		switch {
		case op == "":
			// a parenthesised sub-chain already checked above
		case javaStringLiteral(op):
		case javaIdentRe.MatchString(op) && consts[op]:
		default:
			return false
		}
	}
	return true
}

var javaIdentRe = regexp.MustCompile(`^[A-Za-z_]\w*$`)

// javaStringLiteral reports whether s is exactly one double-quoted literal.
func javaStringLiteral(s string) bool {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		switch s[i] {
		case '\\':
			if s[i+1] == 'u' {
				return false // a unicode escape such as \u0022 is translated before lexing and can close the literal
			}
			i++
		case '"':
			return false
		}
	}
	return true
}

// splitJavaConcat splits expr on top-level '+' outside literals and brackets. It fails on an
// unterminated literal or unbalanced brackets, and on an empty operand (unary plus, trailing '+').
func splitJavaConcat(expr string) ([]string, bool) {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(expr); i++ {
		switch ch := expr[i]; ch {
		case '"', '\'':
			j := i + 1
			for ; j < len(expr); j++ {
				if expr[j] == '\\' {
					j++
					continue
				}
				if expr[j] == ch {
					break
				}
			}
			if j >= len(expr) {
				return nil, false
			}
			i = j
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return nil, false
			}
		case '+':
			if depth == 0 {
				if strings.TrimSpace(expr[start:i]) == "" {
					return nil, false
				}
				out = append(out, expr[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 || strings.TrimSpace(expr[start:]) == "" {
		return nil, false
	}
	return append(out, expr[start:]), true
}

// javaSQLSinkConstantOnly reports whether the JDBC call on lines[at] executes a query built only from
// literals and the file's string constants: either directly in its first argument, or through a bare
// local whose nearest assignment in the same method is such an expression.
func javaSQLSinkConstantOnly(lines []string, at int, consts map[string]bool) bool {
	line := lines[at]
	locs := javaSQLSinkRe.FindAllStringIndex(line, -1)
	if len(locs) == 0 || strings.Contains(line, `\u`) {
		return false // a unicode escape is translated before lexing and can change the call
	}
	// The rules report the line, so every JDBC call on it must be decided constant.
	for _, loc := range locs {
		args := crossLineCallArgs(line, loc[1]-1)
		if len(args) == 0 || !javaCallClosesOnLine(line, loc[1]-1) {
			return false // the call continues on another line: not decided here
		}
		first := strings.TrimSpace(args[0])
		if javaConstantExpr(first, consts) {
			continue
		}
		if !javaIdentRe.MatchString(first) || !javaLocalAssignedConstant(lines, at, first, consts) {
			return false
		}
	}
	return true
}

// javaCallClosesOnLine reports whether the parenthesis at open is closed on the line, skipping
// parentheses inside string and character literals.
func javaCallClosesOnLine(line string, open int) bool {
	depth := 0
	var quote byte
	for i := open; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

// javaLocalAssignedConstant reports whether name, the sink's bare argument, is a local declared within
// crossLineLookback lines above the sink as `(final) String|var name = <constant expression>;`, in a
// block that still encloses the sink, and assigned nowhere else from that declaration to the end of
// the block, the sink line included. With a single assignment the value is the constant on every path,
// whatever branches or loops the block holds. A field, a declaration in another form, any later
// assignment (`=`, `+=`, `(name) =`, also after a brace-less if on the sink line), or a unicode escape
// anywhere in that range, which Java translates before lexing, is not decided.
func javaLocalAssignedConstant(lines []string, at int, name string, consts map[string]bool) bool {
	quoted := regexp.QuoteMeta(name)
	declared := regexp.MustCompile(`(\w+|[>\]])\s+` + quoted + `\s*(?:[=;,):]|$)`)
	decl := regexp.MustCompile(`^\s*(?:final\s+)?(?:String|var)\s+` + quoted + `\s*=\s*(.+);\s*$`)
	assigned := regexp.MustCompile(`\b` + quoted + `\b[\s)]*[-+*/%&|^<>]*=(?:[^=]|$)`)
	code := javaCodeLines(lines)
	d := -1
	for j := at - 1; j >= max(0, at-crossLineLookback) && d < 0; j-- {
		for _, m := range declared.FindAllStringSubmatch(code[j], -1) {
			if !javaNonDeclaringWords[m[1]] {
				d = j
			}
		}
	}
	if d < 0 || strings.Contains(lines[d], `\u`) {
		return false
	}
	m := decl.FindStringSubmatch(lines[d])
	if m == nil || !javaConstantExpr(m[1], consts) {
		return false
	}
	depth := 0
	for j := d + 1; j < len(lines); j++ {
		if strings.Contains(lines[j], `\u`) || assigned.MatchString(code[j]) {
			return false
		}
		for _, c := range code[j] {
			switch c {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth < 0 {
				return j >= at // the declaring block ends: after the sink it covered the sink
			}
		}
	}
	return true
}

// javaCodeLines returns each line with string, character and text-block literals and comments
// removed, so braces and assignments are read from code only. Each leaves a space behind.
func javaCodeLines(lines []string) []string {
	out := make([]string, len(lines))
	inComment, inTextBlock := false, false
	for i, line := range lines {
		var b strings.Builder
		var quote byte
		for k := 0; k < len(line); k++ {
			c := line[k]
			switch {
			case inComment:
				if c == '*' && k+1 < len(line) && line[k+1] == '/' {
					inComment = false
					k++
				}
			case inTextBlock:
				if strings.HasPrefix(line[k:], `"""`) {
					inTextBlock = false
					k = len(line) - len(strings.TrimLeft(line[k:], `"`)) - 1 // the block ends at the last quote of the run
				} else if c == '\\' {
					k++
				}
			case quote != 0:
				if c == '\\' {
					k++
				} else if c == quote {
					quote = 0
				}
			case strings.HasPrefix(line[k:], `"""`):
				inTextBlock = true
				b.WriteByte(' ')
				k += 2
			case c == '"' || c == '\'':
				quote = c
				b.WriteByte(' ')
			case c == '/' && k+1 < len(line) && line[k+1] == '/':
				k = len(line)
			case c == '/' && k+1 < len(line) && line[k+1] == '*':
				inComment = true
				b.WriteByte(' ')
				k++
			default:
				b.WriteByte(c)
			}
		}
		out[i] = b.String()
	}
	return out
}
