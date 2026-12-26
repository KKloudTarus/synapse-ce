package pyimports

import (
	"bytes"
	"regexp"
	"strings"
)

// pythonLexer follows string literals from line to line, and the code that f-strings hold. It accepts the grammar of
// Python 3.12, which contains the older ones. The zero value is ready for the start of a file.
type pythonLexer struct {
	open []pythonScope // from the outside in
}

// pythonScope is an open string, or an open replacement field of an f-string.
type pythonScope struct {
	quote     string // that ends the string: one character, or three. Empty for a field.
	delimiter string // delimiter of the enclosing formatted string
	formatted bool   // an f-string or a t-string
	brackets  int    // open in the code of the field
	spec      bool   // the field has reached its format specification, which is text
}

// formattedPrefixRE matches what stands before the quote of an f-string or a t-string. In `1 if"a"else 2` the f
// belongs to a word.
var formattedPrefixRE = regexp.MustCompile(`(?i)(?:^|\W)(?:[ft]r?|r[ft])$`)

// withoutComment returns the next line without its comment. A "#" in a string starts none. In a string that began on
// an earlier line and holds no code, the text from a "#" on is left out too, because prose often names a loader there.
func (l *pythonLexer) withoutComment(line string) (string, string) {
	code := bytes.Repeat([]byte(" "), len(line))
	text := len(l.open) == 1 && l.open[0].quote != "" && !l.open[0].formatted
	hash := -1         // the first "#" of that text
	continued := false // a backslash precedes the end of the line
	for i := 0; i < len(line); i++ {
		char := line[i]
		if len(l.open) == 0 && char != '"' && char != '\'' {
			code[i] = char
		}
		var top *pythonScope
		if len(l.open) > 0 {
			top = &l.open[len(l.open)-1]
		}
		switch {
		case top != nil && (top.quote != "" || top.spec):
			quote := top.quote
			if top.spec {
				quote = top.delimiter
			}
			formatted := top.spec || top.formatted
			switch {
			case char == '\\' && !(formatted && i+1 < len(line) && (line[i+1] == '{' || line[i+1] == '}')):
				i++
				continued = i >= len(line)
			case quote != "" && strings.HasPrefix(line[i:], quote):
				i += len(quote) - 1
				if top.spec {
					l.close() // the field was not closed
				}
				l.close()
				if text && hash >= 0 {
					code = append(code[:hash], code[i+1:]...)
					line, i = line[:hash]+line[i+1:], hash-1
				}
				text = false
			case char == '#' && text && hash < 0:
				hash = i
			case formatted && char == '{':
				if !top.spec && strings.HasPrefix(line[i:], "{{") {
					i++ // a brace, not a field
					continue
				}
				l.open = append(l.open, pythonScope{delimiter: quote})
			case top.spec && char == '}':
				l.close()
			}
		case char == '#':
			return line[:i], string(code[:i])
		case char == '"' || char == '\'':
			scope := pythonScope{quote: line[i : i+1], formatted: formattedPrefixRE.MatchString(line[max(i-3, 0):i])}
			if triple := strings.Repeat(scope.quote, 3); strings.HasPrefix(line[i:], triple) {
				scope.quote = triple
				i += 2
			}
			l.open = append(l.open, scope)
		case top == nil:
		case char == '(' || char == '[' || char == '{':
			top.brackets++
		case top.brackets > 0:
			if char == ')' || char == ']' || char == '}' {
				top.brackets--
			}
		case char == '}':
			l.close()
		case char == ':':
			top.spec = true
		}
	}
	if !continued {
		l.endLine()
	}
	if text && hash >= 0 {
		return line[:hash], string(code[:hash])
	}
	return line, string(code)
}

func (l *pythonLexer) close() { l.open = l.open[:len(l.open)-1] }

// endLine closes the strings that cannot pass the end of a line. The code in a field can.
func (l *pythonLexer) endLine() {
	if len(l.open) == 0 {
		return
	}
	switch top := &l.open[len(l.open)-1]; {
	case len(top.quote) == 1:
		l.close()
	case top.spec && len(top.delimiter) == 1:
		top.spec = false
	}
}

// scanPythonLines is a bufio.SplitFunc for lines that end like Python's: in \n, \r\n or \r.
func scanPythonLines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	i := bytes.IndexAny(data, "\r\n")
	switch {
	case i < 0 && (!atEOF || len(data) == 0):
		return 0, nil, nil
	case i < 0:
		return len(data), data, nil
	case data[i] == '\n':
		return i + 1, data[:i], nil
	case i+1 < len(data) && data[i+1] == '\n':
		return i + 2, data[:i], nil
	case i+1 == len(data) && !atEOF:
		return 0, nil, nil // a \n can follow
	}
	return i + 1, data[:i], nil
}

var (
	// encodingRE matches the declaration of the source encoding, which counts in the first two lines.
	encodingRE = regexp.MustCompile(`^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)`)
	// asciiEncodingRE matches the encodings in which each byte below 0x80 is the ASCII character. In the others,
	// such as cp932 or GBK, such a byte can be half of a character.
	asciiEncodingRE = regexp.MustCompile(`(?i)^(?:utf[-_]?8(?:[-_].*)?|u8|(?:us[-_]?)?ascii|latin.*|l\d+|iso[-_]?8859.*|(?:cp|windows[-_]?)(?:125\d|437|850|852|866)|koi8.*|mac.*|euc[-_]?.*)$`)
)

// readableEncoding reports whether a line among the first two leaves the source readable for the lexer.
func readableEncoding(line string) bool {
	m := encodingRE.FindStringSubmatch(line)
	return m == nil || asciiEncodingRE.MatchString(m[1])
}
