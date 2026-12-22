package sast

import "strings"

// pythonCommandCallRules are the rules that judge a Python command call by its arguments. Black writes a
// call that does not fit on one line with every argument on a line of its own, so these rules read the
// call together with the lines its argument list continues on.
var pythonCommandCallRules = map[string]bool{
	"generic-command-injection-sink": true,
	"python-quoted-option-injection": true,
}

// maxCommandCallLines bounds how many lines below its opening line a Python command call is read. A call
// written one argument per line fits; a longer one is judged on its opening line, as before.
const maxCommandCallLines = 24

// pythonCommandCallText returns the text the command call rules judge for lines[at]. When a command call
// in the code of that line leaves its argument list open, the call is read up to the end of the line that
// closes it, the way Python reads a bracketed expression: each line's comment is dropped and each line
// break becomes a space. The line is returned unchanged when every command call on it closes there, and
// when the call does not close within maxCommandCallLines lines or a line too long to scan comes first.
func pythonCommandCallText(lines []string, at int) string {
	line := lines[at]
	code := line[:pythonCommentStart(line)]
	for _, loc := range commandSinkCallRe.FindAllStringIndex(code, -1) {
		open := loc[1] - 1
		if _, closed := closingParen(code, open); closed {
			continue // read on its line, as before
		}
		var b strings.Builder
		b.WriteString(code)
		ends := []int{b.Len()}
		for j := at + 1; j < len(lines) && j <= at+maxCommandCallLines && len(lines[j]) <= maxLineBytes; j++ {
			b.WriteByte(' ')
			b.WriteString(lines[j][:pythonCommentStart(lines[j])])
			ends = append(ends, b.Len())
		}
		text := b.String()
		end, ok := closingParen(text, open)
		if !ok {
			return line
		}
		i := 0
		for ends[i] <= end { // the last entry is len(text), which is past any parenthesis
			i++
		}
		return text[:ends[i]]
	}
	return line
}

// pythonCommentStart returns where a comment starts on a Python line, or the length of the line when it
// has none. A '#' inside a string literal starts nothing; quotes and escapes are read as closingParen
// reads them, so the joined call it builds has no comment left for closingParen to stop at.
func pythonCommentStart(line string) int {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '#':
			return i
		}
	}
	return len(line)
}
