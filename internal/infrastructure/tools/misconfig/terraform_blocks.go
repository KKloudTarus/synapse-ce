package misconfig

import (
	"regexp"
	"strings"
)

// Structural helpers for the block rules. A block rule receives the normalized body of one resource, one
// source line per body line starting at the resource's own line, so an offset into the body is an offset
// from the resource's line. These helpers read only the body's direct attributes and direct sub-blocks:
// a key inside a for_each map or a nested object never counts as the resource's own setting.

var (
	tfSubBlockHead = regexp.MustCompile(`^(?:dynamic\s+"([A-Za-z0-9_]+)"|([A-Za-z0-9_]+))\s*\{`)
)

// tfAttr is one direct attribute of a block body.
type tfAttr struct {
	value  string // the right-hand side, continuation lines joined with a space
	offset int    // the attribute's line, relative to the body's first line
}

// tfBodyAttr returns the direct attribute name of body (depth 1), joining continuation lines while a
// bracket, brace or parenthesis the value opened is still open, so a list written over several lines is
// read whole.
func tfBodyAttr(body, name string) (tfAttr, bool) {
	lines := strings.Split(stripHCLBlockComments(body), "\n")
	depth := 0
	for i, raw := range lines {
		line := strings.TrimSpace(stripHCLComment(raw))
		if depth == 0 && i == 0 {
			// A block written on one line, `vpc_config { endpoint_public_access = true }`, holds at most
			// one attribute, between its header and its closing brace.
			if loc := tfOneLineBlockHead.FindStringIndex(line); loc != nil && strings.HasSuffix(line, "}") && tfOpenBrackets(line) == 0 {
				inner := strings.TrimSpace(strings.TrimSuffix(line[loc[1]:], "}"))
				if key, value, ok := strings.Cut(inner, "="); ok && strings.TrimSpace(key) == name && !strings.HasPrefix(value, "=") {
					return tfAttr{value: strings.TrimSpace(value), offset: 0}, true
				}
				continue
			}
		}
		if depth == 1 {
			if key, value, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) == name && !strings.HasPrefix(value, "=") {
				value = strings.TrimSpace(value)
				open := tfOpenBrackets(value)
				for j := i + 1; open > 0 && j < len(lines); j++ {
					next := strings.TrimSpace(stripHCLComment(lines[j]))
					value += " " + next
					open += tfOpenBrackets(next)
				}
				return tfAttr{value: value, offset: i}, true
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth < 0 {
			depth = 0
		}
	}
	return tfAttr{}, false
}

// tfOpenBrackets is the net count of brackets, braces and parentheses s opens outside quoted strings.
func tfOpenBrackets(s string) int {
	n, inQ := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inQ = !inQ
			continue
		}
		if inQ {
			continue
		}
		switch c {
		case '[', '{', '(':
			n++
		case ']', '}', ')':
			n--
		}
	}
	return n
}

// tfSubBlock is one direct sub-block of a block body.
type tfSubBlock struct {
	text    string // the sub-block's lines, including its header and closing brace
	offset  int    // the header's line, relative to the body's first line
	dynamic bool   // written as dynamic "name" { ... }
}

// tfBodySubBlocks returns the direct sub-blocks of body named name, in either the literal form
// (name { ... }) or the dynamic form (dynamic "name" { ... }).
func tfBodySubBlocks(body, name string) []tfSubBlock {
	lines := strings.Split(stripHCLBlockComments(body), "\n")
	var out []tfSubBlock
	depth := 0
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(stripHCLComment(lines[i]))
		if depth == 1 {
			if m := tfSubBlockHead.FindStringSubmatch(line); m != nil && (m[1] == name || m[2] == name) {
				var b strings.Builder
				inner := 0
				j := i
				for ; j < len(lines); j++ {
					l := strings.TrimSpace(stripHCLComment(lines[j]))
					b.WriteString(l)
					b.WriteByte('\n')
					inner += strings.Count(l, "{") - strings.Count(l, "}")
					if inner <= 0 {
						break
					}
				}
				sb := tfSubBlock{text: b.String(), offset: i, dynamic: m[1] != ""}
				i = j
				if sb.dynamic && tfDynamicCreatesNothing(sb.text) {
					continue // a dynamic block over a known empty collection generates no block
				}
				out = append(out, sb)
				continue
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth < 0 {
			depth = 0
		}
	}
	return out
}

// tfDynamicCreatesNothing reports whether a dynamic block's for_each resolved to an empty literal
// collection. An unresolved for_each generates an unknown number of blocks and is kept.
func tfDynamicCreatesNothing(text string) bool {
	a, ok := tfBodyAttr(text, "for_each")
	if !ok {
		return false
	}
	switch strings.ReplaceAll(a.value, " ", "") {
	case "[]", "{}", "toset([])":
		return true
	}
	return false
}

// tfOneLineBlockHead is the header of a block written on one line, such as
// `metadata_options { http_tokens = "required" }` or `content {`.
var tfOneLineBlockHead = regexp.MustCompile(`^(?:dynamic\s+"[A-Za-z0-9_]+"|[A-Za-z0-9_]+)\s*\{\s*`)

// tfBlockLines returns a sub-block's lines with any block header and closing braces removed, so an
// attribute written on the same line as its block's opening brace reads like any other line.
func tfBlockLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		for {
			loc := tfOneLineBlockHead.FindStringIndex(l)
			if loc == nil {
				break
			}
			l = l[loc[1]:]
		}
		l = strings.TrimSpace(strings.TrimRight(l, "} "))
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}
