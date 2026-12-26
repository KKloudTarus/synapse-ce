package pkgmentions

import (
	"bufio"
	"bytes"
	"errors"
	"html"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Document URLs, script literals and CSS can spell a package name with escapes.
var documentEscape = regexp.MustCompile(`%[[:xdigit:]]{2}|\\(?:x[[:xdigit:]]{2}|u[[:xdigit:]]{4}|u\{[[:xdigit:]]{1,6}\}|[[:xdigit:]]{1,6}[ \t]?)`)

func decodeEscape(s string) string {
	hex := strings.TrimSpace(s[1:])
	switch hex[0] {
	case 'x', 'u':
		hex = strings.Trim(hex[1:], "{}")
	}
	code, err := strconv.ParseUint(hex, 16, 32)
	if err != nil || code > 127 {
		return s
	}
	return string(rune(code))
}

var moduleCall = regexp.MustCompile(`\b(?:import|require)\b[\s\p{Zs}\x{feff}]*(?:\(|/[/\*]|$)`)

// A computed specifier can load a package without spelling its name.
func computedModule(line []byte) bool {
	for {
		match := moduleCall.FindIndex(line)
		if match == nil {
			return false
		}
		// A newline or comment can separate the keyword from the opening parenthesis.
		if line[match[1]-1] != '(' {
			return true
		}
		line = bytes.TrimSpace(line[match[1]:])
		if len(line) == 0 || line[0] != '"' && line[0] != '\'' {
			return true
		}
		end := bytes.IndexByte(line[1:], line[0])
		if end < 0 {
			return true
		}
		line = bytes.TrimSpace(line[end+2:])
		if len(line) == 0 || line[0] != ')' {
			return true
		}
	}
}

// readDocument bounds the memory for decoding one line. An unreadable line prevents a negative verdict.
func (s *search) readDocument(r io.Reader, kind kind) error {
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, maxSpecialBytes)
	s.endRun()
	s.last, s.ticks, s.words = [2]byte{}, 0, 0
	s.counts = kind == config
	text := sourceText{all: s.counts, style: kind == style}
	var continued []byte
	for lines.Scan() {
		line := lines.Bytes()
		if len(line)+len(continued) > maxSpecialBytes {
			return errors.New("continued line is too long")
		}
		if len(line) > 0 && line[len(line)-1] == '\\' {
			continued = append(continued, line[:len(line)-1]...)
			continue
		}
		if len(continued) > 0 {
			line = append(continued, line...)
			continued = nil
		}
		if kind == config && computedModule(line) {
			return errors.New("computed module name in document")
		}
		if bytes.IndexByte(line, 0) >= 0 || !utf8.Valid(line) {
			return errors.New("the document is not readable text")
		}
		for _, c := range line {
			s.next(c, &text)
		}
		s.next('\n', &text)
		if bytes.ContainsAny(line, "&%\\") {
			decoded := documentEscape.ReplaceAllStringFunc(html.UnescapeString(string(line)), decodeEscape)
			if decoded != string(line) {
				// Keep the raw spelling too, since an escape depends on the surrounding syntax.
				extra := sourceText{all: true}
				counts := s.counts
				s.counts = true
				for i := range len(decoded) {
					s.next(decoded[i], &extra)
				}
				s.next('\n', &extra)
				s.counts = counts
			}
		}
	}
	if len(continued) > 0 {
		return errors.New("unfinished continuation")
	}
	return lines.Err()
}
