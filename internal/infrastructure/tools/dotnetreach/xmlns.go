package dotnetreach

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// addXMLNamespaces adds the XML namespaces that the assembly defines for XAML to urls, without a slash at the end. A
// library does that with [assembly: XmlnsDefinition(url, clrNamespace)], which is stored as 01 00 and both strings, each
// with its length in front. Other attributes with two strings match too, and that only withholds a verdict.
func addXMLNamespaces(urls map[string]bool, assembly []byte) {
	if !bytes.Contains(assembly, []byte("XmlnsDefinition")) {
		return
	}
	for rest := assembly; ; {
		start := bytes.Index(rest, []byte{1, 0})
		if start < 0 {
			return
		}
		rest = rest[start+2:]
		url, after, ok := serializedString(rest)
		if !ok {
			continue
		}
		if _, _, ok = serializedString(after); ok {
			urls[strings.TrimSuffix(url, "/")] = true
		}
	}
}

// serializedString reads a non-empty string of printable characters with its compressed length (ECMA-335 II.23.2) in front.
func serializedString(b []byte) (value string, rest []byte, ok bool) {
	if len(b) < 2 {
		return "", nil, false
	}
	n := int(b[0])
	b = b[1:]
	if n >= 0xc0 {
		if n >= 0xe0 || len(b) < 3 {
			return "", nil, false
		}
		n = (n&0x1f)<<24 | int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		b = b[3:]
		if n < 1<<14 {
			return "", nil, false
		}
	} else if n >= 0x80 {
		n = (n&0x3f)<<8 | int(b[0])
		b = b[1:]
	}
	if n == 0 || n > len(b) || bytes.IndexFunc(b[:n], func(r rune) bool { return r < ' ' || r == utf8.RuneError }) >= 0 {
		return "", nil, false
	}
	return string(b[:n]), b[n:], true
}
