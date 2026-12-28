package ownadvisory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// unmarshalCSAF decodes a document. encoding/json replaces invalid UTF-8 and
// half surrogate pairs with U+FFFD, so a damaged identifier would look like a
// valid one. Here they become the NUL that record validation rejects, except
// in titles, which only describe. damaged reports whether anything else that
// the parser reads has a NUL. A document is refused if the damage is in the
// name of a field, or in what orders and tells apart its revisions.
func unmarshalCSAF(data []byte, doc *csafDoc) (damaged bool, err error) {
	marked, invalid := markInvalidText(data)
	if err := json.Unmarshal(marked, doc); err != nil {
		return false, err
	}
	if !invalid && !bytes.Contains(data, []byte(escapedNUL)) {
		return false, nil
	}
	if key, _ := damagedStrings(marked); key {
		return true, fmt.Errorf("%w: a field name has a NUL character or invalid UTF-8", shared.ErrValidation)
	}
	if strings.ContainsRune(doc.Document.Publisher.Namespace+doc.Document.Tracking.ID+doc.Document.Tracking.CurrentReleaseDate, 0) {
		return true, fmt.Errorf("%w: the publisher namespace, tracking id or release date has a NUL character or invalid UTF-8", shared.ErrValidation)
	}
	var titles struct {
		Document        struct{ Title string }
		Vulnerabilities []struct{ Title string }
	}
	if err := json.Unmarshal(data, &titles); err != nil {
		return true, err
	}
	doc.Document.Title = ""
	for i := range doc.Vulnerabilities {
		doc.Vulnerabilities[i].Title = ""
	}
	read, err := json.Marshal(doc)
	if err != nil {
		return true, err
	}
	_, damaged = damagedStrings(read)
	doc.Document.Title = titles.Document.Title
	for i := range min(len(titles.Vulnerabilities), len(doc.Vulnerabilities)) {
		doc.Vulnerabilities[i].Title = titles.Vulnerabilities[i].Title
	}
	return damaged, nil
}

// damagedStrings reports whether a field name or a value of a valid JSON
// document has an escaped NUL. The parser would not find such a field.
func damagedStrings(document []byte) (key, value bool) {
	for i := 0; i < len(document); i++ {
		if document[i] != '"' {
			continue
		}
		damaged := false
		for i++; document[i] != '"'; i++ {
			if document[i] == '\\' {
				damaged = damaged || bytes.HasPrefix(document[i:], []byte(escapedNUL))
				i++
			}
		}
		if damaged && bytes.HasPrefix(bytes.TrimLeft(document[i+1:], " \t\r\n"), []byte(":")) {
			key = true
		} else if damaged {
			value = true
		}
	}
	return key, value
}

// maxCSAFTitle bounds a title, which each entry without its own one repeats.
const maxCSAFTitle = 4096

// boundedTitle shortens a long title. It keeps a NUL, which record validation rejects.
func boundedTitle(title string) string {
	if len(title) <= maxCSAFTitle {
		return title
	}
	short := strings.ToValidUTF8(title[:maxCSAFTitle], "")
	if strings.ContainsRune(title, 0) {
		short += "\x00"
	}
	return short
}

// maxCSAFProductText bounds the id, the CPE and the package URL of a product, and the name of a platform.
const maxCSAFProductText = 16 << 10

// damagedAffected stands for the packages of an entry that names a damaged
// product. Record validation rejects it, so the entry is skipped and counted
// and retracts nothing.
func damagedAffected() []advisory.AffectedPackage {
	return []advisory.AffectedPackage{{Ecosystem: "\x00", Package: "\x00", Versions: []string{"\x00"}}} // without a version it would be inert
}

// isDamaged reports whether a listed product, or the package or platform of a
// composite one, has a NUL or invalid UTF-8 in its identity. Reading such a
// product could drop it or give another package, version or epoch. A text that
// is far longer than a real one counts too, because each entry would read it
// again.
func (p *csafProducts) isDamaged(id string) bool {
	damaged, known := p.damaged[id]
	if !known {
		// The CPE lookup precedes RPM resolution and a language PURL can
		// follow it, even when this id is also a composite product.
		damaged = p.hasDamagedIdentity(id)
		if rel, ok := p.rels[id]; ok && !damaged {
			damaged = p.hasDamagedIdentity(rel.pkgRef) || p.hasDamagedIdentity(rel.platformRef)
		}
		p.damaged[id] = damaged
	}
	return damaged
}

// hasDamagedID reports whether a product is defined under an id with a NUL.
func hasDamagedID[T any](products map[string]T) bool {
	for id := range products {
		if strings.ContainsRune(id, 0) {
			return true
		}
	}
	return false
}

func (p *csafProducts) hasDamagedIdentity(id string) bool {
	if len(id) > maxCSAFProductText {
		return true
	}
	if damaged, ok := p.damagedIdentity[id]; ok {
		return damaged
	}
	damaged := p.checkProductText(id)
	p.damagedIdentity[id] = damaged
	return damaged
}

func (p *csafProducts) checkProductText(id string) bool {
	cpe, purl, name := p.cpes[id], p.purls[id], ""
	if max(len(cpe), len(purl)) > maxCSAFProductText {
		return true
	}
	if strings.Contains(strings.ToLower(cpe), "redhat") {
		name = p.names[id] // it can name the release
	}
	purl = percentDecoded(purl)
	return len(name) > maxCSAFProductText || strings.ContainsRune(id, 0) || strings.ContainsRune(cpe, 0) ||
		strings.ContainsRune(name, 0) || strings.ContainsRune(purl, 0) || !utf8.ValidString(purl)
}

// percentDecoded decodes what it can. url.PathUnescape decodes nothing if one
// escape of the URL is malformed.
func percentDecoded(text string) string {
	if !strings.Contains(text, "%") {
		return text
	}
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		if text[i] == '%' && i+2 < len(text) {
			if b, err := strconv.ParseUint(text[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(b))
				i += 2
				continue
			}
		}
		out = append(out, text[i])
	}
	return string(out)
}

const escapedNUL = `\u0000`

// markInvalidText replaces each invalid byte and each half surrogate pair of
// JSON text with an escaped NUL. It returns raw itself if it has neither.
func markInvalidText(raw []byte) (marked []byte, damaged bool) {
	if utf8.Valid(raw) && !bytes.Contains(raw, []byte(`\ud`)) && !bytes.Contains(raw, []byte(`\uD`)) {
		return raw, false
	}
	out := make([]byte, 0, len(raw)+len(escapedNUL))
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		invalid := r == utf8.RuneError && size == 1
		if r == '\\' && len(raw) > 1 {
			size = 2 // an escaped backslash can stand before the letters of an escape
			if first, ok := surrogateEscape(raw); ok {
				size = len(escapedNUL)
				second, _ := surrogateEscape(raw[size:])
				if invalid = utf16.DecodeRune(first, second) == unicode.ReplacementChar; !invalid {
					size *= 2
				}
			}
		}
		if invalid {
			out, damaged = append(out, escapedNUL...), true
		} else {
			out = append(out, raw[:size]...)
		}
		raw = raw[size:]
	}
	return out, damaged
}

// surrogateEscape reads an escape like \ud83d at the start of raw.
func surrogateEscape(raw []byte) (rune, bool) {
	if len(raw) < len(escapedNUL) || raw[0] != '\\' || raw[1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseUint(string(raw[2:len(escapedNUL)]), 16, 16)
	return rune(unit), err == nil && utf16.IsSurrogate(rune(unit))
}
