package ownadvisory

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

// csafIdentityText distinguishes malformed bytes in an identifier from a
// literal replacement character. encoding/json normally maps both to U+FFFD.
// Mark bad bytes with the NUL that record validation already rejects, so
// valid siblings and descriptive strings can still be read.
type csafIdentityText string

func (s *csafIdentityText) UnmarshalJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		raw = bytes.ToValidUTF8(raw, []byte(`\u0000`))
	}
	return json.Unmarshal(raw, (*string)(s))
}
