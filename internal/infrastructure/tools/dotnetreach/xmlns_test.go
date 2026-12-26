package dotnetreach

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestAddXMLNamespaces(t *testing.T) {
	long := "http://" + strings.Repeat("a", 193) // 200 characters
	large := "urn:" + strings.Repeat("a", 16384-4)
	for name, tc := range map[string]struct {
		body string
		want []string
	}{
		"definitions":         {"XmlnsDefinitionAttribute\x00\x01\x00\x03a:/\x01b\x00\x00\x01\x00\x03c:d\x01e\x01\x00", []string{"a:", "c:d"}},
		"long URL":            {"XmlnsDefinition\x01\x00\x80\xc8" + long + "\x01b", []string{long}},
		"no attribute":        {"\x01\x00\x03a:b\x01b", nil},
		"one string":          {"XmlnsDefinition\x01\x00\x03a:b\x00\x00", nil},
		"not text":            {"XmlnsDefinition\x01\x00\x03a\x05b\x01b", nil},
		"past the end":        {"XmlnsDefinition\x01\x00\x09a:b", nil},
		"nothing follows":     {"XmlnsDefinition\x01\x00", nil},
		"large URI":           {"XmlnsDefinition\x01\x00\xc0\x00\x40\x00" + large + "\x01b", []string{large}},
		"truncated length":    {"XmlnsDefinition\x01\x00\xc0\x00", nil},
		"noncanonical length": {"XmlnsDefinition\x01\x00\xc0\x00\x00\x01a\x01b", nil},
	} {
		urls := map[string]bool{}
		addXMLNamespaces(urls, []byte(tc.body))
		if got := slices.Sorted(maps.Keys(urls)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
