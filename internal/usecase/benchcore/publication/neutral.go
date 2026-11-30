package publication

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
)

// Names maps each enrolled engine to a neutral label for generated prose. Engines stay identified by
// their enrollment in the JSON documents, which are digest-bound data; Markdown in a bundle names them
// only by label. It replaces enrolled identities (engine, adapter and scored component ids); a product
// name that appears in free text under no enrolled identity is not recognized.
type Names struct {
	labels map[string]string // engine id -> label
	tokens []nameToken       // lower-cased identities, longest first
}

type nameToken struct {
	token string
	label string
}

// IdentityNames substitutes nothing. The CLI's own Markdown output uses it, so the scorecard and compare
// commands print engine ids as before.
func IdentityNames() Names { return Names{} }

// NeutralNames labels every engine enrolled anywhere in the manifest engine-1, engine-2, ... in engine id
// order, and maps the engine id, adapter id and scored component id of each enrollment to its label.
func NeutralNames(m benchcore.ClosureManifest) Names {
	ids := map[string]bool{}
	for _, p := range m.Profiles {
		for _, e := range p.RequiredEnrollment {
			ids[e.EngineID] = true
		}
	}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)
	n := Names{labels: map[string]string{}}
	for i, id := range sorted {
		n.labels[id] = "engine-" + strconv.Itoa(i+1)
	}
	seen := map[string]bool{}
	add := func(token, label string) {
		token = asciiLower(strings.TrimSpace(token))
		if token == "" || seen[token] {
			return
		}
		seen[token] = true
		n.tokens = append(n.tokens, nameToken{token: token, label: label})
	}
	for _, id := range sorted {
		add(id, n.labels[id])
	}
	for _, p := range m.Profiles {
		for _, e := range p.RequiredEnrollment {
			add(e.AdapterID, n.labels[e.EngineID])
			add(e.ScoredComponent.ID, n.labels[e.EngineID])
		}
	}
	sort.Slice(n.tokens, func(i, j int) bool {
		if len(n.tokens[i].token) != len(n.tokens[j].token) {
			return len(n.tokens[i].token) > len(n.tokens[j].token)
		}
		return n.tokens[i].token < n.tokens[j].token
	})
	return n
}

// minimumIdentityLength is the shortest enrolled identity the names accept. A shorter one ("a", "go")
// is an ordinary word, and replacing it would rewrite generated sentences.
const minimumIdentityLength = 3

// validate refuses names that cannot neutralize safely: an enrolled identity shorter than
// minimumIdentityLength, or one that the labels themselves would contain.
func (n Names) validate() error {
	var labels []string
	for _, l := range n.labels {
		labels = append(labels, l)
	}
	for _, t := range n.tokens {
		if len(t.token) < minimumIdentityLength {
			return fmt.Errorf("enrolled identity %q is shorter than %d characters and cannot be told apart from prose", t.token, minimumIdentityLength)
		}
	}
	if err := n.Check(strings.Join(labels, " ")); err != nil {
		return fmt.Errorf("an enrolled identity collides with the neutral labels: %v", err)
	}
	return nil
}

// Neutral reports whether the names substitute anything.
func (n Names) Neutral() bool { return n.labels != nil }

// Label returns the engine's label, or the engine id when the names are the identity.
func (n Names) Label(engineID string) string {
	if !n.Neutral() {
		return engineID
	}
	if label, ok := n.labels[engineID]; ok {
		return label
	}
	return "unenrolled-engine"
}

// Neutralize replaces every enrolled identity in s, ignoring ASCII case, at identifier boundaries. It makes one
// left-to-right pass and tries the longest identity first, so an adapter id is replaced whole before the
// engine id inside it, and an inserted label is never rescanned.
func (n Names) Neutralize(s string) string {
	if len(n.tokens) == 0 {
		return s
	}
	lower := asciiLower(s) // folds ASCII only, so every byte offset lines up with s
	var b strings.Builder
	for i := 0; i < len(s); {
		if match := n.matchAt(lower, i); match != nil {
			b.WriteString(match.label)
			i += len(match.token)
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// Check returns an error naming the first enrolled identity that s still contains at an identifier
// boundary. A bundle refuses Markdown that fails it.
func (n Names) Check(s string) error {
	lower := asciiLower(s)
	for i := 0; i < len(lower); i++ {
		if match := n.matchAt(lower, i); match != nil {
			return fmt.Errorf("generated prose names enrolled identity %q at byte %d", match.token, i)
		}
	}
	return nil
}

func (n Names) matchAt(lower string, i int) *nameToken {
	if i > 0 && identifierByte(lower[i-1]) {
		return nil
	}
	for k := range n.tokens {
		t := &n.tokens[k]
		end := i + len(t.token)
		if strings.HasPrefix(lower[i:], t.token) && (end == len(lower) || !identifierByte(lower[end])) {
			return t
		}
	}
	return nil
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// identifierByte is a byte that continues an identifier: a letter, a digit, an underscore or part of a
// multi-byte character. A hyphen, a dot, a slash and a backtick separate, so "adapter-x" and "x/y" are
// boundaries for x.
func identifierByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c >= 0x80
}
