package ownsbom

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// producerNotes collects what one Generate call could not resolve or could only resolve conditionally. It is
// created per Generate and travels to the parsers in the context, so one scan's notes never reach another
// scan's report: the registry outlives a scan in a long-running server.
type producerNotes struct {
	mu       sync.Mutex
	seen     map[string]struct{}
	list     []string
	dropped  int
	bunPeers sbom.BunPeerCoverage
}

// maxProducerNotes bounds the notes of one scan. A pathological tree must not turn the report into a list.
const maxProducerNotes = 200

type producerNotesKey struct{}

func withProducerNotes(ctx context.Context, n *producerNotes) context.Context {
	return context.WithValue(ctx, producerNotesKey{}, n)
}

func producerNotesFrom(ctx context.Context) *producerNotes {
	if ctx == nil {
		return nil
	}
	n, _ := ctx.Value(producerNotesKey{}).(*producerNotes)
	return n
}

// add records a deduplicated note. A nil collector discards it, which is what a direct parser call in a test
// or a caller outside Generate gets.
func (n *producerNotes) add(texts ...string) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]struct{}{}
	}
	for _, text := range texts {
		text = clipNote(text)
		if _, dup := n.seen[text]; dup {
			continue
		}
		if len(n.list) >= maxProducerNotes {
			n.dropped++ // the seen set stops growing at the bound too
			continue
		}
		n.seen[text] = struct{}{}
		n.list = append(n.list, text)
	}
}

// maxNoteBytes bounds one note. A note quotes coordinates and profile ids from an untrusted POM.
const maxNoteBytes = 512

// clipNote removes control characters, so untrusted POM text cannot start a new line in a CI log or carry a
// terminal escape, and bounds the note's length on a rune boundary.
func clipNote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
	if len(s) <= maxNoteBytes {
		return s
	}
	cut := maxNoteBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// lines returns the notes, with a final count of any that exceeded the bound.
func (n *producerNotes) lines() []string {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	out := append([]string(nil), n.list...)
	if n.dropped > 0 {
		out = append(out, fmt.Sprintf("%d further inventory notes were not listed", n.dropped))
	}
	return out
}

type scanPOMFetcherKey struct{}

// withScanPOMFetcher carries the fetcher of one generation to the Maven parser.
func withScanPOMFetcher(ctx context.Context, f POMFetcher) context.Context {
	return context.WithValue(ctx, scanPOMFetcherKey{}, f)
}

// fetcherFor returns the generation's fetcher when Generate set one, else the parser's own.
func fetcherFor(ctx context.Context, own POMFetcher) POMFetcher {
	if ctx != nil {
		if f, ok := ctx.Value(scanPOMFetcherKey{}).(POMFetcher); ok && f != nil {
			return f
		}
	}
	return own
}

// generationWarnings joins the notes of one generation with what its scan-scoped fetcher could not do.
func generationWarnings(notes *producerNotes, scanFetcher, shared POMFetcher) []string {
	out := notes.lines()
	if scanFetcher == nil {
		return out
	}
	if _, scoped := shared.(scanScopedFetcher); !scoped {
		return out // an unscoped fetcher reports through SBOMWarnings
	}
	return append(out, scanFetcher.Warnings()...)
}
