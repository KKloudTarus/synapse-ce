package jsimports

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/modulegraph"
)

// drain reads src to its end and returns the lexer. It fails when the end does not come.
func drain(t *testing.T, src string, jsxAware bool) *lexer {
	t.Helper()
	done := make(chan *lexer, 1)
	go func() {
		l := newLexer([]byte(src), jsxAware)
		for l.next().kind != tokenEOF {
		}
		done <- l
	}()
	select {
	case l := <-done:
		return l
	case <-time.After(20 * time.Second):
		t.Fatalf("the lexer does not reach the end of %.200q", src)
		return nil
	}
}

// A comparison can look like the start of an element. What follows is then read as element text, where a '<' that
// opens no tag is an error. The lexer has to pass it and say that it is not sure of the file.
func TestLexerPassesAComparisonInElementText(t *testing.T) {
	for _, src := range []string{
		"x = <a>b < 3\n",
		"const a = <b>1 <= 2</b>;\n",
		"x = <a><\n",
		"x = <a>b <2",
		"x = <a><<b>c</b></a>\n",
		"x = <a><!DOCTYPE></a>\n",
	} {
		if l := drain(t, src, true); len(l.hazards) == 0 {
			t.Errorf("%q: got no hazard", src)
		}
	}
	for _, src := range []string{"x = <a>b</a>\n", "x = <a><b/>c {d < 3} e</a>\n", "x = a < 3 && b <= 4\n"} {
		if l := drain(t, src, true); len(l.hazards) != 0 {
			t.Errorf("%q: got %+v, want no hazard", src, l.hazards)
		}
	}
}

// An import after such a comparison is not seen, so the scan must not call the graph complete.
func TestAComparisonInElementTextMakesTheScanPartial(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.js"), []byte("x = <a>b < 3;\nrequire('left-pad');\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if g := scan(t, root); len(g.Coverage) == 0 {
		t.Fatal("got complete coverage")
	}
}

// A shift without blanks is no element, and a loader in the text of a tag is not passed over in silence.
func TestAShiftHidesNoImport(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		partial bool
	}{
		"shift":            {"function f(e, s) {\n  var b = 1<<e;\n  var p = require('left-pad');\n  return p(s.replace(/>/g, '&gt;'), b);\n}\n", false},
		"shift and assign": {"b <<=e;\nvar p = require('left-pad');\nx = /\\/>/;\n", false},
		"tag":              {"x = <a <b require('left-pad') > />\n", true},
	} {
		for _, file := range []string{"a.js", "a.tsx", "a.ts"} {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, file), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			graph := scan(t, root)
			found := slices.ContainsFunc(graph.Edges, func(e modulegraph.Edge) bool { return strings.Contains(fmt.Sprint(e), "left-pad") })
			if !found && len(graph.Coverage) == 0 || !tc.partial && (!found || len(graph.Coverage) > 0) {
				t.Errorf("%s in %s: found = %t, coverage %+v", name, file, found, graph.Coverage)
			}
		}
	}
}

func TestJSXTagSkipsQuotedAttributesWithoutHidingLoaders(t *testing.T) {
	for _, tc := range []struct {
		src     string
		partial bool
	}{
		{`const x = <div title="require(x)" data-example='import("pkg")' />`, false},
		{`const x = <div title="example" other="require(x)" />`, false},
		{"const x = <div title=\"first\nrequire(x)\nlast\" />", false},
		{`const x = <div title="backslash\" require('left-pad') >`, true},
		{`const x = <div title="backslash\" />`, false},
		{`const x = <div title="unterminated`, true},
		{`const x = <a <b require('left-pad') > />`, true},
		{`const x = <a title="safe" require('left-pad') >`, true},
	} {
		l := drain(t, tc.src, true)
		if got := len(l.hazards) != 0; got != tc.partial {
			t.Errorf("%q: partial=%t, hazards=%+v", tc.src, got, l.hazards)
		}
	}
}

// The lexer reaches the end of any text.
func TestLexerAlwaysAdvances(t *testing.T) {
	parts := []string{"<", ">", "/", "a", "{", "}", "(", ")", "[", "]", "<<", "=", "`", "$", "${", "\\", "'", "\"", "\n", " ", "!", "--", "<!--", "-->", "/*", "*/", "//", "</", "/>", "<a>", "</a>", "1", "=>", ",", "\u2028", "\x80", "#", "@", "import", "return "}
	random := rand.New(rand.NewPCG(1, 2))
	for range 60_000 {
		var src strings.Builder
		for range 1 + random.IntN(14) {
			src.WriteString(parts[random.IntN(len(parts))])
		}
		drain(t, src.String(), true)
		drain(t, src.String(), false)
	}
}

// A long line of divisions and stray quotes is ordinary in a minified file.
func TestLexerReadsAnOrdinaryLongLine(t *testing.T) {
	src := strings.Repeat(`a=b/c;d=(e)/f;g=/[/]x'/.test("it's");h=i['j']/2;`, 20_000) + "require('left-pad')"
	if l := drain(t, src, true); len(l.hazards) != 0 {
		t.Fatalf("got %+v, want no hazard", l.hazards[:1])
	}
}

// One stray character in a long file must not fill the memory with reports.
func TestLexerKeepsABoundedNumberOfHazards(t *testing.T) {
	if l := drain(t, "x=<a>"+strings.Repeat("<", 1<<20), true); len(l.hazards) > maxHazards+1 {
		t.Fatalf("kept %d hazards", len(l.hazards))
	}
}

// The time grows with the size of the file, also when each '<' could start a generic function, or when text is read
// ahead in vain at every position.
func TestLexerReadsManyAnglesInLinearTime(t *testing.T) {
	start := time.Now()
	drain(t, strings.Repeat("(<a extends b", 160_000), true)
	drain(t, strings.Repeat("(<a>(", 160_000), true)
	for _, src := range []string{
		strings.Repeat("/[", 500_000), strings.Repeat("a,/[", 250_000), strings.Repeat(`/\`, 500_000),
		"'" + strings.Repeat(`\'`, 500_000) + "\n", "x=<a " + strings.Repeat(`\'`, 500_000),
	} {
		if l := drain(t, src, true); !l.malformed {
			t.Errorf("%.20q: read twice without a limit", src)
		}
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("took %v", took)
	}
}
