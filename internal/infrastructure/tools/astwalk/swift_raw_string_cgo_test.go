//go:build cgo

package astwalk

import (
	"bytes"
	"context"
	"testing"
	"unsafe"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/swift"
)

func TestSwiftRawStringRepeatedParsing(t *testing.T) {
	samples := []struct {
		name    string
		src     string
		wantRaw string
	}{
		{"standalone", `#"^[A-Z]+$"#`, `#"^[A-Z]+$"#`},
		{"parenthesized", `let a = (#"x"#)`, `#"x"#`},
	}
	sp := specs["Swift"]

	// Parsers stay open so that every parse gets its scanner state from a different part of the heap.
	var parsers []*sitter.Parser
	defer func() {
		for _, p := range parsers {
			p.Close()
		}
	}()
	parse := func(src, wantRaw string) (shape string, rawOK, ok bool) {
		p := sitter.NewParser()
		parsers = append(parsers, p)
		p.SetLanguage(sp.lang)
		tree, err := p.ParseCtx(context.Background(), nil, []byte(src))
		if tree != nil {
			defer tree.Close()
		}
		if err != nil || tree == nil {
			return "", false, false
		}
		root := tree.RootNode()
		if root == nil || root.HasError() {
			return "", false, false
		}
		srcBytes := []byte(src)
		stack := []*sitter.Node{root}
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if n.Type() == "raw_string_literal" && n.Content(srcBytes) == wantRaw {
				rawOK = true
			}
			for i := 0; i < int(n.ChildCount()); i++ {
				stack = append(stack, n.Child(i))
			}
		}
		return root.String(), rawOK, true
	}

	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			var wantShape string
			for i := 0; i < 2000; i++ {
				shape, rawOK, ok := parse(tc.src, tc.wantRaw)
				if !ok {
					t.Fatalf("parse %d failed for %q", i, tc.src)
				}
				if !rawOK {
					t.Fatalf("parse %d did not recognize raw string %q in %q: %s", i, tc.wantRaw, tc.src, shape)
				}
				if i == 0 {
					wantShape = shape
				} else if shape != wantShape {
					t.Fatalf("parse %d changed tree structure: got %s, want %s", i, shape, wantShape)
				}
			}
		})
	}
}

// The bundled scanner only misbehaves with some allocators. This check works with all of them: the grammar in
// use must differ from the bundled one in the scanner's create function and nowhere else.
func TestSwiftLanguageReplacesOnlyBundledScannerCreate(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("offsets below are for 64-bit platforms")
	}
	const create, destroy, size = 184, 192, 232 // offsets in TSLanguage, swift/parser.h
	bundled := unsafe.Slice((*byte)(languagePointer(swift.GetLanguage())), size)
	used := unsafe.Slice((*byte)(languagePointer(specs["Swift"].lang)), size)
	if bytes.Equal(used[create:destroy], bundled[create:destroy]) {
		t.Error("the bundled scanner create function is still in use")
	}
	if !bytes.Equal(used[:create], bundled[:create]) || !bytes.Equal(used[destroy:], bundled[destroy:]) {
		t.Error("the Swift grammar differs from the bundled one outside the scanner create function")
	}
}
