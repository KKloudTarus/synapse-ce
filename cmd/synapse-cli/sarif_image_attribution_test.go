package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// cliSARIFImageResult is an image scan result whose SARIF must name the scanned platform.
func cliSARIFImageResult() *scauc.ScanResult {
	img := &sbom.ImageInfo{
		Reference:    "registry.example/app:1",
		OS:           "linux",
		Architecture: "arm64",
		Variant:      "v8",
		Digest:       "sha256:" + "b",
		IndexDigest:  "sha256:" + "9",
	}
	return &scauc.ScanResult{
		Target: img.Reference,
		Findings: []finding.Finding{
			{ID: "v1", Title: "CVE-2026-0001 in openssl@3.0.1", Severity: shared.SeverityHigh, Status: finding.StatusOpen, DedupKey: "vuln:CVE-2026-0001:openssl:3.0.1"},
		},
		Image: img,
	}
}

// TestScanSARIFOptionsCarryImage checks the shared option builder both CLI SARIF call sites use:
// the image rides on the options so --sarif/--sarif-out and the engagement push attribute alike.
func TestScanSARIFOptionsCarryImage(t *testing.T) {
	t.Parallel()
	res := cliSARIFImageResult()
	opts := scanSARIFOptions(res, exportuc.SARIFOptions{})
	if opts.Image != res.Image {
		t.Fatalf("scanSARIFOptions Image = %v, want the scan's image", opts.Image)
	}
	res.Image = nil
	if opts := scanSARIFOptions(res, exportuc.SARIFOptions{}); opts.Image != nil {
		t.Fatalf("non-image scan carries an image: %v", opts.Image)
	}
}

// TestCLISARIFCallSitesPassImage pins the wiring at both call sites: buildSARIF (--sarif /
// --sarif-out) and the engagement SARIF push must each build their options through
// scanSARIFOptions, which carries the image. A call site that goes back to a bare SARIFOptions
// literal loses the platform attribution and fails here. Both call sites live in run(), which
// runScan dispatches to after argument parsing.
func TestCLISARIFCallSitesPassImage(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, function := range []string{"run"} {
		var target *ast.FuncDecl
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == function {
				target = fn
				break
			}
		}
		if target == nil {
			t.Fatalf("%s not found", function)
		}
		callSites, literalSites := 0, 0
		ast.Inspect(target.Body, func(node ast.Node) bool {
			// Do not descend into the option-builder helper itself; the two SARIF call sites are
			// what this test pins.
			if fn, ok := node.(*ast.FuncLit); ok {
				// buildSARIF is a func literal assigned inside run; inspect it, but skip any
				// nested MarshalSARIF calls reached through scanSARIFOptions (there are none).
				_ = fn
				return true
			}
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "MarshalSARIF" {
				return true
			}
			callSites++
			if len(call.Args) < 3 {
				literalSites++
				return true
			}
			composite, ok := call.Args[2].(*ast.CompositeLit)
			if !ok {
				// Options built by a helper call (scanSARIFOptions) — the wired shape.
				return true
			}
			// A composite literal at the call site must at least set the Image field.
			wired := false
			for _, elt := range composite.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if ident, ok := kv.Key.(*ast.Ident); ok && ident.Name == "Image" {
						wired = true
					}
				}
			}
			if !wired {
				literalSites++
			}
			return true
		})
		if callSites != 2 {
			t.Fatalf("run holds %d MarshalSARIF call sites, want 2 (buildSARIF + engagement push)", callSites)
		}
		if literalSites != 0 {
			t.Fatalf("%d of %d MarshalSARIF call sites do not pass Image through scanSARIFOptions", literalSites, callSites)
		}
	}
}
