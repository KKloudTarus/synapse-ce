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

// TestCLISARIFCallSitesPassImage pins that --sarif, --sarif-out and the engagement push build their options
// from the scan result itself: every MarshalSARIF call in run must pass scanSARIFOptions(res, ...).
func TestCLISARIFCallSitesPassImage(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	called := func(call *ast.CallExpr) string {
		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			return fn.Sel.Name
		case *ast.Ident:
			return fn.Name
		}
		return ""
	}
	sites := 0
	run, ok := file.Scope.Lookup("run").Decl.(*ast.FuncDecl) // quality also writes SARIF, but never scans an image
	if !ok {
		t.Fatal("run is not a function")
	}
	ast.Inspect(run, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || called(call) != "MarshalSARIF" {
			return true
		}
		sites++
		options, ok := call.Args[2].(*ast.CallExpr)
		if !ok || called(options) != "scanSARIFOptions" {
			t.Errorf("MarshalSARIF call %d does not build its options with scanSARIFOptions", sites)
			return true
		}
		if result, ok := options.Args[0].(*ast.Ident); !ok || result.Name != "res" {
			t.Errorf("MarshalSARIF call %d does not pass the scan result", sites)
		}
		return true
	})
	if sites != 2 {
		t.Fatalf("found %d MarshalSARIF calls, want 2 (SARIF output and engagement push)", sites)
	}
}
