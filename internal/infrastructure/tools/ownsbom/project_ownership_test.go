package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestNPMNestedLockKeepsWorkspaceOwner(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "packages", "client")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "package-lock.json"), `{"lockfileVersion":3,"packages":{
		"":{"name":"app","version":"1","dependencies":{"client":"*"}},
		"packages/client":{"name":"client","version":"1"},
		"node_modules/client":{"link":true,"resolved":"packages/client"}
	}}`)
	mustWrite(t, filepath.Join(dir, "package-lock.json"), `{"lockfileVersion":3,"packages":{
		"":{"name":"client","version":"1","dependencies":{"leaf":"*"}},
		"node_modules/leaf":{"version":"2"}
	}}`)
	reg, err := New(NPM{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), root)
	if err != nil || len(doc.Dependencies) != 2 {
		t.Fatalf("graph %+v %v", doc, err)
	}
	for _, row := range doc.Dependencies {
		switch row.Ref {
		case "pkg:npm/app@1":
			if !row.ProjectRoot || !slices.Equal(row.DependsOn, []string{"pkg:npm/client@1"}) {
				t.Fatal(row)
			}
		case "pkg:npm/client@1":
			if row.ProjectRoot || !slices.Equal(row.DependsOn, []string{"pkg:npm/leaf@2"}) {
				t.Fatal(row)
			}
		default:
			t.Fatal(row)
		}
	}
}

func TestNPMUnrelatedInstallIsNotAWorkspace(t *testing.T) {
	for _, installed := range []string{
		`"node_modules/client":{"version":"1"}`,
		`"node_modules/client":{"link":true,"resolved":"other"},"other":{"name":"client","version":"1"}`,
		`"node_modules/client":{"link":true,"resolved":"frontend"},"frontend":{"name":"client","version":"2"}`,
	} {
		root := t.TempDir()
		dir := filepath.Join(root, "frontend")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(root, "package-lock.json"), `{"packages":{`+installed+`}}`)
		mustWrite(t, filepath.Join(dir, "package-lock.json"), `{"packages":{
			"":{"name":"client","version":"1","dependencies":{"leaf":"*"}},
			"node_modules/leaf":{"version":"2"}
		}}`)
		reg, err := New(NPM{})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := reg.Generate(context.Background(), root)
		if err != nil || len(doc.Dependencies) != 1 || !doc.Dependencies[0].ProjectRoot {
			t.Errorf("unrelated installation %s changed project ownership %+v %v", installed, doc, err)
		}
	}
}

func TestNPMProjectBelowInventoryRoot(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "frontend")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "package-lock.json"), `{"lockfileVersion":3,"packages":{
		"":{"name":"client","version":"1","dependencies":{"leaf":"*"}},
		"node_modules/leaf":{"version":"2"}
	}}`)
	reg, err := New(NPM{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), root)
	if err != nil || len(doc.Dependencies) != 1 || !doc.Dependencies[0].ProjectRoot {
		t.Fatalf("lost nested project %+v %v", doc, err)
	}
}
