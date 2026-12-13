package ownsbom

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

const swiftV2Fixture = `{
  "pins": [
    {"identity": "alamofire", "kind": "remoteSourceControl", "location": "https://github.com/Alamofire/Alamofire", "state": {"version": "5.6.4"}},
    {"identity": "swift-log", "state": {"version": "1.5.2"}},
    {"identity": "local-branch", "state": {"branch": "main", "revision": "abc123"}}
  ],
  "version": 2
}`

const swiftV1Fixture = `{
  "object": {
    "pins": [
      {"package": "Alamofire", "state": {"version": "5.6.4"}}
    ]
  },
  "version": 1
}`

func TestSwiftParseV2(t *testing.T) {
	comps, deps, err := Swift{}.Parse(context.Background(), ParseInput{Path: "Package.resolved", Content: []byte(swiftV2Fixture)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if deps != nil {
		t.Errorf("edges not emitted; want nil deps, got %v", deps)
	}
	byName := map[string]sbom.Component{}
	for _, c := range comps {
		byName[c.Name] = c
	}
	if len(comps) != 3 {
		t.Fatalf("want 2 releases and one revision pin, got %+v", comps)
	}
	if c := byName["alamofire"]; !strings.HasPrefix(c.PURL, "pkg:swift/github.com/alamofire/alamofire@5.6.4?") {
		t.Errorf("repository namespace missing: %+v", c)
	}
	if c := byName["swift-log"]; c.PURL != "pkg:swift/swift-log@1.5.2" {
		t.Errorf("a missing origin must stay unknown: %+v", c)
	}
	if c := byName["local-branch"]; c.Version != "abc123" || c.PURL != "pkg:swift/local-branch@abc123?branch=main&revision=abc123" {
		t.Errorf("want the exact revision without a guessed origin or release: %+v", c)
	}
}

func TestSwiftRepositoryAndRevisionIdentifyPins(t *testing.T) {
	const lock = `{"version":3,"pins":[
		{"identity":"kit","location":"https://reader:discard@Git.Example/Team/Fork/Kit.git?unused=discard#ignore","state":{"version":"1.0.0","revision":"abcdef1"}},
		{"identity":"kit","location":"https://git.example/Team/Fork/Kit.git","state":{"version":"1.0.0","revision":"abcdef2"}},
		{"identity":"kit","location":"git@git.example:Other/Kit.git","state":{"version":"1.0.0","revision":"abcdef1"}},
		{"identity":"kit","location":"git@git.example:Other/Kit.git","state":{"version":"1.0.0","revision":"abcdef1"}},
		{"identity":"kit","location":"https://git.example/Team/Fork/Kit.git","state":{"revision":"abcdef3"}},
		{"identity":"floating","state":{"branch":"main"}}
	]}`
	comps, _, err := Swift{}.Parse(context.Background(), ParseInput{Path: "Package.resolved", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"git.example/team/fork/kit@1.0.0?revision=abcdef1":   "git+https://git.example/Team/Fork/Kit.git",
		"git.example/team/fork/kit@1.0.0?revision=abcdef2":   "git+https://git.example/Team/Fork/Kit.git",
		"git.example/other/kit@1.0.0?revision=abcdef1":       "git+ssh://git.example/Other/Kit.git",
		"git.example/team/fork/kit@abcdef3?revision=abcdef3": "git+https://git.example/Team/Fork/Kit.git",
	}
	if len(comps) != len(want) {
		t.Fatalf("want four distinct pins, got %+v", comps)
	}
	for _, c := range comps {
		prefix, raw, ok := strings.Cut(c.PURL, "&vcs_url=")
		origin, err := url.QueryUnescape(raw)
		key := strings.TrimPrefix(prefix, "pkg:swift/")
		if !ok || err != nil || origin != want[key] || c.Name != "kit" {
			t.Errorf("unexpected Swift identity: %+v", c)
		}
		delete(want, key)
	}
}

func TestSwiftLegacyAndLocalOrigins(t *testing.T) {
	const lock = `{"object":{"pins":[
		{"package":"Library","repositoryURL":"https://git.example/Team/Lib.git","state":{"version":"1.0.0"}},
		{"package":"Local","repositoryURL":"file:///home/checkouts/Local.git","state":{"version":"1.0.0"}}
	]}}`
	comps, _, err := Swift{}.Parse(context.Background(), ParseInput{Path: "Package.resolved", Content: []byte(lock)})
	if err != nil || len(comps) != 2 || comps[0].PURL != "pkg:swift/Local@1.0.0" ||
		comps[1].Name != "Library" || !strings.HasPrefix(comps[1].PURL, "pkg:swift/git.example/team/lib@1.0.0?") {
		t.Fatalf("v1 identity or origin mismatch: %+v, %v", comps, err)
	}
}

func TestSwiftParseV1(t *testing.T) {
	comps, _, err := Swift{}.Parse(context.Background(), ParseInput{Path: "Package.resolved", Content: []byte(swiftV1Fixture)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(comps) != 1 || comps[0].PURL != "pkg:swift/Alamofire@5.6.4" {
		t.Fatalf("v1 object.pins layout: want 1 component pkg:swift/Alamofire@5.6.4, got %+v", comps)
	}
}

func TestSwiftParseMalformed(t *testing.T) {
	if _, _, err := (Swift{}).Parse(context.Background(), ParseInput{Path: "Package.resolved", Content: []byte("{bad")}); err == nil {
		t.Error("malformed Package.resolved must fail loud")
	}
}
