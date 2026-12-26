package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestQueryPURLSendsTheGemReleaseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:gem/nokogiri@1.16.5-x86_64-linux":      "pkg:gem/nokogiri@1.16.5",
		"pkg:gem/nokogiri@1.16.5-java":              "pkg:gem/nokogiri@1.16.5",
		"pkg:gem/nokogiri@1.16.5-arm64-darwin":      "pkg:gem/nokogiri@1.16.5",
		"pkg:gem/nokogiri@1.16.5-x64-mingw-ucrt":    "pkg:gem/nokogiri@1.16.5",
		"pkg:gem/nokogiri@1.16.5-x86_64-linux-musl": "pkg:gem/nokogiri@1.16.5",
		"pkg:gem/nokogiri@1.16.5-java?repository=x": "pkg:gem/nokogiri@1.16.5?repository=x",
		"pkg:gem/nokogiri@1.16.5":                   "pkg:gem/nokogiri@1.16.5",
		"pkg:gem/rails@7.1.0-rc1":                   "pkg:gem/rails@7.1.0-rc1", // a pre-release, not a platform
		"pkg:npm/foo@1.0.0-x86_64-linux":            "pkg:npm/foo@1.0.0-x86_64-linux",
		"pkg:gem/nokogiri":                          "pkg:gem/nokogiri",
	} {
		if got := queryPURL(in); got != want {
			t.Errorf("queryPURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestGemPlatformBuildsQueryTheirReleaseVersion pins the request OSV receives: every platform build of
// nokogiri 1.16.5 is looked up as pkg:gem/nokogiri@1.16.5, so OSV places it with the release instead of
// treating the platform as a pre-release below it. The findings keep each build's own version.
func TestGemPlatformBuildsQueryTheirReleaseVersion(t *testing.T) {
	var mu sync.Mutex
	var queried []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req batchReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]batchResult, len(req.Queries))
		mu.Lock()
		for i, q := range req.Queries {
			queried = append(queried, q.Package.PURL)
			if q.Package.PURL == "pkg:gem/nokogiri@1.16.5" {
				results[i] = batchResult{Vulns: []batchVuln{{ID: "GHSA-intro"}}}
			}
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(batchResp{Results: results})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(osvVuln{
			ID: r.PathValue("id"),
			Affected: []osvAffected{{
				Package: osvPackage{Ecosystem: "RubyGems", Name: "nokogiri"},
				Ranges:  []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "1.16.5"}}}},
			}},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	builds := []string{"1.16.5", "1.16.5-x86_64-linux", "1.16.5-java", "1.16.5-arm64-darwin", "1.16.5-x64-mingw-ucrt"}
	doc := &sbom.SBOM{}
	for _, v := range builds {
		doc.Components = append(doc.Components, sbom.Component{Name: "nokogiri", Version: v, PURL: "pkg:gem/nokogiri@" + v})
	}
	vulns, err := New(srv.URL, srv.Client()).Scan(context.Background(), doc)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, p := range queried {
		if p != "pkg:gem/nokogiri@1.16.5" {
			t.Errorf("OSV was queried with %q, want the release version pkg:gem/nokogiri@1.16.5", p)
		}
	}
	var got []string
	for _, v := range vulns {
		got = append(got, v.Version)
	}
	sort.Strings(got)
	want := append([]string(nil), builds...)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("finding versions = %v, want one per build %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("finding versions = %v, want one per build %v", got, want)
		}
	}
}
