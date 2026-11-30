package ownsbom

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMirrorOfMatches(t *testing.T) {
	central := MavenRepository{ID: "central", URL: "https://repo.maven.apache.org/maven2"}
	internal := MavenRepository{ID: "internal", URL: "https://nexus.example.com/repo"}
	local := MavenRepository{ID: "local", URL: "https://localhost:8081/repo"}
	plain := MavenRepository{ID: "legacy", URL: "http://legacy.example.com/repo"}
	file := MavenRepository{ID: "disk", URL: "file:///srv/repo"}
	cases := []struct {
		pattern string
		repo    MavenRepository
		want    bool
	}{
		{"*", central, true},
		{"*", local, true},
		{"central", central, true},
		{"central", internal, false},
		{"external:*", central, true},
		{"external:*", local, false}, // localhost is not external
		{"external:*", file, false},  // neither is a file: URL
		{"external:http:*", plain, true},
		{"external:http:*", central, false}, // https is not plain http
		{"*,!internal", internal, false},    // an exclusion wins over an earlier wildcard
		{"*,!internal", central, true},
		{"!internal,*", internal, false}, // and ends the evaluation wherever it appears
		{"internal,central", central, true},
		{"internal, central", central, true}, // tokens are trimmed
		{"other,another", central, false},
		{"external:*,!central", central, false},
		{"!", central, false}, // a bare "!" names nothing
	}
	for _, tc := range cases {
		if got := mirrorOfMatches(tc.pattern, tc.repo); got != tc.want {
			t.Errorf("mirrorOfMatches(%q, %s) = %v, want %v", tc.pattern, tc.repo.ID, got, tc.want)
		}
	}
}

// An exact <mirrorOf> id beats an earlier wildcard, as in Maven's DefaultMirrorSelector.
func TestSelectMavenMirrorPrefersExactID(t *testing.T) {
	mirrors := []mavenMirror{
		{ID: "all", URL: "https://proxy.example.com/all", MirrorOf: "*"},
		{ID: "only-central", URL: "https://proxy.example.com/central", MirrorOf: "central"},
	}
	m, ok := selectMavenMirror(mirrors, MavenRepository{ID: "central", URL: mavenCentralURL})
	if !ok || m.ID != "only-central" {
		t.Errorf("central must use the exact-id mirror, got %+v", m)
	}
	m, ok = selectMavenMirror(mirrors, MavenRepository{ID: "internal", URL: "https://nexus.example.com"})
	if !ok || m.ID != "all" {
		t.Errorf("another repository must use the wildcard mirror, got %+v", m)
	}
	if _, ok := selectMavenMirror(nil, MavenRepository{ID: "central"}); ok {
		t.Error("no mirrors selects nothing")
	}
}

func TestUsableMirrorsDropsIncompleteEntries(t *testing.T) {
	got := usableMirrors([]mavenMirror{
		{ID: "ok", URL: "https://proxy.example.com/maven/", MirrorOf: "*"},
		{ID: "", URL: "https://proxy.example.com", MirrorOf: "*"},
		{ID: "no-of", URL: "https://proxy.example.com"},
		{ID: "prop", URL: "https://${env.PROXY}/maven", MirrorOf: "*"},
	})
	if len(got) != 1 || got[0].URL != "https://proxy.example.com/maven" {
		t.Errorf("only the complete mirror survives, with its trailing slash trimmed, got %+v", got)
	}
}

// The operator's settings.xml is read for mirrors and active profiles; <servers> is never decoded, so no
// credential from it is held in memory.
func TestOperatorSettingsAreReadWithoutServers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.xml")
	body := `<settings>
  <localRepository>/srv/m2</localRepository>
  <servers><server><id>proxy</id><username>ci</username><password>s3cret-value</password></server></servers>
  <mirrors><mirror><id>proxy</id><mirrorOf>*</mirrorOf><url>https://proxy.example.com/maven</url></mirror></mirrors>
  <activeProfiles><activeProfile>corp</activeProfile></activeProfiles>
</settings>`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYNAPSE_MAVEN_SETTINGS", path)
	t.Setenv("SYNAPSE_MAVEN_PROFILES", "extra,!legacy")
	t.Setenv("SYNAPSE_MAVEN_PROPERTIES", "env=prod, flag")
	cfg, warning := MavenBuildConfigFromEnv()
	if warning != "" {
		t.Fatalf("unexpected warning %q", warning)
	}
	if strings.Join(cfg.Profiles, ",") != "corp,extra,!legacy" {
		t.Errorf("profiles = %v", cfg.Profiles)
	}
	if cfg.Properties["env"] != "prod" || cfg.Properties["flag"] != "true" {
		t.Errorf("properties = %v", cfg.Properties)
	}
	f := NewHTTPPOMFetcher("")
	if len(f.mirrors) != 1 || f.mirrors[0].ID != "proxy" {
		t.Errorf("mirrors = %+v", f.mirrors)
	}
	if strings.Contains(strings.Join(f.Warnings(), " "), "s3cret") {
		t.Error("a settings password must never reach a warning")
	}

	t.Setenv("SYNAPSE_MAVEN_SETTINGS", filepath.Join(t.TempDir(), "absent.xml"))
	if _, warning := MavenBuildConfigFromEnv(); !strings.Contains(warning, "SYNAPSE_MAVEN_SETTINGS") {
		t.Errorf("an explicit settings path that cannot be read must be stated, got %q", warning)
	}
}

// A mirrored repository is fetched from the mirror only. The original is never asked, which is what an egress
// policy that routes everything through an internal proxy relies on.
func TestFetcherRoutesThroughMirrorWithoutFallback(t *testing.T) {
	var originHits, mirrorHits int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&originHits, 1)
		_, _ = w.Write([]byte(`<project/>`))
	}))
	defer origin.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&mirrorHits, 1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mirror.Close()

	f := newTestFetcher(t, "")
	f.mirrors = []mavenMirror{{ID: "proxy", URL: mirror.URL, MirrorOf: "*"}}
	if _, ok := f.FetchPOM(context.Background(), "g", "a", "1.0", []MavenRepository{{ID: "internal", URL: origin.URL}}); ok {
		t.Fatal("the mirror answered 404; the fetch must fail rather than fall back to the original")
	}
	if atomic.LoadInt32(&originHits) != 0 {
		t.Errorf("a mirrored repository must not be contacted, got %d requests", originHits)
	}
	if atomic.LoadInt32(&mirrorHits) != 1 {
		t.Errorf("the mirror must be asked once, got %d", mirrorHits)
	}

	// "!internal" excludes the repository from the wildcard mirror, so the original is used.
	f = newTestFetcher(t, "")
	f.mirrors = []mavenMirror{{ID: "proxy", URL: mirror.URL, MirrorOf: "*,!internal"}}
	if _, ok := f.FetchPOM(context.Background(), "g", "a", "1.0", []MavenRepository{{ID: "internal", URL: origin.URL}}); !ok {
		t.Fatal("an excluded repository must be fetched from directly")
	}

	// A blocked mirror takes its repository out of the scan, with a warning.
	f = newTestFetcher(t, "")
	f.mirrors = []mavenMirror{{ID: "blocker", URL: mirror.URL, MirrorOf: "internal", Blocked: "true"}}
	before := atomic.LoadInt32(&mirrorHits)
	if _, ok := f.FetchPOM(context.Background(), "g", "b", "1.0", []MavenRepository{{ID: "internal", URL: origin.URL}}); ok {
		t.Fatal("a blocked repository must not be fetched from")
	}
	if atomic.LoadInt32(&mirrorHits) != before {
		t.Error("a blocked mirror must not be contacted")
	}
	if !strings.Contains(strings.Join(f.Warnings(), " "), "blocked mirror blocker") {
		t.Errorf("the blocked mirror must be stated, got %v", f.Warnings())
	}
}

// A repository that requires authentication is stated and then left alone; the request never carries a
// credential.
func TestFetcherSendsNoCredentialsAndStatesAuthRequired(t *testing.T) {
	var hits int32
	var sawAuth atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") != "" {
			sawAuth.Store(true)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	f := newTestFetcher(t, "")
	for _, a := range []string{"a", "b", "c"} {
		f.FetchPOM(context.Background(), "g", a, "1.0", []MavenRepository{{ID: "private", URL: srv.URL}})
	}
	if sawAuth.Load() {
		t.Error("the fetcher must never send credentials")
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Errorf("a host that requires authentication must be asked once, got %d", got)
	}
	if !strings.Contains(strings.Join(f.Warnings(), " "), "requires authentication") {
		t.Errorf("the authentication requirement must be stated, got %v", f.Warnings())
	}
}

// FetchVersions unions the metadata of every repository, caches it in memory, and reports no metadata when
// no repository has any.
func TestFetcherVersionsUnionAndCache(t *testing.T) {
	var hits int32
	serve := func(body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&hits, 1)
			if !strings.HasSuffix(r.URL.Path, "/org/example/lib/maven-metadata.xml") {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(body))
		}))
	}
	a := serve(`<metadata><versioning><versions><version>1.0</version><version>1.5</version></versions></versioning></metadata>`)
	defer a.Close()
	b := serve(`<metadata><versioning><versions><version>1.5</version><version>1.9</version></versions></versioning></metadata>`)
	defer b.Close()

	f := newTestFetcher(t, "")
	repos := []MavenRepository{{ID: "a", URL: a.URL}, {ID: "b", URL: b.URL}}
	versions, ok, complete := f.FetchVersions(context.Background(), "org.example", "lib", repos)
	if !ok || !complete || strings.Join(versions, ",") != "1.0,1.5,1.9" {
		t.Fatalf("versions = %v, %v", versions, ok)
	}
	before := atomic.LoadInt32(&hits)
	if _, ok, _ := f.FetchVersions(context.Background(), "org.example", "lib", repos); !ok {
		t.Fatal("cached metadata must still answer")
	}
	if atomic.LoadInt32(&hits) != before {
		t.Error("metadata must be served from memory within its TTL")
	}
	if _, ok, _ := f.FetchVersions(context.Background(), "org.example", "absent", repos); ok {
		t.Error("no repository with metadata must report none")
	}
}
