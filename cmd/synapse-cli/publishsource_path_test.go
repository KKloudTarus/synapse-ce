package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// A project key or analysis id is a single path segment of the publish and readback URLs. A "/",
// "..", "?" or "%" in either one must not add, remove or reinterpret segments of the request path.
func TestSourcePublishURLKeepsIdentifiersInOneSegment(t *testing.T) {
	cases := []struct {
		project, analysis string
		wantPath          string
		server            string
	}{
		{"project", "analysis", "/prefix/api/v1/projects/project/analyses/analysis", ""},
		{"team/app", "a1", "/prefix/api/v1/projects/team%2Fapp/analyses/a1", ""},
		{"../../admin", "a1", "/prefix/api/v1/projects/..%2F..%2Fadmin/analyses/a1", ""},
		{"p", "../../projects/other/analyses/x", "/prefix/api/v1/projects/p/analyses/..%2F..%2Fprojects%2Fother%2Fanalyses%2Fx", ""},
		{"..", "a1", "/prefix/api/v1/projects/%2E%2E/analyses/a1", ""},
		{"p", ".", "/prefix/api/v1/projects/p/analyses/%2E", ""},
		{"a?b#c", "a1", "/prefix/api/v1/projects/a%3Fb%23c/analyses/a1", ""},
		{"a%2Fb", "a1", "/prefix/api/v1/projects/a%252Fb/analyses/a1", ""},
		// An escaped slash ending the base path belongs to its last segment; it is not a separator to trim.
		{"team/app", "a1", "/prefix%2F/api/v1/projects/team%2Fapp/analyses/a1", "https://synapse.example/prefix%2F"},
	}
	for _, tc := range cases {
		t.Run(tc.project+"|"+tc.analysis+"|"+tc.server, func(t *testing.T) {
			server := tc.server
			if server == "" {
				server = "https://synapse.example/prefix/"
			}
			base, err := sourcePublishBaseURL(server)
			if err != nil {
				t.Fatal(err)
			}
			check := func(raw, suffix string) {
				t.Helper()
				u, err := url.Parse(raw)
				if err != nil {
					t.Fatalf("parse %q: %v", raw, err)
				}
				if got := u.EscapedPath(); got != tc.wantPath+suffix {
					t.Fatalf("path = %q, want %q", got, tc.wantPath+suffix)
				}
				if u.RawQuery != "" || u.Fragment != "" {
					t.Fatalf("url %q gained a query or fragment", raw)
				}
				segments := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
				if segments[4] != pathSegment(tc.project) || segments[6] != pathSegment(tc.analysis) {
					t.Fatalf("segments = %q, want the identifiers at positions 4 and 6", segments)
				}
			}
			check(sourcePublishURL(base, tc.project, tc.analysis, false), "")
			check(sourcePublishURL(base, tc.project, tc.analysis, true), "/source")
			check(analysisFilesURL(base, tc.project, tc.analysis), "/code/files")
		})
	}
}

// The escaped identifier is what reaches the server: a traversal attempt in the project key arrives as
// one encoded segment under /projects/, never as a request for another route.
func TestPublishSourceSendsEscapedIdentifiers(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.EscapedPath())
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer server.Close()

	_, err := publishSourceFromAnalysis(context.Background(), server.Client(), server.URL, "token", "team/../../admin", "a/../b", t.TempDir(), "test")
	if err == nil {
		t.Fatal("publish against a 404 server succeeded")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) == 0 {
		t.Fatal("no request reached the server")
	}
	want := "/api/v1/projects/team%2F..%2F..%2Fadmin/analyses/a%2F..%2Fb"
	if paths[0] != want {
		t.Fatalf("first request path = %q, want %q", paths[0], want)
	}
}

func TestPublishSourceRejectsDotSegmentIdentifiersBeforeNetwork(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.NotFound(w, r)
	}))
	defer server.Close()
	for _, ids := range [][2]string{{"..", "a1"}, {".", "a1"}, {"project", ".."}, {"project", "."}} {
		_, err := publishSourceFromAnalysis(context.Background(), server.Client(), server.URL, "token", ids[0], ids[1], t.TempDir(), "test")
		if err == nil || !strings.Contains(err.Error(), "cannot be") {
			t.Fatalf("ids %q: error = %v, want a dot-segment refusal", ids, err)
		}
	}
	if calls != 0 {
		t.Fatalf("network calls = %d, want 0", calls)
	}
}

func TestSourceWriterErrorReportsOnlyAnIndependentFailure(t *testing.T) {
	cause := errors.New("dial tcp: connection refused")
	disk := errors.New("read src/main.go: input/output error")
	cases := []struct {
		name   string
		writer error
		cause  error
		want   error
	}{
		{name: "writer finished", writer: nil},
		{name: "writer stopped on the cause", writer: cause},
		{name: "writer wrapped the cause", writer: fmt.Errorf("write tar: %w", cause)},
		{name: "writer saw the closed pipe", writer: io.ErrClosedPipe},
		{name: "request failed reading the writer error", writer: disk, cause: fmt.Errorf("Post %q: %w", "https://synapse.example", disk)},
		{name: "writer failed on its own", writer: disk, want: disk},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch := make(chan error, 1)
			ch <- tc.writer
			requestErr := cause
			if tc.cause != nil {
				requestErr = tc.cause
			}
			got := sourceWriterError(ch, requestErr)
			if tc.want == nil {
				if got != nil {
					t.Fatalf("sourceWriterError = %v, want nil", got)
				}
				return
			}
			if !errors.Is(got, tc.want) {
				t.Fatalf("sourceWriterError = %v, want it to wrap %v", got, tc.want)
			}
		})
	}
}
