package dastengine

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// After a successful login, only a response that refuses the session may read as a lost session.
func TestSessionCheckFailureKeepsItsCause(t *testing.T) {
	const refused, denied = -1, -2 // no response; the parent refused the request
	for _, tc := range []struct {
		name          string
		login, checks []int // status per call; the last entry repeats
		want          string
	}{
		{"target answers 401", []int{200}, []int{401}, reasonSessionLost},
		{"401 and login then refused by the network", []int{200, refused}, []int{401}, reasonSessionLost},
		{"401 and login then not authorized", []int{200, denied}, []int{401}, reasonSessionLost},
		{"401 after an unreachable check", []int{200}, []int{refused, 401}, reasonSessionLost},
		{"login rejected after an unreachable check", []int{200, 401}, []int{refused}, reasonSessionLost},
		{"check never reaches the target", []int{200}, []int{refused}, reasonRequestFailed},
		{"check is not authorized", []int{200}, []int{denied}, reasonRequestNotAuthorized},
		{"check recovers", []int{200}, []int{refused, 200}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.NotFoundHandler())
			defer server.Close()
			calls := map[string]int{}
			outcome := func(path string) int {
				script := map[string][]int{"/login": tc.login, "/me": tc.checks}[path]
				if script == nil {
					return 200
				}
				return script[min(calls[path], len(script)-1)]
			}
			runner := tlsLoginRunner(t, server.URL, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				status := outcome(r.URL.Path)
				calls[r.URL.Path]++
				if status == refused {
					return nil, errors.New("connection refused")
				}
				return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
			})})
			runner.authorize = func(_ context.Context, request ports.DASTRequest) error {
				path := strings.TrimPrefix(request.URL, server.URL)
				if outcome(path) == denied {
					calls[path]++
					return errAuthorizationDenied
				}
				return nil
			}
			if err := runner.authenticate(context.Background()); err != nil {
				t.Fatalf("login failed: %v", err)
			}
			_, incomplete, reason := runner.runCandidate(context.Background(), dastsurface.Request{Method: http.MethodGet, URL: server.URL + "/page"})
			if incomplete != (tc.want != "") || reason != tc.want {
				t.Fatalf("incomplete=%v reason=%q, want %q", incomplete, reason, tc.want)
			}
		})
	}
}

// A certificate is rejected before any answer arrives, so it is the cause unless the target already refused.
func TestSessionFailureKeepsARejectedCertificate(t *testing.T) {
	unanswered, rejected := errors.New("connection refused"), x509.UnknownAuthorityError{}
	for _, tc := range []struct {
		name          string
		check, reauth error
		want          string
	}{
		{"in the check", rejected, errSessionSignal, reasonCertificateUntrusted},
		{"in the login after an unanswered check", unanswered, rejected, reasonCertificateUntrusted},
		{"in the login after a refused session", errSessionSignal, rejected, reasonSessionLost},
	} {
		if got := sessionFailureReason(tc.check, tc.reauth); got != tc.want {
			t.Errorf("%s: reason=%q, want %q", tc.name, got, tc.want)
		}
	}
}

// A target that ends a session by redirecting to an identity provider outside the scope answered the
// check, so the session is lost even though the parent refuses the redirect target.
func TestSessionCheckRedirectedOutOfScopeIsALostSession(t *testing.T) {
	for name, reloginStatus := range map[string]int{"login still answers": http.StatusOK, "login redirects too": http.StatusFound} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/login" && reloginStatus == http.StatusOK {
					return
				}
				w.Header().Set("Location", "https://sso.other.test/login")
				w.WriteHeader(http.StatusFound)
			}))
			defer server.Close()
			runner := tlsLoginRunner(t, server.URL, &http.Client{})
			runner.authorize = func(_ context.Context, request ports.DASTRequest) error {
				if !strings.HasPrefix(request.URL, server.URL) {
					return errAuthorizationDenied
				}
				return nil
			}
			_, incomplete, reason := runner.runCandidate(context.Background(), dastsurface.Request{Method: http.MethodGet, URL: server.URL + "/page"})
			if !incomplete || reason != reasonSessionLost {
				t.Fatalf("incomplete=%v reason=%q, want %q", incomplete, reason, reasonSessionLost)
			}
		})
	}
}
