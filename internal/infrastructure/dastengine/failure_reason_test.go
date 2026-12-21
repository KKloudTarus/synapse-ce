package dastengine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestCertificateFailureReason(t *testing.T) {
	expired := x509.CertificateInvalidError{Reason: x509.Expired}
	pastDates := x509.CertificateInvalidError{Reason: x509.Expired, Cert: &x509.Certificate{
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}}
	notYetValid := x509.CertificateInvalidError{Reason: x509.Expired, Cert: &x509.Certificate{
		NotBefore: time.Now().Add(24 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}}
	notAuthorized := x509.CertificateInvalidError{Reason: x509.NotAuthorizedToSign}
	hostname := x509.HostnameError{Host: "app.example.test"}
	unknown := x509.UnknownAuthorityError{}
	wrap := func(err error) error {
		// The http client returns the verifier's error inside a tls and a url error.
		return &url.Error{Op: "Get", URL: "https://app.example.test/login", Err: &tls.CertificateVerificationError{Err: err}}
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"expired", expired, reasonCertificateExpired},
		{"expired via the http client", wrap(expired), reasonCertificateExpired},
		{"validity period ended", wrap(pastDates), reasonCertificateExpired},
		{"validity period not started", wrap(notYetValid), reasonCertificateNotYetValid},
		{"hostname mismatch", wrap(hostname), reasonCertificateMismatched},
		{"unknown issuer", wrap(unknown), reasonCertificateUntrusted},
		{"other invalid certificate", wrap(notAuthorized), reasonCertificateUntrusted},
		{"other verifier failure", wrap(x509.UnhandledCriticalExtension{}), reasonCertificateUntrusted},
		{"missing system roots", wrap(x509.SystemRootsError{}), reasonCertificateUntrusted},
		{"protocol version refused", &url.Error{Op: "Get", URL: "https://app.example.test", Err: tls.AlertError(70)}, ""},
		{"client certificate required", &url.Error{Op: "Get", URL: "https://app.example.test", Err: tls.AlertError(116)}, ""},
		{"plain http behind https", &url.Error{Op: "Get", URL: "https://app.example.test", Err: tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}}, ""},
		{"connection refused", &url.Error{Op: "Get", URL: "https://app.example.test", Err: errors.New("dial tcp: connection refused")}, ""},
		{"session signal", errSessionSignal, ""},
		{"sanitized rejection from send", certificateRejection{reason: reasonCertificateMismatched}, reasonCertificateMismatched},
		{"nil", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := certificateFailureReason(tc.err); got != tc.want {
				t.Fatalf("certificateFailureReason = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoginAndRequestFailureReasons(t *testing.T) {
	cert := &url.Error{Op: "Post", URL: "https://app.example.test/login", Err: &tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Reason: x509.Expired}}}
	transport := &url.Error{Op: "Post", URL: "https://app.example.test/login", Err: errors.New("dial tcp: i/o timeout")}
	for _, tc := range []struct {
		name           string
		err            error
		login, request string
	}{
		{"response missed the success signal", errSessionSignal, reasonAuthenticationFailed, reasonRequestFailed},
		{"rejected certificate", cert, reasonCertificateExpired, reasonCertificateExpired},
		{"transport failure without a cause", transport, reasonLoginRequestFailed, reasonRequestFailed},
		{"plain http behind https", &url.Error{Op: "Post", URL: "https://app.example.test/login", Err: tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}}, reasonLoginRequestFailed, reasonRequestFailed},
		{"authorization denied", errAuthorizationDenied, reasonRequestNotAuthorized, reasonRequestNotAuthorized},
		{"unreadable session body", fmt.Errorf("read session response: %w", errors.New("unexpected EOF")), reasonLoginRequestFailed, reasonRequestFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := loginFailureReason(tc.err); got != tc.login {
				t.Errorf("loginFailureReason = %q, want %q", got, tc.login)
			}
			if got := requestFailureReason(tc.err); got != tc.request {
				t.Errorf("requestFailureReason = %q, want %q", got, tc.request)
			}
		})
	}
}

// tlsLoginRunner logs in against a TLS test server with the given client, so the real verifier
// decides and the helper only labels its rejection.
func tlsLoginRunner(t *testing.T, target string, client *http.Client) *helperRunner {
	t.Helper()
	base, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &helperRunner{
		base:   base,
		client: client,
		session: dastsession.Config{
			Scheme:       dastsession.SchemeBearer,
			LoginRequest: dastsession.Request{Method: http.MethodGet, Path: "/login"},
			CheckRequest: dastsession.Request{Method: http.MethodGet, Path: "/me"},
			Success:      dastsession.SuccessSignal{StatusCode: http.StatusOK},
		},
		authorize: func(context.Context, ports.DASTRequest) error { return nil },
	}
}

func TestLoginOverRejectedCertificateKeepsItsCategory(t *testing.T) {
	served := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served++
		if r.URL.Path == "/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	// A client without the test CA rejects the issuer.
	untrusted := tlsLoginRunner(t, server.URL, &http.Client{})
	if got := loginFailureReason(untrusted.authenticate(context.Background())); got != reasonCertificateUntrusted {
		t.Fatalf("unknown issuer: reason=%q, want %q", got, reasonCertificateUntrusted)
	}
	// The test certificate names 127.0.0.1 and example.com, not localhost.
	mismatched := tlsLoginRunner(t, strings.Replace(server.URL, "127.0.0.1", "localhost", 1), server.Client())
	if got := loginFailureReason(mismatched.authenticate(context.Background())); got != reasonCertificateMismatched {
		t.Fatalf("hostname mismatch: reason=%q, want %q", got, reasonCertificateMismatched)
	}
	// The stored error holds the fixed code only, never the host or the verifier's text.
	if err := mismatched.authenticate(context.Background()); err == nil || strings.Contains(err.Error(), "localhost") || strings.Contains(err.Error(), "x509") {
		t.Fatalf("login error leaks connection detail: %v", err)
	}
	if served != 0 {
		t.Fatalf("a rejected certificate reached the handler %d times", served)
	}
	// Control: a trusted connection whose login answers 401 is the only credential verdict.
	trusted := tlsLoginRunner(t, server.URL, server.Client())
	if got := loginFailureReason(trusted.authenticate(context.Background())); got != reasonAuthenticationFailed {
		t.Fatalf("rejected login: reason=%q, want %q", got, reasonAuthenticationFailed)
	}
	// Successful control: a trusted login that meets its success signal records no stop reason.
	trusted.session.LoginRequest.Path = "/me"
	if err := trusted.authenticate(context.Background()); err != nil {
		t.Fatalf("trusted login that met its signal failed: %v", err)
	}
}

// A session check whose certificate the client rejects after a trusted login keeps the certificate
// category instead of reading as a lost session.
func TestSessionCheckOverRejectedCertificateKeepsItsCategory(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	runner := tlsLoginRunner(t, server.URL, server.Client())
	if err := runner.authenticate(context.Background()); err != nil {
		t.Fatalf("trusted login failed: %v", err)
	}
	// From here on the client no longer trusts the test CA, so the next handshake is rejected.
	runner.client.Transport = &http.Transport{}
	_, incomplete, reason := runner.runCandidate(context.Background(), dastsurface.Request{Method: http.MethodGet, URL: server.URL + "/page"})
	if !incomplete || reason != reasonCertificateUntrusted {
		t.Fatalf("session check over a rejected certificate: incomplete=%v reason=%q, want %q", incomplete, reason, reasonCertificateUntrusted)
	}
}
