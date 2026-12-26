package dastengine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func testTLSCertificate(t *testing.T, notBefore, notAfter time.Time, names ...string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dast-certificate-test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert
}

func certificateTestClient(certs ...*x509.Certificate) *http.Client {
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func startCertificateServer(t *testing.T, cert tls.Certificate, served *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func certificateRunner(t *testing.T, target string, client *http.Client) *helperRunner {
	t.Helper()
	base, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return &helperRunner{
		base:    base,
		client:  client,
		session: dastsession.Config{Scheme: dastsession.SchemeBearer},
		authorize: func(context.Context, ports.DASTRequest) error {
			return nil
		},
	}
}

func certificateCrawl(target string) dastcrawl.Result {
	endpoint := target + "/search?q=hello"
	return dastcrawl.Result{Surface: dastsurface.Surface{Requests: []dastsurface.Request{
		{Method: "GET", URL: endpoint, ExecutionURL: endpoint},
	}}}
}

// Replay each rejected certificate category through runActive and the real activeSender against a
// loopback TLS server. A rejected handshake never reaches the handler, the outcome keeps the
// closed certificate code, and the trusted control completes with no reason.
func TestRunActiveKeepsCertificateRejectionCategory(t *testing.T) {
	now := time.Now()
	plan := ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}, MaxRequests: 20, MaxRequestsPerParameter: 4}

	for _, tc := range []struct {
		name      string
		cert      func(*testing.T) (tls.Certificate, *x509.Certificate)
		host      string
		trustCert bool
		want      string
	}{
		{
			name: "expired certificate",
			cert: func(t *testing.T) (tls.Certificate, *x509.Certificate) {
				return testTLSCertificate(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour), "127.0.0.1")
			},
			trustCert: true,
			want:      reasonCertificateExpired,
		},
		{
			name: "certificate not valid yet",
			cert: func(t *testing.T) (tls.Certificate, *x509.Certificate) {
				return testTLSCertificate(t, now.Add(24*time.Hour), now.Add(48*time.Hour), "127.0.0.1")
			},
			trustCert: true,
			want:      reasonCertificateNotYetValid,
		},
		{
			name: "certificate for another host",
			cert: func(t *testing.T) (tls.Certificate, *x509.Certificate) {
				return testTLSCertificate(t, now.Add(-time.Hour), now.Add(time.Hour), "127.0.0.1")
			},
			host:      "localhost",
			trustCert: true,
			want:      reasonCertificateMismatched,
		},
		{
			name: "unknown issuer",
			cert: func(t *testing.T) (tls.Certificate, *x509.Certificate) {
				return testTLSCertificate(t, now.Add(-time.Hour), now.Add(time.Hour), "127.0.0.1")
			},
			want: reasonCertificateUntrusted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, parsed := tc.cert(t)
			var served atomic.Int32
			server := startCertificateServer(t, cert, &served)
			target := server.URL
			if tc.host != "" {
				target = strings.Replace(target, "127.0.0.1", tc.host, 1)
			}
			var client *http.Client
			if tc.trustCert {
				client = certificateTestClient(parsed)
			} else {
				client = certificateTestClient()
			}
			runner := certificateRunner(t, target, client)
			outcome, err := runActive(context.Background(), runner, plan, certificateCrawl(target))
			if err != nil {
				t.Fatal(err)
			}
			if !outcome.Incomplete || outcome.Reason != tc.want {
				t.Fatalf("outcome incomplete=%v reason=%q, want incomplete/%q", outcome.Incomplete, outcome.Reason, tc.want)
			}
			if served.Load() != 0 {
				t.Fatalf("a rejected connection reached the handler %d times", served.Load())
			}
			for _, leak := range []string{"x509", tc.host, "127.0.0.1", "dast-certificate-test"} {
				if leak != "" && strings.Contains(outcome.Reason, leak) {
					t.Fatalf("outcome reason %q leaked %q", outcome.Reason, leak)
				}
			}
		})
	}

	t.Run("trusted server control", func(t *testing.T) {
		cert, parsed := testTLSCertificate(t, now.Add(-time.Hour), now.Add(time.Hour), "127.0.0.1")
		var served atomic.Int32
		server := startCertificateServer(t, cert, &served)
		runner := certificateRunner(t, server.URL, certificateTestClient(parsed))
		outcome, err := runActive(context.Background(), runner, plan, certificateCrawl(server.URL))
		if err != nil {
			t.Fatal(err)
		}
		if outcome.Incomplete || outcome.Reason != "" {
			t.Fatalf("outcome incomplete=%v reason=%q, want complete with no reason", outcome.Incomplete, outcome.Reason)
		}
		if served.Load() == 0 {
			t.Fatal("the trusted control reached no handler")
		}
	})
}
