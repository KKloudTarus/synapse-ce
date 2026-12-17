package fleetclient

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetca"
)

type renewalFixture struct {
	store                  *CredentialStore
	cred                   Credential
	ca                     *fleetca.CA
	roots                  *x509.CertPool
	csr, key               []byte
	old, next, fingerprint string
	now                    time.Time
}

func newRenewalFixture(t *testing.T, age time.Duration) *renewalFixture {
	t.Helper()
	f := &renewalFixture{store: NewCredentialStore(t.TempDir()), now: time.Now().UTC().Truncate(time.Second)}
	cert, key, err := fleetca.GenerateCA("fleet", 72*time.Hour, f.now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	f.roots = x509.NewCertPool()
	if !f.roots.AppendCertsFromPEM(cert) {
		t.Fatal("client CA")
	}
	f.ca, err = fleetca.New(cert, key, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.csr, f.key, err = GenerateKeyAndCSR("host")
	if err != nil {
		t.Fatal(err)
	}
	current, old, err := f.ca.Issue(f.csr, "agent", "tenant", f.now.Add(-age))
	if err != nil {
		t.Fatal(err)
	}
	f.cred = Credential{AgentID: "agent", Token: "private-fixture", AssetID: "host", ResponseObserverAssetID: "observer", CertificatePEM: string(current)}
	if err := f.store.Persist(f.cred, f.key); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(current)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	when := f.now
	if !when.Before(leaf.NotAfter) {
		when = leaf.NotAfter.Add(-time.Hour)
	}
	next, err := f.ca.Renew(leaf, when)
	if err != nil {
		t.Fatal(err)
	}
	block, _ = pem.Decode(next)
	f.old, f.next, f.fingerprint = old, string(next), fleetagent.CertFingerprint(block.Bytes)
	return f
}

func (f *renewalFixture) server(t *testing.T, handle http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" || r.Header.Get(protoHeader) != protoVersion {
			t.Error("renewal must use only mTLS and the fleet protocol")
		}
		fp := fleetagent.CertFingerprint(r.TLS.PeerCertificates[0].Raw)
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		switch r.URL.Path {
		case "/api/v1/fleet/certificate/prepare":
			if fp != f.old || body == nil || len(body) != 0 {
				t.Error("prepare must use the old connection identity and {}")
			}
		case "/api/v1/fleet/certificate/activate":
			if fp != f.fingerprint || len(body) != 1 || body["previous_certificate_pem"] != f.cred.CertificatePEM {
				t.Error("activation must use the replacement and send only the old leaf")
			}
		case "/api/v1/fleet/heartbeat":
			if fp != f.fingerprint {
				t.Error("restart did not use replacement")
			}
			return
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		handle(w, r)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: f.roots, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := New(srv.URL, 5*time.Second)
	c.http.Transport = srv.Client().Transport
	return c
}

func TestRenewCertificateResumesUnconfirmedActivationAndPreservesIdentity(t *testing.T) {
	f := newRenewalFixture(t, time.Hour)
	var prepares, activations atomic.Int32
	c := f.server(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/prepare") {
			prepares.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"certificate_pem": f.next})
			return
		}
		stage, err := os.ReadFile(f.store.renewalPath())
		if err != nil || bytes.Contains(stage, []byte(f.cred.Token)) || bytes.Contains(stage, []byte("PRIVATE KEY")) {
			t.Error("activation requires a staged public certificate without secrets")
		}
		if stored, ok := f.store.Load(); !ok || stored != f.cred {
			t.Error("credential changed before confirmation")
		}
		switch activations.Add(1) {
		case 1:
			http.Error(w, f.cred.Token, http.StatusServiceUnavailable)
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]string{"fingerprint": f.old})
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"fingerprint": f.fingerprint})
		}
	})
	for range 2 {
		if _, err := c.RenewCertificate(t.Context(), f.store); err == nil || strings.Contains(err.Error(), f.cred.Token) {
			t.Fatal("unconfirmed activation must report a sanitized failure")
		}
		status, err := f.store.CertificateStatus()
		if err != nil || !status.Pending || !status.NotAfter.Equal(f.now.Add(11*time.Hour)) {
			t.Fatal("missing pending status", err)
		}
		if stored, ok := f.store.Load(); !ok || stored != f.cred {
			t.Fatal("prior credential lost")
		}
		other := New(c.baseURL+"/another", time.Second)
		other.http.Transport = c.http.Transport
		if _, err := other.RenewCertificate(t.Context(), f.store); err == nil {
			t.Fatal("staged certificate reused for another control plane")
		}
	}
	restart := New(c.baseURL, 5*time.Second)
	restart.http.Transport = c.http.Transport
	store := NewCredentialStore(f.store.dir)
	status, err := restart.RenewCertificate(t.Context(), store)
	if err != nil || status.Pending || !status.NotAfter.Equal(f.now.Add(12*time.Hour)) || prepares.Load() != 1 || activations.Load() != 3 {
		t.Fatal("did not resume the staged replacement", err)
	}
	if _, err := store.PersistAssetBinding(f.cred, "stale"); err == nil {
		t.Fatal("accepted stale daemon write")
	}
	if _, err := store.PersistResponseObserverAssetBinding(f.cred, "stale"); err == nil {
		t.Fatal("accepted stale observer write")
	}
	want := f.cred
	want.CertificatePEM = f.next
	got, err := EnsureEnrolled(t.Context(), c, store, "unused", EnrolRequest{})
	if err != nil || got != want {
		t.Fatal("restart failed to retain identity and asset bindings", err)
	}
	if key, err := store.LoadPrivateKey(); err != nil || !bytes.Equal(key, f.key) {
		t.Fatal("changed private key")
	}
	if _, err := c.Heartbeat(t.Context(), got.Token, EnrolRequest{}); err != nil {
		t.Fatal(err)
	}
}

func TestRenewCertificateChecksTenantSeparatelyFromPredecessor(t *testing.T) {
	f := newRenewalFixture(t, time.Hour)
	current, err := clientLeaf(f.cred.CertificatePEM, f.cred.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	stage := pendingCertificate{PreviousFingerprint: f.old, CertificatePEM: f.next}
	if _, err := stage.replacement(current); err != nil {
		t.Fatal("valid predecessor rejected", err)
	}
	// Vary only the expected tenant, keeping the signed leaf and its predecessor intact.
	current.Subject.OrganizationalUnit = []string{"different"}
	if _, err := stage.replacement(current); err != errInvalidRenewal {
		t.Fatal("replacement accepted for a different tenant")
	}
}

func TestRenewCertificateRefusesUnsafePreparation(t *testing.T) {
	f := newRenewalFixture(t, time.Hour)
	other, _, err := GenerateKeyAndCSR("other")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, agent, tenant string
		csr                 []byte
	}{
		{"agent", "wrong", "tenant", f.csr},
		{"tenant", "agent", "wrong", f.csr},
		{"key", "agent", "tenant", other},
		{"same expiry", "agent", "tenant", f.csr},
		{"redirect", "agent", "tenant", f.csr},
		{"refused", "agent", "tenant", f.csr},
		{"trailing data", "agent", "tenant", f.csr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate, _, err := f.ca.Issue(tc.csr, tc.agent, tc.tenant, f.now)
			if err != nil {
				t.Fatal(err)
			}
			c := f.server(t, func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/prepare") {
					t.Error("unsafe candidate reached activation")
				}
				switch tc.name {
				case "redirect":
					http.Redirect(w, r, "/forbidden", http.StatusTemporaryRedirect)
					return
				case "refused":
					http.Error(w, f.cred.Token, http.StatusForbidden)
					return
				case "same expiry":
					candidate = []byte(f.cred.CertificatePEM)
				case "trailing data":
					candidate = append(candidate, f.key...)
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"certificate_pem": string(candidate)})
			})
			if _, err := c.RenewCertificate(t.Context(), f.store); err == nil || strings.Contains(err.Error(), f.cred.Token) {
				t.Fatal("accepted invalid renewal or leaked server body")
			}
			if stored, ok := f.store.Load(); !ok || stored != f.cred {
				t.Fatal("mutated old identity")
			}
			if _, err := os.Stat(f.store.renewalPath()); !os.IsNotExist(err) {
				t.Fatal("staged invalid replacement")
			}
		})
	}
}

func TestRenewCertificateSerializesWriters(t *testing.T) {
	f := newRenewalFixture(t, time.Hour)
	entered, release := make(chan struct{}), make(chan struct{})
	var attempts atomic.Int32
	c := f.server(t, func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			close(entered)
			<-release
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	done := make(chan error, 1)
	go func() { _, err := c.RenewCertificate(t.Context(), f.store); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("prepare failed", err)
	}
	other := NewCredentialStore(f.store.dir)
	_, secondErr := c.RenewCertificate(t.Context(), other)
	_, bindingErr := other.PersistAssetBinding(f.cred, "wrong")
	close(release)
	if <-done == nil || secondErr == nil || bindingErr == nil || attempts.Load() != 1 {
		t.Fatal("overlapping writers")
	}
}

func TestExpiredCertificateRequiresInterventionUnlessRenewalPending(t *testing.T) {
	f := newRenewalFixture(t, 13*time.Hour)
	c := f.server(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/activate") {
			t.Error("expired agent attempted preparation")
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"fingerprint": f.fingerprint})
	})
	if _, err := EnsureEnrolled(t.Context(), c, f.store, "unused", EnrolRequest{}); err == nil || !strings.Contains(err.Error(), "intervention") {
		t.Fatal("expired startup must require human intervention", err)
	}
	if _, err := c.RenewCertificate(t.Context(), f.store); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatal("expired preparation")
	}
	stage := pendingCertificate{PreviousFingerprint: f.old, ControlPlane: c.baseURL, CertificatePEM: f.next}
	data, _ := json.Marshal(stage)
	if err := os.WriteFile(f.store.renewalPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureEnrolled(t.Context(), c, f.store, "unused", EnrolRequest{}); err == nil || !strings.Contains(err.Error(), "-renew-certificate") {
		t.Fatal("startup did not offer pending recovery", err)
	}
	if _, err := c.RenewCertificate(t.Context(), f.store); err != nil {
		t.Fatal("failed to resume with the valid replacement", err)
	}
}

func TestRenewCertificateFinishesInterruptedCleanupWithoutAnotherIssuance(t *testing.T) {
	f := newRenewalFixture(t, time.Hour)
	c := f.server(t, func(http.ResponseWriter, *http.Request) { t.Error("cleanup must not contact the fleet") })
	pending := pendingCertificate{PreviousFingerprint: f.old, ControlPlane: c.baseURL, CertificatePEM: f.next}
	if err := f.store.writeState(f.store.renewalPath(), pending); err != nil {
		t.Fatal(err)
	}
	installed := f.cred
	installed.CertificatePEM = f.next
	if err := f.store.writeState(f.store.credentialPath(), installed); err != nil {
		t.Fatal(err)
	}
	before, err := f.store.CertificateStatus()
	if err != nil || !before.CleanupOnly || before.Pending {
		t.Fatal("cleanup not distinguished from pending activation", err)
	}
	after, err := c.RenewCertificate(t.Context(), f.store)
	if err != nil || !after.CleanupOnly || !after.NotAfter.Equal(before.NotAfter) {
		t.Fatal("cleanup did not preserve the installed expiry", err)
	}
	if status, err := f.store.CertificateStatus(); err != nil || status.CleanupOnly || status.Pending {
		t.Fatal("cleanup still pending", err)
	}
	if _, err := os.Stat(f.store.renewalPath()); !os.IsNotExist(err) {
		t.Fatal("pending file retained")
	}
	if cred, ok := f.store.Load(); !ok || cred != installed {
		t.Fatal("active credential changed")
	}
}

func TestRenewCertificateRejectsUnauthenticatedFallback(t *testing.T) {
	f := newRenewalFixture(t, time.Hour)
	for _, url := range []string{"http://127.0.0.1", "https://user:private-fixture@fleet.test", "https://fleet.test/?token=private-fixture"} {
		if _, err := New(url, time.Second).RenewCertificate(t.Context(), f.store); err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Fatal("unsafe endpoint accepted or leaked")
		}
	}
	if err := os.Remove(f.store.keyPath()); err != nil {
		t.Fatal(err)
	}
	c := f.server(t, func(http.ResponseWriter, *http.Request) { t.Error("missing key must not fall back to bearer") })
	if _, err := c.RenewCertificate(t.Context(), f.store); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := f.store.CertificateStatus(); err == nil {
		t.Fatal("status ignored missing key")
	}
}

func TestRenewCertificateRejectsConflictingActivationWithoutDiscardingStage(t *testing.T) {
	f := newRenewalFixture(t, time.Hour)
	c := f.server(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/prepare") {
			_ = json.NewEncoder(w).Encode(map[string]string{"certificate_pem": f.next})
			return
		}
		http.Error(w, f.cred.Token, http.StatusConflict)
	})
	status, err := c.RenewCertificate(t.Context(), f.store)
	if err == nil || !status.Pending || !strings.Contains(err.Error(), "intervention") || strings.Contains(err.Error(), f.cred.Token) {
		t.Fatal("rejection needs a sanitized operator action")
	}
	stage, err := f.store.readPending()
	if err != nil || stage == nil || stage.CertificatePEM != f.next {
		t.Fatal("discarded pending certificate")
	}
	if cred, ok := f.store.Load(); !ok || cred != f.cred {
		t.Fatal("lost current credential")
	}
	stage.PreviousFingerprint = f.fingerprint
	if err := f.store.writeState(f.store.renewalPath(), stage); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RenewCertificate(t.Context(), f.store); err != errInvalidRenewal {
		t.Fatal("mismatched predecessor was not blocked locally")
	}
}
