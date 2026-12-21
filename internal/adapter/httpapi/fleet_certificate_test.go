package httpapi

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetca"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
)

func TestRenewalNeedsCertificateTransport(t *testing.T) {
	h, svc, _ := setupFleet(t)
	enrol, err := svc.MintEnrolToken(t.Context(), "op", "default", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, token, _, err := svc.Enrol(t.Context(), enrol, fleetagentuc.EnrolInput{Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"prepare", "activate"} {
		path := "/api/v1/fleet/certificate/" + action
		for _, proto := range []bool{false, true} {
			want := http.StatusBadRequest
			if proto {
				want = http.StatusUnauthorized
			}
			if w := fleetCall(h, http.MethodPost, path, token, struct{}{}, proto); w.Code != want {
				t.Errorf("%s protocol=%v returned %d, want %d", action, proto, w.Code, want)
			}
		}
	}
}

// Exercise the mTLS handshakes separately from the API's active-fingerprint check.
// The proxy accepts a signed pending leaf before ordinary agent routes do.
func TestFleetCertificateCutover(t *testing.T) {
	ctx := t.Context()
	caCert, caKey, err := fleetca.GenerateCA("test fleet", 48*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer := func(ttl time.Duration) *fleetca.CA {
		ca, err := fleetca.New(caCert, caKey, ttl)
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	store := memory.NewFleetAgentStoreWithAudit(ftAudit{})
	svc, err := fleetagentuc.NewService(store, ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCA(issuer(time.Hour))
	tok, err := svc.MintEnrolToken(ctx, "operator", "tenant", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csr, key, err := fleetclient.GenerateKeyAndCSR("host")
	if err != nil {
		t.Fatal(err)
	}
	agent, _, old, err := svc.Enrol(ctx, tok, fleetagentuc.EnrolInput{Name: "host", CSRPEM: csr})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCA(issuer(24 * time.Hour))
	rt := &Router{log: discardLog()}
	rt.SetFleet(svc, nil, time.Now, "X-Client-Cert")
	rt.SetFleetClientCertHost("127.0.0.1")
	api := rt.fleet.handler()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caCert) {
		t.Fatal("invalid test authority")
	}
	var dropped atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaf := r.TLS.VerifiedChains[0][0]
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
		r.Header.Set("X-Client-Cert", url.QueryEscape(string(cert)))
		if r.URL.Path == "/api/v1/fleet/certificate/activate" && !dropped.Load() {
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, r)
			if rec.Code == http.StatusOK && dropped.CompareAndSwap(false, true) {
				panic(http.ErrAbortHandler)
			}
			w.WriteHeader(rec.Code)
			return
		}
		api.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	srv.StartTLS()
	defer srv.Close()
	post := func(leaf []byte, path string, body string, want int) map[string]string {
		t.Helper()
		pair, err := tls.X509KeyPair(leaf, key)
		if err != nil {
			t.Fatal("unusable test leaf")
		}
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
		defer tr.CloseIdleConnections()
		c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/fleet/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-Synapse-Fleet-Proto", FleetProtoVersion)
		res, err := c.Do(request)
		if want == 0 && err != nil && dropped.Load() {
			return nil
		}
		if err != nil {
			t.Fatalf("%s transport: %v", path, err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s status %d, want %d", path, res.StatusCode, want)
		}
		var reply map[string]string
		if want == http.StatusOK && path != "heartbeat" {
			if err := json.NewDecoder(res.Body).Decode(&reply); err != nil {
				t.Fatal(err)
			}
		}
		return reply
	}
	const prepare = "certificate/prepare"
	const activate = "certificate/activate"
	post(old, prepare, "{\"tenant_id\":\"other\"}", http.StatusBadRequest)
	post(old, prepare, "{}{}", http.StatusBadRequest)
	candidate := []byte(post(old, prepare, "{}", http.StatusOK)["certificate_pem"])
	post(candidate, "heartbeat", "{}", http.StatusUnauthorized)
	post(old, "heartbeat", "{}", http.StatusOK)
	post(candidate, activate, "{}", http.StatusBadRequest)
	payload, err := json.Marshal(map[string]string{"previous_certificate_pem": string(old)})
	if err != nil {
		t.Fatal(err)
	}
	post(candidate, activate, string(payload), 0)
	post(old, "heartbeat", "{}", http.StatusUnauthorized)
	reply := post(candidate, activate, string(payload), http.StatusOK)
	block, _ := pem.Decode(candidate)
	if block == nil || reply["fingerprint"] != fleetca.FingerprintDER(block.Bytes) {
		t.Fatal("retry did not confirm the prepared leaf")
	}
	active, err := store.GetAgent(ctx, agent.TenantID, agent.ID)
	if err != nil || active.Fingerprint != reply["fingerprint"] {
		t.Fatal("active identity does not match the confirmed leaf")
	}
	post(candidate, "heartbeat", "{}", http.StatusOK)
}
