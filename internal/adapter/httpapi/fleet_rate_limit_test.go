package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/agenttoken"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
)

// fleetToken spells the credential of the agent with this id.
func fleetToken(id string) string {
	return strings.Join([]string{agenttoken.KindAgent, agenttoken.B64("default"), agenttoken.B64(id), "secret"}, ".")
}

// countingFleetAgents authenticates the agents agent-N, knows a revoked one, and counts the lookups.
type countingFleetAgents struct {
	fleetAgentService
	lookups int
	revoked bool
}

func (a *countingFleetAgents) Authenticate(_ context.Context, token string) (*fleetagent.Agent, error) {
	a.lookups++
	_, tenant, id, secret, _ := agenttoken.Parse(token)
	switch {
	case secret == "secret" && tenant == "default" && id == "agent-0" && a.revoked:
		return nil, fleetagentuc.ErrRevoked
	case secret == "secret" && tenant == "default" && strings.HasPrefix(id, "agent-"):
		return &fleetagent.Agent{ID: shared.ID(id), TenantID: "default"}, nil
	case secret == "secret" && id == "revoked":
		return nil, fleetagentuc.ErrRevoked
	}
	return nil, fleetagentuc.ErrUnauthenticated
}

// fleetLimitPlane calls one authenticated route from one address, the way agents behind a proxy do.
type fleetLimitPlane struct {
	agents *countingFleetAgents
	now    time.Time
	route  http.HandlerFunc
}

func newFleetLimitPlane() *fleetLimitPlane {
	p := &fleetLimitPlane{agents: &countingFleetAgents{}, now: time.Unix(1_700_000_000, 0)}
	clock := func() time.Time { return p.now }
	f := &fleetRouter{agents: p.agents, log: discardLog(), agentLim: newKeyedLimiter(fleetRatePerMin, clock), ipLim: newKeyedLimiter(fleetIPRatePerMin, clock)}
	p.route = f.entry(f.authed(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	return p
}

func (p *fleetLimitPlane) call(token, proto string) int {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/heartbeat", nil)
	req.Header.Set("X-Synapse-Fleet-Proto", proto)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	p.route(w, req)
	return w.Code
}

func TestAgentsBehindOneAddressHaveTheirOwnBudget(t *testing.T) {
	p := newFleetLimitPlane()
	const agents = 5
	for i := range fleetRatePerMin {
		for a := range agents {
			if code := p.call(fleetToken(fmt.Sprintf("agent-%d", a)), FleetProtoVersion); code != http.StatusNoContent {
				t.Fatalf("request %d of agent %d answered %d", i+1, a, code)
			}
		}
	}

	// An agent over its limit is refused without a lookup, and takes nothing from the others.
	before := p.agents.lookups
	for range 2 * fleetIPRatePerMin {
		if code := p.call(fleetToken("agent-0"), FleetProtoVersion); code != http.StatusTooManyRequests {
			t.Fatalf("an agent over its limit got %d", code)
		}
	}
	if p.agents.lookups != before {
		t.Fatalf("an agent over its limit caused %d lookups", p.agents.lookups-before)
	}
	if code := p.call(fleetToken("agent-9"), FleetProtoVersion); code != http.StatusNoContent {
		t.Fatalf("another agent got %d", code)
	}

	p.now = p.now.Add(time.Minute)
	if code := p.call(fleetToken("agent-0"), FleetProtoVersion); code != http.StatusNoContent {
		t.Fatalf("the agent got %d in the next minute", code)
	}
}

func TestRequestsThatDoNotAuthenticateShareTheAddressBudget(t *testing.T) {
	for name, tc := range map[string]struct {
		token, proto string
		want         int
	}{
		"unknown credential":   {fleetToken("agent-0") + "x", FleetProtoVersion, http.StatusUnauthorized},
		"malformed credential": {"guess", FleetProtoVersion, http.StatusUnauthorized},
		"no credential":        {"", FleetProtoVersion, http.StatusUnauthorized},
		"revoked credential":   {fleetToken("revoked"), FleetProtoVersion, http.StatusForbidden},
		"wrong protocol":       {fleetToken("agent-0"), "0", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			p := newFleetLimitPlane()
			for i := range fleetIPRatePerMin {
				// Requests of a healthy agent in between do not extend the budget.
				if code := p.call(fleetToken("agent-1"), FleetProtoVersion); code != http.StatusNoContent {
					t.Fatalf("the healthy agent got %d", code)
				}
				if code := p.call(tc.token, tc.proto); code != tc.want {
					t.Fatalf("request %d answered %d, want %d", i+1, code, tc.want)
				}
			}
			before := p.agents.lookups
			for range 10 {
				if code := p.call(tc.token, tc.proto); code != http.StatusTooManyRequests {
					t.Fatalf("a request over the budget answered %d", code)
				}
			}
			if p.agents.lookups != before {
				t.Fatalf("requests over the budget caused %d lookups", p.agents.lookups-before)
			}
		})
	}
}

// Base64 without padding leaves bits unused, so one credential has several spellings. They are one agent.
func TestEverySpellingOfACredentialSharesOneBudget(t *testing.T) {
	p := newFleetLimitPlane()
	parts := strings.Split(fleetToken("agent-0"), ".")
	spellings, served := 0, 0
	for _, last := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" {
		id := parts[2][:len(parts[2])-1] + string(last)
		token := strings.Join([]string{parts[0], parts[1], id, parts[3]}, ".")
		if _, _, got, _, _ := agenttoken.Parse(token); got != "agent-0" {
			continue
		}
		spellings++
		for range fleetRatePerMin {
			if p.call(token, FleetProtoVersion) == http.StatusNoContent {
				served++
			}
		}
	}
	if spellings < 2 || served != fleetRatePerMin {
		t.Fatalf("%d spellings got %d requests, want %d", spellings, served, fleetRatePerMin)
	}
}

// A request that is still running when the minute ends must not widen the next one.
func TestARefundStaysInItsWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newKeyedLimiter(2, func() time.Time { return now })
	old := l.take("a")
	now = now.Add(time.Minute)
	for range 2 {
		if !l.allow("a") {
			t.Fatal("the new window refused a request within its limit")
		}
	}
	l.refund(old)
	if l.allow("a") {
		t.Fatal("a refund of the old window allowed one more request")
	}
	l.refund(nil)
}

// PrepareCertificate accepts the certificates of the agents agent-N.
func (a *countingFleetAgents) PrepareCertificate(_ context.Context, current []byte) ([]byte, error) {
	a.lookups++
	block, _ := pem.Decode(current)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !strings.HasPrefix(cert.Subject.CommonName, "agent-") {
		return nil, fleetagentuc.ErrUnauthenticated
	}
	return current, nil
}

func (a *countingFleetAgents) ActivateCertificate(context.Context, []byte, []byte) (string, error) {
	return "", fleetagentuc.ErrUnauthenticated
}

// Many agents behind one address can renew their certificates in the same minute. Renewals have a budget of their own,
// because the certificate is checked only after the limit.
func TestCertificateRenewalsHaveTheirOwnBudget(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := func(name string) string {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name, OrganizationalUnit: []string{"default"}},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	}
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	agents := &countingFleetAgents{}
	f := &fleetRouter{agents: agents, clientCertHeader: "X-Client-Cert", log: discardLog(), agentLim: newKeyedLimiter(fleetRatePerMin, clock), ipLim: newKeyedLimiter(fleetIPRatePerMin, clock)}
	route := f.entry(f.requireFleetCertificate(f.prepareCertificate))
	renew := func(cert string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/certificate/prepare", strings.NewReader("{}"))
		req.Header.Set("X-Synapse-Fleet-Proto", FleetProtoVersion)
		req.Header.Set("X-Client-Cert", cert)
		w := httptest.NewRecorder()
		route(w, req)
		return w.Code
	}
	for i := range 2 * fleetIPRatePerMin {
		if code := renew(header(fmt.Sprintf("agent-%d", i))); code != http.StatusOK {
			t.Fatalf("renewal %d answered %d", i+1, code)
		}
	}
	first := header("agent-0")
	for range fleetRatePerMin - 1 {
		if code := renew(first); code != http.StatusOK {
			t.Fatalf("a renewal within the budget answered %d", code)
		}
	}
	if code := renew(first); code != http.StatusTooManyRequests {
		t.Fatalf("a renewal over the budget answered %d", code)
	}
	if f.agentLim.exhausted("agent-0") {
		t.Fatal("renewals used up the budget for the other requests of the agent")
	}

	// The refusal above counts for the address too, like each renewal that does not authenticate.
	stranger := header("stranger")
	for i := range fleetIPRatePerMin - 1 {
		if code := renew(stranger); code != http.StatusUnauthorized {
			t.Fatalf("unknown certificate %d answered %d", i+1, code)
		}
	}
	before := agents.lookups
	if code := renew(stranger); code != http.StatusTooManyRequests || agents.lookups != before {
		t.Fatalf("a renewal over the budget of the address answered %d with %d lookups", code, agents.lookups-before)
	}
}

func TestExhaustedAgentRejectsForgedCredentialsAgainstAddressBudget(t *testing.T) {
	for _, token := range []string{
		fleetToken("agent-0") + "wrong",
		strings.Join([]string{agenttoken.KindAgent, agenttoken.B64("other"), agenttoken.B64("agent-0"), "secret"}, "."),
	} {
		p := newFleetLimitPlane()
		for range fleetRatePerMin {
			if code := p.call(fleetToken("agent-0"), FleetProtoVersion); code != http.StatusNoContent {
				t.Fatalf("legitimate: %d", code)
			}
		}
		for i := range fleetIPRatePerMin {
			if code := p.call(token, FleetProtoVersion); code != http.StatusUnauthorized {
				t.Fatalf("forged request %d: %d", i, code)
			}
		}
		if code := p.call(token, FleetProtoVersion); code != http.StatusTooManyRequests {
			t.Fatalf("budget: %d", code)
		}
	}
}

type certificateLimitAgents struct {
	fleetAgentService
	expected string
	lookups  int
}

func (a *certificateLimitAgents) AuthenticateCertificate(_ context.Context, tenant, id shared.ID, fingerprint string) (*fleetagent.Agent, error) {
	a.lookups++
	if tenant != "default" || id != "agent-0" || fingerprint != a.expected {
		return nil, fleetagentuc.ErrUnauthenticated
	}
	return &fleetagent.Agent{ID: id, TenantID: tenant}, nil
}
func TestExhaustedAgentCertificateRequiresMatchingFingerprint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	create := func(serial int64, before, after time.Time) ([]byte, string) {
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "agent-0", OrganizationalUnit: []string{"default"}}, NotBefore: before, NotAfter: after}
		der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der, url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	}
	now := time.Now()
	der, valid := create(1, now.Add(-time.Hour), now.Add(time.Hour))
	_, forged := create(2, now.Add(-time.Hour), now.Add(time.Hour))
	expiredDER, expired := create(3, now.Add(-2*time.Hour), now.Add(-time.Hour))
	agents := &certificateLimitAgents{expected: fleetagent.CertFingerprint(der)}
	f := &fleetRouter{agents: agents, clientCertHeader: "X-Client-Cert", log: discardLog(), agentLim: newKeyedLimiter(fleetRatePerMin, nil), ipLim: newKeyedLimiter(fleetIPRatePerMin, nil)}
	route := f.entry(f.authed(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	call := func(header string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/heartbeat", nil)
		req.Header.Set("X-Synapse-Fleet-Proto", FleetProtoVersion)
		req.Header.Set("X-Client-Cert", header)
		w := httptest.NewRecorder()
		route(w, req)
		return w.Code
	}
	for range fleetRatePerMin {
		if code := call(valid); code != http.StatusNoContent {
			t.Fatalf("valid: %d", code)
		}
	}
	before := agents.lookups
	if code := call(valid); code != http.StatusTooManyRequests || agents.lookups != before {
		t.Fatalf("cached denial: %d, lookups %d", code, agents.lookups-before)
	}
	if code := call(forged); code != http.StatusUnauthorized {
		t.Fatalf("forged: %d", code)
	}
	// Even a matching stored fingerprint must not permit early handling of an expired certificate.
	f.agentLim.mu.Lock()
	f.agentLim.windows["agent-0"].credentials[0] = sha256.Sum256(append([]byte("certificate\x00"), expiredDER...))
	f.agentLim.mu.Unlock()
	if code := call(expired); code != http.StatusUnauthorized {
		t.Fatalf("expired: %d", code)
	}
}
func TestAuthenticatedLimitConcurrentAndWindowReset(t *testing.T) {
	now := time.Unix(1700000000, 0)
	l := newKeyedLimiter(120, func() time.Time { return now })
	fp := sha256.Sum256([]byte("authenticated"))
	var wg sync.WaitGroup
	for range 150 {
		wg.Add(1)
		go func() { defer wg.Done(); l.allowAuthenticated("agent", fp, true) }()
	}
	wg.Wait()
	if !l.exhaustedWithCredential("agent", fp) {
		t.Fatal("limit not reached")
	}
	now = now.Add(time.Minute)
	if l.exhaustedWithCredential("agent", fp) {
		t.Fatal("old fingerprint carried across window")
	}
	if !l.allowAuthenticated("agent", fp, true) {
		t.Fatal("new window refused")
	}
}

func TestExhaustedCredentialRevokedDuringWindowRemainsDenied(t *testing.T) {
	p := newFleetLimitPlane()
	for range fleetRatePerMin {
		if code := p.call(fleetToken("agent-0"), FleetProtoVersion); code != http.StatusNoContent {
			t.Fatalf("valid: %d", code)
		}
	}
	p.agents.revoked = true
	if code := p.call(fleetToken("agent-0"), FleetProtoVersion); code != http.StatusTooManyRequests {
		t.Fatalf("cached denial: %d", code)
	}
	p.now = p.now.Add(time.Minute)
	if code := p.call(fleetToken("agent-0"), FleetProtoVersion); code != http.StatusForbidden {
		t.Fatalf("after window: %d", code)
	}
}

func TestExhaustedWindowRetainsRotatedCredentials(t *testing.T) {
	l := newKeyedLimiter(1, func() time.Time { return time.Unix(100, 0) })
	a := sha256.Sum256([]byte("a"))
	b := sha256.Sum256([]byte("b"))
	if !l.allowAuthenticated("agent", a, true) {
		t.Fatal("first")
	}
	if l.allowAuthenticated("agent", b, true) {
		t.Fatal("rotation exceeded budget")
	}
	if !l.exhaustedWithCredential("agent", a) || !l.exhaustedWithCredential("agent", b) {
		t.Fatal("authenticated rotation not remembered")
	}
}
func TestLimiterPrunesOnlyOncePerMinute(t *testing.T) {
	now := time.Unix(100, 0)
	l := newKeyedLimiter(1, func() time.Time { return now })
	for i := range limiterMaxKeys + 100 {
		if !l.allow(fmt.Sprint(i)) {
			t.Fatal(i)
		}
	}
	if l.lastPrune != now {
		t.Fatal("prune time")
	}
	if len(l.windows) != limiterMaxKeys+100 {
		t.Fatal(len(l.windows))
	}
	now = now.Add(time.Minute)
	if !l.allow("new") {
		t.Fatal("new key refused")
	}
	if len(l.windows) != 1 {
		t.Fatalf("expired windows retained: %d", len(l.windows))
	}
}
