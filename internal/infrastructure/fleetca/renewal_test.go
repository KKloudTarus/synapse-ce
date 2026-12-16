package fleetca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestRenewBindsPredecessorAndPreservesClientIdentity(t *testing.T) {
	ca := testCA(t)
	now := ca.cert.NotBefore.Add(time.Minute)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr := makeCSR(t, key)
	issue := func() *x509.Certificate {
		t.Helper()
		certPEM, _, err := ca.Issue(csr, "ag-1", "tenant-1", now)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := parseCertPEM(certPEM)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	current := issue()
	if _, err := ca.Renew(current, now); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("no extension to expiry: %v", err)
	}
	renewedAt := now.Add(30 * time.Minute)
	candidatePEM, err := ca.Renew(current, renewedAt)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := parseCertPEM(candidatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Subject.CommonName != "ag-1" || len(candidate.Subject.OrganizationalUnit) != 1 ||
		candidate.Subject.OrganizationalUnit[0] != "tenant-1" || candidate.Subject.SerialNumber != FingerprintDER(current.Raw) ||
		!bytes.Equal(candidate.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo) ||
		!candidate.NotAfter.Equal(renewedAt.Add(ca.ttl)) {
		t.Fatal("renewal did not preserve identity and extend validity with the configured TTL")
	}
	if err := ca.VerifyRenewal(current, candidate, renewedAt); err != nil {
		t.Fatal(err)
	}
	if err := ca.VerifyRenewal(issue(), candidate, renewedAt); err == nil {
		t.Fatal("a different prior certificate with identical key and subject cannot activate this candidate")
	}
	if err := ca.VerifyRenewal(current, candidate, candidate.NotAfter); err == nil {
		t.Fatal("accepted an expired candidate")
	}
	if _, err := ca.Renew(current, current.NotAfter); err == nil {
		t.Fatal("renewed an expired leaf")
	}
	if _, err := testCA(t).Renew(current, renewedAt); err == nil {
		t.Fatal("renewed another issuer's leaf")
	}
	if _, err := ca.Renew(current, current.NotBefore.Add(-time.Second)); err == nil {
		t.Fatal("renewed a leaf before its validity window")
	}
	longTTL := *ca
	longTTL.ttl = 24 * time.Hour
	if _, err := longTTL.Renew(current, renewedAt); err == nil || errors.Is(err, shared.ErrValidation) {
		t.Fatalf("issuer cannot cover the new lifetime: %v", err)
	}
	if _, err := ca.Renew(candidate, renewedAt.Add(time.Minute)); err != nil {
		t.Fatalf("a renewed leaf must be renewable again: %v", err)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*x509.Certificate)
	}{
		{"wrong tenant", func(c *x509.Certificate) { c.Subject.OrganizationalUnit = []string{"tenant-2"} }},
		{"extra tenant", func(c *x509.Certificate) { c.Subject.OrganizationalUnit = []string{"tenant-1", "tenant-2"} }},
		{"wrong agent", func(c *x509.Certificate) { c.Subject.CommonName = "ag-2" }},
		{"duplicate agent", func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{
				{Type: []int{2, 5, 4, 3}, Value: "ag-2"},
				{Type: []int{2, 5, 4, 3}, Value: "ag-1"},
			}
		}},
		{"extra identity", func(c *x509.Certificate) { c.DNSNames = []string{"another.example"} }},
		{"unbound", func(c *x509.Certificate) { c.Subject.SerialNumber = "" }},
		{"key change", func(c *x509.Certificate) { c.PublicKey = &other.PublicKey }},
		{"CA", func(c *x509.Certificate) { c.BasicConstraintsValid = true; c.IsCA = true }},
		{"server auth", func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) }},
		{"missing usage", func(c *x509.Certificate) { c.KeyUsage = 0 }},
		{"no extension", func(c *x509.Certificate) { c.NotBefore = current.NotBefore; c.NotAfter = current.NotAfter }},
		{"long lifetime", func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := *candidate
			tmpl.RawSubject = nil
			tmpl.Subject = pkix.Name{CommonName: "ag-1", OrganizationalUnit: []string{"tenant-1"}, SerialNumber: FingerprintDER(current.Raw)}
			tc.change(&tmpl)
			der, err := x509.CreateCertificate(rand.Reader, &tmpl, ca.cert, tmpl.PublicKey, ca.key)
			if err != nil {
				t.Fatal(err)
			}
			altered, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if err := ca.VerifyRenewal(current, altered, renewedAt); err == nil {
				t.Fatal("accepted an incompatible CA-signed candidate")
			}
		})
	}
}
