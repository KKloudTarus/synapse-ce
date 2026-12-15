package fleetagentuc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetca"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type renewalAudit struct {
	entries []ports.AuditEntry
	failure error
}

func (a *renewalAudit) Record(ctx context.Context, e ports.AuditEntry) error {
	if e.Action == "agent.certificate_renewed" {
		if tenant, ok := shared.TenantFrom(ctx); !ok || tenant != "tenant" {
			return errors.New("missing audit tenant")
		}
		if a.failure != nil {
			return a.failure
		}
		a.entries = append(a.entries, e)
	}
	return nil
}

func enrolledCertificate(t *testing.T) (*Service, *renewalAudit, *fleetagent.Agent, []byte) {
	t.Helper()
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cert, key, err := fleetca.GenerateCA("fleet", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := fleetca.New(cert, key, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	audit := &renewalAudit{}
	svc, err := NewService(memory.NewFleetAgentStoreWithAudit(audit), audit, fakeClock{now}, &fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCA(ca)
	tok, err := svc.MintEnrolToken(ctx, "operator", "tenant", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	agent, _, current, err := svc.Enrol(ctx, tok, EnrolInput{Name: "agent", CSRPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})})
	if err != nil {
		t.Fatal(err)
	}
	svc.clock = fakeClock{now.Add(30 * time.Minute)}
	return svc, audit, agent, current
}

func TestRenewalPreservesCurrentUntilConfirmedAndResumesAfterExpiry(t *testing.T) {
	ctx := t.Context()
	svc, audit, agent, current := enrolledCertificate(t)
	candidate, err := svc.PrepareCertificate(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(candidate)
	if block == nil {
		t.Fatal("missing renewal certificate")
	}
	fingerprint := fleetagent.CertFingerprint(block.Bytes)
	if _, err := svc.AuthenticateCertificate(ctx, agent.TenantID, agent.ID, fingerprint); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("candidate authorized before activation: %v", err)
	}
	audit.failure = errors.New("audit unavailable")
	if got, err := svc.ActivateCertificate(ctx, current, candidate); !errors.Is(err, audit.failure) || got != "" {
		t.Fatalf("audit failure returned %q, %v", got, err)
	}
	if _, err := svc.AuthenticateCertificate(ctx, agent.TenantID, agent.ID, agent.Fingerprint); err != nil {
		t.Fatalf("old certificate lost before successful activation: %v", err)
	}
	audit.failure = nil
	for _, advance := range []time.Duration{0, 31 * time.Minute} {
		svc.clock = fakeClock{svc.clock.Now().Add(advance)}
		got, err := svc.ActivateCertificate(ctx, current, candidate)
		if err != nil || got != fingerprint {
			t.Fatalf("confirmation at +%s: %q, %v", advance, got, err)
		}
		if _, err := svc.AuthenticateCertificate(ctx, agent.TenantID, agent.ID, agent.Fingerprint); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("predecessor still authorized: %v", err)
		}
		if _, err := svc.AuthenticateCertificate(ctx, agent.TenantID, agent.ID, fingerprint); err != nil {
			t.Fatal(err)
		}
	}
	if len(audit.entries) != 1 || audit.entries[0].Actor != agent.ID.String() || audit.entries[0].Target != agent.ID.String() ||
		audit.entries[0].Metadata["previous_fingerprint"] != agent.Fingerprint || audit.entries[0].Metadata["fingerprint"] != fingerprint {
		t.Fatal("renewal must commit one attributable transition")
	}
	if err := svc.Revoke(ctx, "operator", agent.TenantID, agent.ID, "removed"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ActivateCertificate(ctx, current, candidate); !errors.Is(err, ErrRevoked) {
		t.Fatalf("confirmed a revoked candidate: %v", err)
	}
}

func TestRenewalRejectsUnusableCredentials(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name   string
		change func(*Service, *fleetagent.Agent) error
		want   error
	}{
		{"disabled", func(s *Service, _ *fleetagent.Agent) error { s.SetCA(nil); return nil }, ErrRenewalUnavailable},
		{"issuer only", func(s *Service, _ *fleetagent.Agent) error { s.SetCA(&fakeCA{}); return nil }, ErrRenewalUnavailable},
		{"expired", func(s *Service, _ *fleetagent.Agent) error {
			s.clock = fakeClock{s.clock.Now().Add(30 * time.Minute)}
			return nil
		}, ErrUnauthenticated},
		{"revoked", func(s *Service, a *fleetagent.Agent) error { return s.Revoke(ctx, "op", a.TenantID, a.ID, "removed") }, ErrRevoked},
		{"decommissioned", func(s *Service, a *fleetagent.Agent) error { return s.Decommission(ctx, a) }, ErrDecommissioned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, audit, agent, current := enrolledCertificate(t)
			candidate, err := svc.PrepareCertificate(ctx, current)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.change(svc, agent); err != nil {
				t.Fatal(err)
			}
			if got, err := svc.PrepareCertificate(ctx, current); !errors.Is(err, tc.want) || len(got) != 0 {
				t.Fatalf("prepare: %v", err)
			}
			if got, err := svc.ActivateCertificate(ctx, current, candidate); !errors.Is(err, tc.want) || got != "" {
				t.Fatalf("activate: %v", err)
			}
			if len(audit.entries) != 0 {
				t.Fatal("rejection changed identity")
			}
		})
	}
}

func TestRenewalRequiresSinglePublicLeafAndMatchingTenant(t *testing.T) {
	svc, audit, agent, current := enrolledCertificate(t)
	ctx := t.Context()
	candidate, err := svc.PrepareCertificate(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		leaf []byte
	}{
		{"missing", ctx, nil},
		{"multiple", ctx, append(append([]byte(nil), current...), candidate...)},
		{"prefix", ctx, append([]byte("unexpected\n"), current...)},
		{"trailing data", ctx, append(append([]byte(nil), current...), 'x')},
		{"wrong tenant", shared.WithTenant(ctx, "other"), current},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.PrepareCertificate(tc.ctx, tc.leaf); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("prepare: %v", err)
			}
			if _, err := svc.ActivateCertificate(tc.ctx, tc.leaf, candidate); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("activate: %v", err)
			}
		})
	}
	if _, err := svc.AuthenticateCertificate(ctx, agent.TenantID, agent.ID, agent.Fingerprint); err != nil || len(audit.entries) != 0 {
		t.Fatal("invalid input changed the active identity")
	}
}

func TestRenewalCompetingCandidatesHaveOneWinner(t *testing.T) {
	svc, audit, agent, current := enrolledCertificate(t)
	ctx := t.Context()
	first, err := svc.PrepareCertificate(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.PrepareCertificate(ctx, current)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 2)
	for _, cert := range [][]byte{first, second} {
		go func() {
			fp, err := svc.ActivateCertificate(ctx, current, cert)
			if err != nil && !errors.Is(err, shared.ErrConflict) && !errors.Is(err, ErrUnauthenticated) {
				t.Errorf("activate: %v", err)
			}
			done <- fp
		}()
	}
	a, b := <-done, <-done
	if (a == "") == (b == "") || len(audit.entries) != 1 {
		t.Fatal("expected just one winning fingerprint and audit")
	}
	if _, err := svc.AuthenticateCertificate(ctx, agent.TenantID, agent.ID, a+b); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PrepareCertificate(ctx, current); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("stale preparation: %v", err)
	}
	if _, err := svc.ActivateCertificate(ctx, first, second); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("sibling candidate replaced winner: %v", err)
	}
}
