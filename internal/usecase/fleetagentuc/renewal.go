package fleetagentuc

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var ErrRenewalUnavailable = errors.New("fleetagent: certificate renewal unavailable")

// PrepareCertificate requires the current mTLS peer leaf. Signing a replacement
// leaves the stored fingerprint unchanged until the new peer proves possession.
func (s *Service) PrepareCertificate(ctx context.Context, currentPEM []byte) ([]byte, error) {
	issuer, ok := s.ca.(ports.CertificateRenewer)
	if !ok {
		return nil, ErrRenewalUnavailable
	}
	current, err := renewalLeaf(ctx, currentPEM)
	if err != nil {
		return nil, err
	}
	tenant, id := shared.ID(current.Subject.OrganizationalUnit[0]), shared.ID(current.Subject.CommonName)
	if _, err := s.AuthenticateCertificate(ctx, tenant, id, fleetagent.CertFingerprint(current.Raw)); err != nil {
		return nil, err
	}
	candidate, err := issuer.Renew(current, s.clock.Now())
	if errors.Is(err, shared.ErrValidation) {
		return nil, ErrUnauthenticated
	}
	if errors.Is(err, shared.ErrConflict) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRenewalUnavailable, err)
	}
	return candidate, nil
}

// ActivateCertificate requires the candidate from the verified mTLS connection.
// The public predecessor from the request can only identify a signed transition.
func (s *Service) ActivateCertificate(ctx context.Context, previousPEM, candidatePEM []byte) (string, error) {
	issuer, ok := s.ca.(ports.CertificateRenewer)
	if !ok {
		return "", ErrRenewalUnavailable
	}
	previous, err := renewalLeaf(ctx, previousPEM)
	if err != nil {
		return "", err
	}
	candidate, err := renewalLeaf(ctx, candidatePEM)
	if err != nil {
		return "", err
	}
	now := s.clock.Now()
	if err := issuer.VerifyRenewal(previous, candidate, now); errors.Is(err, shared.ErrValidation) {
		return "", ErrUnauthenticated
	} else if err != nil {
		return "", fmt.Errorf("%w: %w", ErrRenewalUnavailable, err)
	}

	tenant, id := shared.ID(candidate.Subject.OrganizationalUnit[0]), shared.ID(candidate.Subject.CommonName)
	ctx = shared.WithTenant(ctx, tenant)
	prior, replacement := fleetagent.CertFingerprint(previous.Raw), fleetagent.CertFingerprint(candidate.Raw)
	_, err = s.AuthenticateCertificate(ctx, tenant, id, prior)
	if err == nil {
		if now.Before(previous.NotBefore) || !now.Before(previous.NotAfter) {
			return "", ErrUnauthenticated
		}
		entry := ports.AuditEntry{
			Actor: id.String(), Target: id.String(), Action: "agent.certificate_renewed", At: now,
			Metadata: map[string]string{
				"tenant_id": tenant.String(), "previous_fingerprint": prior, "fingerprint": replacement,
				"expires_at": candidate.NotAfter.UTC().Format(time.RFC3339),
			},
		}
		err = s.store.ReplaceFingerprint(ctx, tenant, id, prior, replacement, now, entry)
		if err == nil {
			return replacement, nil
		}
		if errors.Is(err, shared.ErrNotFound) {
			return "", ErrUnauthenticated
		}
		if !errors.Is(err, shared.ErrConflict) {
			return "", fmt.Errorf("activate certificate: %w", err)
		}
	} else if !errors.Is(err, ErrUnauthenticated) {
		return "", err
	}

	// A lost reply or concurrent retry is successful only for the exact active leaf.
	if _, confirmErr := s.AuthenticateCertificate(ctx, tenant, id, replacement); confirmErr != nil {
		if errors.Is(confirmErr, ErrUnauthenticated) {
			return "", err
		}
		return "", confirmErr
	}
	return replacement, nil
}

func renewalLeaf(ctx context.Context, raw []byte) (*x509.Certificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(raw, []byte("-----BEGIN ")) != 1 {
		return nil, ErrUnauthenticated
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.Subject.CommonName == "" || len(cert.Subject.OrganizationalUnit) != 1 || cert.Subject.OrganizationalUnit[0] == "" {
		return nil, ErrUnauthenticated
	}
	if tenant, bound := shared.TenantFrom(ctx); bound && tenant.String() != cert.Subject.OrganizationalUnit[0] {
		return nil, ErrUnauthenticated
	}
	return cert, nil
}
