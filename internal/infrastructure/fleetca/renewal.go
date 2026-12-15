package fleetca

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.CertificateRenewer = (*CA)(nil)

const clientClockSkew = time.Minute

// Renew keeps the enrolled public key and signs the predecessor fingerprint into
// the subject serial number. The X.509 certificate serial itself stays random.
func (c *CA) Renew(current *x509.Certificate, now time.Time) ([]byte, error) {
	if err := c.verifyClient(current, now); err != nil {
		return nil, err
	}
	issuedAt := now.Truncate(time.Second)
	expiry := issuedAt.Add(c.ttl).Truncate(time.Second)
	if !expiry.After(current.NotAfter) {
		return nil, fmt.Errorf("%w: renewal would not extend certificate validity", shared.ErrConflict)
	}
	if expiry.After(c.cert.NotAfter) {
		return nil, fmt.Errorf("fleetca: issuer expires before the renewed certificate")
	}
	subject := pkix.Name{
		CommonName:         current.Subject.CommonName,
		OrganizationalUnit: current.Subject.OrganizationalUnit,
		SerialNumber:       FingerprintDER(current.Raw),
	}
	candidate, _, err := c.issueClient(current.PublicKey, subject, issuedAt)
	return candidate, err
}

// VerifyRenewal verifies the old leaf at issuance so a committed activation can
// still be confirmed if its reply was lost and the old leaf has since expired.
func (c *CA) VerifyRenewal(previous, candidate *x509.Certificate, now time.Time) error {
	if err := c.verifyClient(candidate, now); err != nil {
		return err
	}
	issuedAt := candidate.NotBefore.Add(clientClockSkew)
	if err := c.verifyClient(previous, issuedAt); err != nil {
		return err
	}
	if candidate.Subject.CommonName != previous.Subject.CommonName ||
		candidate.Subject.OrganizationalUnit[0] != previous.Subject.OrganizationalUnit[0] ||
		candidate.Subject.SerialNumber != FingerprintDER(previous.Raw) ||
		!bytes.Equal(candidate.RawSubjectPublicKeyInfo, previous.RawSubjectPublicKeyInfo) ||
		!candidate.NotAfter.After(previous.NotAfter) ||
		!candidate.NotAfter.Equal(issuedAt.Add(c.ttl).Truncate(time.Second)) ||
		candidate.NotAfter.After(c.cert.NotAfter) {
		return fmt.Errorf("%w: incompatible renewal certificate", shared.ErrValidation)
	}
	return nil
}

func (c *CA) verifyClient(cert *x509.Certificate, at time.Time) error {
	if cert == nil || cert.IsCA || !at.Before(cert.NotAfter) || !fleetSubject(cert.Subject) ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(cert.DNSNames)+len(cert.EmailAddresses)+len(cert.IPAddresses)+len(cert.URIs) != 0 ||
		len(cert.UnknownExtKeyUsage) != 0 || checkKeyStrength(cert.PublicKey) != nil {
		return fmt.Errorf("%w: invalid fleet client certificate", shared.ErrValidation)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("%w: untrusted fleet client certificate", shared.ErrValidation)
	}
	return nil
}

func fleetSubject(subject pkix.Name) bool {
	// Names preserves duplicate common names that the CommonName field would hide.
	fields := 2
	if subject.SerialNumber != "" {
		fields++
	}
	return len(subject.Names) == fields && subject.CommonName != "" &&
		len(subject.OrganizationalUnit) == 1 && subject.OrganizationalUnit[0] != ""
}
