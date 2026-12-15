package ports

import (
	"crypto/x509"
	"time"
)

// CertificateRenewer is the optional same-key renewal capability of a fleet issuer.
// Renew verifies the active leaf before signing its successor. VerifyRenewal checks
// both the signed predecessor binding and the candidate's current validity.
type CertificateRenewer interface {
	Renew(current *x509.Certificate, now time.Time) ([]byte, error)
	VerifyRenewal(previous, candidate *x509.Certificate, now time.Time) error
}
