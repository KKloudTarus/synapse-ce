package dastengine

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"
)

// Stop reasons the helper records for a failed login or request. They are fixed codes chosen from
// the error's type, never text from the error, the certificate or the response.
const (
	reasonAuthenticationFailed = "authentication_failed"
	reasonLoginRequestFailed   = "login_request_failed"
	reasonRequestNotAuthorized = "request_not_authorized"
	reasonRequestFailed        = "request_failed"
	reasonSessionLost          = "session_lost"

	reasonCertificateExpired     = "certificate_expired"
	reasonCertificateNotYetValid = "certificate_not_yet_valid"
	reasonCertificateMismatched  = "certificate_mismatched"
	reasonCertificateUntrusted   = "certificate_untrusted"
)

// errSessionSignal is the login or session check whose response did not match the configured
// success signal. It is the only failure the helper attributes to the credentials.
var errSessionSignal = errors.New("session signal did not match")

// certificateRejection is the sanitized error send returns for a connection whose certificate the
// client rejected. It holds one of the fixed certificate codes and nothing from the original error.
type certificateRejection struct{ reason string }

func (e certificateRejection) Error() string { return "DAST certificate rejected: " + e.reason }

// CertificateFailureReason returns the fixed certificate code so the active phase can keep the
// category without importing this package.
func (e certificateRejection) CertificateFailureReason() string { return e.reason }

// certificateFailureReason names the certificate category of a rejected TLS connection, or returns
// "" when err is not a certificate verification failure. It reads only the error's type, the
// x509 reason enum and, for a validity failure, the certificate's start date, so no certificate
// material or host name reaches the stored reason. Verification
// policy is unchanged: the client already rejected the connection, this only labels why.
func certificateFailureReason(err error) string {
	if err == nil {
		return ""
	}
	var rejected certificateRejection
	if errors.As(err, &rejected) {
		return rejected.reason
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		return reasonCertificateMismatched
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		if invalid.Reason == x509.Expired {
			// x509 reports both ends of the validity period as Expired; the certificate's own start
			// date tells a certificate that is not valid yet apart from one that has expired.
			if invalid.Cert != nil && time.Now().Before(invalid.Cert.NotBefore) {
				return reasonCertificateNotYetValid
			}
			return reasonCertificateExpired
		}
		return reasonCertificateUntrusted
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return reasonCertificateUntrusted
	}
	// Any other failure the verifier reported, such as an unhandled critical extension or missing
	// system roots, is still a certificate the client did not trust.
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return reasonCertificateUntrusted
	}
	return ""
}

// loginFailureReason classifies a failed login. Only a response that arrived and missed the
// success signal reads as authentication_failed; a rejected certificate keeps its category, and any
// other transport failure reads as login_request_failed instead of being blamed on the credentials.
func loginFailureReason(err error) string {
	if reason := certificateFailureReason(err); reason != "" {
		return reason
	}
	switch {
	case errors.Is(err, errSessionSignal):
		return reasonAuthenticationFailed
	case errors.Is(err, errAuthorizationDenied):
		return reasonRequestNotAuthorized
	default:
		return reasonLoginRequestFailed
	}
}

// requestFailureReason classifies a failed in-scope request. A rejected certificate keeps its
// category; any other failure keeps the generic code the helper has always recorded.
func requestFailureReason(err error) string {
	if reason := certificateFailureReason(err); reason != "" {
		return reason
	}
	if errors.Is(err, errAuthorizationDenied) {
		return reasonRequestNotAuthorized
	}
	return reasonRequestFailed
}
