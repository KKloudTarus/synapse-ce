package recon

import "strings"

// CertificateTrust is the certificate verdict a recorded HTTP observation supports. It is judged
// from the record alone and never from the response status: a 200 over an unverified TLS session is
// still unchecked.
type CertificateTrust string

const (
	// CertificateVerified means the record states that certificate verification succeeded.
	CertificateVerified CertificateTrust = "verified"
	// CertificateFailed means the record states at least one certificate failure.
	CertificateFailed CertificateTrust = "failed"
	// CertificateUnchecked means the record holds no trust decision.
	CertificateUnchecked CertificateTrust = "unchecked"
)

// Reasons attached to a CertificateAssessment. They are fixed codes, never text from the record.
const (
	CertificateReasonPlaintext   = "plaintext"    // http scheme: no TLS session to judge
	CertificateReasonNotRecorded = "not_recorded" // https, but the record holds no certificate data
	CertificateReasonNoVerdict   = "no_verdict"   // certificate data present, but no verification outcome
	CertificateReasonVerified    = "verified"
	CertificateReasonExpired     = "expired"
	CertificateReasonRevoked     = "revoked"
	CertificateReasonSelfSigned  = "self_signed"
	CertificateReasonMismatched  = "mismatched"
	CertificateReasonUntrusted   = "untrusted"
)

// CertificateAssessment is the trust verdict for one recorded HTTP observation. Reason holds the
// failure codes joined by "," in a fixed order when Trust is failed.
type CertificateAssessment struct {
	Trust  CertificateTrust `json:"trust"`
	Reason string           `json:"reason"`
}

// CertificateEvidence is the certificate data a recorded HTTP observation carries. Recorded is false
// when the record has no certificate section at all. Verified is nil unless the record states a
// verification outcome explicitly; absence is never read as success.
type CertificateEvidence struct {
	Recorded   bool
	Verified   *bool
	Expired    bool
	Revoked    bool
	SelfSigned bool
	Mismatched bool
	Untrusted  bool
}

// AssessCertificate derives the trust verdict for an observation of the given URL scheme. Failures
// win over an explicit verified flag, so a contradictory record is never reported as verified.
func AssessCertificate(scheme string, ev CertificateEvidence) CertificateAssessment {
	if strings.EqualFold(strings.TrimSpace(scheme), "http") {
		return CertificateAssessment{Trust: CertificateUnchecked, Reason: CertificateReasonPlaintext}
	}
	if !ev.Recorded {
		return CertificateAssessment{Trust: CertificateUnchecked, Reason: CertificateReasonNotRecorded}
	}
	var failures []string
	for _, f := range []struct {
		set  bool
		code string
	}{
		{ev.Expired, CertificateReasonExpired},
		{ev.Revoked, CertificateReasonRevoked},
		{ev.SelfSigned, CertificateReasonSelfSigned},
		{ev.Mismatched, CertificateReasonMismatched},
		{ev.Untrusted, CertificateReasonUntrusted},
	} {
		if f.set {
			failures = append(failures, f.code)
		}
	}
	if ev.Verified != nil && !*ev.Verified && len(failures) == 0 {
		failures = append(failures, CertificateReasonUntrusted)
	}
	if len(failures) > 0 {
		return CertificateAssessment{Trust: CertificateFailed, Reason: strings.Join(failures, ",")}
	}
	if ev.Verified != nil && *ev.Verified {
		return CertificateAssessment{Trust: CertificateVerified, Reason: CertificateReasonVerified}
	}
	return CertificateAssessment{Trust: CertificateUnchecked, Reason: CertificateReasonNoVerdict}
}
