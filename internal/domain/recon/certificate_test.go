package recon

import "testing"

func TestAssessCertificate(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name   string
		scheme string
		ev     CertificateEvidence
		trust  CertificateTrust
		reason string
	}{
		{"plaintext http has no session to judge", "http", CertificateEvidence{}, CertificateUnchecked, CertificateReasonPlaintext},
		{"plaintext ignores stray certificate data", "HTTP", CertificateEvidence{Recorded: true, Expired: true}, CertificateUnchecked, CertificateReasonPlaintext},
		{"https without certificate data", "https", CertificateEvidence{}, CertificateUnchecked, CertificateReasonNotRecorded},
		{"empty scheme without data", "", CertificateEvidence{}, CertificateUnchecked, CertificateReasonNotRecorded},
		{"certificate data without verdict", "https", CertificateEvidence{Recorded: true}, CertificateUnchecked, CertificateReasonNoVerdict},
		{"explicit verified", "https", CertificateEvidence{Recorded: true, Verified: &yes}, CertificateVerified, CertificateReasonVerified},
		{"explicit not verified", "https", CertificateEvidence{Recorded: true, Verified: &no}, CertificateFailed, CertificateReasonUntrusted},
		{"expired", "https", CertificateEvidence{Recorded: true, Expired: true}, CertificateFailed, CertificateReasonExpired},
		{"revoked", "https", CertificateEvidence{Recorded: true, Revoked: true}, CertificateFailed, CertificateReasonRevoked},
		{"self signed", "https", CertificateEvidence{Recorded: true, SelfSigned: true}, CertificateFailed, CertificateReasonSelfSigned},
		{"mismatched", "https", CertificateEvidence{Recorded: true, Mismatched: true}, CertificateFailed, CertificateReasonMismatched},
		{"untrusted", "https", CertificateEvidence{Recorded: true, Untrusted: true}, CertificateFailed, CertificateReasonUntrusted},
		{"all failures in fixed order", "https", CertificateEvidence{Recorded: true, Untrusted: true, Mismatched: true, SelfSigned: true, Revoked: true, Expired: true},
			CertificateFailed, "expired,revoked,self_signed,mismatched,untrusted"},
		{"failure wins over a contradictory verified flag", "https", CertificateEvidence{Recorded: true, Verified: &yes, Expired: true}, CertificateFailed, CertificateReasonExpired},
		{"not verified plus a named failure keeps the named failure", "https", CertificateEvidence{Recorded: true, Verified: &no, Mismatched: true}, CertificateFailed, CertificateReasonMismatched},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AssessCertificate(tc.scheme, tc.ev)
			if got.Trust != tc.trust || got.Reason != tc.reason {
				t.Errorf("AssessCertificate(%q, %+v) = %+v, want %s/%s", tc.scheme, tc.ev, got, tc.trust, tc.reason)
			}
		})
	}
}
