package fleetclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
)

// CertificateStatus describes local state only. An unconfirmed activation must
// be retried with the same staged leaf, even if the previous leaf has expired.
type CertificateStatus struct {
	NotBefore, NotAfter time.Time
	Pending             bool
	CleanupOnly         bool
}

type pendingCertificate struct {
	PreviousFingerprint string `json:"previous_fingerprint"`
	ControlPlane        string `json:"control_plane"`
	CertificatePEM      string `json:"certificate_pem"`
}

var (
	errRenewalPending = errors.New("fleetclient: certificate renewal pending, stop the agent and retry -renew-certificate with the same fleet URL and state directory")
	errInvalidRenewal = errors.New("fleetclient: invalid certificate renewal state, operator intervention required")
)

func (s *CredentialStore) renewalPath() string {
	return filepath.Join(s.dir, "certificate-renewal.json")
}

func (s *CredentialStore) readPending() (*pendingCertificate, error) {
	data, err := os.ReadFile(s.renewalPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var p pendingCertificate
	if err != nil || json.Unmarshal(data, &p) != nil || p.CertificatePEM == "" || p.ControlPlane == "" || p.PreviousFingerprint == "" {
		return nil, errInvalidRenewal
	}
	return &p, nil
}

func checkCertificateTime(leaf *x509.Certificate, now time.Time) error {
	if now.Before(leaf.NotBefore) {
		return errors.New("fleetclient: client certificate not yet valid, check the host clock")
	}
	if !now.Before(leaf.NotAfter) {
		return fmt.Errorf("fleetclient: client certificate expired at %s, operator intervention required to restore the fleet identity", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// Accept only one public leaf. The previous PEM is sent back during activation.
func clientLeaf(raw, agent string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		strings.TrimSpace(raw) != strings.TrimSpace(string(pem.EncodeToMemory(block))) {
		return nil, errInvalidRenewal
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
		agent == "" || leaf.Subject.CommonName != agent || len(leaf.Subject.OrganizationalUnit) != 1 || strings.TrimSpace(leaf.Subject.OrganizationalUnit[0]) == "" {
		return nil, errInvalidRenewal
	}
	return leaf, nil
}

func (p pendingCertificate) replacement(current *x509.Certificate) (*x509.Certificate, error) {
	next, err := clientLeaf(p.CertificatePEM, current.Subject.CommonName)
	if err != nil || p.PreviousFingerprint != fleetagent.CertFingerprint(current.Raw) ||
		next.Subject.SerialNumber != p.PreviousFingerprint ||
		next.Subject.OrganizationalUnit[0] != current.Subject.OrganizationalUnit[0] ||
		!bytes.Equal(next.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo) ||
		!next.NotAfter.After(current.NotAfter) {
		return nil, errInvalidRenewal
	}
	return next, checkCertificateTime(next, time.Now())
}

// CertificateStatus reads the local certificate without contacting the fleet or enrolling.
func (s *CredentialStore) CertificateStatus() (CertificateStatus, error) {
	cred, ok := s.Load()
	if !ok || cred.CertificatePEM == "" {
		return CertificateStatus{}, errors.New("fleetclient: no enrolled client certificate, check the state directory and contact the fleet operator")
	}
	leaf, err := clientLeaf(cred.CertificatePEM, cred.AgentID)
	if err != nil {
		return CertificateStatus{}, err
	}
	status := CertificateStatus{NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	key, err := s.LoadPrivateKey()
	if err != nil {
		return status, errors.New("fleetclient: cannot read the enrolled key, check state directory permissions")
	}
	if _, err := tls.X509KeyPair([]byte(cred.CertificatePEM), key); err != nil {
		return status, errors.New("fleetclient: enrolled key does not match certificate, operator intervention required")
	}
	stage, err := s.readPending()
	if err != nil {
		return status, err
	}
	if stage != nil && stage.CertificatePEM == cred.CertificatePEM {
		status.CleanupOnly = true
	} else if stage != nil {
		status.Pending = true
		_, err = stage.replacement(leaf)
	}
	return status, err
}

// RenewCertificate serializes the two mTLS exchanges with all credential writes.
// The active credential remains untouched until the server confirms this exact leaf.
func (c *Client) RenewCertificate(ctx context.Context, store *CredentialStore) (CertificateStatus, error) {
	base, err := normalizeControlPlaneIdentity(c.baseURL)
	if err != nil || !strings.HasPrefix(base, "https://") || strings.ContainsAny(base, "?#") {
		return CertificateStatus{}, errors.New("fleetclient: set -url to the HTTPS fleet endpoint without credentials, query, or fragment")
	}
	lock, err := store.lockCredentials()
	if err != nil {
		return CertificateStatus{}, err
	}
	defer func() { _ = lock.Close() }()
	cred, ok := store.Load()
	if !ok || cred.CertificatePEM == "" {
		return CertificateStatus{}, errors.New("fleetclient: renewal needs an enrolled client certificate, check the state directory")
	}
	current, err := clientLeaf(cred.CertificatePEM, cred.AgentID)
	if err != nil {
		return CertificateStatus{}, err
	}
	status := CertificateStatus{NotBefore: current.NotBefore, NotAfter: current.NotAfter}
	stage, err := store.readPending()
	if err != nil {
		return status, err
	}
	key, err := store.LoadPrivateKey()
	if err != nil {
		return status, errors.New("fleetclient: cannot read the enrolled key, check state directory permissions")
	}
	// Keep the guarded dialer and redirect policy. ActivateCredential clones the
	// transport for each leaf, so activation cannot reuse the old TLS connection.
	h := *c.http
	session := Client{baseURL: base, http: &h}
	if stage != nil {
		if stage.ControlPlane != base {
			return status, errors.New("fleetclient: staged certificate belongs to another fleet URL, retry with the original -url")
		}
		if err := syncStateDirectory(store.dir); err != nil {
			return status, errRenewalPending
		}
		if stage.CertificatePEM == cred.CertificatePEM {
			// The prior process completed promotion but was interrupted during cleanup.
			if stage.PreviousFingerprint != current.Subject.SerialNumber {
				return status, errInvalidRenewal
			}
			if err := session.ActivateCredential(cred, key); err != nil {
				return status, err
			}
			status.CleanupOnly = true
			return status, store.finishRenewal()
		}
		status.Pending = true
	} else {
		if err := session.ActivateCredential(cred, key); err != nil {
			return status, err
		}
		stage = &pendingCertificate{PreviousFingerprint: fleetagent.CertFingerprint(current.Raw), ControlPlane: base}
		var prepared struct {
			CertificatePEM string `json:"certificate_pem"`
		}
		err := session.do(ctx, http.MethodPost, "/api/v1/fleet/certificate/prepare", "", struct{}{}, &prepared)
		h.CloseIdleConnections()
		if err != nil {
			if code, _, ok := HTTPStatus(err); ok {
				return status, fmt.Errorf("fleetclient: certificate preparation failed (HTTP %d), check fleet access and retry before expiry", code)
			}
			return status, errors.New("fleetclient: certificate preparation unavailable, check the connection and retry before expiry")
		}
		stage.CertificatePEM = prepared.CertificatePEM
	}
	next, err := stage.replacement(current)
	if err != nil {
		return status, err
	}
	replacement := cred
	replacement.CertificatePEM = stage.CertificatePEM
	if err := session.ActivateCredential(replacement, key); err != nil {
		return status, err
	}
	defer h.CloseIdleConnections()
	if !status.Pending {
		if err := store.writeState(store.renewalPath(), stage); err != nil {
			return status, errors.New("fleetclient: cannot stage replacement, check state directory storage and retry")
		}
		status.Pending = true
	}
	var confirmed struct {
		Fingerprint string `json:"fingerprint"`
	}
	body := map[string]string{"previous_certificate_pem": cred.CertificatePEM}
	err = session.do(ctx, http.MethodPost, "/api/v1/fleet/certificate/activate", "", body, &confirmed)
	if code, _, ok := HTTPStatus(err); ok && code >= 400 && code < 500 && code != http.StatusTooManyRequests && code != http.StatusRequestTimeout {
		return status, fmt.Errorf("fleetclient: activation rejected (HTTP %d), preserve the pending certificate and request operator intervention", code)
	}
	if err != nil || confirmed.Fingerprint != fleetagent.CertFingerprint(next.Raw) {
		return status, errRenewalPending
	}
	if err := store.writeState(store.credentialPath(), replacement); err != nil {
		return status, errors.New("fleetclient: certificate accepted but local promotion incomplete, check storage and retry -renew-certificate")
	}
	return CertificateStatus{NotBefore: next.NotBefore, NotAfter: next.NotAfter}, store.finishRenewal()
}

func (s *CredentialStore) finishRenewal() error {
	if os.Remove(s.renewalPath()) != nil {
		return errors.New("fleetclient: certificate installed, check state directory permissions and retry -renew-certificate to clear the completed attempt")
	}
	return nil
}
