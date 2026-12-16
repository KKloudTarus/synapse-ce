package fleetclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
)

// ValidateControlPlaneURL refuses a cleartext control-plane URL so the bearer credential cannot
// traverse plaintext HTTP. http is allowed only for a loopback host (local development/testing).
// Shared by every agent binary so the transport-security rule is enforced identically.
func ValidateControlPlaneURL(raw string) error {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid control-plane URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("refusing cleartext http:// control-plane URL %q (the agent token would traverse plaintext); use https, or a loopback host for local testing", raw)
	default:
		return fmt.Errorf("unsupported control-plane URL scheme %q (want https)", u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// Credential is a persisted agent identity. Token is a secret: the file is written 0600 and its
// contents are never logged. AssetID is the last canonical binding returned by the control plane's
// host-inventory reconciliation; the agent never derives it from its name or AgentID.
type Credential struct {
	AgentID        string `json:"agent_id"`
	Token          string `json:"token"`
	CertificatePEM string `json:"certificate_pem,omitempty"`
	// AssetID is this enrolled agent's immutable primary telemetry host binding.
	AssetID string `json:"asset_id,omitempty"`
	// ResponseObserverAssetID is a server-assigned secondary target for bounded
	// response-observation telemetry. It never replaces AssetID.
	ResponseObserverAssetID string `json:"response_observer_asset_id,omitempty"`
}

// CredentialStore persists an agent credential + private key under a state directory. It is shared by
// every agent binary so the security-sensitive persistence (0600, chmod on rewrite) lives in one place.
type CredentialStore struct{ dir string }

// NewCredentialStore returns a store rooted at dir.
func NewCredentialStore(dir string) *CredentialStore { return &CredentialStore{dir: dir} }

func (s *CredentialStore) credentialPath() string { return filepath.Join(s.dir, "credential.json") }
func (s *CredentialStore) keyPath() string        { return filepath.Join(s.dir, "agent.key") }

// LoadPrivateKey reads the enrolled agent's private key for client-certificate authentication.
func (s *CredentialStore) LoadPrivateKey() ([]byte, error) {
	b, err := os.ReadFile(s.keyPath())
	if err != nil {
		return nil, fmt.Errorf("fleetclient: read enrolled private key: %w", err)
	}
	return b, nil
}

// Load returns a stored credential, or ok=false when none is present/usable.
func (s *CredentialStore) Load() (Credential, bool) {
	b, err := os.ReadFile(s.credentialPath())
	if err != nil {
		return Credential{}, false
	}
	var c Credential
	if err := json.Unmarshal(b, &c); err != nil || c.Token == "" {
		return Credential{}, false
	}
	return c, true
}

// Persist writes the credential (and the private key, when supplied) with 0600 permissions.
func (s *CredentialStore) Persist(cred Credential, keyPEM []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}
	lock, err := s.lockCredentials()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	// Inventory and observer loops can still hold the pre-renewal credential.
	if active, ok := s.Load(); ok {
		if active.AgentID != cred.AgentID || active.Token != cred.Token || active.CertificatePEM != cred.CertificatePEM {
			return errors.New("fleetclient: credential changed, restart the agent before updating bindings")
		}
	} else if _, err := os.Lstat(s.credentialPath()); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("fleetclient: stored credential unreadable, operator intervention required")
	}
	if len(keyPEM) > 0 {
		if err := WriteSecret(s.keyPath(), keyPEM, 0o600); err != nil {
			return fmt.Errorf("write key: %w", err)
		}
	}
	return s.writeState(s.credentialPath(), cred)
}

// Lock a stable file across renames. The OS releases ownership on close or process exit.
func (s *CredentialStore) lockCredentials() (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(s.dir, "credential.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, errors.New("fleetclient: cannot open credential lock, check the state directory and permissions")
	}
	if err := lockCredentialFile(f); err != nil {
		_ = f.Close()
		return nil, errors.New("fleetclient: cannot lock credential, stop other writers and retry")
	}
	return f, nil
}

func (s *CredentialStore) writeState(path string, state any) error {
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal credential: %w", err)
	}
	f, err := os.CreateTemp(s.dir, ".credential-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err = protectSecret(f.Name(), 0o600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := replaceStateFile(f.Name(), path); err != nil {
		return err
	}
	return syncStateDirectory(s.dir)
}

// PersistAssetBinding updates only the server-reconciled canonical asset while retaining
// all credential material. A missing identity/asset fails closed rather than persisting an
// unusable telemetry attribution.
func (s *CredentialStore) PersistAssetBinding(cred Credential, assetID string) (Credential, error) {
	assetID = strings.TrimSpace(assetID)
	if strings.TrimSpace(cred.AgentID) == "" || cred.Token == "" || assetID == "" {
		return Credential{}, errors.New("fleetclient: canonical asset binding is incomplete")
	}
	cred.AssetID = assetID
	if err := s.Persist(cred, nil); err != nil {
		return Credential{}, err
	}
	return cred, nil
}

// PersistResponseObserverAssetBinding records a server-assigned observation target without altering
// the agent's primary telemetry host identity.
func (s *CredentialStore) PersistResponseObserverAssetBinding(cred Credential, assetID string) (Credential, error) {
	assetID = strings.TrimSpace(assetID)
	if strings.TrimSpace(cred.AgentID) == "" || cred.Token == "" || assetID == "" {
		return Credential{}, errors.New("fleetclient: response observer asset binding is incomplete")
	}
	cred.ResponseObserverAssetID = assetID
	if err := s.Persist(cred, nil); err != nil {
		return Credential{}, err
	}
	return cred, nil
}

// WriteSecret writes secret material and enforces the mode even if the file pre-existed with looser
// permissions (os.WriteFile applies the mode only on create). The explicit Chmod closes the window
// where a pre-seeded, world-readable file would keep its old mode after a rewrite. Exported so agent
// binaries reuse it for their own on-disk secrets (e.g. a buffered inventory) rather than duplicating it.
func WriteSecret(path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	return protectSecret(path, mode)
}

func protectSecret(path string, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	if !fssecurity.UnixModeEnforced() {
		// Windows does not implement Unix permission bits: os.Chmod only toggles the read-only
		// attribute, so the mode above is NOT the protection it looks like. Verifying it here would
		// fail on a platform where the guarantee simply does not exist, and asserting it anyway would
		// be worse — it would read as "the credential is 0600" when nothing enforces that.
		//
		// What actually protects the credential on Windows is the ACL on the state directory. That is
		// a real gap, not a rounding error: see docs/guide/fleet-agent-packaging.md.
		return nil
	}
	// On Unix the mode is a real guarantee, so it is CHECKED rather than assumed. A umask, an
	// overlay filesystem or a pre-existing file can all leave a credential more permissive than the
	// mode we asked for, and a silently-wrong permission on a bearer credential is exactly the kind
	// of thing nobody notices until it matters.
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if got := info.Mode().Perm(); got != mode.Perm() {
		return fmt.Errorf("fleetclient: %s has mode %v, want %v (the credential is not protected)", path, got, mode.Perm())
	}
	return nil
}

// ReadEnrolTokenFile reads a one-time enrolment token from path, treating an ABSENT file as "no token
// supplied" rather than as an error.
//
// The distinction is the whole point. An enrolment token is consumed on first use, after which the
// agent holds a long-lived credential and the token is dead weight — so an operator deleting the
// consumed secret is doing the right thing. If a missing file were fatal, that correct hygiene would
// mean the agent could never restart, which is how a Kubernetes deployment ends up unable to come back
// after its Secret is cleaned up. EnsureEnrolled already decides correctly from here: a stored
// credential wins, and only "no credential AND no token" is an error.
//
// Every OTHER read failure stays an error. A file that exists but cannot be read — wrong mode, a
// directory, a broken mount — is a misconfiguration, and silently treating it as "no token" would
// convert it into a confusing enrolment failure somewhere further away.
func ReadEnrolTokenFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("fleetclient: read enrolment token file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// Enroller is the subset of the client EnsureEnrolled needs; *Client satisfies it, and an agent's
// test fake can too.
type Enroller interface {
	Enrol(ctx context.Context, enrolToken string, req EnrolRequest) (EnrolResponse, error)
	ActivateCredential(cred Credential, keyPEM []byte) error
}

// EnsureEnrolled returns a stored credential, or on first run generates a P-256 key + CSR, enrols via
// e using enrolToken, and persists the result. req carries the agent's name/platform/version/
// capabilities; its CSRPEM is filled in here (the private key never leaves the host — only the CSR is
// sent). It errors when there is neither a stored credential nor an enrolment token.
func EnsureEnrolled(ctx context.Context, e Enroller, store *CredentialStore, enrolToken string, req EnrolRequest) (Credential, error) {
	cred, ok := store.Load()
	pending, err := store.readPending()
	if err != nil {
		return Credential{}, err
	}
	if pending != nil {
		if !ok {
			return Credential{}, errInvalidRenewal
		}
		if pending.CertificatePEM != cred.CertificatePEM {
			if _, err := store.CertificateStatus(); err != nil {
				return Credential{}, err
			}
			return Credential{}, errRenewalPending
		}
	}
	if ok {
		var keyPEM []byte
		if cred.CertificatePEM != "" {
			var err error
			keyPEM, err = store.LoadPrivateKey()
			if err != nil {
				return Credential{}, err
			}
		}
		if err := e.ActivateCredential(cred, keyPEM); err != nil {
			return Credential{}, err
		}
		return cred, nil
	}
	if _, err := os.Lstat(store.credentialPath()); !errors.Is(err, fs.ErrNotExist) {
		return Credential{}, errors.New("fleetclient: stored credential unreadable, operator intervention required")
	}
	if enrolToken == "" {
		return Credential{}, errors.New("fleetclient: no stored credential and no enrolment token provided")
	}
	csrPEM, keyPEM, err := GenerateKeyAndCSR(req.Name)
	if err != nil {
		return Credential{}, err
	}
	req.CSRPEM = string(csrPEM)
	resp, err := e.Enrol(ctx, enrolToken, req)
	if err != nil {
		return Credential{}, fmt.Errorf("fleetclient: enrol: %w", err)
	}
	cred = Credential{AgentID: resp.AgentID, Token: resp.Token, CertificatePEM: resp.CertificatePEM}
	if err := store.Persist(cred, keyPEM); err != nil {
		return Credential{}, err
	}
	if err := e.ActivateCredential(cred, keyPEM); err != nil {
		return Credential{}, err
	}
	return cred, nil
}
