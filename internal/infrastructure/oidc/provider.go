// Package oidc provides the OpenID Connect protocol boundary for Synapse's browser BFF.
package oidc

import (
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	"github.com/KKloudTarus/synapse-ce/internal/domain/authz"
	"github.com/KKloudTarus/synapse-ce/internal/domain/user"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.OIDCProvider = (*Provider)(nil)
var _ ports.OIDCAuthentication = (*Provider)(nil)

// Config is an exact, operator-approved OIDC connection. ConnectionRevision is
// carried by callers that persist connection revisions; this adapter never
// selects a provider or derives an issuer from untrusted request input.
type Config struct {
	Issuer              string
	ClientID            string
	ClientSecret        string
	RedirectURL         string
	Auth0OrganizationID string
	EntraDiscoveryMode  string
	ConnectionRevision  int64
}

type providerState struct {
	verifier *coreoidc.IDTokenVerifier
	oauth    oauth2.Config
}

const (
	unknownKeyRefreshCooldown = 5 * time.Second
	discoveryFailureCooldown  = 5 * time.Second
	discoveryTimeout          = 15 * time.Second
)

// Provider discovers metadata only when it is first used. A provider outage
// therefore cannot prevent API startup.
type Provider struct {
	issuer string
	cfg    Config
	client *http.Client
	mu     sync.Mutex
	state  *providerState
	now    func() time.Time

	discovery         chan struct{}
	discoveryErr      error
	nextDiscoveryTime time.Time
	discoveryTimeout  time.Duration
}

// New validates a fixed connection without doing I/O. Discovery is deliberately lazy.
func New(_ context.Context, cfg Config) (*Provider, error) {
	issuer, err := httpsIssuer(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.ClientID) == "" || strings.TrimSpace(cfg.ClientSecret) == "" || strings.TrimSpace(cfg.RedirectURL) == "" {
		return nil, fmt.Errorf("OIDC client id, client secret, and redirect URL are required")
	}
	if _, err := httpsEndpoint(cfg.RedirectURL); err != nil {
		return nil, fmt.Errorf("OIDC redirect URL: %w", err)
	}
	if err := ports.ValidateAuth0OrganizationID(cfg.Auth0OrganizationID); err != nil {
		return nil, err
	}
	if err := ports.ValidateEntraSettings(issuer, cfg.EntraDiscoveryMode, cfg.Auth0OrganizationID); err != nil {
		return nil, err
	}
	return newProvider(cfg, issuer, newSafeClient()), nil
}

// newProvider is an unexported conformance-test seam. Production construction
// always uses newSafeClient, which forbids loopback and private destinations.
func newProvider(cfg Config, issuer string, client *http.Client) *Provider {
	return &Provider{issuer: issuer, cfg: cfg, client: client, now: time.Now, discoveryTimeout: discoveryTimeout}
}

func (p *Provider) ensure(ctx context.Context) (*providerState, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p.mu.Lock()
		if p.state != nil {
			state := p.state
			p.mu.Unlock()
			return state, nil
		}
		if p.now().Before(p.nextDiscoveryTime) {
			err := p.discoveryErr
			p.mu.Unlock()
			return nil, fmt.Errorf("OIDC discovery is cooling down: %w", err)
		}
		if wait := p.discovery; wait != nil {
			p.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-wait:
				continue
			}
		}
		wait := make(chan struct{})
		p.discovery = wait
		p.mu.Unlock()
		// Discovery owns a bounded context rather than the initiating request context. A canceled
		// caller stops waiting immediately, while its shared request still ends at this deadline.
		go p.discoverAsync(wait)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	}
}

func (p *Provider) discoverAsync(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), p.discoveryTimeout)
	state, err := p.discover(coreoidc.ClientContext(ctx, p.client))
	cancel()
	p.mu.Lock()
	if err == nil {
		p.state = state
		p.discoveryErr = nil
		p.nextDiscoveryTime = time.Time{}
	} else {
		p.discoveryErr = err
		p.nextDiscoveryTime = p.now().Add(discoveryFailureCooldown)
	}
	p.discovery = nil
	close(done)
	p.mu.Unlock()
}

func (p *Provider) discover(ctx context.Context) (*providerState, error) {
	discoveryIssuer := p.issuer
	if p.cfg.EntraDiscoveryMode != "" {
		discoveryIssuer = "https://login.microsoftonline.com/" + p.cfg.EntraDiscoveryMode + "/v2.0"
		ctx = coreoidc.InsecureIssuerURLContext(ctx, "https://login.microsoftonline.com/{tenantid}/v2.0")
	}
	provider, err := coreoidc.NewProvider(ctx, discoveryIssuer)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC issuer: %w", err)
	}
	var metadata struct {
		Issuer                        string          `json:"issuer"`
		AuthorizationEndpoint         string          `json:"authorization_endpoint"`
		TokenEndpoint                 string          `json:"token_endpoint"`
		JWKSURI                       string          `json:"jwks_uri"`
		CodeChallengeMethodsSupported json.RawMessage `json:"code_challenge_methods_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("decode OIDC discovery: %w", err)
	}
	expectedIssuer := p.issuer
	if p.cfg.EntraDiscoveryMode != "" {
		expectedIssuer = "https://login.microsoftonline.com/{tenantid}/v2.0"
	}
	if metadata.Issuer != expectedIssuer {
		return nil, fmt.Errorf("OIDC discovery issuer mismatch")
	}
	if _, err := httpsEndpoint(metadata.AuthorizationEndpoint); err != nil {
		return nil, fmt.Errorf("OIDC authorization endpoint: %w", err)
	}
	if _, err := httpsEndpoint(metadata.TokenEndpoint); err != nil {
		return nil, fmt.Errorf("OIDC token endpoint: %w", err)
	}
	if _, err := httpsEndpoint(metadata.JWKSURI); err != nil {
		return nil, fmt.Errorf("OIDC JWKS endpoint: %w", err)
	}
	entraTenant, isEntra := ports.EntraDirectoryID(p.issuer)
	metadataEntra := false
	if isEntra {
		endpointTenant := entraTenant
		if p.cfg.EntraDiscoveryMode != "" {
			endpointTenant = p.cfg.EntraDiscoveryMode
		}
		base := "https://login.microsoftonline.com/" + endpointTenant
		metadataEntra = metadata.AuthorizationEndpoint == base+"/oauth2/v2.0/authorize" && metadata.TokenEndpoint == base+"/oauth2/v2.0/token" && metadata.JWKSURI == base+"/discovery/v2.0/keys"
		if !metadataEntra {
			return nil, fmt.Errorf("OIDC Entra endpoints mismatch")
		}
	}
	var challengeMethods []string
	if len(metadata.CodeChallengeMethodsSupported) > 0 {
		if err := json.Unmarshal(metadata.CodeChallengeMethodsSupported, &challengeMethods); err != nil {
			return nil, fmt.Errorf("decode OIDC PKCE methods: %w", err)
		}
	}
	if !supportsS256(challengeMethods) && !(len(metadata.CodeChallengeMethodsSupported) == 0 && metadataEntra) {
		return nil, fmt.Errorf("OIDC provider does not advertise PKCE S256 support")
	}
	keys := &boundedKeySet{client: p.client, url: metadata.JWKSURI, now: p.now, cooldown: unknownKeyRefreshCooldown}
	endpoint := provider.Endpoint()
	if isEntra {
		keys.entraIssuer = p.issuer
		if p.cfg.EntraDiscoveryMode != "" {
			base := "https://login.microsoftonline.com/" + entraTenant
			endpoint.AuthURL = base + "/oauth2/v2.0/authorize"
			endpoint.TokenURL = base + "/oauth2/v2.0/token"
		}
	}
	return &providerState{verifier: coreoidc.NewVerifier(p.issuer, keys, &coreoidc.Config{ClientID: p.cfg.ClientID}), oauth: oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, RedirectURL: p.cfg.RedirectURL, Endpoint: endpoint, Scopes: []string{coreoidc.ScopeOpenID, "profile", "email"}}}, nil
}

// boundedKeySet coalesces metadata refreshes, never token verification results. Every
// token is verified independently against a bounded key snapshot. All cache misses,
// including invalid signatures with a known kid, share the refresh cooldown.
type boundedKeySet struct {
	client             *http.Client
	url                string
	now                func() time.Time
	cooldown           time.Duration
	entraIssuer        string
	mu                 sync.Mutex
	nextUnknownRefresh time.Time
	keys               []jose.JSONWebKey
	refresh            singleflight.Group
}

func (k *boundedKeySet) VerifySignature(ctx context.Context, rawIDToken string) ([]byte, error) {
	kid, err := tokenKeyID(rawIDToken)
	if err != nil {
		return nil, err
	}
	if payload, err := k.verifyCached(ctx, kid, rawIDToken); err == nil {
		return payload, nil
	}
	refreshed := k.refresh.DoChan("jwks", func() (any, error) {
		k.mu.Lock()
		now := k.now()
		if now.Before(k.nextUnknownRefresh) {
			k.mu.Unlock()
			return nil, fmt.Errorf("OIDC unknown key refresh is cooling down")
		}
		k.nextUnknownRefresh = now.Add(k.cooldown)
		k.mu.Unlock()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
		if err != nil {
			return nil, err
		}
		response, err := k.client.Do(request)
		if err != nil {
			return nil, fmt.Errorf("fetch OIDC signing keys: %w", err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("OIDC signing keys returned status %d", response.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maxOIDCResponseBytes+1))
		if err != nil || int64(len(body)) > maxOIDCResponseBytes {
			return nil, fmt.Errorf("OIDC signing key response is unavailable or too large")
		}
		var set struct {
			Keys []json.RawMessage `json:"keys"`
		}
		if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) == 0 || len(set.Keys) > 64 {
			return nil, fmt.Errorf("OIDC signing key set is invalid or exceeds 64 keys")
		}
		keys := make([]jose.JSONWebKey, 0, len(set.Keys))
		for _, raw := range set.Keys {
			if k.entraIssuer != "" {
				var metadata struct {
					Issuer json.RawMessage `json:"issuer"`
				}
				var issuer string
				if json.Unmarshal(raw, &metadata) != nil || json.Unmarshal(metadata.Issuer, &issuer) != nil || (issuer != k.entraIssuer && issuer != "https://login.microsoftonline.com/{tenantid}/v2.0") {
					continue
				}
			}
			var key jose.JSONWebKey
			if err := json.Unmarshal(raw, &key); err != nil || !key.IsPublic() || !key.Valid() || len(key.KeyID) > 256 {
				return nil, fmt.Errorf("OIDC signing key set contains an invalid public key")
			}
			keys = append(keys, key)
		}
		k.mu.Lock()
		k.keys = keys
		k.mu.Unlock()
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-refreshed:
		if result.Err != nil {
			// Another caller's refresh may have landed between this caller's cache miss and its own
			// attempt, which then found the cooldown running. The cache is checked again: it only
			// verifies against keys already fetched, so it cannot let an unknown key through.
			if payload, err := k.verifyCached(ctx, kid, rawIDToken); err == nil {
				return payload, nil
			}
			return nil, result.Err
		}
	}
	return k.verifyCached(ctx, kid, rawIDToken)
}

func (k *boundedKeySet) verifyCached(ctx context.Context, kid, raw string) ([]byte, error) {
	k.mu.Lock()
	var publicKeys []crypto.PublicKey
	for _, key := range k.keys {
		if key.KeyID == kid && (key.Use == "" || key.Use == "sig") {
			publicKeys = append(publicKeys, key.Key)
		}
	}
	k.mu.Unlock()
	return (&coreoidc.StaticKeySet{PublicKeys: publicKeys}).VerifySignature(ctx, raw)
}

func tokenKeyID(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("OIDC ID token is malformed")
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", fmt.Errorf("decode OIDC ID token header: %w", err)
	}
	var parsed struct {
		KeyID string `json:"kid"`
	}
	if err := json.Unmarshal(header, &parsed); err != nil || parsed.KeyID == "" || len(parsed.KeyID) > 256 {
		return "", fmt.Errorf("OIDC ID token has no key id")
	}
	return parsed.KeyID, nil
}

func supportsS256(methods []string) bool {
	for _, method := range methods {
		if method == "S256" {
			return true
		}
	}
	return false
}
func (p *Provider) GenerateVerifier() string { return oauth2.GenerateVerifier() }
func (p *Provider) AuthorizationURL(state, nonce, verifier string) (string, error) {
	return p.AuthorizationURLWithMaxAge(context.Background(), state, nonce, verifier, 0)
}

func (p *Provider) AuthorizationURLWithMaxAge(ctx context.Context, state, nonce, verifier string, maxAge time.Duration) (string, error) {
	if strings.TrimSpace(state) == "" || strings.TrimSpace(nonce) == "" || strings.TrimSpace(verifier) == "" || maxAge < 0 {
		return "", fmt.Errorf("OIDC state, nonce, PKCE verifier, and non-negative max age are required")
	}
	stateful, err := p.ensure(ctx)
	if err != nil {
		return "", err
	}
	opts := []oauth2.AuthCodeOption{coreoidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if p.cfg.Auth0OrganizationID != "" {
		opts = append(opts, oauth2.SetAuthURLParam("organization", p.cfg.Auth0OrganizationID))
	}
	if maxAge > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", strconv.FormatInt(int64(maxAge.Seconds()), 10)))
	}
	return stateful.oauth.AuthCodeURL(state, opts...), nil
}

func (p *Provider) ExchangeAndVerify(ctx context.Context, code, verifier, nonce string) (ports.OIDCIdentity, error) {
	return p.ExchangeAndVerifyWithMaxAge(ctx, code, verifier, nonce, 0)
}

func (p *Provider) ExchangeAndVerifyWithMaxAge(ctx context.Context, code, verifier, nonce string, maxAge time.Duration) (ports.OIDCIdentity, error) {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(verifier) == "" || strings.TrimSpace(nonce) == "" || maxAge < 0 {
		return ports.OIDCIdentity{}, fmt.Errorf("OIDC code, verifier, nonce, and non-negative max age are required")
	}
	stateful, err := p.ensure(ctx)
	if err != nil {
		return ports.OIDCIdentity{}, err
	}
	ctx = coreoidc.ClientContext(ctx, p.client)
	token, err := stateful.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		if tokenEndpointUnavailable(err) {
			return ports.OIDCIdentity{}, fmt.Errorf("%w: exchange OIDC authorization code: %w", authz.ErrAuthenticationUnavailable, err)
		}
		return ports.OIDCIdentity{}, fmt.Errorf("exchange OIDC authorization code: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return ports.OIDCIdentity{}, fmt.Errorf("OIDC token response has no ID token")
	}
	idToken, err := stateful.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return ports.OIDCIdentity{}, fmt.Errorf("verify OIDC ID token: %w", err)
	}
	var claims struct {
		Nonce               string          `json:"nonce"`
		AtHash              string          `json:"at_hash"`
		Email               string          `json:"email"`
		EmailVerified       json.RawMessage `json:"email_verified"`
		Name                string          `json:"name"`
		AuthTime            json.RawMessage `json:"auth_time"`
		AuthorizedParty     string          `json:"azp"`
		Auth0OrganizationID json.RawMessage `json:"org_id"`
		TenantID            json.RawMessage `json:"tid"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return ports.OIDCIdentity{}, fmt.Errorf("decode OIDC ID token claims: %w", err)
	}
	if claims.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 {
		return ports.OIDCIdentity{}, fmt.Errorf("OIDC nonce mismatch")
	}
	if claims.AtHash != "" {
		if err := idToken.VerifyAccessToken(token.AccessToken); err != nil {
			return ports.OIDCIdentity{}, fmt.Errorf("verify OIDC access-token hash: %w", err)
		}
	}
	if idToken.Issuer != p.issuer || strings.TrimSpace(idToken.Subject) == "" {
		return ports.OIDCIdentity{}, fmt.Errorf("OIDC issuer or subject is invalid")
	}
	if expected, ok := ports.EntraDirectoryID(p.issuer); ok {
		var actual string
		if err := json.Unmarshal(claims.TenantID, &actual); err != nil || actual != expected {
			return ports.OIDCIdentity{}, fmt.Errorf("OIDC Entra tid does not match the configured directory")
		}
	}
	if err := verifyAuthorizedParty(idToken.Audience, claims.AuthorizedParty, p.cfg.ClientID); err != nil {
		return ports.OIDCIdentity{}, err
	}
	if err := verifyAuth0OrganizationClaim(claims.Auth0OrganizationID, p.cfg.Auth0OrganizationID); err != nil {
		return ports.OIDCIdentity{}, err
	}
	email, verifiedEmail, err := verifiedEmailClaim(claims.Email, claims.EmailVerified)
	if err != nil {
		return ports.OIDCIdentity{}, err
	}
	authenticatedAt, err := verifiedAuthTime(claims.AuthTime, p.now().UTC(), maxAge)
	if err != nil {
		return ports.OIDCIdentity{}, err
	}
	return ports.OIDCIdentity{Issuer: idToken.Issuer, Subject: idToken.Subject, Email: email, EmailVerified: verifiedEmail, Name: boundedName(claims.Name), AuthenticatedAt: authenticatedAt}, nil
}

// tokenEndpointUnavailable recognizes a transient OAuth token-endpoint failure without
// turning protocol denials (such as invalid_grant or invalid_client) into retryable errors.
func tokenEndpointUnavailable(err error) bool {
	var retrieve *oauth2.RetrieveError
	return errors.As(err, &retrieve) && retrieve.Response != nil && retrieve.Response.StatusCode >= http.StatusInternalServerError && retrieve.Response.StatusCode < 600
}

func verifyAuthorizedParty(audience []string, authorizedParty, clientID string) error {
	if len(audience) > 1 && authorizedParty != clientID {
		return fmt.Errorf("OIDC azp must identify this client for a multi-audience token")
	}
	if authorizedParty != "" && authorizedParty != clientID {
		return fmt.Errorf("OIDC azp does not identify this client")
	}
	return nil
}

func verifyAuth0OrganizationClaim(raw json.RawMessage, expected string) error {
	if expected == "" {
		if len(raw) == 0 {
			return nil
		}
		return fmt.Errorf("OIDC token has an unsolicited org_id claim")
	}
	if len(raw) == 0 {
		return fmt.Errorf("OIDC token is missing required org_id claim")
	}
	var actual string
	if err := json.Unmarshal(raw, &actual); err != nil || actual == "" {
		return fmt.Errorf("OIDC org_id claim must be a non-empty string")
	}
	if err := ports.ValidateAuth0OrganizationID(actual); err != nil {
		return fmt.Errorf("OIDC org_id claim is malformed: %w", err)
	}
	if actual != expected {
		return fmt.Errorf("OIDC org_id claim does not match the configured organization")
	}
	return nil
}

func verifiedAuthTime(raw json.RawMessage, now time.Time, maxAge time.Duration) (time.Time, error) {
	if maxAge == 0 {
		return time.Time{}, nil
	}
	var seconds json.Number
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&seconds); err != nil {
		return time.Time{}, fmt.Errorf("OIDC auth_time is required and must be numeric")
	}
	unix, err := seconds.Int64()
	if err != nil {
		return time.Time{}, fmt.Errorf("OIDC auth_time is required and must be integral seconds")
	}
	authenticatedAt := time.Unix(unix, 0).UTC()
	if authenticatedAt.After(now) || now.Sub(authenticatedAt) >= maxAge {
		return time.Time{}, fmt.Errorf("OIDC auth_time is missing, future, or stale")
	}
	return authenticatedAt, nil
}

const maxDisplayNameBytes = 256

func boundedName(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > maxDisplayNameBytes {
		return ""
	}
	return value
}

func verifiedEmailClaim(email string, claim json.RawMessage) (string, bool, error) {
	if string(claim) != "true" {
		return "", false, nil
	}
	address, err := user.NormalizeContactEmail(email)
	if err != nil {
		return "", false, fmt.Errorf("OIDC verified email is invalid: %w", err)
	}
	return address, true, nil
}

func NormalizeIssuer(value string) (string, error) { return httpsIssuer(value) }
func httpsIssuer(value string) (string, error) {
	u, err := httpsEndpoint(value)
	if err != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("OIDC issuer must be an absolute HTTPS URL without query or fragment")
	}
	return u.String(), nil
}
func httpsEndpoint(value string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return nil, fmt.Errorf("must be an absolute HTTPS URL")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("has an invalid port")
		}
	}
	return u, nil
}
