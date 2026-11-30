package ownsbom

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/safehttp"
)

// A CI runner is the ordinary place a scan happens, and it has neither ~/.m2 nor mvn. Reading the local Maven
// repository closes the gap on a developer's machine; on a clean runner there is nothing to read, so a Spring
// project's tree resolves to almost nothing while a scanner that fetches POMs over HTTP resolves it fully.
// This file fetches them.
//
// It is deliberately NOT a general HTTP client for a scanner. A pom.xml is untrusted input that can name any
// URL, so every fetch is constrained:
//
//   - https only, and the resolved address must be public. A pom pointing at 169.254.169.254, a loopback
//     port or an RFC 1918 host would otherwise turn the scanner into an SSRF probe of the network it runs in.
//     SYNAPSE_MAVEN_ALLOW_PRIVATE_REPOS re-admits private addresses for an operator scanning their own code
//     against their own internal repository, which is a decision only they can make.
//   - Only the SCANNED PROJECT's <repositories> are honoured, never one declared by a third-party
//     dependency. Modern Maven discourages the latter for the same reason.
//   - A missing POM is remembered. Re-requesting a coordinate that does not exist is what earns a rate-limit
//     block: measured against a live estate, Trivy asked Maven Central for the same internal artifact once
//     per module, was answered 429 with Retry-After 1800, and lost every subsequent repository's scan to it.
//   - A 429 stops fetching from that host for the rest of the scan. It is never fatal and never sleeps.
//   - Every fetch is bounded in size, time and count, and what it returns is cached on disk so a second scan
//     needs no network at all.
//
// No credentials are ever sent, so a repository that requires authentication yields a warning and nothing
// else.
//
// Mirrors from the operator's settings.xml (maven_settings.go) replace a repository's URL the way Maven
// replaces it: a mirrored repository is fetched from the mirror only, with no fallback to the original, which
// is what an egress policy that routes every fetch through an internal proxy expects. The mirror URL is held
// to the same https and address policy as any other repository.

const (
	maxRemotePOMBytes    = 2 << 20          // one .pom is small; the same cap the local reader uses
	remotePOMTimeout     = 15 * time.Second // per request
	maxRemotePOMRequests = 4000             // total requests for one project resolution
	maxRemoteRedirects   = 3
)

// mavenCentralURL is always an allowed repository: it is where an artifact lives unless the project says
// otherwise, and it is the one host a scan may assume.
const mavenCentralURL = "https://repo.maven.apache.org/maven2"

// DefaultPOMCacheDir is where fetched POMs are kept so a second scan of the same project needs no network.
// SYNAPSE_MAVEN_POM_CACHE overrides it; an unavailable cache directory disables caching without disabling
// fetching, because the cache is an optimisation and never a requirement.
func DefaultPOMCacheDir() string {
	if dir := strings.TrimSpace(os.Getenv("SYNAPSE_MAVEN_POM_CACHE")); dir != "" {
		return dir
	}
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		return ""
	}
	return filepath.Join(base, "synapse", "maven-poms")
}

// POMFetcher retrieves a Maven POM by coordinate. It returns ok=false for anything it could not fetch, which
// costs that subtree and never the scan.
type POMFetcher interface {
	// FetchPOM returns the POM bytes for the coordinate, trying each repository in order.
	FetchPOM(ctx context.Context, group, artifact, version string, repositories []MavenRepository) ([]byte, bool)
	// Warnings reports what the fetcher could not do, so an absent subtree is never silent.
	Warnings() []string
}

// HTTPPOMFetcher is the network POMFetcher. One instance serves one scan: its caches, request budget and
// rate-limit state are per-scan, which is what keeps a blocked host from being retried all day.
type HTTPPOMFetcher struct {
	client       *http.Client
	cacheDir     string
	allowPrivate bool
	// central is the repository tried after the project's own. It is a field so a test is hermetic: a suite
	// that reached the real Maven Central would be doing the very thing this file exists to stop.
	central string
	// validate is the transport and address policy applied to every repository URL. It is a field so a test
	// can admit the loopback address its own server listens on, which the production policy refuses on
	// purpose; nothing outside this package can replace it.
	validate func(*url.URL) error
	// mirrors are the operator's settings.xml mirrors, applied to every repository before a fetch.
	mirrors []mavenMirror

	mu        sync.Mutex
	requests  int
	missing   map[string]struct{} // coordinates a repository answered "not here": never asked twice
	blocked   map[string]string   // host -> why it stopped being used for this scan
	hostCheck map[string]error    // host -> address-policy verdict, memoised
	warned    map[string]struct{} // deduplicated warning text
	warnings  []string
	metadata  map[string]metadataEntry // "group:artifact|repositories" -> versions, for metadataTTL
}

// metadataEntry is one cached maven-metadata.xml answer. Metadata changes as artifacts are published, so it is
// kept in memory for a bounded time and never written to the on-disk POM cache, which holds immutable files.
type metadataEntry struct {
	versions []string
	ok       bool
	at       time.Time
}

// metadataTTL bounds how long a long-running server reuses one artifact's version list.
const metadataTTL = time.Hour

// maxRemoteMetadataBytes caps one maven-metadata.xml. Artifacts with thousands of releases stay well under it.
const maxRemoteMetadataBytes = 4 << 20

// NewHTTPPOMFetcher builds a fetcher for one scan. cacheDir is where fetched POMs are written so a re-scan is
// offline; an empty cacheDir disables the on-disk cache without disabling fetching.
func NewHTTPPOMFetcher(cacheDir string) *HTTPPOMFetcher {
	allowPrivate := allowPrivateMavenRepos()
	f := newPOMFetcher(cacheDir, allowPrivate, mavenPolicy(allowPrivate))
	settings, warning := operatorMavenSettings()
	f.mirrors = usableMirrors(settings.Mirrors.Mirror)
	if warning != "" {
		f.warn(warning)
	}
	return f
}

// newPOMFetcher builds a fetcher against an explicit destination policy. Production always passes
// mavenPolicy. The policy is enforced inside the dialer, so unlike the validate seam a test cannot
// relax it after construction: a test whose own server listens on loopback passes one that admits it.
func newPOMFetcher(cacheDir string, allowPrivate bool, policy safehttp.Policy) *HTTPPOMFetcher {
	f := &HTTPPOMFetcher{
		client: &http.Client{
			Timeout: remotePOMTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= maxRemoteRedirects {
					return errors.New("too many redirects")
				}
				// A redirect is a second chance to reach somewhere private, so it is checked like the first.
				return validateRepositoryURL(req.URL, allowPrivate)
			},
			// The address policy is enforced by the dialer, on the address it actually dials.
			// validateRepositoryURL resolves the host to produce a clear refusal before the request
			// is built, but that answer and the transport's own lookup are two independent
			// resolutions: a host under the pom author's control can answer public for the check
			// and private for the dial. net/http's default transport also honours HTTP_PROXY and
			// HTTPS_PROXY, which would send the request somewhere the policy never saw.
			Transport: &http.Transport{
				Proxy:                 nil,
				ForceAttemptHTTP2:     true,
				DialContext:           safehttp.NewDialer(policy, 0).DialContext,
				IdleConnTimeout:       30 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: remotePOMTimeout,
				MaxIdleConns:          16,
				MaxIdleConnsPerHost:   4,
				MaxConnsPerHost:       8,
			},
		},
		cacheDir:     cacheDir,
		allowPrivate: allowPrivate,
		central:      mavenCentralURL,
		missing:      map[string]struct{}{},
		blocked:      map[string]string{},
		hostCheck:    map[string]error{},
		warned:       map[string]struct{}{},
		metadata:     map[string]metadataEntry{},
	}
	f.validate = func(u *url.URL) error { return validateRepositoryURL(u, allowPrivate) }
	return f
}

// scanScopedFetcher is a fetcher whose per-scan state can be split from what is shared across scans.
type scanScopedFetcher interface {
	ForScan() POMFetcher
}

var _ scanScopedFetcher = (*HTTPPOMFetcher)(nil)

// ForScan returns the fetcher for one scan. It shares the HTTP client, the address policy, the mirrors and the
// on-disk cache, and starts with its own request budget, negative cache, host verdicts, metadata and warnings.
// A long-running server builds one HTTPPOMFetcher at startup, so without this split one tenant's 404s, rate
// limits, exhausted budget and repository host names would carry into every later tenant's scan.
func (f *HTTPPOMFetcher) ForScan() POMFetcher {
	f.mu.Lock()
	base := append([]string(nil), f.warnings...)
	f.mu.Unlock()
	scan := &HTTPPOMFetcher{
		client:       f.client,
		cacheDir:     f.cacheDir,
		allowPrivate: f.allowPrivate,
		central:      f.central,
		validate:     f.validate,
		mirrors:      f.mirrors,
		missing:      map[string]struct{}{},
		blocked:      map[string]string{},
		hostCheck:    map[string]error{},
		warned:       map[string]struct{}{},
		metadata:     map[string]metadataEntry{},
	}
	for _, w := range base {
		scan.warn(w)
	}
	return scan
}

// allowPrivateMavenRepos reports whether a repository resolving to a private address may be used. It is off by
// default because a pom.xml is untrusted input; an operator scanning their own project against their own
// internal repository turns it on knowing what it admits.
func allowPrivateMavenRepos() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SYNAPSE_MAVEN_ALLOW_PRIVATE_REPOS"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// Warnings returns the deduplicated reasons the fetcher could not do its work.
func (f *HTTPPOMFetcher) Warnings() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.warnings...)
}

func (f *HTTPPOMFetcher) warn(text string) {
	text = clipNote(text)
	if _, seen := f.warned[text]; seen {
		return
	}
	if len(f.warnings) >= maxProducerNotes {
		return
	}
	f.warned[text] = struct{}{}
	f.warnings = append(f.warnings, text)
}

// FetchPOM tries each repository in order, then Maven Central, and returns the first POM it gets.
func (f *HTTPPOMFetcher) FetchPOM(ctx context.Context, group, artifact, version string, repositories []MavenRepository) ([]byte, bool) {
	if !validMavenCoordinate(group, artifact, version) {
		return nil, false
	}
	rel := pomRelativePath(group, artifact, version)
	if data, ok := f.readCache(rel); ok {
		return data, true
	}
	for _, repo := range f.repositoryOrder(repositories) {
		data, outcome := f.fetchFrom(ctx, repo, rel, maxRemotePOMBytes)
		if outcome == fetchOK {
			// The cache is keyed by coordinate and read before any repository, so only a POM from a repository
			// the operator chose (Central or a settings.xml mirror) is written. A repository a scanned pom.xml
			// declares could otherwise plant a POM every later scan reads.
			if f.operatorRepository(repo) {
				f.writeCache(rel, data)
			}
			return data, true
		}
	}
	return nil, false
}

// operatorRepository reports whether a repository URL is Central or one of the operator's mirrors.
func (f *HTTPPOMFetcher) operatorRepository(repo string) bool {
	repo = strings.TrimRight(strings.TrimSpace(repo), "/")
	if central := strings.TrimRight(strings.TrimSpace(f.central), "/"); central != "" && repo == central {
		return true
	}
	for _, m := range f.mirrors {
		if repo == m.URL {
			return true
		}
	}
	return false
}

// validMavenCoordinate admits a coordinate whose every segment is a plain Maven name. A coordinate comes from
// untrusted POM text and becomes a URL path and a file path, so a slash, a dot-segment, a query or fragment
// character, a percent escape or a control character would let it address something other than an artifact.
func validMavenCoordinate(parts ...string) bool {
	for _, p := range parts {
		if p == "" || len(p) > 256 || strings.Contains(p, "..") || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") {
			return false
		}
		for _, r := range p {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			case r == '.', r == '-', r == '_', r == '+':
			default:
				return false
			}
		}
	}
	return true
}

var _ MavenMetadataFetcher = (*HTTPPOMFetcher)(nil)

// FetchVersions reads <versioning><versions> from maven-metadata.xml in every repository, in the same order
// and through the same mirrors and policy as a POM fetch, and returns the union, which is the candidate set
// Maven's range resolver uses. ok=true when at least one repository returned parseable metadata; a repository
// that could not be asked is stated as a warning and makes the answer incomplete.
func (f *HTTPPOMFetcher) FetchVersions(ctx context.Context, group, artifact string, repositories []MavenRepository) ([]string, bool, bool) {
	if !validMavenCoordinate(group, artifact) {
		return nil, false, false
	}
	order := f.repositoryOrder(repositories)
	key := group + ":" + artifact + "\x00" + strings.Join(order, "\x00")
	f.mu.Lock()
	if entry, ok := f.metadata[key]; ok && time.Since(entry.at) < metadataTTL {
		f.mu.Unlock()
		return append([]string(nil), entry.versions...), entry.ok, true
	}
	f.mu.Unlock()

	rel := strings.Join(append(strings.Split(group, "."), artifact, "maven-metadata.xml"), "/")
	seen := map[string]struct{}{}
	var versions []string
	answered, complete := false, true
	for _, repo := range order {
		data, outcome := f.fetchFrom(ctx, repo, rel, maxRemoteMetadataBytes)
		switch outcome {
		case fetchOK:
			listed, ok := parseMavenMetadataVersions(data)
			if !ok {
				continue
			}
			answered = true
			for _, v := range listed {
				if _, dup := seen[v]; !dup {
					seen[v] = struct{}{}
					versions = append(versions, v)
				}
			}
		case fetchUnavailable:
			complete = false
			if host := hostOf(repo); host != "" {
				f.mu.Lock()
				f.warn("maven repository " + host + " returned no version metadata; a version range resolved " +
					"without it may name a lower version than the build selects")
				f.mu.Unlock()
			}
		}
	}
	if complete {
		// A partial answer is not cached: the repository that could not be asked may answer next time.
		f.mu.Lock()
		f.metadata[key] = metadataEntry{versions: versions, ok: answered, at: time.Now()}
		f.mu.Unlock()
	}
	return append([]string(nil), versions...), answered, complete
}

// parseMavenMetadataVersions reads the version list of a maven-metadata.xml.
func parseMavenMetadataVersions(data []byte) ([]string, bool) {
	var meta struct {
		Versioning struct {
			Versions struct {
				Version []string `xml:"version"`
			} `xml:"versions"`
		} `xml:"versioning"`
	}
	if err := xml.Unmarshal(data, &meta); err != nil {
		return nil, false
	}
	out := make([]string, 0, len(meta.Versioning.Versions.Version))
	for _, v := range meta.Versioning.Versions.Version {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out, true
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// repositoryOrder is the order this fetcher tries, with its configured Central last and every repository
// replaced by the mirror that serves it.
func (f *HTTPPOMFetcher) repositoryOrder(repositories []MavenRepository) []string {
	ordered := appendCentral(repositories, f.central)
	if len(f.mirrors) == 0 {
		out := make([]string, 0, len(ordered))
		for _, r := range ordered {
			out = append(out, r.URL)
		}
		return out
	}
	out := make([]string, 0, len(ordered))
	seen := map[string]struct{}{}
	for _, r := range ordered {
		target := r.URL
		if m, ok := selectMavenMirror(f.mirrors, r); ok {
			if m.blocked() {
				f.mu.Lock()
				f.warn("maven repository " + firstNonEmpty(r.ID, hostOf(r.URL)) + " is served by blocked mirror " +
					m.ID + " in settings.xml and is not fetched from")
				f.mu.Unlock()
				continue
			}
			target = m.URL
		}
		if _, dup := seen[target]; dup {
			continue
		}
		seen[target] = struct{}{}
		out = append(out, target)
	}
	return out
}

// appendCentral puts the project's own repositories first and Maven Central last, so an artifact that lives
// only in a private repository is asked for there rather than being demanded of a public mirror that has
// never heard of it. A project repository with the id "central" replaces Central, as it does in Maven.
func appendCentral(repositories []MavenRepository, central string) []MavenRepository {
	out := make([]MavenRepository, 0, len(repositories)+1)
	seen := map[string]struct{}{}
	overridesCentral := false
	for _, repo := range repositories {
		repo.URL = strings.TrimRight(strings.TrimSpace(repo.URL), "/")
		repo.ID = strings.TrimSpace(repo.ID)
		if repo.URL == "" {
			continue
		}
		if _, dup := seen[repo.URL]; dup {
			continue
		}
		seen[repo.URL] = struct{}{}
		if repo.ID == mavenCentralID {
			overridesCentral = true
		}
		out = append(out, repo)
	}
	central = strings.TrimRight(strings.TrimSpace(central), "/")
	if central != "" && !overridesCentral {
		if _, dup := seen[central]; !dup {
			out = append(out, MavenRepository{ID: mavenCentralID, URL: central})
		}
	}
	return out
}

// pomRelativePath is the standard-layout path of a coordinate's .pom within any repository.
func pomRelativePath(group, artifact, version string) string {
	return strings.Join(append(strings.Split(group, "."), artifact, version, artifact+"-"+version+".pom"), "/")
}

// fetchOutcome separates "the repository does not have it" from "the repository could not be asked", which
// a metadata union has to tell apart.
type fetchOutcome int

const (
	fetchOK fetchOutcome = iota
	fetchMissing
	fetchUnavailable
)

func (f *HTTPPOMFetcher) fetchFrom(ctx context.Context, repo, rel string, limit int64) ([]byte, fetchOutcome) {
	target, err := url.Parse(repo + "/" + rel)
	if err != nil {
		return nil, fetchUnavailable
	}
	// The negative cache is keyed by the full URL: two repositories on one host are different repositories.
	key := target.String()

	f.mu.Lock()
	if _, gone := f.missing[key]; gone {
		f.mu.Unlock()
		return nil, fetchMissing // already answered "not here": asking again is what earns a block
	}
	if why, off := f.blocked[target.Host]; off {
		_ = why
		f.mu.Unlock()
		return nil, fetchUnavailable
	}
	if f.requests >= maxRemotePOMRequests {
		f.warn(fmt.Sprintf("maven POM fetching stopped after %d requests; the dependency tree is a lower bound", maxRemotePOMRequests))
		f.mu.Unlock()
		return nil, fetchUnavailable
	}
	f.requests++
	hostErr, checked := f.hostCheck[target.Host]
	f.mu.Unlock()

	if !checked {
		hostErr = f.validate(target)
		f.mu.Lock()
		f.hostCheck[target.Host] = hostErr
		if hostErr != nil {
			f.warn("maven repository " + target.Host + " not used: " + hostErr.Error())
		}
		f.mu.Unlock()
	}
	if hostErr != nil {
		return nil, fetchUnavailable
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fetchUnavailable
	}
	req.Header.Set("Accept", "application/xml")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fetchUnavailable
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
	}()

	switch {
	case resp.StatusCode == http.StatusOK:
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
		if readErr != nil || len(data) == 0 {
			return nil, fetchUnavailable
		}
		return data, fetchOK
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		// Stop using this host for the rest of the scan. Retrying is what turns one throttled request into a
		// lost scan, and sleeping for the Retry-After it asks for (commonly 1800 seconds) is not a scan.
		retry := strings.TrimSpace(resp.Header.Get("Retry-After"))
		f.mu.Lock()
		f.blocked[target.Host] = retry
		detail := ""
		if retry != "" {
			detail = " (Retry-After: " + clipHeader(retry) + ")"
		}
		f.warn("maven repository " + target.Host + " rate-limited this scan" + detail +
			"; the dependency tree resolved from it is a lower bound")
		f.mu.Unlock()
		return nil, fetchUnavailable
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		f.mu.Lock()
		f.missing[key] = struct{}{}
		f.mu.Unlock()
		return nil, fetchMissing
	case resp.StatusCode == http.StatusUnauthorized:
		// Stop asking: every further request would be refused the same way. No credential is ever sent, so the
		// warning can only say that one would be needed.
		f.mu.Lock()
		f.blocked[target.Host] = "authentication"
		f.warn("maven repository " + target.Host + " requires authentication, and the scan sends no repository " +
			"credentials; the dependency tree resolved from it is a lower bound")
		f.mu.Unlock()
		return nil, fetchUnavailable
	case resp.StatusCode == http.StatusForbidden:
		// An object-store-backed repository answers 403 for a path that does not exist, so a 403 is remembered
		// like a 404 for this path only. It is still stated, since it can also be a refused credential.
		f.mu.Lock()
		f.missing[key] = struct{}{}
		f.warn("maven repository " + target.Host + " refused some requests (403); if it requires credentials, " +
			"the dependency tree resolved from it is a lower bound")
		f.mu.Unlock()
		return nil, fetchUnavailable
	default:
		return nil, fetchUnavailable
	}
}

func (f *HTTPPOMFetcher) readCache(rel string) ([]byte, bool) {
	if f.cacheDir == "" {
		return nil, false
	}
	data, err := readBounded(filepath.Join(f.cacheDir, filepath.FromSlash(rel)), maxRemotePOMBytes)
	if err != nil || len(data) == 0 {
		return nil, false
	}
	return data, true
}

// writeCache stores a fetched POM so a second scan of the same project needs no network. A write failure is
// ignored: the cache is an optimisation, never a requirement.
func (f *HTTPPOMFetcher) writeCache(rel string, data []byte) {
	if f.cacheDir == "" {
		return
	}
	path := filepath.Join(f.cacheDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return
	}
	// Write through a temporary file so a concurrent or interrupted scan never leaves a half-written POM that
	// a later scan would parse as truth.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pom-*")
	if err != nil {
		return
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	_ = os.Rename(tmp.Name(), path)
}

// clipHeader bounds a response header before it reaches a report. The value comes from a remote host, so it
// is untrusted text and must not be able to write a paragraph into a warning.
func clipHeader(s string) string {
	const max = 32
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

// validateRepositoryURL enforces the transport and address policy on a repository URL. It runs before the
// first request to a host and again on every redirect.
func validateRepositoryURL(target *url.URL, allowPrivate bool) error {
	if target == nil {
		return errors.New("no URL")
	}
	if !strings.EqualFold(target.Scheme, "https") {
		return fmt.Errorf("scheme %q is not https", target.Scheme)
	}
	if target.User != nil {
		return errors.New("the URL embeds credentials")
	}
	host := target.Hostname()
	if host == "" {
		return errors.New("no host")
	}
	addrs, err := net.LookupIP(host)
	if err != nil || len(addrs) == 0 {
		return errors.New("the host does not resolve")
	}
	policy := mavenPolicy(allowPrivate)
	for _, addr := range addrs {
		if publicUnicastIP(policy, addr) {
			continue
		}
		return errors.New("the host resolves to a non-public address, which a scan will not fetch from " +
			"(set SYNAPSE_MAVEN_ALLOW_PRIVATE_REPOS=true for your own internal repository)")
	}
	return nil
}

// mavenPolicy is the destination policy for every Maven fetch: public addresses, plus private-use ones
// when an operator opted in for their own internal repository. It is the policy the dialer enforces and
// the one validateRepositoryURL pre-checks against, so the two can never disagree about a range.
func mavenPolicy(allowPrivate bool) safehttp.Policy {
	return safehttp.Policy{AllowPrivate: allowPrivate}
}

// publicUnicastIP reports whether an address is one a scan may fetch from. Loopback, link-local (which is
// where a cloud instance-metadata service lives), multicast, unspecified and private ranges are all refused,
// because a pom.xml naming one of them is pointing the scanner at the network it runs inside.
//
// The ranges come from safehttp rather than from net.IP's own predicates, which know nothing of the
// carrier-grade NAT block that holds the Alibaba and OpenStack metadata service at 100.100.100.200, of
// 198.18.0.0/15, or of 240.0.0.0/4. IsPrivate covers RFC 1918 and fc00::/7 and nothing else, so each of
// those addresses passed as public.
func publicUnicastIP(policy safehttp.Policy, ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return policy.AllowsAddress(addr.Unmap())
}
