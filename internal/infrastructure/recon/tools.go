// Package recon provides ports.ReconTool adapters: each knows one recon binary's
// argv and output format. Arguments are built ONLY from a validated, in-scope
// target – never from free-form strings – and every target value is checked so
// it cannot be smuggled in as a flag. Output is parsed from the tools' JSON-lines
// format into canonical domain recon.Results.
package recon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Compile-time assertions that each adapter satisfies the port (value receivers).
var (
	_ ports.ReconTool = Subfinder{}
	_ ports.ReconTool = HTTPX{}
	_ ports.ReconTool = Naabu{}

	_ ports.SourceQueryTool = Subfinder{}
)

// Registry returns the built-in recon tools, keyed by name.
func Registry() map[string]ports.ReconTool {
	tools := []ports.ReconTool{Subfinder{}, HTTPX{}, Naabu{}}
	out := make(map[string]ports.ReconTool, len(tools))
	for _, t := range tools {
		out[t.Name()] = t
	}
	return out
}

// ---- subfinder: passive subdomain enumeration (pure-Go, no special caps) ----

type Subfinder struct{}

func (Subfinder) Name() string                         { return "subfinder" }
func (Subfinder) Binary() string                       { return "subfinder" }
func (Subfinder) Action() string                       { return "recon.subfinder" }
func (Subfinder) CapabilitySensitive() bool            { return false }
func (Subfinder) Accepts(k engagement.TargetKind) bool { return k == engagement.TargetDomain }

func (Subfinder) BuildArgs(t engagement.Target) (ports.ToolSpec, error) {
	host, err := safeHost(t)
	if err != nil {
		return ports.ToolSpec{}, err
	}
	// -stats prints a table of the queried sources, which SourcesAnswered reads from stderr. -silent would
	// suppress that table. -duc skips the update check, the one request that goes to no source.
	return ports.ToolSpec{Name: "subfinder", Args: []string{"-json", "-stats", "-nc", "-duc", "-d", host}}, nil
}

// subfinderSourceName bounds what a statistics row may name, so tool output cannot put an arbitrary
// string into the run error.
var subfinderSourceName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// subfinderEmptyAnswer reports whether a row with no results and no errors shows that the source answered.
// The exceptions are the sources of subfinder v2.6.6 that print such a row without an answer.
func subfinderEmptyAnswer(source string, took time.Duration) bool {
	switch source {
	case "builtwith", "dnsdb", "virustotal":
		// Without an API key they ask nothing and are not listed as skipped. That takes microseconds; an
		// HTTPS answer from their public API takes longer than this.
		return took >= 100*time.Millisecond
	case "bevigil", "c99", "gitlab", "hunter", "shodan":
		return false // they do not count some or all of their request errors
	}
	return true
}

// subfinderReasonSources caps how many failed sources the reason lists by name.
const subfinderReasonSources = 5

// SourcesAnswered reads the -stats table subfinder writes to stderr after its results: one row per source,
// " <source> <duration> <results> <errors>". A source answered when it returned a result or finished
// without an error (see subfinderEmptyAnswer). Sources listed as skipped have no row and never count. No
// row that shows a request means the output does not show that any source answered.
func (Subfinder) SourcesAnswered(stderr []byte) (bool, string) {
	var failed []string
	sc := bufio.NewScanner(bytes.NewReader(stderr))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 4 || !subfinderSourceName.MatchString(f[0]) {
			continue
		}
		took, err := time.ParseDuration(f[1])
		if err != nil {
			continue
		}
		results, rerr := strconv.Atoi(f[2])
		errs, eerr := strconv.Atoi(f[3])
		if rerr != nil || eerr != nil || results < 0 || errs < 0 {
			continue
		}
		if results == 0 && errs == 0 && !subfinderEmptyAnswer(f[0], took) {
			continue
		}
		// crtsh asks the crt.sh database and then its HTTPS API, so one error leaves one empty answer.
		if results > 0 || errs == 0 || (f[0] == "crtsh" && errs == 1) {
			return true, ""
		}
		failed = append(failed, f[0])
	}
	if len(failed) == 0 {
		return false, "the source statistics of subfinder show no source that is known to have been asked"
	}
	named := failed
	if len(named) > subfinderReasonSources {
		named = named[:subfinderReasonSources]
	}
	list := strings.Join(named, ", ")
	if len(failed) > len(named) {
		list += fmt.Sprintf(" and %d more", len(failed)-len(named))
	}
	return false, fmt.Sprintf("none of the %d passive source(s) subfinder queried answered; each ended in an error (%s)", len(failed), list)
}

func (Subfinder) Parse(stdout []byte) ([]recon.Result, error) {
	type rec struct {
		Host string `json:"host"`
	}
	return parseJSONLines(stdout, func(r rec) (recon.Result, bool) {
		host, err := engagement.NormalizeDomain(r.Host)
		if err != nil {
			return recon.Result{}, false
		}
		return recon.Result{Kind: recon.ResultSubdomain, Value: host}, true
	})
}

// ---- httpx: HTTP(S) probe (pure-Go, no special caps) ----

type HTTPX struct{}

func (HTTPX) Name() string              { return "httpx" }
func (HTTPX) Binary() string            { return "httpx" }
func (HTTPX) Action() string            { return "recon.httpx" }
func (HTTPX) CapabilitySensitive() bool { return false }
func (HTTPX) Accepts(k engagement.TargetKind) bool {
	switch k {
	case engagement.TargetDomain, engagement.TargetURL, engagement.TargetIP:
		return true
	default:
		return false
	}
}

func (HTTPX) BuildArgs(t engagement.Target) (ports.ToolSpec, error) {
	value, err := safeHTTPXTarget(t)
	if err != nil {
		return ports.ToolSpec{}, err
	}
	return ports.ToolSpec{Name: "httpx", Args: []string{"-silent", "-json", "-u", value}}, nil
}

// httpxTLS is the certificate section httpx writes when TLS data was grabbed (tlsx field names). Only
// the failure flags are read: tlsx has no field that states verification succeeded, so a recorded
// section without failures stays unchecked.
type httpxTLS struct {
	Expired    bool `json:"expired"`
	Revoked    bool `json:"revoked"`
	SelfSigned bool `json:"self_signed"`
	Mismatched bool `json:"mismatched"`
	Untrusted  bool `json:"untrusted"`
}

func (HTTPX) Parse(stdout []byte) ([]recon.Result, error) {
	type rec struct {
		URL    string          `json:"url"`
		Scheme string          `json:"scheme"`
		Status int             `json:"status_code"`
		Title  string          `json:"title"`
		TLS    json.RawMessage `json:"tls"`
	}
	return parseJSONLines(stdout, func(r rec) (recon.Result, bool) {
		identity, err := engagement.NormalizeURL(r.URL)
		if err != nil {
			return recon.Result{}, false
		}
		detail := strconv.Itoa(r.Status)
		if r.Title != "" {
			detail += " · " + r.Title
		}
		scheme := r.Scheme
		if scheme == "" {
			if u, perr := url.Parse(identity.URL); perr == nil {
				scheme = u.Scheme
			}
		}
		// A flag of an unexpected type stays false, so it reads as unchecked and the observed response is
		// kept. The line already parsed, so only a type mismatch can fail here.
		var tls *httpxTLS
		_ = json.Unmarshal(r.TLS, &tls)
		ev := recon.CertificateEvidence{}
		if tls != nil {
			ev = recon.CertificateEvidence{Recorded: true, Expired: tls.Expired, Revoked: tls.Revoked,
				SelfSigned: tls.SelfSigned, Mismatched: tls.Mismatched, Untrusted: tls.Untrusted}
		}
		cert := recon.AssessCertificate(scheme, ev)
		return recon.Result{Kind: recon.ResultURL, Value: identity.URL, Detail: detail, HTTPStatus: r.Status, Certificate: &cert}, true
	})
}

// ---- naabu: port scan (capability-sensitive – no raw sockets) ----

type Naabu struct{}

func (Naabu) Name() string              { return "naabu" }
func (Naabu) Binary() string            { return "naabu" }
func (Naabu) Action() string            { return "recon.naabu" }
func (Naabu) CapabilitySensitive() bool { return true }
func (Naabu) Accepts(k engagement.TargetKind) bool {
	switch k {
	case engagement.TargetDomain, engagement.TargetIP, engagement.TargetCIDR:
		return true
	default:
		return false
	}
}

func (Naabu) BuildArgs(t engagement.Target) (ports.ToolSpec, error) {
	host, err := safeHost(t)
	if err != nil {
		return ports.ToolSpec{}, err
	}
	// CONNECT scan (`-s c`), NOT a SYN scan (F6, audit fix). A SYN scan needs CAP_NET_RAW,
	// which also authorizes AF_PACKET link-layer sockets whose frames bypass the netns
	// iptables egress filter AND the connect() eBPF log – a scope-bypass + a forensic
	// blind spot for a *compromised* tool binary. So Synapse grants NO capability: a connect
	// scan uses ordinary TCP sockets, which the egress filter constrains and the connect4/6
	// hook logs. Scope integrity > scan stealth for an authorized-pentest platform.
	return ports.ToolSpec{Name: "naabu", Args: []string{"-silent", "-json", "-s", "c", "-host", host}}, nil
}

func (Naabu) Parse(stdout []byte) ([]recon.Result, error) {
	type rec struct {
		Host string `json:"host"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}
	return parseJSONLines(stdout, func(r rec) (recon.Result, bool) {
		hostpart := r.Host
		if hostpart == "" {
			hostpart = r.IP
		}
		if hostpart == "" || r.Port <= 0 || r.Port > 65535 {
			return recon.Result{}, false
		}
		_, _, endpoint, err := engagement.NormalizeEndpoint(net.JoinHostPort(hostpart, strconv.Itoa(r.Port)))
		if err != nil {
			return recon.Result{}, false
		}
		ip, err := engagement.NormalizeHost(r.IP)
		if err != nil {
			ip = ""
		}
		return recon.Result{Kind: recon.ResultPort, Value: endpoint, Detail: ip}, true
	})
}

// ---- shared helpers ----

// safeHost canonicalizes a non-URL target into a single argv token and keeps the
// adapter-level defense-in-depth guard against option injection.
func safeHost(t engagement.Target) (string, error) {
	if err := engagement.ValidateTargetValue(t.Value); err != nil {
		return "", err
	}
	if t.Kind == engagement.TargetURL {
		return "", fmt.Errorf("%w: URL target requires HTTPX URL handling", shared.ErrValidation)
	}
	normalized, err := engagement.NormalizeTarget(t, false)
	if err != nil {
		return "", err
	}
	return normalized.Value, nil
}

// safeHTTPXTarget preserves the canonical URL, including its path, scheme, and
// port, when an operator selected a URL scope. Bare domain/IP targets remain
// host-based HTTPX inputs.
func safeHTTPXTarget(t engagement.Target) (string, error) {
	if err := engagement.ValidateTargetValue(t.Value); err != nil {
		return "", err
	}
	normalized, err := engagement.NormalizeTarget(t, false)
	if err != nil {
		return "", err
	}
	return normalized.Value, nil
}

// parseJSONLines decodes one JSON object per line (the ProjectDiscovery -json
// format), skipping blank/non-JSON noise lines, and maps each record to a Result.
func parseJSONLines[T any](stdout []byte, fn func(T) (recon.Result, bool)) ([]recon.Result, error) {
	var out []recon.Result
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rec T
		if err := json.Unmarshal(line, &rec); err != nil {
			continue // diagnostics/schema drift are TODO item 5
		}
		if r, ok := fn(rec); ok {
			out = append(out, r)
		}
	}
	return out, sc.Err()
}
