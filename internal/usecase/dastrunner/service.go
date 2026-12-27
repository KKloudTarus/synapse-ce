// Package dastrunner executes narrowly-scoped, approved runtime verification probes.
//
// This is not an autonomous exploit engine. The service only accepts a safety.AdmittedAction,
// which can be produced by safety.Gate after scope/window/RoE and HITL approval. It then runs a
// bounded, argv-only, safe HTTP probe, seals a compact result summary, and hands the typed proof
// class to dastverifier.Service / analysis.Verify for custody and score movement.
package dastrunner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastprobe"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/redact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

const (
	ToolRunDASTVerifier = dastprobe.ToolRunDASTVerifier
	ActionSafeHTTPProbe = dastprobe.ActionSafeHTTPProbe
	evidenceKindResult  = ports.DASTResultEvidenceKind
	// verdictEvidenceMarker precedes the sealed result id in a verdict rationale.
	verdictEvidenceMarker = "; evidence_id="
)

type resultApplier interface {
	Apply(ctx context.Context, engagementID shared.ID, r dastverifier.Result) (judgment.Judgment, error)
}

type Service struct {
	runner   ports.ToolRunner
	evidence *evidence.Service
	applier  resultApplier
	curlBin  string
	timeout  time.Duration
	maxOut   int
	resolve  func(context.Context, string) ([]netip.Addr, error)
}

// WithResolver replaces host resolution, so tests in other packages do not depend on public DNS.
// Resolved addresses still go through the same public-address checks. Production wiring keeps the default.
func WithResolver(resolve func(context.Context, string) ([]netip.Addr, error)) func(*Service) {
	return func(s *Service) {
		if resolve != nil {
			s.resolve = resolve
		}
	}
}

func NewService(runner ports.ToolRunner, ev *evidence.Service, applier resultApplier, curlBin string, timeout time.Duration, maxOut int, options ...func(*Service)) (*Service, error) {
	if runner == nil || ev == nil || applier == nil {
		return nil, fmt.Errorf("%w: dast runner requires runner, evidence, and verifier applier", shared.ErrValidation)
	}
	if strings.TrimSpace(curlBin) == "" {
		curlBin = "curl"
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if maxOut <= 0 {
		maxOut = 128 << 10
	}
	svc := &Service{
		runner: runner, evidence: ev, applier: applier, curlBin: curlBin, timeout: timeout, maxOut: maxOut,
		resolve: defaultResolve,
	}
	for _, option := range options {
		option(svc)
	}
	return svc, nil
}

type Probe = dastprobe.Probe

type Result struct {
	Judgment judgment.Judgment
	Proof    dastverifier.ProofClass
	Status   int
	Evidence shared.ID
}

type sealedResult struct {
	JudgmentID        string `json:"judgment_id"`
	URLHost           string `json:"url_host"`
	URLPath           string `json:"url_path"`
	Method            string `json:"method"`
	ExpectedStatus    int    `json:"expected_status,omitempty"`
	Status            int    `json:"status,omitempty"`
	BodySHA256        string `json:"body_sha256,omitempty"`
	BodyTruncated     bool   `json:"body_truncated,omitempty"`
	BodyExcerpt       string `json:"body_excerpt,omitempty"`
	BodyMarkerMatched bool   `json:"body_marker_matched"`
	ProofClass        string `json:"proof_class"`
	RunnerExitCode    int    `json:"runner_exit_code"`
	RunnerTimedOut    bool   `json:"runner_timed_out"`
	RunnerTruncated   bool   `json:"runner_truncated"`
	ConnectAttempts   int    `json:"connect_attempts,omitempty"`
}

// sealResult seals a verifier verdict. A durable run seals it under the run's stable result id, so a
// status read can find the verdict after the worker's reply is lost or the process restarts. The
// synchronous path has no run and keeps a generated id.
func (s *Service) sealResult(ctx context.Context, runID, engagementID shared.ID, sealed []byte, by string) (evdom.Evidence, error) {
	if runID.IsZero() {
		return s.evidence.Seal(ctx, engagementID, evidenceKindResult, sealed, by)
	}
	return s.evidence.SealWithID(ctx, ports.DASTResultEvidenceID(runID), engagementID, evidenceKindResult, sealed, by)
}

func (s *Service) Execute(ctx context.Context, admitted safety.AdmittedAction, probe Probe) (Result, error) {
	action := admitted.Action()
	if action.Tool != ToolRunDASTVerifier || action.Action != ActionSafeHTTPProbe {
		return Result{}, fmt.Errorf("%w: admitted action is not a safe DAST verifier probe", shared.ErrValidation)
	}
	if action.Target.Kind != engagement.TargetURL {
		return Result{}, fmt.Errorf("%w: DAST verifier target must be a URL", shared.ErrValidation)
	}
	if admitted.DecidedBy() == "" || admitted.DecidedBy() == "auto" {
		return Result{}, fmt.Errorf("%w: runtime exploitability verification requires explicit human approval", shared.ErrForbidden)
	}
	method := probe.NormalizedMethod()
	if method != "GET" && method != "HEAD" {
		return Result{}, fmt.Errorf("%w: safe HTTP probe supports only GET or HEAD", shared.ErrValidation)
	}
	if probe.JudgmentID == "" {
		return Result{}, fmt.Errorf("%w: judgment id is required", shared.ErrValidation)
	}
	if err := dastprobe.RequireVerifierHostName(probe.URL); err != nil {
		return Result{}, err
	}
	u, err := parseProbeURL(probe.URL)
	if err != nil {
		return Result{}, err
	}
	pinnedIP, err := s.resolvePublicHost(ctx, u.Hostname())
	if err != nil {
		return Result{}, err
	}
	if probe.URL != action.Target.Value {
		return Result{}, fmt.Errorf("%w: probe URL must match the admitted action target", shared.ErrValidation)
	}

	spec := ports.ToolSpec{
		Name:                s.curlBin,
		Args:                curlArgs(method, probe.URL, u, pinnedIP, s.timeout),
		Timeout:             s.timeout,
		MaxOutputBytes:      s.maxOut,
		EngagementID:        action.EngagementID,
		EgressPolicy:        egressPolicyForPinnedIP(pinnedIP, u),
		EgressExecutionKind: "dast-verifier",
		EgressExecutionID:   probe.RunID.String(),
	}
	if probe.RunID.IsZero() {
		spec.EgressExecutionID = probe.JudgmentID.String()
	}
	res, runErr := s.runner.Run(ctx, spec)
	status, body := splitCurlStatus(res.Stdout)
	markerMatched := probe.ExpectedBodyContains == "" || bytes.Contains(body, []byte(probe.ExpectedBodyContains))
	proof := classify(runErr, status, markerMatched, probe.ExpectedStatus)
	if res.Truncated {
		proof = dastverifier.ProofClassNeedsMoreProof
	}
	bodyHash := sha256.Sum256(body)
	sealedURL := *u
	dastcheck.DropPathParameters(&sealedURL)
	sealed, err := json.Marshal(sealedResult{
		JudgmentID:        probe.JudgmentID.String(),
		URLHost:           u.Host,
		URLPath:           redact.String(sealedURL.EscapedPath(), nil),
		Method:            method,
		ExpectedStatus:    probe.ExpectedStatus,
		Status:            status,
		BodySHA256:        hex.EncodeToString(bodyHash[:]),
		BodyTruncated:     res.Truncated,
		BodyExcerpt:       evidenceExcerpt(method, body),
		BodyMarkerMatched: markerMatched,
		ProofClass:        string(proof),
		RunnerExitCode:    res.ExitCode,
		RunnerTimedOut:    res.TimedOut,
		RunnerTruncated:   res.Truncated,
		ConnectAttempts:   len(res.ConnectLog),
	})
	if err != nil {
		return Result{}, fmt.Errorf("marshal DAST verifier evidence: %w", err)
	}
	ev, err := s.sealResult(ctx, probe.RunID, action.EngagementID, sealed, admitted.DecidedBy())
	if err != nil {
		return Result{}, fmt.Errorf("seal DAST verifier evidence: %w", err)
	}
	if runErr != nil {
		return Result{Proof: proof, Status: status, Evidence: ev.ID}, fmt.Errorf("safe HTTP probe failed: %w", runErr)
	}
	score := probe.ScoreIfRefuted
	if proof == dastverifier.ProofClassRuntimeConfirmed {
		score = probe.ScoreIfConfirmed
	}
	rationale := strings.TrimSpace(probe.Rationale)
	if rationale == "" {
		rationale = "safe HTTP verifier probe completed"
	}
	rationale = fmt.Sprintf("%s%s%s; status=%d", rationale, verdictEvidenceMarker, ev.ID, status)
	j, err := s.applier.Apply(ctx, action.EngagementID, dastverifier.Result{
		JudgmentID:      probe.JudgmentID,
		Verifier:        admitted.DecidedBy(),
		Score:           score,
		ProofClass:      proof,
		Rationale:       rationale,
		ExpectedVersion: probe.ExpectedVersion,
	})
	if err != nil {
		return Result{}, err
	}
	return Result{Judgment: j, Proof: proof, Status: status, Evidence: ev.ID}, nil
}

func parseProbeURL(raw string) (*url.URL, error) { return dastprobe.ParseURL(raw) }

func (s *Service) resolvePublicHost(ctx context.Context, host string) (netip.Addr, error) {
	ips, err := s.resolve(ctx, host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: probe host could not be resolved safely", shared.ErrValidation)
	}
	var chosen netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if isForbiddenProbeIP(ip) {
			return netip.Addr{}, fmt.Errorf("%w: probe host resolves to a forbidden internal address", shared.ErrValidation)
		}
		if !chosen.IsValid() {
			chosen = ip
		}
	}
	if !chosen.IsValid() {
		return netip.Addr{}, fmt.Errorf("%w: probe host did not resolve to a usable address", shared.ErrValidation)
	}
	return chosen, nil
}

func defaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			out = append(out, ip)
		}
	}
	return out, nil
}

func isForbiddenProbeIP(ip netip.Addr) bool { return !dastprobe.PublicAddress(ip) }

func egressPolicyForPinnedIP(ip netip.Addr, u *url.URL) *ports.EgressPolicy {
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	return &ports.EgressPolicy{Rules: []ports.EgressRule{{
		Allow: true,
		Net:   netip.PrefixFrom(ip, bits),
		Ports: []uint16{uint16(probePort(u))},
	}}}
}

func probePort(u *url.URL) int { return int(dastprobe.Port(u)) }

func curlArgs(method, target string, u *url.URL, pinnedIP netip.Addr, timeout time.Duration) []string {
	maxTime := int(timeout.Seconds())
	if maxTime <= 0 {
		maxTime = 1
	}
	ip := pinnedIP.String()
	if pinnedIP.Is6() {
		ip = "[" + ip + "]"
	}
	resolve := fmt.Sprintf("%s:%d:%s", u.Hostname(), probePort(u), ip)
	args := []string{"-sS", "--path-as-is", "--max-time", strconv.Itoa(maxTime), "--resolve", resolve, "-X", method, "-w", "\nSYNAPSE_HTTP_STATUS:%{http_code}\n"}
	if method == "HEAD" {
		args = append(args, "-I")
	}
	return append(args, target)
}

func splitCurlStatus(stdout []byte) (int, []byte) {
	marker := []byte("\nSYNAPSE_HTTP_STATUS:")
	idx := bytes.LastIndex(stdout, marker)
	if idx < 0 {
		return 0, stdout
	}
	codeLine := strings.TrimSpace(string(stdout[idx+len(marker):]))
	if nl := strings.IndexByte(codeLine, '\n'); nl >= 0 {
		codeLine = codeLine[:nl]
	}
	code, _ := strconv.Atoi(codeLine)
	return code, stdout[:idx]
}

func classify(runErr error, status int, markerMatched bool, expectedStatus int) dastverifier.ProofClass {
	if runErr != nil || status == 0 {
		return dastverifier.ProofClassNeedsMoreProof
	}
	statusOK := expectedStatus == 0 || status == expectedStatus
	if statusOK && markerMatched {
		return dastverifier.ProofClassRuntimeConfirmed
	}
	return dastverifier.ProofClassRuntimeRefuted
}

const maxExcerptBytes = 8 << 10

// evidenceExcerpt returns the part of a probe response that may be sealed. A response body can hold a
// private value under any name or none, so only the fact that there was one is kept: the record already
// carries its hash and whether the approved marker matched. A HEAD response keeps its status and header
// names, with the policy headers reduced to the closed vocabulary of dastcheck.
func evidenceExcerpt(method string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if method != "HEAD" {
		return redact.Placeholder
	}
	lines := headerLines(string(body))
	var hstsRaw, cookieRaw []string
	for _, line := range lines {
		if statusLine.FindString(line) != "" {
			continue
		}
		name, value, found := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !found || !headerName.MatchString(name) {
			continue
		}
		switch strings.ToLower(name) {
		case "strict-transport-security":
			hstsRaw = append(hstsRaw, value)
		case "set-cookie":
			cookieRaw = append(cookieRaw, value)
		}
	}
	hstsTokens := dastcheck.SanitizeHSTSHeaders(hstsRaw)
	cookieTokens := dastcheck.SanitizeSetCookies(cookieRaw)
	hstsIdx, cookieIdx := 0, 0
	var out strings.Builder
	for _, line := range lines {
		line = evidenceHeader(line, hstsTokens, &hstsIdx, cookieTokens, &cookieIdx)
		if out.Len()+len(line)+1 > maxExcerptBytes {
			out.WriteString("[TRUNCATED]\n")
			break
		}
		out.WriteString(line + "\n")
	}
	return out.String()
}

// headerLines splits a header block and joins a folded continuation line to the header it belongs to.
func headerLines(block string) []string {
	var fields [][]string
	for _, line := range strings.Split(block, "\n") {
		text := strings.TrimSpace(line)
		switch {
		case text == "":
		case (line[0] == ' ' || line[0] == '\t') && len(fields) > 0:
			fields[len(fields)-1] = append(fields[len(fields)-1], text)
		default:
			fields = append(fields, []string{text})
		}
	}
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		out = append(out, strings.Join(field, " "))
	}
	return out
}

var (
	statusLine = regexp.MustCompile(`^HTTP/[0-9.]{1,3} [0-9]{3}\b`)
	headerName = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
)

func evidenceHeader(line string, hstsTokens []string, hstsIdx *int, cookieTokens []string, cookieIdx *int) string {
	if status := statusLine.FindString(line); status != "" {
		return status // the reason phrase is free text
	}
	name, _, found := strings.Cut(line, ":")
	name = strings.TrimSpace(name)
	if !found || !headerName.MatchString(name) {
		return redact.Placeholder
	}
	switch strings.ToLower(name) {
	case "strict-transport-security":
		tok := hstsTokens[*hstsIdx]
		*hstsIdx++
		return name + ": " + tok
	case "set-cookie":
		tok := cookieTokens[*cookieIdx]
		*cookieIdx++
		return name + ": " + tok
	default:
		return name + ": " + redact.Placeholder
	}
}

// ValidateURL rejects a malformed or credential-bearing DAST target URL. It is the single source of truth
// for probe-target validation, enforced at both edges: when a run is submitted (before the probe is
// persisted on the durable job) and again inside the governed workflow before execution. Rejecting at
// submit keeps a credential-like URL (e.g. ?token=...) out of the durable jobs payload at rest.
func ValidateURL(raw string) error { return dastprobe.ValidateURL(raw) }
