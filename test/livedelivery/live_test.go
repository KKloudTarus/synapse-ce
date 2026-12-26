// Package livedelivery runs the paired delivery study against live ingress: real synapse-api
// processes in front of one PostgreSQL database, and independently enrolled peer processes that
// each run deliverybench.DriveClient and ship signed telemetry batches over HTTP.
//
// Every test here is opt-in and skips unless SYNAPSE_LIVE_DELIVERY_MODE names it:
//
//	SYNAPSE_LIVE_DELIVERY_MODE       study (the coordinator) | peer (started by the coordinator)
//	SYNAPSE_LIVE_DELIVERY_API_BIN    path to a built synapse-api binary
//	SYNAPSE_LIVE_DELIVERY_API_ENV    file of KEY=VALUE lines every synapse-api process starts with;
//	                                 it must name SYNAPSE_DB_DSN, SYNAPSE_API_TOKEN and enable fleet
//	                                 telemetry ingest
//	SYNAPSE_LIVE_DELIVERY_OWNER_DSN  owner DSN of the same database, used only to read stored rows
//	SYNAPSE_LIVE_DELIVERY_OUT        JSON file the study writes its record and summary to
//	SYNAPSE_LIVE_DELIVERY_PORT_BASE  first loopback port (default 18200)
//
// The shared arm routes every peer through one synapse-api process. The dedicated arm gives each
// peer its own synapse-api process. All of them serve the same database, so the backend is the
// same in both arms and only the ingress differs.
package livedelivery

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/deliverytrial"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/deliverybench"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	modeEnv     = "SYNAPSE_LIVE_DELIVERY_MODE"
	linePrefix  = "LDP "
	peerTimeout = 10 * time.Second
)

// studyProtocol is frozen before any peer sends: three peers on the ordinary agent cadence, a
// matched retry policy, three counterbalanced pairs and a calibration through one dedicated
// ingress. Changing it changes the protocol digest the summary is checked against.
func studyProtocol() deliverybench.Protocol {
	clients := []deliverybench.ClientPlan{
		{Client: "peer-a", Events: 120, Interval: 250 * time.Millisecond, BatchSize: 8},
		{Client: "peer-b", Events: 120, Interval: 250 * time.Millisecond, BatchSize: 8},
		{Client: "peer-c", Events: 120, Interval: 250 * time.Millisecond, BatchSize: 8},
	}
	return deliverybench.Protocol{
		Workload:    "live-ingress-v1",
		Clients:     clients,
		Retry:       deliverybench.RetryPolicy{Backoff: time.Second, HonorRetryAfter: true, MaxAttempts: 10},
		Warmup:      2 * time.Second,
		Observation: 40 * time.Second,
		Drain:       20 * time.Second,
		Pairs:       3,
		Criteria:    deliverytrial.Criteria{MinTimelyFraction: 0.95, MaxP95: 2 * time.Second, MinPairs: 3},
		Calibration: "peer-a",
	}
}

// wallClock is the live time source.
type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now().UTC() }

func (wallClock) WaitUntil(ctx context.Context, t time.Time) error {
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// peerCommand is one trial's instruction to a peer process.
type peerCommand struct {
	Quit          bool                         `json:"quit,omitempty"`
	Ingress       string                       `json:"ingress,omitempty"`
	Plan          deliverybench.ClientPlan     `json:"plan"`
	Events        []deliverytrial.OfferedEvent `json:"events"`
	Retry         deliverybench.RetryPolicy    `json:"retry"`
	DrainDeadline time.Time                    `json:"drain_deadline"`
}

// peerReply is what a peer prints after setup and after every trial.
type peerReply struct {
	Ready    bool                    `json:"ready,omitempty"`
	AgentID  string                  `json:"agent_id,omitempty"`
	Attempts []deliverytrial.Attempt `json:"attempts,omitempty"`
	Error    string                  `json:"error,omitempty"`
}

// TestLiveDeliveryPeer is one independently enrolled peer. The coordinator starts it as its own
// process; it enrols with its own token, binds its host, registers its telemetry key, then runs
// DriveClient for every trial it is sent.
func TestLiveDeliveryPeer(t *testing.T) {
	if os.Getenv(modeEnv) != "peer" {
		t.Skip("set " + modeEnv + "=peer; the study coordinator starts peers")
	}
	ctx := context.Background()
	p, err := enrolPeer(ctx, os.Getenv("PEER_NAME"), os.Getenv("PEER_ENROL_URL"), os.Getenv("PEER_ENROL_TOKEN"), os.Getenv("PEER_POLICY_DIGEST"))
	if err != nil {
		reply(peerReply{Error: err.Error()})
		t.Fatal(err)
	}
	reply(peerReply{Ready: true, AgentID: p.agentID.String()})
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 64<<20)
	for in.Scan() {
		var cmd peerCommand
		if err := json.Unmarshal(in.Bytes(), &cmd); err != nil {
			reply(peerReply{Error: "decode command: " + err.Error()})
			continue
		}
		if cmd.Quit {
			return
		}
		p.cli = fleetclient.New(cmd.Ingress, peerTimeout)
		attempts, err := deliverybench.DriveClient(ctx, cmd.Plan, cmd.Events, cmd.Retry, cmd.DrainDeadline, p, wallClock{})
		r := peerReply{Attempts: attempts}
		if err != nil {
			r.Error = err.Error()
		}
		reply(r)
	}
}

func reply(r peerReply) {
	b, _ := json.Marshal(r)
	fmt.Fprintf(os.Stdout, "%s%s\n", linePrefix, b)
}

// peer ships one batch per DriveClient send as a signed telemetry batch on its own delivery
// stream. A resend of the same events reuses the batch, as the agent's shipper does, so the
// stream stays in order and the server answers a repeat with its idempotent acknowledgement.
type peer struct {
	name         string
	cli          *fleetclient.Client
	token        string
	agentID      shared.ID
	asset        shared.ID
	session      fleetagent.SessionID
	stream       shared.ID
	priority     fleetagent.DeliveryPriority
	key          fleetagent.AgentSigningKey
	priv         ed25519.PrivateKey
	policyDigest string

	sequence uint64
	eventSeq uint64
	lastIDs  []string
	lastReq  fleetclient.TelemetryIngestRequest
}

func enrolPeer(ctx context.Context, name, enrolURL, enrolToken, policyDigest string) (*peer, error) {
	if name == "" || enrolURL == "" || enrolToken == "" || policyDigest == "" {
		return nil, errors.New("peer needs PEER_NAME, PEER_ENROL_URL, PEER_ENROL_TOKEN and PEER_POLICY_DIGEST")
	}
	cli := fleetclient.New(enrolURL, peerTimeout)
	er, err := cli.Enrol(ctx, enrolToken, fleetclient.EnrolRequest{
		Name: name, Platform: "linux", OSVersion: "6.8.0", AgentVersion: "0.1.0",
		Capabilities: []string{"detect.process"},
	})
	if err != nil {
		return nil, fmt.Errorf("enrol %s: %w", name, err)
	}
	agentID := shared.ID(er.AgentID)
	inv, err := cli.SendHostInventoryResolved(ctx, er.Token, map[string]any{
		"facts":    map[string]any{"hostname": name, "os": "linux", "os_version": "12", "machine_id": "mid-" + name},
		"complete": true,
	})
	if err != nil {
		return nil, fmt.Errorf("host inventory %s: %w", name, err)
	}
	if inv.AssetID == "" {
		return nil, fmt.Errorf("host inventory %s returned no asset", name)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	key, err := fleetagent.NewSigningKey(agentID, fleetagent.PurposeTelemetryBatch, pub, now.Add(-time.Minute), now.Add(48*time.Hour))
	if err != nil {
		return nil, err
	}
	if err := cli.RegisterTelemetrySigningKey(ctx, er.Token, key, fleetagent.ProveKeyPossession(priv, key)); err != nil {
		return nil, fmt.Errorf("register telemetry key %s: %w", name, err)
	}
	priority, err := fleetagent.TelemetryPriority(detection.ClassProcess)
	if err != nil {
		return nil, err
	}
	session := fleetagent.CanonicalSessionID(agentID)
	stream, err := fleetagent.TelemetryDeliveryStreamID(agentID, session, priority)
	if err != nil {
		return nil, err
	}
	return &peer{
		name: name, cli: cli, token: er.Token, agentID: agentID, asset: shared.ID(inv.AssetID),
		session: session, stream: stream, priority: priority, key: key, priv: priv, policyDigest: policyDigest,
	}, nil
}

// Send implements ports.DeliverySender for this peer's own events.
func (p *peer) Send(ctx context.Context, client string, eventIDs []string) (ports.DeliverySendResult, error) {
	if client != p.name {
		return ports.DeliverySendResult{}, fmt.Errorf("peer %s asked to send for %s", p.name, client)
	}
	if !slices.Equal(eventIDs, p.lastIDs) {
		req, err := p.buildBatch(eventIDs)
		if err != nil {
			return ports.DeliverySendResult{}, err
		}
		p.lastIDs, p.lastReq = slices.Clone(eventIDs), req
	}
	resp, err := p.cli.ShipTelemetry(ctx, p.token, p.lastReq)
	if err != nil {
		if status, retryAfter, ok := fleetclient.HTTPStatus(err); ok && status == http.StatusTooManyRequests {
			return ports.DeliverySendResult{Outcome: deliverytrial.OutcomeRateLimited, RetryAfter: parseRetryAfter(retryAfter), Detail: err.Error()}, nil
		}
		return ports.DeliverySendResult{Outcome: deliverytrial.OutcomeFailed, Detail: err.Error()}, nil
	}
	if resp.Accepted || resp.Duplicate {
		return ports.DeliverySendResult{Outcome: deliverytrial.OutcomeAccepted}, nil
	}
	return ports.DeliverySendResult{Outcome: deliverytrial.OutcomeFailed, Detail: fmt.Sprintf("batch not accepted: provenance=%s gap_open=%t", resp.Provenance, resp.GapOpen)}, nil
}

func (p *peer) buildBatch(eventIDs []string) (fleetclient.TelemetryIngestRequest, error) {
	p.sequence++
	observed := time.Now().UTC().Truncate(time.Millisecond)
	events := make([]fleetclient.TelemetryEventPayload, len(eventIDs))
	refs := make([]fleetagent.EventRef, len(eventIDs))
	for i, id := range eventIDs {
		p.eventSeq++
		eid := shared.ID(id)
		env := telemetry.TelemetryEnvelope{
			SchemaVersion: telemetry.SchemaVersion,
			EventID:       eid, EventClass: detection.ClassProcess,
			AgentID: p.agentID, AgentSessionID: shared.ID(p.session), AssetID: p.asset, BootID: "boot-1",
			StreamID: "live-delivery-sensor", SensorID: "live-delivery", SensorVersion: "1",
			OccurredAt: observed.Add(-time.Millisecond), ObservedAt: observed, Sequence: p.eventSeq,
			RedactionPolicyDigest: p.policyDigest,
			Event: telemetry.TelemetryEvent{
				Class:   detection.ClassProcess,
				Process: &telemetry.ProcessObservation{Kind: "exec", PID: 4000 + int(p.eventSeq%1000), EntityID: shared.ID("proc-" + strconv.FormatUint(p.eventSeq, 10)), Comm: "true", Path: "/usr/bin/true"},
			},
		}
		env.EventType = env.Event.EventType()
		payload, err := json.Marshal(env)
		if err != nil {
			return fleetclient.TelemetryIngestRequest{}, err
		}
		events[i] = fleetclient.TelemetryEventPayload{EventID: eid, Class: detection.ClassProcess, Payload: payload, ObservedAt: observed}
		refs[i] = fleetagent.EventRef{ID: eid, Digest: fleetagent.TelemetryEventDigest(payload, p.asset)}
	}
	m := fleetagent.TelemetryBatchManifest{
		ProtocolVersion: fleetagent.TelemetryProtocolVersion, SchemaVersion: telemetry.SchemaVersion,
		BatchID: shared.ID(fmt.Sprintf("ld-%s-%d", p.agentID, p.sequence)), AgentID: p.agentID, HostID: p.agentID, AssetID: p.asset, StreamID: p.stream,
		Position:         fleetagent.StreamPosition{Priority: p.priority, Epoch: 1, Sequence: p.sequence, Session: p.session, Boot: fleetagent.BootID("boot-1")},
		PreviousSequence: p.sequence - 1,
		EventTimeMin:     observed, EventTimeMax: observed,
		ObservedCount: len(eventIDs), KeptCount: len(eventIDs),
		SamplingPolicyDigest: strings.Repeat("d", 64),
		Events:               refs,
		KeyID:                p.key.KeyID,
	}
	m.PayloadDigest = fleetagent.TelemetryPayloadDigest(m.Events)
	m.Signature = fleetagent.SignTelemetryManifest(p.priv, m)
	return fleetclient.TelemetryIngestRequest{Manifest: m, Events: events}, nil
}

func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs < 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// TestLiveDeliveryStudy coordinates the study: it starts the ingress processes and the peers,
// runs the calibration and every planned trial one at a time, reads stored rows after each drain
// deadline, and summarizes the record under the frozen criteria.
func TestLiveDeliveryStudy(t *testing.T) {
	if os.Getenv(modeEnv) != "study" {
		t.Skip("set " + modeEnv + "=study to run the live delivery study")
	}
	apiBin := mustEnv(t, "SYNAPSE_LIVE_DELIVERY_API_BIN")
	apiEnv := readEnvFile(t, mustEnv(t, "SYNAPSE_LIVE_DELIVERY_API_ENV"))
	ownerDSN := mustEnv(t, "SYNAPSE_LIVE_DELIVERY_OWNER_DSN")
	outPath := mustEnv(t, "SYNAPSE_LIVE_DELIVERY_OUT")
	portBase := 18200
	if v := os.Getenv("SYNAPSE_LIVE_DELIVERY_PORT_BASE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("port base: %v", err)
		}
		portBase = n
	}
	adminToken := envValue(apiEnv, "SYNAPSE_API_TOKEN")
	if adminToken == "" {
		t.Fatal("the API env file must set SYNAPSE_API_TOKEN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Minute)
	defer cancel()

	p := studyProtocol()
	if err := p.Validate(); err != nil {
		t.Fatalf("protocol: %v", err)
	}
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}

	// Ingress: the shared process starts first and runs migrations; the dedicated ones follow.
	sharedURL := fmt.Sprintf("http://127.0.0.1:%d", portBase)
	startAPI(ctx, t, apiBin, apiEnv, portBase, "shared")
	dedicated := map[string]string{}
	for i, c := range p.Clients {
		port := portBase + 1 + i
		startAPI(ctx, t, apiBin, apiEnv, port, "dedicated-"+c.Client)
		dedicated[c.Client] = fmt.Sprintf("http://127.0.0.1:%d", port)
	}

	// Each process reads the acceptable-use state itself; accept it through every ingress before
	// any operator call so none refuses the setup with aup_required.
	acceptAUP(ctx, t, sharedURL, adminToken)
	for _, c := range p.Clients {
		acceptAUP(ctx, t, dedicated[c.Client], adminToken)
	}
	policyDigest := admitPolicy(ctx, t, sharedURL, adminToken)
	peers := map[string]*peerProc{}
	agentClient := map[string]string{}
	for _, c := range p.Clients {
		token := mintEnrolToken(ctx, t, sharedURL, adminToken)
		pp := startPeer(ctx, t, c.Client, sharedURL, token, policyDigest)
		peers[c.Client] = pp
		agentClient[pp.agentID] = c.Client
	}

	store := &ownerStore{dsn: ownerDSN, agentClient: agentClient}
	rec := deliverybench.Record{Protocol: p, ProtocolVersion: deliverybench.ProtocolVersion, ProtocolDigest: digest}
	if spec, ok := p.CalibrationSpec(); ok {
		tr := runTrial(ctx, t, p, spec, sharedURL, dedicated, peers, store)
		rec.Calibration = &tr
	}
	for _, spec := range p.Plan() {
		rec.Trials = append(rec.Trials, runTrial(ctx, t, p, spec, sharedURL, dedicated, peers, store))
	}
	for _, pp := range peers {
		pp.quit()
	}

	out := studyOutput{
		Host:     hostFacts(),
		Record:   rec,
		Revision: os.Getenv("SYNAPSE_LIVE_DELIVERY_REVISION"),
	}
	if rec.Calibration != nil {
		if r, err := deliverytrial.Reduce(*rec.Calibration); err == nil {
			out.Calibration = &r
		} else {
			out.CalibrationError = err.Error()
		}
	}
	for _, tr := range rec.Trials {
		r, err := deliverytrial.Reduce(tr)
		if err != nil {
			t.Fatalf("reduce %s: %v", tr.ID, err)
		}
		out.Results = append(out.Results, r)
	}
	cmp, evals, err := deliverybench.Summarize(rec)
	if err != nil {
		out.SummaryError = err.Error()
	} else {
		out.Comparison, out.Evaluations = &cmp, evals
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out.SummaryError != "" {
		t.Fatalf("summarize: %s", out.SummaryError)
	}
	t.Logf("study written to %s", outPath)
}

type studyOutput struct {
	Revision         string                      `json:"revision,omitempty"`
	Host             map[string]string           `json:"host"`
	Record           deliverybench.Record        `json:"record"`
	Calibration      *deliverytrial.TrialResult  `json:"calibration,omitempty"`
	CalibrationError string                      `json:"calibration_error,omitempty"`
	Results          []deliverytrial.TrialResult `json:"results"`
	Comparison       *deliverytrial.Comparison   `json:"comparison,omitempty"`
	Evaluations      []deliverytrial.Evaluation  `json:"evaluations,omitempty"`
	SummaryError     string                      `json:"summary_error,omitempty"`
}

func hostFacts() map[string]string {
	host, _ := os.Hostname()
	return map[string]string{
		"goos": runtime.GOOS, "goarch": runtime.GOARCH, "num_cpu": strconv.Itoa(runtime.NumCPU()),
		"go": runtime.Version(), "hostname": host,
	}
}

func runTrial(ctx context.Context, t *testing.T, p deliverybench.Protocol, spec deliverybench.TrialSpec, sharedURL string, dedicated map[string]string, peers map[string]*peerProc, store *ownerStore) deliverytrial.Trial {
	t.Helper()
	tr := deliverybench.TrialSkeleton(p, spec, time.Now().UTC())
	type result struct {
		idx      int
		attempts []deliverytrial.Attempt
		err      string
	}
	results := make([]result, len(spec.Clients))
	var wg sync.WaitGroup
	for i, c := range spec.Clients {
		ingress := sharedURL
		if spec.Arm == deliverytrial.ArmDedicated {
			ingress = dedicated[c.Client]
		}
		cmd := peerCommand{Ingress: ingress, Plan: c, Events: deliverybench.ClientEvents(tr, c.Client), Retry: p.Retry, DrainDeadline: tr.DrainDeadline}
		wg.Add(1)
		go func(i int, pp *peerProc, cmd peerCommand) {
			defer wg.Done()
			r, err := pp.run(cmd)
			results[i] = result{idx: i, attempts: r.Attempts, err: r.Error}
			if err != nil {
				results[i].err = err.Error()
			}
		}(i, peers[c.Client], cmd)
	}
	wg.Wait()
	var failures []string
	for i, r := range results {
		tr.Attempts = append(tr.Attempts, r.attempts...)
		if r.err != "" {
			failures = append(failures, fmt.Sprintf("%s: %s", spec.Clients[i].Client, r.err))
		}
	}
	if err := (wallClock{}).WaitUntil(ctx, tr.DrainDeadline); err != nil {
		t.Fatalf("wait for drain deadline: %v", err)
	}
	stored, err := store.StoredEvents(ctx, tr.Offered)
	if err != nil {
		failures = append(failures, "read store after drain: "+err.Error())
	} else {
		tr.Stored = deliverybench.OwnStored(tr.Offered, stored)
	}
	if len(failures) > 0 {
		tr.Failure = strings.Join(failures, "; ")
	}
	t.Logf("trial %s (%s): %d offered, %d attempts, %d stored, failure=%q", tr.ID, tr.Arm, len(tr.Offered), len(tr.Attempts), len(tr.Stored), tr.Failure)
	return tr
}

// ownerStore reads the stored identities of a trial's offered events from the backend database,
// with the commit time of the batch that stored each one.
type ownerStore struct {
	dsn         string
	agentClient map[string]string
}

func (s *ownerStore) StoredEvents(ctx context.Context, offered []deliverytrial.OfferedEvent) ([]deliverytrial.StoredEvent, error) {
	ids := make([]string, len(offered))
	for i, o := range offered {
		ids[i] = o.EventID
	}
	conn, err := pgx.Connect(ctx, s.dsn)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	rows, err := conn.Query(ctx, `SELECT e.agent_id, e.event_id, fa.occurred_at
		FROM telemetry_batch_events e
		JOIN fleet_audit_intents fa ON fa.tenant_id = e.tenant_id
			AND fa.action = 'fleet.telemetry.batch_commit' AND fa.target = e.stream_id
			AND fa.metadata->>'epoch' = e.epoch::text AND fa.metadata->>'sequence' = e.sequence::text
		WHERE e.event_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []deliverytrial.StoredEvent
	for rows.Next() {
		var agentID, eventID string
		var at time.Time
		if err := rows.Scan(&agentID, &eventID, &at); err != nil {
			return nil, err
		}
		client, ok := s.agentClient[agentID]
		if !ok {
			return nil, fmt.Errorf("stored event %s belongs to unknown agent %s", eventID, agentID)
		}
		out = append(out, deliverytrial.StoredEvent{Client: client, EventID: eventID, StoredAt: at.UTC()})
	}
	return out, rows.Err()
}

// peerProc is a running peer process and its line protocol.
type peerProc struct {
	name    string
	agentID string
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	lines   *bufio.Scanner
	mu      sync.Mutex
}

func startPeer(ctx context.Context, t *testing.T, name, enrolURL, token, policyDigest string) *peerProc {
	t.Helper()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLiveDeliveryPeer$", "-test.count=1", "-test.timeout=2h")
	cmd.Env = append(os.Environ(),
		modeEnv+"=peer", "GOMAXPROCS=1",
		"PEER_NAME="+name, "PEER_ENROL_URL="+enrolURL, "PEER_ENROL_TOKEN="+token, "PEER_POLICY_DIGEST="+policyDigest,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start peer %s: %v", name, err)
	}
	pp := &peerProc{name: name, cmd: cmd, stdin: stdin, lines: bufio.NewScanner(stdout)}
	pp.lines.Buffer(make([]byte, 1<<20), 64<<20)
	t.Cleanup(func() {
		_ = stdin.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	r, err := pp.next()
	if err != nil {
		t.Fatalf("peer %s setup: %v", name, err)
	}
	if !r.Ready || r.AgentID == "" {
		t.Fatalf("peer %s did not enrol: %s", name, r.Error)
	}
	pp.agentID = r.AgentID
	return pp
}

func (pp *peerProc) next() (peerReply, error) {
	for pp.lines.Scan() {
		line := pp.lines.Text()
		if !strings.HasPrefix(line, linePrefix) {
			continue
		}
		var r peerReply
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, linePrefix)), &r); err != nil {
			return peerReply{}, err
		}
		return r, nil
	}
	if err := pp.lines.Err(); err != nil {
		return peerReply{}, err
	}
	return peerReply{}, io.EOF
}

func (pp *peerProc) run(cmd peerCommand) (peerReply, error) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	b, err := json.Marshal(cmd)
	if err != nil {
		return peerReply{}, err
	}
	if _, err := fmt.Fprintf(pp.stdin, "%s\n", b); err != nil {
		return peerReply{}, err
	}
	return pp.next()
}

func (pp *peerProc) quit() {
	b, _ := json.Marshal(peerCommand{Quit: true})
	_, _ = fmt.Fprintf(pp.stdin, "%s\n", b)
}

func startAPI(ctx context.Context, t *testing.T, bin string, env []string, port int, label string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(slices.Clone(env), fmt.Sprintf("SYNAPSE_HTTP_ADDR=127.0.0.1:%d", port), "GOMAXPROCS=2",
		"PATH="+os.Getenv("PATH"), "HOME="+os.Getenv("HOME"))
	logPath := fmt.Sprintf("%s.%s.log", os.Getenv("SYNAPSE_LIVE_DELIVERY_OUT"), label)
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s ingress: %v", label, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
		}
		_ = logFile.Close()
	})
	deadline := time.Now().Add(90 * time.Second)
	url := fmt.Sprintf("http://127.0.0.1:%d/readyz", port)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s ingress on port %d never became ready; see %s", label, port, logPath)
}

func admitPolicy(ctx context.Context, t *testing.T, base, token string) string {
	t.Helper()
	pol := privacy.DefaultPolicy()
	dispositions := make(map[string]string, len(pol.Dispositions))
	for cat, d := range pol.Dispositions {
		dispositions[string(cat)] = string(d)
	}
	digest := privacy.RedactionPolicyDigest(pol)
	adminPost(ctx, t, base, token, "/api/v1/fleet/privacy-policies", map[string]any{"policy": map[string]any{
		"dispositions": dispositions, "redact_secrets": pol.RedactSecrets,
		"max_arg_len": pol.MaxArgLen, "max_arg_count": pol.MaxArgCount, "max_path_len": pol.MaxPathLen,
		"hash_salt": pol.HashSalt, "version": pol.Version,
	}}, nil, true)
	adminPost(ctx, t, base, token, "/api/v1/fleet/privacy-policies/activate",
		map[string]any{"digest": digest, "operation_id": fmt.Sprintf("live-delivery-%d", time.Now().UnixNano())}, nil, true)
	return digest
}

func acceptAUP(ctx context.Context, t *testing.T, base, token string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/aup", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/aup: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var st struct {
		Version  string `json:"version"`
		Accepted bool   `json:"accepted"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("GET /api/v1/aup decode: %v", err)
	}
	if st.Accepted {
		return
	}
	adminPost(ctx, t, base, token, "/api/v1/aup/accept", map[string]any{"version": st.Version}, nil, true)
}

func mintEnrolToken(ctx context.Context, t *testing.T, base, token string) string {
	t.Helper()
	var resp struct {
		Token string `json:"enrolment_token"`
	}
	adminPost(ctx, t, base, token, "/api/v1/agents/enrolment-tokens", map[string]any{"ttl_seconds": 3600}, &resp, false)
	if resp.Token == "" {
		t.Fatal("enrolment token request returned no token")
	}
	return resp.Token
}

func adminPost(ctx context.Context, t *testing.T, base, token, path string, body, out any, tolerateConflict bool) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if tolerateConflict && resp.StatusCode == http.StatusConflict {
		return
	}
	if resp.StatusCode/100 != 2 {
		t.Fatalf("POST %s: %d %s", path, resp.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("POST %s decode: %v", path, err)
		}
	}
}

func mustEnv(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Fatalf("%s is required", key)
	}
	return v
}

func readEnvFile(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		env = append(env, line)
	}
	return env
}

func envValue(env []string, key string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}
