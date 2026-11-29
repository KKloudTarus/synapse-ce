package egressbroker

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/egress"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type testSandboxProcess struct {
	netnsFD int
}

func (p testSandboxProcess) Alive() error            { return nil }
func (p testSandboxProcess) NetworkNamespaceFD() int { return p.netnsFD }

func TestServerFailedSetupBurnsGrant(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	signer, err := NewGrantSigner(make([]byte, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewGrantVerifier(signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	replays := newMemoryGrantReplayStore()
	server := &Server{
		setup: func(context.Context, string, int, ports.EgressPolicy, int) (*egress.Netns, error) {
			return nil, errors.New("injected namespace setup failure")
		},
		verifier: verifier,
		replays:  replays,
		log:      slog.Default(),
		now:      func() time.Time { return now },
		active:   make(map[string]*egress.Netns),
		pending:  make(map[string]struct{}),
	}
	server.recovered.Store(true)
	req := request{
		Version:       protocolVersion,
		Action:        "setup",
		TenantID:      "tenant-test",
		ExecutionKind: "recon",
		ExecutionID:   "execution-1",
		RunID:         "syn1",
		Slot:          1,
		PID:           1234,
		Rules:         []CanonicalRule{{Allow: true, CIDR: "203.0.113.0/24", Ports: []uint16{443}}},
	}
	req.Grant, err = signer.Sign(GrantRequest{
		TenantID:      req.TenantID,
		ExecutionKind: req.ExecutionKind,
		ExecutionID:   req.ExecutionID,
		RunID:         req.RunID,
		Slot:          req.Slot,
		PID:           req.PID,
		Rules:         req.Rules,
	}, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	process := testSandboxProcess{netnsFD: 7}

	if _, err := server.execute(context.Background(), req, process); err == nil || err.Error() != "injected namespace setup failure" {
		t.Fatalf("first setup error = %v, want injected failure", err)
	}
	if _, err := server.execute(context.Background(), req, process); !errors.Is(err, ErrGrantReplay) {
		t.Fatalf("second setup error = %v, want %v", err, ErrGrantReplay)
	}
}

func TestServerReservesRunDuringSetup(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	signer, err := NewGrantSigner(make([]byte, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewGrantVerifier(signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	server := &Server{
		setup: func(context.Context, string, int, ports.EgressPolicy, int) (*egress.Netns, error) {
			close(started)
			<-release
			return nil, errors.New("injected namespace setup failure")
		},
		verifier: verifier,
		replays:  newMemoryGrantReplayStore(),
		log:      slog.Default(),
		now:      func() time.Time { return now },
		active:   make(map[string]*egress.Netns),
		pending:  make(map[string]struct{}),
	}
	server.recovered.Store(true)
	requestFor := func(executionID string) request {
		req := request{Version: protocolVersion, Action: "setup", TenantID: "tenant-test", ExecutionKind: "recon", ExecutionID: executionID, RunID: "syn1", Slot: 1, PID: 1234, Rules: []CanonicalRule{{Allow: true, CIDR: "203.0.113.0/24", Ports: []uint16{443}}}}
		req.Grant, err = signer.Sign(GrantRequest{TenantID: req.TenantID, ExecutionKind: req.ExecutionKind, ExecutionID: req.ExecutionID, RunID: req.RunID, Slot: req.Slot, PID: req.PID, Rules: req.Rules}, now, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}

	firstDone := make(chan error, 1)
	go func() {
		_, err := server.execute(context.Background(), requestFor("execution-1"), testSandboxProcess{netnsFD: 7})
		firstDone <- err
	}()
	<-started
	if _, err := server.execute(context.Background(), requestFor("execution-2"), testSandboxProcess{netnsFD: 7}); err == nil || err.Error() != "run namespace already exists" {
		t.Fatalf("concurrent setup error = %v, want run reservation rejection", err)
	}
	if _, err := server.execute(context.Background(), request{Action: "cleanup", RunID: "syn1"}, nil); err == nil || err.Error() != "run namespace setup is in progress" {
		t.Fatalf("cleanup during setup error = %v, want pending rejection", err)
	}
	close(release)
	if err := <-firstDone; err == nil || err.Error() != "injected namespace setup failure" {
		t.Fatalf("first setup error = %v, want injected failure", err)
	}
	server.mu.Lock()
	_, pending := server.pending["syn1"]
	server.mu.Unlock()
	if pending {
		t.Fatal("failed setup retained the run reservation")
	}
}

// TestServerRefusesRequestsBeforeRecovery pins the launch-gate contract (#1559 section 5): the broker
// answers no request, the readiness probe included, until startup recovery has finished.
func TestServerRefusesRequestsBeforeRecovery(t *testing.T) {
	server := &Server{log: slog.Default(), now: time.Now, active: map[string]*egress.Netns{}, pending: map[string]struct{}{}}
	for _, action := range []string{"probe", "setup", "cleanup"} {
		if _, err := server.execute(context.Background(), request{Version: protocolVersion, Action: action, RunID: "syn1"}, nil); !errors.Is(err, errRecoveryIncomplete) {
			t.Fatalf("%s before recovery: error = %v, want %v", action, err, errRecoveryIncomplete)
		}
	}
}

// TestRunRecoversBeforeListening pins the order inside Server.Run, which needs root and so cannot run
// here: startup recovery completes before the socket is bound, so no client can reach a broker that
// has not recovered.
func TestRunRecoversBeforeListening(t *testing.T) {
	source, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	start := strings.Index(src, "func (s *Server) Run(ctx context.Context) error {")
	end := strings.Index(src, "func (s *Server) handle(")
	if start < 0 || end < start {
		t.Fatal("Server.Run not found")
	}
	run := src[start:end]
	recoverAt := strings.Index(run, "s.recoverStartup(ctx, s.applier)")
	listenAt := strings.Index(run, `net.Listen("unix", s.socketPath)`)
	if recoverAt < 0 || listenAt < 0 || recoverAt > listenAt {
		t.Fatalf("recoverStartup at %d must precede net.Listen at %d in Server.Run", recoverAt, listenAt)
	}
	if strings.Count(run, "net.Listen(") != 1 || strings.Count(src, "recovered.Store(true)") != 1 {
		t.Fatal("Server.Run must bind exactly one listener and only recoverStartup may mark recovery")
	}
}

type fakeRecoverer struct{ recoverErr, probeErr error }

func (f fakeRecoverer) RecoverStale(context.Context) error { return f.recoverErr }
func (f fakeRecoverer) Probe(context.Context) error        { return f.probeErr }

// TestRecoverStartupMarksRecoveredOnlyOnSuccess covers the step Run takes before it listens: the
// server is marked recovered after both stale-state recovery and the enforcement probe succeed.
func TestRecoverStartupMarksRecoveredOnlyOnSuccess(t *testing.T) {
	for _, tt := range []struct {
		name      string
		recoverer fakeRecoverer
		want      bool
	}{
		{"recovery and probe succeed", fakeRecoverer{}, true},
		{"stale recovery fails", fakeRecoverer{recoverErr: errors.New("netns busy")}, false},
		{"enforcement probe fails", fakeRecoverer{probeErr: errors.New("nft missing")}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := &Server{log: slog.Default(), now: time.Now, active: map[string]*egress.Netns{}, pending: map[string]struct{}{}}
			err := server.recoverStartup(context.Background(), tt.recoverer)
			if (err == nil) != tt.want || server.recovered.Load() != tt.want {
				t.Fatalf("recoverStartup() = %v, recovered = %t, want %t", err, server.recovered.Load(), tt.want)
			}
			_, execErr := server.execute(context.Background(), request{Version: protocolVersion, Action: "cleanup", RunID: "syn1"}, nil)
			if refused := errors.Is(execErr, errRecoveryIncomplete); refused == tt.want {
				t.Fatalf("after recoverStartup: execute error = %v, want refused=%t", execErr, !tt.want)
			}
		})
	}
}
