package fleetclient

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestClientRoundTrips(t *testing.T) {
	var gotProto, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProto = r.Header.Get(protoHeader)
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/v1/fleet/enrol":
			var req EnrolRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Name == "" {
				t.Errorf("enrol should carry a name")
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(EnrolResponse{AgentID: "a1", Token: "tok", CertificatePEM: "PEM"})
		case "/api/v1/fleet/heartbeat":
			w.WriteHeader(http.StatusOK)
		case "/api/v1/fleet/work/claim":
			_ = json.NewEncoder(w).Encode([]Order{{ID: "o1", Capability: "scan.host"}})
		case "/api/v1/fleet/work/o1/progress":
			w.WriteHeader(http.StatusOK)
		case "/api/v1/fleet/work/o1/result":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["status"] != "succeeded" {
				t.Errorf("result status = %q", body["status"])
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c := New(srv.URL, 5*time.Second)
	ctx := context.Background()

	enr, err := c.Enrol(ctx, "enrol-token", EnrolRequest{Name: "host1", Platform: "linux"})
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	if enr.Token != "tok" || enr.CertificatePEM != "PEM" {
		t.Fatalf("enrol response not decoded: %+v", enr)
	}
	if gotProto != protoVersion {
		t.Fatalf("proto header not set, got %q", gotProto)
	}
	if gotAuth != "Bearer enrol-token" {
		t.Fatalf("enrol should use the enrol token, got %q", gotAuth)
	}

	if _, err := c.Heartbeat(ctx, enr.Token, EnrolRequest{Name: "host1"}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	orders, err := c.ClaimWork(ctx, enr.Token, 4)
	if err != nil || len(orders) != 1 || orders[0].ID != "o1" {
		t.Fatalf("claim: %v %v", orders, err)
	}
	if gotAuth != "Bearer tok" {
		t.Fatalf("post-enrol calls must use the agent token, got %q", gotAuth)
	}
	if err := c.Progress(ctx, enr.Token, "o1", "lease-1"); err != nil {
		t.Fatalf("progress: %v", err)
	}
	if err := c.SubmitResult(ctx, enr.Token, "o1", "lease-1", "succeeded", "12 packages"); err != nil {
		t.Fatalf("result: %v", err)
	}
}

func TestClientUsesDedicatedEnrollmentURL(t *testing.T) {
	var enrollmentCalls, fleetCalls int
	enrollment := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/fleet/enrol" {
			http.NotFound(w, r)
			return
		}
		enrollmentCalls++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(EnrolResponse{AgentID: "a1", Token: "agent-token"})
	}))
	t.Cleanup(enrollment.Close)
	fleet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/fleet/heartbeat" {
			http.NotFound(w, r)
			return
		}
		fleetCalls++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fleet.Close)

	client := NewWithEnrollmentURL(fleet.URL, enrollment.URL, time.Second)
	credential, err := client.Enrol(context.Background(), "one-time-token", EnrolRequest{Name: "agent"})
	if err != nil {
		t.Fatalf("enroll through bootstrap host: %v", err)
	}
	if _, err := client.Heartbeat(context.Background(), credential.Token, EnrolRequest{}); err != nil {
		t.Fatalf("heartbeat through fleet host: %v", err)
	}
	if enrollmentCalls != 1 || fleetCalls != 1 {
		t.Fatalf("calls enrollment=%d fleet=%d, want 1 each", enrollmentCalls, fleetCalls)
	}
}

func TestClientPostEnrollmentUsesMTLSWithoutBearer(t *testing.T) {
	now := time.Now().UTC()
	caCertPEM, caKeyPEM, err := fleetca.GenerateCA("fleet-test-ca", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := fleetca.New(caCertPEM, caKeyPEM, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, keyPEM, err := GenerateKeyAndCSR("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.Issue(csrPEM, "agent-1", "tenant-1", now)
	if err != nil {
		t.Fatal(err)
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caCertPEM) {
		t.Fatal("append client CA")
	}

	var heartbeatCalls, keyRegistrationCalls int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			t.Error("request did not carry a verified client certificate")
		} else if got := r.TLS.PeerCertificates[0].Subject.CommonName; got != "agent-1" {
			t.Errorf("client certificate identity = %q, want agent-1", got)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("post-enrollment request retained bearer fallback: %q", got)
		}
		switch r.URL.Path {
		case "/api/v1/fleet/heartbeat":
			heartbeatCalls++
		case "/api/v1/fleet/keys":
			keyRegistrationCalls++
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientRoots,
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client := New(srv.URL, 5*time.Second)
	client.http.Transport = srv.Client().Transport
	if err := client.ActivateCredential(Credential{CertificatePEM: string(certPEM)}, keyPEM); err != nil {
		t.Fatalf("activate mTLS credential: %v", err)
	}
	if _, err := client.Heartbeat(context.Background(), "legacy-bearer", EnrolRequest{}); err != nil {
		t.Fatalf("mTLS heartbeat: %v", err)
	}
	pub, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := fleetagent.NewSigningKey("agent-1", fleetagent.PurposeTelemetryBatch, pub, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.RegisterTelemetrySigningKey(context.Background(), "legacy-bearer", signingKey, fleetagent.ProveKeyPossession(privateKey, signingKey)); err != nil {
		t.Fatalf("mTLS signing-key rotation registration: %v", err)
	}
	if heartbeatCalls != 1 || keyRegistrationCalls != 1 {
		t.Fatalf("mTLS calls = heartbeat:%d key-registration:%d", heartbeatCalls, keyRegistrationCalls)
	}
}

func TestActivateCredentialRejectsMissingCertificateOutsideLoopback(t *testing.T) {
	client := New("https://control.example", time.Second)
	if err := client.ActivateCredential(Credential{Token: "bearer"}, nil); err == nil {
		t.Fatal("non-loopback post-enrollment transport accepted a bearer-only credential")
	}

	local := New("http://127.0.0.1:8080", time.Second)
	if err := local.ActivateCredential(Credential{Token: "bearer"}, nil); err != nil {
		t.Fatalf("explicit loopback development transport should retain bearer auth: %v", err)
	}
}

func TestClientNon2xxIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, 5*time.Second)
	if _, err := c.Heartbeat(context.Background(), "t", EnrolRequest{}); err == nil {
		t.Fatalf("a 500 must surface as an error")
	} else if status, retryAfter, ok := HTTPStatus(err); !ok || status != 500 || retryAfter != "7" {
		t.Fatalf("HTTP metadata = status=%d retry-after=%q ok=%v err=%v", status, retryAfter, ok, err)
	}
}

func TestDetectionKeyAndBatchWireShape(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	pub, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fleetagent.NewSigningKey("agent-1", fleetagent.PurposeDetectionBatch, pub, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	proof := fleetagent.ProveKeyPossession(privateKey, key)
	event := detection.Event{Class: detection.ClassProcess, At: now, Host: "asset-1",
		Process: &detection.ProcessEvent{PID: 42, PPID: 1, Comm: "curl"}}
	value := detection.Detection{RuleID: "proc.curl", RuleVersion: 1, Class: detection.ClassProcess,
		Severity: shared.SeverityHigh, HostID: "asset-1", AgentID: "agent-1",
		Evidence: []detection.Event{event}, ObservedCount: 1, Observed: now}
	item := fleetagent.DetectionBatchItem{ID: "det-1", Detection: value, AssetID: "asset-1"}
	body, _ := json.Marshal(value)
	batch := fleetagent.AgentBatch{AgentID: "agent-1", EngagementID: "eng-1", Sequence: 1, KeyID: key.KeyID,
		Detections: []fleetagent.DetectionRef{{ID: item.ID, ContentSHA256: fleetagent.DetectionContentHash(body, item.AssetID)}}}
	batch.Signature = fleetagent.SignBatch(privateKey, batch)

	var keyCalls, batchCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/api/v1/fleet/keys":
			keyCalls++
			var request struct {
				PublicKey string    `json:"public_key"`
				Purpose   string    `json:"purpose"`
				NotBefore time.Time `json:"not_before"`
				NotAfter  time.Time `json:"not_after"`
				Proof     string    `json:"proof"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if request.Purpose != string(fleetagent.PurposeDetectionBatch) || request.Proof != proof || request.PublicKey == "" || !request.NotAfter.Equal(key.NotAfter) {
				t.Errorf("key registration = %#v", request)
			}
			w.WriteHeader(http.StatusCreated)
		case "/api/v1/fleet/detections":
			batchCalls++
			var request struct {
				Batch fleetagent.AgentBatch           `json:"batch"`
				Items []fleetagent.DetectionBatchItem `json:"items"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if err := fleetagent.VerifyBatch(pub, request.Batch); err != nil || len(request.Items) != 1 || request.Items[0].ID != item.ID {
				t.Errorf("detection request batch=%#v items=%#v verify=%v", request.Batch, request.Items, err)
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	client := New(srv.URL, time.Second)
	if err := client.RegisterDetectionKey(context.Background(), "token", key, proof); err != nil {
		t.Fatal(err)
	}
	if err := client.SendDetectionBatch(context.Background(), "token", batch, []fleetagent.DetectionBatchItem{item}); err != nil {
		t.Fatal(err)
	}
	if keyCalls != 1 || batchCalls != 1 {
		t.Fatalf("key calls=%d batch calls=%d", keyCalls, batchCalls)
	}
}

func TestSendDetectionBatchV2RequiresExactReceipt(t *testing.T) {
	batch := fleetagent.AgentBatchV2{
		Context: "synapse-agent-detection-batch:v3", Version: 3, AgentID: "agent-1", EngagementID: "eng-1",
		Sequence: 1, KeyID: "key-1", Detections: []fleetagent.DetectionRefV2{{ID: "d1"}, {ID: "d2"}},
	}
	items := []fleetagent.DetectionBatchItemV2{{ID: "d1"}, {ID: "d2"}}
	digest := hex.EncodeToString(fleetagent.DetectionBatchManifestDigest(batch))
	prefix := `{"engagement_id":"eng-1","manifest_sha256":"` + digest + `","missing":0,"replay":false,`
	full := prefix + `"sealed":2,"skipped":0,"confirmed_ids":["d2","d1"],"pending_ids":[],"unresolved_ids":[]}`
	t.Run("lost body after headers", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if requests.Add(1) == 1 {
				w.Header().Set("Content-Length", "1024")
				_, _ = io.WriteString(w, prefix)
				return
			}
			_, _ = io.WriteString(w, strings.NewReplacer(`"sealed":2`, `"sealed":0`, `"skipped":0`, `"skipped":2`, "false", "true").Replace(full))
		}))
		t.Cleanup(srv.Close)
		c := New(srv.URL, time.Second)
		if err := c.SendDetectionBatchV2(t.Context(), "", batch, items); !IsNetworkError(err) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("partial response lost transport cause: %v", err)
		}
		if err := c.SendDetectionBatchV2(t.Context(), "", batch, items); err != nil {
			t.Fatalf("replay: %v", err)
		}
	})
	pending := prefix + `"sealed":1,"skipped":0,"confirmed_ids":["d1"],"pending_ids":["d2"],"unresolved_ids":[]}`
	for _, tc := range []struct {
		name    string
		body    string
		want    error
		invalid bool
	}{
		{name: "fresh", body: full},
		{name: "replay", body: strings.NewReplacer(`"sealed":2`, `"sealed":0`, `"skipped":0`, `"skipped":2`, "false", "true").Replace(full)},
		{name: "pending", body: pending, want: ports.ErrDetectionPending},
		{name: "unresolved", body: prefix + `"sealed":0,"skipped":1,"confirmed_ids":["d2"],"pending_ids":[],"unresolved_ids":["d1"]}`, want: ports.ErrDetectionUnresolved},
		{name: "mixed unresolved and pending", body: prefix + `"sealed":0,"skipped":0,"confirmed_ids":[],"pending_ids":["d2"],"unresolved_ids":["d1"]}`, want: ports.ErrDetectionUnresolved},
		{name: "empty", invalid: true},
		{name: "counts only", body: `{"sealed":2,"skipped":0}`, invalid: true},
		{name: "wrong engagement", body: strings.Replace(full, "eng-1", "eng-2", 1), invalid: true},
		{name: "stale manifest", body: strings.Replace(full, digest, strings.Repeat("0", 64), 1), invalid: true},
		{name: "duplicate id", body: strings.Replace(full, `"d2"`, `"d1"`, 1), invalid: true},
		{name: "foreign id", body: strings.Replace(full, `"d2"`, `"d3"`, 1), invalid: true},
		{name: "omitted id", body: strings.Replace(pending, `["d2"]`, "[]", 1), invalid: true},
		{name: "overlapping outcomes", body: strings.Replace(pending, `["d2"]`, `["d1"]`, 1), invalid: true},
		{name: "wrong count", body: strings.Replace(full, `"sealed":2`, `"sealed":1`, 1), invalid: true},
		{name: "negative count", body: strings.Replace(full, `"sealed":2,"skipped":0`, `"sealed":3,"skipped":-1`, 1), invalid: true},
		{name: "missing count", body: strings.Replace(full, `"skipped":0,`, "", 1), invalid: true},
		{name: "null outcome", body: strings.Replace(full, `"pending_ids":[]`, `"pending_ids":null`, 1), invalid: true},
		{name: "missing outcome", body: strings.Replace(full, `,"unresolved_ids":[]`, "", 1), invalid: true},
		{name: "ambiguous receipt", body: strings.Replace(full, "{", `{"sealed":0,`, 1), invalid: true},
		{name: "truncated", body: strings.TrimSuffix(full, "}"), invalid: true},
		{name: "trailing value", body: full + "{}", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			err := New(srv.URL, time.Second).SendDetectionBatchV2(t.Context(), "", batch, items)
			if tc.invalid {
				if err == nil || IsNetworkError(err) || errors.Is(err, ports.ErrDetectionPending) || errors.Is(err, ports.ErrDetectionUnresolved) {
					t.Fatalf("expected invalid receipt error, got %v", err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("delivery result = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDetectionBatchErrorTranslationIsEndpointSpecific(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		detection  bool
		wantKeyErr bool
	}{
		{name: "detection forbidden", status: http.StatusForbidden, detection: true, wantKeyErr: true},
		{name: "detection conflict", status: http.StatusConflict, detection: true},
		{name: "heartbeat forbidden", status: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "rejected", tc.status)
			}))
			t.Cleanup(srv.Close)
			client := New(srv.URL, time.Second)

			var err error
			if tc.detection {
				err = client.SendDetectionBatch(context.Background(), "token", fleetagent.AgentBatch{}, nil)
				v2Err := client.SendDetectionBatchV2(t.Context(), "token", fleetagent.AgentBatchV2{}, nil)
				if v2Err == nil || errors.Is(v2Err, ports.ErrDetectionSigningKeyRejected) != tc.wantKeyErr {
					t.Fatalf("v2 signing-key rejection = %v, want %t", v2Err, tc.wantKeyErr)
				}
			} else {
				_, err = client.Heartbeat(context.Background(), "token", EnrolRequest{})
			}
			if err == nil {
				t.Fatal("request unexpectedly succeeded")
			}
			if got := errors.Is(err, ports.ErrDetectionSigningKeyRejected); got != tc.wantKeyErr {
				t.Fatalf("signing-key rejection = %t, want %t: %v", got, tc.wantKeyErr, err)
			}
			status, _, ok := HTTPStatus(err)
			if tc.wantKeyErr {
				if ok {
					t.Fatalf("translated signing-key rejection still exposes HTTP status %d", status)
				}
				return
			}
			if !ok || status != tc.status {
				t.Fatalf("HTTP status = %d, ok=%t, want %d: %v", status, ok, tc.status, err)
			}
		})
	}
}

func TestNetworkFailureRetainsTypedCause(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	client := New(url, 100*time.Millisecond)
	_, err := client.Heartbeat(context.Background(), "token", EnrolRequest{})
	if err == nil || !IsNetworkError(err) {
		t.Fatalf("network error not classified: %v", err)
	}
	var netErr *NetworkError
	if !errors.As(err, &netErr) || netErr.Path != "/api/v1/fleet/heartbeat" {
		t.Fatalf("network error metadata = %#v", netErr)
	}
}
