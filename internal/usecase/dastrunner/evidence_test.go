package dastrunner

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
)

func TestSealedProbeEvidenceKeepsNoPrivateValue(t *testing.T) {
	const target = "https://app.acme.test/a;sid=INERTTAIL/b%3Bv=INERTTAIL?q=canary"
	for _, tc := range []struct{ name, method, response, want string }{
		{"head", "HEAD", "HTTP/1.1 200 INERTTAIL\r\nServer: INERTTAIL\r\nX-Session-Id: INERTTAIL\r\nAuthorization: Bearer INERTTAIL\r\n" +
			"Strict-Transport-Security: max-age=600; note=INERTTAIL\r\nSet-Cookie: prefs=uid=7&sig=INERTTAIL; Secure\r\n" +
			"set-cookie: a=\"INERTTAIL\"; HttpOnly; SameSite=Lax; Path=/INERTTAIL\r\n\r\n",
			"HTTP/1.1 200\nServer: [REDACTED]\nX-Session-Id: [REDACTED]\nAuthorization: [REDACTED]\nStrict-Transport-Security: valid\nSet-Cookie: secure\nset-cookie: httponly;samesite=lax\n"},
		{"folded headers", "HEAD", "HTTP/2 302\r\nLocation: /x\r\n ?code=INERTTAIL\r\nSet-Cookie: a=b;\r\n\tSecure; HttpOnly; x=INERTTAIL\r\nStrict-Transport-Security:\r\n max-age=0\r\n\r\n",
			"HTTP/2 302\nLocation: [REDACTED]\nSet-Cookie: secure;httponly\nStrict-Transport-Security: disabled\n"},
		{"lines that are not headers", "HEAD", " INERTTAIL\nINERTTAIL\nINERT TAIL: INERTTAIL\n" + strings.Repeat("INERTTAIL", 10) + ": x\n",
			"[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED]\n"},
		{"nested json", "GET", `{"user":{"access_token":"INERTTAIL","list":["INERTTAIL",{"k":"INERTTAIL"}]}}`, "[REDACTED]"},
		{"url-encoded and quoted", "GET", `a%3DINERTTAIL&session="x INERTTAIL"; Bearer INERTTAIL`, "[REDACTED]"},
		{"unlabelled text", "GET", "<p>INERTTAIL</p>", "[REDACTED]"},
		{"empty body", "GET", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{out: []byte(tc.response + "\nSYNAPSE_HTTP_STATUS:200\n")}
			svc := newServiceForTest(t, runner, &fakeApplier{})
			got, err := svc.Execute(context.Background(), admittedAction(t, agent.ModeManual, agent.RiskIntrusive, target), Probe{
				JudgmentID: "j-1", URL: target, Method: tc.method, ExpectedStatus: 200,
			})
			if err != nil {
				t.Fatal(err)
			}
			item, ok, err := svc.evidence.LookupSealedByID(context.Background(), "eng-1", got.Evidence)
			if err != nil || !ok {
				t.Fatalf("sealed evidence: ok=%v err=%v", ok, err)
			}
			if strings.Contains(string(item.Content), "INERT") {
				t.Fatalf("private value sealed: %s", item.Content)
			}
			var sealed sealedResult
			if err := json.Unmarshal(item.Content, &sealed); err != nil {
				t.Fatal(err)
			}
			if sealed.BodyExcerpt != tc.want || sealed.Status != 200 || sealed.URLPath != "/a/b" || sealed.BodySHA256 == "" {
				t.Fatalf("sealed = %+v, want excerpt %q", sealed, tc.want)
			}
		})
	}
}

// The inputs are several megabytes, so a scan that is not linear does not finish in test time.
func TestEvidenceExcerptIsBounded(t *testing.T) {
	for name, block := range map[string]string{
		"many headers": "HTTP/1.1 200 OK\r\n" + strings.Repeat("X-A: INERT\r\n", 400_000),
		"many folds":   "Set-Cookie: a=INERT\r\n" + strings.Repeat(" INERT;\r\n", 400_000),
		"one line":     "Set-Cookie: " + strings.Repeat("INERT;=", 600_000),
	} {
		t.Run(name, func(t *testing.T) {
			got := evidenceExcerpt("HEAD", []byte(block))
			if strings.Contains(got, "INERT") || len(got) > maxExcerptBytes+len("[TRUNCATED]\n") {
				t.Fatalf("excerpt is %d bytes: %.200q", len(got), got)
			}
			if truncated := strings.HasSuffix(got, "[TRUNCATED]\n"); truncated != (name == "many headers") {
				t.Fatalf("truncated = %v", truncated)
			}
		})
	}
}
