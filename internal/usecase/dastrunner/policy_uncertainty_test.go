package dastrunner

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
)

func TestSealedHeadProbePreservesPolicyConflictsWithoutRawValues(t *testing.T) {
	const target = "https://app.acme.test/login"
	for _, tc := range []struct {
		name        string
		response    string
		wantHSTS    dastcheck.PolicyState
		wantCookies dastcheck.PolicyState
	}{
		{
			name: "conflicting HSTS max-age and duplicate cookie with differing flags",
			response: "HTTP/1.1 200 OK\r\n" +
				"Strict-Transport-Security: max-age=31536000\r\n" +
				"strict-transport-security: max-age=600\r\n" +
				"Set-Cookie: sid=INERTCOOKIE1; Secure; HttpOnly; SameSite=Strict\r\n" +
				"set-cookie: sid=INERTCOOKIE2; HttpOnly; SameSite=Strict\r\n" +
				"X-Private: INERTHEADER\r\n\r\n",
			wantHSTS:    dastcheck.PolicyConflicting,
			wantCookies: dastcheck.PolicyConflicting,
		},
		{
			name: "folded conflicting HSTS and malformed Set-Cookie",
			response: "HTTP/1.1 200 OK\r\n" +
				"Strict-Transport-Security:\r\n max-age=31536000; includeSubDomains\r\n" +
				"Strict-Transport-Security: max-age=31536000\r\n" +
				"Set-Cookie: =INERTCOOKIE; Secure; HttpOnly; SameSite=Strict\r\n\r\n",
			wantHSTS:    dastcheck.PolicyConflicting,
			wantCookies: dastcheck.PolicyMalformed,
		},
		{
			name: "canonically equivalent HSTS and distinct protective cookies stay supported",
			response: "HTTP/1.1 200 OK\r\n" +
				"Strict-Transport-Security: max-age=600; includeSubDomains\r\n" +
				"Strict-Transport-Security: INCLUDESUBDOMAINS; MAX-AGE=\"0600\"\r\n" +
				"Set-Cookie: sid=INERTCOOKIE1; Secure; HttpOnly; SameSite=Strict\r\n" +
				"Set-Cookie: prefs=INERTCOOKIE2; Secure; HttpOnly; SameSite=Lax\r\n\r\n",
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicySupported,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{out: []byte(tc.response + "\nSYNAPSE_HTTP_STATUS:200\n")}
			svc := newServiceForTest(t, runner, &fakeApplier{})
			got, err := svc.Execute(context.Background(), admittedAction(t, agent.ModeManual, agent.RiskIntrusive, target), Probe{
				JudgmentID: "j-1", URL: target, Method: "HEAD", ExpectedStatus: 200,
			})
			if err != nil {
				t.Fatal(err)
			}
			item, ok, err := svc.evidence.LookupSealedByID(context.Background(), "eng-1", got.Evidence)
			if err != nil || !ok {
				t.Fatalf("sealed evidence: ok=%v err=%v", ok, err)
			}
			raw := string(item.Content)
			for _, forbidden := range []string{"INERT", "31536000", "600", "sid=", "prefs="} {
				if strings.Contains(raw, forbidden) {
					t.Fatalf("sealed HEAD probe leaked %q: %s", forbidden, raw)
				}
			}
			var sealed sealedResult
			if err := json.Unmarshal(item.Content, &sealed); err != nil {
				t.Fatal(err)
			}
			// Repeated serialization of sealedResult keeps the sanitized policy excerpt byte-identical.
			again, err := json.Marshal(sealed)
			if err != nil {
				t.Fatal(err)
			}
			if string(again) != raw {
				t.Fatalf("repeated sealedResult serialization drifted:\nfirst:  %s\nsecond: %s", raw, again)
			}
			lines := strings.Split(strings.TrimSpace(sealed.BodyExcerpt), "\n")
			status := dastcheck.InterpretPolicy(target, true, lines)
			if status.HSTS != tc.wantHSTS || status.Cookies != tc.wantCookies {
				t.Fatalf("sealed HEAD excerpt=%q -> status=%+v, want hsts=%s cookies=%s", sealed.BodyExcerpt, status, tc.wantHSTS, tc.wantCookies)
			}
		})
	}
}
