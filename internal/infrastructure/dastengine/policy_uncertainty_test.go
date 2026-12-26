package dastengine

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
)

// TestSanitizedPolicyPanel22Cases reconciles a 22-case synthetic inert fixture table
// (14 policy-issue/uncertain positive cases and 8 protective/not-applicable negative controls)
// across raw HTTP response headers -> redactHeaders -> InterpretPolicy -> SummarizePolicy
// -> repeated JSON serialization. The archived 22-case assessment panel is not in this
// repository, so all header, cookie, URL, and body values below are inert fixtures.
func TestSanitizedPolicyPanel22Cases(t *testing.T) {
	const (
		inertCookie = "inert-session-val-a7c3"
		inertSecret = "inert-header-secret-9b2e"
		inertBody   = "inert-body-excerpt-4f8d"
	)
	type panelCase struct {
		id              string
		positive        bool
		endpoint        string
		headersCaptured bool
		rawHeaders      http.Header
		preSanitized    []string // non-nil when exercising legacy/redacted records already in storage
		wantHSTS        dastcheck.PolicyState
		wantCookies     dastcheck.PolicyState
		wantCounts      map[dastcheck.PolicyState]int
	}
	panel := []panelCase{
		// 14 positive cases (policy missing, weak, malformed, conflicting, or unassessable/not_captured)
		{
			id: "pos-01-hsts-absent", positive: true,
			endpoint: "https://panel.test/p01?token=" + inertSecret, headersCaptured: true,
			rawHeaders:  http.Header{"X-Private": {inertSecret}},
			wantHSTS:    dastcheck.PolicyAbsent,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "pos-02-hsts-disabled", positive: true,
			endpoint: "https://panel.test/p02", headersCaptured: true,
			rawHeaders:  http.Header{"Strict-Transport-Security": {"max-age=0"}},
			wantHSTS:    dastcheck.PolicyWeak,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "pos-03-hsts-malformed-no-max-age", positive: true,
			endpoint: "https://panel.test/p03", headersCaptured: true,
			rawHeaders:  http.Header{"Strict-Transport-Security": {"includeSubDomains"}},
			wantHSTS:    dastcheck.PolicyMalformed,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "pos-04-hsts-conflicting-valid-vs-disabled", positive: true,
			endpoint: "https://panel.test/p04", headersCaptured: true,
			rawHeaders:  http.Header{"Strict-Transport-Security": {"max-age=31536000", "max-age=0"}},
			wantHSTS:    dastcheck.PolicyConflicting,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "pos-05-hsts-conflicting-different-max-age", positive: true,
			endpoint: "https://panel.test/p05", headersCaptured: true,
			rawHeaders:  http.Header{"Strict-Transport-Security": {"max-age=31536000", "max-age=600"}},
			wantHSTS:    dastcheck.PolicyConflicting,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "pos-06-hsts-conflicting-subdomains-directive", positive: true,
			endpoint: "https://panel.test/p06", headersCaptured: true,
			rawHeaders:  http.Header{"Strict-Transport-Security": {"max-age=31536000; includeSubDomains", "max-age=31536000"}},
			wantHSTS:    dastcheck.PolicyConflicting,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "pos-07-hsts-unassessable-stripped-name-only", positive: true,
			endpoint: "https://panel.test/p07", headersCaptured: true,
			preSanitized: []string{"Strict-Transport-Security"},
			wantHSTS:     dastcheck.PolicyUnassessable,
			wantCookies:  dastcheck.PolicyAbsent,
		},
		{
			id: "pos-08-cookie-missing-secure", positive: true,
			endpoint: "https://panel.test/p08", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie":                {"sid=" + inertCookie + "; HttpOnly; SameSite=Strict"},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyWeak,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicyWeak: 1},
		},
		{
			id: "pos-09-cookie-samesite-none", positive: true,
			endpoint: "https://panel.test/p09", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie":                {"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=None"},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyWeak,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicyWeak: 1},
		},
		{
			id: "pos-10-cookie-malformed-no-equals", positive: true,
			endpoint: "https://panel.test/p10", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie":                {"=inert; Secure; HttpOnly; SameSite=Strict"},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyMalformed,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicyMalformed: 1},
		},
		{
			id: "pos-11-cookie-conflicting-samesite-within-header", positive: true,
			endpoint: "https://panel.test/p11", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie":                {"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=Strict; SameSite=Lax"},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyConflicting,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicyConflicting: 1},
		},
		{
			id: "pos-12-cookie-set-twice-different-samesite", positive: true,
			endpoint: "https://panel.test/p12", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie": {
					"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=Strict",
					"sid=" + inertCookie + "2; Secure; HttpOnly; SameSite=Lax",
				},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyConflicting,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicyConflicting: 2},
		},
		{
			id: "pos-13-cookie-set-twice-different-secure-flag", positive: true,
			endpoint: "https://panel.test/p13", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie": {
					"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=Strict",
					"sid=" + inertCookie + "2; HttpOnly; SameSite=Strict",
				},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyConflicting,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicyConflicting: 2},
		},
		{
			id: "pos-14-headers-not-captured-and-redacted-cookie", positive: true,
			endpoint: "https://panel.test/p14", headersCaptured: true,
			preSanitized: []string{"Strict-Transport-Security: valid", "Set-Cookie: [REDACTED]"},
			wantHSTS:     dastcheck.PolicySupported,
			wantCookies:  dastcheck.PolicyUnassessable,
			wantCounts:   map[dastcheck.PolicyState]int{dastcheck.PolicyUnassessable: 1},
		},

		// 8 negative controls (protective policy, repeated identical policy, distinct protective cookies, or plain HTTP)
		{
			id: "neg-01-full-protective-strict", positive: false,
			endpoint: "https://panel.test/n01", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000; includeSubDomains; preload"},
				"Set-Cookie":                {"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=Strict; Path=/"},
				"Authorization":             {"Bearer " + inertSecret},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicySupported,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicySupported: 1},
		},
		{
			id: "neg-02-full-protective-lax", positive: false,
			endpoint: "https://panel.test/n02", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {`MAX-AGE="600"`},
				"Set-Cookie":                {"sid=" + inertCookie + "; SameSite=Lax; HttpOnly; Secure"},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicySupported,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicySupported: 1},
		},
		{
			id: "neg-03-hsts-repeated-canonically-equivalent", positive: false,
			endpoint: "https://panel.test/n03", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000; includeSubDomains", `INCLUDESUBDOMAINS; MAX-AGE="031536000"`},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "neg-04-two-distinct-protective-cookies", positive: false,
			endpoint: "https://panel.test/n04", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie": {
					"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=Strict",
					"prefs=" + inertCookie + "; Secure; HttpOnly; SameSite=Lax",
				},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicySupported,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicySupported: 2},
		},
		{
			id: "neg-05-same-cookie-repeated-identically", positive: false,
			endpoint: "https://panel.test/n05", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000"},
				"Set-Cookie": {
					"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=Strict",
					"sid=" + inertCookie + "2; HttpOnly; SameSite=Strict; Secure",
				},
			},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicySupported,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicySupported: 2},
		},
		{
			id: "neg-06-plain-http-hsts-not-applicable", positive: false,
			endpoint: "http://panel.test/n06", headersCaptured: true,
			rawHeaders: http.Header{
				"Strict-Transport-Security": {"max-age=31536000", "max-age=600"},
				"Set-Cookie":                {"sid=" + inertCookie + "; Secure; HttpOnly; SameSite=Lax"},
			},
			wantHSTS:    dastcheck.PolicyNotApplicable,
			wantCookies: dastcheck.PolicySupported,
			wantCounts:  map[dastcheck.PolicyState]int{dastcheck.PolicySupported: 1},
		},
		{
			id: "neg-07-hsts-protective-no-cookies", positive: false,
			endpoint: "https://panel.test/n07;jsessionid=" + inertSecret, headersCaptured: true,
			rawHeaders:  http.Header{"Strict-Transport-Security": {"max-age=86400"}},
			wantHSTS:    dastcheck.PolicySupported,
			wantCookies: dastcheck.PolicyAbsent,
		},
		{
			id: "neg-08-not-captured-no-false-claim", positive: false,
			endpoint: "https://panel.test/n08", headersCaptured: false,
			rawHeaders:  http.Header{"Strict-Transport-Security": {"max-age=31536000"}},
			wantHSTS:    dastcheck.PolicyNotCaptured,
			wantCookies: dastcheck.PolicyNotCaptured,
		},
	}

	if len(panel) != 22 {
		t.Fatalf("panel len = %d, want 22", len(panel))
	}
	positives, negatives := 0, 0
	var allStatuses []dastcheck.PolicyStatus
	for _, tc := range panel {
		if tc.positive {
			positives++
		} else {
			negatives++
		}
		t.Run(tc.id, func(t *testing.T) {
			headers := tc.preSanitized
			if headers == nil {
				headers = redactHeaders(tc.rawHeaders)
			}
			status := dastcheck.InterpretPolicy(tc.endpoint, tc.headersCaptured, headers)
			if status.HSTS != tc.wantHSTS || status.Cookies != tc.wantCookies || !reflect.DeepEqual(status.CookieStates, tc.wantCounts) {
				t.Fatalf("headers=%q -> status=%+v, want hsts=%s cookies=%s counts=%v", headers, status, tc.wantHSTS, tc.wantCookies, tc.wantCounts)
			}
			allStatuses = append(allStatuses, status)
		})
	}
	if positives != 14 || negatives != 8 {
		t.Fatalf("panel split = %d positives / %d negatives, want 14 / 8", positives, negatives)
	}

	// Repeated serialization of the summarized 22-case panel must be byte-identical and leak no private values.
	summary := dastcheck.SummarizePolicy(allStatuses)
	first, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []dastcheck.PolicyStatus
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(dastcheck.SummarizePolicy(decoded))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("repeated serialization drifted:\n%s\n%s", first, second)
	}
	lower := strings.ToLower(string(first))
	for _, forbidden := range []string{inertCookie, inertSecret, inertBody, "31536000", "includesubdomains", "jsessionid", "sid", "prefs"} {
		if strings.Contains(lower, strings.ToLower(forbidden)) {
			t.Fatalf("serialized panel status leaked %q: %s", forbidden, first)
		}
	}
}

func TestRedactHeadersCombinesMixedCaseHeaderKeys(t *testing.T) {
	headers := http.Header{
		"Strict-Transport-Security": {"max-age=31536000"},
		"strict-transport-security": {"max-age=600"},
		"Set-Cookie":                {"sid=inert-1; Secure; HttpOnly; SameSite=Strict"},
		"set-cookie":                {"sid=inert-2; HttpOnly; SameSite=Strict"},
	}
	got := redactHeaders(headers)
	status := dastcheck.InterpretPolicy("https://app.test/", true, got)
	if status.HSTS != dastcheck.PolicyConflicting || status.Cookies != dastcheck.PolicyConflicting {
		t.Fatalf("mixed-case headers=%q -> status=%+v, want both conflicting", got, status)
	}
}
