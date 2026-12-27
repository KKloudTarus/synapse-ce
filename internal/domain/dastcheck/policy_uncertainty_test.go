package dastcheck

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestClassifyHSTSRejectsInvalidDirectiveForms(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"includeSubDomains with value is malformed", "max-age=31536000; includeSubDomains=true", HSTSTokenMalformed},
		{"empty directive name is malformed", "max-age=31536000; =inert", HSTSTokenMalformed},
		{"extension directive with value remains valid", "max-age=600; note=inert", HSTSTokenValid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyHSTS(tc.raw); got != tc.want {
				t.Fatalf("ClassifyHSTS(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestSanitizeHSTSHeadersDetectsConflictsAndNormalizesEquivalence(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []string
		want []string
	}{
		{"nil input", nil, nil},
		{"empty input", []string{}, nil},
		{"single valid", []string{"max-age=31536000"}, []string{HSTSTokenValid}},
		{"different positive max-age", []string{"max-age=31536000", "max-age=600"}, []string{HSTSTokenConflicting, HSTSTokenConflicting}},
		{"reversed different positive max-age", []string{"max-age=600", "max-age=31536000"}, []string{HSTSTokenConflicting, HSTSTokenConflicting}},
		{"different includeSubDomains", []string{"max-age=31536000; includeSubDomains", "max-age=31536000"}, []string{HSTSTokenConflicting, HSTSTokenConflicting}},
		{"different preload", []string{"max-age=31536000; includeSubDomains; preload", "max-age=31536000; includeSubDomains"}, []string{HSTSTokenConflicting, HSTSTokenConflicting}},
		{"equivalent leading zeros and quoting", []string{"max-age=31536000; includeSubDomains", `INCLUDESUBDOMAINS; MAX-AGE="0031536000"`}, []string{HSTSTokenValid, HSTSTokenValid}},
		{"huge max-age equivalent", []string{"max-age=0099999999999999999999999", "max-age=99999999999999999999999"}, []string{HSTSTokenValid, HSTSTokenValid}},
		{"huge max-age differing last digit", []string{"max-age=99999999999999999999998", "max-age=99999999999999999999999"}, []string{HSTSTokenConflicting, HSTSTokenConflicting}},
		{"valid and disabled keep distinct tokens", []string{"max-age=600", "max-age=0"}, []string{HSTSTokenValid, HSTSTokenDisabled}},
		{"two differing valid plus disabled", []string{"max-age=31536000", "max-age=600", "max-age=0"}, []string{HSTSTokenConflicting, HSTSTokenConflicting, HSTSTokenDisabled}},
		{"two disabled headers remain disabled", []string{"max-age=0", "max-age=0; includeSubDomains"}, []string{HSTSTokenDisabled, HSTSTokenDisabled}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeHSTSHeaders(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("SanitizeHSTSHeaders(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestSanitizeSetCookieRejectsMalformedCookiePair(t *testing.T) {
	const value = "inert-cookie-value-9e41"
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"missing equals sign", "not-a-cookie", CookieTokenMalformed},
		{"empty cookie name", "=" + value + "; Secure; HttpOnly; SameSite=Strict", CookieTokenMalformed},
		{"empty header value", "", CookieTokenMalformed},
		{"whitespace only", "   ", CookieTokenMalformed},
		{"missing equals with attributes", "Secure; HttpOnly; SameSite=Lax", CookieTokenMalformed},
		{"valid bare cookie stays empty attribute list", "sid=" + value, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeSetCookie(tc.raw)
			if got != tc.want {
				t.Fatalf("SanitizeSetCookie(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if strings.Contains(got, value) || strings.Contains(got, "sid") {
				t.Fatalf("private cookie text survived sanitization: %q", got)
			}
		})
	}
}

func TestSanitizeSetCookiesHandlesDuplicateAndDistinctCookies(t *testing.T) {
	const val = "inert-cookie-token-3c5a"
	for _, tc := range []struct {
		name string
		raw  []string
		want []string
	}{
		{"nil input", nil, nil},
		{"empty input", []string{}, nil},
		{
			name: "same cookie differing SameSite",
			raw: []string{
				"sid=" + val + "; Secure; HttpOnly; SameSite=Strict",
				"sid=" + val + "2; Secure; HttpOnly; SameSite=Lax",
			},
			want: []string{
				"secure;httponly;samesite=strict;conflicting",
				"secure;httponly;samesite=lax;conflicting",
			},
		},
		{
			name: "same cookie with whitespace around name and bare second cookie",
			raw: []string{
				" sid =" + val + "; Secure; HttpOnly; SameSite=Strict",
				"sid=" + val + "2",
			},
			want: []string{
				"secure;httponly;samesite=strict;conflicting",
				"conflicting",
			},
		},
		{
			name: "three entries same cookie where third differs marks all three",
			raw: []string{
				"sid=" + val + "; Secure; HttpOnly; SameSite=Strict",
				"sid=" + val + "2; Secure; HttpOnly; SameSite=Strict",
				"sid=" + val + "3; HttpOnly; SameSite=Strict",
			},
			want: []string{
				"secure;httponly;samesite=strict;conflicting",
				"secure;httponly;samesite=strict;conflicting",
				"httponly;samesite=strict;conflicting",
			},
		},
		{
			name: "case-distinct cookie names per RFC 6265 do not conflict",
			raw: []string{
				"SID=" + val + "; Secure; HttpOnly; SameSite=Strict",
				"sid=" + val + "2; Secure; HttpOnly; SameSite=Lax",
			},
			want: []string{
				"secure;httponly;samesite=strict",
				"secure;httponly;samesite=lax",
			},
		},
		{
			name: "malformed cookie alongside valid cookie does not trigger false conflict",
			raw: []string{
				"=bad; Secure; HttpOnly; SameSite=Strict",
				"sid=" + val + "; Secure; HttpOnly; SameSite=Strict",
			},
			want: []string{
				"malformed",
				"secure;httponly;samesite=strict",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeSetCookies(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("SanitizeSetCookies = %q, want %q", got, tc.want)
			}
			joined := strings.ToLower(strings.Join(got, "\n"))
			if strings.Contains(joined, val) || strings.Contains(joined, "sid") {
				t.Fatalf("private cookie text survived sanitization: %q", got)
			}
		})
	}
}

func TestInterpretPolicyPreservesConflictingMalformedAndUnassessable(t *testing.T) {
	const https = "https://app.test/account?session=inert-query-token#frag"
	for _, tc := range []struct {
		name     string
		endpoint string
		captured bool
		headers  []string
		hsts     PolicyState
		cookies  PolicyState
		counts   map[PolicyState]int
	}{
		{
			name:     "hsts conflicting token",
			endpoint: https,
			captured: true,
			headers:  []string{"Strict-Transport-Security: conflicting"},
			hsts:     PolicyConflicting,
			cookies:  PolicyAbsent,
		},
		{
			name:     "hsts valid mixed with redacted is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Strict-Transport-Security: valid", "Strict-Transport-Security: [REDACTED]"},
			hsts:     PolicyUnassessable,
			cookies:  PolicyAbsent,
		},
		{
			name:     "hsts disabled mixed with redacted is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Strict-Transport-Security: disabled", "Strict-Transport-Security: [REDACTED]"},
			hsts:     PolicyUnassessable,
			cookies:  PolicyAbsent,
		},
		{
			name:     "hsts conflicting mixed with redacted remains conflicting",
			endpoint: https,
			captured: true,
			headers:  []string{"Strict-Transport-Security: conflicting", "Strict-Transport-Security: [REDACTED]"},
			hsts:     PolicyConflicting,
			cookies:  PolicyAbsent,
		},
		{
			name:     "hsts valid mixed with bare legacy header is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Strict-Transport-Security: valid", "Strict-Transport-Security"},
			hsts:     PolicyUnassessable,
			cookies:  PolicyAbsent,
		},
		{
			name:     "hsts valid and disabled with redacted is still conflicting",
			endpoint: https,
			captured: true,
			headers:  []string{"Strict-Transport-Security: valid", "Strict-Transport-Security: disabled", "Strict-Transport-Security: [REDACTED]"},
			hsts:     PolicyConflicting,
			cookies:  PolicyAbsent,
		},
		{
			name:     "bare set-cookie header without colon is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie"},
			hsts:     PolicyAbsent,
			cookies:  PolicyUnassessable,
			counts:   map[PolicyState]int{PolicyUnassessable: 1},
		},
		{
			name:     "redacted set-cookie header is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: [REDACTED]"},
			hsts:     PolicyAbsent,
			cookies:  PolicyUnassessable,
			counts:   map[PolicyState]int{PolicyUnassessable: 1},
		},
		{
			name:     "partially redacted set-cookie header is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: secure;httponly;[REDACTED]"},
			hsts:     PolicyAbsent,
			cookies:  PolicyUnassessable,
			counts:   map[PolicyState]int{PolicyUnassessable: 1},
		},
		{
			name:     "valued boolean flag in sanitized cookie is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: secure=true;httponly;samesite=strict"},
			hsts:     PolicyAbsent,
			cookies:  PolicyUnassessable,
			counts:   map[PolicyState]int{PolicyUnassessable: 1},
		},
		{
			name:     "empty attribute list after colon remains weak bare cookie",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: "},
			hsts:     PolicyAbsent,
			cookies:  PolicyWeak,
			counts:   map[PolicyState]int{PolicyWeak: 1},
		},
		{
			name:     "malformed set-cookie token",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: malformed"},
			hsts:     PolicyAbsent,
			cookies:  PolicyMalformed,
			counts:   map[PolicyState]int{PolicyMalformed: 1},
		},
		{
			name:     "duplicate cookie with conflicting flags token",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: secure;httponly;samesite=strict;conflicting", "Set-Cookie: httponly;samesite=strict;conflicting"},
			hsts:     PolicyAbsent,
			cookies:  PolicyConflicting,
			counts:   map[PolicyState]int{PolicyConflicting: 2},
		},
		{
			name:     "duplicate bare cookie with conflicting token",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: secure;httponly;samesite=strict;conflicting", "Set-Cookie: conflicting"},
			hsts:     PolicyAbsent,
			cookies:  PolicyConflicting,
			counts:   map[PolicyState]int{PolicyConflicting: 2},
		},
		{
			name:     "conflicting duplicate cookie alongside unrelated weak cookie preserves both counts",
			endpoint: https,
			captured: true,
			headers: []string{
				"Set-Cookie: secure;httponly;samesite=strict;conflicting",
				"Set-Cookie: httponly;samesite=strict;conflicting",
				"Set-Cookie: httponly",
			},
			hsts:    PolicyAbsent,
			cookies: PolicyWeak,
			counts:  map[PolicyState]int{PolicyConflicting: 2, PolicyWeak: 1},
		},
		{
			name:     "repeated differing samesite in one sanitized line is conflicting",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: secure;httponly;samesite=lax;samesite=strict"},
			hsts:     PolicyAbsent,
			cookies:  PolicyConflicting,
			counts:   map[PolicyState]int{PolicyConflicting: 1},
		},
		{
			name:     "mixed valued and bare samesite in one sanitized line is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: secure;httponly;samesite=lax;samesite"},
			hsts:     PolicyAbsent,
			cookies:  PolicyUnassessable,
			counts:   map[PolicyState]int{PolicyUnassessable: 1},
		},
		{
			name:     "bare then valued samesite in one sanitized line is unassessable",
			endpoint: https,
			captured: true,
			headers:  []string{"Set-Cookie: secure;httponly;samesite;samesite=lax"},
			hsts:     PolicyAbsent,
			cookies:  PolicyUnassessable,
			counts:   map[PolicyState]int{PolicyUnassessable: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := InterpretPolicy(tc.endpoint, tc.captured, tc.headers)
			if got.HSTS != tc.hsts || got.Cookies != tc.cookies || !reflect.DeepEqual(got.CookieStates, tc.counts) {
				t.Fatalf("InterpretPolicy = %+v, want hsts=%s cookies=%s counts=%v", got, tc.hsts, tc.cookies, tc.counts)
			}
		})
	}
}

func TestSummarizePolicyPreservesStatesAcrossMergesAndRepeatedSerialization(t *testing.T) {
	// Merging a record whose CookieStates map was omitted must not downgrade cookies to absent.
	merged := SummarizePolicy([]PolicyStatus{
		{Endpoint: "https://app.test/p", HSTS: PolicySupported, Cookies: PolicyConflicting},
		{Endpoint: "https://app.test/p", HSTS: PolicySupported, Cookies: PolicyAbsent},
	})
	if len(merged) != 1 || merged[0].Cookies != PolicyConflicting {
		t.Fatalf("merged = %+v, want cookies=%s", merged, PolicyConflicting)
	}

	// Unrecognized stored states must normalize to unassessable rather than vanishing or returning "".
	singleUnknown := SummarizePolicy([]PolicyStatus{{Endpoint: "https://app.test/solo", HSTS: PolicyState(""), Cookies: PolicyState("future_state")}})
	if len(singleUnknown) != 1 || singleUnknown[0].HSTS != PolicyUnassessable || singleUnknown[0].Cookies != PolicyUnassessable {
		t.Fatalf("single unknown = %+v, want hsts=%s cookies=%s", singleUnknown, PolicyUnassessable, PolicyUnassessable)
	}
	unknown := SummarizePolicy([]PolicyStatus{
		{Endpoint: "https://app.test/u", HSTS: PolicyState("future_state"), Cookies: PolicyState("future_state")},
		{Endpoint: "https://app.test/u", HSTS: PolicySupported, Cookies: PolicySupported, CookieStates: map[PolicyState]int{PolicySupported: 1}},
	})
	if len(unknown) != 1 || unknown[0].HSTS != PolicyUnassessable || unknown[0].Cookies != PolicyUnassessable {
		t.Fatalf("unknown merge = %+v, want hsts=%s cookies=%s", unknown, PolicyUnassessable, PolicyUnassessable)
	}

	// A bare cookie state and a counted one keep the most limiting state in either order.
	counted := PolicyStatus{Endpoint: "https://app.test/m", HSTS: PolicySupported, Cookies: PolicySupported, CookieStates: map[PolicyState]int{PolicySupported: 1}}
	bare := PolicyStatus{Endpoint: "https://app.test/m", HSTS: PolicySupported, Cookies: PolicyWeak}
	for _, pair := range [][]PolicyStatus{{bare, counted}, {counted, bare}} {
		got := SummarizePolicy(pair)
		if len(got) != 1 || got[0].Cookies != PolicyWeak || !reflect.DeepEqual(got[0].CookieStates, map[PolicyState]int{PolicySupported: 1}) {
			t.Fatalf("bare/counted merge = %+v, want cookies=%s", got, PolicyWeak)
		}
	}

	// Single record with non-positive counts normalizes empty map to nil and isolates caller mutation.
	callerCounts := map[PolicyState]int{PolicySupported: 1, PolicyWeak: 0}
	isolated := SummarizePolicy([]PolicyStatus{
		{Endpoint: "https://app.test/iso", HSTS: PolicySupported, Cookies: PolicySupported, CookieStates: callerCounts},
		{Endpoint: "https://app.test/zero", HSTS: PolicySupported, Cookies: PolicyAbsent, CookieStates: map[PolicyState]int{PolicyWeak: 0}},
	})
	callerCounts[PolicyWeak] = 99
	if isolated[0].CookieStates[PolicyWeak] != 0 || isolated[1].CookieStates != nil {
		t.Fatalf("isolated = %+v", isolated)
	}

	// Repeated JSON marshal/unmarshal/summarize must be byte-identical.
	raw, err := json.Marshal(merged)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []PolicyStatus
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(SummarizePolicy(decoded))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(again) {
		t.Fatalf("repeated serialization drifted:\nfirst:  %s\nsecond: %s", raw, again)
	}
}

func TestPolicySanitizersScaleLinearlyOnLargeInputs(t *testing.T) {
	const count = 20_000
	hsts := make([]string, count)
	cookies := make([]string, count)
	for i := range count {
		hsts[i] = "max-age=31536000; includeSubDomains"
		cookies[i] = "sid=inert; Secure; HttpOnly; SameSite=Strict"
	}
	hsts[count-1] = "max-age=600"
	cookies[count-1] = "sid=inert; HttpOnly; SameSite=Strict"

	gotHSTS := SanitizeHSTSHeaders(hsts)
	if len(gotHSTS) != count || gotHSTS[0] != HSTSTokenConflicting || gotHSTS[count-1] != HSTSTokenConflicting {
		t.Fatalf("large HSTS len=%d first=%q last=%q", len(gotHSTS), gotHSTS[0], gotHSTS[count-1])
	}
	gotCookies := SanitizeSetCookies(cookies)
	if len(gotCookies) != count || !strings.HasSuffix(gotCookies[0], ";conflicting") || !strings.HasSuffix(gotCookies[count-1], ";conflicting") {
		t.Fatalf("large cookies len=%d first=%q last=%q", len(gotCookies), gotCookies[0], gotCookies[count-1])
	}
	hugeMalformed := SanitizeSetCookie("not-a-cookie;" + strings.Repeat("Secure;", 100_000))
	if hugeMalformed != CookieTokenMalformed {
		t.Fatalf("huge malformed cookie = %q, want %q", hugeMalformed, CookieTokenMalformed)
	}
}

// A stored state without counts must survive subsequent merges, even after the first
// merge adds counts to the summary (#2020).
func TestSummarizePolicyKeepsUncountedCookieStateAcrossThreeRecords(t *testing.T) {
	counted := PolicyStatus{
		Endpoint: "https://app.test/m", HSTS: PolicySupported, Cookies: PolicySupported,
		CookieStates: map[PolicyState]int{PolicySupported: 1},
	}
	for _, state := range []PolicyState{PolicyWeak, PolicyConflicting, PolicyMalformed, PolicyUnassessable} {
		t.Run(string(state), func(t *testing.T) {
			for i := range 3 {
				records := []PolicyStatus{counted, counted, counted}
				records[i] = PolicyStatus{Endpoint: counted.Endpoint, HSTS: PolicySupported, Cookies: state}
				got := SummarizePolicy(records)
				if len(got) != 1 || got[0].Cookies != state || !reflect.DeepEqual(got[0].CookieStates, map[PolicyState]int{PolicySupported: 2}) {
					t.Errorf("uncounted record at index %d: got %+v, want %s and two supported cookies", i, got, state)
				}
			}
		})
	}
}
