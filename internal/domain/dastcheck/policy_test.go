package dastcheck

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestClassifyHSTS(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"max-age=31536000", HSTSTokenValid},
		{"max-age=31536000; includeSubDomains; preload", HSTSTokenValid},
		{`MAX-AGE="600"`, HSTSTokenValid},
		{"includeSubDomains; max-age=1", HSTSTokenValid},
		{"max-age=0", HSTSTokenDisabled},
		{"max-age=0; includeSubDomains", HSTSTokenDisabled},
		{"", HSTSTokenMalformed},
		{"includeSubDomains", HSTSTokenMalformed},
		{"max-age", HSTSTokenMalformed},
		{"max-age=abc", HSTSTokenMalformed},
		{"max-age=-1", HSTSTokenMalformed},
		// delta-seconds is digits only; a browser ignores any other form.
		{"max-age=+600", HSTSTokenMalformed},
		{"max-age=-0", HSTSTokenMalformed},
		{"max-age=0x10", HSTSTokenMalformed},
		{`max-age="600`, HSTSTokenMalformed},
		{`max-age=600"`, HSTSTokenMalformed},
		{`max-age=""`, HSTSTokenMalformed},
		{"max-age=99999999999999999999999", HSTSTokenValid},
		{"max-age=000", HSTSTokenDisabled},
		{"max-age=600; max-age=0", HSTSTokenMalformed},
		{"max-age=600; preload; PRELOAD", HSTSTokenMalformed},
	} {
		if got := ClassifyHSTS(tc.raw); got != tc.want {
			t.Errorf("ClassifyHSTS(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestSanitizeSetCookieKeepsOnlyTheAttributeVocabulary(t *testing.T) {
	const value = "inert-cookie-value-7f3a"
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"sid=" + value, ""},
		{"sid=" + value + "; Secure; HttpOnly; SameSite=Strict", "secure;httponly;samesite=strict"},
		{"sid=" + value + "; SameSite=Lax; HttpOnly; Secure; Path=/; Domain=app.test", "secure;httponly;samesite=lax"},
		{"sid=" + value + "; Secure; SameSite=None", "secure;samesite=none"},
		{"sid=" + value + "; Secure; HttpOnly; SameSite=" + value, "secure;httponly;samesite=invalid"},
		{"sid=" + value + "; SameSite=Lax; SameSite=None", "samesite=conflicting"},
		{"sid=" + value + "; SameSite=Lax; SameSite=lax", "samesite=lax"},
		{"secure=" + value + "; HttpOnly", "httponly"},
	} {
		got := SanitizeSetCookie(tc.raw)
		if got != tc.want {
			t.Errorf("SanitizeSetCookie(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if strings.Contains(got, value) || strings.Contains(got, "sid") {
			t.Fatalf("cookie name or value survived sanitization: %q", got)
		}
	}
}

func TestInterpretPolicyKeepsMissingConflictingAndUnassessableApart(t *testing.T) {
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
		{"headers not captured", https, false, []string{"Strict-Transport-Security: valid"}, PolicyNotCaptured, PolicyNotCaptured, nil},
		{"nothing recorded", https, true, nil, PolicyAbsent, PolicyAbsent, nil},
		{"working policy", https, true, []string{"Strict-Transport-Security: valid", "Set-Cookie: secure;httponly;samesite=lax"}, PolicySupported, PolicySupported, map[PolicyState]int{PolicySupported: 1}},
		{"hsts disabled", https, true, []string{"Strict-Transport-Security: disabled"}, PolicyWeak, PolicyAbsent, nil},
		{"hsts malformed", https, true, []string{"Strict-Transport-Security: malformed"}, PolicyMalformed, PolicyAbsent, nil},
		{"hsts conflicting", https, true, []string{"Strict-Transport-Security: valid", "Strict-Transport-Security: disabled"}, PolicyConflicting, PolicyAbsent, nil},
		{"hsts repeated identically", https, true, []string{"Strict-Transport-Security: valid", "Strict-Transport-Security: valid"}, PolicySupported, PolicyAbsent, nil},
		{"hsts over plain http", "http://app.test/", true, []string{"Strict-Transport-Security: valid"}, PolicyNotApplicable, PolicyAbsent, nil},
		{"missing hsts over plain http", "http://app.test/", true, nil, PolicyNotApplicable, PolicyAbsent, nil},
		{"legacy hsts record kept only the name", https, true, []string{"Strict-Transport-Security"}, PolicyUnassessable, PolicyAbsent, nil},
		{"cookie missing flags", https, true, []string{"Set-Cookie: httponly;samesite=strict"}, PolicyAbsent, PolicyWeak, map[PolicyState]int{PolicyWeak: 1}},
		{"cookie samesite none", https, true, []string{"Set-Cookie: secure;httponly;samesite=none"}, PolicyAbsent, PolicyWeak, map[PolicyState]int{PolicyWeak: 1}},
		{"cookie samesite invalid", https, true, []string{"Set-Cookie: secure;httponly;samesite=invalid"}, PolicyAbsent, PolicyMalformed, map[PolicyState]int{PolicyMalformed: 1}},
		{"cookie samesite conflicting", https, true, []string{"Set-Cookie: secure;httponly;samesite=conflicting"}, PolicyAbsent, PolicyConflicting, map[PolicyState]int{PolicyConflicting: 1}},
		{"legacy cookie record kept a bare samesite", https, true, []string{"Set-Cookie: secure;httponly;samesite"}, PolicyAbsent, PolicyUnassessable, map[PolicyState]int{PolicyUnassessable: 1}},
		{"legacy record missing a flag is still weak", https, true, []string{"Set-Cookie: httponly;samesite"}, PolicyAbsent, PolicyWeak, map[PolicyState]int{PolicyWeak: 1}},
		{"weak cookie is not hidden by a good one", https, true, []string{"Set-Cookie: secure;httponly;samesite=strict", "Set-Cookie: secure;samesite=lax"}, PolicyAbsent, PolicyWeak, map[PolicyState]int{PolicySupported: 1, PolicyWeak: 1}},
		{"unassessable cookie is not hidden by a good one", https, true, []string{"Set-Cookie: secure;httponly;samesite=strict", "Set-Cookie: secure;httponly;samesite"}, PolicyAbsent, PolicyUnassessable, map[PolicyState]int{PolicySupported: 1, PolicyUnassessable: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := InterpretPolicy(tc.endpoint, tc.captured, tc.headers)
			if got.HSTS != tc.hsts || got.Cookies != tc.cookies || !reflect.DeepEqual(got.CookieStates, tc.counts) {
				t.Fatalf("InterpretPolicy = %+v, want hsts=%s cookies=%s counts=%v", got, tc.hsts, tc.cookies, tc.counts)
			}
			if strings.Contains(got.Endpoint, "inert-query-token") || strings.Contains(got.Endpoint, "frag") {
				t.Fatalf("endpoint kept its query or fragment: %q", got.Endpoint)
			}
		})
	}
}

// TestPolicyStatusSerializesWithoutPrivateMaterial runs inert raw headers through the helper-side
// sanitizers, interprets the result, and serializes it twice. The output must be byte-identical
// and must not contain any raw header value.
func TestPolicyStatusSerializesWithoutPrivateMaterial(t *testing.T) {
	const cookieValue = "inert-session-4c1d"
	const hstsValue = "max-age=31536000; includeSubDomains"
	headers := []string{
		"Set-Cookie: " + SanitizeSetCookie("sid="+cookieValue+"; Secure; HttpOnly; SameSite=None; Domain=private.test"),
		"Strict-Transport-Security: " + ClassifyHSTS(hstsValue),
	}
	records := SummarizePolicy([]PolicyStatus{
		InterpretPolicy("https://b.test/x?token="+cookieValue, true, headers),
		InterpretPolicy("https://a.test/", true, nil),
	})
	first, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []PolicyStatus
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(SummarizePolicy(decoded))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("repeated serialization changed:\n%s\n%s", first, second)
	}
	for _, private := range []string{cookieValue, "sid", "private.test", "31536000", "includesubdomains", "token"} {
		if strings.Contains(strings.ToLower(string(first)), strings.ToLower(private)) {
			t.Fatalf("serialized policy status contains %q: %s", private, first)
		}
	}
	if records[0].Endpoint != "https://a.test/" || records[1].HSTS != PolicySupported || records[1].Cookies != PolicyWeak {
		t.Fatalf("records = %+v", records)
	}
}

// TestInterpretPolicyDropsAnUnparsableEndpoint covers a recorded URL that url.Parse rejects. The raw
// string still carries its query, fragment and user info, so none of it may reach the status or its
// serialized form, while the headers are still interpreted.
func TestInterpretPolicyDropsAnUnparsableEndpoint(t *testing.T) {
	const marker = "inert-marker-7f2a"
	headers := []string{"Strict-Transport-Security: valid", "Set-Cookie: secure;samesite=lax"}
	for _, endpoint := range []string{
		"https://app.test/%zz?session=" + marker + "#" + marker,
		"https://" + marker + ":pw@app.test/%zz",
		"https://app.test/a b%?" + marker,
		"http://[::1/%" + marker,
		// Opaque URLs parse, but everything after the scheme would be kept.
		"https:" + marker + ":pw@app.test/x?q=1",
		"mailto:" + marker + "@app.test",
	} {
		t.Run(endpoint, func(t *testing.T) {
			got := InterpretPolicy(endpoint, true, headers)
			if got.Endpoint != "" {
				t.Fatalf("Endpoint = %q, want empty for an unparsable URL", got.Endpoint)
			}
			if got.Cookies != PolicyWeak {
				t.Fatalf("Cookies = %s, want the headers still interpreted", got.Cookies)
			}
			raw, err := json.Marshal(SummarizePolicy([]PolicyStatus{got}))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), marker) || strings.Contains(string(raw), "%zz") {
				t.Fatalf("serialized status kept part of the raw URL: %s", raw)
			}
		})
	}
}

// TestSummarizePolicyMergesAnEndpointWithoutHidingAWeakResponse covers one endpoint recorded twice
// with different query strings: whichever order the responses come in, the weak one decides.
func TestSummarizePolicyMergesAnEndpointWithoutHidingAWeakResponse(t *testing.T) {
	supported := InterpretPolicy("https://app.test/p?a=inert-1", true, []string{"Strict-Transport-Security: valid", "Set-Cookie: secure;httponly;samesite=lax"})
	weak := InterpretPolicy("https://app.test/p?b=inert-2", true, []string{"Strict-Transport-Security: disabled", "Set-Cookie: secure;httponly;samesite=none"})
	uncaptured := InterpretPolicy("https://app.test/p", false, nil)
	noCookie := InterpretPolicy("https://app.test/p", true, []string{"Strict-Transport-Security: valid"})
	unparsable := InterpretPolicy("https://app.test/%zz", true, nil)
	for _, tc := range []struct {
		name    string
		records []PolicyStatus
		want    []PolicyStatus
	}{
		{"supported then weak", []PolicyStatus{supported, weak}, []PolicyStatus{{Endpoint: "https://app.test/p", HSTS: PolicyWeak, Cookies: PolicyWeak, CookieStates: map[PolicyState]int{PolicySupported: 1, PolicyWeak: 1}}}},
		{"weak then supported", []PolicyStatus{weak, supported}, []PolicyStatus{{Endpoint: "https://app.test/p", HSTS: PolicyWeak, Cookies: PolicyWeak, CookieStates: map[PolicyState]int{PolicySupported: 1, PolicyWeak: 1}}}},
		{"uncaptured response adds nothing", []PolicyStatus{uncaptured, supported}, []PolicyStatus{{Endpoint: "https://app.test/p", HSTS: PolicySupported, Cookies: PolicySupported, CookieStates: map[PolicyState]int{PolicySupported: 1}}}},
		{"response without cookies", []PolicyStatus{noCookie, uncaptured}, []PolicyStatus{{Endpoint: "https://app.test/p", HSTS: PolicySupported, Cookies: PolicyAbsent}}},
		{"unparsable records stay apart", []PolicyStatus{unparsable, unparsable}, []PolicyStatus{unparsable, unparsable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SummarizePolicy(tc.records); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("SummarizePolicy = %+v, want %+v", got, tc.want)
			}
		})
	}
}
