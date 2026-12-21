package dastengine

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// TestRedactHeadersRecordsPolicyStateNotValues pins the sanitized form the helper stores for the
// response-policy headers: a state token for HSTS, the attribute vocabulary for cookies, and no raw
// value of either.
func TestRedactHeadersRecordsPolicyStateNotValues(t *testing.T) {
	const cookieValue = "inert-cookie-2b9e"
	for _, tc := range []struct {
		name    string
		headers http.Header
		want    []string
	}{
		{"working policy", http.Header{
			"Strict-Transport-Security": {"max-age=31536000; includeSubDomains"},
			"Set-Cookie":                {"sid=" + cookieValue + "; Secure; HttpOnly; SameSite=Lax; Path=/"},
		}, []string{"Set-Cookie: secure;httponly;samesite=lax", "Strict-Transport-Security: valid"}},
		{"disabled hsts and samesite none", http.Header{
			"Strict-Transport-Security": {"max-age=0"},
			"Set-Cookie":                {"sid=" + cookieValue + "; Secure; HttpOnly; SameSite=None"},
		}, []string{"Set-Cookie: secure;httponly;samesite=none", "Strict-Transport-Security: disabled"}},
		{"conflicting hsts headers", http.Header{
			"Strict-Transport-Security": {"max-age=600", "max-age=0"},
		}, []string{"Strict-Transport-Security: disabled", "Strict-Transport-Security: valid"}},
		{"malformed hsts and bare cookie", http.Header{
			"Strict-Transport-Security": {"includeSubDomains"},
			"Set-Cookie":                {"sid=" + cookieValue},
		}, []string{"Set-Cookie: ", "Strict-Transport-Security: malformed"}},
		{"other headers dropped", http.Header{
			"Authorization": {"Bearer " + cookieValue},
			"X-Api-Key":     {cookieValue},
		}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := redactHeaders(tc.headers)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("redactHeaders = %q, want %q", got, tc.want)
			}
			joined := strings.ToLower(strings.Join(got, "\n"))
			for _, private := range []string{cookieValue, "sid", "max-age", "includesubdomains", "path=/"} {
				if strings.Contains(joined, private) {
					t.Fatalf("sanitized headers contain %q: %q", private, got)
				}
			}
		})
	}
}
