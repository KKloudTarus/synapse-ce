package dastchecks

import "testing"

// TestPolicyUncertaintyTokensKeepPassivePredicatesUnchanged proves that the new conflicting and
// malformed tokens preserve existing passive check behavior without changing when security-headers
// or cookie-security-flags fire.
func TestPolicyUncertaintyTokensKeepPassivePredicatesUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name         string
		headers      []string
		wantHSTSFire bool
		wantCookFire bool
	}{
		{
			name:         "conflicting HSTS header counts as present for security-headers check",
			headers:      []string{"strict-transport-security: conflicting"},
			wantHSTSFire: false,
			wantCookFire: false,
		},
		{
			name:         "conflicting cookie with all three flags does not fire cookie-security-flags",
			headers:      []string{"strict-transport-security: valid", "set-cookie: secure;httponly;samesite=strict;conflicting", "set-cookie: secure;httponly;samesite=lax;conflicting"},
			wantHSTSFire: false,
			wantCookFire: false,
		},
		{
			name:         "conflicting cookie missing Secure still fires cookie-security-flags",
			headers:      []string{"strict-transport-security: valid", "set-cookie: secure;httponly;samesite=strict;conflicting", "set-cookie: httponly;samesite=strict;conflicting"},
			wantHSTSFire: false,
			wantCookFire: true,
		},
		{
			name:         "bare conflicting cookie fires cookie-security-flags",
			headers:      []string{"strict-transport-security: valid", "set-cookie: conflicting"},
			wantHSTSFire: false,
			wantCookFire: true,
		},
		{
			name:         "malformed cookie fires cookie-security-flags",
			headers:      []string{"strict-transport-security: valid", "set-cookie: malformed"},
			wantHSTSFire: false,
			wantCookFire: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fired := firedChecks(t, observed("https://app.test/p", 200, true, "", tc.headers...))
			if fired["security-headers"] != tc.wantHSTSFire {
				t.Fatalf("security-headers fired=%v, want %v", fired["security-headers"], tc.wantHSTSFire)
			}
			if fired["cookie-security-flags"] != tc.wantCookFire {
				t.Fatalf("cookie-security-flags fired=%v, want %v", fired["cookie-security-flags"], tc.wantCookFire)
			}
		})
	}
}
