package sourcepolicy

import "testing"

func TestSecretScanReads(t *testing.T) {
	for p, want := range map[string]bool{
		"pod.yaml": true, "bin.yaml": true, "cabin/pod.yaml": true, "bin": true, ".gitlab-ci.yml": true,
		"bin/app.properties": false, "a/.gradle/x.xml": false, "infra/.terraform/m/pod.yaml": false,
		"poetry.lock": false, "go.SUM": false, "logo.svg": false,
	} {
		if got := SecretScanReads(p); got != want {
			t.Errorf("SecretScanReads(%q)=%t, want %t", p, got, want)
		}
	}
}

func TestCredentialRules(t *testing.T) {
	for _, cwe := range []string{"CWE-259", "CWE-312", "CWE-321", "CWE-522", "CWE-798"} {
		if !CredentialCWE(cwe) {
			t.Errorf("%s is not a credential weakness", cwe)
		}
	}
	if CredentialCWE("CWE-79") || CredentialCWE("") {
		t.Error("another weakness counts as a credential")
	}
	// The catalog gives these a general weakness, so only this list knows them.
	for _, key := range []string{"arm-secret-in-output", "gitlab-ci-registry-password-on-command-line"} {
		if !CredentialConfigurationRule(key) {
			t.Errorf("%s is not a credential rule", key)
		}
	}
	if CredentialConfigurationRule("kubernetes-privileged") {
		t.Error("kubernetes-privileged counts as a credential rule")
	}
}
