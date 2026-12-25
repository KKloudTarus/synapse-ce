package sourcepolicy

import (
	"path"
	"strings"
)

var credentialCWEs = map[string]struct{}{
	"CWE-259": {}, "CWE-312": {}, "CWE-321": {}, "CWE-522": {}, "CWE-798": {},
}

// CredentialCWE reports whether a finding with this weakness says that its file holds a credential.
func CredentialCWE(cwe string) bool {
	_, ok := credentialCWEs[cwe]
	return ok
}

// The configuration scanner reports a rule key and no weakness. The last two rules have a more general weakness
// in the catalog, but the line they report can hold the credential itself.
var credentialConfigurationRules = map[string]struct{}{
	"arm-hardcoded-secret":            {},
	"cloudformation-plaintext-secret": {},
	"compose-secret-in-env":           {},
	"dockerfile-private-key-copy":     {},
	"dockerfile-secret-in-arg":        {},
	"dockerfile-secret-in-env":        {},
	"dockerfile-secret-in-run":        {},
	"kubernetes-configmap-credential": {},
	"kubernetes-secret-in-env":        {},
	"kubernetes-secret-in-manifest":   {},
	"terraform-plaintext-secret":      {},

	"arm-secret-in-output":                        {},
	"gitlab-ci-registry-password-on-command-line": {},
}

// CredentialConfigurationRule reports whether this configuration rule says that its file holds a credential.
func CredentialConfigurationRule(key string) bool {
	_, ok := credentialConfigurationRules[key]
	return ok
}

// SecretScanReads reports whether the secret scan looks at a file with this path. It passes over the others
// without calling the scan incomplete, so a scan without a hit says nothing about them.
func SecretScanReads(p string) bool {
	segments := strings.Split(p, "/")
	for _, segment := range segments[:len(segments)-1] {
		switch segment {
		case ".gradle", ".terraform", "bin":
			return false
		}
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".lock", ".sum", ".svg":
		return false
	}
	return true
}
