package dotnetreach

import "testing"

// AssemblyWithNamespaces gives the tests outside the package a readable assembly.
func AssemblyWithNamespaces(t *testing.T, namespaces ...string) []byte {
	return assemblyWithNamespaces(t, namespaces...)
}
