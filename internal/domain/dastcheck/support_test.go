package dastcheck

import "testing"

func TestClassifyClaim(t *testing.T) {
	for _, tc := range []struct {
		name      string
		check     string
		version   int
		tokens    []string
		support   ClaimSupport
		structure string
	}{
		{"source map with recorded structure", "sensitive-public-artifact", 3, []string{"source_map_path"}, SupportStructural, StructureSourceMapDocument},
		{"source map from a later proof version", "sensitive-public-artifact", 4, []string{"source_map_path"}, SupportStructural, StructureSourceMapDocument},
		{"source map stored before the structure check", "sensitive-public-artifact", 2, []string{"source_map_path"}, SupportUnknown, ""},
		{"source map stored as version 1", "sensitive-public-artifact", 1, []string{"source_map_path"}, SupportUnknown, ""},
		{"well-known keyword source", "sensitive-public-artifact", 3, []string{"well_known_path", "body:source"}, SupportUnverified, ""},
		{"well-known keyword private", "sensitive-public-artifact", 3, []string{"well_known_path", "body:private"}, SupportUnverified, ""},
		{"well-known keyword on an old proof", "sensitive-public-artifact", 2, []string{"well_known_path", "body:private"}, SupportUnverified, ""},
		{"no predicate recorded", "sensitive-public-artifact", 3, nil, SupportUnknown, ""},
		{"unrecognized predicate", "sensitive-public-artifact", 3, []string{"archive_path"}, SupportUnknown, ""},
		{"source map token with extra tokens", "sensitive-public-artifact", 3, []string{"source_map_path", "body:source"}, SupportUnknown, ""},
		{"header check keeps its own predicate", "security-headers", 2, nil, SupportStructural, ""},
		{"cookie check keeps its own predicate", "cookie-security-flags", 2, nil, SupportStructural, ""},
		{"marker check keeps its own predicate", "auth-configured-weakness", 2, []string{"body:synapse-auth-weakness"}, SupportStructural, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			support, structure := ClassifyClaim(tc.check, tc.version, tc.tokens)
			if support != tc.support || structure != tc.structure {
				t.Fatalf("ClassifyClaim(%q, %d, %v) = (%q, %q), want (%q, %q)", tc.check, tc.version, tc.tokens, support, structure, tc.support, tc.structure)
			}
		})
	}
}
