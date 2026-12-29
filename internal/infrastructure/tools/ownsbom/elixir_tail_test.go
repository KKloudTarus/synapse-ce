package ownsbom

import "testing"

func TestElixirOuterChecksumRequiresLiteralInThisEntry(t *testing.T) {
	digest := mixDigest("other")
	first := `  "first": {:hex, :pkg, "1.0.0", "inner", [:mix], []`
	for name, entry := range map[string]string{
		"next entry":  first + `}, "other": {:hex, :other, "1.0.0", "inner", [:mix], [], "hexpm", "` + digest + `"},`,
		"expression":  first + `, "hexpm", "` + digest + `" <> "extra"},`,
		"nested list": first + `, nil, nil, [[], "hexpm", "` + digest + `"]},`,
	} {
		t.Run(name, func(t *testing.T) {
			cks, ok := mixChecksums(t, entry+"\n")["pkg:hex/pkg@1.0.0"]
			if !ok || len(cks) != 0 {
				t.Errorf("first package present=%v checksums=%v, want present without checksum", ok, cks)
			}
		})
	}
}
