package lockdeps

import (
	"strings"
	"testing"
)

func TestTruncatedCargoDependenciesAreIncomplete(t *testing.T) {
	for _, source := range []string{"", "source = \"registry+https://example.test\"\n"} {
		for _, end := range []string{"\"child", "'child"} {
			out := &found{name: dashed, locked: map[string]bool{}, depended: map[string]bool{}, crates: map[string][2]string{}}
			data := "[[package]]\nname = \"parent\"\nversion = \"1\"\n" + source + "dependencies = [\n " + end
			if readCargo([]byte(data), func(string) bool { return false }, out) {
				t.Fatal("truncated dependency list was accepted")
			}
		}
	}
}

func TestBunNullWorkspaceIsIncomplete(t *testing.T) {
	out := &found{name: strings.ToLower, locked: map[string]bool{}, depended: map[string]bool{}, aliases: map[string][]string{}}
	if readBun([]byte(`{"workspaces":{"missing":null},"packages":{}}`), func(string) bool { return false }, out) {
		t.Fatal("null workspace was accepted")
	}
}

func TestWorkspaceAndComposerDependenciesRequireScannedSource(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		read       lockFormat
	}{
		{"composer", `{"packages":[{"name":"app/own","version":"1","dist":{"type":"path","url":"packages/own"},"require":{"child":"1"}}]}`, readComposer},
		{"yarn", "__metadata:\n  version: 8\n\"own@workspace:packages/own\":\n  version: 1\n  resolution: \"own@workspace:packages/own\"\n  dependencies:\n    child: \"npm:1\"\n", readYarn},
		{"bun package", `{"packages":{"own":["own@workspace:packages/own",{"dependencies":{"child":"1"}}]}}`, readBun},
		{"bun workspace", `{"workspaces":{"packages/own":{"dependencies":{"child":"1"}}},"packages":{}}`, readBun},
	} {
		for _, scanned := range []bool{false, true} {
			t.Run(tc.name+"/"+map[bool]string{true: "scanned", false: "missing"}[scanned], func(t *testing.T) {
				out := &found{name: strings.ToLower, locked: map[string]bool{}, depended: map[string]bool{}, aliases: map[string][]string{}}
				if !tc.read([]byte(tc.data), func(p string) bool { return p == "packages/own" && scanned }, out) {
					t.Fatal("valid lockfile was rejected")
				}
				if out.depended["child"] == scanned {
					t.Fatalf("child depended = %v, source scanned = %v", out.depended["child"], scanned)
				}
			})
		}
	}
}

func TestTruncatedUVDependenciesAreIncomplete(t *testing.T) {
	out := &found{name: pythonName, locked: map[string]bool{}, depended: map[string]bool{}}
	data := `[[package]]
name = "parent"
version = "1"
dependencies = [{ name = 'known' }, { name = 'child`
	if readUV([]byte(data), func(string) bool { return false }, out) {
		t.Fatal("truncated dependency list was accepted")
	}
}

func TestCutOffIgnoresBracketsInCommentsAndStrings(t *testing.T) {
	const prefix = "dependencies = [\n{ name = 'child', marker = \"x[#]\" },\n# ]\n"
	if !cutOff([]byte(prefix)) || cutOff([]byte(prefix+"] # [")) {
		t.Fatal("only a closing bracket outside comments and strings closes the list")
	}
}
