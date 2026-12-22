package bincat

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A data-only ELF exercises the real buildinfo reader without a compiler, network or runnable code.
func moduleELF(t *testing.T, modules string) []byte {
	t.Helper()
	return goELF(t, "go1.27", modules)
}

// goELF is moduleELF with the Go version the build information records.
func goELF(t *testing.T, goVersion, modules string) []byte {
	t.Helper()
	data := make([]byte, 32)
	copy(data, "\xff Go buildinf:\x08\x02")
	for _, s := range []string{goVersion, string(make([]byte, 16)) + modules + string(make([]byte, 16))} {
		data = binary.AppendUvarint(data, uint64(len(s)))
		data = append(data, s...)
	}
	var buf bytes.Buffer
	write := func(value any) {
		if err := binary.Write(&buf, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	const offset = 336 // ELF64 header, program header, three section headers and padded string table
	size := uint64(len(data))
	header := elf.Header64{Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_X86_64), Version: 1,
		Ehsize: 64, Phoff: 64, Phentsize: 56, Phnum: 1, Shoff: 120, Shentsize: 64, Shnum: 3, Shstrndx: 1}
	copy(header.Ident[:], "\x7fELF\x02\x01\x01")
	write(header)
	write(elf.Prog64{Type: uint32(elf.PT_LOAD), Off: offset, Vaddr: offset, Filesz: size, Memsz: size})
	write(elf.Section64{})
	write(elf.Section64{Type: uint32(elf.SHT_STRTAB), Off: 312, Size: 24})
	write(elf.Section64{Name: 1, Type: uint32(elf.SHT_PROGBITS), Addr: offset, Off: offset, Size: size})
	buf.WriteString("\x00.go.buildinfo\x00")
	buf.Write(make([]byte, offset-buf.Len()))
	buf.Write(data)
	return buf.Bytes()
}

func TestInstalledGoModuleLocations(t *testing.T) {
	const (
		shared  = "pkg:golang/example.org/shared@v1.0.0"
		apiOnly = "pkg:golang/example.org/api@v2.0.0"
		stdlib  = "pkg:golang/stdlib@1.27.0"
		dep     = "dep\texample.org/shared\tv1.0.0\n"
	)
	api := moduleELF(t, dep+dep+"dep\texample.org/api\tv2.0.0\n")
	worker := moduleELF(t, "dep\texample.org/old\tv0.1.0\n=>\texample.org/shared\tv1.0.0\t\n")
	type file struct {
		path string
		data []byte
	}
	a, b := filepath.Join("bin", "api"), "bin-worker"
	both := []string{b, a} // lexical path order differs from WalkDir's directory-first order
	for _, tc := range []struct {
		name  string
		files []file
		want  map[string][]string
	}{
		// Every binary records go1.27, so the standard library follows each remaining executable.
		{"shared", []file{{a, api}, {b, worker}}, map[string][]string{shared: both, apiOnly: {a}, stdlib: both}},
		{"reversed", []file{{b, worker}, {a, api}}, map[string][]string{shared: both, apiOnly: {a}, stdlib: both}},
		{"identical copies", []file{{a, api}, {b, api}}, map[string][]string{shared: both, apiOnly: both, stdlib: both}},
		{"deleted", []file{{a, api}, {b, worker}, {a, nil}}, map[string][]string{shared: {b}, stdlib: {b}}},
		{"replaced", []file{{a, api}, {b, worker}, {a, worker}}, map[string][]string{shared: both, stdlib: both}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, f := range tc.files {
				path := filepath.Join(root, f.path)
				if f.data == nil {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, f.data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := New().CatalogInstalled(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d packages, want %d", len(got), len(tc.want))
			}
			for _, c := range got {
				var paths []string
				for _, rel := range tc.want[c.PURL] {
					paths = append(paths, filepath.Join(root, rel))
				}
				if !slices.Equal(c.Locations, paths) || !slices.Contains(paths, c.Location) {
					t.Errorf("%s: got primary %q and paths %q, want paths %q", c.PURL, c.Location, c.Locations, paths)
				}
				delete(tc.want, c.PURL)
			}
		})
	}
}

func TestGoLocationLimitReportsIncompleteCatalog(t *testing.T) {
	root := t.TempDir()
	withBounds(t, 10, 3)
	data := moduleELF(t, "dep\texample.org/shared\tv1.0.0\n")
	for _, name := range []string{"a", "b", "c", "d"} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	distInfo(t, root, "later", "1.0.0")
	report, err := New().CatalogInstalledReport(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	// The module and the go1.27 standard library share the location cap: three extra paths fit, so the
	// module keeps a, b and c, the standard library keeps a and b, and the later package is still cataloged.
	if !report.Truncated || len(report.TruncationReasons) != 1 || len(report.Components) != 3 ||
		len(report.Components[0].Locations) != 3 || report.Components[1].PURL != "pkg:golang/stdlib@1.27.0" ||
		len(report.Components[1].Locations) != 2 || report.Components[2].PURL != "pkg:pypi/later@1.0.0" {
		t.Fatalf("expected bounded locations, a coverage gap and the later package, got %+v", report)
	}
}
