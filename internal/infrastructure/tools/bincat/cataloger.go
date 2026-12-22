// Package bincat catalogs installed language packages from a materialized image root filesystem that a
// lockfile would miss: Go module dependencies embedded in compiled Go binaries (via stdlib debug/buildinfo),
// Python distributions installed on disk (*.dist-info / *.egg-info metadata), Java archives (the embedded
// Maven META-INF/maven/.../pom.properties), installed Node.js packages (node_modules/<pkg>/package.json), and
// installed Ruby gems (the serialized specifications/*.gemspec). It is the OWNED (detection-independent)
// counterpart to the generator for a SHIPPED artifact – a Go image is frequently just a scratch/distroless
// base plus one static binary with no go.mod present, so the binary's embedded build info is the only
// inventory; likewise a runtime image ships installed jars/gems/node_modules with no lockfile. Emitted
// components carry the language PURL (pkg:golang / pkg:pypi / pkg:maven / pkg:npm / pkg:gem) keyed exactly as
// the owned advisory matcher expects, so the existing OSV advisory source matches them with no producer
// change. It only READS the rootfs (assembled + symlink-free within the
// workspace); the walk is bounded (file + component caps) and cancellable, and package identifiers are
// validated before entering a PURL.
package bincat

import (
	"bufio"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var (
	maxFilesWalked = 300_000 // rootfs entries examined (bound the walk of a large image)
	maxComponents  = 200_000 // emitted-component cap
)

const (
	maxMetaBytes  = 1 << 20 // a dist-info METADATA / egg-info PKG-INFO read cap
	maxModulePath = 512     // clip an over-long module/name before it enters a PURL
	// maxUnassessedPaths bounds the binary paths kept for the standard-library disclosure; the count is exact.
	maxUnassessedPaths = 20
)

// displayPath renders path relative to the root filesystem with forward slashes and a leading slash, so a
// disclosure names the file as it sits in the image.
func displayPath(rootfsDir, path string) string {
	rel, err := filepath.Rel(rootfsDir, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.Base(path)
	}
	return "/" + filepath.ToSlash(rel)
}

// Cataloger implements ports.InstalledPackageCataloger over a materialized image rootfs.
type Cataloger struct{}

// New returns an installed-package cataloger.
func New() *Cataloger { return &Cataloger{} }

var (
	_ ports.InstalledPackageCataloger       = (*Cataloger)(nil)
	_ ports.InstalledPackageCatalogReporter = (*Cataloger)(nil)
)

// CatalogInstalled returns the components of CatalogInstalledReport. A caller that reads only the
// components cannot tell a complete catalog from a bounded one, which is why the reporting form exists.
func (c Cataloger) CatalogInstalled(ctx context.Context, rootfsDir string) ([]sbom.Component, error) {
	report, err := c.CatalogInstalledReport(ctx, rootfsDir)
	return report.Components, err
}

// CatalogInstalledReport walks rootfsDir once, cataloging the installed packages it recognizes, and reports
// what it did not cover. The walk is bounded by a file cap and a component cap; reaching either returns the
// components found so far with Truncated set, because an image whose catalog stopped early is a lower bound
// and never an inventory of the whole image. An unreadable entry is skipped and counted. An error is
// returned only on context cancellation.
func (Cataloger) CatalogInstalledReport(ctx context.Context, rootfsDir string) (ports.InstalledCatalogReport, error) {
	if err := ctx.Err(); err != nil {
		return ports.InstalledCatalogReport{}, err
	}
	if strings.TrimSpace(rootfsDir) == "" {
		return ports.InstalledCatalogReport{}, nil
	}
	report := ports.InstalledCatalogReport{}
	noteTruncation := func(reason string) {
		report.Truncated = true
		for _, have := range report.TruncationReasons {
			if have == reason {
				return
			}
		}
		report.TruncationReasons = append(report.TruncationReasons, reason)
	}
	var out []sbom.Component
	seen := map[string]int{} // PURL to component index
	extraLocations := 0
	var curPath string // the evidence file of the component(s) being added, for layer attribution
	add := func(c sbom.Component, ok bool, readErr error) bool {
		if readErr != nil {
			report.Unreadable++
			return true
		}
		if !ok {
			return true
		}
		if i, exists := seen[c.PURL]; exists {
			// WalkDir visits each file once, so repeat sightings in one binary are consecutive for this PURL.
			files := out[i].GoBinaryOccurrences
			if len(files) == 0 || files[len(files)-1].Location == curPath {
				return true
			}
			// Bound repeated copies independently so they cannot crowd out new package identities.
			if extraLocations >= maxComponents {
				noteTruncation("the installed-package location cap was reached, so later executable paths were omitted")
				return true
			}
			out[i].GoBinaryOccurrences = append(files, c.GoBinaryOccurrences...)
			extraLocations++
			return true
		}
		if len(out) >= maxComponents {
			noteTruncation("the installed-package component cap was reached, so later packages were not cataloged")
			return false
		}
		c.Location = curPath // the on-disk artifact, so the component attributes to the layer that wrote it
		seen[c.PURL] = len(out)
		out = append(out, c)
		return true
	}
	files := 0
	walkErr := filepath.WalkDir(rootfsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			report.Unreadable++
			return nil // unreadable entry: skip, and say how many were skipped
		}
		if err := ctx.Err(); err != nil {
			return err // stop + propagate cancellation (never report a partial catalog as success)
		}
		if d.IsDir() || !d.Type().IsRegular() { // skip dirs + symlinks/specials (rootfs is symlink-free)
			return nil
		}
		files++
		if files > maxFilesWalked {
			noteTruncation("the installed-package file-walk cap was reached, so part of the root filesystem was not examined")
			return fs.SkipAll
		}
		if len(out) >= maxComponents {
			noteTruncation("the installed-package component cap was reached, so later packages were not cataloged")
			return fs.SkipAll
		}
		curPath = path
		switch {
		case isPythonMetadata(path):
			add(pythonComponent(path))
		case isNodePackageManifest(path):
			add(nodeComponent(path))
		case isInstalledGemspec(path):
			add(gemComponent(path))
		case isJar(path):
			components, err := jarComponents(path)
			if err != nil {
				report.Unreadable++
			}
			for _, c := range components {
				add(c, true, nil)
			}
		default:
			binary, err := looksLikeBinary(path)
			if err != nil {
				report.Unreadable++
				break
			}
			if binary {
				unassessed, err := goBinaryComponents(ctx, path, func(c sbom.Component) bool {
					return add(c, true, nil)
				})
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil {
					report.Unreadable++
				}
				if unassessed {
					report.UnassessedGoStdlib++
					if len(report.UnassessedGoStdlibPaths) < maxUnassessedPaths {
						report.UnassessedGoStdlibPaths = append(report.UnassessedGoStdlibPaths, displayPath(rootfsDir, path))
					}
				}
			}
		}
		return nil
	})
	for i := range out {
		c := &out[i]
		slices.SortFunc(c.GoBinaryOccurrences, func(a, b sbom.GoBinaryOccurrence) int {
			return strings.Compare(a.Location, b.Location)
		})
		for _, file := range c.GoBinaryOccurrences {
			c.Locations = append(c.Locations, file.Location)
		}
	}
	report.Components = out
	slices.Sort(report.UnassessedGoStdlibPaths)
	if walkErr != nil { // the only non-nil walk error is context cancellation (entry errors are skipped)
		return report, walkErr
	}
	return report, nil
}

// isPythonMetadata reports whether path is an installed-distribution metadata file
// (<pkg>.dist-info/METADATA or <pkg>.egg-info/PKG-INFO).
func isPythonMetadata(path string) bool {
	base, dir := filepath.Base(path), filepath.Dir(path)
	return (base == "METADATA" && strings.HasSuffix(dir, ".dist-info")) ||
		(base == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info"))
}

// pythonComponent parses an installed Python distribution's metadata into a pkg:pypi component.
func pythonComponent(path string) (sbom.Component, bool, error) {
	data, err := readBounded(path, maxMetaBytes)
	if err != nil {
		return sbom.Component{}, false, err
	}
	var name, version string
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" { // metadata headers end at the first blank line (the long description follows)
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Name":
			if name == "" {
				name = normalizePyPI(strings.TrimSpace(v))
			}
		case "Version":
			if version == "" {
				version = strings.TrimSpace(v)
			}
		}
	}
	if !validIdent(name) || !validIdent(version) {
		return sbom.Component{}, false, nil
	}
	return sbom.Component{Name: name, Version: version, PURL: "pkg:pypi/" + name + "@" + version, Scope: sbom.ScopeProduction}, true, nil
}

// goHeaderReader notes whether a read returned the Go build information header: the marker and a pointer
// size. buildinfo.Read reports "not a Go executable" for a Go binary that records no version, and this
// tells the two apart without a second search of the file.
type goHeaderReader struct {
	io.ReaderAt
	found bool
}

func (r *goHeaderReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(p, off)
	const marker = "\xff Go buildinf:"
	if n >= 32 && string(p[:len(marker)]) == marker && (p[len(marker)] == 4 || p[len(marker)] == 8) {
		r.found = true
	}
	return n, err
}

// Limit recovery to the standard library parsers of potentially malformed executable headers. goHeader
// reports that the file holds a Go build information header, even when its content could not be read.
func readBuildInfo(f *os.File) (info *debug.BuildInfo, goHeader bool, err error) {
	r := &goHeaderReader{ReaderAt: f}
	defer func() {
		goHeader = r.found
		if recover() != nil {
			info = nil
		}
	}()
	info, err = buildinfo.Read(r)
	return info, r.found, err
}

// Visit one module at a time so a binary with many dependencies cannot bypass the catalog cap. The standard
// library compiled into the binary is emitted as its own component when the build information names a Go
// release; unassessed reports a Go binary whose Go version is a development, custom or missing value, so its
// standard library cannot be matched and must be disclosed instead of read as clean. A missing version also
// hides the modules, so that binary returns an error too and counts as unreadable.
func goBinaryComponents(ctx context.Context, path string, emit func(sbom.Component) bool) (unassessed bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stop()
	bi, goHeader, err := readBuildInfo(f)
	if err != nil || bi == nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			return false, err
		}
		if goHeader {
			return true, errors.New("the Go build information could not be read")
		}
		return false, nil
	}
	// buildinfo uses ReadAt. Stream the same descriptor once, only for a binary that yields a component.
	var digest string
	var readErr error
	stamped := func(c sbom.Component) bool {
		if digest == "" && readErr == nil {
			h := sha256.New()
			if _, readErr = io.Copy(h, f); readErr == nil {
				digest = hex.EncodeToString(h.Sum(nil))
			}
		}
		if ctx.Err() != nil {
			return false
		}
		file := &c.GoBinaryOccurrences[0]
		file.Location, file.ExecutableSHA256 = path, digest
		return emit(c)
	}
	if !buildInfoComponents(bi, stamped) {
		return false, readErr
	}
	stdlib, ok := goStdlibComponent(bi.GoVersion)
	if !ok {
		return true, readErr
	}
	stamped(stdlib)
	return false, readErr
}

// goStdlibComponent maps the Go version recorded in a binary's build information to the standard library
// component the owned advisory matcher keys Go standard library advisories by (OSV ecosystem Go, package
// stdlib). It reports false for a version that is not a Go release, so the caller discloses it.
func goStdlibComponent(goVersion string) (sbom.Component, bool) {
	version, ok := goReleaseSemver(goVersion)
	if !ok {
		return sbom.Component{}, false
	}
	return sbom.Component{
		Name: "stdlib", Version: version,
		PURL:                "pkg:golang/stdlib@" + version,
		Scope:               sbom.ScopeProduction,
		GoBinaryOccurrences: []sbom.GoBinaryOccurrence{{}},
	}, true
}

// goExperimentSuffix matches the comma-separated GOEXPERIMENT list the Go linker appends to the version.
var goExperimentSuffix = regexp.MustCompile(`[ -]X:[a-z0-9]+(,[a-z0-9]+)*$`)

// goReleaseSemver converts a Go release tag from build information into the semantic version the Go
// vulnerability database uses for the standard library: go1.20 is 1.20.0, go1.21.3 is 1.21.3, go1.21rc2 is
// 1.21.0-rc.2 and go1.19beta1 is 1.19.0-beta.1. A GOEXPERIMENT suffix (" X:boringcrypto", or "-X:arenas" from
// newer linkers) does not change the release and is dropped. A development build ("devel go1.22-1a2b3c"), a
// vendor or custom tag or suffix ("go1.21.3 (Red Hat 1.21.3-4.el9_4)"), an empty value and any other shape
// return false: a patched toolchain can differ from the upstream release it is named after.
func goReleaseSemver(goVersion string) (string, bool) {
	tag := goExperimentSuffix.ReplaceAllString(strings.TrimSpace(goVersion), "")
	rest, ok := strings.CutPrefix(tag, "go")
	if !ok || rest == "" || len(rest) > 32 {
		return "", false
	}
	core, pre := rest, ""
	for _, kind := range []string{"rc", "beta"} {
		if i := strings.Index(rest, kind); i >= 0 {
			core, pre = rest[:i], rest[i:]
			n, ok := strings.CutPrefix(pre, kind)
			if !ok || !goVersionNumber(n) {
				return "", false
			}
			pre = "-" + kind + "." + n
			break
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return "", false
	}
	for _, part := range parts {
		if !goVersionNumber(part) {
			return "", false
		}
	}
	if len(parts) == 2 {
		parts = append(parts, "0")
	} else if pre != "" {
		return "", false // a pre-release is tagged on the minor release only (go1.21rc2)
	}
	return strings.Join(parts, ".") + pre, true
}

// goVersionNumber reports whether s is a decimal number without a leading zero.
func goVersionNumber(s string) bool {
	if s == "" || len(s) > 9 || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// buildInfoComponents emits the main module and its dependencies. It returns false when emit asked to stop.
func buildInfoComponents(bi *debug.BuildInfo, emit func(sbom.Component) bool) bool {
	addMod := func(mod *debug.Module) bool {
		if mod == nil {
			return true
		}
		if mod.Replace != nil {
			mod = mod.Replace
		}
		if !validGoModule(mod.Path) || !resolvedGoVersion(mod.Version) {
			return true
		}
		var file sbom.GoBinaryOccurrence
		if encoded, ok := strings.CutPrefix(mod.Sum, "h1:"); ok && len(encoded) == base64.StdEncoding.EncodedLen(sha256.Size) {
			if data, err := base64.StdEncoding.Strict().DecodeString(encoded); err == nil && len(data) == sha256.Size {
				file.ModuleH1 = mod.Sum
			}
		}
		return emit(sbom.Component{
			Name: mod.Path, Version: mod.Version,
			PURL:                "pkg:golang/" + mod.Path + "@" + mod.Version,
			Scope:               sbom.ScopeProduction,
			GoBinaryOccurrences: []sbom.GoBinaryOccurrence{file},
		})
	}
	if !addMod(&bi.Main) {
		return false
	}
	for _, dep := range bi.Deps {
		if !addMod(dep) {
			return false
		}
	}
	return true
}

// looksLikeBinary cheaply pre-checks the executable magic (ELF / PE / Mach-O) so the buildinfo read is
// attempted only on plausible binaries, not every text file in the rootfs.
func looksLikeBinary(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	var m [4]byte
	if _, err := io.ReadFull(f, m[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	switch {
	case m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F': // ELF
		return true, nil
	case m[0] == 'M' && m[1] == 'Z': // PE
		return true, nil
	case m[0] == 0xfe && m[1] == 0xed && m[2] == 0xfa && (m[3] == 0xce || m[3] == 0xcf): // Mach-O (big-endian magic)
		return true, nil
	case (m[0] == 0xce || m[0] == 0xcf) && m[1] == 0xfa && m[2] == 0xed && m[3] == 0xfe: // Mach-O (little-endian)
		return true, nil
	}
	return false, nil
}

// normalizePyPI applies PEP 503 name normalization: lowercase, and any run of "-_." becomes a single "-".
func normalizePyPI(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevSep := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !prevSep {
				b.WriteByte('-')
				prevSep = true
			}
			continue
		}
		b.WriteRune(r)
		prevSep = false
	}
	return strings.Trim(b.String(), "-")
}

// resolvedGoVersion reports whether a module version is concrete + matchable (not a source-build placeholder).
func resolvedGoVersion(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && v != "(devel)" && validIdent(v)
}

// validGoModule reports whether a module path is a safe, plausible PURL segment: non-empty, bounded, and free
// of characters that would break the PURL grammar (a real Go module path has none of them).
func validGoModule(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" || len(p) > maxModulePath {
		return false
	}
	return !strings.ContainsAny(p, "?#@ \t\r\n%\\") && !hasControl(p)
}

// validIdent reports whether a name/version token is a safe, bounded PURL segment (no grammar-breaking or
// control characters). Slashes are rejected too (a PyPI name / version never contains one).
func validIdent(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxModulePath {
		return false
	}
	return !strings.ContainsAny(s, "?#@/ \t\r\n%\\") && !hasControl(s)
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// readBounded reads a regular file up to max bytes. Irregular/symlink paths yield nothing;
// filesystem failures remain distinguishable from metadata that contains no recognized package.
func readBounded(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(bufio.NewReader(f), max))
}
