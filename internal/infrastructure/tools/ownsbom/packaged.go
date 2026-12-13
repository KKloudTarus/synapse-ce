package ownsbom

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/textproto"
	"path"
	"regexp"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jarlicense"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	maxPackageMetadata = 1 << 20
	maxPackageEntries  = 20_000
)

// packaged reads one release, never the dependencies or scripts in its manifest.
type packaged string

func (p packaged) Ecosystem() string { return string(p) }
func (packaged) Markers() []string   { return nil }
func (p packaged) MatchesPath(rel string) bool {
	switch p {
	case "npm":
		low := strings.ToLower(rel)
		return rel == "package/package.json" || strings.HasSuffix(low, ".tgz") || strings.HasSuffix(low, ".tar.gz")
	case "maven":
		return strings.EqualFold(path.Ext(rel), ".jar")
	case "pypi":
		// Standalone wheel layouts contain a top-level dist-info directory, optionally
		// under site-packages. The installed cataloger owns deeper image paths and its limits.
		info := strings.TrimPrefix(rel, "site-packages/")
		return strings.EqualFold(path.Ext(rel), ".whl") || strings.Count(info, "/") == 1 && strings.HasSuffix(info, ".dist-info/METADATA")
	}
	return false
}

func (p packaged) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	rel := relToTarget(in.Root, in.Path)
	c, err := p.read(ctx, rel, in.Content)
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil {
		producerNotesFrom(ctx).add("Package " + ports.DisplayPath(rel) + ": " + err.Error())
		return nil, nil, nil
	}
	c.Location = in.Path
	c.Scope = in.PathScope()
	if len(c.Licenses) == 0 && c.UnknownReason == "" {
		c.UnknownReason = sbom.ReasonNoLicenseDeclared
	}
	return []sbom.Component{c}, nil, nil
}

func (p packaged) read(ctx context.Context, rel string, data []byte) (sbom.Component, error) {
	if len(data) == 0 {
		return sbom.Component{}, errors.New("empty package")
	}
	switch {
	case rel == "package/package.json":
		return npmManifest(rel, data)
	case p == "npm":
		return npmArchive(ctx, rel, data)
	case strings.HasSuffix(rel, ".dist-info/METADATA"):
		return wheelMetadata(rel, path.Base(path.Dir(rel)), data)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return sbom.Component{}, errors.New("unreadable package archive")
	}
	if len(z.File) == 0 {
		return sbom.Component{}, errors.New("empty archive")
	}
	if p == "maven" {
		return jarlicense.Read(ctx, z, rel)
	}
	if len(z.File) > maxPackageEntries {
		return sbom.Component{}, errors.New("wheel exceeds entry limit")
	}
	var info *zip.File
	for _, f := range z.File {
		if ctx.Err() != nil {
			return sbom.Component{}, ctx.Err()
		}
		if !strings.HasSuffix(f.Name, ".dist-info/METADATA") || strings.Count(f.Name, "/") != 1 {
			continue
		}
		if info != nil {
			return sbom.Component{}, errors.New("ambiguous wheel identity")
		}
		info = f
	}
	if info == nil || !info.Mode().IsRegular() {
		return sbom.Component{}, errors.New("missing wheel metadata")
	}
	if info.UncompressedSize64 > maxPackageMetadata {
		return sbom.Component{}, errors.New("wheel metadata exceeds size limit")
	}
	r, err := info.Open()
	if err != nil {
		return sbom.Component{}, errors.New("unreadable wheel metadata")
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, maxPackageMetadata+1))
	if err != nil {
		return sbom.Component{}, errors.New("unreadable wheel metadata")
	}
	return wheelMetadata(rel+"!"+info.Name, path.Dir(info.Name), b)
}

var packageVersion = regexp.MustCompile(`^[0-9a-zA-Z][0-9a-zA-Z_.+!-]*$`)

func wheelMetadata(rel, dist string, data []byte) (sbom.Component, error) {
	if len(data) > maxPackageMetadata {
		return sbom.Component{}, errors.New("wheel metadata exceeds size limit")
	}
	// MIME headers end at the blank line. The description can contain arbitrary field-like text.
	r := textproto.NewReader(bufio.NewReader(io.MultiReader(bytes.NewReader(data), strings.NewReader("\n\n"))))
	h, err := r.ReadMIMEHeader()
	if err != nil {
		return sbom.Component{}, errors.New("invalid wheel metadata")
	}
	name, version := strings.TrimSpace(h.Get("Name")), strings.TrimSpace(h.Get("Version"))
	dn, dv, ok := strings.Cut(strings.TrimSuffix(dist, ".dist-info"), "-")
	if !ok || len(h.Values("Name")) != 1 || len(h.Values("Version")) != 1 ||
		!packageName.MatchString(name) || normalizePyPI(dn) != normalizePyPI(name) ||
		dv != version || !packageVersion.MatchString(version) || !sbom.IsResolvedVersion(version) {
		return sbom.Component{}, errors.New("invalid or ambiguous wheel identity")
	}
	name = normalizePyPI(name)
	c := sbom.Component{Name: name, Version: version, PURL: "pkg:pypi/" + name + "@" + version}
	if len(h.Values("License-Expression"))+len(h.Values("License")) > 32 {
		return c, errors.New("wheel declarations exceed limit")
	}
	for _, key := range []string{"License-Expression", "License"} {
		for _, v := range h.Values(key) {
			if !strings.EqualFold(strings.TrimSpace(v), "UNKNOWN") {
				c.DeclareLicense(sbom.LicenseSourceManifest, rel, v)
			}
		}
	}
	return c, nil
}

func npmArchive(ctx context.Context, rel string, data []byte) (sbom.Component, error) {
	g, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return sbom.Component{}, errors.New("unreadable npm archive")
	}
	defer func() { _ = g.Close() }()
	// Tar skips unselected files by decompressing them. Charge those bytes and the
	// hidden PAX headers too, even when the manifest is the first member.
	stream := &io.LimitedReader{R: g, N: maxManifestBytes + 1}
	tr := tar.NewReader(stream)
	var manifest []byte
	for count := 0; ; count++ {
		if ctx.Err() != nil {
			return sbom.Component{}, ctx.Err()
		}
		h, err := tr.Next()
		if stream.N == 0 {
			return sbom.Component{}, errors.New("npm archive exceeds size limit")
		}
		if err == io.EOF {
			if count == 0 {
				return sbom.Component{}, errors.New("empty archive")
			}
			break
		}
		if err != nil {
			return sbom.Component{}, errors.New("unreadable npm archive")
		}
		if count >= maxPackageEntries {
			return sbom.Component{}, errors.New("npm archive exceeds entry limit")
		}
		if h.Name != "package/package.json" {
			continue
		}
		if manifest != nil || h.Typeflag != tar.TypeReg {
			return sbom.Component{}, errors.New("ambiguous npm manifest")
		}
		if h.Size > maxPackageMetadata {
			return sbom.Component{}, errors.New("npm manifest exceeds size limit")
		}
		manifest, err = io.ReadAll(io.LimitReader(tr, maxPackageMetadata+1))
		if err != nil {
			return sbom.Component{}, errors.New("unreadable npm manifest")
		}
	}
	// Consume the trailer so a corrupt gzip checksum cannot certify a declaration.
	if _, err := io.Copy(io.Discard, stream); err != nil || stream.N == 0 {
		return sbom.Component{}, errors.New("unreadable npm archive or size limit exceeded")
	}
	if manifest == nil {
		return sbom.Component{}, errors.New("missing npm package manifest")
	}
	return npmManifest(rel+"!package/package.json", manifest)
}

func npmManifest(rel string, data []byte) (sbom.Component, error) {
	if len(data) > maxPackageMetadata {
		return sbom.Component{}, errors.New("npm manifest exceeds size limit")
	}
	// A duplicate field must not silently replace the package identity.
	d := json.NewDecoder(bytes.NewReader(data))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return sbom.Component{}, errors.New("invalid npm package manifest")
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		key, err := d.Token()
		var raw json.RawMessage
		if err != nil || d.Decode(&raw) != nil {
			return sbom.Component{}, errors.New("invalid npm package manifest")
		}
		k, ok := key.(string)
		if !ok {
			return sbom.Component{}, errors.New("invalid npm package manifest")
		}
		switch k {
		case "name", "version", "license", "licenses":
			if _, duplicate := fields[k]; duplicate {
				return sbom.Component{}, errors.New("ambiguous npm manifest")
			}
			fields[k] = raw
		}
	}
	if _, err := d.Token(); err != nil || d.Decode(new(json.RawMessage)) != io.EOF {
		return sbom.Component{}, errors.New("invalid npm package manifest")
	}
	var pkg, version string
	if json.Unmarshal(fields["name"], &pkg) != nil || json.Unmarshal(fields["version"], &version) != nil {
		return sbom.Component{}, errors.New("invalid npm identity")
	}
	if !validNPMName(pkg) || !packageVersion.MatchString(version) || !sbom.IsResolvedVersion(version) {
		return sbom.Component{}, errors.New("invalid npm identity")
	}
	c := sbom.Component{Name: pkg, Version: version, PURL: "pkg:npm/" + strings.Replace(pkg, "@", "%40", 1) + "@" + version}
	var legacy []json.RawMessage
	if raw := fields["licenses"]; raw != nil && (json.Unmarshal(raw, &legacy) != nil || len(legacy) > 32) {
		c.UnknownReason = sbom.ReasonResolutionFailed
		legacy = nil
	}
	for _, v := range append([]json.RawMessage{fields["license"]}, legacy...) {
		if v == nil {
			continue
		}
		var value string
		if json.Unmarshal(v, &value) != nil {
			var l struct{ Type string }
			if json.Unmarshal(v, &l) != nil {
				continue
			}
			value = l.Type
		}
		c.DeclareLicense(sbom.LicenseSourceManifest, rel, value)
	}
	return c, nil
}
