package jarlicense

import (
	"archive/zip"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensetext"
)

var (
	errIdentity = errors.New("invalid or ambiguous Maven identity")
	errMetadata = errors.New("unreadable JAR metadata or size limit exceeded")
	mavenPart   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.+-]*$`)
	// Only commas outside quoted OSGi parameters separate license clauses.
	singleBundleClause = regexp.MustCompile(`^(?:[^",]|"(?:[^"\\]|\\.)*")+$`)
)

// Maven identity elements occur at most once. The XML decoder otherwise overwrites duplicates.
type pomElement[T any] struct {
	value T
	seen  bool
}

func (e *pomElement[T]) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if e.seen {
		return errIdentity
	}
	e.seen = true
	return d.DecodeElement(&e.value, &start)
}

// Read binds declarations to one Maven coordinate. An archive containing several
// Maven identities cannot attribute its own license to any one of them.
func Read(ctx context.Context, z *zip.Reader, rel string) (sbom.Component, error) {
	var c sbom.Component
	if len(z.File) > maxEntriesPerJAR {
		return c, errors.New("JAR exceeds entry limit")
	}
	var props, pom, manifest, notice *zip.File
	var dir string
	var ambiguousNotice bool
	for _, f := range z.File {
		if ctx.Err() != nil {
			return c, ctx.Err()
		}
		switch {
		case strings.HasPrefix(f.Name, "META-INF/maven/") && (strings.HasSuffix(f.Name, "/pom.properties") || strings.HasSuffix(f.Name, "/pom.xml")):
			parent := zipDir(f.Name)
			if dir != "" && parent != dir {
				return c, errIdentity
			}
			dir = parent
			dest := &props
			if strings.HasSuffix(f.Name, "/pom.xml") {
				dest = &pom
			}
			if *dest != nil {
				return c, errIdentity
			}
			*dest = f
		case f.Name == "META-INF/MANIFEST.MF":
			if manifest != nil {
				return c, errIdentity
			}
			manifest = f
		case isLicenseEntry(f.Name) && (zipDir(f.Name) == "" || zipDir(f.Name) == "META-INF/"):
			if notice != nil {
				ambiguousNotice = true
			}
			notice = f
		}
	}
	if dir == "" {
		return c, errors.New("missing Maven metadata")
	}
	coord := strings.Split(strings.TrimSuffix(strings.TrimPrefix(dir, "META-INF/maven/"), "/"), "/")
	if len(coord) != 2 || !mavenPart.MatchString(coord[0]) || !mavenPart.MatchString(coord[1]) {
		return c, errIdentity
	}
	var version string
	if props != nil {
		b, err := memberBytes(props, maxPropsBytes)
		if err != nil {
			return c, err
		}
		fields := map[string]string{}
		for line := range strings.Lines(string(b)) {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			k = strings.TrimSpace(k)
			if !ok || (k != "groupId" && k != "artifactId" && k != "version") {
				continue
			}
			if _, dup := fields[k]; dup {
				return c, errIdentity
			}
			fields[k] = strings.TrimSpace(v)
		}
		if fields["groupId"] != coord[0] || fields["artifactId"] != coord[1] || fields["version"] == "" {
			return c, errIdentity
		}
		version = fields["version"]
	}
	var declarations []string
	if pom != nil {
		b, err := memberBytes(pom, maxPomBytes)
		if err != nil {
			return c, err
		}
		type coordinates struct {
			Group    pomElement[string] `xml:"groupId"`
			Artifact pomElement[string] `xml:"artifactId"`
			Version  pomElement[string] `xml:"version"`
		}
		var p struct {
			XMLName xml.Name `xml:"project"`
			coordinates
			Parent   pomElement[coordinates] `xml:"parent"`
			Licenses []struct {
				Name string `xml:"name"`
				URL  string `xml:"url"`
			} `xml:"licenses>license"`
		}
		if err := xml.Unmarshal(b, &p); err != nil {
			if errors.Is(err, errIdentity) {
				return c, errIdentity
			}
			return c, errMetadata
		}
		group := strings.TrimSpace(p.Group.value)
		artifact := strings.TrimSpace(p.Artifact.value)
		v := strings.TrimSpace(p.Version.value)
		if group == "" {
			group = strings.TrimSpace(p.Parent.value.Group.value)
		}
		if v == "" {
			v = strings.TrimSpace(p.Parent.value.Version.value)
		}
		if props == nil {
			if group == "" || artifact == "" {
				return c, errIdentity
			}
			version = v
		}
		if (group != "" && group != coord[0]) || (artifact != "" && artifact != coord[1]) || (v != "" && v != version) {
			return c, errIdentity
		}
		if len(p.Licenses) > 32 {
			return c, errMetadata
		}
		for _, l := range p.Licenses {
			name := strings.TrimSpace(l.Name)
			if name == "" {
				name = strings.TrimSpace(l.URL)
			}
			if name != "" {
				declarations = append(declarations, name)
			}
		}
	}
	if !sbom.IsResolvedVersion(version) || !mavenPart.MatchString(version) {
		return c, errIdentity
	}
	c.Name, c.Version = coord[0]+":"+coord[1], version
	c.PURL = "pkg:maven/" + coord[0] + "/" + coord[1] + "@" + version
	for _, value := range declarations {
		c.DeclareLicense(sbom.LicenseSourceManifest, rel+"!"+pom.Name, value)
	}
	if manifest != nil {
		b, err := memberBytes(manifest, maxPomBytes)
		if err != nil {
			return sbom.Component{}, err
		}
		// Only the main section describes the artifact. Named sections describe members.
		head, _, _ := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n")
		fields := 0
		for line := range strings.Lines(strings.ReplaceAll(head, "\n ", "")) {
			k, v, _ := strings.Cut(line, ":")
			v = strings.TrimSpace(v)
			if strings.EqualFold(k, "Bundle-License") && v != "" {
				fields++
				if fields > 32 || len(v) > 4096 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
					return sbom.Component{}, errMetadata
				}
				// Only a single OSGi clause can repeat the POM declaration with a link.
				single := singleBundleClause.MatchString(v)
				token, _, _ := strings.Cut(v, ";")
				if single && len(declarations) == 1 && strings.Trim(strings.TrimSpace(token), "\"") == declarations[0] {
					c.LicenseEvidence = append(c.LicenseEvidence, sbom.LicenseEvidence{Source: sbom.LicenseSourceManifest, Path: rel + "!" + manifest.Name, Value: v})
					continue
				}
				c.DeclareLicense(sbom.LicenseSourceManifest, rel+"!"+manifest.Name, v)
				if !single && len(c.LicenseEvidence) > 0 && c.LicenseEvidence[len(c.LicenseEvidence)-1].Value == v {
					c.LicenseEvidence[len(c.LicenseEvidence)-1].Ambiguous = true
					c.LicenseConfidence = "review"
				}
			}
		}
	}
	if ambiguousNotice && len(c.Licenses) == 0 {
		c.LicenseConfidence = "review"
		c.UnknownReason = sbom.ReasonResolutionFailed
		return c, nil
	}
	if notice != nil && len(c.Licenses) == 0 {
		b, err := memberBytes(notice, maxLicenseBytes)
		if err != nil {
			return sbom.Component{}, err
		}
		for _, grant := range licensetext.Grants(b, 0) {
			grant.Record(&c, rel+"!"+notice.Name)
		}
		if len(c.Licenses) > 0 && c.LicenseConfidence != "review" {
			c.LicenseConfidence = "inferred"
		}
	}
	return c, nil
}

func memberBytes(f *zip.File, limit int64) ([]byte, error) {
	if !f.Mode().IsRegular() || f.UncompressedSize64 > uint64(limit) {
		return nil, errMetadata
	}
	r, err := f.Open()
	if err != nil {
		return nil, errMetadata
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errMetadata
	}
	return b, nil
}
