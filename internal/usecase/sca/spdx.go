package sca

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// SPDX 2.3 minimal document – a pure, deterministic projection of the stored SBOM
// (templated from data, no LLM). PURLs become externalRefs;
// licenses (now registry-enriched) become licenseDeclared.
type spdxDoc struct {
	SPDXVersion       string         `json:"spdxVersion"`
	DataLicense       string         `json:"dataLicense"`
	SPDXID            string         `json:"SPDXID"`
	Name              string         `json:"name"`
	DocumentNamespace string         `json:"documentNamespace"`
	CreationInfo      spdxCreation   `json:"creationInfo"`
	Packages          []spdxPackage  `json:"packages"`
	Relationships     []spdxRelation `json:"relationships"`

	HasExtractedLicensingInfos []spdxExtractedLicense `json:"hasExtractedLicensingInfos,omitempty"`
}

// spdxExtractedLicense defines a license that is not on the SPDX License List.
type spdxExtractedLicense struct {
	LicenseID     string `json:"licenseId"`
	ExtractedText string `json:"extractedText"`
	Comment       string `json:"comment"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
	// Comment states a limit of the stored inventory that a reader cannot see from the document itself.
	Comment string `json:"comment,omitempty"`
}

type spdxPackage struct {
	SPDXID           string         `json:"SPDXID"`
	Name             string         `json:"name"`
	VersionInfo      string         `json:"versionInfo,omitempty"`
	Supplier         string         `json:"supplier,omitempty"` // "Organization: <name>" – NTIA supplier element; omitted when unknown
	DownloadLocation string         `json:"downloadLocation"`
	Checksums        []spdxChecksum `json:"checksums,omitempty"` // integrity digests (SPDX form: lowercase hex per algorithm)
	LicenseDeclared  string         `json:"licenseDeclared"`
	LicenseConcluded string         `json:"licenseConcluded"`
	ExternalRefs     []spdxExtRef   `json:"externalRefs,omitempty"`
}

// spdxChecksum is an SPDX 2.3 package integrity digest. ChecksumValue is lowercase hex (SPDX requires hex,
// so a base64 digest such as npm's Subresource Integrity is converted on the way out).
type spdxChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type spdxExtRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type spdxRelation struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

// SPDX returns the engagement's latest scan SBOM as a deterministic SPDX 2.3 JSON
// document. shared.ErrNotFound if no scan has run.
func (s *Service) SPDX(ctx context.Context, engagementID shared.ID) ([]byte, error) {
	data, err := s.LatestResult(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	var res ScanResult
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("decode scan result: %w", err)
	}
	created := res.scanTime()
	doc := buildSPDX(res.SBOM, res.exportTarget(), created)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal spdx: %w", err)
	}
	return out, nil
}

// scanTime derives a stable timestamp from the vuln-DB snapshot marker (which is
// pinned per scan), falling back to the zero time – never time.Now(), so the
// document is byte-reproducible from stored data.
func (r ScanResult) scanTime() time.Time {
	if i := strings.LastIndex(r.VulnDBSnapshot, "@"); i >= 0 {
		if t, err := time.Parse(time.RFC3339, r.VulnDBSnapshot[i+1:]); err == nil {
			return t.UTC()
		}
	}
	return time.Unix(0, 0).UTC()
}

// exportTarget is the scan target without URL credentials. An export leaves the deployment, and it names and
// hashes the target. A git scan refuses such a URL, but an imported document can name any text as its subject.
func (r ScanResult) exportTarget() string { return privacy.ScrubURLCredentials(r.Target) }

// exportInventory copies the components of doc and its declared subject for an export, without URL credentials
// in their names. An imported document can name a component by any text.
func exportInventory(doc *sbom.SBOM) (comps []sbom.Component, subject *sbom.Component) {
	if doc == nil {
		return nil, nil
	}
	redacted := func(c sbom.Component) sbom.Component {
		if name := privacy.ScrubURLCredentials(c.Name); name != c.Name {
			c.DependencyRef = c.DependencyID() // the ID can come from the name, and the stored edges use it
			c.Name = name
		}
		return c
	}
	comps = make([]sbom.Component, 0, len(doc.Components)+1)
	for _, c := range doc.Components {
		comps = append(comps, redacted(c))
	}
	if doc.DeclaredSubject != nil {
		subject = new(redacted(*doc.DeclaredSubject))
	}
	return comps, subject
}

// spdxComponentName shortens the name of the project's own packages like that of the project. An imported
// subject of any type is one of them.
func spdxComponentName(c sbom.Component) string {
	if c.MetadataSubject || c.FirstParty {
		return spdxProjectName(c.Name)
	}
	return c.Name
}

// spdxDocumentName returns the name both SPDX exports give the document and its project, and the suffix that
// makes the document identifier unique. The suffix covers the whole target, so two directories with one base
// name keep separate identifiers.
func spdxDocumentName(target string, created time.Time) (name, suffix string) {
	name = target
	if name == "" {
		name = "synapse-sbom"
	}
	suffix = "-" + hash12(name+created.Format(time.RFC3339))
	return spdxProjectName(name), suffix
}

// spdxProjectName is the name of a project without URL credentials and, for a local path, only its last
// element: the rest describes the host that ran the scan. An imported document can come from any system, so
// Unix paths, Windows paths and file URLs are recognized on every host.
func spdxProjectName(name string) string {
	name = privacy.ScrubURLCredentials(name)
	local := name
	if len(name) >= len("file:") && strings.EqualFold(name[:len("file:")], "file:") {
		local = name[len("file:"):]
		if decoded, err := url.PathUnescape(local); err == nil {
			local = decoded
		}
	} else if !localPath.MatchString(name) {
		return name
	}
	return path.Base(strings.ReplaceAll(local, `\`, "/"))
}

// localPath matches a Unix path, a Windows drive path, a Windows network path and a path relative to the scan's
// working directory, also behind the scheme of a local image or folder.
var localPath = regexp.MustCompile(`^((oci-archive|docker-archive|oci-dir|dir):)?(/|\\\\|[A-Za-z]:[\\/]|\.\.?[\\/])`)

func buildSPDX(doc *sbom.SBOM, target string, created time.Time) spdxDoc {
	name, suffix := spdxDocumentName(target, created)
	out := spdxDoc{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              name,
		DocumentNamespace: "https://synapse.local/spdx/" + spdxSlug(name) + suffix,
		CreationInfo: spdxCreation{
			Created:  created.Format(time.RFC3339),
			Creators: spdxCreators(doc),
		},
		// The schema requires arrays here, so an empty inventory exports [] rather than null.
		Packages:      []spdxPackage{},
		Relationships: []spdxRelation{},
	}
	comps, subject := exportInventory(doc)
	var dependencies []sbom.Dependency
	imported := false
	if doc != nil {
		dependencies = doc.Dependencies
		imported = doc.Source == importedCycloneDXSource
	}
	sort.SliceStable(comps, func(i, j int) bool {
		if comps[i].Name != comps[j].Name {
			return comps[i].Name < comps[j].Name
		}
		return comps[i].Version < comps[j].Version
	})
	ids := make([]string, len(comps))
	licenseRefs := map[string]string{}
	for i, c := range comps {
		ids[i] = fmt.Sprintf("SPDXRef-Package-%d-%s", i, hash12(c.Name+"@"+c.Version+c.PURL))
		out.Packages = append(out.Packages, spdxPackageOf(c, ids[i], licenseRefs))
	}
	out.HasExtractedLicensingInfos = spdxExtractedLicenses(licenseRefs)
	project := spdxProjectPackage(name, subject)
	refs, rootID := spdxGraphRefs(comps, ids, subject, project.SPDXID)
	if rootID == project.SPDXID {
		out.Packages = append([]spdxPackage{project}, out.Packages...)
	}
	// The document describes the project. The project contains every inventoried package and depends on
	// the packages its manifests declare, so a direct dependency differs from a transitive one.
	out.Relationships = append(out.Relationships, spdxRelation{
		SPDXElementID:      "SPDXRef-DOCUMENT",
		RelationshipType:   "DESCRIBES",
		RelatedSPDXElement: rootID,
	})
	for _, pkg := range out.Packages {
		if pkg.SPDXID == rootID {
			continue
		}
		out.Relationships = append(out.Relationships, spdxRelation{
			SPDXElementID:      rootID,
			RelationshipType:   "CONTAINS",
			RelatedSPDXElement: pkg.SPDXID,
		})
	}
	edges, depth, _ := spdxDependencyRelationships(dependencies, refs, rootID)
	out.Relationships = append(out.Relationships, edges...)
	out.CreationInfo.Comment = spdxDirectDependencyGaps(comps, ids, depth, rootID, imported)
	return out
}

// spdxGraphRefs maps the dependency IDs of the stored graph to exported package IDs, ids being those of comps,
// and picks the project: an imported document's own subject when it is a component, else projectID. Both SPDX
// exports use it, so they carry the same edges.
func spdxGraphRefs(comps []sbom.Component, ids []string, subject *sbom.Component, projectID string) (refs map[string]string, root string) {
	refs = make(map[string]string, len(comps))
	for i, c := range comps {
		if ref := c.DependencyID(); ref != "" {
			if _, ambiguous := refs[ref]; ambiguous {
				refs[ref] = "" // The stored graph cannot distinguish these packages.
			} else {
				refs[ref] = ids[i]
			}
		}
		if c.MetadataSubject && root == "" {
			root = ids[i]
		}
	}
	if root != "" {
		return refs, root
	}
	if subject != nil {
		if ref := subject.DependencyID(); ref != "" {
			if _, taken := refs[ref]; !taken {
				refs[ref] = projectID
			}
		}
	}
	return refs, projectID
}

// recordsDirectDependencies holds the manifests whose owned parsers record what the project itself declares.
var recordsDirectDependencies = map[string]bool{"package-lock.json": true, "pnpm-lock.yaml": true, "pubspec.lock": true}

// spdxDirectDependencyGaps names the package types whose direct dependencies the graph does not record, or
// returns "" when there is none. Packages are grouped by type and by the name of each manifest that holds them:
// a package-lock.json does not answer for a yarn.lock beside it, even when it reaches the same packages. An
// imported document has one graph of its own, so there a group is also recorded when a declared dependency
// reaches every package in it. depth is that of spdxDependencyRelationships.
func spdxDirectDependencyGaps(comps []sbom.Component, ids []string, depth map[string]int, root string, imported bool) string {
	type source struct{ ecosystem, manifest string }
	type links struct{ direct, unlinked bool }
	groups := map[source]links{}
	for i, c := range comps {
		if ids[i] == root || c.FirstParty {
			continue // a package of the project is not its dependency
		}
		locations := c.Locations
		if len(locations) == 0 {
			locations = []string{c.Location}
		}
		for _, location := range locations {
			key := source{ecosystemFromPURL(c.PURL), filepath.Base(location)}
			l := groups[key]
			groups[key] = links{direct: l.direct || depth[ids[i]] == 1, unlinked: l.unlinked || depth[ids[i]] == 0}
		}
	}
	gaps := map[string]bool{}
	for key, l := range groups {
		recorded := l.direct && recordsDirectDependencies[key.manifest]
		if imported {
			recorded = l.direct || !l.unlinked
		}
		if !recorded {
			gaps[key.ecosystem] = true
		}
	}
	if len(gaps) == 0 {
		return ""
	}
	return "The stored inventory does not record which packages of these types are direct dependencies of the project: " +
		strings.Join(slices.Sorted(maps.Keys(gaps)), ", ") +
		". Such a package may be a direct or a transitive dependency."
}

// spdxPackageOf renders one inventory component.
func spdxPackageOf(c sbom.Component, id string, licenseRefs map[string]string) spdxPackage {
	lic := spdxLicense(c, licenseRefs)
	pkg := spdxPackage{
		SPDXID:           id,
		Name:             spdxComponentName(c),
		VersionInfo:      c.Version,
		DownloadLocation: "NOASSERTION",
		LicenseDeclared:  lic,
		LicenseConcluded: lic,
	}
	// Resolve via SupplierOr (not the raw field) so the export derives the supplier from the PURL namespace
	// for producers/merge paths that leave Supplier empty (e.g. the JVM resolver tree) – matching the scorer.
	if sup := sbom.SupplierOr(c.Supplier, c.PURL); sup != "" { // NTIA supplier element; SPDX form "Organization: <name>"
		pkg.Supplier = "Organization: " + sup
	}
	pkg.Checksums = spdxChecksums(c)
	if c.PURL != "" {
		pkg.ExternalRefs = []spdxExtRef{{
			ReferenceCategory: "PACKAGE-MANAGER",
			ReferenceType:     "purl",
			ReferenceLocator:  c.PURL,
		}}
	}
	return pkg
}

// spdxProjectPackage is the scanned project. An imported document's declared subject supplies its name and
// version; otherwise the scan target names it. Its licenses are not part of the inventory.
func spdxProjectPackage(name string, subject *sbom.Component) spdxPackage {
	root := spdxPackage{
		SPDXID:           "SPDXRef-Project-" + hash12(name),
		Name:             name,
		DownloadLocation: "NOASSERTION",
		LicenseDeclared:  "NOASSERTION",
		LicenseConcluded: "NOASSERTION",
	}
	if subject != nil {
		if subject.Name != "" {
			root.Name = spdxProjectName(subject.Name)
		}
		root.VersionInfo = subject.Version
		if subject.PURL != "" {
			root.ExternalRefs = []spdxExtRef{{ReferenceCategory: "PACKAGE-MANAGER", ReferenceType: "purl", ReferenceLocator: subject.PURL}}
		}
	}
	return root
}

// spdxCreators names Synapse, which writes every document, plus the external producer of the stored
// inventory when one made it: Syft when the scan selected it, or the generator an imported document
// declares. The owned producer is Synapse itself, so its inventories name only Synapse.
func spdxCreators(doc *sbom.SBOM) []string {
	creators := []string{"Tool: synapse"}
	if doc == nil {
		return creators
	}
	switch doc.Source {
	case "syft":
		creators = append(creators, spdxTool("syft", doc.GeneratorVersion))
	case importedCycloneDXSource:
		name, version := doc.GeneratorVersion, ""
		// "name/version", where the name can hold slashes of its own; "@scope/name" has no version.
		if i := strings.LastIndexByte(name, '/'); i >= 0 && !(name[0] == '@' && strings.Count(name, "/") == 1) {
			name, version = name[:i], name[i+1:]
		}
		if name = spdxToolText(name); name != "" && !strings.EqualFold(name, "synapse") {
			creators = append(creators, spdxTool(name, version))
		}
	}
	return creators
}

// spdxTool renders an SPDX tool creator, "Tool: name-version", or "Tool: name" when the version is unknown.
func spdxTool(name, version string) string {
	if version = spdxToolText(version); version != "" {
		return "Tool: " + spdxToolText(name) + "-" + version
	}
	return "Tool: " + spdxToolText(name)
}

// spdxToolText keeps a generator string from an imported document on one line: control characters are
// dropped and runs of white space become one space.
func spdxToolText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// spdxDependencyRelationships translates only recorded edges whose endpoints each identify one exported
// package. A manifest's synthetic project row starts at root. An edge that is both optional and scoped
// carries one relationship per classification. depth holds the packages linked to root, with 1 for
// a direct dependency, and dropped counts the edges left out because an endpoint does not identify one exported package.
func spdxDependencyRelationships(dependencies []sbom.Dependency, refs map[string]string, root string) (relationships []spdxRelation, depth map[string]int, dropped int) {
	children := make(map[string][]string)
	seen := make(map[spdxRelation]bool)
	add := func(from, relationshipType, to string) {
		relation := spdxRelation{SPDXElementID: from, RelationshipType: relationshipType, RelatedSPDXElement: to}
		if !seen[relation] {
			seen[relation] = true
			relationships = append(relationships, relation)
		}
	}
	for _, row := range dependencies {
		parent := refs[row.Ref]
		if row.ProjectRoot && row.Ref != "" {
			parent = root
		}
		var classified []string
		if row.Optional {
			classified = append(classified, "OPTIONAL_DEPENDENCY_OF")
		}
		switch row.Scope {
		case sbom.ScopeDevelopment:
			classified = append(classified, "DEV_DEPENDENCY_OF")
		case sbom.ScopeTest:
			classified = append(classified, "TEST_DEPENDENCY_OF")
		case "provided", "system":
			classified = append(classified, "PROVIDED_DEPENDENCY_OF")
		}
		for _, target := range row.DependsOn {
			child := refs[target]
			if target != row.Ref && (parent == "" || child == "") {
				dropped++
			}
			if parent == "" || child == "" || child == parent {
				continue
			}
			children[parent] = append(children[parent], child)
			if len(classified) == 0 {
				add(parent, "DEPENDS_ON", child)
			}
			for _, relationshipType := range classified {
				add(child, relationshipType, parent) // the *_OF types run from the dependency to its dependent
			}
		}
	}
	depth = make(map[string]int)
	for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
		for _, child := range children[queue[0]] {
			if child != root && depth[child] == 0 {
				depth[child] = depth[queue[0]] + 1
				queue = append(queue, child)
			}
		}
	}
	sort.Slice(relationships, func(i, j int) bool {
		a, b := relationships[i], relationships[j]
		if a.SPDXElementID != b.SPDXElementID {
			return a.SPDXElementID < b.SPDXElementID
		}
		if a.RelatedSPDXElement != b.RelatedSPDXElement {
			return a.RelatedSPDXElement < b.RelatedSPDXElement
		}
		return a.RelationshipType < b.RelationshipType
	})
	return relationships, depth, dropped
}

// spdxChecksums renders a component's integrity digests as SPDX 2.3 checksums: the legacy SHA1 field plus any
// Checksums entry, each normalized to lowercase hex (SPDX requires hex, so a base64 SRI digest is converted).
// Deterministic: one entry per algorithm, sorted by algorithm.
func spdxChecksums(c sbom.Component) []spdxChecksum {
	seen := map[string]bool{}
	var out []spdxChecksum
	add := func(alg, val string) {
		spdxAlg, hexVal, ok := spdxHexDigest(alg, val)
		if !ok || seen[spdxAlg] { // dedup by the CANONICAL name (a SHA1 field + a "SHA-1" entry collapse to one)
			return
		}
		seen[spdxAlg] = true
		out = append(out, spdxChecksum{Algorithm: spdxAlg, ChecksumValue: hexVal})
	}
	if c.SHA1 != "" {
		add("SHA1", c.SHA1)
	}
	for _, ck := range c.Checksums {
		add(ck.Algorithm, ck.Value)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Algorithm < out[j].Algorithm })
	return out
}

// spdxHexDigest maps (algorithm, value) to a canonical SPDX 2.3 checksum-algorithm name + lowercase-hex
// value. It delegates BOTH the accept decision and the canonical name to sbom.CanonicalHexDigest – the one
// digest gate shared with the quality scorer (HasChecksum) – so the exporter and the scorer accept exactly
// the same digests by construction, with no second algorithm table to drift. Domain checksum algorithm
// names are SPDX-style (see sbom.Checksum), so the returned name is the SPDX spelling. A malformed,
// wrong-length, or non-conformant checksum yields ("", "", false) and is dropped from the output.
func spdxHexDigest(alg, value string) (spdxAlg, hexVal string, ok bool) {
	return sbom.CanonicalHexDigest(alg, value)
}

// spdxLicense renders a component's recorded licenses as an SPDX 2.3 license field and adds the recorded
// text of each LicenseRef- to refs.
func spdxLicense(c sbom.Component, refs map[string]string) string {
	switch terms := spdxLicenseTerms(c, refs); len(terms) {
	case 0:
		return "NOASSERTION"
	case 1:
		return terms[0]
	default:
		return joinLicenseTerms(terms)
	}
}

// spdxExtractedLicenses defines each LicenseRef- the packages use, which SPDX 2.3 requires.
func spdxExtractedLicenses(refs map[string]string) []spdxExtractedLicense {
	out := make([]spdxExtractedLicense, 0, len(refs))
	for id, text := range refs {
		out = append(out, spdxExtractedLicense{LicenseID: id, ExtractedText: text,
			Comment: "The recorded license value. The license text was not collected."})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LicenseID < out[j].LicenseID })
	return out
}

func spdxSlug(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := b.String()
	if out == "" {
		return "sbom"
	}
	return out
}

func hash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum)[:12]
}
