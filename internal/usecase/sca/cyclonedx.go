package sca

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// CycloneDX 1.6 EXPORT document – a pure, deterministic projection of the stored SBOM (templated from data,
// no LLM), the CycloneDX peer of the SPDX 2.3 / 3.0 exporters. Synapse consumes CycloneDX on import (the
// cdxBOM/cdxComponent types in sbom_import.go); these cdxOut* types are the distinct EMIT shape, so it emits
// its own enriched model rather than relaying a generator's bytes.
type cdxOutDoc struct {
	BOMFormat    string             `json:"bomFormat"`
	SpecVersion  string             `json:"specVersion"`
	Version      int                `json:"version"`
	Metadata     cdxOutMetadata     `json:"metadata"`
	Components   []cdxOutComponent  `json:"components,omitempty"`
	Dependencies []cdxOutDependency `json:"dependencies,omitempty"`
}

type cdxOutMetadata struct {
	Timestamp string           `json:"timestamp"`
	Tools     cdxOutTools      `json:"tools"`
	Component *cdxOutComponent `json:"component,omitempty"` // the subject of the BOM (the scan target)
}

// cdxOutTools uses the CycloneDX 1.5+ tools-as-components form (the legacy tools array is deprecated).
type cdxOutTools struct {
	Components []cdxOutComponent   `json:"components"`
	Services   []sbom.EvidenceTool `json:"services,omitempty"`
}

type cdxOutComponent struct {
	Type       string           `json:"type"`
	Group      string           `json:"group,omitempty"`
	BOMRef     string           `json:"bom-ref,omitempty"`
	Name       string           `json:"name"`
	Version    string           `json:"version,omitempty"`
	PURL       string           `json:"purl,omitempty"`
	Scope      string           `json:"scope,omitempty"`
	Supplier   *cdxOutOrg       `json:"supplier,omitempty"`
	Licenses   []cdxOutLicense  `json:"licenses,omitempty"`
	Hashes     []cdxHash        `json:"hashes,omitempty"`
	Evidence   *cdxOutEvidence  `json:"evidence,omitempty"`
	Properties []cdxOutProperty `json:"properties,omitempty"`
}

type cdxOutOrg struct {
	Name string `json:"name"`
}

type cdxOutEvidence struct {
	Identity    []sbom.IdentityEvidence `json:"identity,omitempty"`
	Occurrences []cdxOccurrence         `json:"occurrences,omitempty"`
}

type cdxOccurrence struct {
	Location string `json:"location"`
}

type cdxOutProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// A CycloneDX choice contains one expression or one license.
type cdxOutLicense struct {
	License    *cdxOutLicenseID `json:"license,omitempty"`
	Expression string           `json:"expression,omitempty"`
}

type cdxOutLicenseID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	URL  string `json:"url,omitempty"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxOutDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// CycloneDX returns the engagement's latest scan SBOM as a deterministic CycloneDX 1.6 JSON document.
// shared.ErrNotFound if no scan has run.
func (s *Service) CycloneDX(ctx context.Context, engagementID shared.ID) ([]byte, error) {
	data, err := s.LatestResult(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	var res ScanResult
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("decode scan result: %w", err)
	}
	doc := buildCycloneDXWithImage(res.SBOM, res.exportTarget(), res.scanTime(), res.Image)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal cyclonedx: %w", err)
	}
	return out, nil
}

func buildCycloneDX(doc *sbom.SBOM, target string, created time.Time) cdxOutDoc {
	return buildCycloneDXWithImage(doc, target, created, nil)
}

func buildCycloneDXWithImage(doc *sbom.SBOM, target string, created time.Time, img *sbom.ImageInfo) cdxOutDoc {
	name := target
	if name == "" {
		name = "synapse-sbom"
	}
	out := cdxOutDoc{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: cdxOutMetadata{
			Timestamp: created.Format(time.RFC3339),
			Tools:     cdxOutTools{Components: []cdxOutComponent{{Type: "application", Name: "synapse"}}},
			Component: &cdxOutComponent{Type: "application", Name: name, BOMRef: "synapse:root:" + hash12(name)},
		},
	}
	if doc == nil {
		annotateCycloneDXImage(&out, true, img)
		return out
	}
	defaultRoot := doc.DeclaredSubject == nil
	toolRefs := make(map[string]string, len(doc.DeclaredTools)+len(doc.DeclaredToolRefs))
	for i, tool := range doc.DeclaredTools {
		ref := fmt.Sprintf("synapse:tool:%d", i)
		toolRefs[tool.Ref] = ref
		if tool.Type == "" {
			tool.Ref = ref
			out.Metadata.Tools.Services = append(out.Metadata.Tools.Services, tool)
			continue
		}
		out.Metadata.Tools.Components = append(out.Metadata.Tools.Components, cdxOutComponent{
			Type: tool.Type, BOMRef: ref, Group: tool.Group, Name: tool.Name, Version: tool.Version, PURL: tool.PURL,
		})
	}
	comps, subject := exportInventory(doc)
	if subject != nil {
		comps = append(comps, *subject)
	}
	sort.SliceStable(comps, func(i, j int) bool {
		if comps[i].Name != comps[j].Name {
			return comps[i].Name < comps[j].Name
		}
		return comps[i].Version < comps[j].Version
	})
	refs := make(map[string]string, len(comps)) // domain component ID -> emitted bom-ref
	for i, c := range comps {
		ref := cdxBOMRef(c, i)
		cc := cdxOutComponent{
			Type:       "library",
			BOMRef:     ref,
			Name:       c.Name,
			Group:      c.DeclaredGroup,
			Version:    c.Version,
			PURL:       c.PURL,
			Scope:      cdxScope(c.Scope, c.DeclaredScope),
			Licenses:   cdxLicenses(c),
			Hashes:     cdxHashes(c),
			Evidence:   cdxEvidence(c),
			Properties: cdxProperties(c),
		}
		// Resolve via SupplierOr (not the raw field) so the export derives the supplier from the PURL namespace
		// for producers/merge paths that leave Supplier empty, matching the SPDX exporters and the scorer.
		if sup := sbom.SupplierOr(c.Supplier, c.PURL); sup != "" {
			cc.Supplier = &cdxOutOrg{Name: sup}
		}
		if c.DeclaredType != "" {
			cc.Type = c.DeclaredType
		}
		if c.DeclaredGroup != "" && strings.HasPrefix(c.PURL, "pkg:maven/") {
			cc.Name = strings.TrimPrefix(c.Name, c.DeclaredGroup+":")
		}
		if c.MetadataSubject {
			defaultRoot = false
			cc.BOMRef = out.Metadata.Component.BOMRef
			out.Metadata.Component = new(cc)
		} else {
			out.Components = append(out.Components, cc)
		}
		if id := c.DependencyID(); id != "" {
			refs[id] = cc.BOMRef
		}
	}
	for ref, node := range doc.DeclaredToolRefs {
		toolRefs[ref] = refs[node]
	}
	if len(toolRefs) > 0 {
		cdxBindEvidenceTools(out.Metadata.Component, toolRefs)
		for i := range out.Components {
			cdxBindEvidenceTools(&out.Components[i], toolRefs)
		}
	}
	annotateCycloneDXImage(&out, defaultRoot, img)
	out.Dependencies = cdxDependencies(doc.Dependencies, refs, out.Metadata.Component.BOMRef)
	return out
}

// The metadata.component properties that identify a scanned image. The import reads the same names.
// Digests taken from an imported SBOM are paired with :source properties saying they are declared,
// not verified by Synapse.
const (
	cdxImageDigestProperty        = "synapse:image:digest"
	cdxImageIndexDigestProperty   = "synapse:image:index_digest"
	cdxImageIndexPlatformProperty = "synapse:image:index_platform"
	cdxImagePlatformProperty      = "synapse:image:platform"
)

func cdxImageProperties(img sbom.DeclaredImage, declared bool) []cdxOutProperty {
	var props []cdxOutProperty
	for _, p := range []cdxOutProperty{
		{Name: cdxImageDigestProperty, Value: img.Digest},
		{Name: cdxImageIndexDigestProperty, Value: img.IndexDigest},
		{Name: cdxImageIndexPlatformProperty, Value: img.IndexPlatform},
		{Name: cdxImagePlatformProperty, Value: img.Platform},
	} {
		if p.Value != "" {
			props = append(props, p)
			if declared && (p.Name == cdxImageDigestProperty || p.Name == cdxImageIndexDigestProperty) {
				props = append(props, cdxOutProperty{Name: p.Name + ":source", Value: "imported SBOM (declared, not verified)"})
			}
		}
	}
	return props
}

// annotateCycloneDXImage attributes the BOM root to the scanned image manifest.
// An explicit imported subject keeps its declared component type.
func annotateCycloneDXImage(out *cdxOutDoc, defaultRoot bool, img *sbom.ImageInfo) {
	if img == nil || out.Metadata.Component == nil {
		return
	}
	c := out.Metadata.Component
	if defaultRoot {
		c.Type = "container"
	}
	if digest, ok := strings.CutPrefix(img.Digest, "sha256:"); ok && digest != "" {
		h := cdxHash{Alg: "SHA-256", Content: digest}
		if !slices.Contains(c.Hashes, h) {
			c.Hashes = append(c.Hashes, h)
		}
	}
	c.Properties = append(c.Properties, cdxImageProperties(sbom.DeclaredImage{
		Platform: img.PlatformString(), Digest: img.Digest, IndexDigest: img.IndexDigest, IndexPlatform: img.IndexPlatform,
	}, false)...)
}

// A tool can point forward to another package. Bind after every bom-ref is
// known and copy the changed slices so a second export sees the original IDs.
func cdxBindEvidenceTools(c *cdxOutComponent, refs map[string]string) {
	if c.Evidence == nil {
		return
	}
	ids := slices.Clone(c.Evidence.Identity)
	for i := range ids {
		var tools []string
		for _, ref := range ids[i].Tools {
			if key, local := refs[ref]; local {
				if key == "" {
					continue
				}
				ref = key
			}
			tools = append(tools, ref)
		}
		ids[i].Tools = tools
	}
	c.Evidence.Identity = ids
}

// A distinct PURL is its own reference. Other nodes need a document-local key.
func cdxBOMRef(c sbom.Component, i int) string {
	if strings.HasPrefix(c.DependencyRef, sbom.PnpmSnapshotRefPrefix) ||
		(c.FirstParty && strings.HasPrefix(c.DependencyRef, sbom.PnpmWorkspaceRefPrefix)) {
		return c.DependencyRef
	}
	if c.PURL != "" && c.DependencyRef == "" {
		return c.PURL
	}
	return fmt.Sprintf("synapse:comp:%d:%s", i, hash12(c.Name+"@"+c.Version))
}

// cdxDependencies maps domain component IDs onto emitted CycloneDX bom-refs, including synthesized refs
// for components without a PURL. Unknown endpoints are dropped so a bom-ref never dangles. Deterministic: sorted.
func cdxDependencies(deps []sbom.Dependency, refs map[string]string, root string) []cdxOutDependency {
	// CycloneDX has one row per parent, even when a parser splits by scope or optionality.
	children := make(map[string][]string)
	for _, d := range deps {
		ref := refs[d.Ref]
		if d.ProjectRoot && d.Ref != "" {
			ref = root
		}
		if ref == "" {
			continue
		}
		on := children[ref]
		for _, t := range d.DependsOn {
			if target, exists := refs[t]; exists {
				on = append(on, target)
			}
		}
		children[ref] = on
	}
	var out []cdxOutDependency
	for ref, on := range children {
		sort.Strings(on)
		out = append(out, cdxOutDependency{Ref: ref, DependsOn: slices.Compact(on)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out
}

// Explicit import scopes take precedence over the local production and development mapping.
func cdxScope(scope, declared string) string {
	if declared != "" {
		return declared
	}
	switch {
	case scope == sbom.ScopeProduction:
		return "required"
	case scope == sbom.ScopeDevelopment || sbom.IsBackgroundScope(scope):
		return "excluded"
	default:
		return ""
	}
}

// Imported locations are assertions. Only a locally observed source manifest supports
// inferring manifest-analysis at full confidence.
func cdxEvidence(c sbom.Component) *cdxOutEvidence {
	if supplied := c.DeclaredEvidence; supplied != nil {
		if len(supplied.Locations) == 0 && len(supplied.Identity) == 0 {
			return nil
		}
		ev := &cdxOutEvidence{Identity: supplied.Identity}
		for _, loc := range supplied.Locations {
			ev.Occurrences = append(ev.Occurrences, cdxOccurrence{Location: loc})
		}
		return ev
	}
	if len(c.GoBinaryOccurrences) > 0 {
		ev := &cdxOutEvidence{}
		for _, location := range c.Locations {
			ev.Occurrences = append(ev.Occurrences, cdxOccurrence{Location: location})
		}
		return ev
	}
	// A version several lockfiles pin carries each of them in Locations, Location included; each is an
	// occurrence, so the owners of every lockfile see it. Otherwise Location alone is the occurrence.
	locations := []string{strings.TrimSpace(c.Location)}
	if len(c.Locations) > 1 {
		locations = uniqueStrings(c.Locations)
	}
	if len(locations) == 0 || locations[0] == "" {
		return nil
	}
	ev := &cdxOutEvidence{}
	for _, loc := range locations {
		ev.Occurrences = append(ev.Occurrences, cdxOccurrence{Location: loc})
	}
	if c.PURL != "" && c.LayerID == "" {
		ev.Identity = []sbom.IdentityEvidence{{
			Field:   "purl",
			Methods: []sbom.IdentityMethod{{Technique: "manifest-analysis", Confidence: new(1.0), Value: new(c.PURL)}},
		}}
	}
	return ev
}

// cdxProperties surfaces Synapse-specific analysis as CycloneDX namespaced properties: the coarse JVM
// reachability verdict when one was computed. Deterministic, stored-fact only.
func cdxProperties(c sbom.Component) []cdxOutProperty {
	var props []cdxOutProperty
	if c.DeclaredImage != nil {
		props = cdxImageProperties(*c.DeclaredImage, true)
	}
	if r := strings.TrimSpace(c.Reachability); r != "" {
		props = append(props, cdxOutProperty{Name: "synapse:reachability", Value: r})
	}
	// A go.sum h1: value hashes the module's file tree, not artifact bytes, so it stays out of `hashes`
	// (which names a digest of the component artifact). The property names its subject and its source.
	if c.GoModule != nil && c.GoModule.ContentH1 != "" {
		props = append(props,
			cdxOutProperty{Name: "synapse:go:module-content-h1", Value: c.GoModule.ContentH1},
			cdxOutProperty{Name: "synapse:go:module-content-h1:source", Value: "go.sum (recorded, not verified)"},
		)
		if c.GoModule.ContentModule != "" {
			props = append(props, cdxOutProperty{Name: "synapse:go:module-content-h1:module", Value: c.GoModule.ContentModule})
		}
	}
	// CycloneDX occurrence locations have no layer or file digest fields.
	for _, file := range c.GoBinaryOccurrences {
		b, err := json.Marshal(file)
		if err == nil {
			props = append(props, cdxOutProperty{Name: "synapse:go:binary", Value: string(b)})
		}
	}
	for _, item := range c.LicenseEvidence {
		b, err := json.Marshal(item)
		if err == nil {
			props = append(props, cdxOutProperty{Name: "synapse:license:evidence", Value: string(b)})
		}
	}
	return props
}

// Preserve imported choices in source order even when policy interprets them differently.
func cdxLicenses(c sbom.Component) []cdxOutLicense {
	var out []cdxOutLicense
	for _, choice := range c.DeclaredLicenses {
		if choice.Expression != "" {
			return []cdxOutLicense{{Expression: choice.Expression}}
		}
		out = append(out, cdxOutLicense{License: &cdxOutLicenseID{ID: choice.SPDXID, Name: choice.Name, URL: choice.URL}})
	}
	if len(out) != 0 {
		return out
	}
	for _, l := range c.Licenses {
		// CycloneDX permits either one expression or a list of named/identified licenses.
		if len(c.Licenses) == 1 {
			for _, e := range c.LicenseEvidence {
				if e.Expression != "" && (e.Expression == l.RawValue || e.Expression == l.SPDXID) && e.Scope == "" && !e.Ambiguous {
					// A value that only looks compound has no operator left and is exported by name below.
					if expression := spdxExpression(e.Expression, nil); strings.Contains(expression, " ") {
						return []cdxOutLicense{{Expression: expression}}
					}
				}
			}
		}
	}
	for _, value := range recordedLicenses(c) {
		// A CycloneDX license id must be a listed SPDX identifier. Any other value ("proprietary", a
		// LicenseRef, "MIT/Custom") is exported by name so it is never read as a known license.
		if id, listed := spdxLicenseIDs[strings.ToLower(value)]; listed {
			out = append(out, cdxOutLicense{License: &cdxOutLicenseID{ID: id}})
		} else {
			out = append(out, cdxOutLicense{License: &cdxOutLicenseID{Name: value}})
		}
	}
	return out
}

// cdxHashAlgorithms maps a canonical (SPDX-style) algorithm name to its CycloneDX 1.6 hashAlg enum spelling.
// CycloneDX uses hyphenated SHA names (SHA-256, not SHA256) and defines a NARROWER set than Synapse records:
// SHA-224, MD2, MD4, and ADLER32 have no CycloneDX enum value, so a digest in one of those is dropped on
// export (never emitted non-conformant), mirroring how the SPDX exporter drops unsupported algorithms.
var cdxHashAlgorithms = map[string]string{
	"SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512",
	"SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512",
	"BLAKE2b-256": "BLAKE2b-256", "BLAKE2b-384": "BLAKE2b-384", "BLAKE2b-512": "BLAKE2b-512",
	"MD5": "MD5",
}

// Local digests use one canonical hex value per algorithm. Declared digests passed
// validation at import and retain their original order, spelling and multiplicity.
func cdxHashes(c sbom.Component) []cdxHash {
	var out []cdxHash
	if supplied := c.DeclaredEvidence; supplied != nil {
		for _, ck := range supplied.Hashes {
			if alg, ok := cdxHashAlgorithms[ck.Algorithm]; ok {
				out = append(out, cdxHash{Alg: alg, Content: ck.Value})
			}
		}
		return out
	}
	seen := map[string]bool{}
	add := func(alg, val string) {
		name, hexVal, ok := sbom.CanonicalHexDigest(alg, val)
		if !ok {
			return
		}
		cdxAlg, supported := cdxHashAlgorithms[name]
		if !supported || seen[cdxAlg] { // dedup by CycloneDX alg (a SHA1 field + a "SHA-1" entry collapse to one)
			return
		}
		seen[cdxAlg] = true
		out = append(out, cdxHash{Alg: cdxAlg, Content: hexVal})
	}
	if c.SHA1 != "" {
		add("SHA1", c.SHA1)
	}
	for _, ck := range c.Checksums {
		add(ck.Algorithm, ck.Value)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alg < out[j].Alg })
	return out
}

// MarshalCycloneDX renders one SBOM as a deterministic CycloneDX JSON document, without going through
// an engagement or a store.
//
// It exists so the RELEASE pipeline can emit an SBOM for each published artifact using this project's
// own engine (#412 req 5). That is deliberately the same code path a customer scan uses: a producer we
// would not trust to describe our own release has no business describing theirs, and a separate
// release-only SBOM path would let the two drift without anyone noticing.
func MarshalCycloneDX(doc *sbom.SBOM, target string, created time.Time) ([]byte, error) {
	return MarshalCycloneDXForImage(doc, target, created, nil)
}

// MarshalCycloneDXForImage renders one SBOM as CycloneDX JSON and, for an image
// scan, attributes the root component to the scanned image manifest.
func MarshalCycloneDXForImage(doc *sbom.SBOM, target string, created time.Time, img *sbom.ImageInfo) ([]byte, error) {
	out, err := json.MarshalIndent(buildCycloneDXWithImage(doc, target, created, img), "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal cyclonedx: %w", err)
	}
	return out, nil
}
