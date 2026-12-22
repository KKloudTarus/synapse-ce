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

// spdx3Hashes renders a component's integrity digests as SPDX 3.0 Hash elements, reusing the SPDX 2.x
// normalization (hex value, one per algorithm) and mapping the canonical algorithm name to the SPDX 3.0.1
// HashAlgorithm vocabulary (which is not a plain lower-casing for the SHA-3 and BLAKE2b families).
func spdx3Hashes(c sbom.Component) []spdx3Hash {
	cks := spdxChecksums(c)
	if len(cks) == 0 {
		return nil
	}
	out := make([]spdx3Hash, 0, len(cks))
	for _, ck := range cks {
		out = append(out, spdx3Hash{Type: "Hash", Algorithm: spdx3HashAlg(ck.Algorithm), HashValue: ck.ChecksumValue})
	}
	return out
}

// spdx3HashAlgOverrides maps a canonical (SPDX 2.3-style) algorithm name to its SPDX 3.0.1 HashAlgorithm
// token for the families whose 3.0 spelling is NOT a plain lower-casing: the SHA-3 family uses an underscore
// (sha3_256, not sha3-256) and the BLAKE2b family uses no separator (blake2b256, not blake2b-256).
var spdx3HashAlgOverrides = map[string]string{
	"SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512",
	"BLAKE2b-256": "blake2b256", "BLAKE2b-384": "blake2b384", "BLAKE2b-512": "blake2b512",
}

// spdx3HashAlg returns the SPDX 3.0.1 HashAlgorithm token for a canonical algorithm name. Most names
// lower-case cleanly (SHA256 -> sha256, MD5 -> md5, ADLER32 -> adler32); the SHA-3 / BLAKE2b families use the
// explicit overrides above.
func spdx3HashAlg(canonical string) string {
	if n, ok := spdx3HashAlgOverrides[canonical]; ok {
		return n
	}
	return strings.ToLower(canonical)
}

// SPDX 3.0.1 minimal JSON-LD projection (CRA-aligned target format) of the stored
// SBOM – core + software profiles. A pure, deterministic function of the stored
// data: sorted components, content-hashed IRIs, the timestamp pinned
// to the scan (never time.Now), so the bytes are byte-reproducible.
const (
	spdx3Context     = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
	spdx3SpecVersion = "3.0.1"
	spdx3IRIBase     = "urn:synapse:spdx:"
)

type spdx3Doc struct {
	Context string `json:"@context"`
	Graph   []any  `json:"@graph"`
}

type spdx3CreationInfo struct {
	Type        string   `json:"type"`
	ID          string   `json:"@id"`
	SpecVersion string   `json:"specVersion"`
	Created     string   `json:"created"`
	CreatedBy   []string `json:"createdBy"`
}

type spdx3Document struct {
	Type               string   `json:"type"`
	SpdxID             string   `json:"spdxId"`
	CreationInfo       string   `json:"creationInfo"`
	Name               string   `json:"name"`
	Comment            string   `json:"comment"`
	ProfileConformance []string `json:"profileConformance"`
	RootElement        []string `json:"rootElement"`
	Element            []string `json:"element"`
}

type spdx3Package struct {
	Type           string      `json:"type"`
	SpdxID         string      `json:"spdxId"`
	CreationInfo   string      `json:"creationInfo"`
	Name           string      `json:"name"`
	PackageVersion string      `json:"software_packageVersion,omitempty"`
	PackageURL     string      `json:"software_packageUrl,omitempty"`
	SuppliedBy     string      `json:"suppliedBy,omitempty"`    // IRI of the supplier Agent (NTIA supplier element); SPDX 3.0 models it as a link
	VerifiedUsing  []spdx3Hash `json:"verifiedUsing,omitempty"` // integrity digests, SPDX 3.0 Hash elements (SPDX 3.0.1 HashAlgorithm token, hex value)
	CopyrightText  string      `json:"software_copyrightText"`
}

// spdx3Hash is an SPDX 3.0 Hash integrity method: an SPDX 3.0.1 HashAlgorithm token + a hex digest.
type spdx3Hash struct {
	Type      string `json:"type"`
	Algorithm string `json:"algorithm"`
	HashValue string `json:"hashValue"`
}

// spdx3Agent is an SPDX 3.0 Organization element a package's suppliedBy points to (the NTIA supplier).
type spdx3Agent struct {
	Type         string `json:"type"`
	SpdxID       string `json:"spdxId"`
	CreationInfo string `json:"creationInfo"`
	Name         string `json:"name"`
}

type spdx3Relationship struct {
	Type             string   `json:"type"`
	SpdxID           string   `json:"spdxId"`
	CreationInfo     string   `json:"creationInfo"`
	From             string   `json:"from"`
	RelationshipType string   `json:"relationshipType"`
	To               []string `json:"to"`
	Scope            string   `json:"scope,omitempty"` // LifecycleScopedRelationship only
}

// spdx3LicenseExpression is an SPDX 3.0 simple-licensing license expression a package's declared license
// relationship points to.
type spdx3LicenseExpression struct {
	Type              string `json:"type"`
	SpdxID            string `json:"spdxId"`
	CreationInfo      string `json:"creationInfo"`
	LicenseExpression string `json:"simplelicensing_licenseExpression"`
}

// SPDX3 returns the engagement's latest scan SBOM as a deterministic SPDX 3.0.1
// JSON-LD document. shared.ErrNotFound if no scan has run.
func (s *Service) SPDX3(ctx context.Context, engagementID shared.ID) ([]byte, error) {
	data, err := s.LatestResult(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	var res ScanResult
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("decode scan result: %w", err)
	}
	doc := buildSPDX3(res.SBOM, res.exportTarget(), res.scanTime())
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal spdx3: %w", err)
	}
	return out, nil
}

func buildSPDX3(doc *sbom.SBOM, target string, created time.Time) spdx3Doc {
	name, suffix := spdxDocumentName(target, created)
	const ciID = "_:creationInfo"
	const creatorID = spdx3IRIBase + "agent:synapse"
	ci := spdx3CreationInfo{
		Type:        "CreationInfo",
		ID:          ciID,
		SpecVersion: spdx3SpecVersion,
		Created:     created.Format(time.RFC3339),
		CreatedBy:   []string{creatorID},
	}
	creator := spdx3Agent{Type: "SoftwareAgent", SpdxID: creatorID, CreationInfo: ciID, Name: "Synapse"}
	docID := spdx3IRIBase + "doc:" + spdxSlug(name) + suffix

	graph := []any{ci}

	var pkgIDs []string
	var pkgs []any
	var comps []sbom.Component
	var subject *sbom.Component
	var pkgLicense []string
	agentIDs := []string{creatorID}
	var agents []any
	if doc != nil {
		subject = doc.DeclaredSubject
		comps = append(comps, doc.Components...)
		sort.SliceStable(comps, func(i, j int) bool {
			if comps[i].Name != comps[j].Name {
				return comps[i].Name < comps[j].Name
			}
			return comps[i].Version < comps[j].Version
		})
		// Mint one Organization Agent per unique supplier (SupplierOr, so producers/merge paths that left
		// Supplier empty still get the PURL-derived value – matching SPDX 2.x + the scorer). Sorted for a
		// deterministic, content-hashed IRI.
		agentByName := map[string]string{}
		var supplierNames []string
		for _, c := range comps {
			if sup := sbom.SupplierOr(c.Supplier, c.PURL); sup != "" {
				if _, ok := agentByName[sup]; !ok {
					agentByName[sup] = "" // placeholder; IRI assigned after sorting
					supplierNames = append(supplierNames, sup)
				}
			}
		}
		sort.Strings(supplierNames)
		for _, sup := range supplierNames {
			id := spdx3IRIBase + "agent:" + hash12(sup)
			agentByName[sup] = id
			agentIDs = append(agentIDs, id)
			agents = append(agents, spdx3Agent{Type: "Organization", SpdxID: id, CreationInfo: ciID, Name: sup})
		}
		for i, c := range comps {
			id := spdx3IRIBase + "pkg:" + fmt.Sprintf("%d-%s", i, hash12(c.Name+"@"+c.Version+c.PURL))
			pkgIDs = append(pkgIDs, id)
			pkgLicense = append(pkgLicense, spdx3License(c))
			pkg := spdx3Package{
				Type:           "software_Package",
				SpdxID:         id,
				CreationInfo:   ciID,
				Name:           c.Name,
				PackageVersion: c.Version,
				PackageURL:     c.PURL,
				CopyrightText:  "NOASSERTION",
			}
			if c.MetadataSubject {
				pkg.Name = spdxProjectName(c.Name)
			}
			if sup := sbom.SupplierOr(c.Supplier, c.PURL); sup != "" {
				pkg.SuppliedBy = agentByName[sup]
			}
			pkg.VerifiedUsing = spdx3Hashes(c)
			pkgs = append(pkgs, pkg)
		}
	}

	// The project is the same package the SPDX 2.3 export describes. Its ID is global, so it covers the whole
	// target: two directories with one base name are two projects.
	project := spdx3Package{
		Type:          "software_Package",
		SpdxID:        spdx3IRIBase + "pkg:project-" + hash12(target),
		CreationInfo:  ciID,
		Name:          name,
		CopyrightText: "NOASSERTION",
	}
	if subject != nil {
		if subject.Name != "" {
			project.Name = spdxProjectName(subject.Name)
		}
		project.PackageVersion, project.PackageURL = subject.Version, subject.PURL
	}
	refs, rootID := spdxGraphRefs(comps, pkgIDs, subject, project.SpdxID)

	var relationships []spdx3Relationship
	var licenses []any
	var licenseIDs []string
	stats := spdx3Coverage{}
	if doc != nil {
		var depth map[string]int
		relationships, depth, stats.droppedEdges = spdx3DependencyRelationships(doc.Dependencies, refs, rootID, ciID)
		stats.directGaps = spdxDirectDependencyGaps(comps, pkgIDs, depth, rootID)
		licenseByExpr := map[string]string{}
		var exprs []string
		for i, expr := range pkgLicense {
			if expr == "" {
				stats.unlicensed++
				continue
			}
			if strings.Contains(expr, "LicenseRef-") {
				stats.licenseRefs++
			}
			id, ok := licenseByExpr[expr]
			if !ok {
				id = spdx3IRIBase + "license:" + hash12(expr)
				licenseByExpr[expr] = id
				exprs = append(exprs, expr)
			}
			relationships = append(relationships, spdx3Relationship{
				Type:             "Relationship",
				SpdxID:           spdx3IRIBase + "rel:" + hash12("hasDeclaredLicense"+pkgIDs[i]+id),
				CreationInfo:     ciID,
				From:             pkgIDs[i],
				RelationshipType: "hasDeclaredLicense",
				To:               []string{id},
			})
		}
		sort.Strings(exprs)
		for _, expr := range exprs {
			licenseIDs = append(licenseIDs, licenseByExpr[expr])
			licenses = append(licenses, spdx3LicenseExpression{
				Type:              "simplelicensing_LicenseExpression",
				SpdxID:            licenseByExpr[expr],
				CreationInfo:      ciID,
				LicenseExpression: expr,
			})
		}
	}
	sort.Slice(relationships, func(i, j int) bool { return relationships[i].SpdxID < relationships[j].SpdxID })

	contained := slices.DeleteFunc(slices.Clone(pkgIDs), func(id string) bool { return id == rootID })
	if rootID == project.SpdxID {
		pkgIDs = append([]string{rootID}, pkgIDs...)
		pkgs = append([]any{project}, pkgs...)
	}
	profiles := []string{"core", "software"}
	if len(licenses) > 0 {
		profiles = append(profiles, "simpleLicensing")
	}
	elements := append(append([]string(nil), pkgIDs...), agentIDs...)
	elements = append(elements, licenseIDs...)
	var containsID string
	if len(contained) > 0 {
		containsID = spdx3IRIBase + "rel:contains"
		elements = append(elements, containsID)
	}
	for _, r := range relationships {
		elements = append(elements, r.SpdxID)
	}
	graph = append(graph, spdx3Document{
		Type:               "SpdxDocument",
		SpdxID:             docID,
		CreationInfo:       ciID,
		Name:               name,
		Comment:            stats.comment(),
		ProfileConformance: profiles,
		RootElement:        []string{rootID},
		Element:            elements,
	})
	graph = append(graph, pkgs...)
	graph = append(graph, creator)
	graph = append(graph, agents...)
	graph = append(graph, licenses...)
	if containsID != "" {
		graph = append(graph, spdx3Relationship{
			Type:             "Relationship",
			SpdxID:           containsID,
			CreationInfo:     ciID,
			From:             rootID,
			RelationshipType: "contains",
			To:               contained,
		})
	}
	for _, r := range relationships {
		graph = append(graph, r)
	}

	return spdx3Doc{Context: spdx3Context, Graph: graph}
}

// spdx3Coverage counts what the SPDX 3.0.1 export could not carry, so the document can say so.
type spdx3Coverage struct {
	droppedEdges int // recorded dependency edges whose endpoints do not each identify one exported package
	unlicensed   int // packages with no recorded license value
	licenseRefs  int // packages whose declared license uses a LicenseRef- for an unresolved value

	directGaps string // the SPDX 2.3 note on package types without recorded direct dependencies
}

func (c spdx3Coverage) comment() string {
	parts := []string{
		"Dependency relationships carry the same edges as the SPDX 2.3 export of this scan, including those of the project.",
		"Declared licenses are the license values the scan recorded; no concluded license is asserted.",
		"A LicenseRef- identifier stands for a recorded value that is not a resolved SPDX license identifier.",
	}
	if c.directGaps != "" {
		parts = append(parts, c.directGaps)
	}
	if c.droppedEdges > 0 {
		parts = append(parts, fmt.Sprintf("%d recorded dependency edge(s) were left out because an endpoint does not identify one exported package.", c.droppedEdges))
	}
	if c.licenseRefs > 0 {
		parts = append(parts, fmt.Sprintf("%d package(s) declare a license with a LicenseRef- identifier.", c.licenseRefs))
	}
	if c.unlicensed > 0 {
		parts = append(parts, fmt.Sprintf("%d package(s) have no recorded license and carry no license relationship.", c.unlicensed))
	}
	return strings.Join(parts, " ")
}

// spdx3DependencyRelationships converts the SPDX 2.3 dependency relationships into SPDX 3.0.1 ones, so both
// exports carry the same edges. The 2.3 *_OF types run from the dependency to its dependent; their 3.0.1
// forms run from the dependent, and development and test scopes become LifecycleScopedRelationship scopes.
func spdx3DependencyRelationships(dependencies []sbom.Dependency, refs map[string]string, root, ciID string) (out []spdx3Relationship, depth map[string]int, dropped int) {
	relations, depth, dropped := spdxDependencyRelationships(dependencies, refs, root)
	for _, r := range relations {
		rel := spdx3Relationship{Type: "Relationship", CreationInfo: ciID}
		switch r.RelationshipType {
		case "DEPENDS_ON":
			rel.From, rel.To, rel.RelationshipType = r.SPDXElementID, []string{r.RelatedSPDXElement}, "dependsOn"
		case "OPTIONAL_DEPENDENCY_OF":
			rel.From, rel.To, rel.RelationshipType = r.RelatedSPDXElement, []string{r.SPDXElementID}, "hasOptionalDependency"
		case "PROVIDED_DEPENDENCY_OF":
			rel.From, rel.To, rel.RelationshipType = r.RelatedSPDXElement, []string{r.SPDXElementID}, "hasProvidedDependency"
		case "DEV_DEPENDENCY_OF", "TEST_DEPENDENCY_OF":
			rel.Type = "LifecycleScopedRelationship"
			rel.From, rel.To, rel.RelationshipType = r.RelatedSPDXElement, []string{r.SPDXElementID}, "dependsOn"
			rel.Scope = "development"
			if r.RelationshipType == "TEST_DEPENDENCY_OF" {
				rel.Scope = "test"
			}
		default:
			continue
		}
		rel.SpdxID = spdx3IRIBase + "rel:" + hash12(rel.Type+"|"+rel.RelationshipType+"|"+rel.Scope+"|"+rel.From+"|"+rel.To[0])
		out = append(out, rel)
	}
	return out, depth, dropped
}

// spdx3License renders a component's recorded licenses as one SPDX license expression, or "" when none is
// recorded. A value policy resolved to an SPDX identifier is used as is; a proprietary, unresolved or
// name-only value becomes a LicenseRef-, so it is never read as a listed SPDX license. No-assertion
// placeholders are dropped.
func spdx3License(c sbom.Component) string {
	seen := map[string]bool{}
	var terms []string
	for _, l := range c.Licenses {
		var term string
		switch {
		case l.SPDXID != "" && l.Category != sbom.LicenseProprietary && l.Category != sbom.LicenseUnknown:
			term = l.SPDXID
			if strings.Contains(term, " ") {
				term = "(" + term + ")" // a compound expression keeps its own precedence inside the AND
			}
		default:
			value := strings.TrimSpace(l.SPDXID)
			if value == "" {
				value = strings.TrimSpace(l.Name)
			}
			if value == "" {
				value = strings.TrimSpace(l.RawValue)
			}
			if spdx3NoAssertion(value) {
				continue
			}
			if strings.HasPrefix(value, "LicenseRef-") && spdx3IDString(strings.TrimPrefix(value, "LicenseRef-")) == strings.TrimPrefix(value, "LicenseRef-") {
				term = value
			} else {
				term = "LicenseRef-" + spdx3IDString(value)
			}
		}
		if !seen[term] {
			seen[term] = true
			terms = append(terms, term)
		}
	}
	return strings.Join(terms, " AND ")
}

func spdx3NoAssertion(value string) bool {
	switch strings.ToUpper(value) {
	case "", "NOASSERTION", "NONE", "UNKNOWN":
		return true
	}
	return false
}

// spdx3IDString maps a value to the SPDX idstring alphabet (letters, digits, '.', '-').
func spdx3IDString(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}
