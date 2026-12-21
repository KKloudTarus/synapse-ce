package licensetext

import (
	"slices"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Record binds this grant and its section to a notice on the selected package.
// A suffixed file name narrows an unscoped grant to the bundled part it names, and a
// documentation, artwork or aggregate notice is kept as evidence without licensing the code.
func (g Grant) Record(c *sbom.Component, rel string) {
	code := true
	if ok, scope, isCode := NoticeName(rel); ok {
		code = isCode
		if g.Scope == "" {
			g.Scope = scope
		}
	}
	c.LicenseEvidence = append(c.LicenseEvidence, sbom.LicenseEvidence{
		Value: g.SPDXID, Source: sbom.LicenseSourceLicenseFile, Path: rel, Confidence: g.Confidence,
		Scope: g.Scope, Expression: g.Expression, StartLine: g.StartLine, EndLine: g.EndLine, Ambiguous: g.Ambiguous,
	})
	if !code {
		return
	}
	id := g.SPDXID
	if g.Expression != "" {
		id = g.Expression
	}
	if !slices.ContainsFunc(c.Licenses, func(l sbom.License) bool { return l.SPDXID == id || l.Name == id }) {
		c.Licenses = append(c.Licenses, sbom.License{SPDXID: id, Name: id})
	}
	if c.LicenseSource == "" {
		c.LicenseSource = sbom.LicenseSourceLicenseFile
	}
	if c.LicenseConfidencePct == 0 {
		c.LicenseConfidencePct = g.Confidence
		if c.LicenseConfidence != "review" {
			c.LicenseConfidence = "declared"
		}
	}
	c.LicenseConfidencePct = min(c.LicenseConfidencePct, g.Confidence)
	if len(c.Licenses) > 1 || g.Ambiguous || g.Scope != "" {
		c.LicenseConfidence = "review"
	}
	c.UnknownReason = ""
}
