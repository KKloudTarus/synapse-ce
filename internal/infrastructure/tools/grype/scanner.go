// Package grype is a DetectionSource that augments OSV. It feeds the
// EXISTING Syft SBOM to a pinned Grype binary (argv, no shell; no repository
// re-discovery, preserving reproducibility) and maps the matches to raw findings
// for correlation. It is best-effort: a missing binary or vulnerability DB
// degrades to "no contribution" rather than failing the scan.
package grype

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/anchore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Source runs Grype against a Syft SBOM. bin is the pinned executable (path/name).
type Source struct {
	bin    string
	dbDir  string           // pre-synced vulnerability DB cache dir; "" = Grype's default
	runner ports.ToolRunner // optional; when set, Grype runs inside the sandbox

	offline bool // never download a vulnerability DB

	mu        sync.Mutex
	version   string // grype binary version (from the scan descriptor)
	dbVersion string // vulnerability DB build/schema (reproducibility)
}

// WithRunner runs Grype through a ToolRunner (the SandboxRunner) – confining the match
// against a pre-synced DB (read-only FS, no network, dropped caps).
// Grype is offline (pinned DB, auto-update off), so the isolated sandbox fits and the
// findings are unchanged. nil keeps the direct exec.
func (s *Source) WithRunner(r ports.ToolRunner) *Source { s.runner = r; return s }

// WithOffline keeps Grype from downloading a vulnerability DB. It then uses the one it already has.
func (s *Source) WithOffline(offline bool) *Source { s.offline = offline; return s }

// New returns a Grype detection source using the given binary (defaults to "grype").
// dbDir, when set, pins the vulnerability DB to a pre-synced cache directory and
// disables auto-update – so scans run offline against a fixed DB build and are
// reproducible (the DB version is still captured as evidence). Empty = Grype's
// default (online auto-update).
func New(bin, dbDir string) *Source {
	if strings.TrimSpace(bin) == "" {
		bin = "grype"
	}
	return &Source{bin: bin, dbDir: strings.TrimSpace(dbDir)}
}

var (
	_ ports.DetectionSource  = (*Source)(nil)
	_ ports.SourceProvenance = (*Source)(nil)
)

// Name identifies this detection source.
func (*Source) Name() string { return "grype" }

// Provenance reports the Grype binary + vulnerability-DB version used by the most
// recent successful scan (empty if Grype did not run).
func (s *Source) Provenance() (version, dbVersion string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version, s.dbVersion
}

// Scan writes the SBOM to a temp CycloneDX file and runs `grype sbom:<file>`.
// Best-effort: a missing binary or DB returns no findings + nil error so the scan
// continues with OSV only (regression: missing Grype degrades gracefully).
func (s *Source) Scan(ctx context.Context, doc *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	if doc == nil || len(doc.Components) == 0 {
		return nil, nil
	}
	path, cleanup, err := writeCycloneDX(doc)
	if err != nil {
		return nil, nil // cannot stage the SBOM – degrade, don't fail the scan
	}
	defer cleanup()

	stdout, ok := s.run(ctx, path, doc.TargetRef)
	if !ok {
		// Missing binary or a DB/runtime error: record Grype unavailable + contribute
		// nothing – the scan still succeeds (graceful degrade, regression-preserving).
		s.setProvenance("", "")
		return nil, nil
	}

	var out grypeOutput
	if err := json.Unmarshal(stdout, &out); err != nil {
		s.setProvenance("", "")
		return nil, nil // malformed output – degrade
	}
	s.setProvenance(out.Descriptor.Version, out.dbLabel())

	componentsByPURL := componentsByPURL(doc.Components)
	raws := make([]vulnerability.RawFinding, 0, len(out.Matches))
	for _, m := range out.Matches {
		if m.Artifact.Name == "" {
			continue
		}
		raws = append(raws, matchToRaw(m, componentsByPURL))
	}
	return raws, nil
}

func componentsByPURL(comps []sbom.Component) map[string]sbom.Component {
	out := make(map[string]sbom.Component, len(comps))
	for _, c := range comps {
		if c.PURL != "" {
			out[c.PURL] = c
		}
	}
	return out
}

// run executes Grype (sandboxed when a runner is set, else direct) and returns its stdout
// + whether it ran. The GRYPE_DB_* pins make it offline + reproducible. scanned is the folder the
// inventory describes, when it describes one.
func (s *Source) run(ctx context.Context, sbomPath, scanned string) ([]byte, bool) {
	// Grype loads .grype.yaml from its working folder, so it starts in an empty one and needs absolute paths.
	dir, err := anchore.WorkFolder("grype")
	if err != nil {
		return nil, false
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if sbomPath, err = filepath.Abs(sbomPath); err != nil {
		return nil, false
	}
	// Reconstructed SBOMs lack the CPEs needed to find advisories outside distro fix feeds.
	args := []string{"sbom:" + sbomPath, "-o", "json", "-q", "--add-cpes-if-none"}
	env := []string{"GRYPE_CHECK_FOR_APP_UPDATE=false"}
	if s.offline {
		env = append(env, "GRYPE_DB_AUTO_UPDATE=false")
	}
	dbDir := s.dbDir
	if dbDir != "" {
		if dbDir, err = filepath.Abs(dbDir); err != nil {
			return nil, false
		}
		env = append(env, "GRYPE_DB_CACHE_DIR="+dbDir, "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false")
	}
	if s.runner != nil {
		// Sandboxed: the SBOM lives under /tmp (masked by the sandbox tmpfs), so bind its
		// dir read-only. The pre-synced vulnerability DB (F2: the sandbox no longer binds
		// the whole host root, and the DB lives under $HOME/.cache which is NOT bound) must
		// also be bound read-only explicitly. GRYPE_* reach Grype via the controlled env.
		ro := []string{filepath.Dir(sbomPath)}
		if dbDir != "" {
			ro = append(ro, dbDir)
		}
		res, err := s.runner.Run(ctx, ports.ToolSpec{Name: s.bin, Args: args, Env: env, ReadOnlyPaths: ro, Workdir: dir})
		if err != nil || res.ExitCode != 0 {
			return nil, false
		}
		return res.Stdout, true
	}
	res, err := anchore.Run(ctx, "grype", s.bin, dir, scanned, env, args...)
	if err != nil {
		return nil, false
	}
	return res.Stdout, true
}

func (s *Source) setProvenance(version, dbVersion string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version, s.dbVersion = version, dbVersion
}

// ---- CycloneDX staging (consume the existing SBOM; no re-discovery) ----

type cdxBOM struct {
	BomFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Version     int            `json:"version"`
	Metadata    *cdxMetadata   `json:"metadata,omitempty"`
	Components  []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Component *cdxComponent `json:"component,omitempty"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	CPE        string        `json:"cpe,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// writeCycloneDX stages the SBOM for Grype: the generator's original CycloneDX
// when available (faithful, lossless), else a minimal reconstruction from the
// parsed components (PURL-matched) as a fallback.
func writeCycloneDX(doc *sbom.SBOM) (path string, cleanup func(), err error) {
	// The OS distro lets Grype scope OS-package (rpm/deb/apk) matching to the right advisory namespace
	// (redhat:8, …). Grype reads it from an operating-system COMPONENT (not metadata.component). We source
	// it from an OS-package PURL's `distro=` qualifier (installed-OS scans) OR infer it from a standalone
	// rpm's release suffix (a loose .rpm has no OS context, but `.el8`→redhat 8, `.fc39`→fedora 39, …).
	id, ver := distroFromComponents(doc.Components)
	data := doc.Raw
	if len(data) == 0 {
		bom := cdxBOM{BomFormat: "CycloneDX", SpecVersion: "1.5", Version: 1}
		for _, c := range doc.Components {
			if c.PURL == "" {
				continue // grype matches by PURL/CPE; un-purled entries cannot match
			}
			bom.Components = append(bom.Components, cdxComponent{Type: "library", Name: c.Name, Version: c.Version, PURL: c.PURL, CPE: c.CPE})
		}
		if id != "" {
			bom.Components = append(bom.Components, osComponent(id, ver))
		}
		data, err = json.Marshal(bom)
		if err != nil {
			return "", func() {}, err
		}
	} else if id != "" {
		// The generator's raw SBOM may lack an operating-system component (e.g. a standalone .rpm artifact
		// has no installed-OS context). Inject the inferred distro so Grype can scope; a no-op if the raw
		// already carries one (an image scan) or cannot be parsed.
		if injected, ok := injectOSComponent(data, id, ver); ok {
			data = injected
		}
	}
	// A dedicated dir (not a bare /tmp file) so the sandbox can bind ONLY the SBOM
	// read-only without re-exposing the rest of the host's /tmp.
	dir, err := os.MkdirTemp("", "synapse-grype-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	path = filepath.Join(dir, "sbom.cdx.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return path, cleanup, nil
}

// distroFromComponents determines the OS distro (id, versionID) for Grype scoping. It first uses the
// `distro=<id>-<versionID>` qualifier the OS-package catalogers attach to rpm/deb/apk PURLs from an
// INSTALLED OS (e.g. "…?distro=rhel-9.8"); failing that, it infers the distro from a standalone package's
// version — a loose .rpm/.deb carries no OS context, but its release/version can encode the target
// (`.el8`→rhel 8; `+deb11`→debian 11; an `ubuntu…~20.04` backport→ubuntu 20.04).
// Returns ("","") when nothing indicates a distro.
func distroFromComponents(comps []sbom.Component) (id, versionID string) {
	for _, c := range comps {
		tag := purlDistroTag(c.PURL)
		if tag == "" {
			continue
		}
		if i := strings.IndexByte(tag, '-'); i > 0 {
			return tag[:i], tag[i+1:]
		}
		return tag, "" // id with no version still lets grype resolve the family
	}
	for _, c := range comps {
		if !strings.HasPrefix(c.PURL, "pkg:rpm/") {
			continue
		}
		if did, dver := distroFromRPMRelease(c.Version); did != "" {
			return did, dver
		}
	}
	for _, c := range comps {
		if !strings.HasPrefix(c.PURL, "pkg:deb/") {
			continue
		}
		if did, dver := distroFromDebVersion(c.Version); did != "" {
			return did, dver
		}
	}
	return "", ""
}

// rpmReleaseDistroRE matches the distribution tag in an rpm release, e.g. the ".el8" in
// "7.61.1-33.el8" / "7.61.1-33.el8_9". Only the mainstream, grype-supported families are mapped.
var rpmReleaseDistroRE = regexp.MustCompile(`\.(el|fc|amzn)(\d+)`)

// distroFromRPMRelease infers (grype distro id, versionID) from an rpm release suffix. el→rhel (grype maps
// it to the redhat namespace), fc→fedora, amzn→amzn. Returns ("","") for an unrecognized/absent tag.
func distroFromRPMRelease(version string) (id, versionID string) {
	m := rpmReleaseDistroRE.FindStringSubmatch(version)
	if m == nil {
		return "", ""
	}
	switch m[1] {
	case "el":
		return "rhel", m[2]
	case "fc":
		return "fedora", m[2]
	case "amzn":
		return "amzn", m[2]
	}
	return "", ""
}

// Debian security updates encode the release in the version (`1.1.1n-0+deb11u5` → debian 11); Ubuntu
// backports carry the release after a `~` (`…1ubuntu4.22~20.04.2` → ubuntu 20.04). A base Debian/Ubuntu
// package version carries no such marker, so nothing is inferred (never guess a distro for a security tool).
var (
	debReleaseRE   = regexp.MustCompile(`\+deb(\d+)u`)
	ubuntuBackREel = regexp.MustCompile(`ubuntu.*~(\d+\.\d+)`)
)

// distroFromDebVersion infers (grype distro id, versionID) from a standalone .deb's version. Returns
// ("","") for a base package whose version encodes no release (the common case), so grype is never scoped
// to a wrong Debian/Ubuntu release.
func distroFromDebVersion(version string) (id, versionID string) {
	if m := debReleaseRE.FindStringSubmatch(version); m != nil {
		return "debian", m[1]
	}
	if m := ubuntuBackREel.FindStringSubmatch(version); m != nil {
		return "ubuntu", m[1]
	}
	return "", ""
}

// osComponent builds a CycloneDX operating-system component carrying the syft:distro properties Grype reads
// to scope OS-package matching. Grype keys on an operating-system COMPONENT in components[] (not
// metadata.component), so this is appended to the components list.
func osComponent(id, ver string) cdxComponent {
	return cdxComponent{
		Type: "operating-system", Name: id, Version: ver,
		Properties: []cdxProperty{
			{Name: "syft:distro:id", Value: id},
			{Name: "syft:distro:versionID", Value: ver},
		},
	}
}

// injectOSComponent appends an operating-system component (with syft:distro properties) to a raw CycloneDX
// document that has none, so Grype can scope OS-package matching for it. Returns (raw, false) unchanged when
// the document already has an operating-system component or cannot be parsed (fail-safe: never corrupt it).
func injectOSComponent(raw []byte, id, ver string) ([]byte, bool) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return raw, false
	}
	var comps []json.RawMessage
	if c, ok := doc["components"]; ok {
		if json.Unmarshal(c, &comps) != nil {
			return raw, false
		}
	}
	for _, c := range comps {
		var probe struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(c, &probe) == nil && probe.Type == "operating-system" {
			return raw, false // already scoped
		}
	}
	osc, err := json.Marshal(osComponent(id, ver))
	if err != nil {
		return raw, false
	}
	comps = append(comps, osc)
	cb, err := json.Marshal(comps)
	if err != nil {
		return raw, false
	}
	doc["components"] = cb
	out, err := json.Marshal(doc)
	if err != nil {
		return raw, false
	}
	return out, true
}

// purlDistroTag returns a PURL's `distro` qualifier value, or "" when absent/unparseable.
func purlDistroTag(purl string) string {
	q := strings.IndexByte(purl, '?')
	if q < 0 {
		return ""
	}
	vals, err := url.ParseQuery(purl[q+1:])
	if err != nil {
		return ""
	}
	return vals.Get("distro")
}

// ---- Grype JSON output ----

type grypeOutput struct {
	Matches    []grypeMatch `json:"matches"`
	Descriptor struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		DB      struct {
			// Grype >= 0.9x nests DB metadata under "status"; older builds had it flat.
			Built         string `json:"built"`
			SchemaVersion any    `json:"schemaVersion"`
			Status        struct {
				Built         string `json:"built"`
				SchemaVersion any    `json:"schemaVersion"`
			} `json:"status"`
		} `json:"db"`
	} `json:"descriptor"`
}

// dbLabel is a reproducibility marker for the vulnerability DB used.
func (d grypeOutput) dbLabel() string {
	built := d.Descriptor.DB.Status.Built
	if built == "" {
		built = d.Descriptor.DB.Built
	}
	schema := stringifySchema(d.Descriptor.DB.Status.SchemaVersion)
	if schema == "" {
		schema = stringifySchema(d.Descriptor.DB.SchemaVersion)
	}
	if built == "" && schema == "" {
		return ""
	}
	return fmt.Sprintf("schema-%s@%s", schema, built)
}

// stringifySchema renders a schema version that may be a string ("v6.1.7") or a
// number (older grype) as a stable string.
func stringifySchema(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%d", int(t))
	default:
		return ""
	}
}

type grypeMatch struct {
	Vulnerability struct {
		ID          string `json:"id"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
		Fix         struct {
			Versions []string `json:"versions"`
			State    string   `json:"state"`
		} `json:"fix"`
		CVSS []grypeCVSS `json:"cvss"`
	} `json:"vulnerability"`
	// RelatedVulnerabilities carry the upstream (NVD) record behind a distro advisory. Distro feeds
	// (Ubuntu, Debian, Alpine) rarely publish CVSS themselves, so for OS packages this is usually the
	// only place a vector and base score exist.
	RelatedVulnerabilities []struct {
		ID   string      `json:"id"`
		CVSS []grypeCVSS `json:"cvss"`
	} `json:"relatedVulnerabilities"`
	Artifact struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"artifact"`
}

func matchToRaw(m grypeMatch, components map[string]sbom.Component) vulnerability.RawFinding {
	aliases := []string{m.Vulnerability.ID}
	for _, rel := range m.RelatedVulnerabilities {
		aliases = append(aliases, rel.ID)
	}
	component := sbom.Component{Name: m.Artifact.Name, Version: m.Artifact.Version, PURL: m.Artifact.PURL}
	if c, ok := components[m.Artifact.PURL]; ok {
		component = c
	}
	identity := sbom.IdentityFromComponent(component)
	r := vulnerability.RawFinding{
		Source:      "grype",
		AdvisoryID:  vulnerability.PreferCVE(m.Vulnerability.ID, aliases),
		Aliases:     aliases,
		Component:   component.Name,
		Version:     component.Version,
		Ecosystem:   identity.Ecosystem,
		PackagePURL: component.PURL,
		Severity:    mapSeverity(m.Vulnerability.Severity),
		Description: m.Vulnerability.Description,
	}
	r.CVSSScore, r.CVSSVector = highestCVSS(m.Vulnerability.CVSS)
	if r.CVSSScore == 0 {
		// The matched advisory has no CVSS of its own; fall back to the related upstream records.
		for _, rel := range m.RelatedVulnerabilities {
			if score, vector := highestCVSS(rel.CVSS); score > r.CVSSScore {
				r.CVSSScore, r.CVSSVector = score, vector
			}
		}
	}
	r.FixState = m.Vulnerability.Fix.State // fixed / not-fixed / wont-fix / unknown – drives --ignore-unfixed
	if m.Vulnerability.Fix.State == "fixed" && len(m.Vulnerability.Fix.Versions) > 0 {
		r.FixedVersions = append([]string(nil), m.Vulnerability.Fix.Versions...)
		r.FixedVersion = m.Vulnerability.Fix.Versions[0]
	}
	return r
}

type grypeCVSS struct {
	Vector  string `json:"vector"`
	Metrics struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"metrics"`
}

// highestCVSS picks the highest-scored v3.x entry and falls back to the highest entry of any version
// (v2 on older CVEs) only when no v3 vector exists. v3 wins even when a v2 score is higher because
// every consumer scores and bands v3 first. A vector without a score is ignored.
func highestCVSS(list []grypeCVSS) (float64, string) {
	var v3Score, anyScore float64
	var v3Vector, anyVector string
	for _, c := range list {
		if c.Metrics.BaseScore > anyScore {
			anyScore, anyVector = c.Metrics.BaseScore, c.Vector
		}
		if strings.HasPrefix(c.Vector, "CVSS:3") && c.Metrics.BaseScore > v3Score {
			v3Score, v3Vector = c.Metrics.BaseScore, c.Vector
		}
	}
	if v3Vector != "" {
		return v3Score, v3Vector
	}
	return anyScore, anyVector
}

func mapSeverity(s string) shared.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return shared.SeverityCritical
	case "high":
		return shared.SeverityHigh
	case "medium":
		return shared.SeverityMedium
	case "low":
		return shared.SeverityLow
	case "negligible":
		return shared.SeverityInfo
	default:
		return shared.SeverityUnknown
	}
}
