package publication

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// Fixed bundle paths.
const (
	fileManifest      = "closure-manifest.json"
	fileClosureJSON   = "closure-report.json"
	fileClosureMD     = "closure-report.md"
	fileMethodology   = "methodology.md"
	fileValidity      = "validity.md"
	fileResults       = "results.md"
	fileClaims        = "claims.md"
	fileReproduction  = "reproduction.md"
	fileControls      = "control-receipts.json"
	fileReadme        = "README.md"
	fileSums          = "SHA256SUMS"
	dirArtefacts      = "artefacts"
	dirReceipts       = "receipts"
	dirRendered       = "rendered"
	shortDigestLength = 12
)

// File is one bundle member.
type File struct {
	Path string
	Data []byte
}

// Bundle is the publication: every member sorted by path. Its bytes depend only on the manifest, the
// validated artefacts and the recorded source date, so two builds from the same inputs are identical.
type Bundle struct {
	Files []File
}

// BundleInput is what a bundle publishes beside the evaluation.
type BundleInput struct {
	// ManifestData is the current manifest as supplied; it is published byte for byte.
	ManifestData []byte
	// SourceDateEpoch is the recorded modification time of every member, in seconds since the epoch.
	// Nil records zero, so an unrecorded build carries no wall-clock time.
	SourceDateEpoch *int64
}

// bundleLayout maps each published report to its paths.
type bundleLayout struct {
	report  map[string]string // report id -> artefact path
	receipt map[string]string // report id -> receipt path
}

// BuildBundle assembles the publication from a closure evaluation. It publishes only what the
// evaluation validated: the manifest and its verified predecessors, the closure report, the control
// receipts, each valid report with its receipt and rendering, each verified comparison, and the generated
// methodology, validity, results, claims and reproduction documents. It publishes no truth set and no
// observation. Every Markdown member is checked to name engines only by their neutral labels.
func BuildBundle(ev Evaluation, in BundleInput) (Bundle, error) {
	m, err := benchcore.DecodeManifest(bytes.NewReader(in.ManifestData))
	if err != nil {
		return Bundle{}, err
	}
	digest, err := benchcore.DigestManifest(m)
	if err != nil {
		return Bundle{}, err
	}
	if digest != ev.Report.Manifest.Digest {
		return Bundle{}, fmt.Errorf("the manifest bytes have digest %s; the evaluation is of %s", digest, ev.Report.Manifest.Digest)
	}
	files := map[string][]byte{}
	add := func(p string, data []byte) error {
		if !safePath(p) {
			return fmt.Errorf("bundle path %q is not a clean relative path", p)
		}
		if _, dup := files[p]; dup {
			return fmt.Errorf("bundle path %q is produced twice", p)
		}
		files[p] = data
		return nil
	}
	addJSON := func(p string, v any) error {
		data, err := indentJSON(v)
		if err != nil {
			return err
		}
		return add(p, data)
	}
	if err := add(fileManifest, in.ManifestData); err != nil {
		return Bundle{}, err
	}
	for _, pm := range ev.Predecessors {
		if err := add(path.Join(dirArtefacts, DirManifests, "revision-"+strconv.Itoa(pm.Ref.Revision)+".json"), pm.Data); err != nil {
			return Bundle{}, err
		}
	}
	if err := addJSON(fileClosureJSON, ev.Report); err != nil {
		return Bundle{}, err
	}
	if err := addJSON(fileControls, ev.ControlReceipts); err != nil {
		return Bundle{}, err
	}

	layout := bundleLayout{report: map[string]string{}, receipt: map[string]string{}}
	publish := func(r PublishedReport, dir, name string) error {
		profile := pathComponent(r.ProfileID)
		artefact := path.Join(dirArtefacts, dir, profile, name+".json")
		receipt := path.Join(dirReceipts, dir, profile, name+".json")
		if err := addJSON(artefact, r.Report); err != nil {
			return err
		}
		if err := addJSON(receipt, r.Report.Receipt); err != nil {
			return err
		}
		var md strings.Builder
		if err := RenderReport(&md, r.Report, ev.Names); err != nil {
			return err
		}
		if err := add(path.Join(dirRendered, dir, profile, name+".md"), []byte(md.String())); err != nil {
			return err
		}
		layout.report[r.Report.ID], layout.receipt[r.Report.ID] = artefact, receipt
		return nil
	}
	for _, r := range ev.Reports {
		if err := publish(r, DirReports, r.Label); err != nil {
			return Bundle{}, err
		}
	}
	for _, r := range ev.Inputs {
		if err := publish(r, DirComparisonInputs, r.Label+"-"+shortDigest(r.Report.ID)); err != nil {
			return Bundle{}, err
		}
	}
	for _, c := range ev.Comparisons {
		name := c.Mode + "-" + shortDigest(c.ID)
		profile := pathComponent(c.ProfileID)
		if err := addJSON(path.Join(dirArtefacts, DirComparisons, profile, name+".json"), c); err != nil {
			return Bundle{}, err
		}
		var md strings.Builder
		if err := RenderComparison(&md, c, ev.Names); err != nil {
			return Bundle{}, err
		}
		if err := add(path.Join(dirRendered, DirComparisons, profile, name+".md"), []byte(md.String())); err != nil {
			return Bundle{}, err
		}
	}
	docs := []struct {
		path string
		text string
	}{
		{fileClosureMD, Summary(ev)},
		{fileMethodology, Methodology(ev)},
		{fileValidity, Validity(ev)},
		{fileResults, Results(ev)},
		{fileClaims, ClaimsDocument(ev)},
		{fileReproduction, reproduction(ev, layout, in.SourceDateEpoch)},
	}
	for _, d := range docs {
		if err := add(d.path, []byte(d.text)); err != nil {
			return Bundle{}, err
		}
	}
	if err := add(fileReadme, []byte(readme(ev, files, in.SourceDateEpoch))); err != nil {
		return Bundle{}, err
	}
	if err := checkNeutral(files, ev.Names); err != nil {
		return Bundle{}, err
	}
	var sums strings.Builder
	for _, p := range sortedFilePaths(files) {
		fmt.Fprintf(&sums, "%s  %s\n", strings.TrimPrefix(benchmark.SHA256Digest(files[p]), "sha256:"), p)
	}
	if err := add(fileSums, []byte(sums.String())); err != nil {
		return Bundle{}, err
	}
	var out Bundle
	for _, p := range sortedFilePaths(files) {
		out.Files = append(out.Files, File{Path: p, Data: files[p]})
	}
	return out, nil
}

// checkNeutral refuses a bundle whose Markdown still names an enrolled identity. Every generated document
// is neutralized when it is rendered; this is the last check before anything is published.
func checkNeutral(files map[string][]byte, names Names) error {
	for _, p := range sortedFilePaths(files) {
		if strings.HasSuffix(p, ".md") {
			if err := names.Check(string(files[p])); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
		}
	}
	return nil
}

func readme(ev Evaluation, files map[string][]byte, epoch *int64) string {
	rep := ev.Report
	var b strings.Builder
	fmt.Fprintf(&b, "# Benchmark publication: %s revision %d\n\n", rep.Manifest.ID, rep.Manifest.Revision)
	fmt.Fprintf(&b, "Closure: **%s**. Closure report `%s`, manifest digest `%s`.\n\n", rep.Closure, rep.ID, rep.Manifest.Digest)
	if epoch != nil {
		fmt.Fprintf(&b, "Archive member time: %d seconds since the epoch, from SOURCE_DATE_EPOCH. No document carries another timestamp.\n\n", *epoch)
	} else {
		b.WriteString("Archive member time: 0 (no SOURCE_DATE_EPOCH was recorded). No document carries a timestamp.\n\n")
	}
	b.WriteString("| File | Content |\n| --- | --- |\n")
	b.WriteString("| " + fileManifest + " | the frozen closure manifest, as published |\n")
	b.WriteString("| " + fileClosureJSON + ", " + fileClosureMD + " | the closure evaluation: every required profile, control suite and identity check |\n")
	b.WriteString("| " + fileMethodology + " | scope, profiles, corpus and truth identities, scoring, thresholds, uncertainty, revisions and the method's limitations |\n")
	b.WriteString("| " + fileValidity + " | the benchmark's own validity, apart from any engine grade |\n")
	b.WriteString("| " + fileResults + " | each engine's absolute result, its failures, and the gaps |\n")
	b.WriteString("| " + fileClaims + " | the comparative claims the guard allows, and why any is withheld |\n")
	b.WriteString("| " + fileReproduction + " | the commands and digests that rebuild every document |\n")
	b.WriteString("| " + fileControls + " | the control suite receipts the closure evaluation produced |\n")
	b.WriteString("| " + dirArtefacts + "/ | the validated reports, comparisons and predecessor manifests, laid out for the closure command |\n")
	b.WriteString("| " + dirReceipts + "/ | each report's run-start receipt |\n")
	b.WriteString("| " + dirRendered + "/ | each report and comparison rendered for a reader |\n")
	b.WriteString("| " + fileSums + " | the SHA-256 of every other file |\n")
	fmt.Fprintf(&b, "\nThe bundle has %d files beside this one and %s.\n", len(files), fileSums)
	return ev.Names.Neutralize(b.String())
}

// WriteTar writes the bundle as a POSIX ustar archive in path order. Every member has mode 0644, owner
// and group 0 with empty names, and the given modification time, so the archive bytes are deterministic.
func (b Bundle) WriteTar(w io.Writer, modTime time.Time) error {
	tw := tar.NewWriter(w)
	for _, f := range b.Files {
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: f.Path, Mode: 0o644, Size: int64(len(f.Data)), ModTime: modTime.UTC(), Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("tar header %s: %w", f.Path, err)
		}
		if _, err := tw.Write(f.Data); err != nil {
			return fmt.Errorf("tar member %s: %w", f.Path, err)
		}
	}
	return tw.Close()
}

// ModTime returns the member time a bundle input records.
func (in BundleInput) ModTime() time.Time {
	if in.SourceDateEpoch == nil {
		return time.Unix(0, 0).UTC()
	}
	return time.Unix(*in.SourceDateEpoch, 0).UTC()
}

func indentJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// pathComponent makes an id safe as one path component: lower-case letters, digits, dot, hyphen and
// underscore are kept, anything else becomes an underscore, and a component of only dots is prefixed.
func pathComponent(id string) string {
	var b strings.Builder
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
			b.WriteRune(c)
		case c >= 'A' && c <= 'Z':
			b.WriteRune(c + ('a' - 'A'))
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if strings.Trim(out, ".") == "" {
		out = "_" + out
	}
	return out
}

func safePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || path.Clean(p) != p || len(p) > 255 {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func shortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	if len(d) > shortDigestLength {
		d = d[:shortDigestLength]
	}
	return d
}

func sortedFilePaths(files map[string][]byte) []string {
	out := make([]string, 0, len(files))
	for p := range files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
