package projectanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepolicy"
)

// ScanKind identifies the acquisition mode that produced an analysis snapshot.
type ScanKind string

const (
	ScanKindGit     ScanKind = "git"
	ScanKindArchive ScanKind = "archive"
	ScanKindLocal   ScanKind = "local"
)

func (k ScanKind) Valid() bool {
	switch k {
	case ScanKindGit, ScanKindArchive, ScanKindLocal:
		return true
	default:
		return false
	}
}

// UnavailableReason is a safe, stable explanation for an unavailable Code capability.
type UnavailableReason string

const (
	UnavailableNotRetained       UnavailableReason = "not_retained"
	UnavailableCaptureFailed     UnavailableReason = "capture_failed"
	UnavailableAlreadyRetained   UnavailableReason = "already_retained"
	UnavailableFirstAnalysis     UnavailableReason = "first_analysis"
	UnavailableNoComparableBase  UnavailableReason = "no_comparable_base"
	UnavailableUnsupportedTarget UnavailableReason = "unsupported_target"
	UnavailableLimitExceeded     UnavailableReason = "limit_exceeded"
	UnavailableBinary            UnavailableReason = "binary"
	UnavailableNonUTF8           UnavailableReason = "non_utf8"
	UnavailableWithheld          UnavailableReason = "withheld"
)

func (r UnavailableReason) Valid() bool {
	switch r {
	case UnavailableNotRetained, UnavailableCaptureFailed, UnavailableAlreadyRetained, UnavailableFirstAnalysis,
		UnavailableNoComparableBase, UnavailableUnsupportedTarget, UnavailableLimitExceeded,
		UnavailableBinary, UnavailableNonUTF8, UnavailableWithheld:
		return true
	default:
		return false
	}
}

var (
	ErrCapabilityReason  = errors.New("source capability reason is invalid")
	ErrFileChangeStatus  = errors.New("file change status is invalid")
	ErrFileChangePaths   = errors.New("file change paths are invalid")
	ErrSourceNotRetained = errors.New("source artifact not retained")
	// ErrSourceMissingFromStore separates a deployment problem from a retention decision. The analysis
	// recorded the file as captured, and the server answering this request has no bytes for it. That
	// happens when the artifact directory is pod-local storage and more than one API replica serves the
	// console, so only the replica that ran the analysis holds the capture, or when that storage did not
	// survive a restart. Reporting it as "not retained" sent operators looking for a retention setting.
	ErrSourceMissingFromStore = errors.New("source artifact is missing from this server's storage: the analysis captured it, so either another replica holds it or the artifact storage did not survive a restart")
	ErrSourceIntegrity        = errors.New("source artifact integrity mismatch")
	ErrSourceLimit            = errors.New("source artifact exceeds retained limit")
	ErrSourceUnsupported      = errors.New("source artifact content is unsupported")
	ErrSourceWithheld         = errors.New("content is not shown: the file or its old name is not source code that the project can show")
	ErrSourceTransient        = errors.New("source artifact temporarily unavailable")
)

// Capability says whether one analysis-time Code feature can be served. An unavailable
// capability always carries a safe reason; available capabilities never carry one.
type Capability struct {
	Available bool              `json:"available"`
	Reason    UnavailableReason `json:"reason,omitempty"`
}

func (c Capability) Validate() error {
	if c.Available {
		if c.Reason != "" {
			return ErrCapabilityReason
		}
		return nil
	}
	if !c.Reason.Valid() {
		return ErrCapabilityReason
	}
	return nil
}

// SourceCapabilities describes what a historical Code request may truthfully render.
type SourceCapabilities struct {
	Source       Capability `json:"source"`
	Comparison   Capability `json:"comparison"`
	UnifiedDiff  Capability `json:"unified_diff"`
	SplitDiff    Capability `json:"split_diff"`
	Highlighting Capability `json:"highlighting"`
}

func (c SourceCapabilities) Validate() error {
	for _, item := range []Capability{c.Source, c.Comparison, c.UnifiedDiff, c.SplitDiff, c.Highlighting} {
		if err := item.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// SourceRevision identifies the immutable head and, where available, comparison base.
type SourceRevision struct {
	Kind       ScanKind `json:"kind"`
	Head       string   `json:"head,omitempty"`
	Base       string   `json:"base,omitempty"`
	MergeBase  string   `json:"merge_base,omitempty"`
	AnalysisID string   `json:"analysis_id,omitempty"`
}

// DiffRowKind identifies one persisted unified-diff row. Rows retain both sides'
// line numbers so split rendering never needs to rerun Git.
type DiffRowKind string

const (
	DiffRowContext DiffRowKind = "context"
	DiffRowAdded   DiffRowKind = "added"
	DiffRowRemoved DiffRowKind = "removed"
)

func (k DiffRowKind) Valid() bool {
	switch k {
	case DiffRowContext, DiffRowAdded, DiffRowRemoved:
		return true
	default:
		return false
	}
}

// DiffRow is one normalized unified row. A missing side is represented by zero,
// never a magic line-number sentinel.
type DiffRow struct {
	Kind           DiffRowKind `json:"kind"`
	OldLine        int         `json:"old_line,omitempty"`
	NewLine        int         `json:"new_line,omitempty"`
	Text           string      `json:"text"`
	NoFinalNewline bool        `json:"no_final_newline,omitempty"`
}

func (r DiffRow) Validate() error {
	if !r.Kind.Valid() {
		return fmt.Errorf("diff row kind is invalid")
	}
	switch r.Kind {
	case DiffRowContext:
		if r.OldLine < 1 || r.NewLine < 1 {
			return fmt.Errorf("context diff row lines are invalid")
		}
	case DiffRowAdded:
		if r.OldLine != 0 || r.NewLine < 1 {
			return fmt.Errorf("added diff row lines are invalid")
		}
	case DiffRowRemoved:
		if r.OldLine < 1 || r.NewLine != 0 {
			return fmt.Errorf("removed diff row lines are invalid")
		}
	}
	return nil
}

// DiffHunk is an immutable, normalized section of one file change.
type DiffHunk struct {
	OldStart int       `json:"old_start"`
	OldLines int       `json:"old_lines"`
	NewStart int       `json:"new_start"`
	NewLines int       `json:"new_lines"`
	Rows     []DiffRow `json:"rows"`
}

func (h DiffHunk) Validate() error {
	if h.OldStart < 0 || h.OldLines < 0 || h.NewStart < 0 || h.NewLines < 0 ||
		(h.OldLines > 0 && h.OldStart < 1) || (h.NewLines > 0 && h.NewStart < 1) {
		return fmt.Errorf("diff hunk range is invalid")
	}
	oldLines, newLines := 0, 0
	for _, row := range h.Rows {
		if err := row.Validate(); err != nil {
			return err
		}
		if row.Kind != DiffRowAdded {
			oldLines++
		}
		if row.Kind != DiffRowRemoved {
			newLines++
		}
	}
	if oldLines != h.OldLines || newLines != h.NewLines {
		return fmt.Errorf("diff hunk rows do not match ranges")
	}
	return nil
}

// Comparison contains the immutable Git-derived facts needed for historical diff
// rendering. BaseManifest points to analysis-owned base-side artifacts.
type Comparison struct {
	Available          bool              `json:"available"`
	Reason             UnavailableReason `json:"reason,omitempty"`
	BaseRef            string            `json:"base_ref,omitempty"`
	BaseCommit         string            `json:"base_commit,omitempty"`
	MergeBase          string            `json:"merge_base,omitempty"`
	PreviousAnalysisID string            `json:"previous_analysis_id,omitempty"`
	BaseManifest       SourceManifest    `json:"base_manifest,omitempty"`
}

func (c Comparison) Validate() error {
	if c.Available {
		if c.Reason != "" || strings.TrimSpace(c.BaseCommit) == "" || strings.TrimSpace(c.MergeBase) == "" {
			return fmt.Errorf("available comparison is invalid")
		}
		return nil
	}
	if !c.Reason.Valid() {
		return ErrCapabilityReason
	}
	return nil
}

// SourceFile records one captured head or base artifact without storing source bytes in
// the analysis payload. Digest addresses content in the owned artifact store.
type SourceFile struct {
	Path      string            `json:"path"`
	Digest    string            `json:"digest,omitempty"`
	Bytes     int64             `json:"bytes"`
	Lines     int               `json:"lines"`
	Generated bool              `json:"generated"`
	Available bool              `json:"available"`
	Reason    UnavailableReason `json:"reason,omitempty"`
}

func (f SourceFile) Validate() error {
	canonical, err := measure.CanonicalPath(f.Path)
	if err != nil || canonical == "" || canonical != f.Path || f.Bytes < 0 || f.Lines < 0 {
		return fmt.Errorf("source file is invalid")
	}
	if f.Available {
		if strings.TrimSpace(f.Digest) == "" || f.Reason != "" {
			return fmt.Errorf("source file availability is invalid")
		}
		return nil
	}
	if !f.Reason.Valid() || f.Digest != "" {
		return fmt.Errorf("source file availability is invalid")
	}
	return nil
}

// SourceWriter is the authenticated provenance of a sanctioned source contribution.
// It lives inside manifest.json so the manifest digest seals who published it, with which
// client version, and when the server accepted the contribution.
type SourceWriter struct {
	Actor       string    `json:"actor"`
	ToolVersion string    `json:"tool_version"`
	PublishedAt time.Time `json:"published_at"`
}

func (w SourceWriter) Validate() error {
	if strings.TrimSpace(w.Actor) == "" || strings.TrimSpace(w.ToolVersion) == "" || w.PublishedAt.IsZero() {
		return fmt.Errorf("source writer provenance is invalid")
	}
	return nil
}

// SourceManifest is the analysis-owned source capture inventory. It is immutable after
// publication and reconciled against measure.Snapshot.Nodes before persistence.
type SourceManifest struct {
	Files     []SourceFile  `json:"files"`
	Truncated bool          `json:"truncated,omitempty"`
	Writer    *SourceWriter `json:"writer,omitempty"`
	Digest    string        `json:"digest,omitempty"`
}

// ArtifactDigest returns a stable identity for the manifest's immutable inventory.
// Legacy manifests derive it on read because their serialized payload predates Digest.
func (m SourceManifest) ArtifactDigest() string {
	m.Digest = ""
	data, _ := json.Marshal(m)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Stored reports whether a store holds a manifest for m: a head capture always writes one, and a base
// capture writes one once it lists a file or was truncated.
func (m SourceManifest) Stored() bool {
	return m.Digest != "" || len(m.Files) != 0 || m.Truncated
}

func (m *SourceManifest) SetArtifactDigest() {
	m.Digest = m.ArtifactDigest()
}

// SourceCapture is the pipeline result needed to publish an immutable source manifest.
// Capture errors are represented as unavailable capabilities rather than failing analysis.
type SourceCapture struct {
	Capabilities SourceCapabilities `json:"capabilities"`
	Manifest     SourceManifest     `json:"manifest"`
	// Backend names the storage that holds the captured bytes (SourceBackendLocal or
	// SourceBackendObject), set by the store that captured them.
	Backend string `json:"backend,omitempty"`
}

// Storage backends of captured source. A reader serves an analysis's source only from the backend its
// analysis records; an analysis that records none predates the field and is local.
const (
	SourceBackendLocal  = "local"
	SourceBackendObject = "object"
)

// FileStatus is the complete persisted Git-style status used by source and diff views.
type FileStatus string

const (
	FileStatusAdded    FileStatus = "added"
	FileStatusModified FileStatus = "modified"
	FileStatusDeleted  FileStatus = "deleted"
	FileStatusRenamed  FileStatus = "renamed"
	FileStatusCopied   FileStatus = "copied"
	FileStatusModeOnly FileStatus = "mode_only"
)

func (s FileStatus) Valid() bool {
	switch s {
	case FileStatusAdded, FileStatusModified, FileStatusDeleted, FileStatusRenamed, FileStatusCopied, FileStatusModeOnly:
		return true
	default:
		return false
	}
}

func (s FileStatus) String() string { return string(s) }

// LineRange is a one-based inclusive range in one diff side.
type LineRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

func (r LineRange) Valid() bool { return r.Start > 0 && r.End >= r.Start }

// FileChange contains persisted file-level comparison metadata. Hunk content and line
// mappings are added separately; the API never re-runs Git for historical analyses.
type FileChange struct {
	Status   FileStatus  `json:"status"`
	OldPath  string      `json:"old_path,omitempty"`
	NewPath  string      `json:"new_path,omitempty"`
	Binary   bool        `json:"binary"`
	ModeOld  string      `json:"mode_old,omitempty"`
	ModeNew  string      `json:"mode_new,omitempty"`
	Added    []LineRange `json:"added,omitempty"`
	Removed  []LineRange `json:"removed,omitempty"`
	Modified []LineRange `json:"modified,omitempty"`
	Hunks    []DiffHunk  `json:"hunks,omitempty"`
}

// ChangeShown reports whether the project may keep and show the text of a change. It follows the Code page, which
// holds source code only and never a file that the retention policy refuses. Both names of a renamed file count.
// measured says whether the inventory of the analysis has the path. It cannot have the old one of a rename, so a file that
// only moved to another folder counts as measured under both.
func ChangeShown(change FileChange, measured func(path string) bool) bool {
	moved := change.Status == FileStatusRenamed && path.Base(change.OldPath) == path.Base(change.NewPath) && measured(change.NewPath)
	for _, name := range []string{change.OldPath, change.NewPath} {
		if name != "" && (!sourcepolicy.RetainPath(name) || !moved && !measured(name) && !sourcepolicy.CodePath(name)) {
			return false
		}
	}
	return change.OldPath != "" || change.NewPath != ""
}

// WithoutText returns the change with empty rows. The line numbers stay, because pull request comments and the
// measures on new code need them.
func (c FileChange) WithoutText() FileChange {
	hunks := c.Hunks
	c.Hunks = nil
	for _, hunk := range hunks {
		hunk.Rows = append([]DiffRow(nil), hunk.Rows...)
		for i := range hunk.Rows {
			hunk.Rows[i].Text = ""
		}
		c.Hunks = append(c.Hunks, hunk)
	}
	return c
}

// Annotation is an immutable, detection-time source marker. Current issue and
// hotspot triage is intentionally not copied here, so later reviews cannot rewrite
// historical analysis state.
type Annotation struct {
	FindingKey string                 `json:"finding_key"`
	RuleKey    string                 `json:"rule_key,omitempty"`
	RuleName   string                 `json:"rule_name,omitempty"`
	RuleType   rule.Type              `json:"rule_type,omitempty"`
	Message    string                 `json:"message,omitempty"`
	Kind       finding.Kind           `json:"kind"`
	Severity   shared.Severity        `json:"severity"`
	Status     finding.Status         `json:"status"`
	Location   finding.SourceLocation `json:"location"`
	New        bool                   `json:"new"`
}

func (a Annotation) Validate() error {
	if strings.TrimSpace(a.FindingKey) == "" || !a.Kind.Valid() || !a.Severity.Valid() || !a.Status.Valid() {
		return fmt.Errorf("annotation is invalid")
	}
	return a.Location.Validate()
}

func (c FileChange) Validate() error {
	if !c.Status.Valid() {
		return ErrFileChangeStatus
	}
	validPath := func(p string) bool {
		canonical, err := measure.CanonicalPath(p)
		return err == nil && canonical != "" && canonical == p
	}
	switch c.Status {
	case FileStatusAdded:
		if c.OldPath != "" || !validPath(c.NewPath) {
			return ErrFileChangePaths
		}
	case FileStatusDeleted:
		if c.NewPath != "" || !validPath(c.OldPath) {
			return ErrFileChangePaths
		}
	default:
		if !validPath(c.OldPath) || !validPath(c.NewPath) {
			return ErrFileChangePaths
		}
	}
	for _, r := range append(append([]LineRange{}, c.Added...), append(c.Removed, c.Modified...)...) {
		if !r.Valid() {
			return ErrFileChangePaths
		}
	}
	for _, hunk := range c.Hunks {
		if err := hunk.Validate(); err != nil {
			return err
		}
	}
	return nil
}
