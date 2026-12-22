package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// validatePlatformFlag checks --platform before anything is acquired. It applies only to an image
// target, and its value is os/arch[/variant] or "all". "all" runs one scan per platform, each with
// its own human report and gate, so it cannot share stdout with one --json, --sarif or --sbom
// document, and one --sarif-out file would be overwritten by every platform after the first.
// An engagement keeps one active imported SBOM, so --push-sbom would overwrite each platform's
// SBOM with the next. The caller branches on the exact flag value, so a padded value is rejected
// here instead of being trimmed: " all " must not pass validation and then miss the all-platform branch.
func validatePlatformFlag(platform string, image, jsonOut, sarifOut, sbomOut, pushSBOM bool) error {
	if platform != strings.TrimSpace(platform) {
		return errors.New("--platform must not have leading or trailing spaces")
	}
	if platform == "" {
		return nil
	}
	if !image {
		return errors.New("--platform selects a platform of a container image; it needs --image")
	}
	if platform == acquire.ImagePlatformAll {
		if jsonOut || sarifOut || sbomOut {
			return errors.New("--platform all writes one report per platform; --json, --sarif, --sarif-out and --sbom produce a single document, so scan one --platform at a time for them")
		}
		if pushSBOM {
			return errors.New("--platform all cannot be combined with --push-sbom: an engagement keeps one active imported SBOM, so scan one --platform at a time for --push-sbom")
		}
		return nil
	}
	if _, _, err := acquire.ParseImagePlatform(platform); err != nil {
		return errors.New("--platform must be os/arch, os/arch/variant (such as linux/arm64) or all")
	}
	return nil
}

// platformLister resolves an image reference once: the digest it names and, for an index, every
// runnable entry by manifest digest.
type platformLister func(ctx context.Context, ref string) (acquire.ImagePlatformSet, error)

// scanAllPlatforms resolves the reference once, then runs scan once for every runnable entry of the
// index, in index order, and folds the outcomes into one exit status. Every scan is pinned to the
// resolved index digest and selects its entry by manifest digest, so a tag pushed again mid-run cannot
// mix two pushes into one result, and two entries whose platforms render alike are both scanned. A
// platform that could not be scanned outranks a failed gate (exit 3 before exit 1): a pipeline must
// not read "the gate failed" when part of the image was never analyzed. A reference that names a
// single image is scanned once, pinned to that manifest.
func scanAllPlatforms(ctx context.Context, stdout, stderr io.Writer, ref string, list platformLister, scan func(pin ports.ImagePin) error) error {
	set, err := list(ctx, strings.TrimSpace(ref))
	if err != nil {
		return fmt.Errorf("list image platforms: %w", err)
	}
	if !set.IsIndex {
		_, _ = fmt.Fprintln(stderr, "synapse-cli: the image is not a multi-platform index; scanning its single image")
		return scan(ports.ImagePin{Digest: set.Digest})
	}
	names := make([]string, 0, len(set.Entries))
	for _, e := range set.Entries {
		names = append(names, e.Platform)
	}
	_, _ = fmt.Fprintf(stderr, "synapse-cli: scanning %d platform(s) of index %s: %s\n", len(set.Entries), set.Digest, strings.Join(names, ", "))
	if len(set.Nested) > 0 {
		_, _ = fmt.Fprintf(stderr, "synapse-cli: not scanning %d nested image index entr(ies): %s\n", len(set.Nested), strings.Join(set.Nested, ", "))
	}
	total := len(set.Entries) + len(set.Nested)
	var runtimeFailures, gateFailures []string
	var firstRuntime error
	for _, e := range set.Entries {
		_, _ = fmt.Fprintf(stdout, "\n== platform %s (%s) ==\n", e.Platform, e.Digest)
		err := scan(ports.ImagePin{Digest: set.Digest, Manifest: e.Digest})
		if err == nil {
			continue
		}
		label := e.Platform + " (" + e.Digest + ")"
		if exitCodeFor(err) == exitGate {
			gateFailures = append(gateFailures, label+": "+err.Error())
			continue
		}
		runtimeFailures = append(runtimeFailures, label+": "+err.Error())
		if firstRuntime == nil {
			firstRuntime = err
		}
	}
	// A nested index is not followed, so the images under it were never analyzed: a runtime failure.
	runtimeFailures = append(runtimeFailures, set.Nested...)
	switch {
	case len(runtimeFailures) > 0:
		msg := fmt.Sprintf("%d of %d platform(s) could not be scanned: %s", len(runtimeFailures), total, strings.Join(runtimeFailures, "; "))
		if len(gateFailures) > 0 {
			msg += fmt.Sprintf("; %d platform(s) failed the gate: %s", len(gateFailures), strings.Join(gateFailures, "; "))
		}
		// Keep a usage error a usage error; anything else is a runtime failure (exit 3). The gate
		// failures are named in the message only, so errors.As never finds them first.
		if exitCodeFor(firstRuntime) == exitUsage {
			return usageFailed("%s", msg)
		}
		return errors.New(msg)
	case len(gateFailures) > 0:
		return gateFailed("%d of %d platform(s) failed the gate: %s", len(gateFailures), total, strings.Join(gateFailures, "; "))
	}
	return nil
}
