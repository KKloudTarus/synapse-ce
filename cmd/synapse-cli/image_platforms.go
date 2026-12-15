package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
)

// validatePlatformFlag checks --platform before anything is acquired. It applies only to an image
// target, and its value is os/arch[/variant] or "all". "all" runs one scan per platform, each with
// its own human report and gate, so it cannot share stdout with one --json, --sarif or --sbom
// document, and one --sarif-out file would be overwritten by every platform after the first.
func validatePlatformFlag(platform string, image, jsonOut, sarifOut, sbomOut bool) error {
	platform = strings.TrimSpace(platform)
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
		return nil
	}
	if _, _, err := acquire.ParseImagePlatform(platform); err != nil {
		return errors.New("--platform must be os/arch, os/arch/variant (such as linux/arm64) or all")
	}
	return nil
}

// platformLister lists the runnable platforms of an image reference; isIndex is false when the
// reference names a single image.
type platformLister func(ctx context.Context, ref string) (platforms []string, isIndex bool, err error)

// scanAllPlatforms runs scan once for every runnable platform of an image index, in index order,
// and folds the outcomes into one exit status. A platform that could not be scanned outranks a
// failed gate (exit 3 before exit 1): a pipeline must not read "the gate failed" when part of the
// image was never analyzed. A reference that names a single image is scanned once.
func scanAllPlatforms(ctx context.Context, stdout, stderr io.Writer, ref string, list platformLister, scan func(platform string) error) error {
	platforms, isIndex, err := list(ctx, strings.TrimSpace(ref))
	if err != nil {
		return fmt.Errorf("list image platforms: %w", err)
	}
	if !isIndex {
		_, _ = fmt.Fprintln(stderr, "synapse-cli: the image is not a multi-platform index; scanning its single image")
		return scan("")
	}
	_, _ = fmt.Fprintf(stderr, "synapse-cli: scanning %d platform(s): %s\n", len(platforms), strings.Join(platforms, ", "))
	var runtimeFailures, gateFailures []string
	var firstRuntime error
	for _, p := range platforms {
		_, _ = fmt.Fprintf(stdout, "\n== platform %s ==\n", p)
		err := scan(p)
		if err == nil {
			continue
		}
		if exitCodeFor(err) == exitGate {
			gateFailures = append(gateFailures, p+": "+err.Error())
			continue
		}
		runtimeFailures = append(runtimeFailures, p+": "+err.Error())
		if firstRuntime == nil {
			firstRuntime = err
		}
	}
	switch {
	case len(runtimeFailures) > 0:
		msg := fmt.Sprintf("%d of %d platform(s) could not be scanned: %s", len(runtimeFailures), len(platforms), strings.Join(runtimeFailures, "; "))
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
		return gateFailed("%d of %d platform(s) failed the gate: %s", len(gateFailures), len(platforms), strings.Join(gateFailures, "; "))
	}
	return nil
}
