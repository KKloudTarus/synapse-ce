package acquire

import (
	"fmt"
	"regexp"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// ImagePlatformAll is the --platform value that asks for every runnable platform of an image index.
// The acquirer pulls exactly one platform per call; a caller that wants all of them lists them with
// ImagePlatforms and acquires each one.
const ImagePlatformAll = "all"

// defaultImagePlatform is the platform pulled when the caller names none. It keeps the behavior every
// scan had before platform selection existed.
var defaultImagePlatform = v1.Platform{OS: "linux", Architecture: "amd64"}

// platformRE bounds an explicit platform to os/arch[/variant] in the lowercase alphabet OCI uses
// ("linux/arm64", "linux/arm/v7", "windows/amd64"). Anything else is refused before it reaches a
// registry request or an error message.
var platformRE = regexp.MustCompile(`^[a-z0-9]{1,32}/[a-z0-9_]{1,32}(/[a-z0-9]{1,16})?$`)

// attestationReferenceType is the annotation BuildKit puts on the in-toto attestation manifests it
// stores next to the platform images. They carry no filesystem and describe another manifest.
const attestationReferenceType = "attestation-manifest"

// ParseImagePlatform validates an os/arch[/variant] platform. An empty value is the default
// (linux/amd64) and reports explicit=false, so a caller can tell a requested platform from the default.
func ParseImagePlatform(raw string) (platform v1.Platform, explicit bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultImagePlatform, false, nil
	}
	if !platformRE.MatchString(raw) {
		return v1.Platform{}, false, fmt.Errorf("%w: image platform must be os/arch or os/arch/variant, such as linux/arm64", shared.ErrValidation)
	}
	parts := strings.Split(raw, "/")
	platform = v1.Platform{OS: parts[0], Architecture: parts[1]}
	if len(parts) == 3 {
		platform.Variant = parts[2]
	}
	return platform, true, nil
}

// maxPlatformStringLen bounds one rendered platform. Index entries come from the registry, so a
// hostile index cannot push an unbounded or control-character string into a log line or report.
const maxPlatformStringLen = 64

// platformString renders a platform as os/arch[/variant]. A byte outside the OCI platform alphabet
// is rendered as '?' and the result is truncated, because the fields may come from a registry.
func platformString(p v1.Platform) string {
	s := p.OS + "/" + p.Architecture
	if p.Variant != "" {
		s += "/" + p.Variant
	}
	b := []byte(s)
	if len(b) > maxPlatformStringLen {
		b = b[:maxPlatformStringLen]
	}
	for i, c := range b {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '/' && c != '_' && c != '-' && c != '.' {
			b[i] = '?'
		}
	}
	return string(b)
}

// runnableManifests returns the index entries that hold a runnable image, in index order, without
// duplicates. Attestation manifests, unknown/unknown placeholders, nested indexes and entries without
// a platform are left out: none of them is an image a container could run.
func runnableManifests(manifests []v1.Descriptor) []v1.Descriptor {
	out := make([]v1.Descriptor, 0, len(manifests))
	seen := make(map[string]bool, len(manifests))
	for _, d := range manifests {
		if d.Platform == nil || !isImageManifest(d.MediaType) {
			continue
		}
		if d.Annotations["vnd.docker.reference.type"] == attestationReferenceType {
			continue
		}
		if d.Platform.OS == "" || d.Platform.Architecture == "" || d.Platform.OS == "unknown" || d.Platform.Architecture == "unknown" {
			continue
		}
		key := platformString(*d.Platform)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, d)
	}
	return out
}

// isImageManifest reports whether a media type is a single-platform image manifest. An empty media
// type is accepted because some registries omit it on index entries.
func isImageManifest(mt types.MediaType) bool {
	return mt == "" || mt == types.OCIManifestSchema1 || mt == types.DockerManifestSchema2
}

// selectPlatform picks the runnable entry for want. OS and architecture must match. A requested
// variant must match exactly; with no variant requested, an entry without one is preferred, then the
// first entry in index order (linux/arm64/v8 satisfies linux/arm64).
func selectPlatform(runnable []v1.Descriptor, want v1.Platform) (v1.Descriptor, bool) {
	var fallback *v1.Descriptor
	for i := range runnable {
		p := runnable[i].Platform
		if p.OS != want.OS || p.Architecture != want.Architecture {
			continue
		}
		if want.Variant != "" {
			if p.Variant == want.Variant {
				return runnable[i], true
			}
			continue
		}
		if p.Variant == "" {
			return runnable[i], true
		}
		if fallback == nil {
			fallback = &runnable[i]
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return v1.Descriptor{}, false
}

// maxListedPlatforms bounds how many platforms one list carries into an error, a warning or the
// stored image metadata. Real indexes list a handful; the rest are summarized as a count.
const maxListedPlatforms = 32

// platformStrings renders the platforms of the given entries, skipping the one with the given digest.
// Past maxListedPlatforms the remainder is summarized as one "+N more" item.
func platformStrings(entries []v1.Descriptor, skip v1.Hash) []string {
	out := make([]string, 0, min(len(entries), maxListedPlatforms+1))
	extra := 0
	for _, d := range entries {
		if d.Digest == skip {
			continue
		}
		if len(out) == maxListedPlatforms {
			extra++
			continue
		}
		out = append(out, platformString(*d.Platform))
	}
	if extra > 0 {
		out = append(out, fmt.Sprintf("+%d more", extra))
	}
	return out
}

// configMatchesPlatform reports whether an image config's platform satisfies want. A requested
// variant must match; without one any variant of the architecture does.
func configMatchesPlatform(cfg *v1.ConfigFile, want v1.Platform) bool {
	if cfg == nil || cfg.OS != want.OS || cfg.Architecture != want.Architecture {
		return false
	}
	return want.Variant == "" || cfg.Variant == want.Variant
}
