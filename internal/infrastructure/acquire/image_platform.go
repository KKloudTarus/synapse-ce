package acquire

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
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

// platformString renders a platform as os/arch[/variant] for display. A byte outside the OCI
// platform alphabet is rendered as '?' and the result is truncated, because the fields may come from
// a registry. Two different platforms can render alike, so the result never identifies, selects or
// deduplicates an index entry; the manifest digest does that.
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
// duplicates. Attestation manifests, unknown/unknown placeholders and nested indexes are left out:
// none of them is an image a container could run. An image entry without a platform is read as
// linux/amd64, as the pull did before platform selection, so such an index still scans. A duplicate is an entry
// whose manifest digest an earlier entry already carries, so a repeated descriptor is listed once and
// the first one in index order is kept. Two entries with different digests are two images even when
// every platform field is equal, and both are kept: dropping one would leave an image unscanned while
// --platform all reported every listed platform as covered.
func runnableManifests(manifests []v1.Descriptor) []v1.Descriptor {
	entries := runnableEntries(manifests)
	out := make([]v1.Descriptor, 0, len(entries))
	seen := make(map[v1.Hash]bool, len(entries))
	for _, d := range entries {
		if seen[d.Digest] {
			continue
		}
		seen[d.Digest] = true
		out = append(out, d)
	}
	return out
}

// runnableEntries is runnableManifests before the repeated digests are dropped. An explicit platform
// is matched against it, so a digest the index lists under two platforms is found under either one.
func runnableEntries(manifests []v1.Descriptor) []v1.Descriptor {
	out := make([]v1.Descriptor, 0, len(manifests))
	for _, d := range manifests {
		if !isImageManifest(d.MediaType) {
			continue
		}
		if d.Platform == nil {
			p := defaultImagePlatform
			d.Platform = &p
		}
		if d.Annotations["vnd.docker.reference.type"] == attestationReferenceType {
			continue
		}
		if d.Platform.OS == "" || d.Platform.Architecture == "" || d.Platform.OS == "unknown" || d.Platform.Architecture == "unknown" {
			continue
		}
		out = append(out, d)
	}
	return out
}

// defaultIndexEntry returns the entry go-containerregistry resolves an index to when no platform is
// requested, which is how every pull resolved before platform selection: the first entry in index
// order whose platform satisfies linux/amd64, reading a missing platform as linux/amd64. Any entry
// qualifies, including a nested index, which the pull then follows.
func defaultIndexEntry(manifests []v1.Descriptor) (v1.Descriptor, bool) {
	for _, d := range manifests {
		p := defaultImagePlatform
		if d.Platform != nil {
			p = *d.Platform
		}
		if p.Satisfies(defaultImagePlatform) {
			return d, true
		}
	}
	return v1.Descriptor{}, false
}

// digestSatisfies reports whether any entry with the given digest has a platform that satisfies want.
func digestSatisfies(entries []v1.Descriptor, digest v1.Hash, want v1.Platform) bool {
	for _, d := range entries {
		if d.Digest == digest && platformSatisfies(*d.Platform, want) {
			return true
		}
	}
	return false
}

// nestedIndexLabels names the index entries that are themselves image indexes, in index order, once
// per digest. The pull does not follow them, so they are reported as not scanned instead of being
// dropped: a run must not read as full coverage while the images under a nested index were never
// pulled. The entry with the skip digest is left out: it is the one a default pull followed. Past
// maxListedPlatforms the remainder is summarized as one "+N more" item.
func nestedIndexLabels(manifests []v1.Descriptor, skip v1.Hash) []string {
	var out []string
	seen := make(map[v1.Hash]bool)
	extra := 0
	for _, d := range manifests {
		if !d.MediaType.IsIndex() || d.Annotations["vnd.docker.reference.type"] == attestationReferenceType || seen[d.Digest] || d.Digest == skip {
			continue
		}
		seen[d.Digest] = true
		if len(out) == maxListedPlatforms {
			extra++
			continue
		}
		label := "nested image index " + d.Digest.String() + " not followed"
		if d.Platform != nil {
			label = platformString(*d.Platform) + " (" + label + ")"
		}
		out = append(out, label)
	}
	if extra > 0 {
		out = append(out, fmt.Sprintf("+%d more", extra))
	}
	return out
}

// noRunnablePlatformError refuses an index without a runnable image entry, naming any nested index
// it holds so the refusal says why.
func noRunnablePlatformError(manifests []v1.Descriptor) error {
	if nested := nestedIndexLabels(manifests, v1.Hash{}); len(nested) > 0 {
		return fmt.Errorf("%w: image index lists no runnable platform; %s", shared.ErrValidation, strings.Join(nested, ", "))
	}
	return fmt.Errorf("%w: image index lists no runnable platform", shared.ErrValidation)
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

// ImagePlatformEntry is one runnable entry of an image index. Digest is its identity and is what a
// pull selects it by; Platform is the display form and may collide with another entry's.
type ImagePlatformEntry struct {
	Platform string
	Digest   string
}

// ImagePlatformSet is one resolution of an image reference. Digest is what the reference named at
// that moment: an image index when IsIndex, otherwise a single-platform manifest. Entries lists the
// index's runnable entries in index order. Nested names the entries that are themselves indexes; they
// are not followed, so a run that lists any did not cover the whole image. The zero set means a local
// archive.
type ImagePlatformSet struct {
	Digest  string
	IsIndex bool
	Entries []ImagePlatformEntry
	Nested  []string
}

// platformEntries maps runnable index entries to their digest identity and display form.
func platformEntries(runnable []v1.Descriptor) []ImagePlatformEntry {
	out := make([]ImagePlatformEntry, 0, len(runnable))
	for _, d := range runnable {
		out = append(out, ImagePlatformEntry{Platform: platformString(*d.Platform), Digest: d.Digest.String()})
	}
	return out
}

// entryByDigest returns the runnable entry whose manifest digest is digest.
func entryByDigest(runnable []v1.Descriptor, digest string) (v1.Descriptor, bool) {
	for _, d := range runnable {
		if d.Digest.String() == digest {
			return d, true
		}
	}
	return v1.Descriptor{}, false
}

// validateImagePin requires each set pin field to be a well-formed digest, and a pinned manifest to
// come with the index it belongs to.
func validateImagePin(pin ports.ImagePin) error {
	if pin.Manifest != "" && pin.Digest == "" {
		return fmt.Errorf("%w: a pinned index entry needs the pinned index digest", shared.ErrValidation)
	}
	for _, d := range []string{pin.Digest, pin.Manifest} {
		if d == "" {
			continue
		}
		if _, err := v1.NewHash(d); err != nil {
			return fmt.Errorf("%w: image pin must be a sha256:<hex> digest", shared.ErrValidation)
		}
	}
	return nil
}

// platformSatisfies reports whether an index entry's platform satisfies want. A requested variant
// must match; without one any variant of the architecture does.
func platformSatisfies(p, want v1.Platform) bool {
	return p.OS == want.OS && p.Architecture == want.Architecture && (want.Variant == "" || p.Variant == want.Variant)
}

// normalArchitecture maps the kernel's name of an architecture to the OCI name. Some build tools write the
// kernel's name into the image config.
func normalArchitecture(arch string) string {
	switch arch {
	case "aarch64":
		return "arm64"
	case "x86_64":
		return "amd64"
	}
	return arch
}

// mislabeledPlatform returns the platform the index gives an entry when the image config names another one, and
// "" when they agree. Publishers do ship such images, so the entry is scanned and the difference is reported.
// listed holds the platforms the index lists for the digest. Each field the config states (OS, architecture,
// variant) is compared; a field it leaves out does not disagree, and neither does a variant that only one side
// names, because many configs leave it out.
func mislabeledPlatform(img v1.Image, listed []v1.Platform) string {
	cfg, err := img.ConfigFile()
	if err != nil || cfg == nil || len(listed) == 0 {
		return ""
	}
	osName := strings.TrimSpace(cfg.OS)
	arch := strings.TrimSpace(cfg.Architecture)
	variant := strings.TrimSpace(cfg.Variant)
	for _, p := range listed {
		if (osName == "" || osName == p.OS) &&
			(arch == "" || normalArchitecture(arch) == normalArchitecture(p.Architecture)) &&
			(variant == "" || p.Variant == "" || variant == p.Variant) {
			return ""
		}
	}
	return platformString(listed[0])
}

// declaredPlatforms returns each platform for digest, using the index default when it is omitted.
func declaredPlatforms(manifests []v1.Descriptor, digest v1.Hash) []v1.Platform {
	var out []v1.Platform
	for _, d := range manifests {
		if d.Digest != digest {
			continue
		}
		if d.Platform == nil {
			out = append(out, defaultImagePlatform)
		} else {
			out = append(out, *d.Platform)
		}
	}
	return out
}

// requestedPlatforms returns the platforms under which the runnable entries list digest and that satisfy want.
func requestedPlatforms(entries []v1.Descriptor, digest v1.Hash, want v1.Platform) []v1.Platform {
	return slices.DeleteFunc(declaredPlatforms(entries, digest), func(p v1.Platform) bool { return !platformSatisfies(p, want) })
}

// configMatchesPlatform reports whether an image config's platform satisfies want. A requested
// variant must match; without one any variant of the architecture does.
func configMatchesPlatform(cfg *v1.ConfigFile, want v1.Platform) bool {
	if cfg == nil || cfg.OS != want.OS || cfg.Architecture != want.Architecture {
		return false
	}
	return want.Variant == "" || cfg.Variant == want.Variant
}
