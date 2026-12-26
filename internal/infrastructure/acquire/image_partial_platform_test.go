package acquire

import (
	"context"
	"net/http"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// An image config that states only some platform fields (for example architecture without OS, OS without
// architecture, or variant alone) must still have each stated field compared against the index entry.
func TestAcquireImagePartialConfigPlatformMismatch(t *testing.T) {
	plat := func(osName, arch, variant string) *v1.Platform {
		return &v1.Platform{OS: osName, Architecture: arch, Variant: variant}
	}
	for name, tc := range map[string]struct {
		entry    *v1.Platform
		config   v1.Platform
		platform string
		pin      bool
		want     string
	}{
		"arch only disagrees with requested": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{Architecture: "amd64"},
			platform: "linux/arm64", want: "linux/arm64",
		},
		"arch alias disagrees with requested": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{Architecture: "x86_64"},
			platform: "linux/arm64", want: "linux/arm64",
		},
		"arch only agrees with requested": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{Architecture: "arm64"},
			platform: "linux/arm64", want: "",
		},
		"arch alias agrees with requested": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{Architecture: "aarch64"},
			platform: "linux/arm64", want: "",
		},
		"os only disagrees with requested": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{OS: "windows"},
			platform: "linux/arm64", want: "linux/arm64",
		},
		"os only agrees with requested": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{OS: "linux"},
			platform: "linux/arm64", want: "",
		},
		"variant only disagrees with requested": {
			entry: plat("linux", "arm", "v7"), config: v1.Platform{Variant: "v6"},
			platform: "linux/arm/v7", want: "linux/arm/v7",
		},
		"variant only agrees with requested": {
			entry: plat("linux", "arm", "v7"), config: v1.Platform{Variant: "v7"},
			platform: "linux/arm/v7", want: "",
		},
		"variant only agrees when index omits variant": {
			entry: plat("linux", "arm", ""), config: v1.Platform{Variant: "v7"},
			platform: "linux/arm", want: "",
		},
		"arch and variant without os disagrees on variant": {
			entry: plat("linux", "arm", "v7"), config: v1.Platform{Architecture: "arm", Variant: "v6"},
			platform: "linux/arm/v7", want: "linux/arm/v7",
		},
		"os and variant without arch disagrees on variant": {
			entry: plat("linux", "arm", "v7"), config: v1.Platform{OS: "linux", Variant: "v6"},
			platform: "linux/arm/v7", want: "linux/arm/v7",
		},
		"whitespace os with disagreeing arch": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{OS: "   ", Architecture: "amd64"},
			platform: "linux/arm64", want: "linux/arm64",
		},
		"whitespace only config agrees": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{OS: "   ", Architecture: "   ", Variant: "  "},
			platform: "linux/arm64", want: "",
		},
		"padded matching fields agree": {
			entry: plat("linux", "arm64", "v8"), config: v1.Platform{OS: " linux ", Architecture: " arm64 ", Variant: " v8 "},
			platform: "linux/arm64/v8", want: "",
		},
		"arch only disagrees under --platform all": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{Architecture: "amd64"},
			pin: true, want: "linux/arm64",
		},
		"os only disagrees with pinned request": {
			entry: plat("linux", "arm64", ""), config: v1.Platform{OS: "windows"},
			platform: "linux/arm64", pin: true, want: "linux/arm64",
		},
		"arch only disagrees on default pull": {
			entry: plat("linux", "amd64", ""), config: v1.Platform{Architecture: "arm64"},
			want: "linux/amd64",
		},
		"os only disagrees on default pull when index omits platform": {
			entry: nil, config: v1.Platform{OS: "windows"}, want: "linux/amd64",
		},
		"os only disagrees under platform all when index omits platform": {
			entry: nil, config: v1.Platform{OS: "windows"}, pin: true, want: "linux/amd64",
		},
		"os only agrees under platform all when index omits platform": {
			entry: nil, config: v1.Platform{OS: "linux"}, pin: true, want: "",
		},
		"os only disagrees when index omits platform and linux/amd64 requested": {
			entry: nil, config: v1.Platform{OS: "windows"},
			platform: "linux/amd64", want: "linux/amd64",
		},
	} {
		t.Run(name, func(t *testing.T) {
			ref, err := disagreeRef(newTestRegistry(t))
			if err != nil {
				t.Fatal(err)
			}
			img := platformImage(t, tc.config, 512)
			idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
				mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: tc.entry}})
			if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
				t.Fatalf("push index: %v", err)
			}
			req := ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name(), Platform: tc.platform}
			if tc.pin {
				index, err := idx.Digest()
				if err != nil {
					t.Fatal(err)
				}
				manifest, err := img.Digest()
				if err != nil {
					t.Fatal(err)
				}
				req.ImagePin = ports.ImagePin{Digest: index.String(), Manifest: manifest.String()}
			}
			acq := New()
			acq.allowInternalHosts = true
			ws, err := acq.Acquire(context.Background(), req)
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer func() { _ = ws.Cleanup() }()
			if ws.Image.IndexPlatform != tc.want || ws.Image.OS != tc.config.OS || ws.Image.Architecture != tc.config.Architecture || ws.Image.Variant != tc.config.Variant {
				t.Fatalf("image = %+v, want index platform %q and config %#v", ws.Image, tc.want, tc.config)
			}
		})
	}
}

// When one manifest digest is listed under two platforms in the index, an explicit request compares
// against the requested entry only, while an unrequested (--platform all) pull agrees if any listed
// entry matches the stated config fields.
func TestAcquireImagePartialConfigRepeatedDigest(t *testing.T) {
	ref, err := disagreeRef(newTestRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	img := platformImage(t, v1.Platform{Architecture: "amd64"}, 512)
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
		mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
	)
	if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push index: %v", err)
	}
	indexDigest, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}

	acq := New()
	acq.allowInternalHosts = true

	// Explicit --platform linux/arm64 disagrees with arch-only amd64 config.
	wsReq, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name(), Platform: "linux/arm64"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wsReq.Cleanup() }()
	if wsReq.Image.IndexPlatform != "linux/arm64" {
		t.Fatalf("explicit linux/arm64: index platform = %q, want linux/arm64", wsReq.Image.IndexPlatform)
	}

	// Pinned --platform all without explicit platform matches the linux/amd64 listing.
	wsPin, err := acq.Acquire(context.Background(), ports.AcquireRequest{
		Kind:     ports.TargetImage,
		Value:    ref.Name(),
		ImagePin: ports.ImagePin{Digest: indexDigest.String(), Manifest: manifestDigest.String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wsPin.Cleanup() }()
	if wsPin.Image.IndexPlatform != "" {
		t.Fatalf("pinned multi-listing: index platform = %q, want empty", wsPin.Image.IndexPlatform)
	}

	// When neither listing matches a partial OS-only config, the first listed entry is reported.
	refOS, err := disagreeRef(newTestRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	imgOS := platformImage(t, v1.Platform{OS: "windows"}, 512)
	idxOS := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
		mutate.IndexAddendum{Add: imgOS, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		mutate.IndexAddendum{Add: imgOS, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
	)
	if err := remote.WriteIndex(refOS, idxOS, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push os index: %v", err)
	}
	idxOSDigest, err := idxOS.Digest()
	if err != nil {
		t.Fatal(err)
	}
	imgOSDigest, err := imgOS.Digest()
	if err != nil {
		t.Fatal(err)
	}
	wsOS, err := acq.Acquire(context.Background(), ports.AcquireRequest{
		Kind:     ports.TargetImage,
		Value:    refOS.Name(),
		ImagePin: ports.ImagePin{Digest: idxOSDigest.String(), Manifest: imgOSDigest.String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = wsOS.Cleanup() }()
	if wsOS.Image.IndexPlatform != "linux/arm64" {
		t.Fatalf("pinned windows config vs linux listings: index platform = %q, want linux/arm64", wsOS.Image.IndexPlatform)
	}
}

type nilConfigImage struct{ v1.Image }

func (nilConfigImage) ConfigFile() (*v1.ConfigFile, error) { return nil, nil }

func TestMislabeledPlatformDefensiveGuards(t *testing.T) {
	listed := []v1.Platform{{OS: "linux", Architecture: "arm64"}}
	if got := mislabeledPlatform(nilConfigImage{}, listed); got != "" {
		t.Fatalf("nil config = %q, want empty", got)
	}
	if got := mislabeledPlatform(platformImage(t, v1.Platform{Architecture: "amd64"}, 64), nil); got != "" {
		t.Fatalf("empty listed = %q, want empty", got)
	}
}
