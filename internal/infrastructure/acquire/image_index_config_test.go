package acquire

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The index says which platform an entry is, and the image config says it again. Published images exist where
// they differ, so the entry is scanned and both platforms are recorded. A config that leaves out the variant or
// the whole platform does not disagree.
func TestAcquireImageIndexAndConfigPlatformDisagree(t *testing.T) {
	linux := func(arch, variant string) *v1.Platform {
		return &v1.Platform{OS: "linux", Architecture: arch, Variant: variant}
	}
	for name, tc := range map[string]struct {
		entry    *v1.Platform // what the index says
		config   v1.Platform  // what the image says
		platform string       // --platform
		pin      bool         // --platform all: the entry is selected by digest
		want     string       // the recorded index platform, "" when both agree
	}{
		"requested":                  {entry: linux("arm64", ""), config: *linux("amd64", ""), platform: "linux/arm64", want: "linux/arm64"},
		"all platforms":              {entry: linux("arm64", ""), config: *linux("amd64", ""), pin: true, want: "linux/arm64"},
		"pinned and requested":       {entry: linux("arm64", ""), config: *linux("amd64", ""), platform: "linux/arm64", pin: true, want: "linux/arm64"},
		"config without a variant":   {entry: linux("arm64", "v8"), config: *linux("arm64", ""), platform: "linux/arm64/v8"},
		"config without a platform":  {entry: linux("arm64", ""), platform: "linux/arm64"},
		"index without a platform":   {config: *linux("arm64", ""), pin: true, want: "linux/amd64"},
		"another variant":            {entry: linux("arm", "v7"), config: *linux("arm", "v6"), platform: "linux/arm/v7", want: "linux/arm/v7"},
		"variant not requested":      {entry: linux("arm", "v7"), config: *linux("arm", "v6"), platform: "linux/arm", want: "linux/arm/v7"},
		"another variant, all":       {entry: linux("arm", "v7"), config: *linux("arm", "v6"), pin: true, want: "linux/arm/v7"},
		"index without a variant":    {entry: linux("arm64", ""), config: *linux("arm64", "v8"), platform: "linux/arm64"},
		"arm64 alias":                {entry: linux("arm64", ""), config: *linux("aarch64", ""), platform: "linux/arm64"},
		"amd64 alias, all":           {entry: linux("amd64", ""), config: *linux("x86_64", ""), pin: true},
		"alias of another one":       {entry: linux("arm64", ""), config: *linux("x86_64", ""), platform: "linux/arm64", want: "linux/arm64"},
		"no platform in the index":   {config: *linux("arm64", ""), platform: "linux/amd64", want: "linux/amd64"},
		"no platform was requested":  {entry: linux("amd64", ""), config: *linux("arm64", ""), want: "linux/amd64"},
		"index and config are alike": {entry: linux("arm64", "v8"), config: *linux("arm64", "v8"), pin: true},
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
			acq.allowInternalHosts = true // the test registry binds loopback
			ws, err := acq.Acquire(context.Background(), req)
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer func() { _ = ws.Cleanup() }()
			if ws.Image.IndexPlatform != tc.want || ws.Image.OS != tc.config.OS || ws.Image.Architecture != tc.config.Architecture || ws.Image.Variant != tc.config.Variant {
				t.Fatalf("index platform %q, image platform %q, want %q and %+v", ws.Image.IndexPlatform, ws.Image.PlatformString(), tc.want, tc.config)
			}
		})
	}
}

func disagreeRef(registry string) (name.Reference, error) {
	return name.ParseReference(registry + "/synapse/disagree:1")
}
