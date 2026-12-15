package acquire

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestParseImagePlatform(t *testing.T) {
	tests := []struct {
		raw          string
		want         v1.Platform
		wantExplicit bool
		wantErr      bool
	}{
		{raw: "", want: v1.Platform{OS: "linux", Architecture: "amd64"}},
		{raw: "  ", want: v1.Platform{OS: "linux", Architecture: "amd64"}},
		{raw: "linux/arm64", want: v1.Platform{OS: "linux", Architecture: "arm64"}, wantExplicit: true},
		{raw: "linux/arm/v7", want: v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}, wantExplicit: true},
		{raw: "windows/amd64", want: v1.Platform{OS: "windows", Architecture: "amd64"}, wantExplicit: true},
		{raw: "linux/x86_64", want: v1.Platform{OS: "linux", Architecture: "x86_64"}, wantExplicit: true},
		{raw: "linux", wantErr: true},
		{raw: "linux/", wantErr: true},
		{raw: "/arm64", wantErr: true},
		{raw: "Linux/ARM64", wantErr: true},
		{raw: "linux/arm/v7/extra", wantErr: true},
		{raw: "linux/arm64;rm", wantErr: true},
		{raw: "all", wantErr: true}, // the acquirer pulls one platform; "all" is the caller's loop
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, explicit, err := ParseImagePlatform(tt.raw)
			if tt.wantErr {
				if !errors.Is(err, shared.ErrValidation) {
					t.Fatalf("ParseImagePlatform(%q) err = %v, want a validation error", tt.raw, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) || explicit != tt.wantExplicit {
				t.Fatalf("ParseImagePlatform(%q) = %+v, %v, %v; want %+v, %v", tt.raw, got, explicit, err, tt.want, tt.wantExplicit)
			}
		})
	}
}

func desc(digest, os, arch, variant string, mt types.MediaType, annotations map[string]string) v1.Descriptor {
	d := v1.Descriptor{MediaType: mt, Digest: v1.Hash{Algorithm: "sha256", Hex: digest}, Annotations: annotations}
	if os != "" || arch != "" {
		d.Platform = &v1.Platform{OS: os, Architecture: arch, Variant: variant}
	}
	return d
}

func TestRunnableManifestsAndSelectPlatform(t *testing.T) {
	manifests := []v1.Descriptor{
		desc("a1", "linux", "amd64", "", types.OCIManifestSchema1, nil),
		desc("a2", "linux", "arm64", "v8", types.OCIManifestSchema1, nil),
		desc("a3", "linux", "arm", "v7", types.DockerManifestSchema2, nil),
		desc("a4", "linux", "arm", "v6", types.DockerManifestSchema2, nil),
		desc("att", "unknown", "unknown", "", types.OCIManifestSchema1, map[string]string{"vnd.docker.reference.type": "attestation-manifest"}),
		desc("att2", "linux", "ppc64le", "", types.OCIManifestSchema1, map[string]string{"vnd.docker.reference.type": "attestation-manifest"}),
		desc("unkos", "unknown", "riscv64", "", types.OCIManifestSchema1, nil),
		desc("unkarch", "linux", "unknown", "", types.OCIManifestSchema1, nil),
		desc("nested", "linux", "s390x", "", types.OCIImageIndex, nil),
		desc("noplat", "", "", "", types.OCIManifestSchema1, nil),
		desc("dup", "linux", "amd64", "", types.OCIManifestSchema1, nil),
	}
	runnable := runnableManifests(manifests)
	if got, want := platformStrings(runnable, v1.Hash{}), []string{"linux/amd64", "linux/arm64/v8", "linux/arm/v7", "linux/arm/v6"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("runnable platforms = %v, want %v", got, want)
	}
	tests := []struct {
		want   v1.Platform
		digest string // "" means no match
	}{
		{want: v1.Platform{OS: "linux", Architecture: "amd64"}, digest: "a1"},
		{want: v1.Platform{OS: "linux", Architecture: "arm64"}, digest: "a2"}, // a variant satisfies a bare arch
		{want: v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, digest: "a2"},
		{want: v1.Platform{OS: "linux", Architecture: "arm"}, digest: "a3"}, // first variant in index order
		{want: v1.Platform{OS: "linux", Architecture: "arm", Variant: "v6"}, digest: "a4"},
		{want: v1.Platform{OS: "linux", Architecture: "arm", Variant: "v5"}}, // a requested variant must match
		{want: v1.Platform{OS: "linux", Architecture: "s390x"}},              // nested index is not runnable
		{want: v1.Platform{OS: "windows", Architecture: "amd64"}},
	}
	for _, tt := range tests {
		t.Run(platformString(tt.want), func(t *testing.T) {
			got, ok := selectPlatform(runnable, tt.want)
			if tt.digest == "" {
				if ok {
					t.Fatalf("selectPlatform(%v) = %v, want no match", tt.want, got.Digest)
				}
				return
			}
			if !ok || got.Digest.Hex != tt.digest {
				t.Fatalf("selectPlatform(%v) = %v %v, want %s", tt.want, got.Digest, ok, tt.digest)
			}
		})
	}
	// A variant-less entry wins over an earlier variant entry for a bare-arch request.
	mixed := runnableManifests([]v1.Descriptor{
		desc("v8", "linux", "arm64", "v8", types.OCIManifestSchema1, nil),
		desc("bare", "linux", "arm64", "", types.OCIManifestSchema1, nil),
	})
	if got, ok := selectPlatform(mixed, v1.Platform{OS: "linux", Architecture: "arm64"}); !ok || got.Digest.Hex != "bare" {
		t.Fatalf("bare arm64 request picked %v, want the variant-less entry", got.Digest)
	}
}

func TestPlatformStringSanitizesRegistryInput(t *testing.T) {
	tests := []struct {
		in   v1.Platform
		want string
	}{
		{in: v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}, want: "linux/arm/v7"},
		{in: v1.Platform{OS: "linux", Architecture: "amd64\n\x1b[31m"}, want: "linux/amd64???31m"},
		{in: v1.Platform{OS: "linux", Architecture: strings.Repeat("a", 200)}, want: "linux/" + strings.Repeat("a", maxPlatformStringLen-len("linux/"))},
	}
	for _, tt := range tests {
		if got := platformString(tt.in); got != tt.want {
			t.Errorf("platformString(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestPlatformStringsCapsTheList(t *testing.T) {
	var entries []v1.Descriptor
	for i := 0; i < maxListedPlatforms+5; i++ {
		entries = append(entries, desc(fmt.Sprintf("%064x", i), "linux", fmt.Sprintf("arch%d", i), "", types.OCIManifestSchema1, nil))
	}
	got := platformStrings(entries, entries[0].Digest)
	if len(got) != maxListedPlatforms+1 || got[0] != "linux/arch1" || got[len(got)-1] != "+4 more" {
		t.Fatalf("platformStrings = %d items, first %q, last %q; want %d items ending in +4 more", len(got), got[0], got[len(got)-1], maxListedPlatforms+1)
	}
	if got := platformStrings(entries[:3], v1.Hash{}); len(got) != 3 {
		t.Fatalf("short list = %v, want 3 items and no summary", got)
	}
}

// platformImage builds a random image whose config declares the given platform.
func platformImage(t *testing.T, p v1.Platform, size int64) v1.Image {
	t.Helper()
	img, err := random.Image(size, 1)
	if err != nil {
		t.Fatalf("random image: %v", err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg = cfg.DeepCopy()
	cfg.OS, cfg.Architecture, cfg.Variant = p.OS, p.Architecture, p.Variant
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		t.Fatalf("set config: %v", err)
	}
	return img
}

type multiArchFixture struct {
	ref     string
	digests map[string]v1.Hash // os/arch[/variant] -> manifest digest
	index   v1.Hash
}

// pushMultiArchIndex pushes an index holding linux/amd64, linux/arm64 and linux/arm/v7 images plus a
// BuildKit-style attestation manifest to an in-process loopback registry. armSize sets the arm64
// image's layer size so a test can push one platform over the workspace cap.
func pushMultiArchIndex(t *testing.T, regHost string, arm64Size int64) multiArchFixture {
	t.Helper()
	ref, err := name.ParseReference(regHost + "/synapse/multi:1")
	if err != nil {
		t.Fatalf("parse ref: %v", err)
	}
	platforms := []v1.Platform{
		{OS: "linux", Architecture: "amd64"},
		{OS: "linux", Architecture: "arm64"},
		{OS: "linux", Architecture: "arm", Variant: "v7"},
	}
	fx := multiArchFixture{ref: ref.Name(), digests: map[string]v1.Hash{}}
	var adds []mutate.IndexAddendum
	for _, p := range platforms {
		size := int64(1024)
		if p.Architecture == "arm64" {
			size = arm64Size
		}
		img := platformImage(t, p, size)
		d, err := img.Digest()
		if err != nil {
			t.Fatalf("digest: %v", err)
		}
		fx.digests[platformString(p)] = d
		pp := p
		adds = append(adds, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &pp}})
	}
	att := platformImage(t, v1.Platform{OS: "unknown", Architecture: "unknown"}, 256)
	adds = append(adds, mutate.IndexAddendum{Add: att, Descriptor: v1.Descriptor{
		Platform:    &v1.Platform{OS: "unknown", Architecture: "unknown"},
		Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest"},
	}})
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), adds...)
	if err := remote.WriteIndex(ref, idx, remote.WithContext(context.Background()), remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push index: %v", err)
	}
	if fx.index, err = idx.Digest(); err != nil {
		t.Fatalf("index digest: %v", err)
	}
	return fx
}

// pulledDigest returns the single manifest digest the workspace layout holds.
func pulledDigest(t *testing.T, dir string) v1.Hash {
	t.Helper()
	idx, err := layout.ImageIndexFromPath(dir)
	if err != nil {
		t.Fatalf("read layout: %v", err)
	}
	m, err := idx.IndexManifest()
	if err != nil || len(m.Manifests) != 1 {
		t.Fatalf("layout manifests = %v, err %v; want exactly one", m, err)
	}
	return m.Manifests[0].Digest
}

func TestAcquireImagePlatformSelection(t *testing.T) {
	regHost := newTestRegistry(t)
	fx := pushMultiArchIndex(t, regHost, 1024)
	acq := New()
	acq.allowInternalHosts = true // test-only: the httptest registry binds loopback

	tests := []struct {
		platform      string
		wantPlatform  string // key into fx.digests
		wantUnscanned []string
		wantErr       string
	}{
		{platform: "", wantPlatform: "linux/amd64", wantUnscanned: []string{"linux/arm64", "linux/arm/v7"}},
		{platform: "linux/amd64", wantPlatform: "linux/amd64", wantUnscanned: []string{"linux/arm64", "linux/arm/v7"}},
		{platform: "linux/arm64", wantPlatform: "linux/arm64", wantUnscanned: []string{"linux/amd64", "linux/arm/v7"}},
		{platform: "linux/arm", wantPlatform: "linux/arm/v7", wantUnscanned: []string{"linux/amd64", "linux/arm64"}},
		{platform: "linux/arm/v7", wantPlatform: "linux/arm/v7", wantUnscanned: []string{"linux/amd64", "linux/arm64"}},
		{platform: "linux/arm/v6", wantErr: "it lists linux/amd64, linux/arm64, linux/arm/v7"},
		{platform: "linux/s390x", wantErr: "no linux/s390x image"},
		{platform: "unknown/unknown", wantErr: "no unknown/unknown image"}, // an attestation is never selectable
		{platform: "linux//", wantErr: "os/arch"},
	}
	for _, tt := range tests {
		t.Run("platform="+tt.platform, func(t *testing.T) {
			ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: fx.ref, Platform: tt.platform})
			if tt.wantErr != "" {
				if err == nil {
					_ = ws.Cleanup()
					t.Fatalf("acquire succeeded, want error containing %q", tt.wantErr)
				}
				if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want validation error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer func() { _ = ws.Cleanup() }()
			if got, want := pulledDigest(t, ws.Dir), fx.digests[tt.wantPlatform]; got != want {
				t.Fatalf("pulled %v, want the %s manifest %v", got, tt.wantPlatform, want)
			}
			if ws.Image == nil {
				t.Fatal("workspace has no image metadata")
			}
			gotPlatform := platformString(v1.Platform{OS: ws.Image.OS, Architecture: ws.Image.Architecture, Variant: ws.Image.Variant})
			if gotPlatform != tt.wantPlatform {
				t.Fatalf("image metadata platform = %s, want %s", gotPlatform, tt.wantPlatform)
			}
			if ws.Image.Digest != fx.digests[tt.wantPlatform].String() || ws.Image.IndexDigest != fx.index.String() {
				t.Fatalf("digest=%s index=%s, want %s and %s", ws.Image.Digest, ws.Image.IndexDigest, fx.digests[tt.wantPlatform], fx.index)
			}
			if !reflect.DeepEqual(ws.Image.UnscannedPlatforms, tt.wantUnscanned) {
				t.Fatalf("unscanned = %v, want %v", ws.Image.UnscannedPlatforms, tt.wantUnscanned)
			}
		})
	}
}

// The workspace cap applies to the platform actually pulled: a small amd64 image beside an
// oversized arm64 image pulls, and selecting the arm64 image is refused before any blob is written.
func TestAcquireImagePlatformManifestSizeCap(t *testing.T) {
	regHost := newTestRegistry(t)
	fx := pushMultiArchIndex(t, regHost, 64*1024)
	acq := New().WithMaxWorkspaceBytes(16 * 1024)
	acq.allowInternalHosts = true

	ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: fx.ref, Platform: "linux/amd64"})
	if err != nil {
		t.Fatalf("small amd64 image refused: %v", err)
	}
	_ = ws.Cleanup()
	ws, err = acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: fx.ref, Platform: "linux/arm64"})
	if err == nil {
		_ = ws.Cleanup()
		t.Fatal("oversized arm64 image pulled past the workspace cap")
	}
	if !strings.Contains(err.Error(), "image declares") || !strings.Contains(err.Error(), "workspace cap") {
		t.Fatalf("err = %v, want a size-cap refusal", err)
	}
}

func TestAcquireImageSingleManifestPlatformCheck(t *testing.T) {
	regHost := newTestRegistry(t)
	ref, err := name.ParseReference(regHost + "/synapse/single:1")
	if err != nil {
		t.Fatal(err)
	}
	img := platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, 1024)
	if err := remote.Write(ref, img, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push: %v", err)
	}
	acq := New()
	acq.allowInternalHosts = true
	tests := []struct {
		platform string
		wantErr  bool
	}{
		{platform: ""}, // no explicit request: the one image is scanned, whatever its platform
		{platform: "linux/arm64"},
		{platform: "linux/arm64/v8"},
		{platform: "linux/amd64", wantErr: true},
		{platform: "linux/arm64/v9", wantErr: true},
	}
	for _, tt := range tests {
		t.Run("platform="+tt.platform, func(t *testing.T) {
			ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name(), Platform: tt.platform})
			if tt.wantErr {
				if err == nil {
					_ = ws.Cleanup()
					t.Fatal("mismatched single-platform image was accepted")
				}
				if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "image is linux/arm64/v8") {
					t.Fatalf("err = %v, want a validation error naming the image platform", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer func() { _ = ws.Cleanup() }()
			if ws.Image == nil || ws.Image.IndexDigest != "" || len(ws.Image.UnscannedPlatforms) != 0 {
				t.Fatalf("single manifest recorded index data: %+v", ws.Image)
			}
		})
	}
}

// writeImageTar saves img as a docker-save tarball in a temp dir and returns its path.
func writeImageTar(t *testing.T, img v1.Image) string {
	t.Helper()
	tag, err := name.NewTag("synapse/archive:1")
	if err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(tarPath, tag, img); err != nil {
		t.Fatalf("write tarball: %v", err)
	}
	return tarPath
}

// An explicit platform is checked against a local archive too, so --platform never labels an
// archive's image as something it is not.
func TestAcquireImageArchivePlatformCheck(t *testing.T) {
	tarPath := writeImageTar(t, platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64"}, 512))
	tests := []struct {
		platform string
		wantErr  bool
	}{
		{platform: ""},
		{platform: "linux/arm64"},
		{platform: "linux/amd64", wantErr: true},
		{platform: "linux/arm64/v8", wantErr: true},
	}
	for _, tt := range tests {
		t.Run("platform="+tt.platform, func(t *testing.T) {
			ws, err := New().Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: tarPath, Platform: tt.platform})
			if tt.wantErr {
				if err == nil {
					_ = ws.Cleanup()
					t.Fatal("archive of another platform was accepted")
				}
				if !errors.Is(err, shared.ErrValidation) {
					t.Fatalf("err = %v, want a validation error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			_ = ws.Cleanup()
		})
	}
}

// With no platform requested, an index holding one runnable image is scanned whatever its platform;
// an index with several and no linux/amd64 entry is refused so the caller picks one.
func TestAcquireImageIndexWithoutDefaultPlatform(t *testing.T) {
	regHost := newTestRegistry(t)
	push := func(repo string, platforms ...v1.Platform) string {
		ref, err := name.ParseReference(regHost + "/synapse/" + repo + ":1")
		if err != nil {
			t.Fatal(err)
		}
		var adds []mutate.IndexAddendum
		for _, p := range platforms {
			pp := p
			adds = append(adds, mutate.IndexAddendum{Add: platformImage(t, p, 512), Descriptor: v1.Descriptor{Platform: &pp}})
		}
		idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), adds...)
		if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
			t.Fatalf("push index: %v", err)
		}
		return ref.Name()
	}
	armOnly := push("armonly", v1.Platform{OS: "linux", Architecture: "arm64"})
	armPair := push("armpair", v1.Platform{OS: "linux", Architecture: "arm64"}, v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"})
	acq := New()
	acq.allowInternalHosts = true
	tests := []struct {
		name, ref, platform, wantErr string
		wantArch                     string
	}{
		{name: "single runnable, default", ref: armOnly, wantArch: "arm64"},
		{name: "single runnable, explicit other", ref: armOnly, platform: "linux/amd64", wantErr: "it lists linux/arm64"},
		{name: "several runnable, default", ref: armPair, wantErr: "no linux/amd64 image; it lists linux/arm64, linux/arm/v7"},
		{name: "several runnable, explicit", ref: armPair, platform: "linux/arm", wantArch: "arm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: tt.ref, Platform: tt.platform})
			if tt.wantErr != "" {
				if err == nil {
					_ = ws.Cleanup()
					t.Fatalf("acquire succeeded, want %q", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer func() { _ = ws.Cleanup() }()
			if ws.Image == nil || ws.Image.Architecture != tt.wantArch {
				t.Fatalf("image = %+v, want architecture %s", ws.Image, tt.wantArch)
			}
		})
	}
}

func TestImagePlatforms(t *testing.T) {
	regHost := newTestRegistry(t)
	fx := pushMultiArchIndex(t, regHost, 1024)
	singleRef, err := name.ParseReference(regHost + "/synapse/single:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(singleRef, platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"}, 512), remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push: %v", err)
	}
	acq := New()
	acq.allowInternalHosts = true

	got, isIndex, err := acq.ImagePlatforms(context.Background(), fx.ref)
	if err != nil || !isIndex {
		t.Fatalf("ImagePlatforms(index) = %v, %v, %v", got, isIndex, err)
	}
	if want := []string{"linux/amd64", "linux/arm64", "linux/arm/v7"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("platforms = %v, want %v (attestation excluded)", got, want)
	}
	got, isIndex, err = acq.ImagePlatforms(context.Background(), singleRef.Name())
	if err != nil || isIndex || got != nil {
		t.Fatalf("ImagePlatforms(single) = %v, %v, %v; want nil, false, nil", got, isIndex, err)
	}
	tarPath := writeImageTar(t, platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64"}, 512))
	if got, isIndex, err := acq.ImagePlatforms(context.Background(), tarPath); err != nil || isIndex || got != nil {
		t.Fatalf("ImagePlatforms(archive) = %v, %v, %v; want nil, false, nil", got, isIndex, err)
	}
	// An index wider than one run scans is refused rather than truncated.
	wideRef, err := name.ParseReference(regHost + "/synapse/wide:1")
	if err != nil {
		t.Fatal(err)
	}
	var adds []mutate.IndexAddendum
	for i := 0; i <= maxListedPlatforms; i++ {
		p := v1.Platform{OS: "linux", Architecture: fmt.Sprintf("arch%d", i)}
		adds = append(adds, mutate.IndexAddendum{Add: platformImage(t, p, 64), Descriptor: v1.Descriptor{Platform: &p}})
	}
	wide := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), adds...)
	if err := remote.WriteIndex(wideRef, wide, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push wide index: %v", err)
	}
	if _, _, err := acq.ImagePlatforms(context.Background(), wideRef.Name()); !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "more than the 32") {
		t.Fatalf("wide index err = %v, want a refusal", err)
	}
	// The listing goes through the same SSRF guard as a pull.
	if _, _, err := New().ImagePlatforms(context.Background(), fx.ref); err == nil {
		t.Fatal("loopback registry listed without the internal-host escape")
	}
}
