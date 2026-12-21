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
		desc("a1", "linux", "amd64", "", types.OCIManifestSchema1, nil), // a repeated descriptor
	}
	runnable := runnableManifests(manifests)
	// An image entry without a platform is read as linux/amd64, as the pull before platform selection did.
	if got, want := platformStrings(runnable, v1.Hash{}), []string{"linux/amd64", "linux/arm64/v8", "linux/arm/v7", "linux/arm/v6", "linux/amd64"}; !reflect.DeepEqual(got, want) {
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

// An index entry may omit its platform. The pull before platform selection read such an entry as
// linux/amd64 and scanned it; it must still scan by default and be listed for --platform all.
func TestAcquireImageIndexEntryWithoutPlatform(t *testing.T) {
	regHost := newTestRegistry(t)
	ref, err := name.ParseReference(regHost + "/synapse/noplatform:1")
	if err != nil {
		t.Fatal(err)
	}
	img := platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"}, 512)
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), mutate.IndexAddendum{Add: img})
	if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push index: %v", err)
	}
	imgDigest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	acq := New()
	acq.allowInternalHosts = true
	ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name()})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer func() { _ = ws.Cleanup() }()
	if got := pulledDigest(t, ws.Dir); got != imgDigest {
		t.Fatalf("pulled %v, want %v", got, imgDigest)
	}
	set, err := acq.ImagePlatforms(context.Background(), ref.Name())
	if err != nil {
		t.Fatalf("image platforms: %v", err)
	}
	if want := []ImagePlatformEntry{{Platform: "linux/amd64", Digest: imgDigest.String()}}; !set.IsIndex || !reflect.DeepEqual(set.Entries, want) {
		t.Fatalf("platform set = %+v, want index with %v", set, want)
	}
}

// An index entry that is itself an index is not followed. A default pull scans the runnable entry and
// names the nested index as not scanned; the platform listing behind --platform all reports it so the
// run cannot pass; an index holding only a nested index is refused with the reason.
func TestImageIndexWithNestedIndex(t *testing.T) {
	regHost := newTestRegistry(t)
	amd64 := platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"}, 512)
	arm64 := platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64"}, 512)
	nested := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), mutate.IndexAddendum{
		Add: arm64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}},
	})
	nestedDigest, err := nested.Digest()
	if err != nil {
		t.Fatal(err)
	}
	amd64Digest, err := amd64.Digest()
	if err != nil {
		t.Fatal(err)
	}
	push := func(repo string, adds ...mutate.IndexAddendum) string {
		ref, err := name.ParseReference(regHost + "/synapse/" + repo + ":1")
		if err != nil {
			t.Fatal(err)
		}
		idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), adds...)
		if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
			t.Fatalf("push index: %v", err)
		}
		return ref.Name()
	}
	nestedAdd := mutate.IndexAddendum{Add: nested, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}}
	mixed := push("nested", mutate.IndexAddendum{Add: amd64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}}, nestedAdd)
	onlyNested := push("onlynested", nestedAdd)
	label := "linux/arm64 (nested image index " + nestedDigest.String() + " not followed)"
	acq := New()
	acq.allowInternalHosts = true

	ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: mixed})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer func() { _ = ws.Cleanup() }()
	if got := pulledDigest(t, ws.Dir); got != amd64Digest {
		t.Fatalf("pulled %v, want the amd64 image %v", got, amd64Digest)
	}
	if ws.Image == nil || !reflect.DeepEqual(ws.Image.UnscannedPlatforms, []string{label}) {
		t.Fatalf("unscanned platforms = %+v, want [%s]", ws.Image, label)
	}

	set, err := acq.ImagePlatforms(context.Background(), mixed)
	if err != nil {
		t.Fatalf("image platforms: %v", err)
	}
	if want := []ImagePlatformEntry{{Platform: "linux/amd64", Digest: amd64Digest.String()}}; !reflect.DeepEqual(set.Entries, want) || !reflect.DeepEqual(set.Nested, []string{label}) {
		t.Fatalf("platform set = %+v, want entries %v and nested [%s]", set, want, label)
	}
	// The pinned pull --platform all makes for the runnable entry names the nested index too.
	pinned, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: mixed, ImagePin: ports.ImagePin{Digest: set.Digest, Manifest: amd64Digest.String()}})
	if err != nil {
		t.Fatalf("pinned acquire: %v", err)
	}
	defer func() { _ = pinned.Cleanup() }()
	if pinned.Image == nil || !reflect.DeepEqual(pinned.Image.UnscannedPlatforms, []string{label}) {
		t.Fatalf("pinned unscanned platforms = %+v, want [%s]", pinned.Image, label)
	}

	if _, err := acq.ImagePlatforms(context.Background(), onlyNested); err == nil || !strings.Contains(err.Error(), "no runnable platform; "+label) {
		t.Fatalf("image platforms of an index holding only a nested index: err = %v", err)
	}
	if ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: onlyNested}); err == nil {
		_ = ws.Cleanup()
		t.Fatal("acquire of an index holding only a nested index succeeded")
	} else if !strings.Contains(err.Error(), label) {
		t.Fatalf("acquire err = %v, want it to name %s", err, label)
	}
}

// Without --platform an index resolves exactly as the pull before platform selection did: through
// go-containerregistry's linux/amd64 default. Each case asserts the digest that pull takes, and that
// the not-scanned list never names the entry the pull followed.
func TestAcquireImageDefaultMatchesPreviousPull(t *testing.T) {
	regHost := newTestRegistry(t)
	transport := remote.WithTransport(&http.Transport{Proxy: nil})
	plat := func(os, arch, variant string) *v1.Platform {
		return &v1.Platform{OS: os, Architecture: arch, Variant: variant}
	}
	amd64 := platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"}, 512)
	amd64v3 := platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64", Variant: "v3"}, 512)
	arm64 := platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64"}, 512)
	nested := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), mutate.IndexAddendum{Add: amd64, Descriptor: v1.Descriptor{Platform: plat("linux", "amd64", "")}})
	tests := []struct {
		name          string
		adds          []mutate.IndexAddendum
		wantUnscanned []string
	}{
		{
			name: "amd64 entry is a nested index beside an arm64 image",
			adds: []mutate.IndexAddendum{
				{Add: nested, Descriptor: v1.Descriptor{Platform: plat("linux", "amd64", "")}},
				{Add: arm64, Descriptor: v1.Descriptor{Platform: plat("linux", "arm64", "")}},
			},
			wantUnscanned: []string{"linux/arm64"},
		},
		{
			name: "the only entry is a nested amd64 index",
			adds: []mutate.IndexAddendum{{Add: nested, Descriptor: v1.Descriptor{Platform: plat("linux", "amd64", "")}}},
		},
		{
			name: "an amd64 variant listed before plain amd64",
			adds: []mutate.IndexAddendum{
				{Add: amd64v3, Descriptor: v1.Descriptor{Platform: plat("linux", "amd64", "v3")}},
				{Add: amd64, Descriptor: v1.Descriptor{Platform: plat("linux", "amd64", "")}},
			},
			wantUnscanned: []string{"linux/amd64"},
		},
	}
	acq := New()
	acq.allowInternalHosts = true
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ref, err := name.ParseReference(fmt.Sprintf("%s/synapse/default%d:1", regHost, i))
			if err != nil {
				t.Fatal(err)
			}
			idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), tt.adds...)
			if err := remote.WriteIndex(ref, idx, transport); err != nil {
				t.Fatalf("push index: %v", err)
			}
			// The pull before platform selection.
			previous, err := remote.Image(ref, remote.WithPlatform(v1.Platform{OS: "linux", Architecture: "amd64"}), transport)
			if err != nil {
				t.Fatalf("previous pull: %v", err)
			}
			want, err := previous.Digest()
			if err != nil {
				t.Fatal(err)
			}
			ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name()})
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer func() { _ = ws.Cleanup() }()
			if got := pulledDigest(t, ws.Dir); got != want {
				t.Fatalf("pulled %v, want %v as the previous pull took", got, want)
			}
			if ws.Image == nil || ws.Image.IndexDigest == "" || strings.Join(ws.Image.UnscannedPlatforms, ",") != strings.Join(tt.wantUnscanned, ",") {
				t.Fatalf("image = %+v, want an index digest and unscanned %v", ws.Image, tt.wantUnscanned)
			}
		})
	}
}

// A digest the index lists under two platforms is selectable under either: the repeated descriptor
// is dropped for listing, not for matching an explicit platform.
func TestAcquireImageExplicitPlatformMatchesEveryLabelOfADigest(t *testing.T) {
	regHost := newTestRegistry(t)
	ref, err := name.ParseReference(regHost + "/synapse/twolabels:1")
	if err != nil {
		t.Fatal(err)
	}
	amd64 := platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"}, 512)
	arm64 := platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, 512)
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
		mutate.IndexAddendum{Add: amd64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		mutate.IndexAddendum{Add: arm64, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
	)
	if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push index: %v", err)
	}
	m, err := idx.IndexManifest()
	if err != nil || len(m.Manifests) != 3 || m.Manifests[1].Digest != m.Manifests[2].Digest {
		t.Fatalf("fixture index = %+v, err %v; want one digest listed twice", m, err)
	}
	want, err := arm64.Digest()
	if err != nil {
		t.Fatal(err)
	}
	acq := New()
	acq.allowInternalHosts = true
	for _, platform := range []string{"linux/arm64", "linux/arm64/v8"} {
		t.Run(platform, func(t *testing.T) {
			ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name(), Platform: platform})
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer func() { _ = ws.Cleanup() }()
			if got := pulledDigest(t, ws.Dir); got != want {
				t.Fatalf("pulled %v, want %v", got, want)
			}
			if ws.Image == nil || !reflect.DeepEqual(ws.Image.UnscannedPlatforms, []string{"linux/amd64"}) {
				t.Fatalf("unscanned platforms = %+v, want [linux/amd64]", ws.Image)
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
	single := platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"}, 512)
	singleDigest, err := single.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(singleRef, single, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push: %v", err)
	}
	acq := New()
	acq.allowInternalHosts = true

	set, err := acq.ImagePlatforms(context.Background(), fx.ref)
	if err != nil || !set.IsIndex || set.Digest != fx.index.String() {
		t.Fatalf("ImagePlatforms(index) = %+v, %v; want index %s", set, err, fx.index)
	}
	var got []string
	for _, e := range set.Entries {
		got = append(got, e.Platform)
		if want := fx.digests[e.Platform].String(); e.Digest != want {
			t.Errorf("entry %s digest = %s, want %s", e.Platform, e.Digest, want)
		}
	}
	if want := []string{"linux/amd64", "linux/arm64", "linux/arm/v7"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("platforms = %v, want %v (attestation excluded)", got, want)
	}
	set, err = acq.ImagePlatforms(context.Background(), singleRef.Name())
	if err != nil || set.IsIndex || set.Entries != nil || set.Digest != singleDigest.String() {
		t.Fatalf("ImagePlatforms(single) = %+v, %v; want the manifest digest and no entries", set, err)
	}
	tarPath := writeImageTar(t, platformImage(t, v1.Platform{OS: "linux", Architecture: "arm64"}, 512))
	if set, err := acq.ImagePlatforms(context.Background(), tarPath); err != nil || !reflect.DeepEqual(set, ImagePlatformSet{}) {
		t.Fatalf("ImagePlatforms(archive) = %+v, %v; want the zero set", set, err)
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
	if _, err := acq.ImagePlatforms(context.Background(), wideRef.Name()); !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "more than the 32") {
		t.Fatalf("wide index err = %v, want a refusal", err)
	}
	// The listing goes through the same SSRF guard as a pull.
	if _, err := New().ImagePlatforms(context.Background(), fx.ref); err == nil {
		t.Fatal("loopback registry listed without the internal-host escape")
	}
}

// Two platforms that render alike (they differ past the display cap) are two entries: identity is
// the manifest digest, never the display form.
func TestRunnableManifestsKeepsFullPlatformIdentity(t *testing.T) {
	long := strings.Repeat("a", maxPlatformStringLen)
	first := desc(strings.Repeat("1", 64), "linux", long+"x", "", types.OCIManifestSchema1, nil)
	second := desc(strings.Repeat("2", 64), "linux", long+"y", "", types.OCIManifestSchema1, nil)
	if platformString(*first.Platform) != platformString(*second.Platform) {
		t.Fatal("fixture platforms must render alike")
	}
	runnable := runnableManifests([]v1.Descriptor{first, second})
	if len(runnable) != 2 {
		t.Fatalf("runnable = %d entries, want 2: a display collision collapsed them", len(runnable))
	}
	entries := platformEntries(runnable)
	if entries[0].Digest == entries[1].Digest {
		t.Fatalf("entries share digest %s", entries[0].Digest)
	}
}

// A descriptor listed twice is one image and is scanned once. The index lists the same digest twice;
// keeping both would scan the image twice and report it as two platforms.
func TestRunnableManifestsDropsARepeatedDescriptor(t *testing.T) {
	amd := desc(strings.Repeat("1", 64), "linux", "amd64", "", types.OCIManifestSchema1, nil)
	arm := desc(strings.Repeat("3", 64), "linux", "arm64", "", types.OCIManifestSchema1, nil)
	runnable := runnableManifests([]v1.Descriptor{amd, arm, amd})
	if len(runnable) != 2 || runnable[0].Digest != amd.Digest || runnable[1].Digest != arm.Digest {
		t.Fatalf("runnable = %v, want the amd64 and arm64 entries once each, in index order", runnable)
	}
	if got, want := platformStrings(runnable, amd.Digest), []string{"linux/arm64"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unscanned beside the amd64 pull = %v, want %v: the repeat is the scanned image", got, want)
	}
}

// Two entries with different digests are two images even when every platform field is equal. Both are
// listed, so --platform all scans both, and a single-platform pull names the one it did not scan instead
// of reading as full coverage of the index.
func TestRunnableManifestsKeepsDistinctDigestsOnOnePlatform(t *testing.T) {
	first := desc(strings.Repeat("1", 64), "linux", "amd64", "", types.OCIManifestSchema1, nil)
	second := desc(strings.Repeat("2", 64), "linux", "amd64", "", types.OCIManifestSchema1, nil)
	arm := desc(strings.Repeat("3", 64), "linux", "arm64", "", types.OCIManifestSchema1, nil)
	runnable := runnableManifests([]v1.Descriptor{first, second, arm})
	if len(runnable) != 3 {
		t.Fatalf("runnable = %d entries, want 3: an amd64 image was dropped", len(runnable))
	}
	entries := platformEntries(runnable)
	if got, want := []string{entries[0].Digest, entries[1].Digest, entries[2].Digest}, []string{first.Digest.String(), second.Digest.String(), arm.Digest.String()}; !reflect.DeepEqual(got, want) {
		t.Fatalf("entry digests = %v, want %v", got, want)
	}
	chosen, ok := selectPlatform(runnable, v1.Platform{OS: "linux", Architecture: "amd64"})
	if !ok || chosen.Digest != first.Digest {
		t.Fatalf("selectPlatform(linux/amd64) = %v %v, want the first amd64 entry", chosen.Digest, ok)
	}
	if got, want := platformStrings(runnable, chosen.Digest), []string{"linux/amd64", "linux/arm64"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unscanned beside the first amd64 pull = %v, want %v", got, want)
	}
	if got, ok := entryByDigest(runnable, second.Digest.String()); !ok || got.Digest != second.Digest {
		t.Fatalf("entryByDigest(second amd64) = %v %v, want it selectable by digest", got.Digest, ok)
	}
}

// The same index served by a registry: the listing --platform all scans from carries both amd64
// images, and a default pull of one reports the other as not scanned.
func TestImagePlatformsKeepsTwoImagesOfOnePlatform(t *testing.T) {
	regHost := newTestRegistry(t)
	ref, err := name.ParseReference(regHost + "/synapse/twin:1")
	if err != nil {
		t.Fatal(err)
	}
	amd := v1.Platform{OS: "linux", Architecture: "amd64"}
	arm := v1.Platform{OS: "linux", Architecture: "arm64"}
	images := []v1.Image{platformImage(t, amd, 256), platformImage(t, amd, 384), platformImage(t, arm, 256)}
	platforms := []v1.Platform{amd, amd, arm}
	var adds []mutate.IndexAddendum
	var want []string
	for i, img := range images {
		digest, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, digest.String())
		p := platforms[i]
		adds = append(adds, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &p}})
	}
	if want[0] == want[1] {
		t.Fatal("fixture amd64 images must differ")
	}
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), adds...)
	if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push index: %v", err)
	}
	acq := New()
	acq.allowInternalHosts = true
	set, err := acq.ImagePlatforms(context.Background(), ref.Name())
	if err != nil {
		t.Fatalf("ImagePlatforms: %v", err)
	}
	var got []string
	for _, e := range set.Entries {
		got = append(got, e.Digest)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listed digests = %v, want all three images %v", got, want)
	}
	ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name()})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer func() { _ = ws.Cleanup() }()
	if ws.Image == nil || ws.Image.Digest != want[0] || !reflect.DeepEqual(ws.Image.UnscannedPlatforms, []string{"linux/amd64", "linux/arm64"}) {
		t.Fatalf("image = %+v, want the second amd64 image and the arm64 image named as not scanned", ws.Image)
	}
}

func TestValidateImagePin(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tt := range []struct {
		name    string
		pin     ports.ImagePin
		wantErr bool
	}{
		{name: "zero"},
		{name: "index only", pin: ports.ImagePin{Digest: digest}},
		{name: "index and entry", pin: ports.ImagePin{Digest: digest, Manifest: digest}},
		{name: "entry without index", pin: ports.ImagePin{Manifest: digest}, wantErr: true},
		{name: "tag instead of digest", pin: ports.ImagePin{Digest: "latest"}, wantErr: true},
		{name: "short digest", pin: ports.ImagePin{Digest: "sha256:abc"}, wantErr: true},
		{name: "bad entry", pin: ports.ImagePin{Digest: digest, Manifest: "sha256:../../x"}, wantErr: true},
	} {
		err := validateImagePin(tt.pin)
		if tt.wantErr != (err != nil) {
			t.Errorf("%s: err = %v, wantErr %v", tt.name, err, tt.wantErr)
		}
		if err != nil && !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: err = %v, want a validation error", tt.name, err)
		}
	}
}

// A tag pushed again between the listing and the pulls must not mix two pushes into one run: every
// pinned pull reads the index the listing saw, and a listed entry cannot be pulled out of the index
// the tag names afterwards.
func TestImagePinSurvivesATagMove(t *testing.T) {
	regHost := newTestRegistry(t)
	acq := New()
	acq.allowInternalHosts = true
	ctx := context.Background()

	first := pushMultiArchIndex(t, regHost, 1024)
	set, err := acq.ImagePlatforms(ctx, first.ref)
	if err != nil || set.Digest != first.index.String() {
		t.Fatalf("ImagePlatforms = %+v, %v; want index %s", set, err, first.index)
	}
	second := pushMultiArchIndex(t, regHost, 1024) // same tag, new random images
	if second.ref != first.ref || second.index == first.index {
		t.Fatalf("fixture did not move the tag: %s %s -> %s %s", first.ref, first.index, second.ref, second.index)
	}

	// Unpinned, the tag now resolves to the second push.
	ws, err := acq.Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetImage, Value: first.ref, Platform: "linux/amd64"})
	if err != nil {
		t.Fatalf("unpinned acquire: %v", err)
	}
	if got := pulledDigest(t, ws.Dir); got != second.digests["linux/amd64"] {
		t.Fatalf("unpinned pull = %s, want the second push %s", got, second.digests["linux/amd64"])
	}
	_ = ws.Cleanup()

	// Pinned, every entry comes from the first push, and the result records that index.
	for _, e := range set.Entries {
		ws, err := acq.Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetImage, Value: first.ref, ImagePin: ports.ImagePin{Digest: set.Digest, Manifest: e.Digest}})
		if err != nil {
			t.Fatalf("pinned acquire %s: %v", e.Platform, err)
		}
		if got := pulledDigest(t, ws.Dir); got != first.digests[e.Platform] {
			t.Errorf("pinned pull %s = %s, want the first push %s", e.Platform, got, first.digests[e.Platform])
		}
		if ws.Image == nil || ws.Image.IndexDigest != first.index.String() {
			t.Errorf("pinned pull %s recorded index %+v, want %s", e.Platform, ws.Image, first.index)
		}
		_ = ws.Cleanup()
	}

	// A mixed run (an entry listed from the first push, pulled from the index the tag names now) fails.
	if ws, err := acq.Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetImage, Value: first.ref, ImagePin: ports.ImagePin{Digest: second.index.String(), Manifest: set.Entries[0].Digest}}); err == nil {
		_ = ws.Cleanup()
		t.Fatal("an entry of the first push was pulled out of the second index")
	} else if !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("mixed pin err = %v, want a validation error", err)
	}
	// A pinned index the registry does not serve fails rather than falling back to the tag.
	missing := "sha256:" + strings.Repeat("0", 64)
	if ws, err := acq.Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetImage, Value: first.ref, Platform: "linux/amd64", ImagePin: ports.ImagePin{Digest: missing}}); err == nil {
		_ = ws.Cleanup()
		t.Fatal("a missing pinned index fell back to the tag")
	}
	// An entry pin needs an index: a single-platform manifest has no entries.
	if ws, err := acq.Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetImage, Value: first.ref, ImagePin: ports.ImagePin{Digest: first.digests["linux/amd64"].String(), Manifest: first.digests["linux/amd64"].String()}}); err == nil {
		_ = ws.Cleanup()
		t.Fatal("an entry pin on a single-platform manifest was accepted")
	}
	// A local archive takes no pin.
	tarPath := writeImageTar(t, platformImage(t, v1.Platform{OS: "linux", Architecture: "amd64"}, 512))
	if ws, err := acq.Acquire(ctx, ports.AcquireRequest{Kind: ports.TargetImage, Value: tarPath, ImagePin: ports.ImagePin{Digest: set.Digest}}); err == nil {
		_ = ws.Cleanup()
		t.Fatal("an image pin was accepted for a local archive")
	}
}

// An entry pin selects by manifest digest, so two index entries whose platforms render alike are
// pulled separately.
func TestImagePinSelectsEntriesThatRenderAlike(t *testing.T) {
	regHost := newTestRegistry(t)
	ref, err := name.ParseReference(regHost + "/synapse/alike:1")
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", maxPlatformStringLen)
	platforms := []v1.Platform{{OS: "linux", Architecture: long + "x"}, {OS: "linux", Architecture: long + "y"}}
	var adds []mutate.IndexAddendum
	var digests []v1.Hash
	for _, p := range platforms {
		pp := p
		img := platformImage(t, p, 256)
		d, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		digests = append(digests, d)
		adds = append(adds, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &pp}})
	}
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), adds...)
	if err := remote.WriteIndex(ref, idx, remote.WithTransport(&http.Transport{Proxy: nil})); err != nil {
		t.Fatalf("push index: %v", err)
	}
	acq := New()
	acq.allowInternalHosts = true
	set, err := acq.ImagePlatforms(context.Background(), ref.Name())
	if err != nil || len(set.Entries) != 2 {
		t.Fatalf("ImagePlatforms = %+v, %v; want both entries", set, err)
	}
	if set.Entries[0].Platform != set.Entries[1].Platform {
		t.Fatalf("fixture entries render as %q and %q, want a display collision", set.Entries[0].Platform, set.Entries[1].Platform)
	}
	for i, e := range set.Entries {
		ws, err := acq.Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetImage, Value: ref.Name(), ImagePin: ports.ImagePin{Digest: set.Digest, Manifest: e.Digest}})
		if err != nil {
			t.Fatalf("acquire entry %d: %v", i, err)
		}
		if got := pulledDigest(t, ws.Dir); got != digests[i] {
			t.Errorf("entry %d pulled %s, want %s", i, got, digests[i])
		}
		_ = ws.Cleanup()
	}
}
