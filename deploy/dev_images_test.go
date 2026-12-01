package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// devStackFiles are the local profiles that pull third-party images: `make docker-up`, the full
// Compose stack and the kind smoke dependencies.
var devStackFiles = []string{
	"docker-compose.yml",
	"docker-compose.full.yml",
	filepath.Join("kind", "deps.yaml"),
}

// unpinnedDevImages are the image references still pulled by a floating tag. It is a ratchet: an
// entry may be removed once its image is pinned by digest, and nothing may be added.
var unpinnedDevImages = []string{
	"alpine:3.22",
	"postgres:17-alpine",
}

var (
	imageLine    = regexp.MustCompile(`(?m)^\s*(?:-\s+)?image:\s*"?([^\s"#]+)"?`)
	digestPinned = regexp.MustCompile(`^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
)

// archivedImageRepos are the MinIO server and client repositories, archived upstream and removed from
// Docker Hub (#1799).
var archivedImageRepos = []string{"minio/minio", "minio/mc", "quay.io/minio/minio", "quay.io/minio/mc"}

func devStackImages(t *testing.T) map[string][]string {
	t.Helper()
	images := map[string][]string{}
	for _, name := range devStackFiles {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, m := range imageLine.FindAllStringSubmatch(string(raw), -1) {
			images[name] = append(images[name], m[1])
		}
		if len(images[name]) == 0 {
			t.Fatalf("%s declares no image; the parser no longer matches its layout", name)
		}
	}
	return images
}

func imageRepo(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return strings.TrimPrefix(ref, "docker.io/")
}

func TestDevStacksDoNotPullArchivedMinIOImages(t *testing.T) {
	for file, refs := range devStackImages(t) {
		for _, ref := range refs {
			if slices.Contains(archivedImageRepos, imageRepo(ref)) {
				t.Errorf("%s pulls %s, an archived MinIO image that no longer pulls (#1799)", file, ref)
			}
		}
	}
}

func TestDevStackImagesArePinnedByDigest(t *testing.T) {
	seen := map[string]bool{}
	for file, refs := range devStackImages(t) {
		for _, ref := range refs {
			seen[ref] = true
			if digestPinned.MatchString(ref) || slices.Contains(unpinnedDevImages, ref) {
				continue
			}
			t.Errorf("%s pulls %s without a digest; pin it as name:tag@sha256:<digest>", file, ref)
		}
	}
	for _, ref := range unpinnedDevImages {
		if !seen[ref] {
			t.Errorf("unpinnedDevImages lists %s, which no dev stack pulls any more; remove the entry", ref)
		}
	}
}

func TestImageRepo(t *testing.T) {
	cases := map[string]string{
		"minio/minio:latest":             "minio/minio",
		"docker.io/minio/mc:RELEASE.x":   "minio/mc",
		"quay.io/minio/minio":            "quay.io/minio/minio",
		"localhost:5000/minio/minio:1":   "localhost:5000/minio/minio",
		"versity/versitygw:v1@sha256:ab": "versity/versitygw",
	}
	for ref, want := range cases {
		if got := imageRepo(ref); got != want {
			t.Errorf("imageRepo(%q) = %q, want %q", ref, got, want)
		}
	}
}
