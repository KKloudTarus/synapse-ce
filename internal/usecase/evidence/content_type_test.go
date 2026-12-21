package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

var pngMagic = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52}

func TestCaptureSealsTheSniffedContentType(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		data     []byte
		want     string
	}{
		{"png bytes under a text name", "notes.txt", pngMagic, "image/png"},
		{"text bytes under an image name", "screenshot.png", []byte("GET / HTTP/1.1\r\n"), "text/plain; charset=utf-8"},
		{"svg is not a raster type", "logo.png", []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>`), "text/xml; charset=utf-8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, _ := newVault(t, newMemBlobs())
			ctx := context.Background()
			link, err := svc.CaptureArtifact(ctx, "eng-1", "alice", "screenshot", tc.filename, tc.data, "")
			if err != nil {
				t.Fatal(err)
			}
			var p artifactPayload
			if err := json.Unmarshal(link.Content, &p); err != nil {
				t.Fatal(err)
			}
			if p.ContentType != tc.want {
				t.Fatalf("sealed content_type = %q, want %q", p.ContentType, tc.want)
			}
			items, err := store.ListByEngagement(ctx, "eng-1")
			if err != nil {
				t.Fatal(err)
			}
			arts := artifactMetadata(items)
			if len(arts) != 1 || arts[0].ContentType != tc.want {
				t.Fatalf("listed artifacts = %+v, want content type %q", arts, tc.want)
			}
		})
	}
}

func TestKeyedCaptureSealsTheSniffedContentType(t *testing.T) {
	r := newCaptureRig(t)
	ctx := shared.WithTenant(context.Background(), "tenant-a")
	link, _, err := r.svc.CaptureArtifactOnce(ctx, "eng-1", "alice", "key-1", "screenshot", "a.txt", pngMagic, "")
	if err != nil {
		t.Fatal(err)
	}
	var p artifactPayload
	if err := json.Unmarshal(link.Content, &p); err != nil {
		t.Fatal(err)
	}
	if p.ContentType != "image/png" {
		t.Fatalf("sealed content_type = %q, want image/png", p.ContentType)
	}
}

func TestListedContentTypeRequiresABoundPayload(t *testing.T) {
	data := []byte("plain text body")
	sum := sha256.Sum256(data)
	ref := hex.EncodeToString(sum[:])
	other := hex.EncodeToString(make([]byte, 32))
	cases := []struct {
		name    string
		payload artifactPayload
		want    string
	}{
		{"legacy link without a sealed type", artifactPayload{Kind: "http", BlobSHA256: ref, Size: len(data)}, ""},
		{"payload naming another blob", artifactPayload{Kind: "http", BlobSHA256: other, Size: len(data), ContentType: "text/plain; charset=utf-8"}, ""},
		{"payload without a size", artifactPayload{Kind: "http", BlobSHA256: ref, ContentType: "text/plain; charset=utf-8"}, ""},
		{"bound payload", artifactPayload{Kind: "http", BlobSHA256: ref, Size: len(data), ContentType: "text/plain; charset=utf-8"}, "text/plain; charset=utf-8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, _ := newVault(t, newMemBlobs())
			ctx := context.Background()
			content, err := json.Marshal(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.sealRef(ctx, "eng-1", "http", content, ref, "alice"); err != nil {
				t.Fatal(err)
			}
			items, err := store.ListByEngagement(ctx, "eng-1")
			if err != nil {
				t.Fatal(err)
			}
			arts := artifactMetadata(items)
			if len(arts) != 1 || arts[0].ContentType != tc.want {
				t.Fatalf("listed artifacts = %+v, want content type %q", arts, tc.want)
			}
		})
	}
}

func TestLegacyKeyedCaptureStillMatchesItsReplay(t *testing.T) {
	sum := sha256.Sum256(pngMagic)
	ref := hex.EncodeToString(sum[:])
	content, err := json.Marshal(artifactPayload{Kind: "screenshot", Filename: "a.png", BlobSHA256: ref, Size: len(pngMagic), CapturedAt: "2026-01-01T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	svc, store, _ := newVault(t, newMemBlobs())
	ctx := context.Background()
	if _, err := svc.sealRef(ctx, "eng-1", "screenshot", content, ref, "alice"); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListByEngagement(ctx, "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	if !captureMatches(items[0], "screenshot", "a.png", "", ref, len(pngMagic), "alice") {
		t.Fatal("a link sealed before content_type existed must still match its retried capture")
	}
}
