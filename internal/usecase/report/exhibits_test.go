package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	renderer "github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestExhibitsDiscloseSelectionInExports(t *testing.T) {
	for _, tc := range []struct{ eligible, rotate int }{{49, 0}, {50, 0}, {51, 0}, {51, 17}, {51, 34}, {53, 0}} {
		t.Run(fmt.Sprintf("%d/rotate%d", tc.eligible, tc.rotate), func(t *testing.T) {
			ev := fakeEvidence{bytesBySHA: map[string][]byte{"text": []byte("plain")}}
			text := ports.EvidenceArtifact{Filename: "ineligible.png", SHA256: "text", Size: 5}
			var eligible []ports.EvidenceArtifact
			for i := range tc.eligible {
				id := (i + tc.rotate) % tc.eligible
				data := append(bytes.Clone(tinyPNG), byte(id))
				digest := fmt.Sprintf("%x", sha256.Sum256(data))
				dir := "C:\\private\\"
				if id%2 == 1 {
					dir = "/private/"
				}
				a := ports.EvidenceArtifact{Filename: fmt.Sprintf("%simage-%d.png", dir, id), SHA256: digest, Size: len(data)}
				ev.bytesBySHA[digest] = data
				eligible = append(eligible, a)
				ev.artifacts = append(ev.artifacts, text, a)
			}
			ev.artifacts = append(ev.artifacts, text, ports.EvidenceArtifact{SHA256: "oversize", Size: maxExhibitBytes + 1})
			ins := ports.ReportInsight{
				EvidenceCount: len(ev.artifacts), EvidenceIntact: true, EvidenceHead: strings.Repeat("a1", 32),
				EvidenceAttested: true, EvidenceKeyID: "signing-key",
			}
			svc, _ := newServiceFull(ins, nil, nil, ev)
			svc.RegisterFormat(FormatHTML, renderer.NewHTMLRenderer())
			svc.RegisterFormat(FormatDOCX, renderer.NewDOCXRenderer())
			for _, format := range []string{FormatHTML, FormatDOCX} {
				t.Run(format, func(t *testing.T) {
					opts := Options{Format: format, Sections: []string{SectionEvidence, SectionExhibits}}
					data, _, seal, err := svc.Render(t.Context(), "", "e1", opts)
					if err != nil {
						t.Fatal(err)
					}
					again, _, repeated, err := svc.Render(t.Context(), "", "e1", opts)
					if err != nil || seal != repeated || !bytes.Equal(data, again) {
						t.Fatalf("unstable export, err=%v", err)
					}
					doc, images := readExhibitExport(t, format, data)
					shown := min(tc.eligible, 50)
					if len(images) != shown {
						t.Fatalf("embedded %d images, want %d", len(images), shown)
					}
					for i, image := range images {
						if !bytes.Equal(image, ev.bytesBySHA[eligible[i].SHA256]) {
							t.Fatalf("wrong bytes for image %d", i)
						}
						if !strings.Contains(doc, eligible[i].SHA256) {
							t.Errorf("missing reference for image %d", i)
						}
					}
					for _, want := range []string{
						fmt.Sprintf("Evidence ledger: %d entries, hash chain INTACT", ins.EvidenceCount),
						"Ledger head (sha256): " + ins.EvidenceHead, "signed (ed25519) by key " + ins.EvidenceKeyID,
						fmt.Sprintf("Showing %d of %d eligible images.", shown, tc.eligible),
					} {
						if !strings.Contains(doc, want) {
							t.Errorf("missing %q", want)
						}
					}
					if strings.Contains(doc, "private") || strings.Contains(doc, "ineligible") {
						t.Error("storage path or non-image disclosed")
					}
					if strings.Count(doc, "Omitted image ") != tc.eligible-shown {
						t.Fatal("incorrect number of omission references")
					}
					for i, a := range eligible[shown:] {
						want := fmt.Sprintf("Omitted image %d of %d", i+1, tc.eligible-shown)
						_, rest, ok := strings.Cut(doc, want)
						line, _, _ := strings.Cut(rest, "<")
						if !ok || !strings.Contains(line, a.SHA256) {
							t.Errorf("expected %q to identify %s", want, a.SHA256)
						}
					}
				})
			}
		})
	}
}

func readExhibitExport(t *testing.T, format string, data []byte) (string, [][]byte) {
	t.Helper()
	var images [][]byte
	if format == FormatHTML {
		doc := html.UnescapeString(string(data))
		for _, part := range strings.Split(doc, "data:image/png;base64,")[1:] {
			encoded, _, _ := strings.Cut(part, "\"")
			image, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			images = append(images, image)
		}
		return doc, images
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := fs.ReadFile(z, "word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range z.File {
		if strings.HasPrefix(file.Name, "word/media/") {
			image, err := fs.ReadFile(z, file.Name)
			if err != nil {
				t.Fatal(err)
			}
			images = append(images, image)
		}
	}
	return string(doc), images
}

func TestExhibitsUnreadableArtifactBlocksExport(t *testing.T) {
	for _, before := range []int{0, 50} {
		ev := fakeEvidence{bytesBySHA: map[string][]byte{"ok": tinyPNG}}
		for range before {
			ev.artifacts = append(ev.artifacts, ports.EvidenceArtifact{SHA256: "ok", Size: len(tinyPNG)})
		}
		ev.artifacts = append(ev.artifacts, ports.EvidenceArtifact{SHA256: "missing"})
		svc, _ := newServiceFull(ports.ReportInsight{EvidenceIntact: true}, nil, nil, ev)
		data, _, seal, err := svc.Render(t.Context(), "", "e1", Options{Format: FormatHTML})
		if !errors.Is(err, shared.ErrNotFound) || data != nil || seal != "" {
			t.Errorf("after %d images, got %d report bytes, seal %q, err %v", before, len(data), seal, err)
		}
	}
}
