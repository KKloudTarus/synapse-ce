package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestValidatePlatformFlagRejectsPushSBOMAll(t *testing.T) {
	if err := validatePlatformFlag("all", true, false, false, false, true); err == nil || !strings.Contains(err.Error(), "one active imported SBOM") {
		t.Fatalf("--platform all with --push-sbom = %v, want a one-active-imported-SBOM refusal", err)
	}
	if err := validatePlatformFlag("linux/arm64", true, false, false, false, true); err != nil {
		t.Fatalf("explicit --platform with --push-sbom = %v, want nil", err)
	}
}

func TestPushedSBOMIsCycloneDXWithImageAttribution(t *testing.T) {
	img := &sbom.ImageInfo{
		Reference:    "registry.example/app:1",
		OS:           "linux",
		Architecture: "arm64",
		Variant:      "v8",
		Digest:       "sha256:" + strings.Repeat("b", 64),
		IndexDigest:  "sha256:" + strings.Repeat("9", 64),
	}
	res := &scauc.ScanResult{
		Target: img.Reference,
		SBOM: &sbom.SBOM{Components: []sbom.Component{
			{Name: "openssl", Version: "3.0.1", PURL: "pkg:apk/alpine/openssl@3.0.1"},
		}},
		Image: img,
	}
	document, err := marshalScanCycloneDX(res, time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Component struct {
				Type       string `json:"type"`
				Properties []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"properties"`
			} `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(document, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.Metadata.Component.Type != "container" {
		t.Fatalf("pushed document is not an image CycloneDX BOM: %s", document)
	}
	props := map[string]string{}
	for _, p := range doc.Metadata.Component.Properties {
		props[p.Name] = p.Value
	}
	if props["synapse:image:platform"] != "linux/arm64/v8" || props["synapse:image:digest"] != img.Digest || props["synapse:image:index_digest"] != img.IndexDigest {
		t.Fatalf("pushed document properties = %+v", props)
	}

	var pushed []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushed, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	target := pushTarget{server: srv.URL, engagement: "eng-1", token: "tok", sbom: true}
	if err := pushEngagementSBOM(context.Background(), srv.Client(), target, document); err != nil {
		t.Fatalf("push: %v", err)
	}
	if string(pushed) != string(document) {
		t.Fatal("the pushed body is not the CycloneDX document")
	}
}

// The engagement SBOM import accepts only CycloneDX, so a real scan must push the document --sbom writes.
func TestRunPushSBOMSendsCycloneDX(t *testing.T) {
	var mu sync.Mutex
	var pushed []byte
	_, _, hits := jsonScanWithPush(t,
		func(server string) pushTarget {
			return pushTarget{server: server, engagement: "eng-1", token: "tok", sbom: true}
		},
		func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.URL.Path == "/api/v1/engagements/eng-1/sbom" {
				mu.Lock()
				pushed = body
				mu.Unlock()
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"accepted":0,"deduplicated":0,"matched_first_party":0,"refused":[],"coverage":[]}`))
		})
	if hits["POST /api/v1/engagements/eng-1/sbom"] != 1 {
		t.Fatalf("the SBOM was not pushed: %v", hits)
	}
	mu.Lock()
	defer mu.Unlock()
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	if err := json.Unmarshal(pushed, &doc); err != nil || doc.BOMFormat != "CycloneDX" || doc.SpecVersion == "" {
		t.Fatalf("pushed SBOM is not CycloneDX (err %v): %.300s", err, pushed)
	}
}

func TestPrintReportDropsPlatformHintWhenPinned(t *testing.T) {
	res := &scauc.ScanResult{
		SBOM: &sbom.SBOM{},
		Image: &sbom.ImageInfo{
			Reference:          "registry.example/app:1",
			OS:                 "linux",
			Architecture:       "arm64",
			Digest:             "sha256:" + strings.Repeat("b", 64),
			IndexDigest:        "sha256:" + strings.Repeat("9", 64),
			UnscannedPlatforms: []string{"linux/amd64"},
		},
	}
	const hint = "(use --platform to pick one, or --platform all)"

	pinned, _, err := captureOutput(t, func() error {
		printReport("registry.example/app:1", res, true)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pinned, hint) {
		t.Fatalf("pinned report still suggests --platform: %s", pinned)
	}
	if !strings.Contains(pinned, "index: sha256:") {
		t.Fatalf("pinned report dropped the index digest: %s", pinned)
	}

	unpinned, _, err := captureOutput(t, func() error {
		printReport("registry.example/app:1", res, false)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unpinned, hint) {
		t.Fatalf("single-platform report lost the hint: %s", unpinned)
	}
}
