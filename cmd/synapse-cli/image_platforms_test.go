package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestValidatePlatformFlag(t *testing.T) {
	tests := []struct {
		name                               string
		platform                           string
		image, json, sarif, sbom, pushSBOM bool
		wantErr                            string
	}{
		{name: "unset", platform: ""},
		{name: "unset without image", platform: "", image: false},
		{name: "explicit", platform: "linux/arm64", image: true},
		{name: "variant", platform: "linux/arm/v7", image: true},
		{name: "explicit with json", platform: "linux/arm64", image: true, json: true},
		{name: "all", platform: "all", image: true},
		{name: "needs image", platform: "linux/arm64", wantErr: "needs --image"},
		{name: "all needs image", platform: "all", wantErr: "needs --image"},
		{name: "malformed", platform: "arm64", image: true, wantErr: "os/arch"},
		{name: "uppercase", platform: "Linux/AMD64", image: true, wantErr: "os/arch"},
		{name: "all with json", platform: "all", image: true, json: true, wantErr: "single document"},
		{name: "all with sarif", platform: "all", image: true, sarif: true, wantErr: "single document"},
		{name: "all with sbom", platform: "all", image: true, sbom: true, wantErr: "single document"},
		{name: "all with push sbom", platform: "all", image: true, pushSBOM: true, wantErr: "one active imported SBOM"},
		{name: "padded all", platform: " all ", image: true, wantErr: "leading or trailing spaces"},
		{name: "trailing space all", platform: "all ", image: true, wantErr: "leading or trailing spaces"},
		{name: "padded explicit", platform: " linux/arm64", image: true, wantErr: "leading or trailing spaces"},
		{name: "tab padded", platform: "linux/arm64\t", image: true, wantErr: "leading or trailing spaces"},
		{name: "blank", platform: " ", image: true, wantErr: "leading or trailing spaces"},
		{name: "padded without image", platform: " all ", wantErr: "leading or trailing spaces"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePlatformFlag(tt.platform, tt.image, tt.json, tt.sarif, tt.sbom, tt.pushSBOM)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validatePlatformFlag = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validatePlatformFlag = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

// indexDigest is the index every listing in TestScanAllPlatforms resolves to.
const indexDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func TestScanAllPlatforms(t *testing.T) {
	index := func(platforms ...string) platformLister {
		return func(context.Context, string) (acquire.ImagePlatformSet, error) {
			set := acquire.ImagePlatformSet{Digest: indexDigest, IsIndex: true}
			for _, p := range platforms {
				set.Entries = append(set.Entries, acquire.ImagePlatformEntry{Platform: p, Digest: "sha256:" + p})
			}
			return set, nil
		}
	}
	tests := []struct {
		name        string
		list        platformLister
		results     map[string]error // per manifest pin; missing means success
		wantScanned []string         // manifest pins in scan order
		wantDigest  string           // the index or image digest every scan must be pinned to
		wantCode    int              // 0 means success
		wantMsg     []string
	}{
		{
			name:        "every platform clean",
			list:        index("linux/amd64", "linux/arm64"),
			wantScanned: []string{"sha256:linux/amd64", "sha256:linux/arm64"},
			wantDigest:  indexDigest,
		},
		{
			name:        "one platform fails the gate",
			list:        index("linux/amd64", "linux/arm64", "linux/arm/v7"),
			results:     map[string]error{"sha256:linux/arm64": gateFailed("2 finding(s) at or above high")},
			wantScanned: []string{"sha256:linux/amd64", "sha256:linux/arm64", "sha256:linux/arm/v7"},
			wantDigest:  indexDigest,
			wantCode:    exitGate,
			wantMsg:     []string{"1 of 3 platform(s) failed the gate", "linux/arm64 (sha256:linux/arm64): 2 finding(s)"},
		},
		{
			name:        "a platform that could not be scanned outranks a gate failure",
			list:        index("linux/amd64", "linux/arm64"),
			results:     map[string]error{"sha256:linux/amd64": gateFailed("1 finding(s) at or above high"), "sha256:linux/arm64": errors.New("scan: image pull failed")},
			wantScanned: []string{"sha256:linux/amd64", "sha256:linux/arm64"},
			wantDigest:  indexDigest,
			wantCode:    exitRuntime,
			wantMsg:     []string{"1 of 2 platform(s) could not be scanned", "linux/arm64 (sha256:linux/arm64): scan: image pull failed", "1 platform(s) failed the gate"},
		},
		{
			name:        "a usage error stays a usage error",
			list:        index("linux/amd64"),
			results:     map[string]error{"sha256:linux/amd64": usageFailed("bad option")},
			wantScanned: []string{"sha256:linux/amd64"},
			wantDigest:  indexDigest,
			wantCode:    exitUsage,
		},
		{
			// Two entries whose display forms collide are still two scans, told apart by digest.
			name: "entries that render alike are both scanned",
			list: func(context.Context, string) (acquire.ImagePlatformSet, error) {
				return acquire.ImagePlatformSet{Digest: indexDigest, IsIndex: true, Entries: []acquire.ImagePlatformEntry{
					{Platform: "linux/aaaa", Digest: "sha256:first"},
					{Platform: "linux/aaaa", Digest: "sha256:second"},
				}}, nil
			},
			wantScanned: []string{"sha256:first", "sha256:second"},
			wantDigest:  indexDigest,
		},
		{
			// A nested index is not followed: the runnable entries are scanned, but the run cannot pass.
			name: "a nested index fails the run after the runnable entries are scanned",
			list: func(context.Context, string) (acquire.ImagePlatformSet, error) {
				return acquire.ImagePlatformSet{Digest: indexDigest, IsIndex: true,
					Entries: []acquire.ImagePlatformEntry{{Platform: "linux/amd64", Digest: "sha256:linux/amd64"}},
					Nested:  []string{"linux/arm64 (nested image index sha256:nested not followed)"},
				}, nil
			},
			wantScanned: []string{"sha256:linux/amd64"},
			wantDigest:  indexDigest,
			wantCode:    exitRuntime,
			wantMsg:     []string{"1 of 2 platform(s) could not be scanned", "linux/arm64 (nested image index sha256:nested not followed)"},
		},
		{
			name: "single image scans once, pinned to its manifest",
			list: func(context.Context, string) (acquire.ImagePlatformSet, error) {
				return acquire.ImagePlatformSet{Digest: "sha256:single"}, nil
			},
			wantScanned: []string{""},
			wantDigest:  "sha256:single",
		},
		{
			name: "local archive scans once without a pin",
			list: func(context.Context, string) (acquire.ImagePlatformSet, error) {
				return acquire.ImagePlatformSet{}, nil
			},
			wantScanned: []string{""},
		},
		{
			name: "listing failure is a runtime failure",
			list: func(context.Context, string) (acquire.ImagePlatformSet, error) {
				return acquire.ImagePlatformSet{}, errors.New("registry unreachable")
			},
			wantCode: exitRuntime,
			wantMsg:  []string{"list image platforms: registry unreachable"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var scanned []string
			var stdout, stderr bytes.Buffer
			err := scanAllPlatforms(context.Background(), &stdout, &stderr, "registry.example/app:1", tt.list, func(pin ports.ImagePin) error {
				if pin.Digest != tt.wantDigest {
					t.Errorf("scan pinned to %q, want %q", pin.Digest, tt.wantDigest)
				}
				scanned = append(scanned, pin.Manifest)
				return tt.results[pin.Manifest]
			})
			if len(scanned) != len(tt.wantScanned) || strings.Join(scanned, ",") != strings.Join(tt.wantScanned, ",") {
				t.Fatalf("scanned %q, want %q", scanned, tt.wantScanned)
			}
			for _, m := range tt.wantScanned {
				if m != "" && !strings.Contains(stdout.String(), " ("+m+") ==") {
					t.Fatalf("stdout %q has no header for %s", stdout.String(), m)
				}
			}
			if tt.wantCode == 0 {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if err == nil || exitCodeFor(err) != tt.wantCode {
				t.Fatalf("err = %v (exit %d), want exit %d", err, exitCodeFor(err), tt.wantCode)
			}
			for _, m := range tt.wantMsg {
				if !strings.Contains(err.Error(), m) {
					t.Fatalf("err %q does not contain %q", err, m)
				}
			}
		})
	}
}
