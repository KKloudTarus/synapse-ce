package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestValidatePlatformFlag(t *testing.T) {
	tests := []struct {
		name                     string
		platform                 string
		image, json, sarif, sbom bool
		wantErr                  string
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePlatformFlag(tt.platform, tt.image, tt.json, tt.sarif, tt.sbom)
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

func TestScanAllPlatforms(t *testing.T) {
	index := func(platforms ...string) platformLister {
		return func(context.Context, string) ([]string, bool, error) { return platforms, true, nil }
	}
	tests := []struct {
		name        string
		list        platformLister
		results     map[string]error // per platform; missing means success
		wantScanned []string
		wantCode    int // 0 means success
		wantMsg     []string
	}{
		{
			name:        "every platform clean",
			list:        index("linux/amd64", "linux/arm64"),
			wantScanned: []string{"linux/amd64", "linux/arm64"},
		},
		{
			name:        "one platform fails the gate",
			list:        index("linux/amd64", "linux/arm64", "linux/arm/v7"),
			results:     map[string]error{"linux/arm64": gateFailed("2 finding(s) at or above high")},
			wantScanned: []string{"linux/amd64", "linux/arm64", "linux/arm/v7"},
			wantCode:    exitGate,
			wantMsg:     []string{"1 of 3 platform(s) failed the gate", "linux/arm64: 2 finding(s)"},
		},
		{
			name:        "a platform that could not be scanned outranks a gate failure",
			list:        index("linux/amd64", "linux/arm64"),
			results:     map[string]error{"linux/amd64": gateFailed("1 finding(s) at or above high"), "linux/arm64": errors.New("scan: image pull failed")},
			wantScanned: []string{"linux/amd64", "linux/arm64"},
			wantCode:    exitRuntime,
			wantMsg:     []string{"1 of 2 platform(s) could not be scanned", "linux/arm64: scan: image pull failed", "1 platform(s) failed the gate"},
		},
		{
			name:        "a usage error stays a usage error",
			list:        index("linux/amd64"),
			results:     map[string]error{"linux/amd64": usageFailed("bad option")},
			wantScanned: []string{"linux/amd64"},
			wantCode:    exitUsage,
		},
		{
			name:        "single image scans once with no platform",
			list:        func(context.Context, string) ([]string, bool, error) { return nil, false, nil },
			wantScanned: []string{""},
		},
		{
			name: "listing failure is a runtime failure",
			list: func(context.Context, string) ([]string, bool, error) {
				return nil, false, errors.New("registry unreachable")
			},
			wantCode: exitRuntime,
			wantMsg:  []string{"list image platforms: registry unreachable"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var scanned []string
			var stdout, stderr bytes.Buffer
			err := scanAllPlatforms(context.Background(), &stdout, &stderr, "registry.example/app:1", tt.list, func(p string) error {
				scanned = append(scanned, p)
				return tt.results[p]
			})
			if len(scanned) != len(tt.wantScanned) || strings.Join(scanned, ",") != strings.Join(tt.wantScanned, ",") {
				t.Fatalf("scanned %q, want %q", scanned, tt.wantScanned)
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
			for _, p := range tt.wantScanned {
				if p != "" && !strings.Contains(stdout.String(), "== platform "+p+" ==") {
					t.Fatalf("stdout %q has no header for %s", stdout.String(), p)
				}
			}
		})
	}
}
