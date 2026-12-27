package ownadvisory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

type csafStatus map[string][]string

// writeAccountingDocument writes a document in which each of the vulnerabilities lists products as
// "<platform>:<package>". A vulnerability with an empty CVE has only an id of the vendor.
func writeAccountingDocument(t *testing.T, vulnerabilities map[string]csafStatus) string {
	t.Helper()
	platforms := map[string]string{
		"BaseOS-9.4.0.Z.EUS":        "cpe:/o:redhat:rhel_eus:9.4::baseos",
		"red_hat_linux_9":           "cpe:/o:redhat:enterprise_linux:9",
		"NVIDIA-10.2.Z":             "cpe:/a:redhat:enterprise_linux_nvidia:10.2::el10",
		"red_hat_linux":             "cpe:/o:RedHat:enterprise_linux",
		"7Server-ELS":               "cpe:/o:redhat:rhel_els:7",
		"platform-with-a-bad-cpe":   "redhat 9",
		"9Base-RHOSE-4.16":          "cpe:/a:redhat:openshift:4.16::el9",
		"platform-without-identity": "",
	}
	packages := map[string]string{
		"openssl-3.0.7-28.el9_4.x86_64":   "pkg:rpm/redhat/openssl@3.0.7-28.el9_4?arch=x86_64",
		"openssl-3.0.7-28.el9_4.s390x":    "pkg:rpm/redhat/openssl@3.0.7-28.el9_4?arch=s390x",
		"openssl-3.0.7-28.el9_4.src":      "pkg:rpm/redhat/openssl@3.0.7-28.el9_4?arch=src",
		"openssl":                         "pkg:rpm/redhat/openssl?arch=x86_64",
		"libs":                            "pkg:rpm/redhat/libs?arch=x86_64",
		"libs-1-1.el9_4.x86_64":           "pkg:rpm/redhat/libs@1-1.el9_4?arch=x86_64",
		"node-20-1.module+el9.4.0.x86_64": "pkg:rpm/redhat/node@20-1.module%2Bel9.4.0?arch=x86_64",
		"package-without-identity":        "",
		"package-with-empty-version":      "pkg:rpm/redhat/empty@?arch=x86_64",
		"vendor-empty":                    "pkg:rpm//libs@1-1.el9_4?arch=x86_64",
		"vendor-encoded":                  "pkg:rpm/%72edhat/libs@1-1.el9_4?arch=x86_64",
		"vendor-foreign":                  "pkg:rpm/%73use/libs@1-1.el9_4?arch=x86_64",
		"package-without-a-vendor":        "pkg:rpm/libs@1-1.el9_4?arch=x86_64",
		"package-with-a-bad-url":          "libs-1-1.el9_4",
		"package-with-slashes":            "pkg://rpm/redhat/libs@1-1.el9_4?arch=x86_64",
		"package-with-a-url-qualifier":    "pkg:rpm/libs?arch=x86_64&repository_url=https://host/path",
		"package-with-a-capital-vendor":   "pkg:rpm/RedHat/libs@1-1.el9_4?arch=x86_64",
		"libs-1-1.el8.x86_64":             "pkg:rpm/redhat/libs@1-1.el8?arch=x86_64",
		"upstream-1-1.el9_4.src":          "pkg:rpm/redhat/upstream@1-1.el9_4?upstream=upstream-1-1.el9_4.src.rpm",
		"package-of-another-vendor":       "pkg:rpm/suse/libs@1-1?arch=x86_64",
		"package-of-another-type":         "pkg:npm/libs@1.0.0",
		"source-without-identity.src":     "",
	}
	product := func(id, kind, value string) map[string]any {
		helper := map[string]string{}
		if value != "" {
			helper[kind] = value
		}
		return map[string]any{"name": id, "product_id": id, "product_identification_helper": helper}
	}
	var products, relationships []any
	for id, purl := range packages {
		products = append(products, product(id, "purl", purl))
	}
	for platform, cpe := range platforms {
		products = append(products, product(platform, "cpe", cpe))
		for id := range packages {
			relationships = append(relationships, map[string]any{
				"category": "default_component_of", "product_reference": id, "relates_to_product_reference": platform,
				"full_product_name": map[string]string{"product_id": platform + ":" + id},
			})
		}
	}
	var listed []any
	for cve, status := range vulnerabilities {
		listed = append(listed, map[string]any{"cve": cve, "ids": []any{map[string]string{"text": "VENDOR-1"}}, "product_status": status})
	}
	data, err := json.Marshal(map[string]any{
		"product_tree":    map[string]any{"full_product_names": products, "relationships": relationships},
		"vulnerabilities": listed,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Each Red Hat Enterprise Linux package that a vulnerability lists as affected or fixed reaches the catalog or is
// accounted for. Nothing else is.
func TestCSAFImportAccountsForEachListedPackage(t *testing.T) {
	const (
		eus     = "BaseOS-9.4.0.Z.EUS:"
		openssl = eus + "openssl-3.0.7-28.el9_4.x86_64"
	)
	for name, tc := range map[string]struct {
		vulnerabilities map[string]csafStatus
		packages        string // that reach the catalog
		skipped         int
		reasons         []string
	}{
		"all of them have a place": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}}},
			packages:        "openssl",
		},
		"affected without a version": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}, "known_affected": {eus + "libs"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoVersion},
		},
		"affected without a version on the main line": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}, "known_affected": {"red_hat_linux_9:libs"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoVersion},
		},
		"affected without a version, but fixed in one": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}, "known_affected": {eus + "openssl"}}},
			packages:        "openssl",
		},
		"fixed without a version": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "libs"}, "known_affected": {eus + "libs-1-1.el9_4.x86_64"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoVersion, CSAFReasonBlockedFix},
		},
		"first or last affected": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}, "first_affected": {eus + "libs-1-1.el9_4.x86_64"}, "last_affected": {openssl}}},
			packages:        "openssl", reasons: []string{CSAFReasonRangeEnd},
		},
		"last affected": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}, "last_affected": {eus + "libs-1-1.el9_4.x86_64"}}},
			packages:        "openssl", reasons: []string{CSAFReasonRangeEnd},
		},
		"first and last affected in builds that cannot have a range": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {
				"first_affected": {eus + "node-20-1.module+el9.4.0.x86_64"}, "last_affected": {eus + "libs-1-1.el8.x86_64"}}},
			skipped: 1, reasons: []string{CSAFReasonModularPackage, CSAFReasonReleaseMismatch},
		},
		"first affected next to a package without a version": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {
				"fixed": {openssl}, "known_affected": {eus + "libs"}, "first_affected": {eus + "node-20-1.module+el9.4.0.x86_64"}}},
			packages: "openssl", reasons: []string{CSAFReasonNoVersion, CSAFReasonModularPackage},
		},
		"package with an upstream": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {eus + "upstream-1-1.el9_4.src"}}},
			packages:        "upstream",
		},
		"not affected on the main line": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {
				"fixed": {openssl, eus + "libs-1-1.el9_4.x86_64"}, "known_not_affected": {"red_hat_linux_9:openssl-3.0.7-28.el9_4.x86_64"}}},
			packages: "libs", reasons: []string{CSAFReasonNotAffectedVariant},
		},
		"affected on one architecture only": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {
				"fixed": {openssl, eus + "libs-1-1.el9_4.x86_64"}, "known_not_affected": {eus + "openssl-3.0.7-28.el9_4.s390x"}}},
			packages: "libs", reasons: []string{CSAFReasonNotAffectedVariant},
		},
		"module stream": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "node-20-1.module+el9.4.0.x86_64"}}},
			packages:        "openssl", reasons: []string{CSAFReasonModularPackage},
		},
		"module stream that is not affected": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}, "known_not_affected": {eus + "node-20-1.module+el9.4.0.x86_64"}}},
			packages:        "openssl",
		},
		"platform of another stream": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, "NVIDIA-10.2.Z:libs-1-1.el9_4.x86_64"}}},
			packages:        "openssl", reasons: []string{CSAFReasonUnsupportedPlatform},
		},
		"platform without a version": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, "red_hat_linux:libs-1-1.el9_4.x86_64"}}},
			packages:        "openssl", reasons: []string{CSAFReasonUnsupportedPlatform},
		},
		"platform without a CPE": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, "platform-without-identity:libs-1-1.el9_4.x86_64"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPlatformCPE},
		},
		"platform with an unusable CPE": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, "platform-with-a-bad-cpe:libs-1-1.el9_4.x86_64"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPlatformCPE},
		},
		"package without a package URL": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "package-without-identity"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"package URL with an empty version": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "package-with-empty-version"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"package URL with empty vendor": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "vendor-empty"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"package URL with encoded vendor": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "vendor-encoded"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"package URL without a vendor": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "package-without-a-vendor"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"package URL with slashes": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "package-with-slashes"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"package URL with a URL in a qualifier": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "package-with-a-url-qualifier"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"package URL with a capital vendor": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "package-with-a-capital-vendor"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"text for a package URL": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "package-with-a-bad-url"}}},
			packages:        "openssl", reasons: []string{CSAFReasonNoPURL},
		},
		"source packages": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, eus + "openssl-3.0.7-28.el9_4.src",
				"7Server-ELS:openssl-3.0.7-28.el9_4.src", eus + "source-without-identity.src"}}},
			packages: "openssl",
		},
		"packages of others": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl, "9Base-RHOSE-4.16:libs-1-1.el9_4.x86_64",
				eus + "package-of-another-vendor", eus + "vendor-foreign", "7Server-ELS:package-of-another-type", "platform-without-identity:package-without-identity"}}},
			packages: "openssl",
		},
		"vulnerability without a CVE": {
			vulnerabilities: map[string]csafStatus{"CVE-2099-1": {"fixed": {openssl}}, "": {"fixed": {openssl}}},
			packages:        "openssl", skipped: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			feed := NewCSAFDirFeed(writeAccountingDocument(t, tc.vulnerabilities))
			var packages []string
			skipped, err := feed.Each(context.Background(), func(a advisory.Advisory) error {
				for _, affected := range a.Affected {
					packages = append(packages, affected.Package)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(packages, " "); got != tc.packages || skipped != tc.skipped {
				t.Errorf("packages %q, skipped %d, want %q and %d", got, skipped, tc.packages, tc.skipped)
			}
			var reasons []string
			for _, entry := range feed.Coverage().Unresolved {
				reasons = append(reasons, entry.Reason)
			}
			slices.Sort(reasons)
			if reasons = slices.Compact(reasons); !reflect.DeepEqual(reasons, tc.reasons) {
				t.Errorf("reasons %q, want %q", reasons, tc.reasons)
			}
		})
	}
}

// A product that is nested too deep to be read is still accounted for where a relationship names it.
func TestCSAFImportAccountsForAProductThatIsNestedTooDeep(t *testing.T) {
	deep := `{"product":{"product_id":"libs","product_identification_helper":{"purl":"pkg:rpm/redhat/libs@1-1.el9_4?arch=x86_64"}}}`
	for range maxBranchDepth {
		deep = `{"branches":[` + deep + `]}`
	}
	_, coverage, err := ParseCSAFWithCoverage([]byte(`{"product_tree":{"branches":[` + deep + `],
		"full_product_names":[{"product_id":"eus","product_identification_helper":{"cpe":"cpe:/o:redhat:rhel_eus:9.4::baseos"}}],
		"relationships":[{"category":"default_component_of","product_reference":"libs","relates_to_product_reference":"eus","full_product_name":{"product_id":"eus:libs"}}]},
		"vulnerabilities":[{"cve":"CVE-2099-1","product_status":{"fixed":["eus:libs"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(coverage.Unresolved) != 1 || coverage.Unresolved[0].Reason != CSAFReasonNoPURL {
		t.Errorf("coverage: %+v", coverage.Unresolved)
	}
}
