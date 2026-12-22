package recon

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
)

func TestRegistryHasTools(t *testing.T) {
	reg := Registry()
	for _, name := range []string{"subfinder", "httpx", "naabu"} {
		if _, ok := reg[name]; !ok {
			t.Errorf("registry missing %q", name)
		}
	}
	if !reg["naabu"].CapabilitySensitive() {
		t.Error("naabu must be flagged capability-sensitive")
	}
	if reg["subfinder"].CapabilitySensitive() {
		t.Error("subfinder is pure-Go, not capability-sensitive")
	}
}

func TestSubfinderBuildArgsAndParse(t *testing.T) {
	spec, err := Subfinder{}.BuildArgs(engagement.Target{Kind: engagement.TargetDomain, Value: "example.com"})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if spec.Name != "subfinder" {
		t.Errorf("binary = %q", spec.Name)
	}
	// argv passes the domain as its own token after -d (never concatenated).
	want := []string{"-silent", "-json", "-stats", "-d", "example.com"}
	if len(spec.Args) != len(want) {
		t.Fatalf("args = %v", spec.Args)
	}
	for i := range want {
		if spec.Args[i] != want[i] {
			t.Fatalf("args = %v, want %v", spec.Args, want)
		}
	}
	out := []byte(`{"host":"www.example.com","source":"crtsh"}
not-json-banner-line
{"host":"API.example.com"}
`)
	res, err := Subfinder{}.Parse(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("want 2 results, got %v", res)
	}
	if res[0].Kind != recon.ResultSubdomain || res[0].Value != "www.example.com" {
		t.Errorf("result[0] = %+v", res[0])
	}
	if res[1].Value != "api.example.com" {
		t.Errorf("host not lowercased: %q", res[1].Value)
	}
}

// statsHeader is the table head subfinder -stats writes; its rows are " %-20s %-10s %10d %10d".
const statsHeader = "\n Source               Duration      Results     Errors\n────────────────────────────────────────────────────────\n"

func TestSubfinderSourcesAnswered(t *testing.T) {
	cases := []struct {
		name       string
		stdout     string
		answered   bool
		reasonHas  []string
		reasonLack string
	}{
		{
			name:     "a source finished without error and found nothing",
			stdout:   statsHeader + " crtsh                1.2s                0          0\n hackertarget         800ms               0          1\n",
			answered: true,
		},
		{
			name:     "a source returned names despite errors",
			stdout:   statsHeader + " crtsh                1.2s                3          2\n",
			answered: true,
		},
		{
			name:      "every source ended in an error",
			stdout:    statsHeader + " alienvault           30s                 0          1\n crtsh                30s                 0          4\n",
			reasonHas: []string{"none of the 2 passive source(s)", "(alienvault, crtsh)"},
		},
		{
			name: "reason lists at most five sources by name",
			stdout: statsHeader + " a1  1s  0  1\n a2  1s  0  1\n a3  1s  0  1\n a4  1s  0  1\n a5  1s  0  1\n a6  1s  0  1\n a7  1s  0  1\n" +
				"\n The following sources were included but skipped...\n\n bevigil\n chaos\n",
			reasonHas:  []string{"none of the 7 passive source(s)", "(a1, a2, a3, a4, a5 and 2 more)"},
			reasonLack: "bevigil",
		},
		{
			name:      "no statistics table",
			stdout:    "",
			reasonHas: []string{"no source statistics"},
		},
		{
			name:      "only skipped sources",
			stdout:    "\n The following sources were included but skipped...\n\n bevigil\n chaos\n",
			reasonHas: []string{"no source statistics"},
		},
		{
			name:      "header and malformed rows do not count",
			stdout:    statsHeader + " crtsh notaduration 0 0\n crtsh 1s x 0\n crtsh 1s 0 -1\n {\"host\":\"a b c\"}\n",
			reasonHas: []string{"no source statistics"},
		},
		{
			name:      "a row cannot inject an arbitrary source name",
			stdout:    statsHeader + " <script>alert(1)</script> 1s 0 0\n",
			reasonHas: []string{"no source statistics"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			answered, reason := Subfinder{}.SourcesAnswered([]byte(tc.stdout))
			if answered != tc.answered {
				t.Fatalf("answered = %v (reason %q), want %v", answered, reason, tc.answered)
			}
			if answered && reason != "" {
				t.Errorf("reason = %q, want none when a source answered", reason)
			}
			for _, part := range tc.reasonHas {
				if !strings.Contains(reason, part) {
					t.Errorf("reason = %q, want it to contain %q", reason, part)
				}
			}
			if tc.reasonLack != "" && strings.Contains(reason, tc.reasonLack) {
				t.Errorf("reason = %q, must not name %q", reason, tc.reasonLack)
			}
		})
	}
}

// TestHTTPXParseKeepsStatusAndCertificateTrustSeparate pins that a recorded status never implies a
// certificate verdict, and that only explicit tlsx failure flags produce one.
func TestHTTPXParseKeepsStatusAndCertificateTrustSeparate(t *testing.T) {
	cases := []struct {
		name   string
		line   string
		status int
		trust  recon.CertificateTrust
		reason string
	}{
		{"https 200 without tls section", `{"url":"https://a.example.com","scheme":"https","status_code":200}`, 200, recon.CertificateUnchecked, recon.CertificateReasonNotRecorded},
		{"scheme taken from url when absent", `{"url":"https://b.example.com","status_code":200}`, 200, recon.CertificateUnchecked, recon.CertificateReasonNotRecorded},
		{"plaintext http", `{"url":"http://c.example.com","scheme":"http","status_code":200}`, 200, recon.CertificateUnchecked, recon.CertificateReasonPlaintext},
		{"plaintext inferred from url", `{"url":"http://d.example.com","status_code":302}`, 302, recon.CertificateUnchecked, recon.CertificateReasonPlaintext},
		{"tls section without failures", `{"url":"https://e.example.com","status_code":200,"tls":{"subject_cn":"e.example.com","tls_version":"tls13"}}`, 200, recon.CertificateUnchecked, recon.CertificateReasonNoVerdict},
		{"tls flags explicitly false", `{"url":"https://f.example.com","status_code":200,"tls":{"expired":false,"untrusted":false}}`, 200, recon.CertificateUnchecked, recon.CertificateReasonNoVerdict},
		{"expired with a 200", `{"url":"https://g.example.com","status_code":200,"tls":{"expired":true}}`, 200, recon.CertificateFailed, recon.CertificateReasonExpired},
		{"mismatched and untrusted", `{"url":"https://h.example.com","status_code":503,"tls":{"mismatched":true,"untrusted":true}}`, 503, recon.CertificateFailed, "mismatched,untrusted"},
		{"revoked and self signed", `{"url":"https://i.example.com","status_code":401,"tls":{"self_signed":true,"revoked":true}}`, 401, recon.CertificateFailed, "revoked,self_signed"},
		{"no status recorded", `{"url":"https://j.example.com","tls":{"expired":true}}`, 0, recon.CertificateFailed, recon.CertificateReasonExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := HTTPX{}.Parse([]byte(tc.line + "\n"))
			if err != nil || len(res) != 1 {
				t.Fatalf("parse = %v, %v; want one result", res, err)
			}
			r := res[0]
			if r.HTTPStatus != tc.status {
				t.Errorf("HTTPStatus = %d, want %d", r.HTTPStatus, tc.status)
			}
			if r.Certificate == nil || r.Certificate.Trust != tc.trust || r.Certificate.Reason != tc.reason {
				t.Errorf("certificate = %+v, want %s/%s", r.Certificate, tc.trust, tc.reason)
			}
		})
	}
}

func TestHTTPXParse(t *testing.T) {
	out := []byte(`{"url":"https://www.example.com","status_code":200,"title":"Home"}
{"url":"http://api.example.com","status_code":403}
{"no_url":true}
`)
	res, err := HTTPX{}.Parse(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("want 2, got %v", res)
	}
	if res[0].Kind != recon.ResultURL || res[0].Detail != "200 · Home" {
		t.Errorf("result[0] = %+v", res[0])
	}
	if res[1].Detail != "403" {
		t.Errorf("result[1].Detail = %q", res[1].Detail)
	}
}

func TestNaabuParse(t *testing.T) {
	out := []byte(`{"ip":"93.184.216.34","port":443,"host":"example.com"}
{"ip":"93.184.216.34","port":80}
{"ip":"1.2.3.4"}
`)
	res, err := Naabu{}.Parse(out)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("want 2 (port-0 row dropped), got %v", res)
	}
	if res[0].Value != "example.com:443" {
		t.Errorf("result[0].Value = %q", res[0].Value)
	}
	if res[1].Value != "93.184.216.34:80" {
		t.Errorf("result[1] should fall back to ip: %q", res[1].Value)
	}
}

func TestBuildArgsRejectsFlagInjection(t *testing.T) {
	if _, err := (Subfinder{}).BuildArgs(engagement.Target{Kind: engagement.TargetDomain, Value: "-oG/tmp/x"}); err == nil {
		t.Error("a target starting with '-' must be rejected (flag injection)")
	}
	if _, err := (HTTPX{}).BuildArgs(engagement.Target{Kind: engagement.TargetURL, Value: "https://good.example.com/path"}); err != nil {
		t.Errorf("a URL target should reduce to host and pass: %v", err)
	}
}

func TestBuildArgsURLPreservesAuthorizedURL(t *testing.T) {
	spec, err := HTTPX{}.BuildArgs(engagement.Target{Kind: engagement.TargetURL, Value: "HTTPS://shop.Example.com:8443/cart?x=1"})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got, want := spec.Args[len(spec.Args)-1], "https://shop.example.com:8443/cart?x=1"; got != want {
		t.Errorf("HTTPX target = %q, want %q", got, want)
	}
}

func TestBuildArgsRejectsAmbiguousURLAuthority(t *testing.T) {
	for _, value := range []string{
		"https://user@shop.example.com/cart",
		"https://shop.example.com:65536/cart",
		"ftp://shop.example.com/cart",
	} {
		if _, err := (HTTPX{}).BuildArgs(engagement.Target{Kind: engagement.TargetURL, Value: value}); err == nil {
			t.Errorf("BuildArgs(%q) unexpectedly succeeded", value)
		}
	}
}
