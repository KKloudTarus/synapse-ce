package misconfig

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// scan writes files into a temp root and runs the scanner over it.
func scan(t *testing.T, files map[string]string) []ports.MisconfigRawFinding {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := New().ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigs: %v", err)
	}
	return got
}

func TestScanCanonicalizesFindingPaths(t *testing.T) {
	findings := scan(t, map[string]string{"nested/Dockerfile": "FROM alpine:latest\nUSER root\n"})
	if len(findings) == 0 {
		t.Fatal("expected an insecure Dockerfile finding")
	}
	for _, finding := range findings {
		if strings.Contains(finding.File, "\\") || !strings.HasPrefix(finding.File, "nested/") {
			t.Fatalf("finding path = %q, want a repository-relative slash path", finding.File)
		}
	}
}

func ruleIDs(fs []ports.MisconfigRawFinding) map[string]ports.MisconfigRawFinding {
	m := make(map[string]ports.MisconfigRawFinding, len(fs))
	for _, f := range fs {
		m[f.RuleID] = f
	}
	return m
}

func TestDockerfileInsecure(t *testing.T) {
	df := `FROM ubuntu:latest
ADD https://example.com/app.tar.gz /app/
RUN curl -sSL https://get.example.com/install.sh | sh
EXPOSE 8080
`
	got := ruleIDs(scan(t, map[string]string{"Dockerfile": df}))
	for _, want := range []string{"dockerfile-image-no-tag", "dockerfile-add-remote-url", "dockerfile-run-pipe-shell", "dockerfile-run-as-root"} {
		if _, ok := got[want]; !ok {
			t.Errorf("expected rule %q on insecure Dockerfile, got rules %v", want, keys(got))
		}
	}
	if got["dockerfile-image-no-tag"].Line != 1 {
		t.Errorf("image-no-tag should be on FROM line 1, got %d", got["dockerfile-image-no-tag"].Line)
	}
	if got["dockerfile-run-pipe-shell"].Line != 3 {
		t.Errorf("pipe-to-shell should be on RUN line 3, got %d", got["dockerfile-run-pipe-shell"].Line)
	}
}

func TestDockerfileSecureNoFindings(t *testing.T) {
	// Pinned digest, explicit non-root USER, COPY instead of ADD, no pipe-to-shell.
	df := `FROM debian:12@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
RUN useradd -r app
COPY ./bin/app /usr/local/bin/app
USER app
HEALTHCHECK CMD ["app", "healthz"]
ENTRYPOINT ["app"]
`
	if got := scan(t, map[string]string{"Dockerfile": df}); len(got) != 0 {
		t.Errorf("secure Dockerfile should yield no findings, got %+v", got)
	}
}

func TestDockerfileMultiStageJudgesFinalStage(t *testing.T) {
	// The builder stage runs as root (fine); the final stage pins a tag AND sets a non-root user, so
	// there should be no run-as-root finding and no no-tag finding.
	df := `FROM golang:1.26 AS builder
WORKDIR /src
RUN go build -o app .

FROM gcr.io/distroless/base:nonroot
COPY --from=builder /src/app /app
USER 65532
ENTRYPOINT ["/app"]
`
	got := ruleIDs(scan(t, map[string]string{"Dockerfile": df}))
	if _, bad := got["dockerfile-run-as-root"]; bad {
		t.Error("multi-stage final stage sets a non-root USER; run-as-root must not fire")
	}
	// golang:1.26 and distroless:nonroot are both tagged → no no-tag finding.
	if _, bad := got["dockerfile-image-no-tag"]; bad {
		t.Errorf("both stages are tagged; image-no-tag must not fire, got %+v", got)
	}
}

func TestDockerfileNoUserIsRoot(t *testing.T) {
	df := "FROM alpine:3.20\nRUN echo hi\n"
	got := ruleIDs(scan(t, map[string]string{"Dockerfile": df}))
	if _, ok := got["dockerfile-run-as-root"]; !ok {
		t.Error("Dockerfile with no USER must flag run-as-root")
	}
}

func TestKubernetesInsecure(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: hostroot
          hostPath:
            path: /
      containers:
        - name: app
          image: myapp:1.0
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
            capabilities:
              add: ["SYS_ADMIN"]
`
	got := ruleIDs(scan(t, map[string]string{"deploy.yaml": manifest}))
	for _, want := range []string{
		"kubernetes-host-network", "kubernetes-host-path", "kubernetes-privileged",
		"kubernetes-run-as-root", "kubernetes-allow-priv-escalation", "kubernetes-dangerous-capability",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("expected rule %q on insecure Deployment, got %v", want, keys(got))
		}
	}
	if got["kubernetes-privileged"].Severity != shared.SeverityHigh {
		t.Errorf("privileged should be High, got %s", got["kubernetes-privileged"].Severity)
	}
	if r := got["kubernetes-privileged"].Resource; r == "" || r[:10] != "Deployment" {
		t.Errorf("resource should name the Deployment + container, got %q", r)
	}
}

func TestKubernetesHardenedNoFindings(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: safe
  namespace: prod
spec:
  automountServiceAccountToken: false
  serviceAccountName: safe
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: myapp:1.0@sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
      resources:
        requests:
          cpu: "250m"
          memory: "128Mi"
        limits:
          cpu: "500m"
          memory: "256Mi"
      livenessProbe:
        httpGet:
          path: /healthz
          port: 8080
      readinessProbe:
        httpGet:
          path: /readyz
          port: 8080
      securityContext:
        privileged: false
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 30001
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: prod
spec:
  podSelector: {}
`
	if got := scan(t, map[string]string{"pod.yaml": manifest}); len(got) != 0 {
		t.Errorf("fully hardened Pod should yield no findings, got %+v", got)
	}
}

func TestKubernetesDeprecatedServiceAccountAlias(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  serviceAccount: app
  containers:
  - name: app
    image: app:1
`
	if _, bad := ruleIDs(scan(t, map[string]string{"pod.yaml": manifest}))["kubernetes-default-service-account"]; bad {
		t.Error("dedicated deprecated serviceAccount alias must not trigger the default-service-account rule")
	}
}

func TestKubernetesCronJobPodSpec(t *testing.T) {
	manifest := `apiVersion: batch/v1
kind: CronJob
metadata:
  name: app
  namespace: prod
spec:
  jobTemplate:
    spec:
      template:
        spec:
          automountServiceAccountToken: false
          serviceAccountName: app
          containers:
          - name: app
            image: app:1
            env:
            - name: API_TOKEN
              value: literal
`
	got := ruleIDs(scan(t, map[string]string{"cronjob.yaml": manifest}))
	if _, ok := got["kubernetes-secret-in-env"]; !ok {
		t.Errorf("CronJob literal secret env must be flagged, got %v", keys(got))
	}
	for _, rule := range []string{"kubernetes-default-service-account", "kubernetes-automount-sa-token"} {
		if _, bad := got[rule]; bad {
			t.Errorf("CronJob with secure pod spec must not trigger %q", rule)
		}
	}
}

func TestKubernetesUnhardenedFlagged(t *testing.T) {
	// A container with no securityContext now yields the missing-hardening findings (the comprehensive
	// KSV/CIS posture that matches Trivy/kube-bench); the earlier low-FP "stay quiet" policy was
	// intentionally replaced so Synapse is not weaker than comprehensive scanners on IaC coverage.
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: plain
spec:
  containers:
    - name: app
      image: myapp:1.0
`
	got := ruleIDs(scan(t, map[string]string{"pod.yaml": manifest}))
	for _, want := range []string{
		"kubernetes-no-run-as-non-root", "kubernetes-no-priv-escalation-disabled",
		"kubernetes-no-read-only-root-fs", "kubernetes-caps-not-dropped",
		"kubernetes-no-seccomp", "kubernetes-no-cpu-limit", "kubernetes-no-memory-limit",
		"kubernetes-no-run-as-user",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("unhardened container must flag %q, got %v", want, keys(got))
		}
	}
}

func TestKubernetesRulePackAdditions(t *testing.T) {
	files := map[string]string{
		"rbac.yaml": `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: unsafe
rules:
- apiGroups: ["*"]
  resources: ["pods"]
  verbs: ["bind"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin
roleRef:
  kind: ClusterRole
  name: cluster-admin
`,
		"secrets.yaml": `apiVersion: v1
kind: Secret
metadata:
  name: api
stringData:
  token: literal
---
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  serviceAccountName: default
  containers:
  - name: app
    image: app:1
    env:
    - name: API_TOKEN
      value: literal
`,
		"ingress.yaml": `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
spec:
  tls:
  - hosts: [app.example.test]
`,
	}
	got := ruleIDs(scan(t, files))
	for _, want := range []string{
		"kubernetes-rbac-wildcard-permissions", "kubernetes-rbac-escalation-verbs",
		"kubernetes-rbac-cluster-admin-binding", "kubernetes-default-service-account",
		"kubernetes-secret-in-env", "kubernetes-secret-in-manifest", "kubernetes-ingress-tls-no-secret",
		"kubernetes-namespace-no-network-policy",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("expected rule %q, got %v", want, keys(got))
		}
	}
	if _, bad := got["kubernetes-ingress-no-tls"]; bad {
		t.Error("Ingress with a TLS entry must not trigger no-tls")
	}
}

func TestKubernetesNetworkPolicyNamespaceCoverage(t *testing.T) {
	files := map[string]string{
		"workloads.yaml": `apiVersion: v1
kind: Pod
metadata:
  name: one
  namespace: protected
spec:
  serviceAccountName: app
  containers:
  - name: app
    image: app:1
---
apiVersion: v1
kind: Pod
metadata:
  name: two
  namespace: unprotected
spec:
  serviceAccountName: app
  containers:
  - name: app
    image: app:1
`,
		"policy.yaml": `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: protected
spec:
  podSelector: {}
`,
	}
	var count int
	for _, finding := range scan(t, files) {
		if finding.RuleID == "kubernetes-namespace-no-network-policy" {
			count++
			if finding.Resource != "Pod/two" {
				t.Errorf("policy finding must identify unprotected workload, got %q", finding.Resource)
			}
		}
	}
	if count != 1 {
		t.Errorf("expected one unprotected-namespace finding, got %d", count)
	}
}

func TestKubernetesSecretReferenceAndIngressTLSAreCompliant(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  serviceAccountName: app
  containers:
  - name: app
    image: app:1
    env:
    - name: API_TOKEN
      valueFrom:
        secretKeyRef:
          name: api
          key: token
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
spec:
  tls:
  - secretName: app-tls
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: prod
spec:
  podSelector: {}
`
	got := ruleIDs(scan(t, map[string]string{"manifest.yaml": manifest}))
	for _, rule := range []string{"kubernetes-secret-in-env", "kubernetes-ingress-no-tls", "kubernetes-ingress-tls-no-secret", "kubernetes-namespace-no-network-policy"} {
		if _, bad := got[rule]; bad {
			t.Errorf("compliant manifest must not trigger %q", rule)
		}
	}
}

func TestNonKubernetesYAMLSkipped(t *testing.T) {
	// A CI/compose YAML with no apiVersion+kind must not be parsed as a manifest. The file IS a GitHub Actions
	// workflow, so the Actions rules legitimately apply to it; what must not happen is a Kubernetes rule firing.
	ci := "jobs:\n  build:\n    steps:\n      - run: make\n"
	for _, f := range scan(t, map[string]string{".github/workflows/ci.yml": ci}) {
		if strings.HasPrefix(f.RuleID, "kubernetes-") {
			t.Errorf("non-Kubernetes YAML must not be parsed as a manifest, got %+v", f)
		}
	}
	// A CI YAML outside .github/workflows/ is neither a manifest nor a workflow: nothing at all.
	if got := scan(t, map[string]string{"ci/pipeline.yml": ci}); len(got) != 0 {
		t.Errorf("a non-workflow, non-manifest YAML must yield no findings, got %+v", got)
	}
}

func TestMultiDocYAML(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: a
spec:
  containers:
    - name: c
      image: x:1
      securityContext:
        privileged: true
---
apiVersion: v1
kind: Pod
metadata:
  name: b
spec:
  hostPID: true
  containers:
    - name: c
      image: x:1
`
	got := scan(t, map[string]string{"multi.yaml": manifest})
	rules := ruleIDs(got)
	if _, ok := rules["kubernetes-privileged"]; !ok {
		t.Error("first doc's privileged container must be flagged")
	}
	if _, ok := rules["kubernetes-host-pid"]; !ok {
		t.Error("second doc's hostPID must be flagged")
	}
}

func TestSkipsVendorDir(t *testing.T) {
	df := "FROM ubuntu\nRUN echo hi\n"
	got := scan(t, map[string]string{"vendor/some/Dockerfile": df, "node_modules/x/Dockerfile": df})
	if len(got) != 0 {
		t.Errorf("Dockerfiles under vendored dirs must be skipped, got %+v", got)
	}
}

func TestScanIgnoresSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on windows")
	}
	root := t.TempDir()
	// An insecure Dockerfile OUTSIDE the scanned root.
	outside := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(outside, []byte("FROM ubuntu:latest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A symlink inside the root pointing at it must not be followed.
	if err := os.Symlink(outside, filepath.Join(root, "Dockerfile")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	got, err := New().ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigs: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("a symlink out of the workspace must not be scanned, got %+v", got)
	}
}

func TestContextCancelled(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM ubuntu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().ScanConfigs(ctx, root); err == nil {
		t.Error("a cancelled context must surface an error, not a silent empty result")
	}
}

func TestDeeplyNestedYAMLIsSkippedNotCrash(t *testing.T) {
	// A crafted manifest that passes the looksKubernetes pre-filter and is small on disk but nests flow
	// collections far deeper than any real manifest. It must be skipped (returns cleanly), never overflow
	// the yaml.v3 parser stack (an unrecoverable fatal).
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Pod\nx: ")
	for i := 0; i < 100000; i++ {
		b.WriteByte('[')
	}
	got := scan(t, map[string]string{"bomb.yaml": b.String()})
	if len(got) != 0 {
		t.Errorf("a pathologically deep document must be skipped, got %+v", got)
	}
}

func TestNormalNestingStillScans(t *testing.T) {
	// Sanity: the depth guard must not reject a manifest with ordinary flow style.
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: flowy
spec:
  containers:
    - {name: app, image: "x:1", securityContext: {privileged: true}}
`
	if got := ruleIDs(scan(t, map[string]string{"pod.yaml": manifest})); got["kubernetes-privileged"].RuleID == "" {
		t.Error("ordinary flow-style manifest must still be scanned and flagged")
	}
}

func TestUntrustedValuesAreClipped(t *testing.T) {
	long := strings.Repeat("A", 5000)
	manifest := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + long +
		"\nspec:\n  volumes:\n    - name: v\n      hostPath:\n        path: /" + long + "\n"
	got := scan(t, map[string]string{"pod.yaml": manifest})
	for _, f := range got {
		if len(f.Resource) > maxValueLen*3 { // Kind + '/' + clipped name, all bounded
			t.Errorf("Resource not clipped: %d bytes", len(f.Resource))
		}
		if len(f.Description) > maxValueLen*6 {
			t.Errorf("Description embeds an unclipped value: %d bytes", len(f.Description))
		}
	}
}

func keys(m map[string]ports.MisconfigRawFinding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// A Service, a Secret or an Ingress left in the default namespace is the same scoping defect as a workload
// there. The rule used to fire on workload kinds only, which under-reported a repository's real exposure by
// roughly half: checkov found 23 of these where this engine found 10.
func TestKubernetesDefaultNamespaceCoversNonWorkloadKinds(t *testing.T) {
	manifest := `apiVersion: v1
kind: Service
metadata:
  name: api
spec:
  ports:
    - port: 80
---
apiVersion: v1
kind: Secret
metadata:
  name: creds
stringData:
  note: placeholder
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
spec:
  rules: []
---
apiVersion: v1
kind: Namespace
metadata:
  name: prod
`
	var kinds []string
	for _, f := range scan(t, map[string]string{"manifests.yaml": manifest}) {
		if f.RuleID == "kubernetes-default-namespace" {
			kinds = append(kinds, f.Resource)
		}
	}
	if len(kinds) != 3 {
		t.Errorf("expected the Service, Secret and Ingress to be flagged, got %v", kinds)
	}
	// Namespace itself is cluster-scoped, so it must never be flagged for lacking a namespace.
	for _, k := range kinds {
		if strings.HasPrefix(k, "Namespace/") {
			t.Errorf("a cluster-scoped kind must not be flagged: %s", k)
		}
	}
}

// A resource in an explicit namespace is clean, including the non-workload kinds the rule now covers.
func TestKubernetesDefaultNamespaceQuietWhenNamespaced(t *testing.T) {
	manifest := `apiVersion: v1
kind: Service
metadata:
  name: api
  namespace: prod
spec:
  ports:
    - port: 80
`
	for _, f := range scan(t, map[string]string{"svc.yaml": manifest}) {
		if f.RuleID == "kubernetes-default-namespace" {
			t.Errorf("a namespaced Service must not be flagged: %+v", f)
		}
	}
}

// Resource REQUESTS are what the scheduler reserves, a digest is what makes an image immutable, and a
// Secret in the environment is readable through /proc. Each is a defect the limit / tag / literal-secret
// rules do not cover, and checkov reports all three where this engine reported none.
func TestKubernetesRequestsDigestAndSecretEnv(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: myapp:1.0
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: app-credentials
                  key: password
`
	got := map[string]bool{}
	for _, f := range scan(t, map[string]string{"deploy.yaml": manifest}) {
		got[f.RuleID] = true
	}
	for _, id := range []string{"kubernetes-no-cpu-request", "kubernetes-no-memory-request",
		"kubernetes-image-no-digest", "kubernetes-secret-env-var"} {
		if !got[id] {
			t.Errorf("expected %s to fire", id)
		}
	}
	// Limits ARE set here, so the limit rules must stay quiet: requests and limits are separate defects.
	for _, id := range []string{"kubernetes-no-cpu-limit", "kubernetes-no-memory-limit"} {
		if got[id] {
			t.Errorf("%s must not fire when the limit is set", id)
		}
	}
}

// envFrom.secretRef injects every key of a Secret at once, so it is the same defect as a single
// secretKeyRef and must be detected too.
func TestKubernetesSecretEnvFromRef(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  containers:
    - name: app
      image: myapp:1.0@sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
      envFrom:
        - secretRef:
            name: app-credentials
`
	found := false
	for _, f := range scan(t, map[string]string{"pod.yaml": manifest}) {
		if f.RuleID == "kubernetes-secret-env-var" {
			found = true
		}
	}
	if !found {
		t.Error("expected kubernetes-secret-env-var to fire on envFrom.secretRef")
	}
}

// A ConfigMap is unencrypted in etcd and readable by every workload that can read ConfigMaps in the
// namespace, so a credential there is worse off than in a Secret. Trivy reports 23 of these on the estate
// where this engine reported none, because the rule only looked at Secret.
func TestKubernetesConfigMapCredential(t *testing.T) {
	manifest := `apiVersion: v1
kind: ConfigMap
metadata:
  name: app
  namespace: prod
data:
  LOG_LEVEL: info
  DB_PASSWORD: s3cr3t-value-here
`
	if _, ok := ruleIDs(scan(t, map[string]string{"cm.yaml": manifest}))["kubernetes-configmap-credential"]; !ok {
		t.Error("expected a credential in a ConfigMap to be flagged")
	}
}

// A credential-named key whose value points at where the credential lives is configuration, not the
// credential. Flagging those would put a finding on every correctly written ConfigMap.
func TestKubernetesConfigMapReferenceIsNotACredential(t *testing.T) {
	manifest := `apiVersion: v1
kind: ConfigMap
metadata:
  name: app
  namespace: prod
data:
  DB_PASSWORD_FILE: /etc/creds/password
  API_TOKEN: ${TOKEN_FROM_VAULT}
  CLIENT_SECRET: ""
`
	if f, bad := ruleIDs(scan(t, map[string]string{"cm.yaml": manifest}))["kubernetes-configmap-credential"]; bad {
		t.Errorf("a path, a template reference and an empty value are not credentials: %+v", f)
	}
}

// A Helm chart that refuses to render contributes no findings, and the caller must be able to tell that apart
// from a chart with nothing wrong. On one live repository 112 of 126 charts refused to render and the report
// said nothing, so every one of those applications read as clean.
func TestHelmRenderFailureIsReported(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	root := t.TempDir()
	// A chart that declares a dependency it does not vendor: helm template refuses, which is the single most
	// common failure on a real umbrella chart.
	chart := filepath.Join(root, "app")
	if err := os.MkdirAll(filepath.Join(chart, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: app\nversion: 0.1.0\ndependencies:\n  - name: webapp\n    version: 1.0.0\n    repository: https://example.invalid/charts\n",
		"values.yaml":           "replicaCount: 1\n",
		"templates/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: app:1\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(chart, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := New().WithHelmDirect().ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigsReport: %v", err)
	}
	if report.UnrenderedCharts != 1 {
		t.Fatalf("an unrenderable chart must be counted, got %d", report.UnrenderedCharts)
	}
	if len(report.ChartRenderReasons) == 0 || !strings.Contains(report.ChartRenderReasons[0], "dependency") {
		t.Errorf("the reason must name the missing dependency so a reader can fix it, got %v", report.ChartRenderReasons)
	}
}

// A chart that renders is not reported as unrenderable, or the warning becomes noise on every repository.
func TestHelmRenderSuccessReportsNoFailure(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	root := t.TempDir()
	chart := filepath.Join(root, "app")
	if err := os.MkdirAll(filepath.Join(chart, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: app\nversion: 0.1.0\n",
		"values.yaml":           "image: app:1\n",
		"templates/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n  namespace: prod\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: {{ .Values.image }}\n",
	} {
		if err := os.WriteFile(filepath.Join(chart, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := New().WithHelmDirect().ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigsReport: %v", err)
	}
	if report.UnrenderedCharts != 0 {
		t.Errorf("a chart that renders must not be counted as unrenderable: %v", report.ChartRenderReasons)
	}
	if len(report.Findings) == 0 {
		t.Error("the rendered chart's Deployment must still produce findings")
	}
}

// A mutable tag plus a cached image means nobody can say what is running: the kubelet keeps whatever it pulled
// first and the tag has since moved. Pinning by digest makes IfNotPresent correct, so the rule is conditional
// rather than the unconditional "always pull" check other scanners ship.
func TestKubernetesImagePullPolicyOnlyWhenTagIsMutable(t *testing.T) {
	cached := `apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  containers:
    - name: app
      image: app:1.0
      imagePullPolicy: IfNotPresent
`
	if _, ok := ruleIDs(scan(t, map[string]string{"a.yaml": cached}))["kubernetes-image-pull-policy-cached"]; !ok {
		t.Error("a tag-referenced image with a caching pull policy must be flagged")
	}

	// Digest-pinned: IfNotPresent is the correct setting and must not be flagged.
	pinned := `apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  containers:
    - name: app
      image: app:1.0@sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
      imagePullPolicy: IfNotPresent
`
	if f, bad := ruleIDs(scan(t, map[string]string{"b.yaml": pinned}))["kubernetes-image-pull-policy-cached"]; bad {
		t.Errorf("a digest-pinned image makes IfNotPresent correct: %+v", f)
	}

	// imagePullPolicy: Always is fine even on a mutable tag.
	always := `apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  containers:
    - name: app
      image: app:1.0
      imagePullPolicy: Always
`
	if _, bad := ruleIDs(scan(t, map[string]string{"c.yaml": always}))["kubernetes-image-pull-policy-cached"]; bad {
		t.Error("imagePullPolicy: Always must not be flagged")
	}
}

// A Helm LIBRARY chart ships template helpers for other charts and declares no resources of its own, so
// `helm template` refusing it is correct. Counting it as a chart the scan could not cover reported a coverage
// gap that does not exist: it accounted for 2 of the warnings on a live chart repository.
func TestHelmLibraryChartIsNotACoverageGap(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	root := t.TempDir()
	chart := filepath.Join(root, "common")
	if err := os.MkdirAll(filepath.Join(chart, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"Chart.yaml":             "apiVersion: v2\nname: common\nversion: 1.0.0\ntype: library\n",
		"values.yaml":            "{}\n",
		"templates/_helpers.tpl": "{{- define \"common.name\" -}}app{{- end -}}\n",
	} {
		if err := os.WriteFile(filepath.Join(chart, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := New().WithHelmDirect().ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigsReport: %v", err)
	}
	if report.UnrenderedCharts != 0 {
		t.Errorf("a library chart is not installable by design and must not count as a gap: %v", report.ChartRenderReasons)
	}
}

// A workload with no liveness probe is never restarted when it wedges, and with no readiness probe its Service
// routes traffic before it can serve. Checkov reports 224 of these across the estate where this engine had no
// rule at all.
func TestKubernetesProbesAndLowUID(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: myapp:1.0@sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
          securityContext:
            runAsUser: 1000
`
	got := ruleIDs(scan(t, map[string]string{"deploy.yaml": manifest}))
	for _, id := range []string{"kubernetes-no-liveness-probe", "kubernetes-no-readiness-probe", "kubernetes-low-run-as-user"} {
		if _, ok := got[id]; !ok {
			t.Errorf("expected %s to fire, got %v", id, keys(got))
		}
	}
	// runAsUser IS set, so the absent-runAsUser rule must stay quiet: the two describe different defects.
	if _, bad := got["kubernetes-no-run-as-user"]; bad {
		t.Error("an explicit runAsUser must not also trigger the missing-runAsUser rule")
	}
}

// Declared probes and a high UID are the correct configuration and must be quiet, or every hardened workload
// collects three findings it cannot act on.
func TestKubernetesProbesAndHighUIDAreQuiet(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: myapp:1.0@sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            exec:
              command: ["/bin/ready"]
          securityContext:
            runAsUser: 10001
`
	got := ruleIDs(scan(t, map[string]string{"deploy.yaml": manifest}))
	for _, id := range []string{"kubernetes-no-liveness-probe", "kubernetes-no-readiness-probe", "kubernetes-low-run-as-user"} {
		if _, bad := got[id]; bad {
			t.Errorf("%s must not fire on a correctly configured container", id)
		}
	}
}

// runAsUser: 0 is explicit root, which kubernetes-run-as-root already reports at a higher severity. The low-UID
// rule must not pile a second finding onto the same line.
func TestKubernetesLowUIDDoesNotDoubleReportRoot(t *testing.T) {
	manifest := `apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  containers:
    - name: app
      image: app:1.0@sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
      securityContext:
        runAsUser: 0
`
	got := ruleIDs(scan(t, map[string]string{"pod.yaml": manifest}))
	if _, bad := got["kubernetes-low-run-as-user"]; bad {
		t.Error("explicit root is reported by kubernetes-run-as-root; the low-UID rule must not double-report it")
	}
	if _, ok := got["kubernetes-run-as-root"]; !ok {
		t.Error("explicit root must still be reported")
	}
}

func TestReadHelmLibraryChartBound(t *testing.T) {
	const metadata = "type: library\n"
	for _, size := range []int{maxChartMetadataBytes, maxChartMetadataBytes + 256} {
		input := strings.NewReader(metadata + strings.Repeat(" ", size-len(metadata)))
		library, err := ReadHelmLibraryChart(input)
		consumed := size - input.Len()
		if err != nil || library != (size <= maxChartMetadataBytes) || consumed != min(size, maxChartMetadataBytes+1) {
			t.Errorf("%d bytes: library=%t, read=%d, err=%v", size, library, consumed, err)
		}
	}
	if library, err := ReadHelmLibraryChart(iotest.ErrReader(os.ErrPermission)); library || !errors.Is(err, os.ErrPermission) {
		t.Errorf("read error: library=%t, err=%v", library, err)
	}
}
