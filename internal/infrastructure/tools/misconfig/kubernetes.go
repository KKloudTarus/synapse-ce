package misconfig

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// dangerousCaps are Linux capabilities that grant broad host control; adding any of them (or ALL)
// effectively removes the container boundary.
var dangerousCaps = set("ALL", "SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE",
	"SYS_MODULE", "SYS_BOOT", "DAC_READ_SEARCH", "SYS_RAWIO")

// runtimeDefaultCaps is the capability set containerd and Docker grant every container without being asked.
// Adding one of these back after a `drop: [ALL]` is the hardening pattern an upstream chart is written with,
// not a privilege the workload gains, so re-listing one grants nothing and is not a finding.
//
// Source: https://github.com/containerd/containerd/blob/main/oci/spec.go (defaultUnixCaps)
var runtimeDefaultCaps = set("AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL",
	"MKNOD", "NET_BIND_SERVICE", "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT")

// addedCapabilityBeyondDefault returns the first added capability that grants something the runtime does not
// already hand every container, and that kubernetes-dangerous-capability does not already report. The two
// rules never fire on the same capability, so a SYS_ADMIN container is one finding and not two.
func addedCapabilityBeyondDefault(added []string) (string, bool) {
	for _, capName := range added {
		name := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capName)), "CAP_")))
		if name == "" || dangerousCaps[name] || runtimeDefaultCaps[name] {
			continue
		}
		return capName, true
	}
	return "", false
}

// ingressSnippetAnnotation returns the first Ingress annotation whose key names an NGINX configuration
// snippet. A snippet is raw nginx configuration the Ingress author supplies, and the controller renders it
// into the shared config with the controller's own privileges, which is CVE-2021-25742: an author who can
// create an Ingress in any namespace can read the controller's service-account token and every TLS secret
// the cluster holds.
func ingressSnippetAnnotation(doc k8sDoc) (string, bool) {
	keys := make([]string, 0, len(doc.Metadata.Annotations))
	for key := range doc.Metadata.Annotations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.Contains(strings.ToLower(key), "snippet") {
			return key, true
		}
	}
	return "", false
}

// maxNestDepth bounds YAML flow-collection nesting before we decode. yaml.v3 has no recursion-depth
// limit, so a deeply-nested untrusted document (e.g. millions of '[') can overflow the parser's stack –
// a FATAL error that recover() cannot catch. Real manifests nest < ~30 deep; 200 is generous headroom.
const maxNestDepth = 200

// maxLocatorDepth bounds the best-effort line locator's recursion (defense-in-depth; the pre-decode
// depth guard already keeps trees shallow).
const maxLocatorDepth = 1000

// k8sDoc is the slice of a Kubernetes object we inspect. A workload (Deployment, StatefulSet, ...) nests
// the pod under spec.template.spec; a bare Pod uses spec directly – podSpec() resolves both.
type k8sDoc struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name        string            `yaml:"name"`
		Namespace   string            `yaml:"namespace"`
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec                         k8sSpec           `yaml:"spec"`
	AutomountServiceAccountToken *bool             `yaml:"automountServiceAccountToken"`
	Rules                        []k8sRBACRule     `yaml:"rules"`
	RoleRef                      k8sRoleRef        `yaml:"roleRef"`
	Subjects                     []k8sSubject      `yaml:"subjects"`
	Data                         map[string]string `yaml:"data"`
	StringData                   map[string]string `yaml:"stringData"`
	// EphemeralContainers is read only from a legacy EphemeralContainers update object.
	EphemeralContainers ephemeralList `yaml:"ephemeralContainers"`
	// Template carries the pod spec on a core v1 PodTemplate (top-level template.spec).
	Template *struct {
		Spec k8sSpec `yaml:"spec"`
	} `yaml:"template"`
}

type k8sSpec struct {
	HostNetwork                  bool           `yaml:"hostNetwork"`
	HostPID                      bool           `yaml:"hostPID"`
	HostIPC                      bool           `yaml:"hostIPC"`
	AutomountServiceAccountToken *bool          `yaml:"automountServiceAccountToken"`
	ServiceAccountName           string         `yaml:"serviceAccountName"`
	ServiceAccount               string         `yaml:"serviceAccount"` // deprecated Kubernetes alias
	Containers                   []k8sContainer `yaml:"containers"`
	InitContainers               []k8sContainer `yaml:"initContainers"`
	EphemeralContainers          ephemeralList  `yaml:"ephemeralContainers"`
	Volumes                      []k8sVolume    `yaml:"volumes"`
	SecurityContext              *podSecCtx     `yaml:"securityContext"` // pod-level (inherited by containers)
	Template                     *struct {
		Spec k8sSpec `yaml:"spec"`
	} `yaml:"template"`
	JobTemplate *struct {
		Spec k8sSpec `yaml:"spec"`
	} `yaml:"jobTemplate"`
	TLS []k8sIngressTLS `yaml:"tls"`
}

type k8sRBACRule struct {
	APIGroups       []string `yaml:"apiGroups"`
	Resources       []string `yaml:"resources"`
	ResourceNames   []string `yaml:"resourceNames"`
	Verbs           []string `yaml:"verbs"`
	NonResourceURLs []string `yaml:"nonResourceURLs"`
}

// k8sSubject is one identity a binding grants its role to.
type k8sSubject struct {
	Kind      string `yaml:"kind"`
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
}

type k8sRoleRef struct {
	Kind string `yaml:"kind"`
	Name string `yaml:"name"`
}

type k8sIngressTLS struct {
	SecretName string `yaml:"secretName"`
}

// podSecCtx is the pod-level securityContext; runAsNonRoot / runAsUser / seccompProfile set here are
// inherited by every container that does not override them.
type podSecCtx struct {
	RunAsNonRoot   *bool `yaml:"runAsNonRoot"`
	RunAsUser      *int  `yaml:"runAsUser"`
	RunAsGroup     *int  `yaml:"runAsGroup"`
	SeccompProfile *struct {
		Type string `yaml:"type"`
	} `yaml:"seccompProfile"`
	WindowsOptions *k8sWindowsOptions `yaml:"windowsOptions"`
}

// k8sWindowsOptions holds the Windows user a container runs as. A container value overrides the pod value.
type k8sWindowsOptions struct {
	RunAsUserName *string `yaml:"runAsUserName"`
}

type k8sVolume struct {
	Name     string `yaml:"name"`
	HostPath *struct {
		Path string `yaml:"path"`
	} `yaml:"hostPath"`
}

type k8sContainer struct {
	Name            string     `yaml:"name"`
	Image           string     `yaml:"image"`
	SecurityContext *ctnSecCtx `yaml:"securityContext"`
	Resources       *struct {
		Limits   map[string]any `yaml:"limits"`
		Requests map[string]any `yaml:"requests"`
	} `yaml:"resources"`
	Ports []struct {
		HostPort int `yaml:"hostPort"`
	} `yaml:"ports"`
	LivenessProbe   map[string]any `yaml:"livenessProbe"`
	ReadinessProbe  map[string]any `yaml:"readinessProbe"`
	Env             []k8sEnvVar    `yaml:"env"`
	EnvFrom         []k8sEnvFrom   `yaml:"envFrom"`
	ImagePullPolicy string         `yaml:"imagePullPolicy"`
	// RestartPolicy is set only on an init container; Always makes it a sidecar that runs beside the app. It is
	// kept as a node, so a value of the wrong type does not drop the whole object.
	RestartPolicy yaml.Node `yaml:"restartPolicy"`
	// unread names the fields whose value does not have the type the API defines, such as a ${VAR} placeholder.
	unread []k8sUnreadField
}

type k8sEnvVar struct {
	Name      string        `yaml:"name"`
	Value     string        `yaml:"value"`
	ValueFrom *k8sValueFrom `yaml:"valueFrom"`
}

// k8sValueFrom is the env valueFrom source. Only secretKeyRef is modelled: it is the one source that puts
// secret material into the process environment.
type k8sValueFrom struct {
	SecretKeyRef *struct {
		Name string `yaml:"name"`
		Key  string `yaml:"key"`
	} `yaml:"secretKeyRef"`
}

// k8sEnvFrom is one envFrom entry. secretRef injects EVERY key of a Secret as an environment variable.
type k8sEnvFrom struct {
	SecretRef *struct {
		Name string `yaml:"name"`
	} `yaml:"secretRef"`
}

type ctnSecCtx struct {
	Privileged               *bool `yaml:"privileged"`
	RunAsNonRoot             *bool `yaml:"runAsNonRoot"`
	RunAsUser                *int  `yaml:"runAsUser"`
	RunAsGroup               *int  `yaml:"runAsGroup"`
	AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   *bool `yaml:"readOnlyRootFilesystem"`
	Capabilities             *struct {
		Add  []string `yaml:"add"`
		Drop []string `yaml:"drop"`
	} `yaml:"capabilities"`
	SeccompProfile *struct {
		Type string `yaml:"type"`
	} `yaml:"seccompProfile"`
	WindowsOptions *k8sWindowsOptions `yaml:"windowsOptions"`
}

// isCorePodTemplate reports whether doc is a core v1 PodTemplate, whose pod spec sits at the top-level
// template.spec rather than spec.template.spec. A custom resource sharing the kind keeps the old path.
func (d k8sDoc) isCorePodTemplate() bool {
	return d.Kind == "PodTemplate" && (d.APIVersion == "" || d.APIVersion == "v1")
}

// podSpec resolves the document's effective pod spec: core v1 PodTemplate carries it at top-level
// template.spec, while bare Pods and workload controllers carry it under spec.
func (d k8sDoc) podSpec() k8sSpec {
	if d.isCorePodTemplate() {
		if d.Template != nil {
			return d.Template.Spec
		}
		return k8sSpec{}
	}
	return d.Spec.podSpec()
}

// podSpec resolves the effective pod spec: CronJobs nest it under jobTemplate.spec.template.spec,
// other workloads use template.spec, and a bare Pod uses spec directly.
func (s k8sSpec) podSpec() k8sSpec {
	if s.JobTemplate != nil {
		return s.JobTemplate.Spec.podSpec()
	}
	if s.Template != nil {
		return s.Template.Spec
	}
	return s
}

type k8sWorkloadFact struct {
	namespace string
	file      string
	line      int
	location  string // ports.MisconfigLocation* for a rendered document; empty for a file scanned as written
	rendered  string // ports.MisconfigRawFinding.Rendered for a rendered document; empty otherwise
	resource  string
	listItem  string // ports.MisconfigRawFinding.ListItem
}

// k8sRoleFact records a Role or ClusterRole that grants unrestricted read access to Secrets. Whether that is
// a defect depends on who it is bound to, which lives in a different document, so the decision waits for the
// whole tree.
type k8sRoleFact struct {
	key      string // "ClusterRole/name" or "Role/namespace/name": the identity a binding's roleRef names
	resource string
}

// k8sBindingFact records a binding and the role it names, so a binding can be judged against the role's
// rules once both have been read.
type k8sBindingFact struct {
	roleKey  string
	subjects []string // the subject kinds the binding grants to
	file     string
	line     int
	location string // ports.MisconfigLocation* for a rendered document; empty for a file scanned as written
	rendered string // ports.MisconfigRawFinding.Rendered for a rendered document; empty otherwise
	resource string
	listItem string // ports.MisconfigRawFinding.ListItem
	roleName string
}

type k8sScanResult struct {
	findings         []ports.MisconfigRawFinding
	workloads        []k8sWorkloadFact
	policyNamespaces map[string]struct{}
	secretReaders    map[string]k8sRoleFact
	bindings         []k8sBindingFact
	// chartRenderFailures counts Helm charts that refused to render, and chartRenderReasons carries the
	// distinct reasons. A chart that will not render is not a chart with no findings.
	chartRenderFailures int
	chartRenderReasons  []string
	// unprocessed names each chart that did not render, by directory, with its reason.
	unprocessed []ports.MisconfigUnprocessedInput
	// partialLists names each file with a workload, an RBAC object or a List item that could not be read.
	partialLists []string
	// unfinished names each file with an object that ran out of steps, so that object was not checked.
	unfinished []string
	// unevaluated names each container field that could not be read, as "file:line: field".
	unevaluated []string
}

// scanKubernetes decodes every YAML document in data and returns findings plus namespace facts. Best-effort:
// a document that decodes but does not fit our shape (or has no kind) is skipped and later documents are
// still scanned; a YAML *stream* syntax error halts parsing of the rest of THIS file (prior results are
// kept), because yaml.v3 cannot reliably resume mid-stream. Either way the overall scan never fails.
// k8sOrigin resolves a rendered document back to the file that declared it, and to a line INSIDE that file.
// A kustomize or Helm render merges many manifests into one stream, so without this every finding from the
// render carries the aggregator's path, which is the one path a reader cannot open to fix anything. The line
// matters just as much: a position in the render stream is a line the source file usually does not have, so
// a remapped document must be given a line of its own rather than keep the stream's. An empty path means the
// document was not remapped; a zero line with a path means the file is right and the position is not
// resolvable, which the caller reads as line 1. nil means the caller scanned a single file and rel is already
// right.
type k8sOrigin func(doc k8sDoc) (string, int)

// k8sFieldOrigin resolves ONE finding on a rendered document to the authored file and line that supplied the
// reported field. renderLine is the line the rule computed inside the render stream, and rule and resource are
// the finding's ID and resource. It returns the file, the line inside that file and a ports.MisconfigLocation*
// value.
type k8sFieldOrigin func(doc k8sDoc, docNode *yaml.Node, renderLine int, rule, resource string) (string, int, string)

func scanKubernetes(ctx context.Context, rel string, data []byte) k8sScanResult {
	return scanKubernetesFrom(ctx, rel, data, nil)
}

func scanKubernetesFrom(ctx context.Context, rel string, data []byte, origin k8sOrigin) k8sScanResult {
	return scanKubernetesAttributed(ctx, rel, data, origin, nil)
}

// scanKubernetesAttributed is scanKubernetesFrom with a per-finding field resolver for rendered documents. It
// stops early when ctx is done, so the caller must check ctx before it uses the result. An object that runs out of
// steps gives no findings and its file is named in unfinished. The other objects of the file keep theirs.
func scanKubernetesAttributed(ctx context.Context, rel string, data []byte, origin k8sOrigin, fields k8sFieldOrigin) k8sScanResult {
	out := k8sScanResult{policyNamespaces: make(map[string]struct{}), secretReaders: make(map[string]k8sRoleFact)}
	// Refuse pathologically deep documents BEFORE decoding: yaml.v3 recurses per nesting level with no
	// depth cap, so a crafted deep document would overflow the goroutine stack (an unrecoverable fatal),
	// not merely return an error. This keeps a malformed file a per-file skip, per the port contract.
	if tooDeepYAML(data) {
		return out
	}
	steps := newNodeSteps(ctx, len(data))
	complete := true
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for ctx.Err() == nil {
		var node yaml.Node
		if dec.Decode(&node) != nil {
			break // the end of the stream, or a syntax error: stop this file, keep prior findings
		}
		all := eachK8sObject(steps, &node, func(object k8sObject) {
			out.addObject(steps, rel, object, origin, fields)
		})
		complete = complete && all
	}
	switch {
	case steps.over:
		out.unfinished = []string{rel}
	case !complete:
		out.partialLists = []string{rel}
	}
	return out
}

// addObject checks one object and records the facts the cross-object rules read.
func (out *k8sScanResult) addObject(steps *nodeSteps, rel string, object k8sObject, origin k8sOrigin, fields k8sFieldOrigin) {
	doc, node := object.doc, object.node
	docRel := rel
	// docLine > 0 marks a REMAPPED document: the position every rule computed belongs to the render
	// stream, not to the file the finding now names, so it is replaced by one the named file has.
	docLine := 0
	if origin != nil {
		if from, line := origin(doc); from != "" {
			docRel = from
			docLine = line
			if docLine <= 0 {
				docLine = 1
			}
		}
	}
	found := checkK8sDoc(steps, docRel, doc, node)
	namespace := k8sNamespace(doc.Metadata.Namespace)
	rendered := ""
	if fields != nil {
		rendered = rel + "|" + namespace
	}
	switch {
	case fields != nil:
		for i := range found {
			found[i].File, found[i].Line, found[i].Location = fields(doc, node, found[i].Line, found[i].RuleID, found[i].Resource)
			found[i].Rendered = rendered
		}
	case docLine > 0:
		for i := range found {
			found[i].Line = docLine
		}
	}
	if steps.spent() {
		return // the lines of these findings were not all looked up
	}
	for i := range found {
		found[i].ListItem = object.item
	}
	out.findings = append(out.findings, found...)
	for _, u := range unreadContainerFields(doc) {
		file, line := docRel, u.line
		switch {
		case fields != nil:
			file, line, _ = fields(doc, node, cmp.Or(u.line, firstKeyLine(steps, node, "kind")), "", "")
		case docLine > 0:
			line = docLine
		}
		out.unevaluated = append(out.unevaluated, fmt.Sprintf("%s:%d: %s (not evaluated)", file, line, u.path))
	}
	if isWorkloadKind(doc.Kind) {
		resource := clip(doc.Kind)
		if doc.Metadata.Name != "" {
			resource += "/" + clip(doc.Metadata.Name)
		}
		fact := k8sWorkloadFact{namespace: namespace, file: docRel, line: k8sLine(steps, docLine, node, "kind"), rendered: rendered, resource: resource, listItem: object.item}
		if fields != nil {
			fact.file, fact.line, fact.location = fields(doc, node, firstKeyLine(steps, node, "kind"), "", "")
		}
		out.workloads = append(out.workloads, fact)
	}
	if doc.Kind == "NetworkPolicy" {
		out.policyNamespaces[namespace] = struct{}{}
	}
	if isRBACRoleKind(doc.Kind) && rbacReadsEverySecret(doc.Rules) {
		out.secretReaders[roleFactKey(doc.Kind, namespace, doc.Metadata.Name)] = k8sRoleFact{
			key:      roleFactKey(doc.Kind, namespace, doc.Metadata.Name),
			resource: clip(doc.Kind) + "/" + clip(doc.Metadata.Name),
		}
	}
	if isRBACBindingKind(doc.Kind) {
		fact := k8sBindingFact{
			roleKey:  roleFactKey(doc.RoleRef.Kind, namespace, doc.RoleRef.Name),
			subjects: subjectKinds(doc.Subjects),
			file:     docRel,
			line:     k8sLine(steps, docLine, node, "roleRef"),
			rendered: rendered,
			resource: resourceName(doc),
			listItem: object.item,
			roleName: clip(doc.RoleRef.Kind) + "/" + clip(doc.RoleRef.Name),
		}
		if fields != nil {
			fact.file, fact.line, fact.location = fields(doc, node, firstKeyLine(steps, node, "roleRef"), "", "")
		}
		if steps.spent() {
			return
		}
		out.bindings = append(out.bindings, fact)
	}
}

// roleFactKey identifies a role the way a binding's roleRef does. A ClusterRole is cluster-scoped, so its
// name alone identifies it; a Role only exists inside its namespace.
func roleFactKey(kind, namespace, name string) string {
	if kind == "ClusterRole" {
		return "ClusterRole/" + name
	}
	return "Role/" + namespace + "/" + name
}

// subjectKinds returns the kinds a binding grants to, which is what decides whether a workload identity gets
// the permission or a human administrator does.
func subjectKinds(subjects []k8sSubject) []string {
	out := make([]string, 0, len(subjects))
	for _, subject := range subjects {
		kind := strings.TrimSpace(subject.Kind)
		if kind != "" && !slices.Contains(out, kind) {
			out = append(out, kind)
		}
	}
	return out
}

func resourceName(doc k8sDoc) string {
	res := clip(doc.Kind)
	if doc.Metadata.Name != "" {
		res += "/" + clip(doc.Metadata.Name)
	}
	return res
}

func k8sNamespace(namespace string) string {
	if strings.TrimSpace(namespace) == "" {
		return "default"
	}
	return namespace
}

func mergeK8sScanResult(dst *k8sScanResult, src k8sScanResult) {
	dst.findings = append(dst.findings, src.findings...)
	dst.workloads = append(dst.workloads, src.workloads...)
	dst.chartRenderFailures += src.chartRenderFailures
	dst.unprocessed = appendUnprocessed(dst.unprocessed, src.unprocessed...)
	dst.partialLists = append(dst.partialLists, src.partialLists...)
	dst.unfinished = append(dst.unfinished, src.unfinished...)
	dst.unevaluated = append(dst.unevaluated, src.unevaluated...)
	for _, reason := range src.chartRenderReasons {
		if !slices.Contains(dst.chartRenderReasons, reason) {
			dst.chartRenderReasons = append(dst.chartRenderReasons, reason)
		}
	}
	if dst.policyNamespaces == nil {
		dst.policyNamespaces = make(map[string]struct{})
	}
	for namespace := range src.policyNamespaces {
		dst.policyNamespaces[namespace] = struct{}{}
	}
	if dst.secretReaders == nil {
		dst.secretReaders = make(map[string]k8sRoleFact)
	}
	for key, fact := range src.secretReaders {
		dst.secretReaders[key] = fact
	}
	dst.bindings = append(dst.bindings, src.bindings...)
}

// secretReaderFindings judges each binding against the roles the whole tree declared. A Role granting read
// access to every Secret is only a defect once something is bound to it, and it matters most when that
// something is a workload identity: a ServiceAccount token sits in a pod, so any container escape or
// application flaw reads every Secret in scope, where a human subject at least authenticates first.
func secretReaderFindings(result k8sScanResult) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	seen := make(map[string]struct{})
	for _, binding := range result.bindings {
		role, ok := result.secretReaders[binding.roleKey]
		if !ok {
			continue
		}
		if !slices.ContainsFunc(binding.subjects, func(kind string) bool {
			return kind == "ServiceAccount" || kind == "Node"
		}) {
			continue
		}
		key := binding.file + "|" + binding.resource + "|" + binding.listItem
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ports.MisconfigRawFinding{
			File: binding.file, Line: binding.line, Location: binding.location, Rendered: binding.rendered, RuleID: "kubernetes-rbac-read-all-secrets",
			Title:    "Binding lets a workload identity read every Secret",
			Severity: shared.SeverityHigh, Resource: binding.resource, ListItem: binding.listItem,
			Description: "The binding grants " + role.resource + " to a ServiceAccount or Node, and that role reads Secrets with no resourceNames, so the holder reads every Secret in scope: database passwords, TLS keys and other services' tokens. The token sits in a pod, so one application flaw is enough to collect them. List the Secrets the workload needs in resourceNames, or bind a Role scoped to its own namespace.",
		})
	}
	return out
}

func networkPolicyFindings(result k8sScanResult) []ports.MisconfigRawFinding {
	seen := make(map[string]struct{})
	var out []ports.MisconfigRawFinding
	for _, workload := range result.workloads {
		if _, ok := result.policyNamespaces[workload.namespace]; ok {
			continue
		}
		if _, ok := seen[workload.namespace]; ok {
			continue
		}
		seen[workload.namespace] = struct{}{}
		out = append(out, ports.MisconfigRawFinding{
			File: workload.file, Line: workload.line, Location: workload.location, Rendered: workload.rendered, RuleID: "kubernetes-namespace-no-network-policy",
			Title: "Namespace has no NetworkPolicy", Severity: shared.SeverityLow, Resource: workload.resource, ListItem: workload.listItem,
			Description: "No NetworkPolicy manifest declares coverage for namespace " + clip(workload.namespace) + ". Add a default-deny policy and explicit traffic rules for this workload namespace.",
		})
	}
	return out
}

func checkK8sDoc(steps *nodeSteps, rel string, doc k8sDoc, node *yaml.Node) []ports.MisconfigRawFinding {
	spec := doc.podSpec()
	res := clip(doc.Kind)
	if doc.Metadata.Name != "" {
		res += "/" + clip(doc.Metadata.Name)
	}
	docLine := firstKeyLine(steps, node, "kind")
	var out []ports.MisconfigRawFinding
	lines := map[string]int{} // one search for each key, however many findings are on it
	add := func(rule, title, desc string, sev shared.Severity, key string) {
		line, found := lines[key]
		if !found {
			line = cmp.Or(firstKeyLine(steps, node, key), docLine)
			lines[key] = line
		}
		out = append(out, ports.MisconfigRawFinding{
			File: rel, Line: line, RuleID: rule, Title: title, Severity: sev, Resource: res, Description: desc,
		})
	}

	if isNamespacedKind(doc.Kind) && (doc.Metadata.Namespace == "" || doc.Metadata.Namespace == "default") {
		add("kubernetes-default-namespace", "Resource in the default namespace",
			"The resource has no namespace or uses \"default\", so it shares a namespace with unrelated resources and weakens RBAC and network-policy scoping. Deploy it to a dedicated namespace.",
			shared.SeverityLow, "metadata")
	}
	if isWorkloadKind(doc.Kind) && usesDefaultServiceAccount(spec) {
		add("kubernetes-default-service-account", "Workload uses the default ServiceAccount",
			"serviceAccountName is omitted or set to default, so the workload shares the namespace default identity. Create and assign a dedicated ServiceAccount with only the permissions it needs.",
			shared.SeverityLow, "serviceAccountName")
	}
	if (isWorkloadKind(doc.Kind) && (spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken)) ||
		(doc.Kind == "ServiceAccount" && (doc.AutomountServiceAccountToken == nil || *doc.AutomountServiceAccountToken)) {
		add("kubernetes-automount-sa-token", "Service-account token auto-mounted",
			"automountServiceAccountToken is not set to false, so a pod receives the API token even if it never calls the API server, widening the blast radius of a compromise. Set it to false unless API access is needed.",
			shared.SeverityLow, "automountServiceAccountToken")
	}
	if isRBACRoleKind(doc.Kind) {
		if rbacHasWildcard(doc.Rules) {
			add("kubernetes-rbac-wildcard-permissions", "RBAC rule grants wildcard permissions",
				"The RBAC rule uses a wildcard in its API groups, resources, verbs, or non-resource URLs. Replace it with the smallest explicit permission set required.", shared.SeverityHigh, "rules")
		}
		if rbacHasEscalationVerb(doc.Rules) {
			add("kubernetes-rbac-escalation-verbs", "RBAC rule grants escalation permissions",
				"The RBAC rule grants bind, escalate, or impersonate, which can be used to obtain broader privileges. Remove these verbs unless an administrator explicitly requires them.", shared.SeverityHigh, "verbs")
		}
		// An admission webhook configuration decides what the API server accepts, so write access to one is
		// write access to every future object in the cluster. It is cluster-scoped, so only a ClusterRole can
		// grant it.
		if doc.Kind == "ClusterRole" && rbacGrantsWebhookControl(doc.Rules) {
			add("kubernetes-rbac-webhook-control", "ClusterRole can rewrite admission webhooks",
				"The ClusterRole grants create, update or patch on mutating or validating webhook configurations. An admission webhook decides what the API server accepts and can rewrite every object submitted to it, so whoever holds this can inject a sidecar into any future pod, or disable the policy that would have blocked it. Remove the verb, or scope the rule to the named configurations this controller owns with resourceNames.",
				shared.SeverityHigh, "rules")
		}
	}
	if isRBACBindingKind(doc.Kind) && doc.RoleRef.Kind == "ClusterRole" && doc.RoleRef.Name == "cluster-admin" {
		add("kubernetes-rbac-cluster-admin-binding", "Binding grants cluster-admin",
			"The binding assigns the built-in cluster-admin ClusterRole, which grants unrestricted control-plane access. Bind a narrowly scoped Role or ClusterRole instead.", shared.SeverityHigh, "roleRef")
	}
	if doc.Kind == "Secret" && (len(doc.Data) != 0 || len(doc.StringData) != 0) {
		add("kubernetes-secret-in-manifest", "Secret value stored in manifest",
			"The Secret embeds data directly in a manifest, which can expose credentials through source control, reviews, and build artifacts. Reference a managed secret source or inject the value at deployment time.", shared.SeverityMedium, "data")
	}
	// A ConfigMap is not encrypted at rest and is readable by anything that can read ConfigMaps in the
	// namespace, so a credential there is worse off than the same credential in a Secret, not better.
	if doc.Kind == "ConfigMap" {
		if key, ok := configMapCredentialKey(doc); ok {
			add("kubernetes-configmap-credential", "Credential stored in a ConfigMap",
				"ConfigMap key "+clip(key)+" names a credential and carries a literal value. A ConfigMap is stored unencrypted in etcd and is readable by every workload that can read ConfigMaps in the namespace. Move the value to a Secret backed by a managed secret source.",
				shared.SeverityMedium, "data")
		}
	}
	if doc.Kind == "Ingress" {
		if key, ok := ingressSnippetAnnotation(doc); ok {
			add("kubernetes-ingress-annotation-snippet", "Ingress injects raw NGINX configuration",
				"Annotation "+clip(key)+" supplies raw NGINX configuration that the ingress controller renders into its shared config and executes with the controller's own identity. That is CVE-2021-25742: whoever can create an Ingress in any namespace can read the controller's service-account token and every TLS secret the cluster holds. Remove the snippet, and set allow-snippet-annotations=false on the controller so no manifest can reintroduce one.",
				shared.SeverityHigh, "annotations")
		}
		if len(doc.Spec.TLS) == 0 {
			add("kubernetes-ingress-no-tls", "Ingress has no TLS configuration",
				"The Ingress declares routes without a TLS entry, so clients may connect without transport encryption. Configure TLS for every hostname that serves sensitive traffic.", shared.SeverityLow, "spec")
		} else {
			for _, tls := range doc.Spec.TLS {
				if strings.TrimSpace(tls.SecretName) == "" {
					add("kubernetes-ingress-tls-no-secret", "Ingress TLS entry has no secret",
						"The Ingress TLS entry omits secretName, so the controller has no named certificate secret to use. Set secretName to the TLS certificate Secret.", shared.SeverityLow, "tls")
					break
				}
			}
		}
	}
	if spec.HostNetwork {
		add("kubernetes-host-network", "Pod shares the host network namespace",
			"hostNetwork: true lets the pod see and bind host interfaces, bypassing network policy and exposing host services. Remove hostNetwork unless the workload is a node-level agent that genuinely needs it.",
			shared.SeverityHigh, "hostNetwork")
	}
	if spec.HostPID {
		add("kubernetes-host-pid", "Pod shares the host PID namespace",
			"hostPID: true lets the pod see and signal all host processes. Remove it unless strictly required.",
			shared.SeverityHigh, "hostPID")
	}
	if spec.HostIPC {
		add("kubernetes-host-ipc", "Pod shares the host IPC namespace",
			"hostIPC: true shares host inter-process-communication with the pod, a container-escape aid. Remove it unless strictly required.",
			shared.SeverityHigh, "hostIPC")
	}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			add("kubernetes-host-path", "Volume mounts a host path",
				fmt.Sprintf("Volume %q mounts hostPath %q from the node filesystem; a compromised container can read or tamper with host files. Use a PersistentVolumeClaim or emptyDir instead.", clip(v.Name), clip(v.HostPath.Path)),
				shared.SeverityMedium, "hostPath")
		}
	}

	for _, ref := range k8sContainerRefs(steps, doc, spec, node, docLine) {
		if !steps.take(stepsPerContainer) {
			return out
		}
		c, cnode, cline := ref.container, ref.node, ref.fallback
		if c.cannotRead("") {
			continue // nothing of the entry was read
		}
		cres := res + " " + ref.class + "=" + clip(c.Name)
		sc := c.SecurityContext
		// KSV/CIS hardening: fire when a recommended secure setting is MISSING (the comprehensive
		// posture that matches Trivy/kube-bench), regardless of whether a securityContext block exists.
		out = append(out, k8sHardening(steps, rel, cnode, cres, cline, sc, c, ref.pod, ref.scope)...)
		if hasLiteralSecretEnv(c.Env) {
			out = append(out, k8sContainerFinding(steps, rel, cnode, cres, "kubernetes-secret-in-env",
				"Literal secret in environment variable", shared.SeverityMedium, "env",
				"A secret-named environment variable is assigned a literal value, which can leak through manifests, process inspection, logs, and debugging output. Load it from a Secret reference or a managed secret provider instead.", cline))
		}
		if sc == nil {
			// A container with no securityContext of its own still runs as the pod's user.
			if root, _ := rootUser(nil, ref.pod); root && !c.cannotRead(k8sRootFields...) {
				out = append(out, inheritedRootFinding(rel, cres, cline))
			}
			continue // the remaining explicit-insecure checks need a securityContext to inspect
		}
		if sc.Privileged != nil && *sc.Privileged {
			out = append(out, k8sContainerFinding(steps, rel, cnode, cres, "kubernetes-privileged",
				"Privileged container", shared.SeverityHigh, "privileged",
				"securityContext.privileged: true gives the container near-root access to the host (all devices, all capabilities). Drop privileged and grant only the specific capabilities the workload needs.", cline))
		}
		if sc.AllowPrivilegeEscalation != nil && *sc.AllowPrivilegeEscalation {
			out = append(out, k8sContainerFinding(steps, rel, cnode, cres, "kubernetes-allow-priv-escalation",
				"Privilege escalation allowed", shared.SeverityMedium, "allowPrivilegeEscalation",
				"securityContext.allowPrivilegeEscalation: true lets a process gain more privileges than its parent (e.g. via setuid). Set it to false.", cline))
		}
		root, inherited := rootUser(sc, ref.pod)
		if root && !(sc.RunAsUser != nil && *sc.RunAsUser == 0) && (c.cannotRead(k8sRootFields...) || !ref.scope.podKnown()) {
			root = false // the pod or field that was not read can overrule the others
		}
		if root && inherited {
			out = append(out, inheritedRootFinding(rel, cres, cline))
		} else if root {
			out = append(out, k8sContainerFinding(steps, rel, cnode, cres, "kubernetes-run-as-root",
				"Container runs as root", shared.SeverityMedium, "runAsUser",
				"The container is configured to run as root (runAsUser: 0 or runAsNonRoot: false). Set runAsNonRoot: true and a non-zero runAsUser.", cline))
		}
		if sc.Capabilities != nil {
			for _, capName := range sc.Capabilities.Add {
				if dangerousCaps[strings.ToUpper(strings.TrimSpace(capName))] {
					out = append(out, k8sContainerFinding(steps, rel, cnode, cres, "kubernetes-dangerous-capability",
						"Dangerous Linux capability added", shared.SeverityHigh, "capabilities",
						fmt.Sprintf("securityContext.capabilities.add includes %q, which grants broad host control and can enable container escape. Drop it and add only least-privilege capabilities.", clip(capName)), cline))
					break
				}
			}
			if extra, ok := addedCapabilityBeyondDefault(sc.Capabilities.Add); ok {
				out = append(out, k8sContainerFinding(steps, rel, cnode, cres, "kubernetes-added-capability",
					"Linux capability added beyond the runtime default", shared.SeverityMedium, "capabilities",
					fmt.Sprintf("securityContext.capabilities.add includes %q, a kernel privilege the container runtime grants no container by default, so this workload can do something to the node that its neighbours cannot. Remove it, or state in the manifest which syscall needs it.", clip(extra)), cline))
			}
		}
	}
	return out
}

// k8sHardening emits the missing-hardening findings (KSV / CIS / Pod Security baseline) for one
// container: a recommended secure setting that is absent is flagged, matching the comprehensive posture
// of scanners like Trivy and kube-bench. Pod-level runAsNonRoot / seccompProfile are inherited when the
// container does not set its own. Severities are low/medium so they never bury the explicit-insecure highs.
func k8sHardening(steps *nodeSteps, rel string, node *yaml.Node, cres string, docLine int, sc *ctnSecCtx, c k8sContainer, pod *podSecCtx, scope k8sContainerScope) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	h := func(rule, title, desc, key string, sev shared.Severity) {
		if c.cannotRead(k8sRuleFields[rule]...) {
			return // a field that was not read is not a missing one
		}
		out = append(out, k8sContainerFinding(steps, rel, node, cres, rule, title, sev, key, desc, docLine))
	}
	if !runAsNonRootEnforced(sc, pod) && scope.podKnown() {
		h("kubernetes-no-run-as-non-root", "Container may run as root",
			"Nothing enforces a non-root user (runAsNonRoot: true or a non-zero runAsUser) on the container or the pod, so it can run as UID 0. Set securityContext.runAsNonRoot: true.",
			"runAsNonRoot", shared.SeverityMedium)
	}
	if !(sc != nil && sc.AllowPrivilegeEscalation != nil && !*sc.AllowPrivilegeEscalation) {
		h("kubernetes-no-priv-escalation-disabled", "Privilege escalation not disabled",
			"allowPrivilegeEscalation is not set to false, so a process can gain more privileges than its parent (e.g. via a setuid binary). Set securityContext.allowPrivilegeEscalation: false.",
			"allowPrivilegeEscalation", shared.SeverityLow)
	}
	if !(sc != nil && sc.ReadOnlyRootFilesystem != nil && *sc.ReadOnlyRootFilesystem) {
		h("kubernetes-no-read-only-root-fs", "Writable container root filesystem",
			"readOnlyRootFilesystem is not true, so the container can write to its own filesystem (tampering, dropped tooling persists). Set securityContext.readOnlyRootFilesystem: true and mount writable paths explicitly.",
			"readOnlyRootFilesystem", shared.SeverityLow)
	}
	if !dropsAllCaps(sc) {
		h("kubernetes-caps-not-dropped", "Default Linux capabilities not dropped",
			"The container does not drop ALL capabilities (securityContext.capabilities.drop: [ALL]), so it keeps the default capability set. Drop ALL and add back only the few that are required.",
			"capabilities", shared.SeverityLow)
	}
	if !seccompEnforced(sc, pod) && scope.podKnown() {
		h("kubernetes-no-seccomp", "No seccomp profile",
			"No seccompProfile is set (RuntimeDefault or Localhost) on the container or the pod, so syscalls are unrestricted. Set seccompProfile.type: RuntimeDefault.",
			"seccompProfile", shared.SeverityLow)
	}
	// An ephemeral container may not declare resources, probes or ports (the API rejects them), so their
	// absence there is not a hardening gap: the rules that read those fields are not evaluated for it.
	fieldsAllowed := !scope.ephemeral
	cpu, mem, cpuReq, memReq := false, false, false, false
	if c.Resources != nil {
		_, cpu = c.Resources.Limits["cpu"]
		_, mem = c.Resources.Limits["memory"]
		_, cpuReq = c.Resources.Requests["cpu"]
		_, memReq = c.Resources.Requests["memory"]
	}
	if fieldsAllowed && !cpu {
		h("kubernetes-no-cpu-limit", "No CPU limit",
			"The container sets no resources.limits.cpu, so a runaway workload can starve other pods on the node. Set a CPU limit.",
			"resources", shared.SeverityLow)
	}
	if fieldsAllowed && !mem {
		h("kubernetes-no-memory-limit", "No memory limit",
			"The container sets no resources.limits.memory, so a memory leak or hostile workload can OOM the node (noisy-neighbor / DoS). Set a memory limit.",
			"resources", shared.SeverityLow)
	}
	// A request, not a limit, is what the scheduler reserves. Without one the pod lands on a node that has
	// no room for it and the kubelet evicts it first under pressure, so the two are separate defects.
	if fieldsAllowed && !cpuReq {
		h("kubernetes-no-cpu-request", "No CPU request",
			"The container sets no resources.requests.cpu, so the scheduler reserves no CPU for it and places it on any node. Set a CPU request that reflects what the workload needs.",
			"resources", shared.SeverityLow)
	}
	if fieldsAllowed && !memReq {
		h("kubernetes-no-memory-request", "No memory request",
			"The container sets no resources.requests.memory, so the scheduler reserves no memory for it and the kubelet evicts it first under node memory pressure. Set a memory request.",
			"resources", shared.SeverityLow)
	}
	// A UID under 10000 collides with a real account on many host images, so a container escape lands on an
	// existing identity with whatever the host grants it. This is the SET-but-low case; the absent case is the
	// rule below.
	if uid, ok := effectiveRunAsUser(sc, pod); ok && uid > 0 && uid < minHostSafeUID {
		h("kubernetes-low-run-as-user", "Container UID collides with host accounts",
			fmt.Sprintf("securityContext.runAsUser is %d, below %d, so it can coincide with an account that exists on the host image and inherit whatever that account is granted. Use a high, application-specific UID.", uid, minHostSafeUID),
			"runAsUser", shared.SeverityLow)
	}
	// A workload with no liveness probe is never restarted when it wedges: the process is up, serves nothing,
	// and the platform has no way to tell. With no readiness probe the Service sends traffic to a pod that has
	// not finished starting, so every deployment drops requests.
	// The API also rejects probes on a plain init container: it runs to completion before the app starts.
	// A sidecar (restartPolicy: Always) runs beside the app and takes probes, so it is still checked.
	probesAllowed := fieldsAllowed && !scope.plainInit
	if probesAllowed && len(c.LivenessProbe) == 0 {
		h("kubernetes-no-liveness-probe", "No liveness probe",
			"The container declares no livenessProbe, so a process that is running but wedged is never restarted and the platform cannot tell it apart from a healthy one. Declare a livenessProbe that fails when the container cannot do its work.",
			"livenessProbe", shared.SeverityLow)
	}
	if probesAllowed && len(c.ReadinessProbe) == 0 {
		h("kubernetes-no-readiness-probe", "No readiness probe",
			"The container declares no readinessProbe, so its Service routes traffic to it before it has finished starting and every rollout drops requests. Declare a readinessProbe that passes once the container can serve.",
			"readinessProbe", shared.SeverityLow)
	}
	if !runAsUserSet(sc, pod) && scope.podKnown() {
		h("kubernetes-no-run-as-user", "No explicit runAsUser",
			"Neither the container nor the pod sets an explicit securityContext.runAsUser, so the UID is left to the image. Pin a non-zero runAsUser for a predictable, non-root identity.",
			"runAsUser", shared.SeverityLow)
	}
	if (sc == nil || sc.RunAsGroup == nil) && (pod == nil || pod.RunAsGroup == nil) && scope.podKnown() {
		h("kubernetes-no-run-as-group", "No explicit runAsGroup",
			"Neither the container nor the pod sets securityContext.runAsGroup, so the primary GID defaults to the image (often 0/root group). Pin a non-zero runAsGroup.",
			"runAsGroup", shared.SeverityLow)
	}
	if t := imageTag(c.Image); c.Image != "" && (t == "" || t == "latest") {
		h("kubernetes-image-no-tag", "Container image not version-pinned",
			"The container image uses no tag or :latest, so the deployed version is not reproducible and can silently change. Pin an explicit tag, ideally by digest.",
			"image", shared.SeverityLow)
	}
	// A tag is mutable: whoever can push to the registry can replace what a pinned tag resolves to. Only a
	// digest names an immutable image, so this is a separate defect from an unpinned tag.
	if c.Image != "" && !strings.Contains(c.Image, "@sha256:") {
		h("kubernetes-image-no-digest", "Container image not pinned by digest",
			"The container image is referenced by tag rather than by digest, and a tag can be repointed at different content in the registry. Pin the image as name:tag@sha256:<digest>.",
			"image", shared.SeverityLow)
	}
	// A mutable tag plus a cached image means nobody can say what is running: the kubelet keeps whatever it
	// pulled first, and the tag has since moved. Pinning by digest makes IfNotPresent correct, which is why
	// this is conditional rather than the unconditional "always pull" check other scanners ship.
	if c.Image != "" && !strings.Contains(c.Image, "@sha256:") &&
		!strings.EqualFold(strings.TrimSpace(c.ImagePullPolicy), "Always") {
		h("kubernetes-image-pull-policy-cached", "Mutable image tag served from cache",
			"The image is referenced by tag, not by digest, and imagePullPolicy is not Always, so a node keeps the layer it pulled first even after the tag moves and the running image cannot be identified. Pin the image by digest, or set imagePullPolicy: Always.",
			"imagePullPolicy", shared.SeverityLow)
	}
	if name, ok := secretEnvSource(c); ok {
		h("kubernetes-secret-env-var", "Secret exposed as an environment variable",
			"Secret "+clip(name)+" is injected into the process environment, where it is readable through /proc, a crash dump, a child process and most debug tooling. Mount the Secret as a file and read it from disk instead.",
			"env", shared.SeverityLow)
	}
	for _, p := range c.Ports {
		if fieldsAllowed && p.HostPort != 0 {
			h("kubernetes-host-port", "Container binds a host port",
				"A container port sets hostPort, binding directly to the node's network and bypassing Service abstraction and network policy. Expose the workload through a Service instead.",
				"hostPort", shared.SeverityMedium)
			break
		}
	}
	return out
}

func usesDefaultServiceAccount(spec k8sSpec) bool {
	name := spec.ServiceAccountName
	if name == "" {
		name = spec.ServiceAccount
	}
	return name == "" || name == "default"
}

func isRBACRoleKind(kind string) bool { return kind == "Role" || kind == "ClusterRole" }

func isRBACBindingKind(kind string) bool {
	return kind == "RoleBinding" || kind == "ClusterRoleBinding"
}

func rbacHasWildcard(rules []k8sRBACRule) bool {
	for _, rule := range rules {
		for _, values := range [][]string{rule.APIGroups, rule.Resources, rule.Verbs, rule.NonResourceURLs} {
			for _, value := range values {
				if strings.TrimSpace(value) == "*" {
					return true
				}
			}
		}
	}
	return false
}

// rbacGrantsWebhookControl reports whether a rule can create, update or patch an admission webhook
// configuration. The apiGroup, the resource and the verb all have to line up, because a rule that only reads
// webhook configurations is how a controller watches them and is not a defect.
//
// The apiGroup has to be NAMED. A rule wildcarding every group grants this too, but it grants everything
// else with it and kubernetes-rbac-wildcard-permissions already reports that role; restating one consequence
// of it here would put two findings on one line for one decision.
func rbacGrantsWebhookControl(rules []k8sRBACRule) bool {
	writeVerbs := set("create", "update", "patch", "*")
	webhookResources := set("mutatingwebhookconfigurations", "validatingwebhookconfigurations", "*")
	for _, rule := range rules {
		if !rbacMatches(rule.APIGroups, set("admissionregistration.k8s.io")) {
			continue
		}
		if rbacMatches(rule.Resources, webhookResources) && rbacMatches(rule.Verbs, writeVerbs) {
			return true
		}
	}
	return false
}

// rbacReadsEverySecret reports whether a rule grants a read verb on Secrets without narrowing to named ones.
// resourceNames is what turns "every Secret" into "these Secrets", so a rule that has it is scoped.
func rbacReadsEverySecret(rules []k8sRBACRule) bool {
	readVerbs := set("get", "list", "watch", "*")
	for _, rule := range rules {
		if len(rule.ResourceNames) > 0 {
			continue
		}
		// Secrets live in the core API group, which a manifest writes as "" or omits entirely.
		if len(rule.APIGroups) > 0 && !rbacMatches(rule.APIGroups, set("", "*")) {
			continue
		}
		if rbacMatches(rule.Resources, set("secrets", "*")) && rbacMatches(rule.Verbs, readVerbs) {
			return true
		}
	}
	return false
}

// rbacMatches reports whether any value in an RBAC list is one the caller is looking for, compared the way
// the API server compares them: case-insensitively, with surrounding space ignored.
func rbacMatches(values []string, want map[string]bool) bool {
	for _, value := range values {
		if want[strings.ToLower(strings.TrimSpace(value))] {
			return true
		}
	}
	return false
}

func rbacHasEscalationVerb(rules []k8sRBACRule) bool {
	for _, rule := range rules {
		for _, verb := range rule.Verbs {
			switch strings.ToLower(strings.TrimSpace(verb)) {
			case "bind", "escalate", "impersonate":
				return true
			}
		}
	}
	return false
}

// configMapCredentialKey returns the first ConfigMap key that names a credential and carries a literal
// value. A value that is empty, or that only references something else (a $VAR, a ${...} template, a
// path), is configuration telling the platform where to find the credential, not the credential.
func configMapCredentialKey(doc k8sDoc) (string, bool) {
	for _, entries := range []map[string]string{doc.Data, doc.StringData} {
		keys := make([]string, 0, len(entries))
		for key := range entries {
			keys = append(keys, key)
		}
		sort.Strings(keys) // one manifest must always report the same key
		for _, key := range keys {
			if !secretKeyRe.MatchString(key) {
				continue
			}
			value := strings.TrimSpace(entries[key])
			if value == "" || strings.Contains(value, "$") || strings.HasPrefix(value, "/") {
				continue
			}
			return key, true
		}
	}
	return "", false
}

// secretEnvSource reports the Secret whose material the container receives through its environment, either
// one key via env.valueFrom.secretKeyRef or every key at once via envFrom.secretRef.
func secretEnvSource(c k8sContainer) (string, bool) {
	for _, entry := range c.Env {
		if entry.ValueFrom != nil && entry.ValueFrom.SecretKeyRef != nil {
			return entry.ValueFrom.SecretKeyRef.Name, true
		}
	}
	for _, entry := range c.EnvFrom {
		if entry.SecretRef != nil {
			return entry.SecretRef.Name, true
		}
	}
	return "", false
}

func hasLiteralSecretEnv(env []k8sEnvVar) bool {
	for _, entry := range env {
		if secretKeyRe.MatchString(entry.Name) && strings.TrimSpace(entry.Value) != "" && entry.ValueFrom == nil {
			return true
		}
	}
	return false
}

// isWorkloadKind reports whether a Kubernetes kind carries a pod template / runs workloads (so pod-level
// namespace and service-account checks apply); cluster-scoped objects like Namespace or ClusterRole do not.
func isWorkloadKind(kind string) bool {
	switch kind {
	case "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController":
		return true
	}
	return false
}

// isNamespacedKind reports whether a kind is namespace-scoped, so leaving it in "default" is a real scoping
// defect. A Service, a Secret or an Ingress in the default namespace is the same weakness as a workload
// there, which is why this is wider than isWorkloadKind.
//
// The set is an explicit ALLOW-LIST of core kinds rather than "everything that is not cluster-scoped". Any
// YAML document with a kind field decodes here, including a Kustomization, a CRD instance and unrelated
// config that happens to use the word, and claiming a namespace defect on those would be a finding nobody
// can act on.
func isNamespacedKind(kind string) bool {
	if isWorkloadKind(kind) {
		return true
	}
	switch kind {
	case "Service", "Ingress", "Secret", "ConfigMap", "ServiceAccount",
		"Role", "RoleBinding", "PersistentVolumeClaim", "NetworkPolicy",
		"HorizontalPodAutoscaler", "PodDisruptionBudget", "ResourceQuota", "LimitRange",
		"Endpoints", "EndpointSlice", "PodTemplate":
		return true
	}
	return false
}

// minHostSafeUID is the floor above which a container UID cannot collide with a conventional host account.
// Distribution images allocate system and first human accounts well below it.
const minHostSafeUID = 10000

// effectiveRunAsUser resolves the UID the container runs as, from its own securityContext or, by
// inheritance, the pod's. ok is false when neither sets one.
func effectiveRunAsUser(sc *ctnSecCtx, pod *podSecCtx) (int, bool) {
	if sc != nil && sc.RunAsUser != nil {
		return *sc.RunAsUser, true
	}
	if pod != nil && pod.RunAsUser != nil {
		return *pod.RunAsUser, true
	}
	return 0, false
}

// runAsUserSet reports whether an explicit runAsUser is set on the container or, by inheritance, the pod.
func runAsUserSet(sc *ctnSecCtx, pod *podSecCtx) bool {
	if sc != nil && sc.RunAsUser != nil {
		return true
	}
	return pod != nil && pod.RunAsUser != nil
}

// runAsNonRootEnforced reports whether a non-root user is enforced by the container or, by inheritance,
// the pod. An EXPLICIT root setting, on either level, also counts as "enforced/handled" here so the
// missing-hardening rule does not double-report with rootUser (which flags the explicit case).
func runAsNonRootEnforced(sc *ctnSecCtx, pod *podSecCtx) bool {
	if sc != nil && (sc.RunAsNonRoot != nil || sc.RunAsUser != nil) {
		return true // explicitly secure, or explicit root handled by rootUser
	}
	return pod != nil && (pod.RunAsNonRoot != nil || pod.RunAsUser != nil)
}

// seccompEnforced reports whether a seccomp profile is set on the container or, by inheritance, the pod.
func seccompEnforced(sc *ctnSecCtx, pod *podSecCtx) bool {
	if sc != nil && sc.SeccompProfile != nil && strings.TrimSpace(sc.SeccompProfile.Type) != "" {
		return true
	}
	return pod != nil && pod.SeccompProfile != nil && strings.TrimSpace(pod.SeccompProfile.Type) != ""
}

// dropsAllCaps reports whether the container drops ALL Linux capabilities.
func dropsAllCaps(sc *ctnSecCtx) bool {
	if sc == nil || sc.Capabilities == nil {
		return false
	}
	for _, d := range sc.Capabilities.Drop {
		if strings.EqualFold(strings.TrimSpace(d), "ALL") {
			return true
		}
	}
	return false
}

// rootUser reports an EXPLICIT root configuration only (runAsUser 0, or runAsNonRoot false with no
// runAsUser or non-administrator Windows user on either level); a setting nobody wrote is left to the
// missing-hardening rule. Each field is read from the container's securityContext, or from the pod's when
// the container leaves it unset, because Kubernetes applies the pod value to every container that does
// not override it. inherited is true when every field that made
// the container root came from the pod.
func rootUser(sc *ctnSecCtx, pod *podSecCtx) (root, inherited bool) {
	var user *int
	var nonRoot *bool
	var winUser *string
	userFromPod, nonRootFromPod := false, false
	if sc != nil {
		user, nonRoot = sc.RunAsUser, sc.RunAsNonRoot
		if sc.WindowsOptions != nil {
			winUser = sc.WindowsOptions.RunAsUserName
		}
	}
	if winUser == nil && pod != nil && pod.WindowsOptions != nil {
		winUser = pod.WindowsOptions.RunAsUserName
	}
	if user == nil && pod != nil && pod.RunAsUser != nil {
		user, userFromPod = pod.RunAsUser, true
	}
	if nonRoot == nil && pod != nil && pod.RunAsNonRoot != nil {
		nonRoot, nonRootFromPod = pod.RunAsNonRoot, true
	}
	userRoot := user != nil && *user == 0
	// runAsNonRoot: false only permits root. When an explicit non-zero runAsUser applies, the process
	// runs as that user, so the permission alone is not a root configuration.
	// A Windows container names its user in windowsOptions.runAsUserName instead, and the kubelet treats only
	// ContainerAdministrator, in any letter case, as the root identity.
	winNonAdmin := winUser != nil && *winUser != "" && !strings.EqualFold(*winUser, "ContainerAdministrator")
	nonRootOff := nonRoot != nil && !*nonRoot && user == nil && !winNonAdmin
	if !userRoot && !nonRootOff {
		return false, false
	}
	inherited = (!userRoot || userFromPod) && (!nonRootOff || nonRootFromPod)
	return true, inherited
}

// inheritedRootFinding reports a container that runs as root only through the pod's securityContext. It
// sits on the container's entry, because the container has no root setting of its own to point at.
func inheritedRootFinding(rel, cres string, cline int) ports.MisconfigRawFinding {
	return ports.MisconfigRawFinding{
		File: rel, Line: cline, RuleID: "kubernetes-run-as-root", Title: "Container runs as root",
		Severity: shared.SeverityMedium, Resource: cres,
		Description: "The container inherits a root user from the pod securityContext (runAsUser: 0 or runAsNonRoot: false) and does not override it. Set runAsNonRoot: true and a non-zero runAsUser on the pod, or override both on the container.",
	}
}

func k8sContainerFinding(steps *nodeSteps, rel string, node *yaml.Node, resource, rule, title string, sev shared.Severity, key, desc string, fallback int) ports.MisconfigRawFinding {
	line := firstKeyLine(steps, node, key)
	if line == 0 {
		line = fallback
	}
	return ports.MisconfigRawFinding{
		File: rel, Line: line, RuleID: rule, Title: title, Severity: sev, Resource: resource, Description: desc,
	}
}

// k8sLine picks the line a fact belongs on: the remapped document's own line when the document came out of a
// render, otherwise the position inside the scanned file.
func k8sLine(steps *nodeSteps, docLine int, node *yaml.Node, key string) int {
	if docLine > 0 {
		return docLine
	}
	return firstKeyLine(steps, node, key)
}

// firstKeyLine returns the 1-indexed line of the first mapping key whose name equals key, searched
// depth-first. It is a best-effort locator for the finding, not a precise scope resolver; 0 = not found.
func firstKeyLine(steps *nodeSteps, node *yaml.Node, key string) int {
	return firstKeyLineDepth(steps, node, key, 0)
}

func firstKeyLineDepth(steps *nodeSteps, node *yaml.Node, key string, depth int) int {
	if node == nil || depth > maxLocatorDepth || !steps.take(1) {
		return 0
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, c := range node.Content {
			if l := firstKeyLineDepth(steps, c, key, depth+1); l != 0 {
				return l
			}
		}
	case yaml.MappingNode:
		// A merge key's values are searched only after the mapping's own keys, because the decoder lets an
		// explicit key override a merged one. Without this an inline << written before an override would
		// put the finding on the inherited line.
		var merged []*yaml.Node
		for i := 0; i+1 < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			if isMergeKey(k) {
				merged = append(merged, v)
				continue
			}
			if k.Value == key {
				return k.Line
			}
			if l := firstKeyLineDepth(steps, v, key, depth+1); l != 0 {
				return l
			}
		}
		// yaml.v3 applies the last << of a mapping, so it is searched first.
		for i := len(merged) - 1; i >= 0; i-- {
			if l := firstKeyLineDepth(steps, merged[i], key, depth+1); l != 0 {
				return l
			}
		}
	case yaml.SequenceNode:
		for _, c := range node.Content {
			if l := firstKeyLineDepth(steps, c, key, depth+1); l != 0 {
				return l
			}
		}
	}
	return 0
}

// tooDeepYAML reports whether data nests deeper than maxNestDepth in a way that could overflow yaml.v3's
// recursive parser. It covers both linear-cost forms: flow collections ('['/'{') and compact block chains
// ("- - - x"). Indented block nesting is not checked because it costs ~O(depth^2) bytes, so the file-size
// cap already bounds it well below a stack-overflowing depth.
func tooDeepYAML(data []byte) bool {
	return maxFlowDepth(data) > maxNestDepth || maxBlockChainDepth(data) > maxNestDepth
}

// maxFlowDepth returns the deepest nesting of YAML flow collections ('[' and '{') in data, ignoring
// brackets inside quoted scalars and comments. It is a cheap linear pre-scan so a deep untrusted document
// is rejected before it reaches the recursive yaml.v3 parser.
func maxFlowDepth(data []byte) int {
	var depth, maxd int
	var inSingle, inDouble bool
	var prev byte
	for i := 0; i < len(data); i++ {
		b := data[i]
		switch {
		case inDouble:
			if b == '\\' { // skip an escaped char inside a double-quoted scalar
				i++
				prev = 0
				continue
			}
			if b == '"' {
				inDouble = false
			}
		case inSingle:
			if b == '\'' {
				inSingle = false
			}
		default:
			switch b {
			case '"':
				inDouble = true
			case '\'':
				inSingle = true
			case '#': // a comment runs to end of line only when '#' begins a token
				if prev == 0 || prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' {
					for i < len(data) && data[i] != '\n' {
						i++
					}
					prev = '\n'
					continue
				}
			case '[', '{':
				depth++
				if depth > maxd {
					maxd = depth
					if maxd > maxNestDepth {
						return maxd // early out: already past the cap
					}
				}
			case ']', '}':
				if depth > 0 {
					depth--
				}
			}
		}
		prev = b
	}
	return maxd
}

// maxBlockChainDepth returns the longest run of compact block-collection indicators ("- " or "? ") at the
// start of a line, after leading whitespace. Compact block nesting like "- - - - x" is a single line whose
// nesting depth equals that run and costs only ~2 bytes per level, so unlike indented block nesting it is
// NOT bounded by the file-size cap. Only leading indicator runs are counted, so a dash inside a scalar
// value does not inflate the result. yaml.v3 recurses per level, so this is capped alongside maxFlowDepth.
func maxBlockChainDepth(data []byte) int {
	maxd, i, n := 0, 0, len(data)
	for i < n {
		for i < n && (data[i] == ' ' || data[i] == '\t') { // leading indentation
			i++
		}
		chain := 0
		for i+1 < n && (data[i] == '-' || data[i] == '?') && (data[i+1] == ' ' || data[i+1] == '\t') {
			chain++
			i += 2
			for i < n && (data[i] == ' ' || data[i] == '\t') {
				i++
			}
		}
		if chain > maxd {
			maxd = chain
			if maxd > maxNestDepth {
				return maxd // early out: already past the cap
			}
		}
		for i < n && data[i] != '\n' { // advance to the next line
			i++
		}
		if i < n {
			i++
		}
	}
	return maxd
}

// appendUnprocessed adds inputs up to ports.MaxMisconfigUnprocessedInputs. The exact totals live in the
// report's counters, so dropping entries past the cap loses names, never the count.
func appendUnprocessed(dst []ports.MisconfigUnprocessedInput, inputs ...ports.MisconfigUnprocessedInput) []ports.MisconfigUnprocessedInput {
	for _, in := range inputs {
		if len(dst) >= ports.MaxMisconfigUnprocessedInputs {
			return dst
		}
		dst = append(dst, in)
	}
	return dst
}
