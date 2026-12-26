package misconfig

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type diffOverlay struct {
	Seed      int64             `json:"seed"`
	RenderDir string            `json:"render_dir"`
	Files     map[string]string `json:"files"`
}

type diffRenderRecord struct {
	Seed     int64  `json:"seed"`
	OK       bool   `json:"ok"`
	Rendered string `json:"rendered,omitempty"`
	Err      string `json:"err,omitempty"`
}

type diffFinding struct {
	Rule     string `json:"rule"`
	Resource string `json:"resource"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Location string `json:"location"`
	LineText string `json:"line_text"`
}

type diffResultRecord struct {
	Seed     int64         `json:"seed"`
	Findings []diffFinding `json:"findings"`
}

type genResource struct {
	file       string
	apiVersion string
	kind       string
	name       string
	namespace  string
	labels     map[string]string
	annos      map[string]string
	containers []string
	hasInit    bool
	isWorkload bool
}

func generateRandomKustomizeOverlay(seed int64) diffOverlay {
	if seed >= 2000 {
		return generateExpandedKustomizeOverlay(seed)
	}
	return generateCoreKustomizeOverlay(seed)
}

func generateCoreKustomizeOverlay(seed int64) diffOverlay {
	rng := rand.New(rand.NewSource(seed))
	files := map[string]string{}

	kinds := []struct {
		apiVersion string
		kind       string
		workload   bool
	}{
		{"v1", "Pod", true},
		{"apps/v1", "Deployment", true},
		{"apps/v1", "StatefulSet", true},
		{"apps/v1", "DaemonSet", true},
		{"batch/v1", "Job", true},
		{"batch/v1", "CronJob", true},
		{"v1", "Service", false},
		{"v1", "ConfigMap", false},
		{"networking.k8s.io/v1", "Ingress", false},
		{"rbac.authorization.k8s.io/v1", "Role", false},
		{"rbac.authorization.k8s.io/v1", "ClusterRole", false},
	}
	namePool := []string{"api", "web", "worker", "app", "api-v2", "jobs"}
	nsPool := []string{"", "default", "prod", "dev", "stage"}
	appVals := []string{"api", "web", "worker"}
	tierVals := []string{"front", "back"}

	// Topology: 0 = flat root, 1 = base + overlay, 2 = base + mid + top, 3 = base + overlay + component
	topo := rng.Intn(4)
	baseDir := ""
	overlayDir := ""
	switch topo {
	case 0:
		baseDir, overlayDir = "", ""
	case 1, 3:
		baseDir, overlayDir = "base", "overlay"
	case 2:
		baseDir, overlayDir = "base", "top"
	}

	joinRel := func(dir, name string) string {
		if dir == "" {
			return name
		}
		return dir + "/" + name
	}

	// Pick 1..3 resources for the base.
	numRes := 1 + rng.Intn(3)
	usedKeys := map[string]bool{}
	var baseRes []genResource
	for i := 0; i < numRes; i++ {
		// Bias heavily toward workloads so security findings fire often.
		var kIdx int
		if i == 0 || rng.Intn(10) < 8 {
			kIdx = rng.Intn(6)
		} else {
			kIdx = 6 + rng.Intn(len(kinds)-6)
		}
		k := kinds[kIdx]
		name := namePool[rng.Intn(len(namePool))]
		ns := nsPool[rng.Intn(len(nsPool))]
		if k.kind == "ClusterRole" {
			ns = ""
		}
		dupKey := k.kind + "\x00" + ns + "\x00" + name
		if usedKeys[dupKey] {
			name = fmt.Sprintf("%s-%d", name, i)
			dupKey = k.kind + "\x00" + ns + "\x00" + name
		}
		usedKeys[dupKey] = true

		lbls := map[string]string{
			"app":  appVals[rng.Intn(len(appVals))],
			"tier": tierVals[rng.Intn(len(tierVals))],
		}
		annos := map[string]string{
			"team": tierVals[rng.Intn(len(tierVals))],
		}
		containers := []string{"app"}
		if rng.Intn(3) == 0 {
			containers = append(containers, "sidecar")
		}
		hasInit := k.workload && rng.Intn(5) == 0
		baseRes = append(baseRes, genResource{
			apiVersion: k.apiVersion,
			kind:       k.kind,
			name:       name,
			namespace:  ns,
			labels:     lbls,
			annos:      annos,
			containers: containers,
			hasInit:    hasInit,
			isWorkload: k.workload,
		})
	}

	// Render base resource YAML docs into 1 or N files.
	multiDoc := numRes > 1 && rng.Intn(3) == 0
	var baseFileRefs []string
	var combined strings.Builder
	for i := range baseRes {
		doc := buildBaseResourceYAML(rng, baseRes[i])
		if multiDoc {
			if i > 0 {
				combined.WriteString("---\n")
			}
			combined.WriteString(doc)
			baseRes[i].file = joinRel(baseDir, "resources.yaml")
		} else {
			fn := fmt.Sprintf("res%d.yaml", i)
			files[joinRel(baseDir, fn)] = doc
			baseFileRefs = append(baseFileRefs, fn)
			baseRes[i].file = joinRel(baseDir, fn)
		}
	}
	if multiDoc {
		files[joinRel(baseDir, "resources.yaml")] = combined.String()
		baseFileRefs = append(baseFileRefs, "resources.yaml")
	}

	// Track name/namespace transforms across levels so generated patches can target plausible names.
	type levelState struct {
		prefix string
		suffix string
		ns     string
	}
	applyAffixes := func(res []genResource, st levelState) []genResource {
		out := make([]genResource, len(res))
		copy(out, res)
		for i := range out {
			if st.ns != "" && out[i].kind != "ClusterRole" {
				out[i].namespace = st.ns
			}
			out[i].name = st.prefix + out[i].name + st.suffix
		}
		return out
	}

	genLevelAffixes := func(allow bool) levelState {
		if !allow {
			return levelState{}
		}
		var st levelState
		if rng.Intn(3) == 0 {
			st.prefix = []string{"dev-", "prod-", "team-"}[rng.Intn(3)]
		}
		if rng.Intn(4) == 0 {
			st.suffix = []string{"-v1", "-a"}[rng.Intn(2)]
		}
		if rng.Intn(3) == 0 {
			st.ns = []string{"prod", "stage", "default"}[rng.Intn(3)]
		}
		return st
	}

	writeKustomization := func(dir string, resources, components []string, st levelState, curRes, origRes []genResource, numPatches int, allowExtra bool) []genResource {
		var kb strings.Builder
		kb.WriteString("resources:\n")
		for _, r := range resources {
			kb.WriteString("  - " + r + "\n")
		}
		if len(components) > 0 {
			kb.WriteString("components:\n")
			for _, c := range components {
				kb.WriteString("  - " + c + "\n")
			}
		}
		if st.ns != "" {
			kb.WriteString("namespace: " + st.ns + "\n")
		}
		if st.prefix != "" {
			kb.WriteString("namePrefix: " + st.prefix + "\n")
		}
		if st.suffix != "" {
			kb.WriteString("nameSuffix: " + st.suffix + "\n")
		}
		if allowExtra && rng.Intn(5) == 0 {
			kb.WriteString("labels:\n  - pairs:\n      env: " + []string{"prod", "dev"}[rng.Intn(2)] + "\n")
		}
		if allowExtra && rng.Intn(6) == 0 {
			kb.WriteString("commonAnnotations:\n  owner: " + []string{"sec", "plat"}[rng.Intn(2)] + "\n")
		}
		if allowExtra && rng.Intn(8) == 0 {
			kb.WriteString("configMapGenerator:\n  - name: gen-cfg\n    literals:\n      - LOG=info\n")
		}

		var smpLegacy []string
		var json6902Legacy []string
		var modernPatches []string

		for pi := 0; pi < numPatches; pi++ {
			targetRes := curRes[rng.Intn(len(curRes))]
			origTarget := origRes[0]
			for idx := range curRes {
				if curRes[idx].kind == targetRes.kind && curRes[idx].name == targetRes.name && curRes[idx].namespace == targetRes.namespace {
					if idx < len(origRes) {
						origTarget = origRes[idx]
					}
					break
				}
			}
			// Decide patch form: 0 = SMP file, 1 = SMP inline, 2 = JSON6902 file, 3 = JSON6902 inline,
			// 4 = patchesStrategicMerge, 5 = patchesJson6902
			form := rng.Intn(6)
			useTarget := form == 2 || form == 3 || form == 5 || rng.Intn(2) == 0

			if form == 4 {
				// patchesStrategicMerge: always SMP without target
				fn := fmt.Sprintf("smp-legacy-%d.yaml", pi)
				files[joinRel(dir, fn)] = buildSMPPatch(rng, targetRes, origTarget, false)
				smpLegacy = append(smpLegacy, fn)
				continue
			}

			if form == 5 {
				// patchesJson6902: always JSON 6902 with target; note kustomize applies after level rename.
				fn := fmt.Sprintf("j6902-legacy-%d.yaml", pi)
				files[joinRel(dir, fn)] = buildJSON6902Patch(rng, targetRes)
				afterSt := applyAffixes([]genResource{targetRes}, st)[0]
				tgt := buildLegacy6902Target(rng, afterSt, origTarget)
				json6902Legacy = append(json6902Legacy, fmt.Sprintf("  - path: %s\n    target:\n%s", fn, tgt))
				continue
			}

			isJSON := form == 2 || form == 3
			isInline := form == 1 || form == 3
			var body string
			if isJSON {
				body = buildJSON6902Patch(rng, targetRes)
			} else {
				body = buildSMPPatch(rng, targetRes, origTarget, useTarget)
			}

			var entry strings.Builder
			if isInline {
				style := "|-"
				if rng.Intn(6) == 0 {
					style = ">-"
					// Folded inline JSON array or simple YAML
					if isJSON {
						body = buildFoldedJSON6902(rng, targetRes)
					} else {
						style = "|-"
					}
				}
				entry.WriteString("  - patch: " + style + "\n")
				for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
					entry.WriteString("      " + line + "\n")
				}
			} else {
				fn := fmt.Sprintf("patch-%d.yaml", pi)
				files[joinRel(dir, fn)] = body
				entry.WriteString("  - path: " + fn + "\n")
			}
			if useTarget {
				entry.WriteString("    target:\n")
				entry.WriteString(buildPatchTarget(rng, targetRes, origTarget, curRes))
			}
			if !isJSON && useTarget && rng.Intn(12) == 0 {
				entry.WriteString("    options:\n      allowNameChange: true\n")
			}
			modernPatches = append(modernPatches, entry.String())
		}

		if len(smpLegacy) > 0 {
			kb.WriteString("patchesStrategicMerge:\n")
			for _, f := range smpLegacy {
				kb.WriteString("  - " + f + "\n")
			}
		}
		if len(modernPatches) > 0 {
			kb.WriteString("patches:\n")
			for _, p := range modernPatches {
				kb.WriteString(p)
			}
		}
		if len(json6902Legacy) > 0 {
			kb.WriteString("patchesJson6902:\n")
			for _, p := range json6902Legacy {
				kb.WriteString(p)
			}
		}
		files[joinRel(dir, "kustomization.yaml")] = kb.String()
		return applyAffixes(curRes, st)
	}

	curRes := make([]genResource, len(baseRes))
	copy(curRes, baseRes)

	switch topo {
	case 0:
		st := genLevelAffixes(true)
		numPatches := 1 + rng.Intn(4)
		writeKustomization("", baseFileRefs, nil, st, curRes, baseRes, numPatches, true)
	case 1:
		baseSt := genLevelAffixes(true)
		curRes = writeKustomization(baseDir, baseFileRefs, nil, baseSt, curRes, baseRes, rng.Intn(2), true)
		overSt := genLevelAffixes(true)
		writeKustomization(overlayDir, []string{"../base"}, nil, overSt, curRes, baseRes, 1+rng.Intn(3), true)
	case 2:
		baseSt := genLevelAffixes(true)
		curRes = writeKustomization(baseDir, baseFileRefs, nil, baseSt, curRes, baseRes, rng.Intn(2), true)
		midSt := genLevelAffixes(true)
		curRes = writeKustomization("mid", []string{"../base"}, nil, midSt, curRes, baseRes, 1+rng.Intn(2), true)
		topSt := genLevelAffixes(true)
		writeKustomization(overlayDir, []string{"../mid"}, nil, topSt, curRes, baseRes, 1+rng.Intn(3), true)
	case 3:
		baseSt := genLevelAffixes(true)
		curRes = writeKustomization(baseDir, baseFileRefs, nil, baseSt, curRes, baseRes, rng.Intn(2), true)
		// Component
		compDir := "comp"
		compSt := genLevelAffixes(rng.Intn(2) == 0)
		var cb strings.Builder
		cb.WriteString("apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n")
		if compSt.ns != "" {
			cb.WriteString("namespace: " + compSt.ns + "\n")
		}
		if compSt.prefix != "" {
			cb.WriteString("namePrefix: " + compSt.prefix + "\n")
		}
		if compSt.suffix != "" {
			cb.WriteString("nameSuffix: " + compSt.suffix + "\n")
		}
		if rng.Intn(3) == 0 {
			cb.WriteString("labels:\n  - pairs:\n      comp: yes\n")
		}
		if rng.Intn(4) == 0 {
			// Component also declares a resource
			extra := genResource{
				apiVersion: "v1", kind: "Pod", name: "comp-pod", namespace: curRes[0].namespace,
				labels: map[string]string{"app": "api", "tier": "back"}, annos: map[string]string{"team": "back"},
				containers: []string{"app"}, isWorkload: true,
			}
			files[compDir+"/extra.yaml"] = buildBaseResourceYAML(rng, extra)
			cb.WriteString("resources:\n  - extra.yaml\n")
			curRes = append(curRes, extra)
			baseRes = append(baseRes, extra)
		}
		compPatches := 1 + rng.Intn(2)
		cb.WriteString("patches:\n")
		for pi := 0; pi < compPatches; pi++ {
			tRes := curRes[rng.Intn(len(curRes))]
			oRes := baseRes[0]
			for idx := range curRes {
				if curRes[idx].kind == tRes.kind && curRes[idx].name == tRes.name && idx < len(baseRes) {
					oRes = baseRes[idx]
					break
				}
			}
			fn := fmt.Sprintf("cpatch-%d.yaml", pi)
			if rng.Intn(2) == 0 {
				files[compDir+"/"+fn] = buildJSON6902Patch(rng, tRes)
				cb.WriteString("  - path: " + fn + "\n    target:\n")
				cb.WriteString(buildPatchTarget(rng, tRes, oRes, curRes))
			} else {
				useTgt := rng.Intn(2) == 0
				files[compDir+"/"+fn] = buildSMPPatch(rng, tRes, oRes, useTgt)
				cb.WriteString("  - path: " + fn + "\n")
				if useTgt {
					cb.WriteString("    target:\n")
					cb.WriteString(buildPatchTarget(rng, tRes, oRes, curRes))
				}
			}
		}
		files[compDir+"/kustomization.yaml"] = cb.String()
		curRes = applyAffixes(curRes, compSt)
		overSt := genLevelAffixes(true)
		writeKustomization(overlayDir, []string{"../base"}, []string{"../comp"}, overSt, curRes, baseRes, 1+rng.Intn(2), true)
	}

	return diffOverlay{Seed: seed, RenderDir: overlayDir, Files: files}
}

func podSpecPrefix(kind string) string {
	switch kind {
	case "Pod":
		return "/spec"
	case "CronJob":
		return "/spec/jobTemplate/spec/template/spec"
	default:
		return "/spec/template/spec"
	}
}

func writeIndentedPodSpec(b *strings.Builder, kind, content string) {
	switch kind {
	case "Pod":
		b.WriteString("spec:\n")
		for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			b.WriteString("  " + l + "\n")
		}
	case "CronJob":
		b.WriteString("spec:\n  schedule: \"*/5 * * * *\"\n  jobTemplate:\n    spec:\n      template:\n        spec:\n")
		for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			b.WriteString("          " + l + "\n")
		}
	case "Job":
		b.WriteString("spec:\n  template:\n    spec:\n")
		for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			b.WriteString("      " + l + "\n")
		}
	default:
		b.WriteString("spec:\n  selector:\n    matchLabels:\n      app: x\n  template:\n    metadata:\n      labels:\n        app: x\n    spec:\n")
		for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			b.WriteString("      " + l + "\n")
		}
	}
}

func writePatchPodSpec(b *strings.Builder, kind, content string) {
	switch kind {
	case "Pod":
		b.WriteString("spec:\n")
		for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			b.WriteString("  " + l + "\n")
		}
	case "CronJob":
		b.WriteString("spec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n")
		for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			b.WriteString("          " + l + "\n")
		}
	default:
		b.WriteString("spec:\n  template:\n    spec:\n")
		for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			b.WriteString("      " + l + "\n")
		}
	}
}

func buildBaseResourceYAML(rng *rand.Rand, r genResource) string {
	var b strings.Builder
	b.WriteString("apiVersion: " + r.apiVersion + "\n")
	b.WriteString("kind: " + r.kind + "\n")
	b.WriteString("metadata:\n")
	b.WriteString("  name: " + r.name + "\n")
	if r.namespace != "" {
		b.WriteString("  namespace: " + r.namespace + "\n")
	}
	b.WriteString("  labels:\n")
	for _, k := range []string{"app", "tier"} {
		if v, ok := r.labels[k]; ok {
			b.WriteString("    " + k + ": " + v + "\n")
		}
	}
	b.WriteString("  annotations:\n")
	for _, k := range []string{"team"} {
		if v, ok := r.annos[k]; ok {
			b.WriteString("    " + k + ": " + v + "\n")
		}
	}

	switch {
	case r.isWorkload:
		var ps strings.Builder
		if rng.Intn(3) == 0 {
			fmt.Fprintf(&ps, "hostNetwork: %v\n", rng.Intn(4) == 0)
		}
		if rng.Intn(3) == 0 {
			fmt.Fprintf(&ps, "hostPID: %v\n", rng.Intn(4) == 0)
		}
		if rng.Intn(4) == 0 {
			fmt.Fprintf(&ps, "hostIPC: %v\n", rng.Intn(4) == 0)
		}
		if r.kind == "Job" || r.kind == "CronJob" {
			ps.WriteString("restartPolicy: Never\n")
		}
		if r.hasInit {
			ps.WriteString("initContainers:\n  - name: init\n    image: busybox:1.36\n    securityContext:\n      privileged: false\n")
		}
		ps.WriteString("containers:\n")
		for _, cname := range r.containers {
			ps.WriteString("  - name: " + cname + "\n")
			img := "registry.example/app:1.0"
			if rng.Intn(4) == 0 {
				img = "registry.example/app:latest"
			}
			ps.WriteString("    image: " + img + "\n")
			if rng.Intn(2) == 0 {
				ps.WriteString("    securityContext:\n")
				fmt.Fprintf(&ps, "      privileged: %v\n", rng.Intn(5) == 0)
				fmt.Fprintf(&ps, "      allowPrivilegeEscalation: %v\n", rng.Intn(5) == 0)
				if rng.Intn(2) == 0 {
					uid := 1000
					if rng.Intn(5) == 0 {
						uid = 0
					}
					fmt.Fprintf(&ps, "      runAsUser: %d\n", uid)
				}
				if rng.Intn(3) == 0 {
					ps.WriteString("      capabilities:\n        drop:\n          - ALL\n")
				}
			}
			if rng.Intn(3) == 0 {
				ps.WriteString("    env:\n      - name: LOG\n        value: info\n")
			}
			if rng.Intn(3) == 0 {
				ps.WriteString("    resources:\n      limits:\n        memory: 64Mi\n")
			}
		}
		if rng.Intn(4) == 0 {
			ps.WriteString("volumes:\n  - name: data\n    emptyDir: {}\n")
		}
		writeIndentedPodSpec(&b, r.kind, ps.String())
	case r.kind == "Service":
		b.WriteString("spec:\n  ports:\n    - port: 80\n")
	case r.kind == "ConfigMap":
		b.WriteString("data:\n  LOG: info\n")
	case r.kind == "Ingress":
		b.WriteString("spec:\n  tls:\n    - secretName: web-tls\n")
	case r.kind == "Role" || r.kind == "ClusterRole":
		b.WriteString("rules:\n  - apiGroups: [\"\"]\n    resources: [pods]\n    verbs: [get]\n")
	}
	return b.String()
}

func buildSMPPatch(rng *rand.Rand, cur, orig genResource, hasTarget bool) string {
	var b strings.Builder
	b.WriteString("apiVersion: " + cur.apiVersion + "\n")
	b.WriteString("kind: " + cur.kind + "\n")
	b.WriteString("metadata:\n")
	// Without a target, pick either current name/ns or original name/ns (both can match in kustomize).
	useOrig := !hasTarget && rng.Intn(4) == 0
	name, ns := cur.name, cur.namespace
	if useOrig {
		name, ns = orig.name, orig.namespace
	}
	if hasTarget && rng.Intn(3) == 0 {
		name = "not-important"
	}
	b.WriteString("  name: " + name + "\n")
	if ns != "" && (!hasTarget || rng.Intn(2) == 0) {
		b.WriteString("  namespace: " + ns + "\n")
	}
	if rng.Intn(6) == 0 {
		b.WriteString("  labels:\n    app: " + []string{"api", "web", "other"}[rng.Intn(3)] + "\n")
	}
	if rng.Intn(8) == 0 {
		b.WriteString("  annotations:\n    team: " + []string{"front", "back"}[rng.Intn(2)] + "\n")
	}

	switch {
	case cur.isWorkload:
		var ps strings.Builder
		pick := rng.Intn(10)
		switch pick {
		case 0:
			ps.WriteString("hostNetwork: true\n")
		case 1:
			ps.WriteString("hostPID: true\n")
		case 2:
			ps.WriteString("hostIPC: true\n")
		case 3:
			cname := cur.containers[rng.Intn(len(cur.containers))]
			ps.WriteString("containers:\n  - name: " + cname + "\n    securityContext:\n      privileged: true\n")
		case 4:
			cname := cur.containers[rng.Intn(len(cur.containers))]
			ps.WriteString("containers:\n  - name: " + cname + "\n    securityContext:\n      allowPrivilegeEscalation: true\n      runAsUser: 0\n")
		case 5:
			cname := cur.containers[rng.Intn(len(cur.containers))]
			ps.WriteString("containers:\n  - name: " + cname + "\n    securityContext:\n      capabilities:\n        add:\n          - SYS_ADMIN\n")
		case 6:
			cname := cur.containers[rng.Intn(len(cur.containers))]
			ps.WriteString("containers:\n  - name: " + cname + "\n    env:\n      - name: DB_PASSWORD\n        value: secret123\n")
		case 7:
			// Add a new container (shifts indices in kustomize!)
			ps.WriteString("containers:\n  - name: extra\n    image: extra:latest\n    securityContext:\n      privileged: true\n")
		case 8:
			ps.WriteString("volumes:\n  - name: hostvol\n    hostPath:\n      path: /var/log\n")
		case 9:
			cname := cur.containers[rng.Intn(len(cur.containers))]
			ps.WriteString("containers:\n  - name: " + cname + "\n    image: registry.example/app:2.0\n    resources:\n      limits:\n        cpu: 100m\n")
		}
		writePatchPodSpec(&b, cur.kind, ps.String())
	case cur.kind == "ConfigMap":
		b.WriteString("data:\n  DB_PASSWORD: example\n")
	case cur.kind == "Ingress":
		b.WriteString("metadata:\n") // Wait: avoid duplicate metadata key!
		b.Reset()
		b.WriteString("apiVersion: " + cur.apiVersion + "\nkind: Ingress\nmetadata:\n  name: " + name + "\n")
		if ns != "" && !hasTarget {
			b.WriteString("  namespace: " + ns + "\n")
		}
		b.WriteString("  annotations:\n    nginx.ingress.kubernetes.io/server-snippet: return 200;\n")
	case cur.kind == "Role" || cur.kind == "ClusterRole":
		b.WriteString("rules:\n  - apiGroups: [\"\"]\n    resources: [pods]\n    verbs: ['*']\n")
	}
	return b.String()
}

func buildJSON6902Patch(rng *rand.Rand, cur genResource) string {
	var b strings.Builder
	numOps := 1 + rng.Intn(2)
	pfx := podSpecPrefix(cur.kind)
	for i := 0; i < numOps; i++ {
		if cur.isWorkload {
			cIdx := rng.Intn(len(cur.containers))
			switch rng.Intn(11) {
			case 0:
				fmt.Fprintf(&b, "- op: add\n  path: %s/hostNetwork\n  value: true\n", pfx)
			case 1:
				fmt.Fprintf(&b, "- op: add\n  path: %s/hostPID\n  value: true\n", pfx)
			case 2:
				fmt.Fprintf(&b, "- op: add\n  path: %s/hostIPC\n  value: true\n", pfx)
			case 3:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/%d/securityContext\n  value:\n    privileged: true\n    allowPrivilegeEscalation: true\n", pfx, cIdx)
			case 4:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/%d/securityContext\n  value:\n    runAsUser: 0\n", pfx, cIdx)
			case 5:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/%d/securityContext\n  value:\n    capabilities:\n      add:\n        - SYS_ADMIN\n", pfx, cIdx)
			case 6:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/-\n  value:\n    name: injected-%d\n    image: inj:1.0\n    securityContext:\n      privileged: true\n", pfx, i)
			case 7:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/0\n  value:\n    name: prepended-%d\n    image: pre:1.0\n    securityContext:\n      allowPrivilegeEscalation: true\n", pfx, i)
			case 8:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/%d/image\n  value: registry.example/patched:latest\n", pfx, cIdx)
			case 9:
				if cur.namespace != "" && cur.namespace != "default" {
					b.WriteString("- op: replace\n  path: /metadata/namespace\n  value: default\n")
				} else {
					b.WriteString("- op: replace\n  path: /metadata/labels/app\n  value: other\n")
				}
			case 10:
				if cur.namespace != "" && cur.namespace != "default" {
					b.WriteString("- op: remove\n  path: /metadata/namespace\n")
				} else {
					fmt.Fprintf(&b, "- op: add\n  path: %s/hostNetwork\n  value: true\n", pfx)
				}
			}
		} else {
			switch cur.kind {
			case "ConfigMap":
				b.WriteString("- op: add\n  path: /data/DB_PASSWORD\n  value: secret\n")
			case "Ingress":
				b.WriteString("- op: add\n  path: /metadata/annotations/nginx.ingress.kubernetes.io~1server-snippet\n  value: return 200;\n")
			case "Role", "ClusterRole":
				b.WriteString("- op: replace\n  path: /rules/0/verbs\n  value: [\"*\"]\n")
			default:
				b.WriteString("- op: add\n  path: /metadata/labels/patched\n  value: \"yes\"\n")
			}
		}
	}
	return b.String()
}

func buildFoldedJSON6902(rng *rand.Rand, cur genResource) string {
	if cur.isWorkload {
		return fmt.Sprintf(`[{"op": "add", "path": "%s/hostNetwork", "value": true}]`+"\n", podSpecPrefix(cur.kind))
	}
	return `[{"op": "add", "path": "/metadata/labels/patched", "value": "yes"}]` + "\n"
}

func buildLegacy6902Target(rng *rand.Rand, cur, orig genResource) string {
	var b strings.Builder
	group, version, ok := strings.Cut(cur.apiVersion, "/")
	if !ok {
		group, version = "", cur.apiVersion
	}
	if group != "" {
		b.WriteString("      group: " + group + "\n")
	}
	b.WriteString("      version: " + version + "\n")
	b.WriteString("      kind: " + cur.kind + "\n")
	name := cur.name
	if rng.Intn(3) == 0 {
		name = orig.name
	}
	b.WriteString("      name: " + name + "\n")
	if cur.namespace != "" && rng.Intn(2) == 0 {
		b.WriteString("      namespace: " + cur.namespace + "\n")
	}
	return b.String()
}

func buildPatchTarget(rng *rand.Rand, cur, orig genResource, _ []genResource) string {
	var b strings.Builder
	name := cur.name
	ns := cur.namespace
	if rng.Intn(3) == 0 {
		name = orig.name
	}
	if rng.Intn(3) == 0 {
		ns = orig.namespace
	}
	switch rng.Intn(9) {
	case 0: // kind + name
		b.WriteString("      kind: " + cur.kind + "\n")
		b.WriteString("      name: " + name + "\n")
	case 1: // kind + name + namespace
		b.WriteString("      kind: " + cur.kind + "\n")
		b.WriteString("      name: " + name + "\n")
		if ns != "" {
			b.WriteString("      namespace: " + ns + "\n")
		}
	case 2: // kind only
		b.WriteString("      kind: " + cur.kind + "\n")
	case 3: // labelSelector
		b.WriteString("      labelSelector: app=" + cur.labels["app"] + "\n")
	case 4: // annotationSelector
		b.WriteString("      annotationSelector: team=" + cur.annos["team"] + "\n")
	case 5: // kind + labelSelector
		b.WriteString("      kind: " + cur.kind + "\n")
		b.WriteString("      labelSelector: tier=" + cur.labels["tier"] + "\n")
	case 6: // name regex pattern
		pfx := name
		if len(pfx) > 2 {
			pfx = pfx[:2]
		}
		b.WriteString("      kind: " + cur.kind + "\n")
		b.WriteString("      name: " + pfx + ".*\n")
	case 7: // kind pattern
		b.WriteString("      kind: " + cur.kind[:2] + ".*\n")
	case 8: // group/version + kind + name
		group, version, ok := strings.Cut(cur.apiVersion, "/")
		if !ok {
			group, version = "", cur.apiVersion
		}
		if group != "" {
			b.WriteString("      group: " + group + "\n")
		}
		b.WriteString("      version: " + version + "\n")
		b.WriteString("      kind: " + cur.kind + "\n")
		b.WriteString("      name: " + name + "\n")
	}
	return b.String()
}

func TestKustomizeDifferential(t *testing.T) {
	if os.Getenv("SYNAPSE_KUSTOMIZE_DIFF") != "1" {
		t.Skip("set SYNAPSE_KUSTOMIZE_DIFF=1 to run the Kustomize differential harness")
	}
	startSeed := int64(0)
	if s := os.Getenv("SYNAPSE_KUSTOMIZE_DIFF_START"); s != "" {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatalf("invalid SYNAPSE_KUSTOMIZE_DIFF_START: %v", err)
		}
		startSeed = v
	}
	numSeeds := 5000
	if s := os.Getenv("SYNAPSE_KUSTOMIZE_DIFF_SEEDS"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("invalid SYNAPSE_KUSTOMIZE_DIFF_SEEDS: %v", err)
		}
		if v <= 0 {
			t.Fatal("SYNAPSE_KUSTOMIZE_DIFF_SEEDS must be positive")
		}
		numSeeds = v
	}

	if dumpPath := os.Getenv("SYNAPSE_KUSTOMIZE_DIFF_DUMP"); dumpPath != "" {
		if err := os.MkdirAll(filepath.Dir(dumpPath), 0o755); err != nil {
			t.Fatal(err)
		}
		mf, err := os.Create(dumpPath)
		if err != nil {
			t.Fatal(err)
		}
		defer mf.Close()
		bw := bufio.NewWriter(mf)
		enc := json.NewEncoder(bw)
		for i := 0; i < numSeeds; i++ {
			seed := startSeed + int64(i)
			ov := generateRandomKustomizeOverlay(seed)
			if err := enc.Encode(ov); err != nil {
				t.Fatal(err)
			}
		}
		if err := bw.Flush(); err != nil {
			t.Fatal(err)
		}
		t.Logf("dumped %d overlays starting at seed %d to %s", numSeeds, startSeed, dumpPath)
		return
	}

	rendersPath := os.Getenv("SYNAPSE_KUSTOMIZE_DIFF_RENDERS")
	renders := map[int64]diffRenderRecord{}
	if rendersPath != "" {
		rf, err := os.Open(rendersPath)
		if err != nil {
			t.Fatal(err)
		}
		defer rf.Close()
		sc := bufio.NewScanner(rf)
		sc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
		for sc.Scan() {
			var rec diffRenderRecord
			if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
				t.Fatal(err)
			}
			renders[rec.Seed] = rec
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	} else {
		_, errK := exec.LookPath("kustomize")
		_, errKc := exec.LookPath("kubectl")
		if errK != nil && errKc != nil {
			t.Skip("neither kustomize nor kubectl on PATH and SYNAPSE_KUSTOMIZE_DIFF_RENDERS not set")
		}
	}

	var outFile *os.File
	var outWriter *bufio.Writer
	var outEnc *json.Encoder
	if outPath := os.Getenv("SYNAPSE_KUSTOMIZE_DIFF_OUT"); outPath != "" {
		f, err := os.Create(outPath)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		outFile = f
		outWriter = bufio.NewWriter(outFile)
		outEnc = json.NewEncoder(outWriter)
	}

	scratchBase := t.TempDir()
	renderedOK := 0
	totalFindings := 0
	wrongLines := 0
	for i := 0; i < numSeeds; i++ {
		seed := startSeed + int64(i)
		ov := generateRandomKustomizeOverlay(seed)
		var rendered []byte
		if rendersPath != "" {
			rec, ok := renders[seed]
			if !ok || !rec.OK {
				continue
			}
			rendered = []byte(rec.Rendered)
		}
		root := filepath.Join(scratchBase, fmt.Sprintf("s%d", seed))
		writeTree(t, root, ov.Files)
		if rendersPath == "" {
			buildDir := root
			if ov.RenderDir != "" {
				buildDir = filepath.Join(root, filepath.FromSlash(ov.RenderDir))
			}
			var cmd *exec.Cmd
			if _, err := exec.LookPath("kustomize"); err == nil {
				cmd = exec.Command("kustomize", "build", buildDir)
			} else {
				cmd = exec.Command("kubectl", "kustomize", buildDir)
			}
			out, err := cmd.Output()
			if err != nil {
				_ = os.RemoveAll(root)
				continue
			}
			rendered = out
		}
		renderedOK++
		got, err := New().WithKustomizeRunner(mockKustomizeRunner{rendered: rendered}).ScanConfigs(context.Background(), root)
		if err != nil {
			t.Fatalf("seed %d: ScanConfigs: %v", seed, err)
		}
		assertAttributionPreservesFindings(t, got, rendered)

		recs := make([]diffFinding, 0, len(got))
		for _, f := range got {
			text := ""
			if body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.File))); err == nil {
				lines := strings.Split(string(body), "\n")
				if f.Line >= 1 && f.Line <= len(lines) {
					text = lines[f.Line-1]
				} else {
					wrongLines++
					t.Errorf("seed %d: line out of bounds %s:%d (%d lines)", seed, f.File, f.Line, len(lines))
				}
			} else if f.Location != ports.MisconfigLocationRender {
				wrongLines++
				t.Errorf("seed %d: reported file %s does not exist (%s): %v", seed, f.File, f.Location, err)
			}
			if f.Location == ports.MisconfigLocationField && !lineMatchesRuleHint(f.RuleID, text) {
				wrongLines++
				t.Errorf("seed %d: suspicious field line for %s on %s -> %s:%d %q", seed, f.RuleID, f.Resource, f.File, f.Line, strings.TrimSpace(text))
			}
			recs = append(recs, diffFinding{
				Rule:     f.RuleID,
				Resource: f.Resource,
				File:     f.File,
				Line:     f.Line,
				Location: f.Location,
				LineText: strings.TrimSpace(text),
			})
		}
		_ = os.RemoveAll(root)
		totalFindings += len(recs)
		sort.Slice(recs, func(a, b int) bool {
			if recs[a].Rule != recs[b].Rule {
				return recs[a].Rule < recs[b].Rule
			}
			if recs[a].Resource != recs[b].Resource {
				return recs[a].Resource < recs[b].Resource
			}
			if recs[a].File != recs[b].File {
				return recs[a].File < recs[b].File
			}
			return recs[a].Line < recs[b].Line
		})
		if outEnc != nil {
			if err := outEnc.Encode(diffResultRecord{Seed: seed, Findings: recs}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if renderedOK == 0 {
		t.Fatal("no valid overlays were processed")
	}
	if outWriter != nil {
		if err := outWriter.Flush(); err != nil {
			t.Fatalf("flush differential results: %v", err)
		}
	}
	t.Logf("processed %d/%d valid overlays (%d findings, %d suspicious lines)", renderedOK, numSeeds, totalFindings, wrongLines)
}

func lineMatchesRuleHint(rule, line string) bool {
	l := strings.TrimSpace(line)
	// JSON 6902 value/op lines may contain `value:`, `- op:`, `op:`, or a scalar/key.
	switch rule {
	case "kubernetes-host-network":
		return strings.Contains(l, "hostNetwork") || strings.Contains(l, "true") || strings.Contains(l, "op:")
	case "kubernetes-host-pid":
		return strings.Contains(l, "hostPID") || strings.Contains(l, "true") || strings.Contains(l, "op:")
	case "kubernetes-host-ipc":
		return strings.Contains(l, "hostIPC") || strings.Contains(l, "true") || strings.Contains(l, "op:")
	case "kubernetes-privileged":
		return strings.Contains(l, "privileged") || strings.Contains(l, "true") || strings.Contains(l, "op:")
	case "kubernetes-allow-priv-escalation":
		return strings.Contains(l, "allowPrivilegeEscalation") || strings.Contains(l, "true") || strings.Contains(l, "op:")
	case "kubernetes-run-as-root":
		return strings.Contains(l, "runAsUser") || strings.Contains(l, "runAsNonRoot") || strings.Contains(l, "0") || strings.Contains(l, "false") || strings.Contains(l, "op:") || strings.Contains(l, "name:") || strings.Contains(l, "image:")
	case "kubernetes-default-namespace":
		return strings.Contains(l, "metadata") || strings.Contains(l, "op:") || strings.Contains(l, "default")
	case "kubernetes-dangerous-capability":
		return strings.Contains(l, "capabilities") || strings.Contains(l, "add") || strings.Contains(l, "SYS_ADMIN") || strings.Contains(l, "op:")
	case "kubernetes-host-path":
		return strings.Contains(l, "hostPath") || strings.Contains(l, "op:") || strings.Contains(l, "name:")
	case "kubernetes-image-no-digest", "kubernetes-image-no-tag", "kubernetes-image-pull-policy-cached":
		return strings.Contains(l, "image") || strings.Contains(l, ":") || strings.Contains(l, "op:") || strings.Contains(l, "name:")
	default:
		return l != ""
	}
}

// generateExpandedKustomizeOverlay exercises additional Kustomize constructs (List manifests, same-name
// multi-namespace resources, replacements, built-in transformers, commonLabels, bases, JSON 6902
// replace/remove/copy/move/test, SMP directives/nulls, and multiple patches touching the same scalar).
func generateExpandedKustomizeOverlay(seed int64) diffOverlay {
	rng := rand.New(rand.NewSource(seed))
	files := map[string]string{}

	kinds := []struct {
		apiVersion string
		kind       string
	}{
		{"v1", "Pod"},
		{"apps/v1", "Deployment"},
		{"batch/v1", "Job"},
		{"batch/v1", "CronJob"},
		{"apps/v1", "StatefulSet"},
	}
	namePool := []string{"api", "web", "worker"}
	nsPool := []string{"", "default", "prod", "dev", "stage"}
	appVals := []string{"api", "web"}
	tierVals := []string{"front", "back"}

	topo := rng.Intn(4) // 0: flat, 1: base+overlay, 2: base+overlay+comp, 3: base1+base2+overlay
	overlayDir := ""
	if topo != 0 {
		overlayDir = "overlay"
	}
	joinRel := func(dir, name string) string {
		if dir == "" {
			return name
		}
		return dir + "/" + name
	}

	numRes := 1 + rng.Intn(3)
	usedKeys := map[string]bool{}
	var baseRes []genResource
	sameNameDiffNS := numRes >= 2 && rng.Intn(4) == 0
	for i := 0; i < numRes; i++ {
		k := kinds[rng.Intn(len(kinds))]
		name := namePool[rng.Intn(len(namePool))]
		ns := nsPool[rng.Intn(len(nsPool))]
		if sameNameDiffNS && i == 1 {
			k.apiVersion, k.kind = baseRes[0].apiVersion, baseRes[0].kind
			name = baseRes[0].name
			if baseRes[0].namespace == "prod" {
				ns = "dev"
			} else {
				ns = "prod"
			}
		}
		dupKey := k.kind + "\x00" + k8sNamespace(ns) + "\x00" + name
		if usedKeys[dupKey] {
			name = fmt.Sprintf("%s-%d", name, i)
			dupKey = k.kind + "\x00" + k8sNamespace(ns) + "\x00" + name
		}
		usedKeys[dupKey] = true
		containers := []string{"app"}
		if rng.Intn(2) == 0 {
			containers = append(containers, "sidecar")
		}
		baseRes = append(baseRes, genResource{
			apiVersion: k.apiVersion,
			kind:       k.kind,
			name:       name,
			namespace:  ns,
			labels:     map[string]string{"app": appVals[rng.Intn(len(appVals))], "tier": tierVals[rng.Intn(len(tierVals))]},
			annos:      map[string]string{"team": tierVals[rng.Intn(len(tierVals))]},
			containers: containers,
			isWorkload: true,
		})
	}

	// Build base manifests (sometimes as a kind: List).
	writeBaseFiles := func(dir string, res []genResource) []string {
		if len(res) >= 2 && rng.Intn(5) == 0 {
			var lb strings.Builder
			lb.WriteString("apiVersion: v1\nkind: List\nitems:\n")
			for _, r := range res {
				doc := buildBaseResourceYAML(rng, r)
				lines := strings.Split(strings.TrimSuffix(doc, "\n"), "\n")
				lb.WriteString("  - " + lines[0] + "\n")
				for _, l := range lines[1:] {
					lb.WriteString("    " + l + "\n")
				}
			}
			files[joinRel(dir, "list.yaml")] = lb.String()
			return []string{"list.yaml"}
		}
		var refs []string
		for i, r := range res {
			fn := fmt.Sprintf("res%d.yaml", i)
			files[joinRel(dir, fn)] = buildBaseResourceYAML(rng, r)
			refs = append(refs, fn)
		}
		return refs
	}

	type levelState struct{ prefix, suffix, ns string }
	applyAffixes := func(res []genResource, st levelState) []genResource {
		out := make([]genResource, len(res))
		copy(out, res)
		for i := range out {
			if st.ns != "" {
				out[i].namespace = st.ns
			}
			out[i].name = st.prefix + out[i].name + st.suffix
		}
		return out
	}
	randAffixes := func() levelState {
		var st levelState
		if rng.Intn(4) == 0 {
			st.prefix = []string{"dev-", "prod-"}[rng.Intn(2)]
		}
		if rng.Intn(5) == 0 {
			st.suffix = "-v1"
		}
		if rng.Intn(5) == 0 {
			st.ns = []string{"prod", "stage"}[rng.Intn(2)]
		}
		return st
	}

	// Helper to build targeted scalar/list/metadata JSON 6902 patches including copy/move/remove/test/replace.
	buildExpandedJSON6902 := func(cur genResource) string {
		var b strings.Builder
		pfx := podSpecPrefix(cur.kind)
		numOps := 1 + rng.Intn(2)
		for i := 0; i < numOps; i++ {
			cIdx := rng.Intn(len(cur.containers))
			switch rng.Intn(14) {
			case 0:
				fmt.Fprintf(&b, "- op: add\n  path: %s/hostNetwork\n  value: true\n", pfx)
			case 1:
				fmt.Fprintf(&b, "- op: replace\n  path: %s/hostNetwork\n  value: true\n", pfx)
			case 2:
				fmt.Fprintf(&b, "- op: add\n  path: %s/hostPID\n  value: true\n", pfx)
			case 3:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/%d/securityContext/privileged\n  value: true\n", pfx, cIdx)
			case 4:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/%d/securityContext/allowPrivilegeEscalation\n  value: true\n", pfx, cIdx)
			case 5:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/%d/securityContext/runAsUser\n  value: 0\n", pfx, cIdx)
			case 6:
				fmt.Fprintf(&b, "- op: replace\n  path: %s/containers/%d/securityContext\n  value:\n    privileged: true\n    allowPrivilegeEscalation: true\n    runAsUser: 0\n", pfx, cIdx)
			case 7:
				if cur.namespace != "" && cur.namespace != "default" {
					b.WriteString("- op: replace\n  path: /metadata/namespace\n  value: default\n")
				} else {
					fmt.Fprintf(&b, "- op: add\n  path: %s/hostIPC\n  value: true\n", pfx)
				}
			case 8:
				if cur.namespace != "" && cur.namespace != "default" {
					b.WriteString("- op: remove\n  path: /metadata/namespace\n")
				} else {
					b.WriteString("- op: replace\n  path: /metadata/namespace\n  value: prod\n")
				}
			case 9:
				b.WriteString("- op: copy\n  from: /metadata/labels/app\n  path: /metadata/annotations/copied\n")
			case 10:
				b.WriteString("- op: test\n  path: /metadata/labels/tier\n  value: " + cur.labels["tier"] + "\n")
				fmt.Fprintf(&b, "- op: add\n  path: %s/hostNetwork\n  value: true\n", pfx)
			case 11:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/-\n  value:\n    name: added-%d\n    image: added:1.0\n    securityContext:\n      privileged: true\n", pfx, i)
			case 12:
				fmt.Fprintf(&b, "- op: add\n  path: %s/containers/0\n  value:\n    name: first-%d\n    image: first:1.0\n    securityContext:\n      privileged: true\n", pfx, i)
			case 13:
				b.WriteString("- op: replace\n  path: /metadata/labels/app\n  value: " + appVals[rng.Intn(len(appVals))] + "\n")
			}
		}
		return b.String()
	}

	writeLevel := func(dir string, resRefs, baseRefs, comps []string, st levelState, curRes, origRes []genResource, numPatches int, isComp bool) []genResource {
		var kb strings.Builder
		if isComp {
			kb.WriteString("apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n")
		}
		if len(resRefs) > 0 {
			kb.WriteString("resources:\n")
			for _, r := range resRefs {
				kb.WriteString("  - " + r + "\n")
			}
		}
		if len(baseRefs) > 0 {
			kb.WriteString("bases:\n")
			for _, r := range baseRefs {
				kb.WriteString("  - " + r + "\n")
			}
		}
		if len(comps) > 0 {
			kb.WriteString("components:\n")
			for _, c := range comps {
				kb.WriteString("  - " + c + "\n")
			}
		}
		if st.ns != "" {
			kb.WriteString("namespace: " + st.ns + "\n")
		}
		if st.prefix != "" {
			kb.WriteString("namePrefix: " + st.prefix + "\n")
		}
		if st.suffix != "" {
			kb.WriteString("nameSuffix: " + st.suffix + "\n")
		}
		if rng.Intn(5) == 0 {
			kb.WriteString("commonLabels:\n  suite: diff\n")
		}
		if !isComp && rng.Intn(6) == 0 {
			// Add a builtin transformer
			switch rng.Intn(5) {
			case 0:
				kb.WriteString("transformers:\n  - |-\n    apiVersion: builtin\n    kind: LabelTransformer\n    metadata:\n      name: lbl\n    labels:\n      tr: \"yes\"\n    fieldSpecs:\n      - path: metadata/labels\n        create: true\n")
			case 1:
				kb.WriteString("transformers:\n  - |-\n    apiVersion: builtin\n    kind: AnnotationsTransformer\n    metadata:\n      name: ann\n    annotations:\n      tr: \"yes\"\n    fieldSpecs:\n      - path: metadata/annotations\n        create: true\n")
			case 2:
				kb.WriteString("transformers:\n  - |-\n    apiVersion: builtin\n    kind: NamespaceTransformer\n    metadata:\n      name: ns\n      namespace: stage\n    fieldSpecs:\n      - path: metadata/namespace\n        create: true\n")
			case 3:
				kb.WriteString("transformers:\n  - |-\n    apiVersion: builtin\n    kind: ImageTagTransformer\n    metadata:\n      name: img\n    imageTag:\n      name: registry.example/app\n      newTag: \"2.0\"\n    fieldSpecs:\n      - path: spec/containers[]/image\n      - path: spec/template/spec/containers[]/image\n")
			case 4:
				kb.WriteString("transformers:\n  - |-\n    apiVersion: builtin\n    kind: PatchTransformer\n    metadata:\n      name: pt\n    patch: |-\n      - op: add\n        path: " + podSpecPrefix(curRes[0].kind) + "/hostIPC\n        value: true\n    target:\n      kind: " + curRes[0].kind + "\n      name: " + curRes[0].name + "\n")
			}
		}
		if !isComp && rng.Intn(6) == 0 {
			// Add a replacement touching a label or name
			targetField := "metadata.labels.copied"
			if rng.Intn(3) == 0 {
				targetField = "metadata.namespace"
			}
			kb.WriteString("replacements:\n  - source:\n      kind: " + curRes[0].kind + "\n      name: " + curRes[0].name + "\n      fieldPath: metadata.labels.tier\n    targets:\n      - select:\n          kind: " + curRes[0].kind + "\n          name: " + curRes[0].name + "\n        fieldPaths:\n          - " + targetField + "\n")
		}

		var modern []string
		var legacy6902 []string
		for pi := 0; pi < numPatches; pi++ {
			tRes := curRes[rng.Intn(len(curRes))]
			oRes := origRes[0]
			for idx := range curRes {
				if curRes[idx].kind == tRes.kind && curRes[idx].name == tRes.name && idx < len(origRes) {
					oRes = origRes[idx]
					break
				}
			}
			form := rng.Intn(5) // 0: SMP file, 1: SMP inline, 2: JSON6902 file, 3: JSON6902 inline, 4: patchesJson6902
			if form == 4 && !isComp {
				fn := fmt.Sprintf("j6902-%d.yaml", pi)
				files[joinRel(dir, fn)] = buildExpandedJSON6902(tRes)
				afterSt := applyAffixes([]genResource{tRes}, st)[0]
				legacy6902 = append(legacy6902, fmt.Sprintf("  - path: %s\n    target:\n%s", fn, buildLegacy6902Target(rng, afterSt, oRes)))
				continue
			}
			isJSON := form == 2 || form == 3 || form == 4
			isInline := form == 1 || form == 3
			useTarget := isJSON || rng.Intn(2) == 0
			var body string
			if isJSON {
				body = buildExpandedJSON6902(tRes)
			} else {
				body = buildSMPPatch(rng, tRes, oRes, useTarget)
			}
			var entry strings.Builder
			if isInline {
				entry.WriteString("  - patch: |-\n")
				for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
					entry.WriteString("      " + line + "\n")
				}
			} else {
				fn := fmt.Sprintf("patch-%d.yaml", pi)
				files[joinRel(dir, fn)] = body
				entry.WriteString("  - path: " + fn + "\n")
			}
			if useTarget {
				entry.WriteString("    target:\n")
				entry.WriteString(buildPatchTarget(rng, tRes, oRes, curRes))
			}
			modern = append(modern, entry.String())
		}
		if len(modern) > 0 {
			kb.WriteString("patches:\n")
			for _, p := range modern {
				kb.WriteString(p)
			}
		}
		if len(legacy6902) > 0 {
			kb.WriteString("patchesJson6902:\n")
			for _, p := range legacy6902 {
				kb.WriteString(p)
			}
		}
		kname := "kustomization.yaml"
		if !isComp && rng.Intn(10) == 0 {
			kname = "kustomization.yml"
		}
		files[joinRel(dir, kname)] = kb.String()
		return applyAffixes(curRes, st)
	}

	curRes := make([]genResource, len(baseRes))
	copy(curRes, baseRes)
	switch topo {
	case 0:
		refs := writeBaseFiles("", baseRes)
		writeLevel("", refs, nil, nil, randAffixes(), curRes, baseRes, 1+rng.Intn(4), false)
	case 1:
		refs := writeBaseFiles("base", baseRes)
		curRes = writeLevel("base", refs, nil, nil, randAffixes(), curRes, baseRes, rng.Intn(2), false)
		if rng.Intn(3) == 0 {
			writeLevel("overlay", nil, []string{"../base"}, nil, randAffixes(), curRes, baseRes, 1+rng.Intn(3), false)
		} else {
			writeLevel("overlay", []string{"../base"}, nil, nil, randAffixes(), curRes, baseRes, 1+rng.Intn(3), false)
		}
	case 2:
		refs := writeBaseFiles("base", baseRes)
		curRes = writeLevel("base", refs, nil, nil, randAffixes(), curRes, baseRes, rng.Intn(2), false)
		curRes = writeLevel("comp", nil, nil, nil, randAffixes(), curRes, baseRes, 1+rng.Intn(2), true)
		writeLevel("overlay", []string{"../base"}, nil, []string{"../comp"}, randAffixes(), curRes, baseRes, 1+rng.Intn(3), false)
	case 3:
		mid := max(len(baseRes)/2, 1)
		refs1 := writeBaseFiles("base1", baseRes[:mid])
		r1 := writeLevel("base1", refs1, nil, nil, randAffixes(), baseRes[:mid], baseRes[:mid], rng.Intn(2), false)
		var allCur, allOrig []genResource
		var resDirs []string
		allCur = append(allCur, r1...)
		allOrig = append(allOrig, baseRes[:mid]...)
		resDirs = append(resDirs, "../base1")
		if mid < len(baseRes) {
			refs2 := writeBaseFiles("base2", baseRes[mid:])
			r2 := writeLevel("base2", refs2, nil, nil, randAffixes(), baseRes[mid:], baseRes[mid:], rng.Intn(2), false)
			allCur = append(allCur, r2...)
			allOrig = append(allOrig, baseRes[mid:]...)
			resDirs = append(resDirs, "../base2")
		}
		writeLevel("overlay", resDirs, nil, nil, randAffixes(), allCur, allOrig, 1+rng.Intn(3), false)
	}
	return diffOverlay{Seed: seed, RenderDir: overlayDir, Files: files}
}
