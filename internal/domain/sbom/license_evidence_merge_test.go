package sbom

import (
	"fmt"
	"math/rand"
	"reflect"
	"runtime"
	"slices"
	"testing"
)

// quadraticMerge is the earlier evidence merge, kept as the reference for order and content.
func quadraticMerge(dst, src []LicenseEvidence) []LicenseEvidence {
	for _, e := range src {
		if !slices.Contains(dst, e) {
			dst = append(dst, e)
		}
	}
	return dst
}

func lockfileObservation(i int) Component {
	return Component{
		PURL:              "pkg:composer/acme/lib@1.0.0",
		Name:              "acme/lib",
		Version:           "1.0.0",
		Licenses:          []License{{SPDXID: "MIT", Name: "MIT"}},
		LicenseEvidence:   []LicenseEvidence{{Value: "MIT", Source: "manifest", Path: fmt.Sprintf("app%d/composer.lock", i)}},
		LicenseSource:     LicenseSourceManifest,
		LicenseConfidence: "declared",
	}
}

// TestLicenseEvidenceMergeKeepsOrderAndContent pins that the indexed merge keeps the evidence, in order,
// that the old search kept, duplicates dropped included, through every merge path.
func TestLicenseEvidenceMergeKeepsOrderAndContent(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	pool := make([]LicenseEvidence, 12)
	for i := range pool {
		pool[i] = LicenseEvidence{Value: []string{"MIT", "Apache-2.0"}[i%2], Source: "manifest", Path: fmt.Sprintf("p%d", i/2), StartLine: i % 3}
	}
	var comps []Component
	var want []LicenseEvidence
	for i := 0; i < 200; i++ {
		c := lockfileObservation(0)
		c.LicenseEvidence = nil
		for j := r.Intn(4); j > 0; j-- {
			c.LicenseEvidence = append(c.LicenseEvidence, pool[r.Intn(len(pool))])
		}
		comps = append(comps, c)
		want = quadraticMerge(want, c.LicenseEvidence)
	}
	// The first component keeps its own evidence as it was, duplicates included, as before.
	want = append(append([]LicenseEvidence(nil), comps[0].LicenseEvidence...), quadraticMerge(slices.Clone(comps[0].LicenseEvidence), flatten(comps[1:]))[len(comps[0].LicenseEvidence):]...)

	if got := DedupeComponents(comps); len(got) != 1 || !reflect.DeepEqual(got[0].LicenseEvidence, want) {
		t.Fatalf("DedupeComponents evidence =\n%v\nwant\n%v", got[0].LicenseEvidence, want)
	}
	index := LicenseEvidenceIndex{}
	held := comps[0]
	plain := comps[0]
	for _, c := range comps[1:] {
		index.Merge(0, &held, c)
		plain.MergeLicenseData(c)
	}
	if !reflect.DeepEqual(held.LicenseEvidence, want) || !reflect.DeepEqual(plain.LicenseEvidence, want) {
		t.Fatalf("indexed or single merges differ from the reference:\nindexed %v\nsingle  %v\nwant    %v", held.LicenseEvidence, plain.LicenseEvidence, want)
	}
	if !reflect.DeepEqual(held, plain) {
		t.Fatalf("indexed merge changed another field:\n%+v\n%+v", held, plain)
	}
}

func flatten(comps []Component) []LicenseEvidence {
	var out []LicenseEvidence
	for _, c := range comps {
		out = append(out, c.LicenseEvidence...)
	}
	return out
}

// TestLicenseEvidenceIndexIsConsulted pins that an indexed merge asks the index, not the held evidence: an
// entry the index already records is not appended again.
func TestLicenseEvidenceIndexIsConsulted(t *testing.T) {
	held := lockfileObservation(0)
	recorded := lockfileObservation(1).LicenseEvidence[0]
	index := LicenseEvidenceIndex{0: {recorded: {}}}
	index.Merge(0, &held, lockfileObservation(1))
	if len(held.LicenseEvidence) != 1 {
		t.Fatalf("evidence = %v, want only the held entry", held.LicenseEvidence)
	}
}

// allocGrowth reports how much more memory folding 4x as many single-evidence observations into one
// component allocates. A merge that builds a set of everything collected so far allocates about 16x.
func allocGrowth(fold func(n int)) float64 {
	alloc := func(n int) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		fold(n)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	return float64(alloc(2000)) / float64(alloc(500))
}

// TestLicenseEvidenceMergeAllocatesLinearly pins that folding observations does not rebuild the evidence set
// on every merge.
func TestLicenseEvidenceMergeAllocatesLinearly(t *testing.T) {
	growth := allocGrowth(func(n int) {
		obs := make([]Component, n)
		for i := range obs {
			obs[i] = lockfileObservation(i)
		}
		if got := DedupeComponents(obs); len(got[0].LicenseEvidence) != n {
			t.Fatalf("kept %d evidence entries, want %d", len(got[0].LicenseEvidence), n)
		}
	})
	if growth > 6 {
		t.Fatalf("4x the observations allocated %.1fx the memory, want about 4x", growth)
	}
}
