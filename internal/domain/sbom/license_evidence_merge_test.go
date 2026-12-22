package sbom

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"
	"time"
)

// quadraticMerge is the evidence merge before #2474, kept as the reference for order and content.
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

// TestLicenseEvidenceMergeGrowsLinearly pins #2474 by comparing two sizes: folding 4x as many lockfiles into
// one component must cost far less than the 16x a search over all collected evidence costs.
func TestLicenseEvidenceMergeGrowsLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("timing comparison")
	}
	cost := func(n int) time.Duration {
		obs := make([]Component, n)
		for i := range obs {
			obs[i] = lockfileObservation(i)
		}
		best := time.Duration(1<<63 - 1)
		for round := 0; round < 3; round++ {
			start := time.Now()
			if got := DedupeComponents(obs); len(got[0].LicenseEvidence) != n {
				t.Fatalf("kept %d evidence entries, want %d", len(got[0].LicenseEvidence), n)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	small, large := cost(5000), cost(20000)
	if ratio := float64(large) / float64(small); ratio > 9 {
		t.Fatalf("4x the lockfiles cost %.1fx the time (%v -> %v), want about 4x", ratio, small, large)
	}
}
