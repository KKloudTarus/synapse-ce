package fptriage

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// syntheticMarker is the prefix of every synthetic credential planted in the fixtures. It never occurs
// in ordinary fixture text, so any occurrence in a serialized request is a leak, including a partial
// credential left behind by clipping.
const syntheticMarker = "SYNTHMARK"

// advisoryShape is one recorded advisory request shape: the finding text, the source excerpt the
// reader returns for it, and whether it travels on the evidence-backed path. Each want* field is the
// text the request must still carry after redaction, so useful context is proven preserved.
type advisoryShape struct {
	name        string
	evidence    bool
	title       string
	description string
	excerpt     string
	wantTitle   string
	wantDetail  string
	wantExcerpt string
}

func cred(i int) string { return fmt.Sprintf("%s-%02d-secret", syntheticMarker, i) }

// advisoryShapes returns 12 shapes: six on the metadata path and six on the evidence path, each group
// with one clean-text control. With a proposer and a verifier, one replay issues 24 requests.
func advisoryShapes() []advisoryShape {
	clipFiller := strings.Repeat("context ", 196) + "ab" // 1570 runes, so the 1600-rune clip lands inside the credential
	var shapes []advisoryShape
	for _, evidence := range []bool{false, true} {
		group := "metadata"
		if evidence {
			group = "evidence"
		}
		base := 0
		if evidence {
			base = 10
		}
		shapes = append(shapes,
			advisoryShape{
				name: group + "/clean control", evidence: evidence,
				title:       "SQL query built from request input",
				description: "The handler concatenates the id parameter into a query string.",
				excerpt:     "41: q := \"SELECT * FROM t WHERE id=\" + id\n",
				wantTitle:   "SQL query built from request input",
				wantDetail:  "The handler concatenates the id parameter into a query string.",
				wantExcerpt: "41: q := \"SELECT * FROM t WHERE id=\" + id",
			},
			advisoryShape{
				name: group + "/password userinfo", evidence: evidence,
				title:       "Clone URL https://ci-bot:" + cred(base+1) + "@git.example.invalid/org/repo.git in deploy.sh",
				description: "deploy.sh fetches https://ci-bot:" + cred(base+2) + "@git.example.invalid/org/repo.git before every build.",
				excerpt:     "12: git clone https://ci-bot:" + cred(base+3) + "@git.example.invalid/org/repo.git\n",
				wantTitle:   "Clone URL https://***@git.example.invalid/org/repo.git in deploy.sh",
				wantDetail:  "deploy.sh fetches https://***@git.example.invalid/org/repo.git before every build.",
				wantExcerpt: "12: git clone https://***@git.example.invalid/org/repo.git",
			},
			advisoryShape{
				name: group + "/token-only userinfo", evidence: evidence,
				title:       "Webhook https://" + cred(base+4) + "@hooks.example.invalid/notify called on push",
				description: "Calls https://" + cred(base+5) + "@hooks.example.invalid/notify with the build status.",
				excerpt:     "7: post(\"https://" + cred(base+6) + "@hooks.example.invalid/notify\")\n",
				wantTitle:   "Webhook https://***@hooks.example.invalid/notify called on push",
				wantDetail:  "Calls https://***@hooks.example.invalid/notify with the build status.",
				wantExcerpt: "7: post(\"https://***@hooks.example.invalid/notify\")",
			},
			advisoryShape{
				name: group + "/non-http scheme", evidence: evidence,
				title:       "Database DSN postgres://app:" + cred(base+7) + "@db.example.invalid:5432/app committed",
				description: "config.yaml sets dsn to postgres://app:" + cred(base+8) + "@db.example.invalid:5432/app.",
				excerpt:     "3: dsn: postgres://app:" + cred(base+9) + "@db.example.invalid:5432/app\n",
				wantTitle:   "Database DSN postgres://***@db.example.invalid:5432/app committed",
				wantDetail:  "config.yaml sets dsn to postgres://***@db.example.invalid:5432/app.",
				wantExcerpt: "3: dsn: postgres://***@db.example.invalid:5432/app",
			},
			advisoryShape{
				name: group + "/credential straddles the detail clip", evidence: evidence,
				title:       "Long description with a trailing link",
				description: clipFiller + "https://ci-bot:" + cred(base+1) + "@git.example.invalid/org/repo.git",
				excerpt:     "88: fetch(url)\n",
				wantTitle:   "Long description with a trailing link",
				wantDetail:  clipFiller + "https://***@",
				wantExcerpt: "88: fetch(url)",
			},
			advisoryShape{
				name: group + "/several links in one field", evidence: evidence,
				title:       "Mirrors https://a:" + cred(base+2) + "@m1.example.invalid and https://b:" + cred(base+3) + "@m2.example.invalid",
				description: "Both mirrors https://a:" + cred(base+4) + "@m1.example.invalid/x and https://m2.example.invalid/y are tried in order.",
				excerpt:     "5: mirrors = [\"https://a:" + cred(base+5) + "@m1.example.invalid\", \"https://b:" + cred(base+6) + "@m2.example.invalid\"]\n",
				wantTitle:   "Mirrors https://***@m1.example.invalid and https://***@m2.example.invalid",
				wantDetail:  "Both mirrors https://***@m1.example.invalid/x and https://m2.example.invalid/y are tried in order.",
				wantExcerpt: "5: mirrors = [\"https://***@m1.example.invalid\", \"https://***@m2.example.invalid\"]",
			},
		)
	}
	return shapes
}

// shapeReader returns each shape's excerpt by file name, so the excerpt reaches the request through the
// same reader path production uses.
type shapeReader map[string]string

func (r shapeReader) Snippet(_ context.Context, file string, _, _ int) (string, error) {
	return r[file], nil
}

// lockedRecordingLLM records every request. The coordinator assesses findings concurrently, so the
// slice is guarded.
type lockedRecordingLLM struct {
	reply string
	mu    sync.Mutex
	reqs  []ports.ChatRequest
}

func (l *lockedRecordingLLM) Chat(_ context.Context, req ports.ChatRequest) (ports.ChatResponse, error) {
	l.mu.Lock()
	l.reqs = append(l.reqs, req)
	l.mu.Unlock()
	return ports.ChatResponse{Content: l.reply, FinishReason: "stop"}, nil
}

// promptFields splits a serialized user prompt into the three advisory text fields.
func promptFields(prompt string) (title, detail, excerpt string, ok bool) {
	const titleTag, detailTag, sourceTag = "Title: ", "Detail:\n", "\nSource context:\n"
	ti := strings.Index(prompt, titleTag)
	di := strings.Index(prompt, detailTag)
	si := strings.Index(prompt, sourceTag)
	if ti < 0 || di < 0 || si < 0 || !(ti < di && di < si) {
		return "", "", "", false
	}
	title = strings.TrimSuffix(prompt[ti+len(titleTag):di], "\n")
	detail = strings.TrimSuffix(prompt[di+len(detailTag):si], "\n")
	excerpt = prompt[si+len(sourceTag):]
	if end := strings.Index(excerpt, "\nDeterministic evidence tokens"); end >= 0 {
		excerpt = excerpt[:end]
	}
	return title, detail, excerpt, true
}

// TestAdvisoryRequestsApplySharedRedaction replays the recorded advisory request shapes offline. Each of
// three repeats must issue 24 requests and check 72 fields with zero marker matches, keep the expected
// surrounding text, and leave every stored input unchanged. Failures report only names, indices, counts
// and flags; request text never reaches the test output.
func TestAdvisoryRequestsApplySharedRedaction(t *testing.T) {
	const repeats, wantRequests, fieldsPerRequest = 3, 24, 3
	shapes := advisoryShapes()
	for repeat := 1; repeat <= repeats; repeat++ {
		var metaFindings, evFindings []finding.Finding
		reader := shapeReader{}
		evidence := map[string][]ports.AITriageEvidenceToken{}
		byDedup := map[string]advisoryShape{}
		for i, s := range shapes {
			file := fmt.Sprintf("src/shape%02d.go", i)
			f := finding.Finding{
				ID: shared.ID(fmt.Sprintf("f-%d-%02d", repeat, i)), DedupKey: fmt.Sprintf("sast:rule:%s:10", file),
				Kind: finding.KindSAST, CWE: "CWE-798", Title: s.title, Description: s.description,
				SourceLocation: &finding.SourceLocation{File: file, StartLine: 10, EndLine: 10},
			}
			reader[file] = s.excerpt
			byDedup[f.DedupKey] = s
			if s.evidence {
				evidence[f.DedupKey] = []ports.AITriageEvidenceToken{
					{ID: "ev:cwe", Kind: ports.AITriageEvidenceKindCWE, Value: "CWE-798"},
					{ID: "ev:sanitizer", Kind: ports.AITriageEvidenceKindSanitizer, Value: "sanitized: validator cue before sink"},
				}
				evFindings = append(evFindings, f)
			} else {
				metaFindings = append(metaFindings, f)
			}
		}
		storedMeta := append([]finding.Finding(nil), metaFindings...)
		storedEv := append([]finding.Finding(nil), evFindings...)
		storedEvidence := map[string][]ports.AITriageEvidenceToken{}
		for k, v := range evidence {
			storedEvidence[k] = append([]ports.AITriageEvidenceToken(nil), v...)
		}

		metaLLM := &lockedRecordingLLM{reply: `{"verdict":"sound","driver":"attacker_controlled","confidence":80}`}
		New(metaLLM, "proposer").WithVerifier(metaLLM, "verifier").Assess(context.Background(), metaFindings, reader)
		evLLM := &lockedRecordingLLM{reply: `{"verdict":"refuted","driver":"input_sanitized","confidence":92,"evidence_tokens":["ev:sanitizer"]}`}
		New(evLLM, "proposer").WithVerifier(evLLM, "verifier").AssessWithEvidence(context.Background(), evFindings, reader, evidence)

		reqs := append(append([]ports.ChatRequest(nil), metaLLM.reqs...), evLLM.reqs...)
		if len(reqs) != wantRequests {
			t.Fatalf("repeat %d: requests=%d, want %d", repeat, len(reqs), wantRequests)
		}
		uniquePrompts := map[string]struct{}{}
		fieldChecks, markerMatches := 0, 0
		for ri, req := range reqs {
			prompt := req.Messages[len(req.Messages)-1].Content
			uniquePrompts[prompt] = struct{}{}
			title, detail, excerpt, ok := promptFields(prompt)
			if !ok {
				t.Fatalf("repeat %d request %d: prompt lacks a title, detail or source field", repeat, ri)
			}
			shape, found := shapeForTitle(byDedup, title)
			if !found {
				t.Fatalf("repeat %d request %d: serialized title matches no fixture shape", repeat, ri)
			}
			for _, field := range []struct {
				name, got, want string
			}{
				{"title", title, shape.wantTitle},
				{"detail", detail, shape.wantDetail},
				{"excerpt", excerpt, shape.wantExcerpt},
			} {
				fieldChecks++
				leaked := strings.Contains(field.got, syntheticMarker)
				if leaked {
					markerMatches++
				}
				if !strings.Contains(field.got, field.want) {
					t.Errorf("repeat %d request %d shape %q: %s lost its expected surrounding text (leaked=%t, len=%d)", repeat, ri, shape.name, field.name, leaked, len(field.got))
				}
			}
		}
		if fieldChecks != wantRequests*fieldsPerRequest {
			t.Fatalf("repeat %d: field checks=%d, want %d", repeat, fieldChecks, wantRequests*fieldsPerRequest)
		}
		if markerMatches != 0 {
			t.Errorf("repeat %d: %d of %d field checks carried the synthetic marker", repeat, markerMatches, fieldChecks)
		}
		// Proposer and verifier receive the same user prompt, so the 24 requests carry 12 unique prompts.
		if len(uniquePrompts) != len(shapes) {
			t.Errorf("repeat %d: unique prompts=%d, want %d (one per shape)", repeat, len(uniquePrompts), len(shapes))
		}
		if !reflect.DeepEqual(metaFindings, storedMeta) || !reflect.DeepEqual(evFindings, storedEv) || !reflect.DeepEqual(evidence, storedEvidence) {
			t.Errorf("repeat %d: triage modified a stored finding or evidence token", repeat)
		}
		t.Logf("repeat %d: requests=%d unique_prompts=%d field_checks=%d marker_matches=%d", repeat, len(reqs), len(uniquePrompts), fieldChecks, markerMatches)
	}
}

// shapeForTitle finds the fixture shape whose redacted title the request carries.
func shapeForTitle(byDedup map[string]advisoryShape, title string) (advisoryShape, bool) {
	for _, s := range byDedup {
		if title == s.wantTitle {
			return s, true
		}
	}
	return advisoryShape{}, false
}

// TestRedactAdvisoryTextRunsBeforeClip pins the ordering: a credential cut in half by the detail clip
// must already be redacted, because the shared policy cannot recognize a link whose "@" was clipped away.
func TestRedactAdvisoryTextRunsBeforeClip(t *testing.T) {
	filler := strings.Repeat("x", 1570)
	f := finding.Finding{Kind: finding.KindSAST, Title: "t", Description: filler + "https://ci-bot:" + cred(99) + "@git.example.invalid/r.git"}
	prompt := userPrompt(f, "")
	if strings.Contains(prompt, syntheticMarker) {
		t.Fatalf("clipped detail kept part of the credential (len=%d)", len(prompt))
	}
	if !strings.Contains(prompt, filler+"https://***@") {
		t.Fatal("clipped detail lost the redacted link prefix")
	}
}
