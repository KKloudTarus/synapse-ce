package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/httpapi"
	domain "github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcomparison"
	"github.com/KKloudTarus/synapse-ce/internal/domain/authz"
	"github.com/KKloudTarus/synapse-ce/internal/domain/findinglineage"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/user"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/aup"
	lineageuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findinglineage"
)

func TestPostgresAssessmentComparisonReviewReplacement(t *testing.T) {
	ctx, pool := setupTestDB(t)
	const tenant shared.ID = "review-tenant"
	ctx = shared.WithTenant(ctx, tenant)
	cycle, baseline, current := createAssessmentComparisonSnapshots(t, ctx, pool, tenant, "review")
	clock := postgresLineageClock{now: current.FinalizedAt.Add(time.Minute)}
	ids := &postgresLineageIDs{prefix: "review"}
	lineage := NewFindingLineageRepository(pool)
	observation := func(name string, snapshot shared.ID) findinglineage.Observation {
		t.Helper()
		identity, obs := postgresFindingLineagePair(t, tenant, cycle, snapshot, name, name+"-observation", name+"-finding", name, clock.Now())
		if err := lineage.CreateIdentityWithObservation(ctx, identity, obs); err != nil {
			t.Fatal(err)
		}
		return obs
	}
	type pair struct{ source, target findinglineage.Observation }
	primary := pair{observation("source", current.ID), observation("target", baseline.ID)}
	other := pair{observation("other-source", current.ID), observation("other-target", baseline.ID)}
	candidate := func(p pair, score int) shared.ID {
		t.Helper()
		match, err := findinglineage.NewMatchCandidate(findinglineage.MatchCandidate{
			TenantID: tenant, CycleID: cycle, SnapshotID: current.ID, ID: ids.NewID(), ProducerKind: "sca", FindingKind: "vulnerability",
			Reason: findinglineage.ReasonMerge, FingerprintSchemaVersion: 1, Fingerprint: strings.Repeat("b", 64),
			SourceReferenceHash: fmt.Sprintf("%x", sha256.Sum256([]byte(p.source.ID))), CreatedAt: clock.Now(),
			Refs: []findinglineage.CandidateRef{
				{Position: 0, Role: findinglineage.RoleSource, ObservationID: p.source.ID, Method: findinglineage.MethodMatcher, ScoreMilli: 1000, Confidence: findinglineage.ConfidenceHigh},
				{Position: 1, Role: findinglineage.RoleCandidate, IdentityID: p.target.IdentityID, Method: findinglineage.MethodFingerprint, ScoreMilli: score, Confidence: findinglineage.ConfidenceHigh},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, created, err := lineage.CreateCandidate(ctx, match, ""); err != nil || !created {
			t.Fatalf("create candidate %s: created=%v err=%v", match.ID, created, err)
		}
		return match.ID
	}
	unlinkID, otherID := candidate(primary, 900), candidate(other, 900)

	token := rand.Text()
	auth := httpapi.NewAuthenticator(func(_ context.Context, presented string) (httpapi.Principal, error) {
		if presented != token {
			return httpapi.Principal{}, authz.ErrCredentialInvalid
		}
		return httpapi.Principal{ID: "owner", TenantID: tenant.String(), Role: string(user.RoleAdmin)}, nil
	})
	audit := NewAuditLog(pool)
	policy := aup.NewService(NewAUPStore(pool), audit, clock, "review")
	if err := policy.Accept(ctx, "owner", "review"); err != nil {
		t.Fatal(err)
	}
	jobs := NewJobQueue(pool, ids)
	open := func() (*comparisonuc.Service, http.Handler) {
		t.Helper()
		snapshots := NewAssessmentSnapshotRepository(pool)
		transactions := NewTenantTransactionRunner(pool)
		verification, err := comparisonuc.NewRetestVerificationReader(lineage, snapshots, NewRetestRepository(pool))
		if err != nil {
			t.Fatal(err)
		}
		service, err := comparisonuc.NewService(NewAssessmentComparisonRepository(pool), snapshots, NewAssessmentCycleRepository(pool), lineage, transactions, audit, clock, ids, verification, nil)
		if err != nil {
			t.Fatal(err)
		}
		reviewer, err := lineageuc.NewService(lineage, transactions, audit, clock, ids, nil)
		if err != nil {
			t.Fatal(err)
		}
		service.SetAPIStores(NewAssessmentCycleRequestRepository(pool), jobs, reviewer)
		router := httpapi.NewRouter(slog.New(slog.DiscardHandler), auth, nil, nil, policy, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
		router.SetAssessmentComparisons(service)
		return service, router.Handler()
	}
	service, handler := open()
	request := func(path, body string, version int64, status int, out any) {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "/api/v1/assessment-comparisons"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Idempotency-Key", ids.NewID().String())
		}
		if version > 0 {
			req.Header.Set("If-Match", fmt.Sprintf(`"%d"`, version))
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, status, response.Body)
		}
		if err := json.Unmarshal(response.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	type view struct {
		comparisonuc.ComparisonView
		items map[shared.ID]domain.Item
	}
	read := func(id shared.ID, status domain.Status) view {
		t.Helper()
		v := view{items: map[shared.ID]domain.Item{}}
		path := "/" + id.String()
		request(path, "", 0, http.StatusOK, &v.ComparisonView)
		if v.ID != id || v.Status != status || v.CompletedAt == nil || v.ContentHash == "" {
			t.Fatalf("comparison %s: status=%s, want completed %s", id, v.Status, status)
		}
		cursor := ""
		for {
			var page comparisonuc.ItemPage
			request(path+"/items?limit=1&cursor="+url.QueryEscape(cursor), "", 0, http.StatusOK, &page)
			if len(page.Items) != 1 {
				t.Fatalf("comparison %s: page size %d", id, len(page.Items))
			}
			item := page.Items[0]
			if _, duplicate := v.items[item.IdentityID]; duplicate {
				t.Fatalf("comparison %s: repeated identity %s", id, item.IdentityID)
			}
			stored, err := NewAssessmentComparisonRepository(pool).GetItem(ctx, tenant, id, item.ID)
			if err != nil || stored.IdentityID != item.IdentityID ||
				stored.BaselineObservationID != item.BaselineObservationID || stored.CurrentObservationID != item.CurrentObservationID {
				t.Fatalf("comparison %s item %s disagrees with PostgreSQL: %v", id, item.ID, err)
			}
			v.items[item.IdentityID] = item
			cursor = page.NextCursor
			if cursor == "" {
				break
			}
		}
		return v
	}
	generate := func(id shared.ID, status domain.Status) view {
		t.Helper()
		job, err := jobs.Claim(ctx, time.Minute, comparisonuc.JobKind)
		if err != nil || job == nil || job.TenantID != tenant {
			t.Fatalf("claim comparison job %s: %v", id, err)
		}
		var payload comparisonuc.Job
		if err := json.Unmarshal(job.Payload, &payload); err != nil || payload.ComparisonID != id {
			t.Fatalf("job id=%s, want %s: %v", payload.ComparisonID, id, err)
		}
		if err := service.HandleJob(ctx, job.Payload); err != nil {
			t.Fatal(err)
		}
		if err := jobs.Complete(ctx, job.ID, job.Fence); err != nil {
			t.Fatal(err)
		}
		return read(id, status)
	}
	review := func(v view, p pair, candidateID shared.ID, action comparisonuc.ReviewAction, stale bool) comparisonuc.ReviewResult {
		t.Helper()
		item := v.items[p.target.IdentityID]
		if !slices.Equal(item.ReviewCandidateIDs, []shared.ID{candidateID}) || len(item.ReviewCandidates) != 1 ||
			item.ReviewCandidates[0].ID != candidateID || !slices.Equal(item.ReviewCandidates[0].SourceObservationIDs, []shared.ID{p.source.ID}) {
			t.Fatalf("target %s: candidates=%+v", p.target.IdentityID, item.ReviewCandidates)
		}
		path := fmt.Sprintf("/%s/items/%s/%s", v.ID, item.ID, action)
		body := fmt.Sprintf(`{"candidate_id":%q,"source_observation_id":%q,"reason":"reviewed observations"}`, candidateID, p.source.ID)
		if stale {
			var rejected struct{ Error string }
			request(path, body, v.Version-1, http.StatusConflict, &rejected)
			if rejected.Error != comparisonuc.CodeComparisonVersionConflict {
				t.Fatalf("stale review error=%s", rejected.Error)
			}
			return comparisonuc.ReviewResult{}
		}
		var result comparisonuc.ReviewResult
		request(path, body, v.Version, http.StatusAccepted, &result)
		if result.OverrideEventID.IsZero() || result.SupersededComparisonID != v.ID || result.ReplacementComparisonID.IsZero() ||
			result.ReplacementComparisonID == v.ID || result.ReplacementStatus != domain.StatusQueued {
			t.Fatalf("review %s: %+v", action, result)
		}
		t.Logf("202 %s candidate=%s override=%s replacement=%s", action, candidateID, result.OverrideEventID, result.ReplacementComparisonID)
		return result
	}
	assertDecision := func(p pair, candidateID, overrideID shared.ID, action findinglineage.OverrideAction) {
		t.Helper()
		resolution, role := findinglineage.ResolutionConfirmExisting, findinglineage.RoleSelected
		if action == findinglineage.OverrideUnlink {
			resolution, role = findinglineage.ResolutionUnlink, findinglineage.RoleExcluded
		}
		match, err := lineage.GetCandidate(ctx, tenant, cycle, candidateID)
		if err != nil || match.Status != findinglineage.CandidateResolved {
			t.Fatalf("candidate %s status=%s err=%v", candidateID, match.Status, err)
		}
		events, err := lineage.ListCandidateResolutions(ctx, tenant, cycle, candidateID)
		if err != nil || len(events) != 1 || events[0].CandidateID != candidateID || events[0].Action != resolution || events[0].Actor != "owner" ||
			len(events[0].AfterRefs) != 2 || events[0].AfterRefs[0].ObservationID != p.source.ID ||
			events[0].AfterRefs[1].IdentityID != p.target.IdentityID || events[0].AfterRefs[1].Role != role {
			t.Fatalf("candidate %s resolutions=%+v err=%v", candidateID, events, err)
		}
		active, err := lineage.GetActiveOverride(ctx, tenant, cycle, p.source.ID)
		if err != nil || active.ID != overrideID || active.Action != action || active.Actor != "owner" ||
			active.SourceObservationID != p.source.ID || active.SourceIdentityID != p.source.IdentityID || active.TargetIdentityID != p.target.IdentityID {
			t.Fatalf("override %s: %+v err=%v", overrideID, active, err)
		}
	}
	assertItems := func(v view, linked bool) {
		t.Helper()
		got := map[shared.ID][2]shared.ID{}
		for identity, item := range v.items {
			got[identity] = [2]shared.ID{item.BaselineObservationID, item.CurrentObservationID}
		}
		want := map[shared.ID][2]shared.ID{other.target.IdentityID: {other.target.ID, other.source.ID}}
		if linked {
			want[primary.target.IdentityID] = [2]shared.ID{primary.target.ID, primary.source.ID}
		} else {
			want[primary.target.IdentityID] = [2]shared.ID{primary.target.ID, ""}
			want[primary.source.IdentityID] = [2]shared.ID{"", primary.source.ID}
		}
		t.Logf("comparison %s %s identities [baseline current] %v", v.ID, v.Status, got)
		if !maps.Equal(got, want) {
			t.Fatalf("comparison %s identities: got %v, want %v", v.ID, got, want)
		}
	}

	var start comparisonuc.QueueResult
	request("", fmt.Sprintf(`{"baseline_snapshot_id":%q,"current_snapshot_id":%q,"mode":"lifecycle"}`, baseline.ID, current.ID), 0, http.StatusAccepted, &start)
	initial := generate(start.Comparison.ID, domain.StatusNeedsReview)
	confirmed := review(initial, other, otherID, comparisonuc.ReviewConfirm, false)
	pending := generate(confirmed.ReplacementComparisonID, domain.StatusNeedsReview)
	assertItems(pending, false)
	unlinked := review(pending, primary, unlinkID, comparisonuc.ReviewUnlink, false)
	separate := generate(unlinked.ReplacementComparisonID, domain.StatusComplete)
	assertDecision(primary, unlinkID, unlinked.OverrideEventID, findinglineage.OverrideUnlink)
	assertDecision(other, otherID, confirmed.OverrideEventID, findinglineage.OverrideConfirm)
	assertItems(separate, false)

	pool.Reset()
	lineage = NewFindingLineageRepository(pool)
	service, handler = open()
	if !reflect.DeepEqual(read(separate.ID, domain.StatusComplete), separate) {
		t.Fatal("completed comparison changed after reload")
	}

	// A new candidate changes the generation input while both decisions remain active.
	laterID := candidate(primary, 950)
	replacement, replaced, err := service.Replace(ctx, comparisonuc.ReplaceInput{TenantID: tenant, ComparisonID: separate.ID, Actor: "owner"})
	if err != nil || !replaced {
		t.Fatalf("regenerate comparison: replaced=%v err=%v", replaced, err)
	}
	again := generate(replacement.ID, domain.StatusNeedsReview)
	assertItems(again, false)
	review(again, primary, laterID, comparisonuc.ReviewConfirm, true)
	if !reflect.DeepEqual(read(again.ID, domain.StatusNeedsReview), again) {
		t.Fatal("rejected review changed current comparison")
	}
	if next, err := lineage.GetCandidate(ctx, tenant, cycle, laterID); err != nil || next.Status != findinglineage.CandidateOpen {
		t.Fatalf("candidate after rejected review %s: status=%s err=%v", laterID, next.Status, err)
	}
	assertDecision(primary, unlinkID, unlinked.OverrideEventID, findinglineage.OverrideUnlink)
	assertDecision(other, otherID, confirmed.OverrideEventID, findinglineage.OverrideConfirm)

	later := review(again, primary, laterID, comparisonuc.ReviewConfirm, false)
	final := generate(later.ReplacementComparisonID, domain.StatusComplete)
	assertItems(final, true)
	assertDecision(primary, laterID, later.OverrideEventID, findinglineage.OverrideConfirm)
	assertDecision(other, otherID, confirmed.OverrideEventID, findinglineage.OverrideConfirm)
	history, err := lineage.ListOverrideEvents(ctx, tenant, cycle, primary.source.ID)
	if err != nil || len(history) != 2 || history[0].ID != unlinked.OverrideEventID || history[0].Action != findinglineage.OverrideUnlink ||
		history[1].PriorEventID != history[0].ID || history[1].ID != later.OverrideEventID || history[1].Action != findinglineage.OverrideConfirm {
		t.Fatalf("override history=%+v err=%v", history, err)
	}

	for _, old := range []struct {
		before view
		next   shared.ID
	}{{initial, pending.ID}, {pending, separate.ID}, {separate, again.ID}, {again, final.ID}} {
		after := read(old.before.ID, domain.StatusSuperseded)
		if after.SupersededBy != old.next || after.ContentHash != old.before.ContentHash ||
			!reflect.DeepEqual(after.Summary, old.before.Summary) || !reflect.DeepEqual(after.items, old.before.items) {
			t.Fatalf("superseded comparison %s changed or points to %s", after.ID, after.SupersededBy)
		}
	}
}
