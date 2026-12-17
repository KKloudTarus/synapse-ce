package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/domain/findinglineage"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	userdom "github.com/KKloudTarus/synapse-ce/internal/domain/user"
	lineageuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findinglineage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestPostgresOpenCandidatesBatchAndValidateReferences(t *testing.T) {
	ctx, pool := setupTestDB(t)
	tenant := shared.ID("review-tenant")
	cycle, snapshot := createFindingLineageSnapshot(t, ctx, pool, tenant, "open-reviews")
	now := time.Now().UTC().Truncate(time.Microsecond)
	candidate := func(i int) findinglineage.MatchCandidate {
		t.Helper()
		value, err := findinglineage.NewMatchCandidate(findinglineage.MatchCandidate{
			TenantID: tenant, CycleID: cycle, SnapshotID: snapshot, ID: shared.ID(fmt.Sprintf("review-%03d", i)),
			ProducerKind: "manual", FindingKind: "review", Reason: findinglineage.ReasonInsufficientAnchor, CreatedAt: now,
			Refs: []findinglineage.CandidateRef{
				{Position: 0, Role: findinglineage.RoleSource, ExternalReferenceHash: fmt.Sprintf("%064x", i), Method: findinglineage.MethodManual, Confidence: findinglineage.ConfidenceHigh, ReasonPayload: map[string]string{"label": fmt.Sprint(i)}},
				{Position: 1, Role: findinglineage.RoleExcluded, ExternalReferenceHash: fmt.Sprintf("%064x", i+500), Method: findinglineage.MethodManual, Confidence: findinglineage.ConfidenceLow},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return value
	}

	const count = 257
	if err := WithTenant(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
		for i := count; i >= 0; i-- {
			value := candidate(i)
			if i == 0 {
				value.Status, value.ResolvedAt = findinglineage.CandidateResolved, &now
			}
			if err := insertFindingCandidate(ctx, tx, value); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	counter := &snapshotQueryCounter{}
	config := pool.Config()
	config.ConnConfig.Tracer = counter
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	repository := NewFindingLineageRepository(traced)
	err = NewTenantTransactionRunner(traced).Run(ctx, tenant, func(txCtx context.Context) error {
		before := counter.queries.Load()
		got, err := repository.ListOpenCandidatesBySnapshot(txCtx, tenant, cycle, snapshot)
		if err != nil {
			return err
		}
		if queries := counter.queries.Load() - before; queries > 3 {
			t.Errorf("got %d queries for %d open candidates, want at most one header and two reference queries", queries, count)
		}
		if len(got) != count {
			t.Fatalf("got %d open candidates, want %d", len(got), count)
		}
		for i, item := range got {
			want := candidate(i + 1)
			if item.ID != want.ID || item.Status != findinglineage.CandidateOpen || !reflect.DeepEqual(item.Refs, want.Refs) {
				t.Fatalf("open candidate %d = %+v, want %+v", i, item, want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if other, err := repository.ListOpenCandidatesBySnapshot(ctx, "other", cycle, snapshot); err != nil || len(other) != 0 {
		t.Fatalf("cross-tenant candidates=%v err=%v", other, err)
	}
	// A malformed final batch must fail the whole read, including headers without references.
	for _, missing := range []bool{false, true} {
		bad := candidate(count + 1)
		bad.Refs[1].Position = 2
		if missing {
			bad.Refs = nil
		}
		err := NewTenantTransactionRunner(pool).Run(ctx, tenant, func(txCtx context.Context) error {
			if err := WithTenant(txCtx, pool, tenant.String(), func(tx pgx.Tx) error {
				return insertFindingCandidate(txCtx, tx, bad)
			}); err != nil {
				return err
			}
			_, err := repository.ListOpenCandidatesBySnapshot(txCtx, tenant, cycle, snapshot)
			return err
		})
		if !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("missing references=%v, want validation error, got %v", missing, err)
		}
	}
}

func TestPostgresFindingLineageRepositoryRLSCollisionCASAndImmutability(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantA := shared.ID(fmt.Sprintf("lineage-tenant-a-%d", suffix))
	tenantB := shared.ID(fmt.Sprintf("lineage-tenant-b-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantA, fmt.Sprintf("a-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, tenantB, shared.ID(fmt.Sprintf("lineage-other-%d", suffix)), "", "")
	repository := NewFindingLineageRepository(pool)
	now := time.Now().UTC().Truncate(time.Microsecond)

	identityOne, observationOne := postgresFindingLineagePair(t, tenantA, cycleID, snapshotID, "identity-one", "observation-one", "source-one", "collision", now)
	identityTwo, observationTwo := postgresFindingLineagePair(t, tenantA, cycleID, snapshotID, "identity-two", "observation-two", "source-two", "collision", now.Add(time.Second))
	if err := repository.CreateIdentityWithObservation(ctx, identityOne, observationOne); err != nil {
		t.Fatal(err)
	}
	if err := repository.CreateIdentityWithObservation(ctx, identityTwo, observationTwo); err != nil {
		t.Fatal(err)
	}
	identities, err := repository.FindIdentitiesByFingerprint(ctx, tenantA, cycleID, "sca", "vulnerability", 1, "repo:example", identityOne.LineageFingerprint)
	if err != nil || len(identities) != 2 {
		t.Fatalf("fingerprint identities=%+v err=%v", identities, err)
	}
	if _, err := repository.GetIdentity(ctx, tenantB, cycleID, identityOne.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant identity read=%v", err)
	}

	aliasFingerprint, err := findinglineage.HashAlias("sca", "vulnerability", "repo:example", 1, "legacy:one")
	if err != nil {
		t.Fatal(err)
	}
	alias := findinglineage.Alias{
		TenantID: tenantA, CycleID: cycleID, ID: "alias-one", IdentityID: identityOne.ID, ProducerKind: "sca",
		FindingKind: "vulnerability", TargetCanonical: "repo:example", SchemaVersion: 1, Fingerprint: aliasFingerprint,
		ApprovedBy: "reviewer", ApprovedAt: now,
	}
	if created, err := repository.AppendAlias(ctx, alias); err != nil || !created {
		t.Fatalf("append alias created=%v err=%v", created, err)
	}
	if created, err := repository.AppendAlias(ctx, alias); err != nil || created {
		t.Fatalf("replay alias created=%v err=%v", created, err)
	}
	wrongAlias := alias
	wrongAlias.ID, wrongAlias.TargetCanonical = "alias-wrong-namespace", "repo:other"
	wrongAlias.Fingerprint, err = findinglineage.HashAlias("sca", "vulnerability", wrongAlias.TargetCanonical, 1, "legacy:other")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AppendAlias(ctx, wrongAlias); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-namespace alias error=%v", err)
	}
	wrongObservation := observationOne
	wrongObservation.ID, wrongObservation.SourceFindingID, wrongObservation.FindingKind = "observation-wrong-namespace", "source-wrong", "sast"
	if err := repository.AppendObservation(ctx, wrongObservation); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-namespace observation error=%v", err)
	}
	aliased, err := repository.FindIdentitiesByAlias(ctx, tenantA, cycleID, "sca", "vulnerability", 1, "repo:example", aliasFingerprint)
	if err != nil || len(aliased) != 1 || aliased[0].ID != identityOne.ID {
		t.Fatalf("aliased identities=%+v err=%v", aliased, err)
	}

	sourceHash, err := findinglineage.SourceReferenceHash("sca", "vulnerability", "repo:example", "incoming", "")
	if err != nil {
		t.Fatal(err)
	}
	refs := []findinglineage.CandidateRef{
		{Position: 0, Role: findinglineage.RoleSource, ExternalReferenceHash: sourceHash, Method: findinglineage.MethodFingerprint, ScoreMilli: 1000, Confidence: findinglineage.ConfidenceHigh},
		{Position: 1, Role: findinglineage.RoleCandidate, IdentityID: identityOne.ID, Method: findinglineage.MethodFingerprint, ScoreMilli: 1000, Confidence: findinglineage.ConfidenceHigh},
		{Position: 2, Role: findinglineage.RoleCandidate, IdentityID: identityTwo.ID, Method: findinglineage.MethodFingerprint, ScoreMilli: 1000, Confidence: findinglineage.ConfidenceHigh},
	}
	newCandidate := func(id shared.ID) findinglineage.MatchCandidate {
		candidate, err := findinglineage.NewMatchCandidate(findinglineage.MatchCandidate{
			TenantID: tenantA, CycleID: cycleID, SnapshotID: snapshotID, ID: id, ProducerKind: "sca", FindingKind: "vulnerability",
			Reason: findinglineage.ReasonFingerprintCollision, FingerprintSchemaVersion: 1, Fingerprint: identityOne.LineageFingerprint,
			SourceReferenceHash: sourceHash, Refs: refs, CreatedAt: now.Add(2 * time.Second),
		})
		if err != nil {
			t.Fatal(err)
		}
		return candidate
	}

	type candidateResult struct {
		candidate findinglineage.MatchCandidate
		created   bool
		err       error
	}
	results := make(chan candidateResult, 2)
	var wait sync.WaitGroup
	for index := 0; index < 2; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			candidate, created, err := repository.CreateCandidate(context.Background(), newCandidate(shared.ID(fmt.Sprintf("candidate-%d", index))), shared.ID(fmt.Sprintf("supersession-%d", index)))
			results <- candidateResult{candidate: candidate, created: created, err: err}
		}(index)
	}
	wait.Wait()
	close(results)
	var winner findinglineage.MatchCandidate
	var creates, replays int
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.created {
			creates++
			winner = result.candidate
		} else {
			replays++
		}
	}
	if creates != 1 || replays != 1 || winner.ID.IsZero() {
		t.Fatalf("candidate concurrency creates=%d replays=%d winner=%+v", creates, replays, winner)
	}

	identityThree, observationThree := postgresFindingLineagePair(t, tenantA, cycleID, snapshotID, "identity-three", "observation-three", "source-three", "collision", now.Add(3*time.Second))
	if err := repository.CreateIdentityWithObservation(ctx, identityThree, observationThree); err != nil {
		t.Fatal(err)
	}
	changedRefs := append(append([]findinglineage.CandidateRef(nil), refs...), findinglineage.CandidateRef{
		Position: 3, Role: findinglineage.RoleCandidate, IdentityID: identityThree.ID, Method: findinglineage.MethodFingerprint, ScoreMilli: 1000, Confidence: findinglineage.ConfidenceHigh,
	})
	changed, err := findinglineage.NewMatchCandidate(findinglineage.MatchCandidate{
		TenantID: tenantA, CycleID: cycleID, SnapshotID: snapshotID, ID: "candidate-changed", ProducerKind: "sca", FindingKind: "vulnerability",
		Reason: findinglineage.ReasonFingerprintCollision, FingerprintSchemaVersion: 1, Fingerprint: identityOne.LineageFingerprint,
		SourceReferenceHash: sourceHash, Refs: changedRefs, CreatedAt: now.Add(4 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	changed, created, err := repository.CreateCandidate(ctx, changed, "candidate-auto-supersession")
	if err != nil || !created {
		t.Fatalf("changed candidate=%+v created=%v err=%v", changed, created, err)
	}
	prior, err := repository.GetCandidate(ctx, tenantA, cycleID, winner.ID)
	if err != nil || prior.Status != findinglineage.CandidateSuperseded || prior.SupersededByCandidateID != changed.ID {
		t.Fatalf("prior candidate=%+v err=%v", prior, err)
	}
	resolutionEvents, err := repository.ListCandidateResolutions(ctx, tenantA, cycleID, winner.ID)
	if err != nil || len(resolutionEvents) != 1 || resolutionEvents[0].Action != findinglineage.ResolutionSupersede {
		t.Fatalf("automatic resolutions=%+v err=%v", resolutionEvents, err)
	}

	if err := WithTenant(ctx, pool, tenantA.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE finding_match_candidates SET fingerprint=$1 WHERE tenant_id=$2 AND cycle_id=$3 AND id=$4`, strings.Repeat("f", 64), tenantA.String(), cycleID.String(), changed.ID.String())
		return err
	}); err == nil {
		t.Fatal("candidate immutable fingerprint accepted mutation")
	}

	updated, resolution, err := findinglineage.ResolveCandidate(changed, "resolution-dismiss", findinglineage.ResolutionDismiss,
		"reviewer", "not actionable", nil, "", 1, "", now.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	staleUpdated, staleResolution, err := findinglineage.ResolveCandidate(changed, "resolution-stale", findinglineage.ResolutionDismiss,
		"reviewer", "duplicate decision", nil, "", 1, "", now.Add(6*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	resolved, storedResolution, applied, err := repository.ResolveCandidateCAS(ctx, updated, resolution)
	if err != nil || !applied || resolved.Status != findinglineage.CandidateResolved || storedResolution.Version != 2 {
		t.Fatalf("resolved=%+v event=%+v applied=%v err=%v", resolved, storedResolution, applied, err)
	}
	if _, _, _, err := repository.ResolveCandidateCAS(ctx, staleUpdated, staleResolution); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale resolution=%v", err)
	}
	if replayed, _, applied, err := repository.ResolveCandidateCAS(ctx, updated, resolution); err != nil || applied || replayed.ID != resolved.ID {
		t.Fatalf("resolution replay=%+v applied=%v err=%v", replayed, applied, err)
	}

	override, err := findinglineage.NewOverrideEvent(findinglineage.OverrideEvent{
		TenantID: tenantA, CycleID: cycleID, ID: "override-one", Action: findinglineage.OverrideConfirm,
		SourceObservationID: observationOne.ID, SourceIdentityID: identityOne.ID, TargetObservationID: observationTwo.ID,
		TargetIdentityID: identityTwo.ID, Actor: "reviewer", Reason: "confirmed merge", Version: 1, CreatedAt: now.Add(7 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, applied, err := repository.AppendOverrideCAS(ctx, override); err != nil || !applied {
		t.Fatalf("append override applied=%v err=%v", applied, err)
	}
	if _, applied, err := repository.AppendOverrideCAS(ctx, override); err != nil || applied {
		t.Fatalf("override replay applied=%v err=%v", applied, err)
	}
	staleOverride, err := findinglineage.NewOverrideEvent(findinglineage.OverrideEvent{
		TenantID: tenantA, CycleID: cycleID, ID: "override-stale", Action: findinglineage.OverrideUnlink,
		SourceObservationID: observationOne.ID, TargetIdentityID: identityTwo.ID, Actor: "reviewer", Reason: "stale unlink",
		Version: 1, CreatedAt: now.Add(8 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := repository.AppendOverrideCAS(ctx, staleOverride); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale override=%v", err)
	}
	active, err := repository.GetActiveOverride(ctx, tenantA, cycleID, observationOne.ID)
	if err != nil || active.ID != override.ID {
		t.Fatalf("active override=%+v err=%v", active, err)
	}

	if err := WithTenant(ctx, pool, tenantA.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE finding_identities SET lineage_fingerprint=$1 WHERE tenant_id=$2 AND cycle_id=$3 AND id=$4`, strings.Repeat("e", 64), tenantA.String(), cycleID.String(), identityOne.ID.String())
		return err
	}); err == nil {
		t.Fatal("identity accepted mutation")
	}
	if err := WithTenant(ctx, pool, tenantA.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM finding_match_resolution_events WHERE tenant_id=$1 AND cycle_id=$2 AND id=$3`, tenantA.String(), cycleID.String(), resolution.ID.String())
		return err
	}); err == nil {
		t.Fatal("resolution event accepted deletion")
	}

	for _, table := range []string{
		"finding_identities", "finding_identity_aliases", "finding_observations", "finding_match_candidates",
		"finding_match_candidate_refs", "finding_match_resolution_events", "finding_match_override_events", "finding_lineage_skip_records",
	} {
		var enabled, forced bool
		if err := pool.QueryRow(ctx, `SELECT relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid=$1::regclass`, table).Scan(&enabled, &forced); err != nil || !enabled || !forced {
			t.Fatalf("RLS %s enabled=%v forced=%v err=%v", table, enabled, forced, err)
		}
	}
}

func TestPostgresFindingLineageConcurrentFirstObservationCreatesOneIdentity(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("lineage-first-tenant-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantID, fmt.Sprintf("first-%d", suffix))
	repository := NewFindingLineageRepository(pool)
	clock := postgresLineageClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	services := make([]*lineageuc.Service, 2)
	for index := range services {
		var err error
		services[index], err = lineageuc.NewService(repository, NewTenantTransactionRunner(pool), postgresLineageAudit{}, clock, &postgresLineageIDs{prefix: fmt.Sprintf("first-%d", index)}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	results := make(chan lineageuc.Result, 2)
	errorsOut := make(chan error, 2)
	var wait sync.WaitGroup
	for index := range services {
		index := index
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := services[index].Correlate(context.Background(), lineageuc.CorrelateInput{
				TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
				ProducerKind: "sca", FindingKind: "vulnerability", FingerprintSchemaVersion: 1,
				FingerprintInput: findinglineage.FingerprintCanonicalInputV1{
					CanonicalizationVersion: 1, ProducerKind: "sca", TargetIdentitySchemaVersion: 1,
					TargetIdentityCanonical: "repo:concurrent", IdentityFields: map[string]findinglineage.CanonicalValue{"rule": findinglineage.Text("same")},
				},
				InputTrusted: true, OwnershipValidated: true, RedactionComplete: true, Actor: "scanner",
				Observation: lineageuc.ObservationInput{
					ID: shared.ID(fmt.Sprintf("first-observation-%d", index)), SourceFindingID: fmt.Sprintf("first-source-%d", index),
					Severity: shared.SeverityHigh, ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "scanner"}, ObservedAt: clock.now,
				},
			})
			if err != nil {
				errorsOut <- err
				return
			}
			results <- result
		}()
	}
	wait.Wait()
	close(results)
	close(errorsOut)
	for err := range errorsOut {
		t.Fatal(err)
	}
	created, matched := 0, 0
	for result := range results {
		switch result.Outcome {
		case lineageuc.OutcomeCreated:
			created++
		case lineageuc.OutcomeMatched:
			matched++
		}
	}
	fingerprint, err := findinglineage.CanonicalizeFingerprintV1(findinglineage.FingerprintCanonicalInputV1{
		CanonicalizationVersion: 1, ProducerKind: "sca", TargetIdentitySchemaVersion: 1,
		TargetIdentityCanonical: "repo:concurrent", IdentityFields: map[string]findinglineage.CanonicalValue{"rule": findinglineage.Text("same")},
	})
	if err != nil {
		t.Fatal(err)
	}
	identities, err := repository.FindIdentitiesByFingerprint(ctx, tenantID, cycleID, "sca", "vulnerability", 1, "repo:concurrent", fingerprint.Fingerprint)
	if err != nil || created != 1 || matched != 1 || len(identities) != 1 {
		t.Fatalf("created=%d matched=%d identities=%+v err=%v", created, matched, identities, err)
	}
}

func TestPostgresSCAMatcherProvisionalIdentityAndCandidate(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("sca-lineage-tenant-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantID, fmt.Sprintf("sca-%d", suffix))
	clock := postgresLineageClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	ids := &postgresLineageIDs{prefix: fmt.Sprintf("sca-%d", suffix)}
	service, err := lineageuc.NewService(NewFindingLineageRepository(pool), NewTenantTransactionRunner(pool), postgresLineageAudit{}, clock, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := lineageuc.NewSCAMatcherV1(nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := matcher.Build(lineageuc.SCAFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", AdvisoryID: "CVE-2026-9090", PackagePURL: "pkg:npm/left-pad@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	input := plan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("sca-source-%d", suffix), Severity: shared.SeverityHigh,
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "sca-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	result, err := service.Correlate(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != lineageuc.OutcomeReview || result.Identity == nil || result.Observation == nil || result.Candidate == nil {
		t.Fatalf("provisional result=%+v", result)
	}
	if result.Candidate.Reason != findinglineage.ReasonInsufficientAnchor || len(result.Candidate.Refs) != 2 || result.Candidate.Refs[1].IdentityID != result.Identity.ID {
		t.Fatalf("provisional candidate=%+v", result.Candidate)
	}
	repository := NewFindingLineageRepository(pool)
	if _, err := repository.GetIdentity(ctx, tenantID, cycleID, result.Identity.ID); err != nil {
		t.Fatalf("load provisional identity: %v", err)
	}
	if _, err := repository.GetCandidate(ctx, tenantID, cycleID, result.Candidate.ID); err != nil {
		t.Fatalf("load provisional candidate: %v", err)
	}
}

func TestPostgresSASTMatcherCanonicalIdentityAndTenantIsolation(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("sast-lineage-tenant-%d", suffix))
	otherTenantID := shared.ID(fmt.Sprintf("sast-lineage-other-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantID, fmt.Sprintf("sast-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, otherTenantID, shared.ID(fmt.Sprintf("sast-lineage-other-assessment-%d", suffix)), "", "")
	clock := postgresLineageClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	ids := &postgresLineageIDs{prefix: fmt.Sprintf("sast-%d", suffix)}
	service, err := lineageuc.NewService(NewFindingLineageRepository(pool), NewTenantTransactionRunner(pool), postgresLineageAudit{}, clock, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := lineageuc.NewSASTMatcherV1(nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := matcher.Build(lineageuc.SASTFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", RepoPath: "src/handler.go", RuleKey: "go:sqli",
		Anchor: lineageuc.SASTAnchorV1{Kind: lineageuc.SASTAnchorSymbol, SchemaVersion: 1, LanguageID: "go", QualifiedSymbol: "example.Handler.Serve"},
	})
	if err != nil {
		t.Fatal(err)
	}
	input := plan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("sast-source-%d", suffix), Severity: shared.SeverityHigh, Location: "src/handler.go:42",
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "sast-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	result, err := service.Correlate(ctx, input)
	if err != nil || result.Outcome != lineageuc.OutcomeCreated || result.Identity == nil || result.Observation == nil {
		t.Fatalf("SAST result=%+v err=%v", result, err)
	}
	repository := NewFindingLineageRepository(pool)
	stored, err := repository.GetIdentity(ctx, tenantID, cycleID, result.Identity.ID)
	if err != nil || stored.ProducerKind != "sast" || stored.FindingKind != "sast" || !strings.Contains(string(stored.CanonicalIdentityFields), "example.Handler.Serve") {
		t.Fatalf("stored SAST identity=%+v err=%v", stored, err)
	}
	if _, err := repository.GetIdentity(ctx, otherTenantID, cycleID, result.Identity.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant SAST identity read=%v", err)
	}

	provisionalPlan, err := matcher.Build(lineageuc.SASTFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", LegacyDedupKey: "cq:sast:broken",
		LegacySourceValidated: true, LegacyOwnershipValid: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	provisionalInput := provisionalPlan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("sast-legacy-source-%d", suffix), Severity: shared.SeverityHigh,
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "sast-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	provisional, err := service.Correlate(ctx, provisionalInput)
	if err != nil || provisional.Outcome != lineageuc.OutcomeReview || provisional.Identity == nil || provisional.Candidate == nil {
		t.Fatalf("provisional SAST result=%+v err=%v", provisional, err)
	}
	if _, err := repository.GetCandidate(ctx, tenantID, cycleID, provisional.Candidate.ID); err != nil {
		t.Fatalf("load provisional SAST candidate: %v", err)
	}
}

func TestPostgresQualityMatcherParityAndTenantIsolation(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("quality-lineage-tenant-%d", suffix))
	otherTenantID := shared.ID(fmt.Sprintf("quality-lineage-other-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantID, fmt.Sprintf("quality-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, otherTenantID, shared.ID(fmt.Sprintf("quality-lineage-other-assessment-%d", suffix)), "", "")
	clock := postgresLineageClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	ids := &postgresLineageIDs{prefix: fmt.Sprintf("quality-%d", suffix)}
	service, err := lineageuc.NewService(NewFindingLineageRepository(pool), NewTenantTransactionRunner(pool), postgresLineageAudit{}, clock, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := lineageuc.NewQualityMatcherV1([]lineageuc.QualityRuleProfileV1{{Primary: "quality:file-license", OneFindingPerFile: true}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := matcher.Build(lineageuc.QualityFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", FindingClass: "quality", RepoPath: "src/app.go", RuleKey: "quality:file-license",
		Anchor: lineageuc.QualityAnchorV1{Kind: lineageuc.QualityAnchorFile, SchemaVersion: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	input := plan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("quality-source-%d", suffix), Severity: shared.SeverityLow, Location: "src/app.go:42",
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "quality-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	result, err := service.Correlate(ctx, input)
	if err != nil || result.Outcome != lineageuc.OutcomeCreated || result.Identity == nil {
		t.Fatalf("quality result=%+v err=%v", result, err)
	}
	repository := NewFindingLineageRepository(pool)
	stored, err := repository.GetIdentity(ctx, tenantID, cycleID, result.Identity.ID)
	if err != nil || stored.ProducerKind != "quality" || stored.FindingKind != "quality" || !strings.Contains(string(stored.CanonicalIdentityFields), `"scope": "file"`) {
		t.Fatalf("stored quality identity=%+v err=%v", stored, err)
	}
	if _, err := repository.GetIdentity(ctx, otherTenantID, cycleID, result.Identity.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant quality identity read=%v", err)
	}

	provisionalPlan, err := matcher.Build(lineageuc.QualityFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", FindingClass: "reliability", LegacyDedupKey: "cq:reliability:reliability-empty-catch:src/app.go:9",
		LegacySourceValidated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	provisionalInput := provisionalPlan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("reliability-source-%d", suffix), Severity: shared.SeverityMedium,
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "quality-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	provisional, err := service.Correlate(ctx, provisionalInput)
	if err != nil || provisional.Outcome != lineageuc.OutcomeReview || provisional.Identity == nil || provisional.Candidate == nil {
		t.Fatalf("provisional quality result=%+v err=%v", provisional, err)
	}
	if provisional.Identity.ProducerKind != "reliability" || provisional.Candidate.Reason != findinglineage.ReasonInsufficientAnchor {
		t.Fatalf("provisional quality identity=%+v candidate=%+v", provisional.Identity, provisional.Candidate)
	}
}

func TestPostgresSecretMatcherRedactionParityAndTenantIsolation(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("secret-lineage-tenant-%d", suffix))
	otherTenantID := shared.ID(fmt.Sprintf("secret-lineage-other-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantID, fmt.Sprintf("secret-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, otherTenantID, shared.ID(fmt.Sprintf("secret-lineage-other-assessment-%d", suffix)), "", "")
	clock := postgresLineageClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	ids := &postgresLineageIDs{prefix: fmt.Sprintf("secret-%d", suffix)}
	service, err := lineageuc.NewService(NewFindingLineageRepository(pool), NewTenantTransactionRunner(pool), postgresLineageAudit{}, clock, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := lineageuc.NewSecretMatcherV1(nil)
	if err != nil {
		t.Fatal(err)
	}
	sanitized, err := lineageuc.RedactSecretProducerInputV1(lineageuc.SecretProducerInputV1{
		TargetIdentityCanonical: "repo:example", DetectorKey: "aws-access-key-id", SecretClass: "aws_access_key", RepoPath: "config/app.env",
		Anchor: lineageuc.SecretAnchorV1{Kind: lineageuc.SecretAnchorEnvName, SchemaVersion: 1, ContainerName: "AWS_ACCESS_KEY_ID", ContainerApproved: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := matcher.Build(sanitized)
	if err != nil {
		t.Fatal(err)
	}
	input := plan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("secret-source-%d", suffix), Severity: shared.SeverityCritical, Location: "config/app.env:42",
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "secret-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	result, err := service.Correlate(ctx, input)
	if err != nil || result.Outcome != lineageuc.OutcomeCreated || result.Identity == nil {
		t.Fatalf("secret result=%+v err=%v", result, err)
	}
	repository := NewFindingLineageRepository(pool)
	stored, err := repository.GetIdentity(ctx, tenantID, cycleID, result.Identity.ID)
	if err != nil || stored.ProducerKind != "secret" || stored.FindingKind != "secret" || !strings.Contains(string(stored.CanonicalIdentityFields), "AWS_ACCESS_KEY_ID") {
		t.Fatalf("stored secret identity=%+v err=%v", stored, err)
	}
	if _, err := repository.GetIdentity(ctx, otherTenantID, cycleID, result.Identity.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant secret identity read=%v", err)
	}

	provisionalPlan, err := matcher.Build(lineageuc.SecretFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", SecretClass: "credential", LegacyDedupKey: "secret:generic-secret:config/app.env:9",
		LegacySourceValidated: true, RedactionComplete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	provisionalInput := provisionalPlan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("secret-legacy-source-%d", suffix), Severity: shared.SeverityHigh,
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "secret-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	provisional, err := service.Correlate(ctx, provisionalInput)
	if err != nil || provisional.Outcome != lineageuc.OutcomeReview || provisional.Identity == nil || provisional.Candidate == nil {
		t.Fatalf("provisional secret result=%+v err=%v", provisional, err)
	}
	if provisional.Candidate.Reason != findinglineage.ReasonInsufficientAnchor {
		t.Fatalf("provisional secret candidate=%+v", provisional.Candidate)
	}
}

func TestPostgresIaCMatcherAddressParityAndTenantIsolation(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("iac-lineage-tenant-%d", suffix))
	otherTenantID := shared.ID(fmt.Sprintf("iac-lineage-other-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantID, fmt.Sprintf("iac-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, otherTenantID, shared.ID(fmt.Sprintf("iac-lineage-other-assessment-%d", suffix)), "", "")
	clock := postgresLineageClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	ids := &postgresLineageIDs{prefix: fmt.Sprintf("iac-%d", suffix)}
	service, err := lineageuc.NewService(NewFindingLineageRepository(pool), NewTenantTransactionRunner(pool), postgresLineageAudit{}, clock, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := lineageuc.NewIaCMatcherV1(nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := matcher.Build(lineageuc.IaCFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", ConfigKind: lineageuc.IaCTerraform, RuleKey: "terraform-public-instance", RepoPath: "infra/main.tf",
		SemanticConfigAnchorDigest: strings.Repeat("a", 64), TerraformAddress: `module.network[0].aws_instance.web["blue"]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	input := plan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("iac-source-%d", suffix), Severity: shared.SeverityHigh, Location: "infra/main.tf:42",
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "iac-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	result, err := service.Correlate(ctx, input)
	if err != nil || result.Outcome != lineageuc.OutcomeCreated || result.Identity == nil {
		t.Fatalf("IaC result=%+v err=%v", result, err)
	}
	repository := NewFindingLineageRepository(pool)
	stored, err := repository.GetIdentity(ctx, tenantID, cycleID, result.Identity.ID)
	if err != nil || stored.ProducerKind != "iac" || stored.FindingKind != "misconfig" || !strings.Contains(string(stored.CanonicalIdentityFields), `aws_instance.web[\"blue\"]`) {
		t.Fatalf("stored IaC identity=%+v err=%v", stored, err)
	}
	if _, err := repository.GetIdentity(ctx, otherTenantID, cycleID, result.Identity.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant IaC identity read=%v", err)
	}

	provisionalPlan, err := matcher.Build(lineageuc.IaCFingerprintInputV1{
		TargetIdentityCanonical: "repo:example", ConfigKind: lineageuc.IaCKubernetes, RuleKey: "kubernetes-privileged", RepoPath: "deploy/app.yaml",
		SemanticConfigAnchorDigest: strings.Repeat("b", 64), KubernetesAPIVersion: "apps/v1", KubernetesKind: "Deployment", KubernetesName: "api",
	})
	if err != nil {
		t.Fatal(err)
	}
	provisionalInput := provisionalPlan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("iac-kubernetes-source-%d", suffix), Severity: shared.SeverityHigh,
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "iac-matcher-test"}, ObservedAt: clock.now,
		},
		Actor: "integration-test",
	})
	provisional, err := service.Correlate(ctx, provisionalInput)
	if err != nil || provisional.Outcome != lineageuc.OutcomeReview || provisional.Identity == nil || provisional.Candidate == nil {
		t.Fatalf("provisional IaC result=%+v err=%v", provisional, err)
	}
	if provisional.Candidate.Reason != findinglineage.ReasonInsufficientAnchor {
		t.Fatalf("provisional IaC candidate=%+v", provisional.Candidate)
	}

	// The same unsupported semantic anchor must remain reviewable in every
	// snapshot, even when the source-scoped provisional fingerprint matches.
	assessmentID := shared.ID(fmt.Sprintf("lineage-assessment-iac-%d", suffix))
	snapshotIDs := []shared.ID{snapshotID}
	for number := 2; number <= 3; number++ {
		runID := shared.ID(fmt.Sprintf("iac-repeat-run-%d-%d", suffix, number))
		run := postgresNativeRun(t, tenantID, assessmentID, runID, strings.Repeat(fmt.Sprint(number), 64))
		sealPostgresNativeRun(t, ctx, NewScanRunStore(pool), &run, time.Now().UTC())
		snapshot := postgresAssessmentSnapshot(t, tenantID, cycleID, assessmentID,
			fmt.Sprintf("iac-repeat-snapshot-%d-%d", suffix, number), fmt.Sprintf("iac-repeat-request-%d-%d", suffix, number), run)
		stored, created, err := NewAssessmentSnapshotRepository(pool).CreateFinalizedCAS(ctx, snapshot, int64(number-1))
		if err != nil || !created || stored.SnapshotNumber != number {
			t.Fatalf("create repeated IaC snapshot=%+v created=%v err=%v", stored, created, err)
		}
		snapshotIDs = append(snapshotIDs, stored.ID)
	}
	for _, config := range []struct {
		kind lineageuc.IaCConfigKind
		rule string
		path string
	}{
		{lineageuc.IaCDockerfile, "dockerfile-user-root", "Dockerfile"},
		{lineageuc.IaCCompose, "compose-privileged", "compose.yaml"},
		{lineageuc.IaCGitHubActions, "gha-permissions-write-all", ".github/workflows/ci.yml"},
		{lineageuc.IaCARM, "arm-storage-public-blob", "azuredeploy.json"},
	} {
		t.Run(string(config.kind), func(t *testing.T) {
			plan, err := matcher.Build(lineageuc.IaCFingerprintInputV1{
				TargetIdentityCanonical: "repo:example", RuleKey: config.rule, RepoPath: config.path,
			})
			if err != nil || !plan.ProvisionalIdentity || plan.ReasonCode != "resource_identity_unavailable" {
				t.Fatalf("unadapted IaC family plan=%+v err=%v", plan, err)
			}
			var identityID shared.ID
			observationIDs, candidateIDs := make(map[shared.ID]bool), make(map[shared.ID]bool)
			for index, currentSnapshotID := range snapshotIDs {
				input := plan.Apply(lineageuc.CorrelateInput{
					TenantID: tenantID, CycleID: cycleID, SnapshotID: currentSnapshotID,
					InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
					Observation: lineageuc.ObservationInput{
						SourceFindingID: "iac-repeat-" + string(config.kind), Severity: shared.SeverityHigh,
						Location: config.path + ":2", ObservedAt: clock.now.Add(time.Duration(index) * time.Second),
						ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "iac-matcher-test"},
					}, Actor: "integration-test",
				})
				result, err := service.Correlate(ctx, input)
				if err != nil || result.Outcome != lineageuc.OutcomeReview || result.Identity == nil || result.Observation == nil || result.Candidate == nil {
					t.Fatalf("snapshot %d lost provisional review: result=%+v err=%v", index+1, result, err)
				}
				if index == 0 {
					identityID = result.Identity.ID
				}
				if result.Identity.ID != identityID || observationIDs[result.Observation.ID] || candidateIDs[result.Candidate.ID] {
					t.Fatalf("snapshot %d must reuse identity but retain distinct observation/review: %+v", index+1, result)
				}
				observationIDs[result.Observation.ID], candidateIDs[result.Candidate.ID] = true, true
				storedIdentity, err := repository.GetIdentity(ctx, tenantID, cycleID, identityID)
				if err != nil {
					t.Fatal(err)
				}
				var fields struct {
					ConfigKind string `json:"config_kind"`
				}
				if err := json.Unmarshal(storedIdentity.CanonicalIdentityFields, &fields); err != nil || fields.ConfigKind != string(config.kind) {
					t.Fatalf("config family lost on PostgreSQL roundtrip: kind=%q err=%v", fields.ConfigKind, err)
				}
				storedObservation, err := repository.GetObservation(ctx, tenantID, cycleID, result.Observation.ID)
				if err != nil || storedObservation.SnapshotID != currentSnapshotID || storedObservation.IdentityID != identityID || storedObservation.SourceFindingID != input.Observation.SourceFindingID {
					t.Fatalf("observation retention=%+v err=%v", storedObservation, err)
				}
				for range 2 {
					replay, err := service.Correlate(ctx, input)
					if err != nil || replay.Identity == nil || replay.Identity.ID != identityID || replay.Observation == nil || replay.Observation.ID != result.Observation.ID {
						t.Fatalf("snapshot %d replay=%+v err=%v", index+1, replay, err)
					}
				}
				storedCandidate, err := repository.GetCandidate(ctx, tenantID, cycleID, result.Candidate.ID)
				if err != nil || storedCandidate.SnapshotID != currentSnapshotID || storedCandidate.Status != findinglineage.CandidateOpen || storedCandidate.Reason != findinglineage.ReasonInsufficientAnchor {
					t.Fatalf("review must remain open after observation replay: %+v err=%v", storedCandidate, err)
				}
				if _, err := repository.GetIdentity(ctx, otherTenantID, cycleID, identityID); !errors.Is(err, shared.ErrNotFound) {
					t.Fatalf("cross-tenant provisional identity read=%v", err)
				}
				if _, err := repository.GetObservation(ctx, otherTenantID, cycleID, result.Observation.ID); !errors.Is(err, shared.ErrNotFound) {
					t.Fatalf("cross-tenant provisional observation read=%v", err)
				}
				if _, err := repository.GetCandidate(ctx, otherTenantID, cycleID, result.Candidate.ID); !errors.Is(err, shared.ErrNotFound) {
					t.Fatalf("cross-tenant provisional candidate read=%v", err)
				}
			}
		})
	}
	for index, currentSnapshotID := range snapshotIDs {
		wantObservations, wantCandidates := 4, 4
		if index == 0 {
			wantObservations, wantCandidates = 6, 5 // Original Terraform and Kubernetes cases above.
		}
		observations, err := repository.ListObservationsBySnapshot(ctx, tenantID, cycleID, currentSnapshotID)
		if err != nil || len(observations) != wantObservations {
			t.Fatalf("snapshot %d replay duplicated/lost observations: count=%d want=%d err=%v", index+1, len(observations), wantObservations, err)
		}
		candidates, err := repository.ListOpenCandidatesBySnapshot(ctx, tenantID, cycleID, currentSnapshotID)
		if err != nil || len(candidates) != wantCandidates {
			t.Fatalf("snapshot %d replay duplicated/lost review candidates: count=%d want=%d err=%v", index+1, len(candidates), wantCandidates, err)
		}
	}
}

func TestPostgresManualLineageWorkflowParityAndTenantIsolation(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("manual-lineage-tenant-%d", suffix))
	otherTenantID := shared.ID(fmt.Sprintf("manual-lineage-other-%d", suffix))
	cycleID, snapshotID := createFindingLineageSnapshot(t, ctx, pool, tenantID, fmt.Sprintf("manual-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, otherTenantID, shared.ID(fmt.Sprintf("manual-lineage-other-assessment-%d", suffix)), "", "")
	clock := postgresLineageClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	ids := &postgresLineageIDs{prefix: fmt.Sprintf("manual-%d", suffix)}
	repository := NewFindingLineageRepository(pool)
	service, err := lineageuc.NewService(repository, NewTenantTransactionRunner(pool), postgresLineageAudit{}, clock, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	assessmentA := shared.ID(fmt.Sprintf("manual-assessment-a-%d", suffix))
	assessmentB := shared.ID(fmt.Sprintf("manual-assessment-b-%d", suffix))
	identityA := shared.ID(fmt.Sprintf("manual-identity-a-%d", suffix))
	first, err := service.CorrelateNativeManual(ctx, lineageuc.NativeManualInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID, AssessmentID: assessmentA, IdentityID: identityA,
		FindingClass: lineageuc.ManualFindingOffensive,
		Observation: lineageuc.ObservationInput{
			ID: shared.ID(fmt.Sprintf("manual-observation-a1-%d", suffix)), SourceFindingID: fmt.Sprintf("manual-source-a1-%d", suffix),
			Severity: shared.SeverityHigh, Location: "endpoint:/admin", ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "manual-workflow-test"}, ObservedAt: clock.now,
		},
		Actor: "analyst-a",
	})
	if err != nil || first.Outcome != lineageuc.OutcomeCreated || first.Identity == nil || first.Identity.ID != identityA {
		t.Fatalf("first native manual result=%+v err=%v", first, err)
	}
	second, err := service.CorrelateNativeManual(ctx, lineageuc.NativeManualInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID, AssessmentID: assessmentA, IdentityID: identityA,
		FindingClass: lineageuc.ManualFindingOffensive,
		Observation: lineageuc.ObservationInput{
			ID: shared.ID(fmt.Sprintf("manual-observation-a2-%d", suffix)), SourceFindingID: fmt.Sprintf("manual-source-a2-%d", suffix),
			Severity: shared.SeverityLow, Location: "endpoint:/renamed", ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "manual-workflow-test"}, ObservedAt: clock.now,
		},
		Actor: "analyst-a",
	})
	if err != nil || second.Outcome != lineageuc.OutcomeMatched || second.Identity == nil || second.Identity.ID != identityA {
		t.Fatalf("same-Assessment native reuse=%+v err=%v", second, err)
	}
	if _, err := service.CorrelateNativeManual(ctx, lineageuc.NativeManualInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID, AssessmentID: assessmentB, IdentityID: identityA,
		FindingClass: lineageuc.ManualFindingOffensive,
		Observation: lineageuc.ObservationInput{
			SourceFindingID: fmt.Sprintf("manual-source-conflict-%d", suffix), Severity: shared.SeverityHigh,
			ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "manual-workflow-test"}, ObservedAt: clock.now,
		},
		Actor: "analyst-b",
	}); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("cross-Assessment explicit identity reuse error=%v", err)
	}
	source, err := service.CorrelateNativeManual(ctx, lineageuc.NativeManualInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID, AssessmentID: assessmentB,
		IdentityID: shared.ID(fmt.Sprintf("manual-identity-b-%d", suffix)), FindingClass: lineageuc.ManualFindingOffensive,
		Observation: lineageuc.ObservationInput{
			ID: shared.ID(fmt.Sprintf("manual-observation-b-%d", suffix)), SourceFindingID: fmt.Sprintf("manual-source-b-%d", suffix),
			Severity: shared.SeverityHigh, Location: "endpoint:/admin-v2", ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "manual-workflow-test"}, ObservedAt: clock.now,
		},
		Actor: "analyst-b",
	})
	if err != nil || source.Observation == nil || source.Identity == nil {
		t.Fatalf("cross-Assessment source=%+v err=%v", source, err)
	}
	if _, err := repository.GetIdentity(ctx, otherTenantID, cycleID, identityA); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant native identity read=%v", err)
	}

	importPlan, err := lineageuc.BuildManualImportMatchPlanV1(lineageuc.ManualImportFingerprintInputV1{
		TargetIdentityCanonical: "project:example", AssessmentID: assessmentA, FindingClass: lineageuc.ManualFindingNative,
		ImporterNamespace: "csv-import", ImporterSchemaVersion: 1, ExternalStableID: fmt.Sprintf("row-%d", suffix),
		SourceValidated: true, RedactionComplete: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	importInput := importPlan.Apply(lineageuc.CorrelateInput{
		TenantID: tenantID, CycleID: cycleID, SnapshotID: snapshotID,
		InputTrusted: true, OwnershipValidated: true, RedactionComplete: true,
		Observation: lineageuc.ObservationInput{
			ID: shared.ID(fmt.Sprintf("manual-import-observation-%d", suffix)), SourceFindingID: fmt.Sprintf("manual-import-source-%d", suffix),
			Severity: shared.SeverityHigh, Location: "endpoint:/imported", ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "manual-import-test"}, ObservedAt: clock.now,
		},
		Actor: "importer",
	})
	imported, err := service.Correlate(ctx, importInput)
	if err != nil || imported.Outcome != lineageuc.OutcomeReview || imported.Identity == nil || imported.Candidate == nil {
		t.Fatalf("import candidate=%+v err=%v", imported, err)
	}
	replay := importInput
	replay.Observation.Location = "endpoint:/different-body"
	if _, err := service.Correlate(ctx, replay); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("same-key different-body import replay error=%v", err)
	}
	if _, err := repository.GetCandidate(ctx, otherTenantID, cycleID, imported.Candidate.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant manual candidate read=%v", err)
	}

	linkInput := lineageuc.ConfirmManualCrossAssessmentLinkInput{
		TenantID: tenantID, CycleID: cycleID, EventID: shared.ID(fmt.Sprintf("manual-link-%d", suffix)),
		SourceObservationID: source.Observation.ID, TargetIdentityID: identityA,
		Actor: "reviewer", Role: userdom.RoleReviewer, Reason: "same verified offensive issue", IfMatchProvided: true, ExpectedVersion: 0,
	}
	event, applied, err := service.ConfirmManualCrossAssessmentLink(ctx, linkInput)
	if err != nil || !applied || event.Action != findinglineage.OverrideConfirm || event.Version != 1 {
		t.Fatalf("manual link event=%+v applied=%v err=%v", event, applied, err)
	}
	replayed, applied, err := service.ConfirmManualCrossAssessmentLink(ctx, linkInput)
	if err != nil || applied || replayed.ID != event.ID {
		t.Fatalf("manual link replay=%+v applied=%v err=%v", replayed, applied, err)
	}
	if _, err := repository.GetActiveOverride(ctx, otherTenantID, cycleID, source.Observation.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant manual override read=%v", err)
	}
}

func createFindingLineageSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID shared.ID, suffix string) (shared.ID, shared.ID) {
	t.Helper()
	assessmentID := shared.ID("lineage-assessment-" + suffix)
	cycleID := shared.ID("lineage-cycle-" + suffix)
	runID := shared.ID("lineage-run-" + suffix)
	snapshotID := shared.ID("lineage-snapshot-" + suffix)
	ensureTestTenantAndEngagement(t, ctx, pool, tenantID, assessmentID, "", "")
	now := time.Now().UTC()
	cycle, err := assessmentcycle.NewAssessmentCycle(cycleID, tenantID, "Lineage cycle", assessmentcycle.BoundaryStandalone, "", "", assessmentID, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	member, err := assessmentcycle.NewInitialMember(tenantID, cycleID, assessmentID, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	cycleRepository := NewAssessmentCycleRepository(pool)
	// This fixture also exercises the pre-lineage schema during upgrades.
	// Do not use a current-schema writer that depends on later closure columns.
	if _, err := pool.Exec(ctx, `INSERT INTO assessment_cycles
		(tenant_id,id,name,boundary_kind,status,root_assessment_id,selected_head_assessment_id,created_at,updated_at,created_by,updated_by)
		VALUES ($1,$2,$3,'standalone','open',$4,$4,$5,$5,'operator','operator')`,
		tenantID.String(), cycle.ID.String(), cycle.Name, assessmentID.String(), now); err != nil {
		t.Fatal(err)
	}
	if err := cycleRepository.CreateMember(ctx, member); err != nil {
		t.Fatal(err)
	}
	run := postgresNativeRun(t, tenantID, assessmentID, runID, strings.Repeat("a", 64))
	runRepository := NewScanRunStore(pool)
	sealPostgresNativeRun(t, ctx, runRepository, &run, now)
	snapshot := postgresAssessmentSnapshot(t, tenantID, cycleID, assessmentID, snapshotID.String(), "lineage-request-"+suffix, run)
	stored, created, err := NewAssessmentSnapshotRepository(pool).CreateFinalizedCAS(ctx, snapshot, 0)
	if err != nil || !created {
		t.Fatalf("create lineage snapshot=%+v created=%v err=%v", stored, created, err)
	}
	return cycleID, stored.ID
}

func postgresFindingLineagePair(t *testing.T, tenantID, cycleID, snapshotID shared.ID, identityID, observationID, sourceID, rule string, now time.Time) (findinglineage.Identity, findinglineage.Observation) {
	t.Helper()
	fingerprint, err := findinglineage.CanonicalizeFingerprintV1(findinglineage.FingerprintCanonicalInputV1{
		CanonicalizationVersion: 1, ProducerKind: "sca", TargetIdentitySchemaVersion: 1,
		TargetIdentityCanonical: "repo:example", IdentityFields: map[string]findinglineage.CanonicalValue{"rule_id": findinglineage.Text(rule)},
	})
	if err != nil {
		t.Fatal(err)
	}
	identity := findinglineage.Identity{
		TenantID: tenantID, CycleID: cycleID, ID: shared.ID(identityID), ProducerKind: "sca", FindingKind: "vulnerability",
		CanonicalizationVersion: 1, FingerprintSchemaVersion: 1, LineageFingerprint: fingerprint.Fingerprint,
		TargetIdentitySchemaVersion: 1, TargetIdentityCanonical: "repo:example", CanonicalIdentityFields: fingerprint.IdentityFields,
		FirstSeenSnapshotID: snapshotID, CreatedAt: now,
	}
	observation := findinglineage.Observation{
		TenantID: tenantID, CycleID: cycleID, ID: shared.ID(observationID), SnapshotID: snapshotID, IdentityID: identity.ID,
		ProducerKind: "sca", FindingKind: "vulnerability", TargetCanonical: "repo:example", SourceFindingID: sourceID,
		Severity: shared.SeverityHigh, ScannerProvenance: findinglineage.ScannerProvenance{ToolName: "scanner"}, ObservedAt: now,
	}
	return identity, observation
}

type postgresLineageClock struct{ now time.Time }

func (clock postgresLineageClock) Now() time.Time { return clock.now }

type postgresLineageIDs struct {
	prefix string
	next   int
}

func (ids *postgresLineageIDs) NewID() shared.ID {
	ids.next++
	return shared.ID(fmt.Sprintf("%s-%d", ids.prefix, ids.next))
}

type postgresLineageAudit struct{}

func (postgresLineageAudit) Record(context.Context, ports.AuditEntry) error { return nil }
