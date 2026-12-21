package httpapi

import (
	"reflect"
	"sort"
	"testing"
)

// TestReconcileHarnessCoverageCreditsOnlyOwnerOutcomes pins the rule the coverage measurement uses:
// a route earns credit only from a completed owner outcome, once, however many times it is observed,
// and a denial, an absent-object control, an owner success status without a result or a stored
// effect, or a refused request never stands in for that outcome.
func TestReconcileHarnessCoverageCreditsOnlyOwnerOutcomes(t *testing.T) {
	const (
		read    = "GET /api/v1/engagements/{id}/findings"
		write   = "PATCH /api/v1/engagements/{id}/findings/{fid}"
		denied  = "GET /api/v1/engagements/{id}/agent/readiness"
		absent  = "GET /api/v1/engagements/{id}/evidence/{eid}"
		refused = "POST /api/v1/projects/{key}/analyses"
		status  = "GET /api/v1/fleet/agents/{id}"
		silent  = "DELETE /api/v1/engagements/{id}/credentials/{name}"
		// A write tenantA's request succeeded on, with no stored effect read back.
		applied = "PUT /api/v1/engagements/{id}/scope"
	)
	inventory := map[string]bool{read: true, write: true, denied: true, absent: true, refused: true, status: true, silent: true, applied: true}

	cases := []struct {
		name         string
		observations []harnessObservation
		want         harnessCoverageLedger
	}{
		{
			name: "each route filed under its strongest evidence",
			observations: []harnessObservation{
				{read, harnessOwnerOutcome}, {read, harnessForeignCheck},
				{write, harnessOwnerOutcome},
				{denied, harnessForeignCheck},
				{absent, harnessAbsentControl},
				{refused, harnessRejected},
				{status, harnessOwnerStatusOnly}, {status, harnessForeignCheck},
				{applied, harnessOwnerStatusOnly}, {applied, harnessRejected},
			},
			want: harnessCoverageLedger{
				credited:     []string{write, read},
				foreignOnly:  []string{denied, status},
				absentOnly:   []string{absent},
				statusOnly:   []string{applied},
				rejectedOnly: []string{refused},
				unobserved:   []string{silent},
			},
		},
		{
			name: "duplicate observations credit a route once",
			observations: []harnessObservation{
				{read, harnessOwnerOutcome}, {read, harnessOwnerOutcome}, {read, harnessOwnerOutcome},
			},
			want: harnessCoverageLedger{
				credited:   []string{read},
				unobserved: []string{silent, denied, absent, status, write, refused, applied},
			},
		},
		{
			name: "owner statuses, rejected requests and absent controls earn no credit however many",
			observations: []harnessObservation{
				{refused, harnessRejected}, {refused, harnessRejected},
				{absent, harnessAbsentControl}, {absent, harnessRejected},
				{status, harnessOwnerStatusOnly},
				{applied, harnessOwnerStatusOnly}, {applied, harnessOwnerStatusOnly},
			},
			want: harnessCoverageLedger{
				absentOnly:   []string{absent},
				statusOnly:   []string{status, applied},
				rejectedOnly: []string{refused},
				unobserved:   []string{silent, denied, read, write},
			},
		},
		{
			name: "an observation outside the inventory adds nothing",
			observations: []harnessObservation{
				{"GET /api/v1/not-registered/{id}", harnessOwnerOutcome},
			},
			want: harnessCoverageLedger{
				unobserved: []string{silent, denied, absent, status, read, write, refused, applied},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := reconcileHarnessCoverage(inventory, c.observations)
			for _, list := range []*[]string{&c.want.credited, &c.want.foreignOnly, &c.want.absentOnly, &c.want.statusOnly, &c.want.rejectedOnly, &c.want.unobserved} {
				sort.Strings(*list)
			}
			if !reflect.DeepEqual(normalizeLedger(got), normalizeLedger(c.want)) {
				t.Errorf("ledger = %+v, want %+v", got, c.want)
			}
			total := len(got.credited) + len(got.unmeasured())
			if total != len(inventory) {
				t.Errorf("ledger holds %d routes, want the inventory's %d: no source may add a denominator", total, len(inventory))
			}
		})
	}
}

// TestHarnessCaseRowKind classifies case table rows by the caller's tenant and expected status.
func TestHarnessCaseRowKind(t *testing.T) {
	cases := []struct {
		row  harnessCaseRow
		want harnessObservationKind
	}{
		{harnessCaseRow{tenant: "tenantA", status: "OK"}, harnessOwnerStatusOnly},
		{harnessCaseRow{tenant: "tenantA", status: "Created"}, harnessOwnerStatusOnly},
		{harnessCaseRow{tenant: "tenantA", status: "NotFound"}, harnessAbsentControl},
		{harnessCaseRow{tenant: "tenantA", status: "Forbidden"}, harnessRejected},
		{harnessCaseRow{tenant: "tenantB", status: "NotFound"}, harnessForeignCheck},
		{harnessCaseRow{tenant: "tenantB", status: "Forbidden"}, harnessForeignCheck},
		// A foreign tenant answered with a success is a leak the harness asserts against, never a check.
		{harnessCaseRow{tenant: "tenantB", status: "OK"}, harnessRejected},
		{harnessCaseRow{tenant: "", status: "Unauthorized"}, harnessRejected},
	}
	for _, c := range cases {
		if got := c.row.kind(); got != c.want {
			t.Errorf("%+v.kind() = %d, want %d", c.row, got, c.want)
		}
	}
}

// TestHarnessCaseRowsParsesTheTable checks the row parser against the case table's literal form.
func TestHarnessCaseRowsParsesTheTable(t *testing.T) {
	source := `{"cross-tenant child resource → 404", "consultant", "tenantB", true, http.MethodGet, "/api/v1/engagements/engA/findings", http.StatusNotFound},
		{"readonly may list", "readonly", "tenantA", true, http.MethodGet, "/api/v1/engagements", http.StatusOK},
		{"no principal is denied", "", "", false, http.MethodPost, "/api/v1/engagements", http.StatusUnauthorized},`
	want := []harnessCaseRow{
		{tenant: "tenantB", method: "GET", path: "/api/v1/engagements/engA/findings", status: "NotFound"},
		{tenant: "tenantA", method: "GET", path: "/api/v1/engagements", status: "OK"},
		{tenant: "", method: "POST", path: "/api/v1/engagements", status: "Unauthorized"},
	}
	if got := harnessCaseRows(source); !reflect.DeepEqual(got, want) {
		t.Errorf("harnessCaseRows = %+v, want %+v", got, want)
	}
}

func normalizeLedger(l harnessCoverageLedger) [6][]string {
	out := [6][]string{l.credited, l.foreignOnly, l.absentOnly, l.statusOnly, l.rejectedOnly, l.unobserved}
	for i := range out {
		if len(out[i]) == 0 {
			out[i] = nil
		}
	}
	return out
}
