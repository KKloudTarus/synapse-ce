package rating

import (
	"reflect"
	"testing"
)

func TestAddGapDeduplicatesIdenticalOutcomesAndKeepsDistinctScanners(t *testing.T) {
	secret := CheckOutcome{Check: "secret_scan", Status: CheckUnavailable, Reason: "not_selected"}
	misconfig := CheckOutcome{Check: "misconfig_scan", Status: CheckUnavailable, Reason: "not_selected"}

	gaps := AddGap(nil, Security, secret)
	gaps = AddGap(gaps, Security, secret)
	gaps = AddGap(gaps, Security, misconfig)

	want := []Gap{{Dimension: Security, Missing: []CheckOutcome{secret, misconfig}}}
	if !reflect.DeepEqual(gaps, want) {
		t.Fatalf("gaps = %+v, want %+v", gaps, want)
	}
}
