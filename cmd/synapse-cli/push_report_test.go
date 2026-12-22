package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReportPushTellsAnIncompleteGateFromAFailedOne(t *testing.T) {
	const gaps = `"rating":{"gaps":[{"dimension":"security","missing":[{"check":"static_analysis","status":"failed","reason":"truncated"}]}]}`
	const lowerBound = "counts and grades are a lower bound: static_analysis failed (truncated)"
	cases := map[string]struct {
		body    string
		want    []string
		notWant []string
	}{
		"passed":                     {`{"gate":{"passed":true}}`, []string{" PASSED;"}, []string{"lower bound"}},
		"incomplete":                 {`{"gate":{"incomplete":true},` + gaps + `}`, []string{" INCOMPLETE;", lowerBound}, []string{"FAILED"}},
		"proven failure under a cap": {`{"gate":{},` + gaps + `}`, []string{" FAILED;", lowerBound}, nil},
		"check nobody requested":     {`{"gate":{"passed":true},"rating":{"gaps":[{"dimension":"reliability","missing":[{"check":"bugs","status":"not_requested"}]}]}}`, []string{" PASSED;"}, []string{"lower bound"}},
		"server without gap fields":  {`{"gate":{"passed":false}}`, []string{" FAILED;"}, []string{"lower bound"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var analysis pushedAnalysis
			if err := json.Unmarshal([]byte(tc.body), &analysis); err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			reportPush(&out, analysis, "https://console.example")
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in:\n%s", want, out.String())
				}
			}
			for _, bad := range tc.notWant {
				if strings.Contains(out.String(), bad) {
					t.Errorf("unexpected %q in:\n%s", bad, out.String())
				}
			}
		})
	}
}
