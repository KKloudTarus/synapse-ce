package export

import (
	"encoding/json"
	"strings"
	"testing"
)

// A run states what its results leave out in an invocation. Without anything to state, the document keeps no
// invocation at all, so an export that has nothing to say stays byte-identical.
func TestSARIFNotifications(t *testing.T) {
	quiet, err := MarshalSARIF(imagePlatformFindings(), "v9", SARIFOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(quiet), "invocations") {
		t.Fatalf("a run without notifications has an invocation:\n%s", quiet)
	}
	doc, err := MarshalSARIF(imagePlatformFindings(), "v9", SARIFOptions{
		Notifications: []SARIFNotification{{Level: "warning", Message: SARIFText{Text: "results are missing"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Invocations json.RawMessage `json:"invocations"`
			Results     []SARIFResult   `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(doc, &log); err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	if err := json.Unmarshal(log.Runs[0].Invocations, &got); err != nil {
		t.Fatal(err)
	}
	compact, _ := json.Marshal(got)
	const want = `[{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"warning","message":{"text":"results are missing"}}]}]`
	if string(compact) != want || len(log.Runs[0].Results) != 1 {
		t.Fatalf("invocations = %s (%d results), want %s and 1 result", compact, len(log.Runs[0].Results), want)
	}
}

func TestSARIFNamesThePlatformOfTheIndex(t *testing.T) {
	img := imagePlatformFixture("linux", "amd64", "", "sha256:m")
	img.IndexPlatform = "linux/arm64"
	run := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: img}).Runs[0]
	for name, props := range map[string]map[string]any{"run": run.Properties, "result": run.Results[0].Properties} {
		if props["synapse.imagePlatform"] != "linux/amd64" || props["synapse.imageIndexPlatform"] != "linux/arm64" {
			t.Errorf("%s properties = %v, want both platforms", name, props)
		}
	}
}
