package misconfig

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestListItemAttributionRejectsReusedNames(t *testing.T) {
	parse := func(source string) *yaml.Node {
		t.Helper()
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(source), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Content[0]
	}
	item := func(name string) *yaml.Node {
		return parse("name: " + name + "\n")
	}
	base := parse("items: [{name: first}, {name: second}]\n")
	edit := k8sJSONOp{verb: "replace", path: []string{"items", "1", "privileged"}}
	for _, tc := range []struct {
		name   string
		later  []k8sJSONOp
		render string
		target string
		index  int
		want   bool
	}{
		{"rename and reuse", []k8sJSONOp{
			{verb: "replace", path: []string{"items", "1", "name"}},
			{verb: "replace", path: []string{"items", "2", "name"}},
		}, "items: [{name: extra}, {name: moved}, {name: first}]\n", "first", 2, false},
		{"remove and reuse", []k8sJSONOp{
			{verb: "remove", path: []string{"items", "1"}},
			{verb: "add", path: []string{"items", "-"}, value: item("first")},
		}, "items: [{name: extra}, {name: second}, {name: first}]\n", "first", 2, false},
		{"replace and reuse", []k8sJSONOp{
			{verb: "replace", path: []string{"items", "1"}, value: item("moved")},
			{verb: "add", path: []string{"items", "-"}, value: item("first")},
		}, "items: [{name: extra}, {name: moved}, {name: second}, {name: first}]\n", "first", 3, false},
		{"insert preserves identity", []k8sJSONOp{
			{verb: "add", path: []string{"items", "0"}, value: item("another")},
		}, "items: [{name: another}, {name: extra}, {name: first}, {name: second}]\n", "first", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := []k8sJSONOp{{verb: "add", path: []string{"items", "0"}, value: item("extra")}, edit}
			ops = append(ops, tc.later...)
			v := k8sListItems{steps: newLocateSteps(t.Context()), render: parse(tc.render),
				r:       &k8sAttrResource{decl: k8sDecl{node: base}, patches: &k8sPatchList{k8sPatchLayer: &k8sPatchLayer{ops: ops}}},
				changes: map[string]k8sListHistory{}, names: map[string]bool{}}
			path := []pathSeg{{key: "items"}, {item: true, name: tc.target, index: tc.index}, {key: "privileged"}}
			if got := v.pointsAt(edit, 0, 1, 1, path); got != tc.want {
				t.Fatalf("pointsAt = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestListItemAttributionDoesNotReuseBaseNameAfterRename(t *testing.T) {
	parse := func(source string) *yaml.Node {
		t.Helper()
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(source), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Content[0]
	}
	for _, edit := range []k8sJSONOp{
		{verb: "replace", path: []string{"items", "0", "privileged"}},
		{verb: "replace", path: []string{"items", "0"}, value: parse("name: first\nprivileged: true\n")},
	} {
		ops := []k8sJSONOp{edit,
			{verb: "replace", path: []string{"items", "0", "name"}},
			{verb: "replace", path: []string{"items", "1", "name"}},
		}
		v := k8sListItems{steps: newLocateSteps(t.Context()), render: parse("items: [{name: moved}, {name: first}]\n"),
			r:       &k8sAttrResource{decl: k8sDecl{node: parse("items: [{name: first}, {name: second}]\n")}, patches: &k8sPatchList{k8sPatchLayer: &k8sPatchLayer{ops: ops}}},
			changes: map[string]k8sListHistory{}, names: map[string]bool{}}
		path := []pathSeg{{key: "items"}, {item: true, name: "first", index: 1}, {key: "privileged"}}
		if v.pointsAt(edit, 0, 0, 1, path) {
			t.Errorf("attributed %v to a different item reusing its name", edit.path)
		}
	}
}
