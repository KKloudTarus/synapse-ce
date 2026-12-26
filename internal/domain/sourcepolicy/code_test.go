package sourcepolicy

import "testing"

func TestCodePath(t *testing.T) {
	for file, want := range map[string]bool{
		"main.go": true, "web/App.TSX": true, "lib/a.b.py": true,
		"Dockerfile": false, "prod.tfvars": false, "run.sh": false, "k8s/pod.yaml": false, "web.config": false,
		"app.properties": false, "go.sum": false, "README.md": false, "go": false, "": false,
	} {
		if got := CodePath(file); got != want {
			t.Errorf("CodePath(%q)=%v, want %v", file, got, want)
		}
	}
}
