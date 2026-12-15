package deploy

import (
	"strings"
	"testing"
)

// The API resolves relative path defaults (SYNAPSE_AUP_FILE=data/aup-accepted.json,
// SYNAPSE_AUDIT_FILE=data/audit.jsonl) against its working directory. A runtime stage that drops to a
// non-root user without a WORKDIR runs from "/", which that user cannot write, so the first AUP
// acceptance fails with "mkdir data: permission denied" (#2061).
func TestRuntimeStagesRunFromTheirUsersHome(t *testing.T) {
	stages := parseStages(t, "Dockerfile")

	cases := []struct {
		stage   string
		workdir string
	}{
		{stage: "full", workdir: "/home/synapse"},
		{stage: "api", workdir: "/home/nonroot"},
		{stage: "control", workdir: "/home/synapse"},
		{stage: "production", workdir: "/home/synapse"},
	}
	for _, tc := range cases {
		t.Run(tc.stage, func(t *testing.T) {
			stage, ok := stages[tc.stage]
			if !ok {
				t.Fatalf("deploy/Dockerfile has no %s target", tc.stage)
			}
			if got := runtimeWorkdir(stage); got != tc.workdir {
				t.Errorf("%s target runs from %q, want %q", tc.stage, got, tc.workdir)
			}
		})
	}
}

// TestNonRootStagesSetWritableWorkdir sweeps every stage, so a new runtime target that switches to a
// non-root user cannot ship without a working directory of its own.
func TestNonRootStagesSetWritableWorkdir(t *testing.T) {
	stages := parseStages(t, "Dockerfile")
	checked := 0
	for name, stage := range stages {
		user := runtimeUser(stage)
		if user == "" || isRootUser(user) {
			continue
		}
		checked++
		workdir := runtimeWorkdir(stage)
		userName := strings.SplitN(user, ":", 2)[0]
		switch {
		case workdir == "":
			t.Errorf("stage %q runs as %q with no WORKDIR, so relative data paths resolve under /", name, user)
		case workdir == "/" || !strings.HasPrefix(workdir, "/"):
			t.Errorf("stage %q runs as %q from %q; want an absolute directory the user owns", name, user, workdir)
		case workdir != "/home/"+userName:
			t.Errorf("stage %q runs as %q from %q; want the user's home /home/%s", name, user, workdir, userName)
		}
	}
	if checked == 0 {
		t.Fatal("found no non-root stage in deploy/Dockerfile; the parser or the file changed")
	}
}

// TestFullStageCreatesItsWorkdirForTheUser pins that the full target's working directory is the home
// directory useradd creates and that the stage hands it to the synapse user.
func TestFullStageCreatesItsWorkdirForTheUser(t *testing.T) {
	full, ok := parseStages(t, "Dockerfile")["full"]
	if !ok {
		t.Fatal("deploy/Dockerfile has no full target")
	}
	var created, owned bool
	for _, instruction := range full.instructions {
		if !strings.HasPrefix(instruction, "RUN ") {
			continue
		}
		if strings.Contains(instruction, "useradd") && strings.Contains(instruction, "-d /home/synapse") {
			created = true
		}
		if strings.Contains(instruction, "chown -R synapse:synapse /home/synapse") {
			owned = true
		}
	}
	if !created || !owned {
		t.Errorf("full target must create /home/synapse for the synapse user and chown it (created=%v owned=%v)", created, owned)
	}
}

// runtimeWorkdir returns the last WORKDIR in the stage, the one in effect when the container starts.
func runtimeWorkdir(stage dockerStage) string {
	workdir := ""
	for _, instruction := range stage.instructions {
		if rest, ok := strings.CutPrefix(instruction, "WORKDIR "); ok {
			workdir = strings.TrimSpace(rest)
		}
	}
	return workdir
}

// runtimeUser returns the last USER in the stage.
func runtimeUser(stage dockerStage) string {
	user := ""
	for _, instruction := range stage.instructions {
		if rest, ok := strings.CutPrefix(instruction, "USER "); ok {
			user = strings.TrimSpace(rest)
		}
	}
	return user
}

func isRootUser(user string) bool {
	name := strings.SplitN(user, ":", 2)[0]
	return name == "root" || name == "0"
}
