package maint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestStateSyncPullLocalInit(t *testing.T) {
	dir := t.TempDir()
	err := RunStateSync(StateSyncOptions{
		Mode:     "pull",
		StateDir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range StateFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("missing initialized state file %s: %v", name, err)
		}
	}
}

func TestClassifyFailureAndPlanIssueAction(t *testing.T) {
	if got := ClassifyFailure("HTTP 503 upstream timed out"); got != "transient_upstream" {
		t.Fatalf("got %s, want transient_upstream", got)
	}
	if got := ClassifyFailure("SHA256 checksum mismatch"); got != "integrity_mismatch" {
		t.Fatalf("got %s, want integrity_mismatch", got)
	}
	plan := PlanIssueAction("DEGRADED", false, 0)
	if plan["action"] != "create" {
		t.Fatalf("expected create, got %v", plan["action"])
	}
	plan = PlanIssueAction("HEALTHY", true, 42)
	if plan["action"] != "close" || plan["issue_number"] != 42 {
		t.Fatalf("expected close 42, got %v", plan)
	}
}

func TestAdmissionPreflightAndAuthBlocked(t *testing.T) {
	t.Setenv("AUTO_ADMISSION_TOKEN", "")
	pre := RunAdmissionPRPreflight("SpeedeMiner/Geoip-ru-server")
	if pre["token_ok"] != false {
		t.Fatalf("expected token_ok=false, got %v", pre)
	}
	dir := t.TempDir()
	stPath := filepath.Join(dir, "state.json")
	if err := RecordAuthorizationBlocked(stPath, filepath.Join(dir, "plan.json"), "missing token"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(stPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["authorization_blocked"] != true {
		t.Fatalf("expected authorization_blocked=true, got %v", doc)
	}
}
