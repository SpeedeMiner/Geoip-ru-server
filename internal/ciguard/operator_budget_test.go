package ciguard

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The origin job has no dependency edge into managed-state persistence.
func TestOperatorAuditBudgetPreservesState(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux workflow fixture")
	}
	root := repoRoot(t)
	workflow, err := os.ReadFile(filepath.Join(root, ".github/workflows/v42-quality-audit.yml"))
	if err != nil {
		t.Fatal(err)
	}
	w := string(workflow)
	quality := strings.SplitN(strings.SplitN(w, "  quality-audit:", 2)[1], "  operator-origin-audit:", 2)[0]
	if strings.Contains(quality, "run_operator_origin_audit") || !strings.Contains(w, "  persist-quality-state:\n    needs: quality-audit") {
		t.Fatal("operator audit must be independent of quality state persistence")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "managed-state.json")
	if err := os.WriteFile(state, []byte(`{"version":42}`), 0600); err != nil {
		t.Fatal(err)
	}
	curl := filepath.Join(dir, "curl")
	if err := os.WriteFile(curl, []byte("#!/bin/sh\nsleep 10\n"), 0755); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.json")
	cmd := exec.Command("bash", filepath.Join(root, ".github/scripts/run_operator_origin_audit.sh"), "/nonexistent", report)
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "OPERATOR_AUDIT_SECONDS=1", "RUNNER_TEMP="+dir)
	start := time.Now()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if time.Since(start) > 8*time.Second {
		t.Fatal("budget was not enforced")
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(raw, &result); err != nil || result.Status != "TIME_BUDGET_EXCEEDED" {
		t.Fatalf("%s %v", raw, err)
	}
	raw, err = os.ReadFile(state)
	if err != nil || string(raw) != `{"version":42}` {
		t.Fatalf("state changed: %s %v", raw, err)
	}
}
