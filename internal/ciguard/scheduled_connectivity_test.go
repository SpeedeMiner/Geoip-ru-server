package ciguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScheduledConnectivityGuards(t *testing.T) {
	tests := map[string][]string{
		"v42-quality-audit.yml":     {"status=success&per_page=10", "actions/runs/$run_id/jobs?per_page=20", `.name == "quality-audit" and .conclusion == "success"`, "14400"},
		"v42-production-health.yml": {"github.event_name == 'workflow_dispatch' && inputs.dry_run != true", "locked-inputs-cas.yml/runs?per_page=5", "poll<12", "sleep 15", `"in_progress"`, `"requested"`},
		"v42-daily-maintenance.yml": {"alert-maintenance-failure:", "issues: write", "<!-- v42-daily-maintenance-alert -->", "needs.build-ctl.result", "needs.persist-managed-state.result", "gh issue close"},
	}
	for file, markers := range tests {
		raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range markers {
			if !strings.Contains(string(raw), marker) {
				t.Errorf("%s missing %q", file, marker)
			}
		}
	}
}
