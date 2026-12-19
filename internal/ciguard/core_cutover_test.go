package ciguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Keep fresh production and passive PR builds on the same profile. Dispatch
// defaults to Core and permits an explicit historical rollback.
func TestCoreCutoverEventProfiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for _, want := range []string{"source_profile:", "options: [core, historical]", "default: core"} {
		if !strings.Contains(wf, want) {
			t.Errorf("missing %s", want)
		}
	}
	const profile = "${{ (github.event_name == 'pull_request' || github.event_name == 'push' || github.event_name == 'schedule') && 'core' || inputs.source_profile || 'core' }}"
	for _, key := range []string{"V42_BLOCK_SOURCE_PROFILE", "V42_UPSTREAM_SOURCE_PROFILE"} {
		if strings.Count(wf, "  "+key+": "+profile+"\n") != 1 &&
			strings.Count(wf, "  "+key+": "+profile+"\r\n") != 1 {
			t.Errorf("%s must select Core for PR, push and schedule", key)
		}
	}
	for _, want := range []string{"block_args=(--core-blocks)", "block_args+=(--core-upstream)", "--emit-compat-reports=true \"${block_args[@]}\" \"${hold_args[@]}\""} {
		if !strings.Contains(wf, want) {
			t.Errorf("missing Core build argument %s", want)
		}
	}
	for _, retired := range []string{"--historical-upstream-ab", "--historical-block-control", "ab_args", "Acquire pinned historical block control for PR comparison"} {
		if strings.Contains(wf, retired) {
			t.Errorf("retired PR comparison remains in workflow: %s", retired)
		}
	}
}
