package ciguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every event uses the Core source contract.
func TestCoreCutoverEventProfiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for key, value := range map[string]string{"V42_BLOCK_SOURCE_PROFILE": "core", "V42_UPSTREAM_SOURCE_PROFILE": "native"} {
		if strings.Count(wf, "  "+key+": \""+value+"\"\n") != 1 {
			t.Errorf("%s must be fixed to %s", key, value)
		}
	}
	for _, want := range []string{"block_args=(--core-blocks --native-upstream)", "--emit-compat-reports=true \"${block_args[@]}\" \"${hold_args[@]}\""} {
		if !strings.Contains(wf, want) {
			t.Errorf("missing Core build argument %s", want)
		}
	}
	for _, retired := range []string{"source_profile:", "inputs.source_profile", "--historical-upstream-ab", "--historical-block-control", "ab_args", "Acquire pinned historical block control for PR comparison", "--ipsum", "BLOCKED_IPSUM_INPUT"} {
		if strings.Contains(wf, retired) {
			t.Errorf("retired PR comparison remains in workflow: %s", retired)
		}
	}
}

func TestPublicReachabilityReviewTriggers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "v42-public-reachability-review.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for _, required := range []string{"  pull_request:\n", "  workflow_dispatch:\n"} {
		if !strings.Contains(wf, required) {
			t.Errorf("missing trigger %s", required)
		}
	}
	if strings.Contains(wf, "  schedule:\n") {
		t.Error("public reachability review must not run on a schedule")
	}
}
