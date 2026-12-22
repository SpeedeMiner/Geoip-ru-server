package ciguard

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestGeoipCtlArtifactReuse(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "\r") {
		t.Fatal("workflow must use LF line endings")
	}
	wf, err := ParseWorkflow("geoip-v41.yml", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for name, job := range wf.Jobs {
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "go build -mod=readonly") && name != "compile-geoip-ctl" {
				t.Errorf("%s rebuilds geoip-ctl", name)
			}
			if strings.Contains(step.Run, "install_v41_go_sdk") && name != "compile-geoip-ctl" && name != "tests" {
				t.Errorf("%s installs the Go SDK", name)
			}
		}
	}
	for _, name := range []string{"changes", "assemble", "candidate", "pr-baseline", "pr-evidence", "provider-advisories", "publish-preflight", "publish", "repair-generation"} {
		job := wf.Jobs[name]
		if job == nil {
			t.Errorf("missing job %s", name)
			continue
		}
		download := false
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["artifact-ids"] == "${{ needs.compile-geoip-ctl.outputs.artifact_id }}" && step.With["digest-mismatch"] == "error" {
				download = true
			}
		}
		if !download || !slices.Contains(job.Needs, "compile-geoip-ctl") {
			t.Errorf("%s must download the verified geoip-ctl artifact", name)
		}
	}
	if !strings.Contains(string(raw), "sha256sum -c SHA256SUMS") || !strings.Contains(string(raw), "v41-offline-tools") {
		t.Fatal("offline replay must retain its verified tool bundle")
	}
}
