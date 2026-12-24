package ciguard

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestV42MaintenanceCtlArtifactReuse(t *testing.T) {
	for _, name := range []string{"v42-daily-maintenance", "v42-quality-audit", "v42-asn-auto-admission"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "\r") {
				t.Fatal("workflow must use LF line endings")
			}
			wf, err := ParseWorkflow(name+".yml", string(raw))
			if err != nil {
				t.Fatal(err)
			}
			build := wf.Jobs["build-ctl"]
			if build == nil || len(build.Needs) != 0 || !maps.Equal(build.Permissions, map[string]string{"contents": "read"}) ||
				build.Outputs["artifact_id"] != "${{ steps.tool_upload.outputs.artifact-id }}" {
				t.Fatal("missing read-only build job")
			}
			artifact := name + "-geoip-ctl-${{ github.run_id }}-${{ github.run_attempt }}"
			uploads, builds := 0, 0
			for _, step := range build.Steps {
				if strings.Contains(step.Run, "go build -mod=readonly") {
					builds++
				}
				if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.ID == "tool_upload" &&
					step.With["name"] == artifact && step.With["path"] == "/tmp/geoip-ctl" {
					uploads++
				}
			}
			if builds != 1 || uploads != 1 {
				t.Fatalf("builds=%d uploads=%d", builds, uploads)
			}
			for jobName, job := range wf.Jobs {
				if jobName == "build-ctl" {
					continue
				}
				download, chmod := false, false
				for _, step := range job.Steps {
					if strings.Contains(step.Run, "go build -mod=readonly") {
						t.Errorf("%s rebuilds geoip-ctl", jobName)
					}
					if strings.Contains(step.Run, "install_v41_go_sdk") &&
						(!strings.Contains(step.Run, "go test") || !strings.Contains(step.Run, `if [[ "$has_changes" == "true" && "$TOKEN_OK" == "true" ]]`)) {
						t.Errorf("%s installs Go outside conditional tests", jobName)
					}
					if strings.HasPrefix(step.Uses, "actions/download-artifact@") &&
						step.With["artifact-ids"] == "${{ needs.build-ctl.outputs.artifact_id }}" &&
						step.With["digest-mismatch"] == "error" && step.With["merge-multiple"] == "true" && step.With["path"] == "/tmp" {
						download = true
					}
					chmod = chmod || strings.Contains(step.Run, "chmod +x /tmp/geoip-ctl")
				}
				if !slices.Contains(job.Needs, "build-ctl") || !download || !chmod {
					t.Errorf("%s must depend on and download the executable", jobName)
				}
			}
		})
	}
}

func TestRemainingGeoipCtlArtifactReuse(t *testing.T) {
	for _, name := range []string{"v42-production-health", "locked-inputs-cas", "v42-public-cheburcheck", "v42-public-rkn-test"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.ContainsRune(string(raw), '\r') {
				t.Fatal("workflow must use LF line endings")
			}
			wf, err := ParseWorkflow(name+".yml", string(raw))
			if err != nil {
				t.Fatal(err)
			}
			build := wf.Jobs["build-ctl"]
			if build == nil || len(build.Needs) != 0 || !maps.Equal(build.Permissions, map[string]string{"contents": "read"}) ||
				build.Outputs["artifact_id"] != "${{ steps.tool_upload.outputs.artifact-id }}" {
				t.Fatal("missing read-only build job")
			}
			builds, uploads := 0, 0
			for _, step := range build.Steps {
				if strings.Contains(step.Run, "go build ") {
					builds += strings.Count(step.Run, "go build ")
					for _, required := range []string{"CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local go build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o /tmp/geoip-ctl ./cmd/geoip-ctl"} {
						if !strings.Contains(step.Run, required) {
							t.Errorf("build missing %q", required)
						}
					}
				}
				if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.ID == "tool_upload" &&
					step.With["name"] == name+"-geoip-ctl-${{ github.run_id }}-${{ github.run_attempt }}" &&
					step.With["path"] == "/tmp/geoip-ctl" && step.With["retention-days"] == "1" && step.With["if-no-files-found"] == "error" {
					uploads++
				}
			}
			if builds != 1 || uploads != 1 {
				t.Fatalf("builds=%d uploads=%d", builds, uploads)
			}
			for jobName, job := range wf.Jobs {
				if jobName == "build-ctl" {
					continue
				}
				// CAS regression runs Go tests only and remains independent of the artifact.
				testOnly := name == "locked-inputs-cas" && jobName == "regression"
				download, chmod := false, false
				for _, step := range job.Steps {
					if strings.Contains(step.Run, "go build ") {
						t.Errorf("%s rebuilds geoip-ctl", jobName)
					}
					if strings.Contains(step.Run, "install_v41_go_sdk") &&
						!(testOnly || ((jobName == "smoke" || jobName == "tests") && strings.Contains(step.Run, "go test "))) {
						t.Errorf("%s installs the Go SDK without tests", jobName)
					}
					if strings.HasPrefix(step.Uses, "actions/download-artifact@") &&
						step.With["artifact-ids"] == "${{ needs.build-ctl.outputs.artifact_id }}" &&
						step.With["digest-mismatch"] == "error" && step.With["merge-multiple"] == "true" && step.With["path"] == "/tmp" {
						download = true
					}
					chmod = chmod || strings.Contains(step.Run, "chmod +x /tmp/geoip-ctl")
				}
				if !testOnly && (!slices.Contains(job.Needs, "build-ctl") || !download || !chmod) {
					t.Errorf("%s must depend on and download the verified executable", jobName)
				}
			}
		})
	}
}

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
