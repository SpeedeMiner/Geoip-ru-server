package ciguard

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestScheduledWorkflowsFetchCanonicalHardExclusions(t *testing.T) {
	for _, name := range []string{"v42-daily-maintenance", "v42-quality-audit"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			if strings.Contains(src, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt") {
				t.Fatal("workflow must not request the retired hard-exclusion asset")
			}
			if !strings.Contains(src, "geoip_RU_blocked_ip_exclusions.txt") {
				t.Fatal("workflow must request the canonical hard-exclusion asset")
			}
		})
	}
}

func TestV42MaintenanceCtlArtifactReuse(t *testing.T) {
	for _, name := range []string{"v42-daily-maintenance", "v42-quality-audit"} {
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
			wantPermissions := map[string]string{"contents": "read"}
			if name == "v42-quality-audit" {
				wantPermissions["actions"] = "read"
			}
			if build == nil || len(build.Needs) != 0 || !maps.Equal(build.Permissions, wantPermissions) ||
				build.Outputs["artifact_id"] != "${{ steps.tool_upload.outputs.artifact-id }}" {
				t.Fatal("missing read-only build job")
			}
			if name == "v42-quality-audit" && build.Outputs["should_run"] != "${{ steps.gate.outputs.should_run }}" {
				t.Fatal("quality audit build job must expose the fallback schedule gate")
			}
			artifact := name + "-geoip-ctl-${{ github.run_id }}-${{ github.run_attempt }}"
			uploads, builds := 0, 0
			for _, step := range build.Steps {
				if step.Uses == "./.github/actions/setup-go-and-build-ctl" && step.With["build_ctl"] == "true" && step.With["output_path"] == "/tmp/geoip-ctl" {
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
				if jobName == "build-ctl" || jobName == "alert-maintenance-failure" {
					continue
				}
				download, chmod := false, false
				for _, step := range job.Steps {
					if strings.Contains(step.Run, "go build -mod=readonly") || step.Uses == "./.github/actions/setup-go-and-build-ctl" {
						t.Errorf("%s rebuilds geoip-ctl", jobName)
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

func TestDailyMaintenanceOwnsScheduledASNAdmission(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-daily-maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if strings.ContainsRune(src, '\r') {
		t.Fatal("workflow must use LF line endings")
	}
	wf, err := ParseWorkflow("v42-daily-maintenance.yml", src)
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"build-ctl", "admission-authorization", "daily-maintenance", "asn-auto-admission", "publish-admission-pr", "publish-review-after-pr", "persist-managed-state"} {
		if wf.Jobs[job] == nil {
			t.Errorf("merged maintenance workflow missing job %q", job)
		}
	}
	for _, input := range []string{"dry_run", "company_gap_research", "max_discovery_queries", "max_research", "max_batch_asns", "as_of", "max_due_items", "max_review_items"} {
		if !strings.Contains(src, "      "+input+":") {
			t.Errorf("merged maintenance workflow missing dispatch input %q", input)
		}
	}
	if !strings.Contains(src, "group: v42-maintenance-state-push") || !strings.Contains(src, "--workflow v42-daily-maintenance") {
		t.Fatal("merged workflow must preserve serialized state pushes and workflow identity")
	}
	releaseInputsReused := false
	for _, step := range wf.Jobs["asn-auto-admission"].Steps {
		if strings.Contains(step.Run, "maint admission-pr reconcile ") || strings.Contains(step.Run, "maint admission-pr reconcile-maintenance ") {
			t.Fatal("ASN admission must reuse the daily reconciliation")
		}
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["name"] == "v42-daily-release-inputs-${{ github.run_id }}" {
			releaseInputsReused = true
		}
		if strings.Contains(step.Name, "Fetch latest published release inputs") {
			t.Fatal("ASN admission must reuse the verified daily release inputs")
		}
	}
	if !releaseInputsReused {
		t.Fatal("ASN admission must download the verified daily release inputs")
	}
	planHasReviewLock := false
	for _, step := range wf.Jobs["daily-maintenance"].Steps {
		if step.ID == "plan" && strings.Contains(step.Run, "chore/v42-review-after-renewal") && strings.Contains(step.Run, "active_pr_locked=true") && strings.Contains(step.Run, "managed_pr_locked=true") && strings.Contains(step.Run, "managed_pr_locked=$managed_pr_locked") {
			planHasReviewLock = true
		}
	}
	if !planHasReviewLock {
		t.Fatal("daily maintenance must lock admission when an existing review-after PR is open")
	}
	if _, err := os.Stat(filepath.Join(root, ".github", "workflows", "v42-asn-auto-admission.yml")); !os.IsNotExist(err) {
		t.Fatal("separate ASN auto-admission workflow must be removed")
	}
}

func TestRemainingGeoipCtlArtifactReuse(t *testing.T) {
	for _, name := range []string{"v42-production-health", "locked-inputs-cas"} {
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
			wantPermissions := map[string]string{"contents": "read"}
			if name == "v42-production-health" {
				wantPermissions["actions"] = "read"
				if build == nil || build.Outputs["should_run"] != "${{ steps.gate.outputs.should_run }}" || wf.Jobs["health-check"].If != "needs.build-ctl.outputs.should_run == 'true'" {
					t.Fatal("production health must gate the scheduled fallback")
				}
			}
			if build == nil || len(build.Needs) != 0 || !maps.Equal(build.Permissions, wantPermissions) ||
				build.Outputs["artifact_id"] != "${{ steps.tool_upload.outputs.artifact-id }}" {
				t.Fatal("missing read-only build job")
			}
			builds, uploads := 0, 0
			for _, step := range build.Steps {
				if step.Uses == "./.github/actions/setup-go-and-build-ctl" && step.With["build_ctl"] == "true" && step.With["output_path"] == "/tmp/geoip-ctl" {
					builds++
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
					if strings.Contains(step.Run, "go build ") || step.Uses == "./.github/actions/setup-go-and-build-ctl" {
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

func TestReviewAfterRenewalWorkflowIsBoundedAndSinglePR(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-daily-maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(string(raw), '\r') {
		t.Fatal("workflow must use LF line endings")
	}
	wf, err := ParseWorkflow("v42-daily-maintenance.yml", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	daily, publish := wf.Jobs["daily-maintenance"], wf.Jobs["publish-review-after-pr"]
	if daily == nil || publish == nil {
		t.Fatal("review-after dry-run and PR publisher jobs are required")
	}
	if daily.Outputs["review_after_renewable"] != "${{ steps.review_after.outputs.renewable_count }}" {
		t.Fatal("missing renewable-count output")
	}
	if daily.Outputs["managed_pr_locked"] != "${{ steps.plan.outputs.managed_pr_locked }}" || daily.Outputs["active_pr_locked"] != "${{ steps.plan.outputs.active_pr_locked }}" {
		t.Fatal("daily maintenance must expose managed and competing PR locks")
	}
	if !maps.Equal(publish.Permissions, map[string]string{"contents": "read"}) {
		t.Fatalf("unexpected review-after writer permissions: %v", publish.Permissions)
	}
	if !slices.Contains(publish.Needs, "build-ctl") || !slices.Contains(publish.Needs, "admission-authorization") || !slices.Contains(publish.Needs, "daily-maintenance") {
		t.Fatalf("review-after publisher must depend on build, authorization, and maintenance: %v", publish.Needs)
	}
	for _, guard := range []string{
		"refs/heads/main",
		"needs.admission-authorization.outputs.token_ok == 'true'",
		"needs.daily-maintenance.outputs.managed_pr_locked != 'true'",
		"needs.daily-maintenance.outputs.has_changes != 'true'",
		"needs.daily-maintenance.outputs.review_after_renewable > 0",
	} {
		if !strings.Contains(publish.If, guard) {
			t.Fatalf("review-after publisher is missing guard %q: %s", guard, publish.If)
		}
	}
	if strings.Contains(publish.If, "needs.daily-maintenance.outputs.active_pr_locked") {
		t.Fatal("review-after publisher must be able to update its own PR")
	}
	dryRun, publisherFound, artifactDownload, ctlDownload := false, false, false, false
	for _, step := range daily.Steps {
		if step.ID == "review_after" && strings.Contains(step.Run, "--dat") && strings.Contains(step.Run, "--within-days 14") && strings.Contains(step.Run, "--apply=false") {
			dryRun = true
		}
	}
	for _, step := range publish.Steps {
		if strings.Contains(step.Run, "maint publish-review-after-pr") {
			if !strings.Contains(step.Env["GH_TOKEN"], "secrets.AUTO_ADMISSION_TOKEN") || !strings.Contains(step.Run, "--report") {
				t.Fatal("review-after publisher must use the authorized token and uploaded report")
			}
			if strings.Contains(step.Run, "check_date_only") || strings.Contains(step.Run, "gh pr create") {
				t.Fatal("review-after PR logic must be implemented by geoip-ctl")
			}
			publisherFound = true
		}
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["name"] == "v42-review-after-${{ github.run_id }}" {
			artifactDownload = true
		}
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["artifact-ids"] == "${{ needs.build-ctl.outputs.artifact_id }}" {
			ctlDownload = true
		}
	}
	if !dryRun || !publisherFound || !artifactDownload || !ctlDownload {
		t.Fatalf("workflow missing required dry-run/publish/artifact path: dry=%v publish=%v artifact=%v ctl=%v", dryRun, publisherFound, artifactDownload, ctlDownload)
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

func TestCompositeCtlBuildFlags(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github/actions/setup-go-and-build-ctl/action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local go build", "-mod=readonly", "-trimpath", "-buildvcs=false", "./cmd/geoip-ctl", "if: inputs.build_ctl == 'true'"} {
		if !strings.Contains(string(raw), required) {
			t.Errorf("composite build missing %q", required)
		}
	}
}
