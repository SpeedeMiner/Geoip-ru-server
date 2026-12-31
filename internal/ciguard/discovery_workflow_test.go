package ciguard

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestQualityAuditPositiveDiscoveryBoundary(t *testing.T) {
	root := repoRoot(t)
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	qualityAudit := read(".github/workflows/v42-quality-audit.yml")
	wf, err := ParseWorkflow("v42-quality-audit.yml", qualityAudit)
	if err != nil {
		t.Fatal(err)
	}
	discovery := wf.Jobs["positive-discovery"]
	if discovery == nil || !slices.Equal(discovery.Needs, []string{"build-ctl"}) || len(discovery.Outputs) != 0 ||
		!maps.Equal(discovery.Permissions, map[string]string{"contents": "read"}) {
		t.Fatal("Discovery must be a read-only job depending only on the CLI build")
	}
	if !strings.Contains(qualityAudit, "cron: '30 7 * * *'") ||
		!slices.Contains(wf.Triggers, "schedule") || !slices.Contains(wf.Triggers, "workflow_dispatch") ||
		!slices.Contains(wf.Triggers, "workflow_run") {
		t.Fatal("quality audit trigger contract changed")
	}
	for name, job := range wf.Jobs {
		if name != "alert-quality" && name != "persist-quality-state" && slices.Contains(job.Needs, "positive-discovery") {
			t.Fatalf("%s depends on Discovery", name)
		}
	}
	persist := wf.Jobs["persist-quality-state"]
	if persist == nil || !slices.Contains(persist.Needs, "positive-discovery") || !maps.Equal(persist.Permissions, map[string]string{"contents": "write"}) {
		t.Fatal("managed state persistence must consume optional Discovery with its existing write boundary")
	}
	persistDownload, enqueue := false, false
	for _, step := range persist.Steps {
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["name"] == "v42-known-shadow-${{ github.run_id }}" {
			persistDownload = step.If == "needs.positive-discovery.result == 'success'" && step.ContinueErr
		}
		if step.Name == "Enqueue positive discovery findings" && strings.Contains(step.Run, "maint findings enqueue-positive-discovery") && strings.Contains(step.Run, "v42-findings-state.json") {
			enqueue = true
		}
	}
	if !persistDownload || !enqueue {
		t.Fatal("managed state persistence must enqueue the optional discovery artifact before push")
	}
	alert := wf.Jobs["alert-quality"]
	if alert == nil || !slices.Contains(alert.Needs, "positive-discovery") || !slices.Contains(alert.Needs, "persist-quality-state") ||
		!strings.Contains(alert.If, "needs.persist-quality-state.result != 'cancelled'") ||
		strings.Contains(alert.If, "needs.positive-discovery.result == 'success'") {
		t.Fatal("Quality alerts must accept optional Discovery without requiring its success")
	}
	checkout, download, reconcile := false, false, false
	for _, step := range alert.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") && step.With["persist-credentials"] == "false" {
			checkout = true
		}
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["name"] == "v42-known-shadow-${{ github.run_id }}" {
			download = step.If == "needs.positive-discovery.result == 'success'" && step.ContinueErr && step.With["path"] == "${{ runner.temp }}/v42-positive"
		}
		if step.Name == "Reconcile quality alert issue" {
			reconcile = strings.Contains(step.Run, `--positive-discovery "$RUNNER_TEMP/v42-positive/v42-known-shadow.json"`)
		}
	}
	if !checkout || !download || !reconcile {
		t.Fatal("Quality alerts must checkout with credentials disabled and consume the optional known ASN shadow")
	}
	for _, step := range discovery.Steps {
		if strings.HasPrefix(step.Uses, "actions/download-artifact@") &&
			step.With["artifact-ids"] == "${{ needs.build-ctl.outputs.artifact_id }}" && step.With["path"] == "/tmp" {
			continue
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") &&
			len(step.With) == 4 && step.With["path"] == "${{ runner.temp }}/v42-known-shadow.json" &&
			step.With["name"] == "v42-known-shadow-${{ github.run_id }}" &&
			step.With["retention-days"] == "14" && step.With["if-no-files-found"] == "warn" {
			continue
		}
		if step.Uses != "" && (!strings.HasPrefix(step.Uses, "actions/checkout@") || step.With["persist-credentials"] != "false") {
			t.Fatalf("Discovery may only upload the read-only known ASN report: %q %#v", step.Uses, step.With)
		}
	}
	prod := read(".github/workflows/geoip-v41.yml")
	if strings.Contains(prod, "positive-discovery") || strings.Contains(prod, "run_v42_discovery_gaps.sh") ||
		!strings.Contains(prod, "cron: \"45 3 * * *\"") {
		t.Fatal("production must not depend on Discovery or change schedule")
	}
	script := read(".github/scripts/run_v42_discovery_gaps.sh")
	for _, want := range []string{"audit discovery-gaps", "--release-manifest-sha256", "--provenance-sha256", "release-manifest upstream-scope", "--native-upstream", "--geoip-input-dir", "--ris-dir", "dbip-country-lite.csv.gz", "ip-to-country.csv.zip", "GITHUB_STEP_SUMMARY", "status UNAVAILABLE", "status STALE", "status CORRUPT", "result=UNKNOWN"} {
		if !strings.Contains(script, want) {
			t.Errorf("Discovery missing contract: %s", want)
		}
	}
	for _, forbidden := range []string{"GITHUB_OUTPUT", "GITHUB_ENV", "state-sync", "AUTO_APPROVED", "git push", "gh release upload", "actions/upload-artifact", "latest-geoip-client-v41", "--profile discovery-v42", "fetch upstream"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("Discovery contains forbidden path: %s", forbidden)
		}
	}
}

func TestQualityAuditRPKIWorkflowIdentityParsing(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "v42-quality-audit.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if strings.ContainsRune(src, '\r') {
		t.Fatal("workflow must use LF line endings")
	}
	wf, err := ParseWorkflow("v42-quality-audit.yml", src)
	if err != nil {
		t.Fatal(err)
	}
	var run string
	for _, job := range wf.Jobs {
		for _, step := range job.Steps {
			if step.Name == "Audit RPKI validity (advisory)" {
				run = step.Run
			}
		}
	}
	if run == "" || !strings.Contains(run, `run_id="${run_url##*/}"`) ||
		!strings.Contains(run, `! "$run_id" =~ ^[1-9][0-9]{0,19}$`) ||
		!strings.Contains(run, `! "$attempt" =~ ^[1-9][0-9]*$`) ||
		!strings.Contains(run, `"$run_url" != "https://github.com/$GITHUB_REPOSITORY/actions/runs/$run_id"`) ||
		strings.Contains(run, "BASH_REMATCH") {
		t.Fatal("RPKI workflow identity parsing must validate the extracted run ID and attempt without BASH_REMATCH")
	}
}
