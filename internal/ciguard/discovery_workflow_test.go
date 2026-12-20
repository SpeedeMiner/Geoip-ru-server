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
	if discovery == nil || len(discovery.Needs) != 0 || len(discovery.Outputs) != 0 ||
		!maps.Equal(discovery.Permissions, map[string]string{"contents": "read"}) {
		t.Fatal("Discovery must be an independent read-only job with no outputs")
	}
	if !strings.Contains(qualityAudit, "cron: '5 6 * * *'") ||
		!slices.Contains(wf.Triggers, "schedule") || !slices.Contains(wf.Triggers, "workflow_dispatch") {
		t.Fatal("quality audit trigger contract changed")
	}
	for name, job := range wf.Jobs {
		if slices.Contains(job.Needs, "positive-discovery") {
			t.Fatalf("%s depends on Discovery", name)
		}
	}
	for _, step := range discovery.Steps {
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
