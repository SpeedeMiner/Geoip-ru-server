package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMaintDailyCLIFlagsAndDryRun(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"v41-global-infrastructure-asns.tsv":         "asn\tprovider\treason\nAS13335\tCloudflare\tglobal_cdn\n",
		"geoip_RU_company_asns.tsv":                  "AS64512\tCORP_A\tCorp A\thttps://stat.ripe.net/AS64512\n",
		"geoip_RU_company_asn_policy.tsv":            "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tCORP_A\tDedicated\n",
		"v42-verified-service-overlay.tsv":           "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tSVC_A\tRU\tverified\t2026-12-01\thttps://example.test/svc\t-\n",
		"v41-legacy-retention.tsv":                   "prefix\tprevious_release\treview_on\n198.51.100.0/24\tv40\t2027-02-01\n",
		"v41-temporary-release-retention.tsv":        "prefix\tprevious_release\treview_on\n203.0.113.0/24\tv41\t2027-02-01\n",
		"v41-static-overrides.tsv":                   "cidr\tasn\treason\tadded_date\treview_after\n192.0.2.0/24\tAS64512\tfixture\t2026-01-01\t2027-02-01\n",
		"v41-reviewed-corporate-byoip.tsv":           "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n198.18.0.0/24\tCORP_A\thttps://example.test/byoip\t2026-10-01\t2027-02-01\n",
		"v41-reviewed-reachable-cdn.tsv":             "address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n198.18.1.1/32\tCDN_A\thttps://example.test/cdn\tAS64512\thttps://example.test/m\t2026-10-01\t2027-02-01\n",
		"v41-reviewed-unreachable.tsv":               "cidr\tkind\tevidence\tverified_on\treview_after\n198.18.2.0/24\tblock\t{}\t2026-10-01\t2027-02-01\n",
		"v41-routing-fixtures.tsv":                   "service\taddress\texpected\tevidence_type\tevidence_url\tverified_date\treview_after\nsvc1\t192.0.2.10\tDIRECT\tmanual\thttps://example.test/rf\t2026-10-01\t2027-02-01\n",
		"v41-regional-admission-exclusions.tsv":      "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n198.18.3.0/24\tNL\tRU\tAS64512\t2026-12-01\n",
		"v41-reviewed-ipv6-admission-exclusions.tsv": "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n2001:db8:1::/48\tAS64512\tRU\tmanual\t2026-12-01\thttps://example.test/rdap\t-\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	findingsPath := filepath.Join(tmp, "v42-findings-state.json")
	reviewStatePath := filepath.Join(tmp, "v42-review-state.json")
	maintStatePath := filepath.Join(tmp, "v42-maintenance-actions-state.json")
	dueOut := filepath.Join(tmp, "due.json")
	revOut := filepath.Join(tmp, "rev.json")
	planOut := filepath.Join(tmp, "plan.json")

	var stdout, stderr bytes.Buffer
	// 1. asn-audit --due-recheck --dry-run
	if code := runMaint([]string{
		"asn-audit", "--due-recheck", "--max-due-items", "5", "--as-of", "2026-12-15", "--dry-run",
		"--data-dir", dataDir, "--findings-state", findingsPath, "--output", dueOut,
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("asn-audit --due-recheck failed (%d): %s", code, stderr.String())
	}
	// 2. review-schedule --investigate --due-only --dry-run
	if code := runMaint([]string{
		"review-schedule", "--investigate", "--due-only", "--max-items", "10", "--as-of", "2026-12-15", "--dry-run",
		"--data-dir", dataDir, "--state", reviewStatePath, "--output", revOut,
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("review-schedule --investigate failed (%d): %s", code, stderr.String())
	}
	// 3. actions from-reports --dry-run
	if code := runMaint([]string{
		"actions", "from-reports", "--as-of", "2026-12-15", "--dry-run",
		"--data-dir", dataDir, "--state", maintStatePath, "--findings-state", findingsPath,
		"--asn-audit", dueOut, "--review", revOut, "--base-sha", "924b5d96ff5ff4db53c9fd71a608bf92b6c2d390",
		"--output", planOut,
	}, &stdout, &stderr); code != exitOK {
		t.Fatalf("actions from-reports failed (%d): %s", code, stderr.String())
	}
	raw, err := os.ReadFile(planOut)
	if err != nil {
		t.Fatal(err)
	}
	var plan map[string]any
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	if plan["schema"] != "v42-maintenance-plan-v1" || plan["dry_run"] != true || plan["has_changes"] != false {
		t.Fatalf("unexpected CLI plan output: %v", plan)
	}
	// Missing --findings-state with --due-recheck must fail.
	stderr.Reset()
	if code := runMaint([]string{"asn-audit", "--due-recheck", "--data-dir", dataDir}, &stdout, &stderr); code == exitOK {
		t.Fatal("expected non-zero exit when --findings-state missing with --due-recheck")
	}
}
