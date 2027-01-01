package maint

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintpr "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/pr"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func setupTestPanels(t *testing.T) (rfPath, gtPath, domPath string) {
	t.Helper()
	dir := t.TempDir()
	rfPath = filepath.Join(dir, "v41-routing-fixtures.tsv")
	rfContent := strings.Join([]string{
		"service\taddress\texpected\tevidence_type\tevidence_url\tverified_date\treview_after",
		"Existing RU\t77.88.8.8\tDIRECT\tOFFICIAL_SERVICE_IP\thttps://dns.yandex.com/\t2026-11-16\t2027-02-16",
	}, "\n") + "\n"
	if err := os.WriteFile(rfPath, []byte(rfContent), 0o644); err != nil {
		t.Fatal(err)
	}

	gtPath = filepath.Join(dir, "v42-ground-truth-panel.tsv")
	gtContent := strings.Join([]string{
		"entry_id\ttarget_cidr\taf\tstratum\texpected_route\tscope\tentity_name\tprovenance_source\tverified_at\trationale\tpriority",
		"existing-ru\t77.88.8.8/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tYandex DNS\thttps://dns.yandex.com/\t2026-11-16T00:00:00Z\texisting\t0",
	}, "\n") + "\n"
	if err := os.WriteFile(gtPath, []byte(gtContent), 0o644); err != nil {
		t.Fatal(err)
	}

	domPath = filepath.Join(dir, "v42-dns-audit-domains.tsv")
	domContent := strings.Join([]string{
		"domain\tcategory\texpected_policy\tnotes",
		"existing.ru\tgov\tDIRECT_REQUIRED\texisting domain",
	}, "\n") + "\n"
	if err := os.WriteFile(domPath, []byte(domContent), 0o644); err != nil {
		t.Fatal(err)
	}
	return rfPath, gtPath, domPath
}

func TestRegressionFixturesPlanAndApplyDeterministic(t *testing.T) {
	rfPath, gtPath, domPath := setupTestPanels(t)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	report := map[string]any{
		"status": "REVIEW_REQUIRED",
		"findings": []map[string]any{
			// Confirmed FN IPv4 with uppercase domain and trailing dot.
			{
				"domain":             "Bank.Example.RU.",
				"family":             "ipv4",
				"outcome":            "FN",
				"ip":                 "198.51.100.10",
				"confirmation_count": 2,
			},
			// Confirmed FP IPv6 with uppercase non-canonical representation.
			{
				"domain":             "Foreign.Example.COM",
				"family":             "ipv6",
				"outcome":            "FP",
				"ip":                 "2001:0DB8:0000:0000:0000:0000:0000:0001",
				"confirmation_count": 3,
			},
			// Duplicate of Foreign.Example.COM in same batch (canonical match).
			{
				"domain":             "foreign.example.com",
				"family":             "ipv6",
				"outcome":            "FP",
				"ip":                 "2001:db8::1",
				"confirmation_count": 3,
			},
			// Already exists in both routing fixtures and ground truth.
			{
				"domain":             "existing.ru",
				"family":             "ipv4",
				"outcome":            "FN",
				"ip":                 "77.88.8.8",
				"confirmation_count": 5,
			},
			// Single-observation flap (unconfirmed).
			{
				"domain":             "flap.example.ru",
				"family":             "ipv4",
				"outcome":            "FN",
				"ip":                 "198.51.100.99",
				"confirmation_count": 1,
			},
			// Origin source unavailable.
			{
				"domain":                    "outage.example.ru",
				"family":                    "ipv4",
				"outcome":                   "FN",
				"ip":                        "198.51.100.77",
				"origin_source_unavailable": true,
				"confirmation_count":        3,
			},
			// Disputed reachability HOLD.
			{
				"domain":                  "hold.example.ru",
				"family":                  "ipv4",
				"outcome":                 "FN",
				"ip":                      "198.51.100.88",
				"ru_reachability_verdict": "HOLD",
				"confirmation_count":      3,
			},
			// Non-FP/FN outcome.
			{
				"domain":             "unknown.example.ru",
				"family":             "ipv4",
				"outcome":            "UNKNOWN",
				"ip":                 "198.51.100.55",
				"confirmation_count": 5,
			},
		},
		"routing_verification": []routingVerification{
			{
				Domain:            "bank.example.ru",
				Family:            "ipv4",
				IP:                "198.51.100.10",
				Outcome:           "FN",
				ObservedRun:       "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/100",
				VerifiedRun:       "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/101",
				ConfirmationCount: 2,
				ConfirmedRuns: []string{
					"https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/100",
					"https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/101",
				},
				Status: "WAITING_FIX",
			},
		},
	}

	opts := RegressionFixtureOptions{
		MinConfirmations:     2,
		AsOf:                 now,
		RoutingFixturesPath:  rfPath,
		GroundTruthPanelPath: gtPath,
		ControlDomainsPath:   domPath,
	}
	plan1, err := PlanRegressionFixtures(report, opts)
	if err != nil {
		t.Fatalf("PlanRegressionFixtures failed: %v", err)
	}
	plan2, err := PlanRegressionFixtures(report, opts)
	if err != nil {
		t.Fatalf("second PlanRegressionFixtures failed: %v", err)
	}
	if len(plan1.Candidates) != 2 || len(plan2.Candidates) != 2 {
		t.Fatalf("expected 2 candidates, got %d / %d (skipped=%+v)", len(plan1.Candidates), len(plan2.Candidates), plan1.Skipped)
	}
	// Deterministic order and IDs.
	for i := range plan1.Candidates {
		if plan1.Candidates[i].GroundTruthRow.EntryID != plan2.Candidates[i].GroundTruthRow.EntryID {
			t.Fatalf("non-deterministic entry ID: %s vs %s", plan1.Candidates[i].GroundTruthRow.EntryID, plan2.Candidates[i].GroundTruthRow.EntryID)
		}
	}

	// Verify skip reasons.
	skipReasons := map[string]int{}
	for _, s := range plan1.Skipped {
		skipReasons[s.Reason]++
	}
	for _, want := range []string{"DUPLICATE_IN_BATCH", "DUPLICATE_EXISTING_PANEL", "SINGLE_FLAP_UNCONFIRMED", "SOURCE_UNAVAILABLE", "REACHABILITY_HOLD", "INVALID_NORMALIZATION"} {
		if skipReasons[want] != 1 {
			t.Errorf("expected skip reason %s count=1, got %d (all=%v)", want, skipReasons[want], skipReasons)
		}
	}

	// Apply and verify strict validators pass + LF/no-BOM.
	if err := ApplyRegressionFixtures(plan1, opts); err != nil {
		t.Fatalf("ApplyRegressionFixtures failed: %v", err)
	}
	for _, p := range []string{rfPath, gtPath, domPath} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(string(b), '\r') {
			t.Fatalf("CRLF written to %s", p)
		}
	}
	if rfRows, err := gate.ReadRoutingFixtures(rfPath, "", now, nil); err != nil || len(rfRows) != 3 {
		t.Fatalf("unexpected routing fixtures after apply: len=%d err=%v", len(rfRows), err)
	}
	if gtRows, _, err := readExistingGroundTruthPanel(gtPath); err != nil || len(gtRows) != 3 {
		t.Fatalf("unexpected ground truth panel after apply: len=%d err=%v", len(gtRows), err)
	}
	if domCount, err := ValidateControlDomainsFile(domPath); err != nil || domCount != 3 {
		t.Fatalf("unexpected control domains after apply: len=%d err=%v", domCount, err)
	}

	// Re-running planner after apply must produce zero new candidates.
	plan3, err := PlanRegressionFixtures(report, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan3.Candidates) != 0 {
		t.Fatalf("expected 0 candidates on idempotent re-plan, got %+v", plan3.Candidates)
	}
}

func TestRoutingVerificationConfirmationCount(t *testing.T) {
	old, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	r1 := &replay.ReleaseManifest{WorkflowRun: "https://github.com/owner/repo/actions/runs/10", RunAttempt: 1}
	r2 := &replay.ReleaseManifest{WorkflowRun: "https://github.com/owner/repo/actions/runs/11", RunAttempt: 1}
	policies := map[string]string{"bank.example": "DIRECT_REQUIRED"}
	findings := []map[string]any{{"domain": "bank.example", "family": "ipv4", "ip": "198.51.100.1", "outcome": "FN"}}

	v1 := verifyRoutingFindings(nil, findings, old, r1, policies)
	if len(v1) != 1 || v1[0].ConfirmationCount != 1 {
		t.Fatalf("expected confirmation_count=1 after first run, got %+v", v1)
	}
	// Same release must NOT increment confirmation count.
	v1Same := verifyRoutingFindings(v1, nil, old, r1, policies)
	if v1Same[0].ConfirmationCount != 1 {
		t.Fatalf("same release incremented confirmation_count: %+v", v1Same)
	}
	// Later release still failing increments confirmation count to 2.
	v2 := verifyRoutingFindings(v1Same, nil, old, r2, policies)
	if v2[0].Status != "WAITING_FIX" || v2[0].ConfirmationCount != 2 || len(v2[0].ConfirmedRuns) != 2 {
		t.Fatalf("expected WAITING_FIX with confirmation_count=2, got %+v", v2)
	}
}

func TestDNSBGPAuditMetricsHonestWithUnknown(t *testing.T) {
	rows := []auditDomainRow{
		{Domain: "a.ru", Policy: "DIRECT_REQUIRED", IPv4: auditFamily{IPs: []string{"1.1.1.1"}, Outcome: "TP"}},
		{Domain: "b.ru", Policy: "DIRECT_REQUIRED", IPv4: auditFamily{IPs: []string{"2.2.2.2"}, Outcome: "FN"}},
		{Domain: "c.com", Policy: "PROXY_REQUIRED", IPv4: auditFamily{IPs: []string{"3.3.3.3"}, Outcome: "TN"}},
	}
	complete := auditMetrics(rows, false)
	if complete["sample_size"] != 3 || complete["unknown"] != 0 || complete["metrics_complete"] != true {
		t.Fatalf("unexpected complete metrics: %+v", complete)
	}
	if complete["recall"] != 0.5 || complete["recall_lower_bound"] != 0.5 {
		t.Fatalf("unexpected complete recall: %+v", complete)
	}

	// Simulate DNS outage on the FN domain -> becomes UNKNOWN.
	outageRows := []auditDomainRow{
		{Domain: "a.ru", Policy: "DIRECT_REQUIRED", IPv4: auditFamily{IPs: []string{"1.1.1.1"}, Outcome: "TP"}},
		{Domain: "b.ru", Policy: "DIRECT_REQUIRED", IPv4: auditFamily{Outcome: "UNKNOWN", DNSStatus: "DNS_UNAVAILABLE"}},
		{Domain: "c.com", Policy: "PROXY_REQUIRED", IPv4: auditFamily{IPs: []string{"3.3.3.3"}, Outcome: "TN"}},
	}
	degraded := auditMetrics(outageRows, false)
	if degraded["sample_size"] != 2 || degraded["unknown"] != 1 || degraded["metrics_complete"] != false {
		t.Fatalf("unexpected degraded metrics: %+v", degraded)
	}
	// While observed recall is 1.0 over sample_size=2, recall_lower_bound MUST stay 0.5 (1 / (1+0+1)).
	if degraded["recall_lower_bound"] != 0.5 {
		t.Fatalf("expected recall_lower_bound=0.5 under outage, got %+v", degraded["recall_lower_bound"])
	}
	summary := formatDNSBGPMetricsSummary(map[string]any{"metrics": map[string]any{"ipv4": degraded}})
	for _, want := range []string{"Precision", "Recall", "Sample size", "UNKNOWN", "LB 50.00%"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestRegressionFixturesTenColumnPanelOverlapRequiresPriority(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	rfPath := filepath.Join(dir, "v41-routing-fixtures.tsv")
	rfContent := strings.Join([]string{
		"service\taddress\texpected\tevidence_type\tevidence_url\tverified_date\treview_after",
		"Existing RU\t77.88.8.8\tDIRECT\tOFFICIAL_SERVICE_IP\thttps://dns.yandex.com/\t2026-11-16\t2027-02-16",
	}, "\n") + "\n"
	if err := os.WriteFile(rfPath, []byte(rfContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 10-column panel (no priority column) with a /24 PROXY parent prefix.
	gtPath := filepath.Join(dir, "v42-ground-truth-panel.tsv")
	gtContent := strings.Join([]string{
		"entry_id\ttarget_cidr\taf\tstratum\texpected_route\tscope\tentity_name\tprovenance_source\tverified_at\trationale",
		"parent-proxy\t198.51.100.0/24\tipv4\tFOREIGN_AND_GLOBAL_SERVICES\tPROXY\tPREFIX\tParent\thttps://example.com/\t2026-11-16T00:00:00Z\tparent",
	}, "\n") + "\n"
	if err := os.WriteFile(gtPath, []byte(gtContent), 0o644); err != nil {
		t.Fatal(err)
	}

	report := map[string]any{
		"status": "REVIEW_REQUIRED",
		"findings": []map[string]any{
			{
				"domain":             "child.example.ru",
				"family":             "ipv4",
				"outcome":            "FN",
				"ip":                 "198.51.100.10",
				"confirmation_count": 2,
			},
		},
	}
	opts := RegressionFixtureOptions{
		MinConfirmations:     2,
		AsOf:                 now,
		RoutingFixturesPath:  rfPath,
		GroundTruthPanelPath: gtPath,
	}
	plan, err := PlanRegressionFixtures(report, opts)
	if err != nil {
		t.Fatalf("PlanRegressionFixtures failed: %v", err)
	}
	if plan.GroundTruthAdditions != 0 || plan.RoutingFixtureAdditions != 1 {
		t.Fatalf("expected 0 GT additions and 1 RF addition, got GT=%d RF=%d", plan.GroundTruthAdditions, plan.RoutingFixtureAdditions)
	}
	var sawSkip bool
	for _, s := range plan.Skipped {
		if s.Reason == "OVERLAP_REQUIRES_PRIORITY_COLUMN" && s.IP == "198.51.100.10" {
			sawSkip = true
		}
	}
	if !sawSkip {
		t.Fatalf("expected OVERLAP_REQUIRES_PRIORITY_COLUMN skip reason, got %+v", plan.Skipped)
	}
	if err := ApplyRegressionFixtures(plan, opts); err != nil {
		t.Fatalf("ApplyRegressionFixtures failed on 10-column panel: %v", err)
	}
	gtRows, hasPrio, err := readExistingGroundTruthPanel(gtPath)
	if err != nil || hasPrio || len(gtRows) != 1 {
		t.Fatalf("unexpected 10-column panel after apply: len=%d hasPrio=%v err=%v", len(gtRows), hasPrio, err)
	}
	if rfRows, err := gate.ReadRoutingFixtures(rfPath, "", now, nil); err != nil || len(rfRows) != 2 {
		t.Fatalf("unexpected routing fixtures after apply: len=%d err=%v", len(rfRows), err)
	}
	raw, err := os.ReadFile(gtPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(string(raw), '\r') {
		t.Fatalf("CRLF written to %s", gtPath)
	}
}

func setupMinimalMaintenanceDataDir(t *testing.T) (dataDir, gtPath string) {
	t.Helper()
	root := t.TempDir()
	dataDir = filepath.Join(root, ".github", "data")
	evalDir := filepath.Join(root, ".github", "eval")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(evalDir, 0o755); err != nil {
		t.Fatal(err)
	}

	write := func(dir, name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write(dataDir, "geoip_RU_company_asns.tsv", "AS64512\tgroup\tExample Co\thttps://example.ru/as64512\n")
	write(dataDir, "geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tgroup\tVerified\n")
	write(dataDir, "v42-verified-service-overlay.tsv", "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS200449\tExample\tCZ\tExample\t2026-12-06\thttps://rdap.db.ripe.net/autnum/200449\t-\n")
	write(dataDir, "v41-global-infrastructure-asns.tsv", "asn\tprovider\treason\n")
	write(dataDir, "v41-routing-fixtures.tsv", strings.Join([]string{
		"service\taddress\texpected\tevidence_type\tevidence_url\tverified_date\treview_after",
		"Existing RU\t77.88.8.8\tDIRECT\tOFFICIAL_SERVICE_IP\thttps://dns.yandex.com/\t2026-11-16\t2027-02-16",
	}, "\n")+"\n")
	write(dataDir, "v42-dns-audit-domains.tsv", strings.Join([]string{
		"domain\tcategory\texpected_policy\tnotes",
		"existing.ru\tgov\tDIRECT_REQUIRED\texisting domain",
	}, "\n")+"\n")
	gtPath = write(evalDir, "v42-ground-truth-panel.tsv", strings.Join([]string{
		"entry_id\ttarget_cidr\taf\tstratum\texpected_route\tscope\tentity_name\tprovenance_source\tverified_at\trationale\tpriority",
		"existing-ru\t77.88.8.8/32\tipv4\tRU_CORE_SERVICES\tDIRECT\tHOST\tYandex DNS\thttps://dns.yandex.com/\t2026-11-16T00:00:00Z\texisting\t0",
	}, "\n")+"\n")
	return dataDir, gtPath
}

func TestMaintenanceActionsFromReportsWithRegressionFixtures(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	dataDir, gtPath := setupMinimalMaintenanceDataDir(t)
	tmp := t.TempDir()

	// 1. Non-empty regression_fixture_plan.json produces panel updates, batch_id, no auto-merge.
	report := map[string]any{
		"status": "REVIEW_REQUIRED",
		"findings": []map[string]any{
			{
				"domain":             "Bank.Example.RU.",
				"family":             "ipv4",
				"outcome":            "FN",
				"ip":                 "198.51.100.42",
				"confirmation_count": 2,
			},
			{
				"domain":             "flap.example.ru",
				"family":             "ipv4",
				"outcome":            "FN",
				"ip":                 "198.51.100.99",
				"confirmation_count": 1,
			},
		},
	}
	regPlan, err := PlanRegressionFixtures(report, RegressionFixtureOptions{
		MinConfirmations:     2,
		AsOf:                 now,
		RoutingFixturesPath:  filepath.Join(dataDir, "v41-routing-fixtures.tsv"),
		GroundTruthPanelPath: gtPath,
		ControlDomainsPath:   filepath.Join(dataDir, "v42-dns-audit-domains.tsv"),
	})
	if err != nil {
		t.Fatalf("PlanRegressionFixtures: %v", err)
	}
	regPlanPath := filepath.Join(tmp, "regression_fixture_plan.json")
	rawReg, err := json.MarshalIndent(regPlan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regPlanPath, rawReg, 0o644); err != nil {
		t.Fatal(err)
	}

	outPlanPath := filepath.Join(tmp, "maintenance_plan.json")
	err = RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		DataDir:                dataDir,
		CompanyTXTPath:         filepath.Join(dataDir, "geoip_RU_company_asns.tsv"),
		RegressionFixturesPath: regPlanPath,
		GroundTruthPanelPath:   gtPath,
		AsOf:                   now.Format(time.RFC3339),
		DryRun:                 true,
		OutPath:                outPlanPath,
	})
	if err != nil {
		t.Fatalf("RunMaintenanceActionsFromReportsWithOptions (non-empty): %v", err)
	}
	planDoc, err := readJSONMap(outPlanPath)
	if err != nil {
		t.Fatal(err)
	}
	if planDoc["has_changes"] != true {
		t.Fatalf("expected has_changes=true, got %v", planDoc["has_changes"])
	}
	if researchText(planDoc["batch_id"]) == "" || researchText(planDoc["evidence_fingerprint"]) == "" {
		t.Fatalf("expected non-empty batch_id and evidence_fingerprint: %v %v", planDoc["batch_id"], planDoc["evidence_fingerprint"])
	}
	if maintpr.MaintenanceAutoMergeEligibleAt(planDoc, now) {
		t.Fatalf("regression fixture maintenance plan must NOT be eligible for auto-merge")
	}

	updated, ok := planDoc["updated_contents"].(map[string]any)
	if !ok {
		t.Fatalf("missing updated_contents in plan")
	}
	for _, wantFile := range []string{"v41-routing-fixtures.tsv", "v42-ground-truth-panel.tsv", "v42-dns-audit-domains.tsv"} {
		val, exists := updated[wantFile].(string)
		if !exists || val == "" {
			t.Fatalf("expected updated_contents[%s], got keys=%v", wantFile, updated)
		}
		if strings.ContainsRune(val, '\r') {
			t.Fatalf("CRLF in updated_contents[%s]", wantFile)
		}
		if strings.HasPrefix(val, "\xef\xbb\xbf") {
			t.Fatalf("UTF-8 BOM in updated_contents[%s]", wantFile)
		}
	}
	domContent := updated["v42-dns-audit-domains.tsv"].(string)
	if !strings.Contains(domContent, "\nbank.example.ru\t") || strings.Contains(domContent, "Bank.Example.RU") {
		t.Fatalf("expected lowercase normalized domain in v42-dns-audit-domains.tsv, got:\n%s", domContent)
	}
	if strings.Contains(domContent, "flap.example.ru") {
		t.Fatalf("unconfirmed single-flap candidate must not be included:\n%s", domContent)
	}
	// Verify original row order is preserved (existing.ru stays before bank.example.ru).
	if strings.Index(domContent, "existing.ru") > strings.Index(domContent, "bank.example.ru") {
		t.Fatalf("expected original row order preserved:\n%s", domContent)
	}

	// 2. Empty regression_fixture_plan.json (0 candidates) produces has_changes == false.
	emptyPlan := &RegressionFixturePlan{
		Schema:           "v42-regression-fixture-plan-v1",
		GeneratedAt:      now.Format(time.RFC3339),
		MinConfirmations: 2,
		Candidates:       []RegressionFixtureCandidate{},
		Skipped:          []SkippedRegressionCandidate{},
	}
	emptyRegPath := filepath.Join(tmp, "empty_reg.json")
	emptyBytes, err := json.MarshalIndent(emptyPlan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyRegPath, emptyBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	emptyOutPath := filepath.Join(tmp, "maintenance_plan_empty.json")
	err = RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		DataDir:                dataDir,
		CompanyTXTPath:         filepath.Join(dataDir, "geoip_RU_company_asns.tsv"),
		RegressionFixturesPath: emptyRegPath,
		GroundTruthPanelPath:   gtPath,
		AsOf:                   now.Format(time.RFC3339),
		DryRun:                 true,
		OutPath:                emptyOutPath,
	})
	if err != nil {
		t.Fatalf("RunMaintenanceActionsFromReportsWithOptions (empty): %v", err)
	}
	emptyDoc, err := readJSONMap(emptyOutPath)
	if err != nil {
		t.Fatal(err)
	}
	if emptyDoc["has_changes"] != false {
		t.Fatalf("expected has_changes=false for 0 candidates, got %v", emptyDoc["has_changes"])
	}
	if touched, _ := emptyDoc["touched_files"].([]any); len(touched) != 0 {
		t.Fatalf("expected empty touched_files for 0 candidates, got %v", touched)
	}
}
