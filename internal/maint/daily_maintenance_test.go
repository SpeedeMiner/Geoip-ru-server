package maint

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeDailyMaintFixtureDataDir(t *testing.T, dir string) string {
	t.Helper()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"v41-global-infrastructure-asns.tsv":         "asn\tprovider\treason\nAS13335\tCloudflare\tglobal_cdn\n",
		"geoip_RU_company_asns.tsv":                  "# header\nAS64512\tCORP_A\tCorp A\thttps://stat.ripe.net/AS64512\nAS64513\tCORP_B\tCorp B\thttps://stat.ripe.net/AS64513\n",
		"geoip_RU_company_asn_policy.tsv":            "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tCORP_A\tDedicated corporate/first-party origin\nAS64513\tCORE_CORPORATE\tCORP_B\tDedicated corporate/first-party origin\n",
		"v42-verified-service-overlay.tsv":           "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tSVC_A\tRU\tverified_service\t2026-12-01\thttps://example.test/svc\t-\n",
		"v41-temporary-release-retention.tsv":        "prefix\tprevious_release\treview_on\n203.0.113.0/24\tv41\t2027-02-01\n",
		"v41-static-overrides.tsv":                   "cidr\tasn\treason\tadded_date\treview_after\n192.0.2.0/24\tAS64512\tfixture_override\t2026-01-01\t2026-12-10\n",
		"v41-reviewed-corporate-byoip.tsv":           "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n198.18.0.0/24\tCORP_A\thttps://example.test/byoip\t2026-10-01\t2026-12-12\n",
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
	companyTXT := filepath.Join(dir, "geoip_RU_company_asns.txt")
	if err := os.WriteFile(companyTXT, []byte(files["geoip_RU_company_asns.tsv"]), 0o644); err != nil {
		t.Fatal(err)
	}
	return dataDir
}

func mockDailyMaintClient() *http.Client {
	return &http.Client{Transport: admissionTestTransport(func(req *http.Request) (*http.Response, error) {
		u := req.URL.String()
		body := `{"status":"ok","data":{}}`
		switch {
		case strings.Contains(u, "as-overview") && strings.Contains(u, "AS64512"):
			body = `{"status":"ok","data":{"holder":"CORP A RU","country":"RU","announced":true}}`
		case strings.Contains(u, "announced-prefixes") && strings.Contains(u, "AS64512"):
			body = `{"status":"ok","data":{"prefixes":[{"prefix":"192.0.2.0/24"}]}}`
		case strings.Contains(u, "as-overview") && strings.Contains(u, "AS64513"):
			body = `{"status":"ok","data":{"holder":"CORP B RU","country":"RU","announced":false}}`
		case strings.Contains(u, "announced-prefixes") && strings.Contains(u, "AS64513"):
			body = `{"status":"ok","data":{"prefixes":[]}}`
		case strings.Contains(u, "routing-status") && strings.Contains(u, "AS64513"):
			body = `{"status":"ok","data":{"announced_space":{"v4":{"prefixes":0},"v6":{"prefixes":0}},"visibility":{"v4":{"ris_peers_seeing":0}}}}`
		case strings.Contains(u, "prefix-overview") && strings.Contains(u, "192.0.2.0"):
			body = `{"status":"ok","data":{"asns":[{"asn":64512}]}}`
		case strings.Contains(u, "prefix-overview") && strings.Contains(u, "198.18.0.0"):
			body = `{"status":"ok","data":{"asns":[{"asn":64512}]}}`
		case strings.Contains(u, "prefix-overview") && strings.Contains(u, "203.0.113.0"):
			body = `{"status":"ok","data":{"asns":[{"asn":64599}]}}`
		default:
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(`{"status":"error"}`))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func TestDailyMaintenanceFullCycleAndStateSyncPush(t *testing.T) {
	tmp := t.TempDir()
	dataDir := writeDailyMaintFixtureDataDir(t, tmp)
	stateDir := filepath.Join(tmp, "state")
	beforeDir := filepath.Join(tmp, "state-before")
	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(beforeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Seed managed state: one due BGP disappearance that recovered (AS64512) and one that migrated (AS64513 -> AS64599).
	findingsState := map[string]any{
		"schema":        findingsSchema,
		"rules_version": findingsRules,
		"state_version": 1,
		"findings": map[string]any{
			"AS64512:BGP_ANNOUNCEMENTS_DISAPPEARED": map[string]any{
				"key":                      "AS64512:BGP_ANNOUNCEMENTS_DISAPPEARED",
				"asn":                      64512,
				"subject":                  "AS64512",
				"type":                     "BGP_ANNOUNCEMENTS_DISAPPEARED",
				"first_seen":               "2026-12-10T00:00:00+00:00",
				"last_seen":                "2026-12-12T00:00:00+00:00",
				"last_researched":          "2026-12-12T00:00:00+00:00",
				"next_recheck":             "2026-12-14T00:00:00+00:00",
				"status":                   "RECHECK_PENDING",
				"severity":                 "HIGH",
				"evidence":                 "No prefixes",
				"fingerprint":              "0123456789abcdef",
				"rules_version":            findingsRules,
				"attempts":                 1,
				"corrective_action_status": "NONE",
			},
			"AS64513:BGP_ANNOUNCEMENTS_DISAPPEARED": map[string]any{
				"key":                      "AS64513:BGP_ANNOUNCEMENTS_DISAPPEARED",
				"asn":                      64513,
				"subject":                  "AS64513",
				"type":                     "BGP_ANNOUNCEMENTS_DISAPPEARED",
				"first_seen":               "2026-12-10T00:00:00+00:00",
				"last_seen":                "2026-12-12T00:00:00+00:00",
				"last_researched":          "2026-12-12T00:00:00+00:00",
				"next_recheck":             "2026-12-14T00:00:00+00:00",
				"status":                   "RECHECK_PENDING",
				"severity":                 "HIGH",
				"evidence":                 "No prefixes",
				"fingerprint":              "fedcba9876543210",
				"rules_version":            findingsRules,
				"attempts":                 1,
				"corrective_action_status": "NONE",
			},
		},
		"corrective_actions": map[string]any{},
		"incidents":          []any{},
	}
	researchState := map[string]any{
		"schema":             "v42-asn-research-state-v1",
		"state_version":      1,
		"candidates":         map[string]any{},
		"admission_batches":  map[string]any{},
		"discovery_progress": map[string]any{},
	}
	prevReport := map[string]any{
		"monitoring": map[string]any{
			"monitored_asns": []any{
				map[string]any{
					"asn": 64513,
					"snapshot": map[string]any{
						"asn":           64513,
						"holder":        "CORP B RU",
						"country":       "RU",
						"announced":     true,
						"ipv4_prefixes": []string{"203.0.113.0/24"},
						"ipv6_prefixes": []string{},
						"sources":       []string{"ripestat:as-overview"},
					},
				},
			},
		},
	}

	findingsPath := filepath.Join(stateDir, "v42-findings-state.json")
	researchPath := filepath.Join(stateDir, "v42-asn-research-state.json")
	reviewStatePath := filepath.Join(stateDir, "v42-review-state.json")
	maintStatePath := filepath.Join(stateDir, "v42-maintenance-actions-state.json")
	prevPath := filepath.Join(stateDir, "asn_audit_prev.json")

	if err := writeJSON(findingsPath, findingsState); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(researchPath, researchState); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(prevPath, prevReport); err != nil {
		t.Fatal(err)
	}
	if err := copyManagedState(stateDir, beforeDir, StateFiles); err != nil {
		t.Fatal(err)
	}

	client := mockDailyMaintClient()
	asOf := "2026-12-15T12:00:00Z"

	// 1. Due recheck
	dueOut := filepath.Join(outDir, "due_recheck.json")
	if err := RunASNAuditWithOptions(ASNAuditOptions{
		DueRecheck:         true,
		MaxDueItems:        20,
		SetMaxDueItems:     true,
		FindingsStatePath:  findingsPath,
		StatePath:          researchPath,
		PreviousReportPath: prevPath,
		DataDir:            dataDir,
		OutPath:            dueOut,
		AsOf:               asOf,
		HTTPClient:         client,
	}); err != nil {
		t.Fatalf("due recheck failed: %v", err)
	}
	dueRep, err := readJSONMap(dueOut)
	if err != nil {
		t.Fatal(err)
	}
	if stateInt(dueRep["rechecked"]) != 2 || stateInt(dueRep["resolved"]) != 1 {
		t.Fatalf("unexpected due recheck report: %v", dueRep)
	}
	updatedResearch, err := readJSONMap(researchPath)
	if err != nil {
		t.Fatal(err)
	}
	cands, _ := updatedResearch["candidates"].(map[string]any)
	if _, ok := cands["64599"]; !ok {
		t.Fatalf("expected migrated origin AS64599 enqueued into research state, got %v", cands)
	}

	// 2. Review schedule with investigation
	reviewOut := filepath.Join(outDir, "review_schedule.json")
	actionsOut := filepath.Join(outDir, "proposed_actions.json")
	if err := RunReviewScheduleWithOptions(ReviewScheduleOptions{
		DataDir:           dataDir,
		StatePath:         reviewStatePath,
		ResearchStatePath: researchPath,
		OutPath:           reviewOut,
		ActionsOutPath:    actionsOut,
		AsOf:              asOf,
		MaxItems:          25,
		SetMaxItems:       true,
		Investigate:       true,
		DueOnly:           true,
		HTTPClient:        client,
	}); err != nil {
		t.Fatalf("review schedule investigate failed: %v", err)
	}
	revRep, err := readJSONMap(reviewOut)
	if err != nil {
		t.Fatal(err)
	}
	if revRep["investigation_status"] != "COMPLETED" {
		t.Fatalf("expected investigation_status=COMPLETED, got %v", revRep["investigation_status"])
	}
	proposed, _ := revRep["proposed_maintenance_actions"].([]any)
	if len(proposed) < 2 {
		t.Fatalf("expected >=2 proposed actions (static override + byoip renewals), got %d", len(proposed))
	}

	// 3. Maintenance actions planning from reports (without mutating dataDir on disk!)
	origOverrideBytes, err := os.ReadFile(filepath.Join(dataDir, "v41-static-overrides.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	planOut := filepath.Join(outDir, "maintenance_plan.json")
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:         maintStatePath,
		FindingsStatePath: findingsPath,
		ASNAuditPath:      dueOut,
		ReviewPath:        reviewOut,
		DataDir:           dataDir,
		CompanyTXTPath:    filepath.Join(tmp, "geoip_RU_company_asns.txt"),
		BaseSHA:           "924b5d96ff5ff4db53c9fd71a608bf92b6c2d390",
		AsOf:              asOf,
		OutPath:           planOut,
	}); err != nil {
		t.Fatalf("maintenance actions from-reports failed: %v", err)
	}
	planRep, err := readJSONMap(planOut)
	if err != nil {
		t.Fatal(err)
	}
	if planRep["has_changes"] != true {
		t.Fatalf("expected has_changes=true, got %v (blocked=%v)", planRep["has_changes"], planRep["blocked_actions"])
	}
	if !strings.HasPrefix(researchText(planRep["batch_id"]), "mnt-20261215T120000Z-") {
		t.Fatalf("unexpected batch_id: %v", planRep["batch_id"])
	}
	afterOverrideBytes, err := os.ReadFile(filepath.Join(dataDir, "v41-static-overrides.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origOverrideBytes, afterOverrideBytes) {
		t.Fatal("maintenance planning mutated production registry file on disk")
	}

	// 4. state-sync diff detects all updated managed state files
	var diffBuf bytes.Buffer
	if err := RunStateDiff(beforeDir, stateDir, &diffBuf); err != nil {
		t.Fatalf("state-sync diff failed: %v", err)
	}
	var diffRes StateDiffResult
	if err := json.Unmarshal(diffBuf.Bytes(), &diffRes); err != nil {
		t.Fatal(err)
	}
	if !diffRes.StateChanged {
		t.Fatalf("expected state_changed=true, got %+v", diffRes)
	}
	changedSet := map[string]bool{}
	for _, f := range diffRes.ChangedFiles {
		changedSet[f] = true
	}
	for _, want := range []string{"v42-findings-state.json", "v42-review-state.json", "v42-maintenance-actions-state.json", "v42-asn-research-state.json"} {
		if !changedSet[want] {
			t.Errorf("expected %s in changed_files, got %v", want, diffRes.ChangedFiles)
		}
	}

	// 5. state-sync push to temp bare git repo succeeds and persists all updated state files
	bareRepo := filepath.Join(tmp, "remote.git")
	if out, err := exec.Command("git", "init", "--bare", bareRepo).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v %s", err, out)
	}
	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		Branch:       "v42-maintenance-state",
		StateDir:     stateDir,
		Workflow:     "v42-daily-maintenance",
		RemoteURL:    bareRepo,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("state-sync push to bare repo failed: %v", err)
	}
	pulledDir := filepath.Join(tmp, "pulled-state")
	if err := RunStateSync(StateSyncOptions{
		Mode:      "pull",
		Repo:      "SpeedeMiner/Geoip-ru-server",
		Branch:    "v42-maintenance-state",
		StateDir:  pulledDir,
		Workflow:  "v42-daily-maintenance",
		RemoteURL: bareRepo,
	}); err != nil {
		t.Fatalf("state-sync pull from bare repo failed: %v", err)
	}
	for _, want := range []string{"v42-findings-state.json", "v42-review-state.json", "v42-maintenance-actions-state.json"} {
		if _, err := os.Stat(filepath.Join(pulledDir, want)); err != nil {
			t.Fatalf("pushed state file %s missing after pull: %v", want, err)
		}
	}
}

func TestDailyMaintenanceForbidsAddASNAndRespectsDryRunAndLimits(t *testing.T) {
	tmp := t.TempDir()
	dataDir := writeDailyMaintFixtureDataDir(t, tmp)
	stateDir := filepath.Join(tmp, "state")
	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Craft a review report that tries to sneak in ADD_ASN.
	reviewOut := filepath.Join(outDir, "review_add_asn.json")
	addASNReport := map[string]any{
		"schema": "v42-review-schedule-v3",
		"proposed_maintenance_actions": []any{
			map[string]any{
				"action_type":          "ADD_ASN",
				"source":               "review_schedule",
				"source_key":           "geoip_RU_company_asns.tsv:AS64599",
				"subject_asn":          64599,
				"target_file":          "geoip_RU_company_asns.tsv",
				"original_record":      map[string]any{},
				"proposed_record":      map[string]any{"asn": "AS64599", "group": "NEW", "entity": "New", "evidence": "https://stat.ripe.net/AS64599"},
				"evidence_fingerprint": "0123456789abcdef",
				"evidence_fetched_at":  "2026-12-15T11:00:00Z",
				"rules_version":        planningRules,
				"reason":               "attempt unauthorized add",
			},
		},
	}
	if err := writeJSON(reviewOut, addASNReport); err != nil {
		t.Fatal(err)
	}

	maintStatePath := filepath.Join(stateDir, "v42-maintenance-actions-state.json")
	planOut := filepath.Join(outDir, "plan_add_asn.json")
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:  maintStatePath,
		ReviewPath: reviewOut,
		DataDir:    dataDir,
		AsOf:       "2026-12-15T12:00:00Z",
		DryRun:     true,
		OutPath:    planOut,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	plan, err := readJSONMap(planOut)
	if err != nil {
		t.Fatal(err)
	}
	if plan["has_changes"] != false {
		t.Fatalf("ADD_ASN must be rejected and produce has_changes=false, got %v", plan["has_changes"])
	}
	blocked, _ := plan["blocked_actions"].([]any)
	if len(blocked) != 1 || blocked[0].(map[string]any)["rejection_reason"] != "requires_admission_review" {
		t.Fatalf("expected ADD_ASN rejected with requires_admission_review, got %v", blocked)
	}
	if _, err := os.Stat(maintStatePath); !os.IsNotExist(err) {
		t.Fatalf("dry_run must not write maintenance state file on disk")
	}

	// Verify max_items=0 defers all due items without mutating review state when dry_run=true.
	reviewStatePath := filepath.Join(stateDir, "v42-review-state.json")
	revLimitedOut := filepath.Join(outDir, "review_limited.json")
	if err := RunReviewScheduleWithOptions(ReviewScheduleOptions{
		DataDir:     dataDir,
		StatePath:   reviewStatePath,
		OutPath:     revLimitedOut,
		AsOf:        "2026-12-15",
		MaxItems:    0,
		SetMaxItems: true,
		Investigate: true,
		DryRun:      true,
		HTTPClient:  mockDailyMaintClient(),
	}); err != nil {
		t.Fatalf("review schedule max_items=0 failed: %v", err)
	}
	revLimited, err := readJSONMap(revLimitedOut)
	if err != nil {
		t.Fatal(err)
	}
	if revLimited["investigation_status"] != "PARTIAL_BUDGET" {
		t.Fatalf("expected PARTIAL_BUDGET when max_items=0, got %v", revLimited["investigation_status"])
	}
	if inv, _ := revLimited["investigations"].([]any); len(inv) != 0 {
		t.Fatalf("expected 0 investigations when max_items=0, got %d", len(inv))
	}
	if _, err := os.Stat(reviewStatePath); !os.IsNotExist(err) {
		t.Fatalf("dry_run must not write review state file on disk")
	}

	// Verify error handling on invalid --as-of and missing --findings-state with --due-recheck.
	if err := RunASNAuditWithOptions(ASNAuditOptions{DueRecheck: true, DataDir: dataDir}); err == nil {
		t.Fatal("expected error when --findings-state is omitted with --due-recheck")
	}
	if _, err := parseAsOfTime("not-a-date", time.Now); err == nil {
		t.Fatal("expected error on invalid --as-of")
	}
}

func TestDailyVerifiedServiceOverlayReviewPreservesRegistry(t *testing.T) {
	dataDir := writeDailyMaintFixtureDataDir(t, t.TempDir())
	path := filepath.Join(dataDir, "v42-verified-service-overlay.tsv")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		mixed  *MixedHostingInput
		status string
	}{
		{"missing", nil, "EVIDENCE_INSUFFICIENT"},
		{"provided", &MixedHostingInput{
			ASN: 64514, GroupName: "ExampleBank", PolicyClass: "CORE_CORPORATE",
			SourceStatus: "AVAILABLE", IndependentFamilies: []string{"RIR_REGISTRATION", "PEERINGDB"},
			PeeringDBType: "Content", PeeringDBName: "ExampleBank Media",
			OrgName: "ExampleBank Enterprise LLC", ProtectedCoveragePresent: true,
		}, "EXPECTED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InvestigateReviewEntry(ReviewInvestigationRequest{
				File: filepath.Base(path), Entry: "AS64514", DateField: "reviewed_at", Date: "2026-12-01",
				Probe: ReviewProbeEvidence{SourceStatus: "AVAILABLE", MixedHosting: tc.mixed},
			}, now)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.status || got.AutoDelete || (tc.mixed == nil && got.RecommendedNextReview != "") {
				t.Fatalf("unsafe overlay review: %+v", got)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("registry changed: %v", err)
			}
		})
	}
}

func TestConfirmedFindingPlannerActionCarriesRoutingContext(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	row := map[string]any{"asn": "AS64512", "policy_class": "CORE_CORPORATE", "group": "Example", "note": "Dedicated"}
	registry := map[string]map[string]map[string]any{"geoip_RU_company_asn_policy.tsv": {"AS64512": row}}
	findings := map[string]any{"findings": map[string]any{"AS64512:POSSIBLE_MIXED_HOSTING": map[string]any{"asn": 64512, "status": "CONFIRMED", "rules_version": findingsRules, "recommended_action": "RECLASSIFY_SHARED_INFRA", "evidence_fingerprint": "1234567890abcdef", "last_researched": now.Format(time.RFC3339), "resolution": "Confirmed shared infrastructure"}}}
	actions := findingsPlanningActions(findings, registry)
	if len(actions) != 1 || actions[0]["action_type"] != "RECLASSIFY_POLICY_CLASS" {
		t.Fatalf("missing existing correction: %#v", actions)
	}
	actions = append(actions, map[string]any{"source": "dns_bgp_research", "subject_asn": uint32(64512), "routing_observation": map[string]any{"prefix": "198.51.100.0/24", "family": "ipv4", "origin_asn": uint32(64512)}})
	actions = append(actions, map[string]any{"source": "dns_bgp_research", "subject_asn": uint32(64513), "routing_observation": map[string]any{"prefix": "2001:db8::/32", "family": "ipv6", "origin_asn": uint32(64513)}})
	linkRoutingReviewEvidence(actions)
	contexts, ok := actions[0]["routing_observations"].([]map[string]any)
	if !ok || len(contexts) != 1 || contexts[0]["prefix"] != "198.51.100.0/24" {
		t.Fatalf("wrong routing context: %#v", actions[0])
	}
	plan := planMaintenanceReview(actions[:1], registry, nil, nil, now)
	if len(plan["selected_actions"].([]map[string]any)) != 1 || plan["has_changes"] != false {
		t.Fatalf("existing review semantics changed: %#v", plan)
	}
}

func TestMaintenanceActionsInitializesMissingState(t *testing.T) {
	dataDir, _ := setupMinimalMaintenanceDataDir(t)
	statePath := filepath.Join(t.TempDir(), "v42-maintenance-actions-state.json")
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{DataDir: dataDir, StatePath: statePath, OutPath: filepath.Join(t.TempDir(), "plan.json"), AsOf: "2027-01-01T12:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	state, err := readJSONMap(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state["schema"] != "v42-maintenance-actions-v1" || stateInt(state["state_version"]) != 0 || len(state["actions"].(map[string]any)) != 0 || len(state["batches"].(map[string]any)) != 0 {
		t.Fatalf("unexpected state: %v", state)
	}
}

func TestMaintenanceActionsRegressionOnlyUpdatesState(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	dataDir, gtPath := setupMinimalMaintenanceDataDir(t)
	dir := t.TempDir()
	report := map[string]any{"status": "REVIEW_REQUIRED", "findings": []map[string]any{{"domain": "bank.example.ru", "family": "ipv4", "outcome": "FN", "ip": "198.51.100.42", "confirmation_count": 2}}}
	regPlan, err := PlanRegressionFixtures(report, RegressionFixtureOptions{MinConfirmations: 2, AsOf: now, RoutingFixturesPath: filepath.Join(dataDir, "v41-routing-fixtures.tsv"), GroundTruthPanelPath: gtPath, ControlDomainsPath: filepath.Join(dataDir, "v42-dns-audit-domains.tsv")})
	if err != nil {
		t.Fatal(err)
	}
	regPath := filepath.Join(dir, "reg.json")
	if err := writeJSON(regPath, regPlan); err != nil {
		t.Fatal(err)
	}
	statePath, planPath := filepath.Join(dir, "v42-maintenance-actions-state.json"), filepath.Join(dir, "plan.json")
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{DataDir: dataDir, StatePath: statePath, RegressionFixturesPath: regPath, GroundTruthPanelPath: gtPath, AsOf: now.Format(time.RFC3339), OutPath: planPath}); err != nil {
		t.Fatal(err)
	}
	state, err := readJSONMap(statePath)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := readJSONMap(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(state["actions"].(map[string]any)) != 0 || plan["has_changes"] != true || state["last_plan_has_changes"] != true || state["last_plan_batch_id"] != plan["batch_id"] || researchText(state["last_plan_batch_id"]) == "" || state["last_planned_at"] != findingISO(now) {
		t.Fatalf("state = %v, plan = %v", state, plan)
	}
}
