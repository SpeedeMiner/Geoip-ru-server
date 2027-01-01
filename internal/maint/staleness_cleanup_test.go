package maint

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/cleanup"
	mainthealth "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/health"
	maintpr "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/pr"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

func setupStalenessTestRepo(t *testing.T) (dataDir, companyTXT string) {
	t.Helper()
	root := t.TempDir()
	dataDir = filepath.Join(root, ".github", "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	companyContent := "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64500\tTestCorp\tTestCorp LLC\thttps://rdap.db.ripe.net/autnum/64500\n"
	files := map[string]string{
		"geoip_RU_company_asns.tsv": companyContent,
		"geoip_RU_company_asn_policy.tsv": "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\n" +
			"AS64500\tCORE_CORPORATE\tTestCorp\tDedicated corporate/first-party origin\n",
		"v42-verified-service-overlay.tsv": "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\n" +
			"AS200449\tQrator\tCZ\tDDoS filtering\t2026-12-06\thttps://rdap.db.ripe.net/autnum/200449\t-\n",
		"v41-global-infrastructure-asns.tsv": "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\n" +
			"AS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.invalid/13335\n",
		"v41-static-overrides.tsv": "cidr\tasn\treason\tadded_date\treview_after\n" +
			"198.51.100.0/22\tAS64500\tRegional override\t2026-11-16\t2027-02-16\n" +
			"2001:db8:100::/46\tAS64500\tIPv6 regional override\t2026-11-16\t2027-02-16\n",
		"v41-reviewed-operator-prefixes.tsv": "country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url\n" +
			"RU\t203.0.113.0/24\tAS64500\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/203.0.113.0/24\n" +
			"RU\t203.0.113.128/25\tAS64500\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/203.0.113.128/25\n",
		"v41-reviewed-rkn-ip-records.tsv": "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n" +
			"2.57.184.180/32\tDIRECT_IP_OR_SUBNET\t2026-12-31\thttps://registry.ctreserve.de/api/v3/snapshot/\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	companyTXT = filepath.Join(root, "geoip_RU_company_asns.txt")
	if err := os.WriteFile(companyTXT, []byte(companyContent), 0o600); err != nil {
		t.Fatal(err)
	}
	return dataDir, companyTXT
}

func TestMaintenanceActionsStalenessSplitAndMandatoryProtectionE2E(t *testing.T) {
	dataDir, companyTXT := setupStalenessTestRepo(t)
	tmp := t.TempDir()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	statePath := filepath.Join(tmp, "v42-maintenance-actions-state.json")
	reviewDatesPath := filepath.Join(tmp, "review_dates.json")
	planOut := filepath.Join(tmp, "maintenance_plan.json")

	// Verified RKN freshness report marking a mandatory hard exclusion as absent.
	reviewDatesDoc := map[string]any{
		"as_of": now.Format(time.RFC3339),
		"rkn_freshness": map[string]any{
			"rows":                 1,
			"snapshot_checked":     true,
			"still_blocked":        0,
			"unblocked_candidates": []string{"2.57.184.180/32"},
			"snapshot_error":       "",
		},
	}
	rawRD, _ := json.Marshal(reviewDatesDoc)
	if err := os.WriteFile(reviewDatesPath, rawRD, 0o600); err != nil {
		t.Fatal(err)
	}

	// Partial overlap candidates for both IPv4 and IPv6 static overrides.
	extraCandidates := []cleanup.Candidate{
		{
			Class:      cleanup.ClassObsoleteStaticOverride,
			TargetFile: "v41-static-overrides.tsv",
			EntryKey:   "198.51.100.0/22|AS64500",
			ASN:        64500,
			Prefix:     "198.51.100.0/22",
			OriginalRecord: map[string]any{
				"cidr":         "198.51.100.0/22",
				"asn":          "AS64500",
				"reason":       "Regional override",
				"added_date":   "2026-11-16",
				"review_after": "2027-02-16",
			},
			SourceStatus:          "AVAILABLE",
			DisallowedSubprefixes: []string{"198.51.101.0/24"},
			EvidenceFetchedAt:     now.Format(time.RFC3339),
		},
		{
			Class:      cleanup.ClassObsoleteStaticOverride,
			TargetFile: "v41-static-overrides.tsv",
			EntryKey:   "2001:db8:100::/46|AS64500",
			ASN:        64500,
			Prefix:     "2001:db8:100::/46",
			OriginalRecord: map[string]any{
				"cidr":         "2001:db8:100::/46",
				"asn":          "AS64500",
				"reason":       "IPv6 regional override",
				"added_date":   "2026-11-16",
				"review_after": "2027-02-16",
			},
			SourceStatus:          "AVAILABLE",
			DisallowedSubprefixes: []string{"2001:db8:101::/48"},
			EvidenceFetchedAt:     now.Format(time.RFC3339),
		},
	}

	err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:         statePath,
		ReviewDatesPath:   reviewDatesPath,
		CleanupCandidates: extraCandidates,
		DataDir:           dataDir,
		CompanyTXTPath:    companyTXT,
		BaseSHA:           strings.Repeat("a", 40),
		OutPath:           planOut,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunMaintenanceActionsFromReportsWithOptions: %v", err)
	}

	plan, err := readJSONMap(planOut)
	if err != nil {
		t.Fatalf("read maintenance plan: %v", err)
	}
	if plan["has_changes"] != true {
		t.Fatalf("expected has_changes=true, got %v (blocked=%v)", plan["has_changes"], plan["blocked_actions"])
	}

	updated, _ := plan["updated_contents"].(map[string]any)
	// 1. Verify IPv4 & IPv6 partial overlap CIDR splitting preserved allowed portions.
	staticAfter, _ := updated["v41-static-overrides.tsv"].(string)
	for _, want := range []string{
		"198.51.100.0/24\tAS64500\tRegional override",
		"198.51.102.0/23\tAS64500\tRegional override",
		"2001:db8:100::/48\tAS64500\tIPv6 regional override",
		"2001:db8:102::/47\tAS64500\tIPv6 regional override",
	} {
		if !strings.Contains(staticAfter, want) {
			t.Errorf("expected split override line %q in updated v41-static-overrides.tsv:\n%s", want, staticAfter)
		}
	}
	for _, forbidden := range []string{"198.51.100.0/22", "198.51.101.0/24", "2001:db8:100::/46", "2001:db8:101::/48"} {
		if strings.Contains(staticAfter, forbidden) {
			t.Errorf("unexpected original or disallowed prefix %q still present:\n%s", forbidden, staticAfter)
		}
	}

	// 2. Verify subsumed duplicate operator prefix was cleanly removed while keeping the covering /24.
	opAfter, _ := updated["v41-reviewed-operator-prefixes.tsv"].(string)
	if !strings.Contains(opAfter, "203.0.113.0/24") || strings.Contains(opAfter, "203.0.113.128/25") {
		t.Errorf("expected duplicate /25 removed while preserving /24:\n%s", opAfter)
	}

	// 3. Verify mandatory hard exclusion RKN record was NEVER touched in updated_contents and routed to owner_review_queue.
	if _, touchedRKN := updated["v41-reviewed-rkn-ip-records.tsv"]; touchedRKN {
		t.Fatal("mandatory hard exclusion v41-reviewed-rkn-ip-records.tsv must NEVER be auto-edited")
	}
	ownerQueue, _ := plan["owner_review_queue"].([]any)
	if len(ownerQueue) != 1 {
		t.Fatalf("expected 1 owner review packet for mandatory hard exclusion, got %d (%v)", len(ownerQueue), ownerQueue)
	}

	// 4. Verify state persistence, semantic merge, and quality-alert surfacing of owner_review_queue.
	mState, err := readJSONMap(statePath)
	if err != nil {
		t.Fatalf("read maintenance state: %v", err)
	}
	merged := maintstate.MergeMaintenanceActionsStates(map[string]any{
		"schema":        "v42-maintenance-actions-v1",
		"state_version": 0,
		"batches":       map[string]any{},
		"actions":       map[string]any{},
	}, mState)
	if q, ok := merged["owner_review_queue"].(map[string]any); !ok || len(q) != 1 {
		t.Fatalf("expected merged owner_review_queue with 1 item, got %v", merged["owner_review_queue"])
	}

	alertRes, err := mainthealth.RunQualityAlert(mainthealth.QualityAlertOptions{
		MaintenanceActionsStatePath: statePath,
		DataDir:                     dataDir,
		DryRun:                      true,
	})
	if err != nil {
		t.Fatalf("RunQualityAlert: %v", err)
	}
	foundMandatoryAlert := false
	for _, f := range alertRes.Findings {
		if f.Category == "Mandatory Hard Exclusion Review" && strings.Contains(f.Detail, "2.57.184.180/32") {
			foundMandatoryAlert = true
		}
	}
	if !foundMandatoryAlert {
		t.Fatalf("expected Mandatory Hard Exclusion Review alert in quality-alert findings, got %+v", alertRes.Findings)
	}
}

func TestMaintenancePlannerRejectsExpandingSplitAndMandatoryHardAutoMerge(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	registries := map[string]map[string]map[string]any{
		"v41-static-overrides.tsv": {
			"198.51.100.0/24|AS64500": {
				"cidr":         "198.51.100.0/24",
				"asn":          "AS64500",
				"reason":       "Test",
				"added_date":   "2026-11-16",
				"review_after": "2027-02-16",
			},
		},
	}

	// Attempt to sneak a wider/outside CIDR inside replacement_records must be rejected.
	badSplit := map[string]any{
		"action_type": "ADJUST_STATIC_OVERRIDE",
		"target_file": "v41-static-overrides.tsv",
		"source":      "staleness_cleanup",
		"source_key":  "bad-split",
		"subject_asn": uint32(64500),
		"original_record": map[string]any{
			"cidr": "198.51.100.0/24",
			"asn":  "AS64500",
		},
		"proposed_record": map[string]any{
			"cidr": "198.51.100.0/25",
			"asn":  "AS64500",
		},
		"replacement_records": []map[string]any{
			{"cidr": "198.51.100.0/25", "asn": "AS64500"},
			{"cidr": "203.0.113.0/24", "asn": "AS64500"}, // outside original /24!
		},
		"reason":               "Attempted expansion",
		"rules_version":        planningRules,
		"evidence_fingerprint": "0123456789abcdef",
		"evidence_fetched_at":  now.Format(time.RFC3339),
	}

	plan := planMaintenanceReview([]map[string]any{badSplit}, registries, map[uint32]bool{13335: true}, nil, now)
	blocked, _ := plan["blocked_actions"].([]map[string]any)
	if len(blocked) != 1 || blocked[0]["rejection_reason"] != "replacement_prefixes_exceed_original_scope" {
		t.Fatalf("expected replacement_prefixes_exceed_original_scope rejection, got blocked=%v", blocked)
	}

	// Verify auto-merge policy strictly blocks REMOVE_STALE_RULE on all mandatory hard exclusion files.
	for _, target := range []string{
		"v41-reviewed-rkn-ip-records.tsv",
		"v41-telegram-official-cidrs.txt",
		"v41-global-infrastructure-asns.tsv",
	} {
		dec := maintpr.EvaluateActionAutoMergePolicy(map[string]any{
			"action_type": "REMOVE_STALE_RULE",
			"target_file": target,
			"reason":      "stale hard exclusion",
		}, "maintenance", now)
		if dec.AutoMerge || dec.Tier != maintpr.TierOwnerApproval {
			t.Fatalf("target %s must require owner approval with auto_merge=false, got %+v", target, dec)
		}
	}
}

func TestMaintenanceActionsFailsClosedOnProtectedCoverageLoss(t *testing.T) {
	dataDir, companyTXT := setupStalenessTestRepo(t)
	tmp := t.TempDir()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	beforeRU, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
	afterRU, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/25")})
	priv, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	hard, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("91.108.4.0/22")})

	planOut := filepath.Join(tmp, "maintenance_plan.json")
	err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:      filepath.Join(tmp, "state.json"),
		DataDir:        dataDir,
		CompanyTXTPath: companyTXT,
		BaseSHA:        strings.Repeat("b", 40),
		OutPath:        planOut,
		CleanupCoverage: &cleanup.CoverageSnapshot{
			BeforeRU:           beforeRU,
			AfterRU:            afterRU, // loses 203.0.113.128/25 of protected coverage without explanation!
			BeforeProtected:    beforeRU,
			PrivateSpace:       priv,
			MandatoryHardSpace: hard,
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunMaintenanceActionsFromReportsWithOptions: %v", err)
	}
	plan, err := readJSONMap(planOut)
	if err != nil {
		t.Fatal(err)
	}
	if plan["has_changes"] != false {
		t.Fatalf("expected fail-closed has_changes=false on unexplained protected loss, got %v", plan["has_changes"])
	}
	sc, _ := plan["staleness_cleanup"].(map[string]any)
	if sc["approved"] != false {
		t.Fatalf("expected staleness_cleanup.approved=false, got %v", sc)
	}
}

func TestUnverifiedSplitDeniedByAutoMergePolicy(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	trueVal := true

	// Unverified static override split MUST NOT auto-merge.
	unverifiedStatic := cleanup.EvaluateCandidate(cleanup.Candidate{
		Class:                 cleanup.ClassObsoleteStaticOverride,
		TargetFile:            "v41-static-overrides.tsv",
		EntryKey:              "198.51.100.0/22|AS64500",
		ASN:                   64500,
		Prefix:                "198.51.100.0/22",
		OriginalRecord:        map[string]any{"cidr": "198.51.100.0/22", "asn": "AS64500"},
		SourceStatus:          "AVAILABLE",
		DisallowedSubprefixes: []string{"198.51.101.0/24"},
	}, now)
	dec := maintpr.EvaluateActionAutoMergePolicy(unverifiedStatic.ProposedAction, "maintenance", now)
	if dec.AutoMerge || dec.Tier != maintpr.TierAutoInvestigate {
		t.Fatalf("unverified ADJUST_STATIC_OVERRIDE split must be denied auto-merge, got %+v", dec)
	}

	// Verified static override split with FixedInputCovered & BGPLossResilient is eligible for auto-merge.
	verifiedStatic := cleanup.EvaluateCandidate(cleanup.Candidate{
		Class:                 cleanup.ClassObsoleteStaticOverride,
		TargetFile:            "v41-static-overrides.tsv",
		EntryKey:              "198.51.100.0/22|AS64500",
		ASN:                   64500,
		Prefix:                "198.51.100.0/22",
		OriginalRecord:        map[string]any{"cidr": "198.51.100.0/22", "asn": "AS64500"},
		SourceStatus:          "AVAILABLE",
		FixedInputCovered:     &trueVal,
		BGPLossResilient:      &trueVal,
		ZeroProtectedLoss:     &trueVal,
		DisallowedSubprefixes: []string{"198.51.101.0/24"},
	}, now)
	dec = maintpr.EvaluateActionAutoMergePolicy(verifiedStatic.ProposedAction, "maintenance", now)
	if !dec.AutoMerge || dec.Tier != maintpr.TierAutoMerge {
		t.Fatalf("verified ADJUST_STATIC_OVERRIDE split should be auto-merge eligible, got %+v", dec)
	}

	// Unverified UPDATE_VERIFIED_PREFIXES split MUST NOT auto-merge.
	unverifiedPrefix := cleanup.EvaluateCandidate(cleanup.Candidate{
		Class:                 cleanup.ClassPrefixOriginMigrated,
		TargetFile:            "v41-reviewed-operator-prefixes.tsv",
		EntryKey:              "203.0.113.0/24|AS64500",
		ASN:                   64500,
		Prefix:                "203.0.113.0/24",
		OriginalRecord:        map[string]any{"country": "RU", "prefix": "203.0.113.0/24", "origin_asn": "AS64500"},
		SourceStatus:          "AVAILABLE",
		ObservedOrigins:       []uint32{64599},
		IndependentFamilies:   []string{"RIS", "IPVERSE"},
		DisallowedSubprefixes: []string{"203.0.113.128/25"},
	}, now)
	dec = maintpr.EvaluateActionAutoMergePolicy(unverifiedPrefix.ProposedAction, "maintenance", now)
	if dec.AutoMerge || dec.Tier != maintpr.TierAutoInvestigate {
		t.Fatalf("unverified UPDATE_VERIFIED_PREFIXES split must be denied auto-merge, got %+v", dec)
	}
}

func TestStalenessWiresClasses567AndProductionInvariantsAndQueueSync(t *testing.T) {
	dataDir, companyTXT := setupStalenessTestRepo(t)
	tmp := t.TempDir()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// Add Class 5 (regional exclusion) and Class 7 non-mandatory (reviewed unreachable) registries.
	if err := os.WriteFile(filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv"), []byte(
		"prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n"+
			"192.0.2.0/24\tRU\tNL\tAS64500\t2026-11-13\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-reviewed-unreachable.tsv"), []byte(
		"cidr\tkind\tevidence\tverified_on\treview_after\tlevel\tscope\n"+
			"198.51.110.0/24\tIP_LAYER_BLOCK\thttps://example.invalid/block\t2026-11-13\t2027-02-11\tSTRICT\tEXACT\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	reviewPath := filepath.Join(tmp, "review_schedule.json")
	reviewReport := map[string]any{
		"schema": "v42-review-schedule-v3",
		"investigations": []any{
			map[string]any{
				"file":                 "v41-regional-admission-exclusions.tsv",
				"entry":                "192.0.2.0/24|AS64500",
				"status":               "CONFIRMED",
				"rdap_country":         "RU",
				"geofeed_country":      "RU",
				"independent_families": []string{"RDAP", "GEOFEED"},
				"checked_at":           now.Format(time.RFC3339),
			},
			map[string]any{
				"file":                                 "v41-static-overrides.tsv",
				"entry":                                "198.51.100.0/22|AS64500",
				"status":                               "REDUNDANT",
				"in_company_registry":                  true,
				"fixed_input_without_override_covered": true,
				"bgp_loss_resilient":                   true,
				"checked_at":                           now.Format(time.RFC3339),
			},
		},
		"ru_reachability": reachability.BatchReport{
			Schema:      "v42-ru-reachability-v1",
			GeneratedAt: now.Format(time.RFC3339),
			Assessments: []reachability.TargetAssessment{
				{
					Target: reachability.Target{
						ID:     "v41-reviewed-unreachable.tsv:198.51.110.0/24|IP_LAYER_BLOCK",
						Prefix: "198.51.110.0/24",
					},
					Verdict:                reachability.VerdictReachable,
					ExactEndpointConfirmed: true,
					IndependentRUASNCount:  3,
					IndependentRUASNs:      []uint32{12389, 8359, 31133},
					EvaluatedAt:            now.Format(time.RFC3339),
				},
			},
		},
	}
	if err := writeJSON(reviewPath, reviewReport); err != nil {
		t.Fatal(err)
	}

	reviewDatesPath := filepath.Join(tmp, "review_dates.json")
	if err := writeJSON(reviewDatesPath, map[string]any{
		"as_of": now.Format(time.RFC3339),
		"rkn_freshness": map[string]any{
			"rows":                 1,
			"snapshot_checked":     true,
			"still_blocked":        0,
			"unblocked_candidates": []string{"2.57.184.180/32"},
			"snapshot_error":       "",
		},
	}); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(tmp, "v42-maintenance-actions-state.json")
	planOut := filepath.Join(tmp, "maintenance_plan.json")

	// Run WITHOUT opts.CleanupCoverage so the real planned CoverageSnapshot + VerifyCleanupInvariants executes.
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:       statePath,
		ReviewPath:      reviewPath,
		ReviewDatesPath: reviewDatesPath,
		DataDir:         dataDir,
		CompanyTXTPath:  companyTXT,
		BaseSHA:         strings.Repeat("c", 40),
		OutPath:         planOut,
		Now:             func() time.Time { return now },
	}); err != nil {
		t.Fatalf("RunMaintenanceActionsFromReportsWithOptions: %v", err)
	}

	plan, err := readJSONMap(planOut)
	if err != nil {
		t.Fatal(err)
	}
	if plan["has_changes"] != true {
		t.Fatalf("expected has_changes=true, got %v (blocked=%v, staleness=%v)", plan["has_changes"], plan["blocked_actions"], plan["staleness_cleanup"])
	}
	sc, _ := plan["staleness_cleanup"].(map[string]any)
	inv, _ := sc["invariants"].(map[string]any)
	if inv == nil || inv["passed"] != true {
		t.Fatalf("expected real production CoverageSnapshot invariants to run and pass, got %v", inv)
	}
	updated, _ := plan["updated_contents"].(map[string]any)
	for _, wantFile := range []string{
		"v41-regional-admission-exclusions.tsv",
		"v41-static-overrides.tsv",
		"v41-reviewed-unreachable.tsv",
		"v41-reviewed-operator-prefixes.tsv",
	} {
		if _, ok := updated[wantFile]; !ok {
			t.Errorf("expected %s to be cleaned in updated_contents, got keys=%v", wantFile, sortedKeys(mapFromAnyKeys(updated)))
		}
	}

	// Verify owner_review_queue has 1 entry from RKN freshness.
	stateAfter1, err := readJSONMap(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if q1, _ := stateAfter1["owner_review_queue"].(map[string]any); len(q1) != 1 {
		t.Fatalf("expected 1 owner review entry after first run, got %v", q1)
	}

	// Second run: RKN record is back in snapshot (0 unblocked_candidates) -> owner_review_queue MUST be cleared!
	if err := writeJSON(reviewDatesPath, map[string]any{
		"as_of": now.Add(time.Hour).Format(time.RFC3339),
		"rkn_freshness": map[string]any{
			"rows":                 1,
			"snapshot_checked":     true,
			"still_blocked":        1,
			"unblocked_candidates": []string{},
			"snapshot_error":       "",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:       statePath,
		ReviewDatesPath: reviewDatesPath,
		DataDir:         dataDir,
		CompanyTXTPath:  companyTXT,
		BaseSHA:         strings.Repeat("d", 40),
		OutPath:         filepath.Join(tmp, "plan2.json"),
		Now:             func() time.Time { return now.Add(time.Hour) },
	}); err != nil {
		t.Fatalf("second RunMaintenanceActionsFromReportsWithOptions: %v", err)
	}
	stateAfter2, err := readJSONMap(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if q2, _ := stateAfter2["owner_review_queue"].(map[string]any); len(q2) != 0 {
		t.Fatalf("expected stale owner_review_queue entries to be cleared on sync, got %v", q2)
	}

	// Semantic state merge with older remote must preserve the newer cleared owner_review_queue.
	merged := maintstate.MergeMaintenanceActionsStates(stateAfter1, stateAfter2)
	if qm, _ := merged["owner_review_queue"].(map[string]any); len(qm) != 0 {
		t.Fatalf("expected merged owner_review_queue to stay empty after newer sync, got %v", qm)
	}
}

func TestProductionPlannedCoverageSnapshotFailsClosedOnViolations(t *testing.T) {
	dataDir, companyTXT := setupStalenessTestRepo(t)
	tmp := t.TempDir()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// Remove duplicate from operator prefixes so only our review action is tested.
	if err := os.WriteFile(filepath.Join(dataDir, "v41-reviewed-operator-prefixes.tsv"), []byte(
		"country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url\n"+
			"RU\t203.0.113.0/24\tAS64500\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/203.0.113.0/24\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-reviewed-corporate-byoip.tsv"), []byte(
		"prefix\tcompany\tevidence_url\tchecked_on\treview_after\n"+
			"198.51.120.0/24\tTestCorp\thttps://rdap.db.ripe.net/ip/198.51.120.0/24\t2026-11-13\t2027-02-11\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-reviewed-unreachable.tsv"), []byte(
		"cidr\tkind\tevidence\tverified_on\treview_after\tlevel\tscope\n"+
			"198.51.110.0/24\tIP_LAYER_BLOCK\thttps://example.invalid/block\t2026-11-13\t2027-02-11\tSTRICT\tEXACT\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: Unexplained removal of protected BYOIP prefix from review report must fail closed in real CoverageSnapshot check.
	reviewBadBYOIP := filepath.Join(tmp, "review_bad_byoip.json")
	if err := writeJSON(reviewBadBYOIP, map[string]any{
		"schema": "v42-review-schedule-v3",
		"proposed_maintenance_actions": []any{
			map[string]any{
				"action_type":          "REMOVE_STALE_RULE",
				"source":               "review_schedule",
				"source_key":           "v41-reviewed-corporate-byoip.tsv:198.51.120.0/24|TestCorp",
				"target_file":          "v41-reviewed-corporate-byoip.tsv",
				"original_record":      map[string]any{"prefix": "198.51.120.0/24", "company": "TestCorp", "evidence_url": "https://rdap.db.ripe.net/ip/198.51.120.0/24", "checked_on": "2026-11-13", "review_after": "2027-02-11"},
				"proposed_record":      map[string]any{},
				"evidence_fingerprint": "0123456789abcdef",
				"evidence_fetched_at":  now.Format(time.RFC3339),
				"rules_version":        planningRules,
				"reason":               "unexplained removal test",
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	ruBlockedPath := filepath.Join(tmp, "ru_blocked_fp.json")
	if err := writeJSON(ruBlockedPath, map[string]any{
		"schema": "v42-ru-blocked-fp-audit-v1",
		"status": "SOURCE_UNAVAILABLE",
	}); err != nil {
		t.Fatal(err)
	}

	planOut := filepath.Join(tmp, "plan_bad_byoip.json")
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:       filepath.Join(tmp, "state_bad.json"),
		ReviewPath:      reviewBadBYOIP,
		RUBlockedFPPath: ruBlockedPath,
		DataDir:         dataDir,
		CompanyTXTPath:  companyTXT,
		BaseSHA:         strings.Repeat("e", 40),
		OutPath:         planOut,
		Now:             func() time.Time { return now },
	}); err != nil {
		t.Fatalf("RunMaintenanceActionsFromReportsWithOptions: %v", err)
	}
	plan, err := readJSONMap(planOut)
	if err != nil {
		t.Fatal(err)
	}
	if plan["has_changes"] != false {
		t.Fatalf("expected fail-closed has_changes=false on unexplained protected BYOIP loss, got %v", plan["has_changes"])
	}
	sc, _ := plan["staleness_cleanup"].(map[string]any)
	inv, _ := sc["invariants"].(map[string]any)
	if sc["approved"] != false || inv == nil || inv["passed"] != false {
		t.Fatalf("expected planned invariants to fail closed, got staleness_cleanup=%v", sc)
	}
	metrics, _ := sc["metrics"].(map[string]any)
	if fmt.Sprint(metrics["unknown_count"]) != "1" {
		t.Fatalf("expected 1 UNKNOWN observation from SOURCE_UNAVAILABLE ru_blocked_fp report, got metrics=%v", metrics)
	}
}

func mapFromAnyKeys(m map[string]any) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}
