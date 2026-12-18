package maint

import (
	"sync"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }

func TestUnavailableSourceNeverNegativeEvidence(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	for _, status := range []string{"UNAVAILABLE", "TIMEOUT", "ERROR", "SOURCE_UNAVAILABLE", ""} {
		// 1. Dated registry entry must remain INCONCLUSIVE / SOURCE_UNAVAILABLE with AutoDelete=false.
		req := ReviewInvestigationRequest{
			File:        "v41-reviewed-reachable-cdn.tsv",
			Entry:       "198.51.100.10 | cdn-a",
			DateField:   "review_after",
			Date:        "2026-12-01",
			ExpectedASN: 64510,
			Probe:       ReviewProbeEvidence{SourceStatus: status},
		}
		rRes, err := InvestigateReviewEntry(req, now)
		if err != nil {
			t.Fatalf("status=%q unexpected error: %v", status, err)
		}
		if rRes.Status != "SOURCE_UNAVAILABLE" || rRes.Decision != "INCONCLUSIVE" || rRes.AutoDelete {
			t.Fatalf("status=%q violated unavailable invariant: %+v", status, rRes)
		}

		// 2. BGP origin migration must not declare inactivity or removal.
		bRes := InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
			ASN:                 64510,
			PrimarySourceStatus: status,
			PrevIPv4:            []string{"198.51.100.0/24"},
		}, now)
		if bRes.Lifecycle != "SOURCE_UNAVAILABLE" || bRes.AutoDeleteASN || bRes.DirectExpansion {
			t.Fatalf("status=%q BGP violated unavailable invariant: %+v", status, bRes)
		}

		// 3. Mixed-hosting must retain policy class and protected coverage.
		mRes := InvestigateMixedHosting(MixedHostingInput{
			ASN:                      64510,
			GroupName:                "ExampleCorp",
			PolicyClass:              "CORE_CORPORATE",
			SourceStatus:             status,
			ProtectedCoveragePresent: true,
		}, now)
		if mRes.Lifecycle != "SOURCE_UNAVAILABLE" || !mRes.RetainProtectedCovered || mRes.DirectExpansion {
			t.Fatalf("status=%q mixed-hosting violated unavailable invariant: %+v", status, mRes)
		}

		// 4. Production health must map unavailable sources to UNKNOWN_UNAVAILABLE, never DELIVERY_MISMATCH/UNHEALTHY.
		hRep := EvaluateProductionHealth(ProductionHealthInput{
			Repo:            "SpeedeMiner/Geoip-ru-server",
			ExpectedHashes:  map[string]string{"geoip_RU.dat": "aaaa"},
			IPv6GuardStatus: "APPLIED",
			Sources: []HealthSourceObservation{
				{Name: "release_branch", Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "aaaa"}},
				{Name: "jsdelivr", IsCDN: true, Required: true, Status: status},
			},
		}, now)
		if hRep.HealthState != "UNKNOWN_UNAVAILABLE" || hRep.Status != "SOURCE_UNAVAILABLE" || hRep.RecoveryAction != "NONE" {
			t.Fatalf("status=%q health violated unavailable invariant: %+v", status, hRep)
		}
	}
}

func TestReviewScheduleCorrelationAndInvestigators(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	items := []ReviewInvestigationRequest{
		// Advisory aged item (lower priority)
		{
			File:         "v41-regional-admission-exclusions.tsv",
			Entry:        "203.0.113.0/24 | AS64520",
			DateField:    "checked_on",
			Date:         "2026-08-01",
			AdvisoryOnly: true,
			ExpectedASN:  64520,
			Probe:        ReviewProbeEvidence{SourceStatus: "AVAILABLE", ObservedOrigins: []uint32{64599}},
		},
		// Mandatory overdue static override with non-regional RIR -> RETAIN_AND_RENEW
		{
			File:         "v41-static-overrides.tsv",
			Entry:        "198.51.100.0/24 | AS212066",
			DateField:    "review_after",
			Date:         "2026-12-01",
			AdvisoryOnly: false,
			ExpectedASN:  212066,
			Probe: ReviewProbeEvidence{
				SourceStatus:                     "AVAILABLE",
				ObservedOrigins:                  []uint32{212066},
				RegistrationCountry:              "AE",
				InCompanyRegistry:                true,
				FixedInputWithoutOverrideCovered: boolPtr(true),
				BGPLossResilient:                 boolPtr(true),
			},
		},
		// Mandatory overdue temporary retention with HOLD >48h expired
		{
			File:         "v41-temporary-release-retention.tsv",
			Entry:        "192.0.2.0/24",
			Prefix:       "192.0.2.0/24",
			DateField:    "review_on",
			Date:         "2026-12-10",
			AdvisoryOnly: false,
			Probe: ReviewProbeEvidence{
				SourceStatus:              "SOURCE_UNAVAILABLE",
				ConfirmedRetentionFailure: true,
				PreviousHoldState: map[string]any{
					"prefix":          "192.0.2.0/24",
					"retention_state": "HOLD",
					"first_failed_at": "2026-12-12T00:00:00+00:00",
					"checked_at":      "2026-12-14T00:00:00+00:00",
				},
			},
		},
		// Mandatory due-soon BYOIP with Global Guard overlap -> POLICY_VIOLATION
		{
			File:         "v41-reviewed-corporate-byoip.tsv",
			Entry:        "198.51.100.128/25 | Corp",
			DateField:    "review_after",
			Date:         "2026-12-20",
			AdvisoryOnly: false,
			Probe: ReviewProbeEvidence{
				SourceStatus:       "AVAILABLE",
				GlobalGuardOverlap: true,
			},
		},
		// OK item (not due)
		{
			File:         "v41-static-overrides.tsv",
			Entry:        "203.0.113.128/25 | AS64501",
			DateField:    "review_after",
			Date:         "2027-03-01",
			AdvisoryOnly: false,
			Probe:        ReviewProbeEvidence{SourceStatus: "AVAILABLE"},
		},
	}

	// Budget 3 -> 3 investigated, 1 deferred (the advisory aged item).
	rep1, err := CorrelateReviewSchedule(items, now, 3)
	if err != nil {
		t.Fatalf("CorrelateReviewSchedule error: %v", err)
	}
	rep2, err := CorrelateReviewSchedule(items, now, 3)
	if err != nil {
		t.Fatalf("CorrelateReviewSchedule repeat error: %v", err)
	}
	if rep1.Fingerprint != rep2.Fingerprint {
		t.Fatalf("non-deterministic correlation fingerprint: %s != %s", rep1.Fingerprint, rep2.Fingerprint)
	}
	if rep1.Investigated != 3 || rep1.DeferredBudget != 1 {
		t.Fatalf("expected investigated=3 deferred=1, got %d / %d", rep1.Investigated, rep1.DeferredBudget)
	}
	if rep1.Status != "POLICY_VIOLATION" {
		t.Fatalf("expected POLICY_VIOLATION overall status, got %s", rep1.Status)
	}
	// Verify ordering: mandatory overdue (-14d) first, mandatory overdue (-5d) second, mandatory due_soon (+5d) third, advisory aged deferred fourth.
	if rep1.Results[0].Entry != "198.51.100.0/24 | AS212066" || rep1.Results[0].Decision != "RETAIN_AND_RENEW" {
		t.Fatalf("unexpected first result: %+v", rep1.Results[0])
	}
	if rep1.Results[1].Entry != "192.0.2.0/24" || rep1.Results[1].Decision != "HOLD_EXPIRED_REVIEW_REQUIRED" || rep1.Results[1].AutoDelete {
		t.Fatalf("unexpected second result: %+v", rep1.Results[1])
	}
	if rep1.Results[2].Status != "POLICY_VIOLATION" {
		t.Fatalf("unexpected third result: %+v", rep1.Results[2])
	}
	if rep1.Results[3].Status != "DEFERRED_BUDGET" || rep1.Results[3].Decision != "DEFERRED" {
		t.Fatalf("unexpected fourth result: %+v", rep1.Results[3])
	}

	// Verify static override redundancy requires BOTH fixed_input AND bgp_loss_resilient.
	partialRedundant, err := InvestigateReviewEntry(ReviewInvestigationRequest{
		File:        "v41-static-overrides.tsv",
		Entry:       "198.51.100.0/24 | AS64502",
		DateField:   "review_after",
		Date:        "2026-12-01",
		ExpectedASN: 64502,
		Probe: ReviewProbeEvidence{
			SourceStatus:                     "AVAILABLE",
			RegistrationCountry:              "RU",
			InCompanyRegistry:                true,
			FixedInputWithoutOverrideCovered: boolPtr(true),
			BGPLossResilient:                 boolPtr(false),
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if partialRedundant.Decision != "RETAIN_AND_RENEW" {
		t.Fatalf("must retain static override without bgp_loss_resilient, got %s", partialRedundant.Decision)
	}

	fullRedundant, err := InvestigateReviewEntry(ReviewInvestigationRequest{
		File:        "v41-static-overrides.tsv",
		Entry:       "198.51.100.0/24 | AS64502",
		DateField:   "review_after",
		Date:        "2026-12-01",
		ExpectedASN: 64502,
		Probe: ReviewProbeEvidence{
			SourceStatus:                     "AVAILABLE",
			RegistrationCountry:              "RU",
			InCompanyRegistry:                true,
			FixedInputWithoutOverrideCovered: boolPtr(true),
			BGPLossResilient:                 boolPtr(true),
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if fullRedundant.Decision != "REDUNDANT_OVERRIDE" || fullRedundant.AutoDelete {
		t.Fatalf("expected REDUNDANT_OVERRIDE with AutoDelete=false, got %+v", fullRedundant)
	}
}

func TestBGPOriginMigrationDeepInvestigation(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	// 1. Independent routing-status confirms active announcements -> RESOLVED
	activeRes := InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
		ASN:                 64501,
		PrimarySourceStatus: "AVAILABLE",
		RoutingStatus:       &IndependentRoutingStatus{SourceStatus: "AVAILABLE", Active: true, V4Prefixes: 3},
	}, now)
	if activeRes.Lifecycle != "RESOLVED" || activeRes.SubStatus != "ACTIVE_CONFIRMED" {
		t.Fatalf("expected ACTIVE_CONFIRMED, got %+v", activeRes)
	}

	// 2. Ownership change while unannounced -> CONFIRMED / OWNERSHIP_CHANGED
	ownerRes := InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
		ASN:                 64502,
		PrimarySourceStatus: "AVAILABLE",
		PrevHolder:          "OLD-CORP",
		CurHolder:           "NEW-HOSTING-LLC",
		RoutingStatus:       &IndependentRoutingStatus{SourceStatus: "AVAILABLE", Active: false},
	}, now)
	if ownerRes.Lifecycle != "CONFIRMED" || ownerRes.SubStatus != "OWNERSHIP_CHANGED" || ownerRes.AutoDeleteASN {
		t.Fatalf("expected OWNERSHIP_CHANGED without auto-delete, got %+v", ownerRes)
	}

	// 3. Prefix origin migration with one unavailable prefix probe ignored safely
	migRes := InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
		ASN:                 64503,
		PrimarySourceStatus: "AVAILABLE",
		PrevHolder:          "CORP-RU",
		CurHolder:           "CORP-RU",
		PrevIPv4:            []string{"198.51.100.0/24", "203.0.113.0/24"},
		RoutingStatus:       &IndependentRoutingStatus{SourceStatus: "AVAILABLE", Active: false},
		PrefixOrigins: map[string]PrefixOriginObservation{
			"198.51.100.0/24": {SourceStatus: "AVAILABLE", Origins: []uint32{64599, 64588}},
			"203.0.113.0/24":  {SourceStatus: "TIMEOUT"},
		},
	}, now)
	if migRes.Lifecycle != "CONFIRMED" || migRes.SubStatus != "MIGRATION_DETECTED" || migRes.DirectExpansion || migRes.AutoDeleteASN {
		t.Fatalf("expected MIGRATION_DETECTED with no auto-delete/expansion, got %+v", migRes)
	}
	if len(migRes.NewOriginASNs) != 2 || migRes.NewOriginASNs[0] != 64588 || migRes.NewOriginASNs[1] != 64599 {
		t.Fatalf("expected sorted new origins [64588 64599], got %v", migRes.NewOriginASNs)
	}
	if len(migRes.UnavailablePrefixes) != 1 || migRes.UnavailablePrefixes[0] != "203.0.113.0/24" {
		t.Fatalf("expected unavailable prefix recorded, got %v", migRes.UnavailablePrefixes)
	}

	// 4. All checked prefix probes unavailable -> SOURCE_UNAVAILABLE / INCONCLUSIVE
	allUnavail := InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
		ASN:                 64504,
		PrimarySourceStatus: "AVAILABLE",
		PrevIPv4:            []string{"198.51.100.0/24"},
		RoutingStatus:       &IndependentRoutingStatus{SourceStatus: "AVAILABLE", Active: false},
		PrefixOrigins: map[string]PrefixOriginObservation{
			"198.51.100.0/24": {SourceStatus: "ERROR"},
		},
	}, now)
	if allUnavail.Lifecycle != "SOURCE_UNAVAILABLE" || allUnavail.SubStatus != "INCONCLUSIVE" {
		t.Fatalf("expected INCONCLUSIVE when all prefix probes error, got %+v", allUnavail)
	}

	// 5. Verified inactive monitoring backoff cadence (attempt 0 -> 1d, attempt 2 -> 30d)
	inactive0 := InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
		ASN:                 64505,
		PrimarySourceStatus: "AVAILABLE",
		PrevHolder:          "CORP-RU",
		CurHolder:           "CORP-RU",
		RoutingStatus:       &IndependentRoutingStatus{SourceStatus: "AVAILABLE", Active: false},
		Attempts:            0,
	}, now)
	if inactive0.SubStatus != "TEMPORARILY_UNOBSERVED" || inactive0.NextRecheck != findingISO(now.AddDate(0, 0, 1)) {
		t.Fatalf("unexpected attempt-0 backoff: %+v", inactive0)
	}
	inactive2 := InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
		ASN:                 64505,
		PrimarySourceStatus: "AVAILABLE",
		PrevHolder:          "CORP-RU",
		CurHolder:           "CORP-RU",
		RoutingStatus:       &IndependentRoutingStatus{SourceStatus: "AVAILABLE", Active: false},
		Attempts:            2,
	}, now)
	if inactive2.SubStatus != "INACTIVE_MONITORING" || inactive2.NextRecheck != findingISO(now.AddDate(0, 0, 30)) {
		t.Fatalf("unexpected attempt-2 backoff: %+v", inactive2)
	}
}

func TestMixedHostingDeepInvestigation(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	// 1. PeeringDB "Content" + corporate org across 2 families -> EXPECTED_FIRST_PARTY_INFRA
	firstParty := InvestigateMixedHosting(MixedHostingInput{
		ASN:                      64530,
		GroupName:                "ExampleBank",
		PolicyClass:              "CORE_CORPORATE",
		SourceStatus:             "AVAILABLE",
		IndependentFamilies:      []string{"RIR_REGISTRATION", "PEERINGDB"},
		PeeringDBType:            "Content",
		PeeringDBName:            "ExampleBank Media",
		OrgName:                  "ExampleBank Enterprise LLC",
		ProtectedCoveragePresent: true,
	}, now)
	if firstParty.Lifecycle != "EXPECTED" || firstParty.SubStatus != "EXPECTED_FIRST_PARTY_INFRA" || !firstParty.RetainProtectedCovered || firstParty.DirectExpansion {
		t.Fatalf("expected EXPECTED_FIRST_PARTY_INFRA, got %+v", firstParty)
	}

	// 2. Single-source hosting keyword (only RIR) -> EVIDENCE_INSUFFICIENT (no false reclassification)
	singleSource := InvestigateMixedHosting(MixedHostingInput{
		ASN:                      64531,
		GroupName:                "ExampleCorp",
		PolicyClass:              "LOCAL_CLOUD",
		SourceStatus:             "AVAILABLE",
		IndependentFamilies:      []string{"RIR_REGISTRATION", "BGP_ROUTING"},
		OrgName:                  "ExampleCorp VPS Hosting",
		Holder:                   "EXAMPLECORP-AS",
		ProtectedCoveragePresent: true,
	}, now)
	if singleSource.Lifecycle != "EVIDENCE_INSUFFICIENT" || !singleSource.RetainProtectedCovered {
		t.Fatalf("single-source hosting must be EVIDENCE_INSUFFICIENT, got %+v", singleSource)
	}

	// 3. Corroborated >= 2 independent families -> CONFIRMED_MIXED_HOSTING, retains protected coverage, no DIRECT expansion
	confirmed := InvestigateMixedHosting(MixedHostingInput{
		ASN:                      64532,
		GroupName:                "MultiHost",
		PolicyClass:              "LOCAL_CLOUD",
		SourceStatus:             "AVAILABLE",
		IndependentFamilies:      []string{"RIR_REGISTRATION", "BGP_ROUTING", "PEERINGDB"},
		OrgName:                  "MultiHost VPS Datacenter",
		Holder:                   "MULTIHOST-HOSTING-AS",
		PeeringDBType:            "NSP",
		ProtectedCoveragePresent: true,
	}, now)
	if confirmed.Lifecycle != "CONFIRMED" || confirmed.SubStatus != "CONFIRMED_MIXED_HOSTING" || !confirmed.RetainProtectedCovered || confirmed.DirectExpansion {
		t.Fatalf("expected CONFIRMED_MIXED_HOSTING retaining protected coverage, got %+v", confirmed)
	}
}

func TestProductionHealthClassificationEvaluationAndIncidentLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	// 1. Failure classification across all 4 coarse classes.
	cases := []struct {
		log       string
		wantClass string
		transient bool
	}{
		{"HTTP 503 service unavailable from upstream", "transient_upstream", true},
		{"read timed out fetching source", "transient_upstream", true},
		{"geoip_RU.mrs sha256 mismatch in parity check", "integrity_mismatch", false},
		{"403 permission denied resource not accessible", "auth_error", false},
		{"unexpected panic in custom step", "unknown", false},
	}
	for _, tc := range cases {
		got := ClassifyProductionFailure(&HealthWorkflowRun{ID: 1, HeadSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil, tc.log)
		if got.CoarseClass != tc.wantClass || got.IsConfirmedTransient != tc.transient {
			t.Fatalf("log=%q got=%+v want coarse=%s transient=%t", tc.log, got, tc.wantClass, tc.transient)
		}
	}

	// 2. Origin mismatch -> UNHEALTHY -> create incident -> duplicate suppressed -> comment on change -> premature close blocked on unavailable -> close on full healthy.
	unhealthyReport := EvaluateProductionHealth(ProductionHealthInput{
		Repo:            "SpeedeMiner/Geoip-ru-server",
		SnapshotTag:     "geoip-v41-snapshot-20261215",
		ExpectedHashes:  map[string]string{"geoip_RU.dat": "1111"},
		IPv6GuardStatus: "APPLIED",
		Sources: []HealthSourceObservation{
			{Name: "release_branch", Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "2222"}},
			{Name: "jsdelivr", IsCDN: true, Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "1111"}},
		},
	}, now)
	if unhealthyReport.HealthState != "UNHEALTHY" || unhealthyReport.Status != "DELIVERY_MISMATCH" {
		t.Fatalf("expected UNHEALTHY/DELIVERY_MISMATCH, got %+v", unhealthyReport)
	}

	s1, planCreate := ReconcileHealthIncident(ProductionHealthState{}, unhealthyReport, nil, now)
	if planCreate.Action != "create" || s1.ActiveIncident == nil {
		t.Fatalf("expected create action, got plan=%+v state=%+v", planCreate, s1)
	}

	// Re-run with open issue carrying both fingerprint & state_hash -> noop (duplicate protection) & idempotent state.
	openIssue := HealthOpenIssue{
		Number: 42,
		Body:   planCreate.FingerprintMarker + "\n" + planCreate.StateHashMarker,
	}
	s2, planDup := ReconcileHealthIncident(s1, unhealthyReport, []HealthOpenIssue{openIssue}, now)
	if planDup.Action != "noop" || planDup.Reason != "duplicate_unchanged_incident" {
		t.Fatalf("expected duplicate noop, got %+v", planDup)
	}
	if s2.ActiveIncident.LastStateHash != s1.ActiveIncident.LastStateHash {
		t.Fatalf("expected idempotent state")
	}

	// Partial recovery / unavailable source -> MUST NOT close open issue!
	unavailReport := EvaluateProductionHealth(ProductionHealthInput{
		Repo:            "SpeedeMiner/Geoip-ru-server",
		SnapshotTag:     "geoip-v41-snapshot-20261215",
		ExpectedHashes:  map[string]string{"geoip_RU.dat": "1111"},
		IPv6GuardStatus: "APPLIED",
		Sources: []HealthSourceObservation{
			{Name: "release_branch", Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "1111"}},
			{Name: "jsdelivr", IsCDN: true, Required: true, Status: "TIMEOUT"},
		},
	}, now.Add(10*time.Minute))
	if unavailReport.HealthState != "UNKNOWN_UNAVAILABLE" {
		t.Fatalf("expected UNKNOWN_UNAVAILABLE, got %+v", unavailReport)
	}
	s3, planGuard := ReconcileHealthIncident(s2, unavailReport, []HealthOpenIssue{openIssue}, now.Add(10*time.Minute))
	if planGuard.Action == "close" || !planGuard.PrematureCloseGuard || s3.ActiveIncident == nil {
		t.Fatalf("unavailable check prematurely closed incident: plan=%+v state=%+v", planGuard, s3)
	}

	// Partial recovery (origin OK, CDN still stale) -> DEGRADED, MUST NOT close open issue!
	degradedReport := EvaluateProductionHealth(ProductionHealthInput{
		Repo:                 "SpeedeMiner/Geoip-ru-server",
		SnapshotTag:          "geoip-v41-snapshot-20261215",
		ExpectedHashes:       map[string]string{"geoip_RU.dat": "1111"},
		IPv6GuardStatus:      "APPLIED",
		CDNRepairCountForGen: 1,
		Sources: []HealthSourceObservation{
			{Name: "release_branch", Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "1111"}},
			{Name: "jsdelivr", IsCDN: true, Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "9999"}},
		},
	}, now.Add(20*time.Minute))
	if degradedReport.HealthState != "DEGRADED" || degradedReport.Status != "CDN_STALE" {
		t.Fatalf("expected DEGRADED/CDN_STALE, got %+v", degradedReport)
	}
	s4, planDegraded := ReconcileHealthIncident(s3, degradedReport, []HealthOpenIssue{openIssue}, now.Add(20*time.Minute))
	if planDegraded.Action == "close" || s4.ActiveIncident == nil {
		t.Fatalf("partial recovery prematurely closed incident: plan=%+v", planDegraded)
	}

	// Full recovery (all sources verified AVAILABLE and matching, IPv6 guard APPLIED) -> close!
	healthyReport := EvaluateProductionHealth(ProductionHealthInput{
		Repo:            "SpeedeMiner/Geoip-ru-server",
		SnapshotTag:     "geoip-v41-snapshot-20261215",
		GenerationToken: "gen-20261215",
		ExpectedHashes:  map[string]string{"geoip_RU.dat": "1111"},
		IPv6GuardStatus: "APPLIED",
		Sources: []HealthSourceObservation{
			{Name: "release_branch", Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "1111"}},
			{Name: "jsdelivr", IsCDN: true, Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "1111"}},
		},
	}, now.Add(30*time.Minute))
	if healthyReport.HealthState != "HEALTHY" || !healthyReport.AllRequiredVerified {
		t.Fatalf("expected full HEALTHY, got %+v", healthyReport)
	}
	s5, planClose := ReconcileHealthIncident(s4, healthyReport, []HealthOpenIssue{openIssue}, now.Add(30*time.Minute))
	if planClose.Action != "close" || planClose.IssueNumber != 42 || s5.ActiveIncident != nil || len(s5.History) != 1 {
		t.Fatalf("expected clean close & history archival, got plan=%+v state=%+v", planClose, s5)
	}
}

func TestInvestigateAndHealthConcurrentSafety(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_, err := CorrelateReviewSchedule([]ReviewInvestigationRequest{
				{
					File:        "v41-static-overrides.tsv",
					Entry:       "198.51.100.0/24 | AS64501",
					DateField:   "review_after",
					Date:        "2026-12-01",
					ExpectedASN: 64501,
					Probe:       ReviewProbeEvidence{SourceStatus: "AVAILABLE", ObservedOrigins: []uint32{64501}},
				},
			}, now, 10)
			if err != nil {
				t.Errorf("goroutine %d review error: %v", id, err)
			}
			_ = InvestigateBGPOriginMigration(BGPOriginInvestigationInput{
				ASN:                 uint32(64500 + id),
				PrimarySourceStatus: "AVAILABLE",
				PrevIPv4:            []string{"198.51.100.0/24"},
				PrefixOrigins:       map[string]PrefixOriginObservation{"198.51.100.0/24": {SourceStatus: "AVAILABLE", Origins: []uint32{64599}}},
			}, now)
			_ = InvestigateMixedHosting(MixedHostingInput{
				ASN:                 uint32(64500 + id),
				GroupName:           "Corp",
				PolicyClass:         "LOCAL_CLOUD",
				SourceStatus:        "AVAILABLE",
				IndependentFamilies: []string{"RIR_REGISTRATION", "PEERINGDB"},
				OrgName:             "Corp Hosting VPS",
				PeeringDBType:       "NSP",
			}, now)
			rep := EvaluateProductionHealth(ProductionHealthInput{
				Repo:            "SpeedeMiner/Geoip-ru-server",
				ExpectedHashes:  map[string]string{"geoip_RU.dat": "aaaa"},
				IPv6GuardStatus: "APPLIED",
				Sources: []HealthSourceObservation{
					{Name: "release_branch", Required: true, Status: "AVAILABLE", Hashes: map[string]string{"geoip_RU.dat": "aaaa"}},
				},
			}, now)
			_, _ = ReconcileHealthIncident(ProductionHealthState{}, rep, nil, now)
		}(i)
	}
	wg.Wait()
}

func TestVerifiedServiceOverlayReviewEvidence(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	mixed := &MixedHostingInput{
		ASN: 64530, GroupName: "ExampleBank", PolicyClass: "CORE_CORPORATE",
		SourceStatus: "AVAILABLE", IndependentFamilies: []string{"RIR_REGISTRATION", "PEERINGDB"},
		PeeringDBType: "Content", PeeringDBName: "ExampleBank Media",
		OrgName: "ExampleBank Enterprise LLC", ProtectedCoveragePresent: true,
	}
	for _, tc := range []struct {
		name  string
		probe *MixedHostingInput
	}{
		{"missing", nil}, {"provided", mixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := InvestigateReviewEntry(ReviewInvestigationRequest{
				File: "v42-verified-service-overlay.tsv", Entry: "AS64530",
				DateField: "reviewed_at", Date: "2026-12-01",
				Probe: ReviewProbeEvidence{SourceStatus: "AVAILABLE", MixedHosting: tc.probe},
			}, now)
			if err != nil {
				t.Fatal(err)
			}
			if tc.probe == nil {
				if got.Decision != "EVIDENCE_INSUFFICIENT" || got.Status != "EVIDENCE_INSUFFICIENT" ||
					got.SafeAction != "MANUAL_REVIEW_FINDING" || got.RecommendedNextReview != "" {
					t.Fatalf("missing evidence: %+v", got)
				}
			} else {
				want := InvestigateMixedHosting(*tc.probe, now)
				if got.Decision != want.SubStatus || got.Status != want.Lifecycle || got.SafeAction != want.RecommendedAction ||
					(want.Lifecycle == "EXPECTED" && got.RecommendedNextReview != "2027-03-15") {
					t.Fatalf("provided evidence: %+v; want %+v", got, want)
				}
			}
			if got.AutoDelete || !got.ManualReview {
				t.Fatalf("unsafe review: %+v", got)
			}
		})
	}
}
