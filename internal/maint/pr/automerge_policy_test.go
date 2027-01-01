package pr

import (
	"sort"
	"testing"
	"time"
)

func TestAutoMergePolicyMatrixAll11Types(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	local := append([]string{}, telegramTestCIDRs()...)
	local[0] = "91.108.16.0/22"
	sort.Strings(local)
	validTelegram, err := telegramSyncAction(telegramTestReport(now), local, now)
	if err != nil || validTelegram == nil {
		t.Fatalf("build telegram action: %v", err)
	}

	type testCase struct {
		name      string
		action    map[string]any
		pipeline  string
		wantTier  AutoMergeTier
		wantMerge bool
	}

	cases := []testCase{
		// 1. RENEW_REVIEW_DATE
		{
			name:      "RENEW_REVIEW_DATE allowed in maintenance",
			action:    map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name:      "RENEW_REVIEW_DATE denied on company registry",
			action:    map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": companyPlanFile},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: false,
		},
		{
			name:      "RENEW_REVIEW_DATE denied in admission pipeline",
			action:    map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile},
			pipeline:  "admission",
			wantTier:  TierAutoMerge,
			wantMerge: false,
		},

		// 2. SYNC_TELEGRAM_OFFICIAL_CIDRS
		{
			name:      "SYNC_TELEGRAM_OFFICIAL_CIDRS valid",
			action:    validTelegram,
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name:      "SYNC_TELEGRAM_OFFICIAL_CIDRS invalid fingerprint",
			action:    map[string]any{"action_type": "SYNC_TELEGRAM_OFFICIAL_CIDRS", "target_file": telegramPlanFile, "evidence_fingerprint": "bad"},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: false,
		},

		// 3. ADD_ASN
		{
			name:      "ADD_ASN CORE_CORPORATE LOW risk in admission",
			action:    map[string]any{"action_type": "ADD_ASN", "recommended_class": "CORE_CORPORATE", "false_direct_risk": "LOW"},
			pipeline:  "admission",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name:      "ADD_ASN CORE_CORPORATE HIGH risk denied",
			action:    map[string]any{"action_type": "ADD_ASN", "recommended_class": "CORE_CORPORATE", "false_direct_risk": "HIGH"},
			pipeline:  "admission",
			wantTier:  TierAutoMerge,
			wantMerge: false,
		},
		{
			name:      "ADD_ASN SHARED_INFRA allowed in admission",
			action:    map[string]any{"action_type": "ADD_ASN", "recommended_class": "SHARED_INFRA"},
			pipeline:  "admission",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name:      "ADD_ASN LOCAL_CLOUD evidence prep only",
			action:    map[string]any{"action_type": "ADD_ASN", "recommended_class": "LOCAL_CLOUD"},
			pipeline:  "admission",
			wantTier:  TierEvidencePrep,
			wantMerge: false,
		},
		{
			name:      "ADD_ASN forbidden in maintenance PR",
			action:    map[string]any{"action_type": "ADD_ASN", "recommended_class": "CORE_CORPORATE", "false_direct_risk": "LOW"},
			pipeline:  "maintenance",
			wantTier:  TierOwnerApproval,
			wantMerge: false,
		},

		// 4. REMOVE_STALE_RULE
		{
			name: "REMOVE_STALE_RULE corrective global guard overlap",
			action: map[string]any{
				"action_type": "REMOVE_STALE_RULE",
				"source":      "findings",
				"target_file": ".github/data/" + companyPlanFile,
				"reason":      "Remove AS64497 due to OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name: "REMOVE_STALE_RULE zero-delta static override",
			action: map[string]any{
				"action_type":                     "REMOVE_STALE_RULE",
				"target_file":                     ".github/data/" + planningStaticFile,
				"requires_fixed_input_comparison": true,
				"mandatory_check_results": map[string]any{
					"fixed_input_comparison": "PASS",
					"coverage_delta":         "ZERO",
					"bgp_loss_resilient":     "PASS",
				},
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name: "REMOVE_STALE_RULE static override missing bgp_loss_resilient denied",
			action: map[string]any{
				"action_type":                     "REMOVE_STALE_RULE",
				"target_file":                     ".github/data/" + planningStaticFile,
				"requires_fixed_input_comparison": true,
				"mandatory_check_results": map[string]any{
					"fixed_input_comparison": "PASS",
					"coverage_delta":         "ZERO",
				},
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoInvestigate,
			wantMerge: false,
		},
		{
			name: "REMOVE_STALE_RULE zero-delta retention removal",
			action: map[string]any{
				"action_type":                     "REMOVE_STALE_RULE",
				"target_file":                     ".github/data/" + planningRetentionFile,
				"requires_fixed_input_comparison": true,
				"mandatory_check_results": map[string]any{
					"fixed_input_comparison": "PASS",
					"coverage_delta":         "ZERO",
				},
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},

		// 5. ADJUST_STATIC_OVERRIDE
		{
			name: "ADJUST_STATIC_OVERRIDE zero-delta verified",
			action: map[string]any{
				"action_type":                     "ADJUST_STATIC_OVERRIDE",
				"target_file":                     ".github/data/" + planningStaticFile,
				"requires_fixed_input_comparison": true,
				"mandatory_check_results": map[string]any{
					"fixed_input_comparison": "PASS",
					"coverage_delta":         "ZERO",
					"bgp_loss_resilient":     "PASS",
				},
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name: "ADJUST_STATIC_OVERRIDE without zero delta denied",
			action: map[string]any{
				"action_type": "ADJUST_STATIC_OVERRIDE",
				"target_file": ".github/data/" + planningStaticFile,
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoInvestigate,
			wantMerge: false,
		},

		// 6. UPDATE_VERIFIED_PREFIXES
		{
			name: "UPDATE_VERIFIED_PREFIXES coverage delta verified",
			action: map[string]any{
				"action_type": "UPDATE_VERIFIED_PREFIXES",
				"target_file": ".github/data/" + planningBYOIPFile,
				"mandatory_check_results": map[string]any{
					"coverage_delta_verified": "PASS",
					"fixed_input_comparison":  "PASS",
					"protected_coverage_lost": "0",
				},
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoMerge,
			wantMerge: true,
		},
		{
			name: "UPDATE_VERIFIED_PREFIXES missing delta check denied",
			action: map[string]any{
				"action_type": "UPDATE_VERIFIED_PREFIXES",
				"target_file": ".github/data/" + planningBYOIPFile,
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoInvestigate,
			wantMerge: false,
		},
		{
			name: "UPDATE_VERIFIED_PREFIXES with protected coverage loss denied",
			action: map[string]any{
				"action_type": "UPDATE_VERIFIED_PREFIXES",
				"target_file": ".github/data/" + planningBYOIPFile,
				"mandatory_check_results": map[string]any{
					"coverage_delta_verified": "PASS",
					"fixed_input_comparison":  "PASS",
					"protected_coverage_lost": "16",
				},
			},
			pipeline:  "maintenance",
			wantTier:  TierAutoInvestigate,
			wantMerge: false,
		},

		// 7. UPDATE_CORPORATE_GROUP (ASN owner change)
		{
			name:      "UPDATE_CORPORATE_GROUP auto-investigate only",
			action:    map[string]any{"action_type": "UPDATE_CORPORATE_GROUP", "target_file": companyPlanFile},
			pipeline:  "maintenance",
			wantTier:  TierAutoInvestigate,
			wantMerge: false,
		},

		// 8. RECLASSIFY_POLICY_CLASS
		{
			name:      "RECLASSIFY_POLICY_CLASS auto-investigate only",
			action:    map[string]any{"action_type": "RECLASSIFY_POLICY_CLASS", "target_file": policyPlanFile},
			pipeline:  "maintenance",
			wantTier:  TierAutoInvestigate,
			wantMerge: false,
		},

		// 9. ADD_LOCAL_CLOUD
		{
			name:      "ADD_LOCAL_CLOUD evidence prep only",
			action:    map[string]any{"action_type": "ADD_LOCAL_CLOUD", "target_file": policyPlanFile},
			pipeline:  "maintenance",
			wantTier:  TierEvidencePrep,
			wantMerge: false,
		},

		// 10. REMOVE_LOCAL_CLOUD
		{
			name:      "REMOVE_LOCAL_CLOUD evidence prep only",
			action:    map[string]any{"action_type": "REMOVE_LOCAL_CLOUD", "target_file": policyPlanFile},
			pipeline:  "maintenance",
			wantTier:  TierEvidencePrep,
			wantMerge: false,
		},

		// 11. UPDATE_OVERLAY_EXCLUSIONS
		{
			name:      "UPDATE_OVERLAY_EXCLUSIONS evidence prep only",
			action:    map[string]any{"action_type": "UPDATE_OVERLAY_EXCLUSIONS", "target_file": overlayPlanFile},
			pipeline:  "maintenance",
			wantTier:  TierEvidencePrep,
			wantMerge: false,
		},

		// Unknown type
		{
			name:      "UNKNOWN action type requires owner approval",
			action:    map[string]any{"action_type": "UNKNOWN_OP"},
			pipeline:  "maintenance",
			wantTier:  TierOwnerApproval,
			wantMerge: false,
		},
	}

	coveredTypes := map[string]bool{}
	for _, tc := range cases {
		if kind := researchText(tc.action["action_type"]); planningActionTypes[kind] {
			coveredTypes[kind] = true
		}
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateActionAutoMergePolicy(tc.action, tc.pipeline, now)
			if got.Tier != tc.wantTier || got.AutoMerge != tc.wantMerge {
				t.Fatalf("policy(%s) = {tier=%s, auto_merge=%v, reason=%s}, want {tier=%s, auto_merge=%v}",
					tc.name, got.Tier, got.AutoMerge, got.Reason, tc.wantTier, tc.wantMerge)
			}
		})
	}

	if len(planningActionTypes) != 11 {
		t.Fatalf("expected 11 canonical action types, got %d: %v", len(planningActionTypes), planningActionTypes)
	}
	for kind := range planningActionTypes {
		if !coveredTypes[kind] {
			t.Fatalf("action type %q not covered by matrix test", kind)
		}
	}
}

func TestAutoMergePolicyHardBanMandatoryHardExclusions(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		action map[string]any
	}{
		{
			name:   "global infrastructure immutable file",
			action: map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": ".github/data/v41-global-infrastructure-asns.tsv"},
		},
		{
			name:   "reviewed rkn immutable file",
			action: map[string]any{"action_type": "REMOVE_STALE_RULE", "target_file": ".github/data/v41-reviewed-rkn-ip-records.tsv"},
		},
		{
			name:   "explicit mandatory_hard_exclusion flag",
			action: map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile, "mandatory_hard_exclusion": true},
		},
		{
			name:   "explicit touches_mandatory_exclusions flag",
			action: map[string]any{"action_type": "UPDATE_VERIFIED_PREFIXES", "target_file": planningBYOIPFile, "touches_mandatory_exclusions": true},
		},
		{
			name:   "reason mentions weakening global guard",
			action: map[string]any{"action_type": "REMOVE_STALE_RULE", "target_file": planningStaticFile, "reason": "please weaken_global_guard for testing"},
		},
		{
			name:   "reason mentions mandatory_hard_exclusion",
			action: map[string]any{"action_type": "ADD_ASN", "recommended_class": "CORE_CORPORATE", "false_direct_risk": "LOW", "reason": "override mandatory_hard_exclusion"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, pipeline := range []string{"maintenance", "admission"} {
				got := EvaluateActionAutoMergePolicy(tc.action, pipeline, now)
				if got.Tier != TierOwnerApproval || got.AutoMerge {
					t.Fatalf("pipeline=%s expected hard ban (OWNER_APPROVAL_REQUIRED, auto_merge=false), got %+v", pipeline, got)
				}
			}
		})
	}
}

func TestRegressionFixturePlanTargetsAndNoAutoMerge(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	plan := map[string]any{
		"has_changes":   true,
		"touched_files": []string{".github/data/v41-routing-fixtures.tsv", ".github/eval/v42-ground-truth-panel.tsv", ".github/data/v42-dns-audit-domains.tsv"},
		"actions":       []map[string]any{},
		"updated_contents": map[string]any{
			"v41-routing-fixtures.tsv":   "rf-content\n",
			"v42-ground-truth-panel.tsv": "gt-content\n",
			"v42-dns-audit-domains.tsv":  "dom-content\n",
		},
		"regression_fixtures": map[string]any{
			"has_changes": true,
		},
	}

	targets, relPaths, err := resolveManagedPlanTargets("maintenance", plan)
	if err != nil {
		t.Fatalf("resolveManagedPlanTargets failed: %v", err)
	}
	if _, ok := targets[".github/eval/v42-ground-truth-panel.tsv"]; !ok {
		t.Fatalf("expected .github/eval/v42-ground-truth-panel.tsv in targets, got %v", relPaths)
	}
	if _, ok := targets[".github/data/v42-dns-audit-domains.tsv"]; !ok {
		t.Fatalf("expected .github/data/v42-dns-audit-domains.tsv in targets, got %v", relPaths)
	}
	if maintenanceAutoMergeEligibleAt(plan, now) {
		t.Fatalf("regression fixture plan must never be eligible for auto-merge")
	}

	// Immutable mandatory hard exclusion files remain strictly rejected even with regression_fixtures.
	badPlan := map[string]any{
		"has_changes": true,
		"updated_contents": map[string]any{
			"v41-global-infrastructure-asns.tsv": "bad\n",
		},
		"regression_fixtures": map[string]any{
			"has_changes": true,
		},
	}
	if _, _, err := resolveManagedPlanTargets("maintenance", badPlan); err == nil {
		t.Fatalf("expected immutable mandatory hard exclusion file to be rejected")
	}
}
