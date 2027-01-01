package cleanup

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

func mustSpace(t *testing.T, cidrs ...string) ipset.Space {
	t.Helper()
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			t.Fatalf("parse prefix %q: %v", raw, err)
		}
		prefixes = append(prefixes, p.Masked())
	}
	sp, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatalf("ipset.FromPrefixes(%v): %v", cidrs, err)
	}
	return sp
}

func TestAllEightStalenessDetectors(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	trueVal := true
	falseVal := false

	tests := []struct {
		name              string
		cand              Candidate
		wantDisposition   Disposition
		wantConfirmed     bool
		wantAutoDelete    bool
		wantActionType    string
		wantMandatoryHard bool
	}{
		// 1. RANGE_OWNER_CHANGED
		{
			name: "1_owner_changed_confirmed_auto_cleanup",
			cand: Candidate{
				Class:               ClassRangeOwnerChanged,
				TargetFile:          "v41-reviewed-corporate-byoip.tsv",
				EntryKey:            "198.51.100.0/24|ExampleCorp",
				Prefix:              "198.51.100.0/24",
				OriginalRecord:      map[string]any{"prefix": "198.51.100.0/24", "company": "ExampleCorp"},
				ExpectedOwner:       "ExampleCorp LLC",
				ObservedOwner:       "Foreign Transit Ltd",
				ExpectedCountry:     "RU",
				ObservedCountry:     "NL",
				SourceStatus:        "AVAILABLE",
				IndependentFamilies: []string{"RIR_REGISTRATION", "BGP_ROUTING"},
				ZeroProtectedLoss:   &trueVal,
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  true,
			wantActionType:  "REMOVE_STALE_RULE",
		},
		{
			name: "1_owner_changed_single_source_unconfirmed",
			cand: Candidate{
				Class:               ClassRangeOwnerChanged,
				TargetFile:          "v41-reviewed-corporate-byoip.tsv",
				EntryKey:            "198.51.100.0/24|ExampleCorp",
				Prefix:              "198.51.100.0/24",
				ExpectedOwner:       "ExampleCorp LLC",
				ObservedOwner:       "Other Holder",
				SourceStatus:        "AVAILABLE",
				IndependentFamilies: []string{"RIR_REGISTRATION"},
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},
		{
			name: "1_owner_changed_unavailable_unknown",
			cand: Candidate{
				Class:         ClassRangeOwnerChanged,
				TargetFile:    "v41-reviewed-corporate-byoip.tsv",
				EntryKey:      "198.51.100.0/24|ExampleCorp",
				SourceStatus:  "TIMEOUT",
				ExpectedOwner: "ExampleCorp LLC",
				ObservedOwner: "Other Holder",
			},
			wantDisposition: DispositionUnknown,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},

		// 2. PREFIX_ORIGIN_MIGRATED
		{
			name: "2_prefix_origin_migrated_confirmed_auto_cleanup",
			cand: Candidate{
				Class:               ClassPrefixOriginMigrated,
				TargetFile:          "v41-reviewed-operator-prefixes.tsv",
				EntryKey:            "198.51.101.0/24|AS64501",
				ASN:                 64501,
				Prefix:              "198.51.101.0/24",
				OriginalRecord:      map[string]any{"country": "RU", "prefix": "198.51.101.0/24", "origin_asn": "AS64501"},
				SourceStatus:        "AVAILABLE",
				ObservedOrigins:     []uint32{13335},
				GlobalGuardASNs:     map[uint32]bool{13335: true},
				IndependentFamilies: []string{"RIS", "IPVERSE"},
				ConsecutiveChecks:   2,
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  true,
			wantActionType:  "REMOVE_STALE_RULE",
		},
		{
			name: "2_prefix_origin_migrated_moas_ambiguous_retain",
			cand: Candidate{
				Class:               ClassPrefixOriginMigrated,
				TargetFile:          "v41-reviewed-operator-prefixes.tsv",
				EntryKey:            "198.51.101.0/24|AS64501",
				ASN:                 64501,
				Prefix:              "198.51.101.0/24",
				SourceStatus:        "AVAILABLE",
				ObservedOrigins:     []uint32{64501, 64502},
				IndependentFamilies: []string{"RIS", "IPVERSE"},
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},
		{
			name: "2_prefix_origin_same_corporate_group_fresh",
			cand: Candidate{
				Class:                  ClassPrefixOriginMigrated,
				TargetFile:             "v41-reviewed-operator-prefixes.tsv",
				EntryKey:               "198.51.101.0/24|AS64501",
				ASN:                    64501,
				Prefix:                 "198.51.101.0/24",
				SourceStatus:           "AVAILABLE",
				ObservedOrigins:        []uint32{64509},
				SameCorporateGroupASNs: map[uint32]bool{64509: true},
				IndependentFamilies:    []string{"RIS", "IPVERSE"},
			},
			wantDisposition: DispositionFresh,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},

		// 3. BGP_ANNOUNCEMENTS_CEASED
		{
			name: "3_bgp_ceased_sustained_confirmed_auto_cleanup",
			cand: Candidate{
				Class:             ClassBGPAnnouncementsCeased,
				TargetFile:        "v41-reviewed-operator-prefixes.tsv",
				EntryKey:          "203.0.113.0/24|AS64510",
				ASN:               64510,
				Prefix:            "203.0.113.0/24",
				OriginalRecord:    map[string]any{"country": "RU", "prefix": "203.0.113.0/24", "origin_asn": "AS64510"},
				SourceStatus:      "AVAILABLE",
				UnannouncedDays:   95,
				ConsecutiveChecks: 4,
				IndependentRouting: &maintasn.IndependentRoutingStatus{
					SourceStatus:   "AVAILABLE",
					Active:         false,
					V4Prefixes:     0,
					V6Prefixes:     0,
					RISPeersSeeing: 0,
				},
				ZeroProtectedLoss: &trueVal,
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  true,
			wantActionType:  "REMOVE_STALE_RULE",
		},
		{
			name: "3_bgp_ceased_short_window_unconfirmed",
			cand: Candidate{
				Class:             ClassBGPAnnouncementsCeased,
				TargetFile:        "v41-reviewed-operator-prefixes.tsv",
				EntryKey:          "203.0.113.0/24|AS64510",
				ASN:               64510,
				Prefix:            "203.0.113.0/24",
				SourceStatus:      "AVAILABLE",
				UnannouncedDays:   14,
				ConsecutiveChecks: 2,
				IndependentRouting: &maintasn.IndependentRoutingStatus{
					SourceStatus: "AVAILABLE",
					Active:       false,
				},
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},
		{
			name: "3_bgp_ceased_independent_source_unavailable_unknown",
			cand: Candidate{
				Class:             ClassBGPAnnouncementsCeased,
				TargetFile:        "v41-reviewed-operator-prefixes.tsv",
				EntryKey:          "203.0.113.0/24|AS64510",
				ASN:               64510,
				SourceStatus:      "AVAILABLE",
				UnannouncedDays:   120,
				ConsecutiveChecks: 5,
				IndependentRouting: &maintasn.IndependentRoutingStatus{
					SourceStatus: "SOURCE_UNAVAILABLE",
				},
			},
			wantDisposition: DispositionUnknown,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},

		// 4. DEDICATED_TO_SHARED_HOSTING
		{
			name: "4_dedicated_to_shared_hosting_multi_source_confirmed",
			cand: Candidate{
				Class:          ClassDedicatedToSharedHosting,
				TargetFile:     "geoip_RU_company_asn_policy.tsv",
				EntryKey:       "AS64520",
				ASN:            64520,
				PolicyClass:    "CORE_CORPORATE",
				CompanyGroup:   "AcmeHost",
				OriginalRecord: map[string]any{"asn": "AS64520", "policy_class": "CORE_CORPORATE", "group": "AcmeHost"},
				SourceStatus:   "AVAILABLE",
				MixedHosting: &maintasn.MixedHostingInput{
					ASN:                 64520,
					GroupName:           "AcmeHost",
					PolicyClass:         "CORE_CORPORATE",
					SourceStatus:        "AVAILABLE",
					IndependentFamilies: []string{"RIR_REGISTRATION", "BGP_ROUTING", "PEERINGDB"},
					OrgName:             "Acme VPS Hosting and Colocation LLC",
					Holder:              "ACME-VPS-HOSTING",
					PeeringDBType:       "NSP",
					PeeringDBName:       "Acme Shared Hosting",
				},
				ZeroProtectedLoss: &trueVal,
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  false, // Reclassification, never whole-ASN deletion
			wantActionType:  "RECLASSIFY_POLICY_CLASS",
		},
		{
			name: "4_dedicated_to_shared_hosting_peeringdb_content_not_shared",
			cand: Candidate{
				Class:        ClassDedicatedToSharedHosting,
				TargetFile:   "geoip_RU_company_asn_policy.tsv",
				EntryKey:     "AS24638",
				ASN:          24638,
				PolicyClass:  "CORE_CORPORATE",
				CompanyGroup: "Rambler",
				SourceStatus: "AVAILABLE",
				MixedHosting: &maintasn.MixedHostingInput{
					ASN:                 24638,
					GroupName:           "Rambler",
					PolicyClass:         "CORE_CORPORATE",
					SourceStatus:        "AVAILABLE",
					IndependentFamilies: []string{"RIR_REGISTRATION", "PEERINGDB"},
					OrgName:             "Rambler Media Portal",
					PeeringDBType:       "Content",
					PeeringDBName:       "Rambler",
				},
			},
			wantDisposition: DispositionFresh,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},
		{
			name: "4_dedicated_to_shared_hosting_single_source_unconfirmed",
			cand: Candidate{
				Class:        ClassDedicatedToSharedHosting,
				TargetFile:   "geoip_RU_company_asn_policy.tsv",
				EntryKey:     "AS64521",
				ASN:          64521,
				PolicyClass:  "CORE_CORPORATE",
				SourceStatus: "AVAILABLE",
				MixedHosting: &maintasn.MixedHostingInput{
					ASN:                 64521,
					GroupName:           "SingleSrc",
					PolicyClass:         "CORE_CORPORATE",
					SourceStatus:        "AVAILABLE",
					IndependentFamilies: []string{"RIR_REGISTRATION"},
					OrgName:             "SingleSrc Cloud VPS",
				},
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},

		// 5. STALE_OPERATOR_EXCLUSION
		{
			name: "5_stale_operator_exclusion_returned_regional_confirmed",
			cand: Candidate{
				Class:               ClassStaleOperatorExclusion,
				TargetFile:          "v41-regional-admission-exclusions.tsv",
				EntryKey:            "192.0.2.0/24|AS64530",
				ASN:                 64530,
				Prefix:              "192.0.2.0/24",
				OriginalRecord:      map[string]any{"prefix": "192.0.2.0/24", "origin_asn": "AS64530", "delegated_country": "RU", "assignment_country": "NL"},
				SourceStatus:        "AVAILABLE",
				RDAPCountry:         "RU",
				GeofeedCountry:      "RU",
				IndependentFamilies: []string{"RDAP", "GEOFEED"},
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  true,
			wantActionType:  "REMOVE_STALE_RULE",
		},
		{
			name: "5_stale_operator_exclusion_conflicting_rdap_geofeed_retain",
			cand: Candidate{
				Class:               ClassStaleOperatorExclusion,
				TargetFile:          "v41-regional-admission-exclusions.tsv",
				EntryKey:            "192.0.2.0/24|AS64530",
				ASN:                 64530,
				Prefix:              "192.0.2.0/24",
				SourceStatus:        "AVAILABLE",
				RDAPCountry:         "RU",
				GeofeedCountry:      "DE",
				IndependentFamilies: []string{"RDAP", "GEOFEED"},
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},

		// 6. OBSOLETE_STATIC_OVERRIDE
		{
			name: "6_obsolete_static_override_confirmed_zero_delta",
			cand: Candidate{
				Class:             ClassObsoleteStaticOverride,
				TargetFile:        "v41-static-overrides.tsv",
				EntryKey:          "198.51.105.0/24|AS64540",
				ASN:               64540,
				Prefix:            "198.51.105.0/24",
				OriginalRecord:    map[string]any{"cidr": "198.51.105.0/24", "asn": "AS64540"},
				SourceStatus:      "AVAILABLE",
				InCompanyRegistry: true,
				FixedInputCovered: &trueVal,
				BGPLossResilient:  &trueVal,
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  true,
			wantActionType:  "REMOVE_STALE_RULE",
		},
		{
			name: "6_obsolete_static_override_missing_bgp_loss_resilience_retain",
			cand: Candidate{
				Class:             ClassObsoleteStaticOverride,
				TargetFile:        "v41-static-overrides.tsv",
				EntryKey:          "198.51.105.0/24|AS64540",
				ASN:               64540,
				Prefix:            "198.51.105.0/24",
				SourceStatus:      "AVAILABLE",
				InCompanyRegistry: true,
				FixedInputCovered: &trueVal,
				BGPLossResilient:  &falseVal,
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},
		{
			name: "6_static_override_non_regional_fresh",
			cand: Candidate{
				Class:             ClassObsoleteStaticOverride,
				TargetFile:        "v41-static-overrides.tsv",
				EntryKey:          "2a14:48c6::/48|AS212066",
				ASN:               212066,
				Prefix:            "2a14:48c6::/48",
				SourceStatus:      "AVAILABLE",
				ObservedCountry:   "TR",
				InCompanyRegistry: true,
				FixedInputCovered: &falseVal,
				BGPLossResilient:  &falseVal,
			},
			wantDisposition: DispositionFresh,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},

		// 7. ERRONEOUS_OR_STALE_BLOCK
		{
			name: "7_erroneous_non_mandatory_unreachable_block_confirmed_reachable",
			cand: Candidate{
				Class:          ClassErroneousOrStaleBlock,
				TargetFile:     "v41-reviewed-unreachable.tsv",
				EntryKey:       "198.51.110.0/24|IP_LAYER_BLOCK",
				Prefix:         "198.51.110.0/24",
				OriginalRecord: map[string]any{"cidr": "198.51.110.0/24", "kind": "IP_LAYER_BLOCK"},
				SourceStatus:   "AVAILABLE",
				Reachability: &reachability.TargetAssessment{
					Verdict:                reachability.VerdictReachable,
					ExactEndpointConfirmed: true,
					IndependentRUASNCount:  3,
					IndependentRUASNs:      []uint32{12389, 8359, 31133},
				},
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  true,
			wantActionType:  "REMOVE_STALE_RULE",
		},
		{
			name: "7_erroneous_block_operator_divergence_unconfirmed",
			cand: Candidate{
				Class:        ClassErroneousOrStaleBlock,
				TargetFile:   "v41-reviewed-unreachable.tsv",
				EntryKey:     "198.51.110.0/24|IP_LAYER_BLOCK",
				Prefix:       "198.51.110.0/24",
				SourceStatus: "AVAILABLE",
				Reachability: &reachability.TargetAssessment{
					Verdict:               reachability.VerdictOperatorDivergence,
					IndependentRUASNCount: 2,
				},
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},
		{
			name: "7_erroneous_block_reachability_unknown",
			cand: Candidate{
				Class:        ClassErroneousOrStaleBlock,
				TargetFile:   "v41-reviewed-unreachable.tsv",
				EntryKey:     "198.51.110.0/24|IP_LAYER_BLOCK",
				Prefix:       "198.51.110.0/24",
				SourceStatus: "AVAILABLE",
				Reachability: &reachability.TargetAssessment{
					Verdict: reachability.VerdictUnknown,
				},
			},
			wantDisposition: DispositionUnknown,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},

		// 8. DUPLICATE_RULE
		{
			name: "8_duplicate_subsumed_rule_confirmed_auto_cleanup",
			cand: Candidate{
				Class:          ClassDuplicateRule,
				TargetFile:     "v41-reviewed-operator-prefixes.tsv",
				EntryKey:       "198.51.100.128/25|AS64550",
				ASN:            64550,
				Prefix:         "198.51.100.128/25",
				OriginalRecord: map[string]any{"country": "RU", "prefix": "198.51.100.128/25", "origin_asn": "AS64550"},
				SourceStatus:   "AVAILABLE",
				Duplicate: &DuplicateRuleEvidence{
					CoveringEntryKey: "198.51.100.0/24|AS64550",
					CoveringPrefix:   "198.51.100.0/24",
					CoveringASN:      64550,
					SameSemantics:    true,
				},
			},
			wantDisposition: DispositionAutoCleanup,
			wantConfirmed:   true,
			wantAutoDelete:  true,
			wantActionType:  "REMOVE_STALE_RULE",
		},
		{
			name: "8_duplicate_different_semantics_unconfirmed",
			cand: Candidate{
				Class:        ClassDuplicateRule,
				TargetFile:   "v41-reviewed-operator-prefixes.tsv",
				EntryKey:     "198.51.100.128/25|AS64551",
				ASN:          64551,
				Prefix:       "198.51.100.128/25",
				SourceStatus: "AVAILABLE",
				Duplicate: &DuplicateRuleEvidence{
					CoveringEntryKey: "198.51.100.0/24|AS64550",
					CoveringPrefix:   "198.51.100.0/24",
					CoveringASN:      64550,
					SameSemantics:    false,
				},
			},
			wantDisposition: DispositionRetainUnconfirmed,
			wantConfirmed:   false,
			wantAutoDelete:  false,
		},
	}

	coveredClasses := map[StalenessClass]bool{}
	for _, tc := range tests {
		coveredClasses[tc.cand.Class] = true
		t.Run(tc.name, func(t *testing.T) {
			f := EvaluateCandidate(tc.cand, now)
			if f.Disposition != tc.wantDisposition {
				t.Fatalf("disposition = %s, want %s (reason=%s)", f.Disposition, tc.wantDisposition, f.Reason)
			}
			if f.ConfirmedStale != tc.wantConfirmed {
				t.Fatalf("confirmed_stale = %t, want %t", f.ConfirmedStale, tc.wantConfirmed)
			}
			if f.AutoDelete != tc.wantAutoDelete {
				t.Fatalf("auto_delete = %t, want %t", f.AutoDelete, tc.wantAutoDelete)
			}
			if f.MandatoryHard != tc.wantMandatoryHard {
				t.Fatalf("mandatory_hard = %t, want %t", f.MandatoryHard, tc.wantMandatoryHard)
			}
			if f.EvidenceFingerprint == "" {
				t.Fatal("expected non-empty evidence_fingerprint")
			}
			if tc.wantActionType != "" {
				if f.ProposedAction == nil {
					t.Fatalf("expected proposed_action %s, got nil", tc.wantActionType)
				}
				if got := f.ProposedAction["action_type"]; got != tc.wantActionType {
					t.Fatalf("action_type = %v, want %s", got, tc.wantActionType)
				}
			} else if f.ProposedAction != nil {
				t.Fatalf("expected nil proposed_action, got %v", f.ProposedAction)
			}
		})
	}

	if len(AllStalenessClasses) != 8 {
		t.Fatalf("expected 8 staleness classes, got %d", len(AllStalenessClasses))
	}
	for _, cls := range AllStalenessClasses {
		if !coveredClasses[cls] {
			t.Errorf("staleness class %s was not exercised in table-driven tests", cls)
		}
	}
}

func TestCIDRSubtractionAndPrefixSplitting(t *testing.T) {
	tests := []struct {
		name           string
		allowed        string
		disallowed     []string
		wantOverlap    OverlapKind
		wantRetained   []string
		wantRemoved    []string
		wantRetainedV4 string
		wantRetainedV6 string
	}{
		{
			name:           "ipv4_partial_middle_hole",
			allowed:        "198.51.100.0/22",
			disallowed:     []string{"198.51.101.0/24"},
			wantOverlap:    OverlapPartial,
			wantRetained:   []string{"198.51.100.0/24", "198.51.102.0/23"},
			wantRemoved:    []string{"198.51.101.0/24"},
			wantRetainedV4: "768",
			wantRetainedV6: "0",
		},
		{
			name:           "ipv4_partial_multiple_disjoint_holes",
			allowed:        "198.51.100.0/24",
			disallowed:     []string{"198.51.100.0/26", "198.51.100.192/26"},
			wantOverlap:    OverlapPartial,
			wantRetained:   []string{"198.51.100.64/26", "198.51.100.128/26"},
			wantRemoved:    []string{"198.51.100.0/26", "198.51.100.192/26"},
			wantRetainedV4: "128",
			wantRetainedV6: "0",
		},
		{
			name:           "ipv6_partial_middle_hole",
			allowed:        "2001:db8:100::/46",
			disallowed:     []string{"2001:db8:101::/48"},
			wantOverlap:    OverlapPartial,
			wantRetained:   []string{"2001:db8:100::/48", "2001:db8:102::/47"},
			wantRemoved:    []string{"2001:db8:101::/48"},
			wantRetainedV4: "0",
			wantRetainedV6: "3626777458843887524118528", // 3 * 2^80
		},
		{
			name:           "ipv6_partial_edge_subprefix",
			allowed:        "2001:db8:200::/48",
			disallowed:     []string{"2001:db8:200::/49"},
			wantOverlap:    OverlapPartial,
			wantRetained:   []string{"2001:db8:200:8000::/49"},
			wantRemoved:    []string{"2001:db8:200::/49"},
			wantRetainedV4: "0",
			wantRetainedV6: "604462909807314587353088", // 2^79
		},
		{
			name:           "ipv4_full_overlap",
			allowed:        "198.51.100.0/24",
			disallowed:     []string{"198.51.100.0/22"},
			wantOverlap:    OverlapFull,
			wantRetained:   []string{},
			wantRemoved:    []string{"198.51.100.0/24"},
			wantRetainedV4: "0",
			wantRetainedV6: "0",
		},
		{
			name:           "cross_family_no_overlap",
			allowed:        "198.51.100.0/24",
			disallowed:     []string{"2001:db8:100::/48"},
			wantOverlap:    OverlapNone,
			wantRetained:   []string{"198.51.100.0/24"},
			wantRemoved:    []string{},
			wantRetainedV4: "256",
			wantRetainedV6: "0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := SubtractPrefix(tc.allowed, tc.disallowed)
			if err != nil {
				t.Fatalf("SubtractPrefix(%s, %v) failed: %v", tc.allowed, tc.disallowed, err)
			}
			if res.OverlapKind != tc.wantOverlap {
				t.Fatalf("overlap = %s, want %s", res.OverlapKind, tc.wantOverlap)
			}
			if !slices.Equal(res.RetainedCIDRs, tc.wantRetained) {
				t.Fatalf("retained = %v, want %v", res.RetainedCIDRs, tc.wantRetained)
			}
			if !slices.Equal(res.RemovedCIDRs, tc.wantRemoved) {
				t.Fatalf("removed = %v, want %v", res.RemovedCIDRs, tc.wantRemoved)
			}
			if res.RetainedV4IPs != tc.wantRetainedV4 || res.RetainedV6IPs != tc.wantRetainedV6 {
				t.Fatalf("counts v4/v6 = %s/%s, want %s/%s", res.RetainedV4IPs, res.RetainedV6IPs, tc.wantRetainedV4, tc.wantRetainedV6)
			}
			if !res.PartitionExact || res.DisallowedLeak {
				t.Fatalf("partition invariant violated: exact=%t leak=%t", res.PartitionExact, res.DisallowedLeak)
			}
		})
	}

	// Verify partial-overlap prefix splitting through detectors for IPv4 & IPv6.
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name           string
		cand           Candidate
		wantActionType string
		wantRetained   []string
	}{
		{
			name: "static_override_ipv4_partial_split",
			cand: Candidate{
				Class:                 ClassObsoleteStaticOverride,
				TargetFile:            "v41-static-overrides.tsv",
				EntryKey:              "198.51.100.0/22|AS64560",
				ASN:                   64560,
				Prefix:                "198.51.100.0/22",
				OriginalRecord:        map[string]any{"cidr": "198.51.100.0/22", "asn": "AS64560", "reason": "Static route", "added_date": "2026-11-16", "review_after": "2027-02-16"},
				SourceStatus:          "AVAILABLE",
				DisallowedSubprefixes: []string{"198.51.101.0/24"},
			},
			wantActionType: "ADJUST_STATIC_OVERRIDE",
			wantRetained:   []string{"198.51.100.0/24", "198.51.102.0/23"},
		},
		{
			name: "operator_prefix_ipv6_partial_migration_split",
			cand: Candidate{
				Class:                 ClassPrefixOriginMigrated,
				TargetFile:            "v41-reviewed-operator-prefixes.tsv",
				EntryKey:              "2001:db8:100::/46|AS64561",
				ASN:                   64561,
				Prefix:                "2001:db8:100::/46",
				OriginalRecord:        map[string]any{"country": "RU", "prefix": "2001:db8:100::/46", "origin_asn": "AS64561"},
				SourceStatus:          "AVAILABLE",
				ObservedOrigins:       []uint32{64599},
				IndependentFamilies:   []string{"RIS", "IPVERSE"},
				DisallowedSubprefixes: []string{"2001:db8:101::/48"},
			},
			wantActionType: "UPDATE_VERIFIED_PREFIXES",
			wantRetained:   []string{"2001:db8:100::/48", "2001:db8:102::/47"},
		},
		{
			name: "overlay_partial_exclusion_split",
			cand: Candidate{
				Class:                 ClassRangeOwnerChanged,
				TargetFile:            "v42-verified-service-overlay.tsv",
				EntryKey:              "AS200449",
				ASN:                   200449,
				Prefix:                "198.51.100.0/22",
				OriginalRecord:        map[string]any{"asn": "AS200449", "excluded_prefixes": "-"},
				ExpectedOwner:         "Qrator",
				ObservedOwner:         "OtherOrg",
				SourceStatus:          "AVAILABLE",
				IndependentFamilies:   []string{"RIR_REGISTRATION", "BGP_ROUTING"},
				DisallowedSubprefixes: []string{"198.51.101.0/24"},
			},
			wantActionType: "UPDATE_OVERLAY_EXCLUSIONS",
			wantRetained:   []string{"198.51.100.0/24", "198.51.102.0/23"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := EvaluateCandidate(tc.cand, now)
			if f.Disposition != DispositionSplitPrefix {
				t.Fatalf("disposition = %s, want %s (reason=%s)", f.Disposition, DispositionSplitPrefix, f.Reason)
			}
			if f.AutoDelete {
				t.Fatal("partial overlap must never set auto_delete=true on the whole prefix")
			}
			if f.Split == nil || !slices.Equal(f.Split.RetainedCIDRs, tc.wantRetained) {
				t.Fatalf("retained = %+v, want %v", f.Split, tc.wantRetained)
			}
			if f.ProposedAction == nil || f.ProposedAction["action_type"] != tc.wantActionType {
				t.Fatalf("action = %v, want %s", f.ProposedAction, tc.wantActionType)
			}
		})
	}
}

func TestMandatoryHardExclusionsNeverAutoDeleted(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	trueVal := true

	tests := []struct {
		name string
		cand Candidate
	}{
		{
			name: "rkn_record_absent_from_verified_snapshot",
			cand: Candidate{
				Class:                 ClassErroneousOrStaleBlock,
				TargetFile:            "v41-reviewed-rkn-ip-records.tsv",
				EntryKey:              "2.57.184.180/32",
				Prefix:                "2.57.184.180/32",
				OriginalRecord:        map[string]any{"CIDR": "2.57.184.180/32", "KIND": "DIRECT_IP_OR_SUBNET"},
				SourceStatus:          "AVAILABLE",
				AbsentFromRKNSnapshot: true,
				RKNSnapshotVerified:   true,
				EvidenceSources:       []string{"rkn_snapshot_v3"},
			},
		},
		{
			name: "rkn_record_reachable_across_independent_ru_asns",
			cand: Candidate{
				Class:          ClassErroneousOrStaleBlock,
				TargetFile:     "v41-reviewed-rkn-ip-records.tsv",
				EntryKey:       "5.45.82.43/32",
				Prefix:         "5.45.82.43/32",
				OriginalRecord: map[string]any{"CIDR": "5.45.82.43/32"},
				SourceStatus:   "AVAILABLE",
				Reachability: &reachability.TargetAssessment{
					Verdict:                reachability.VerdictReachable,
					ExactEndpointConfirmed: true,
					IndependentRUASNCount:  4,
					IndependentRUASNs:      []uint32{12389, 8359, 31133, 3216},
				},
			},
		},
		{
			name: "telegram_official_cidr_flagged_stale",
			cand: Candidate{
				Class:        ClassErroneousOrStaleBlock,
				TargetFile:   "v41-telegram-official-cidrs.txt",
				EntryKey:     "91.108.4.0/22",
				Prefix:       "91.108.4.0/22",
				SourceStatus: "AVAILABLE",
				Reachability: &reachability.TargetAssessment{
					Verdict:                reachability.VerdictReachable,
					ExactEndpointConfirmed: true,
					IndependentRUASNCount:  3,
				},
			},
		},
		{
			name: "global_infrastructure_asn_flagged_owner_changed",
			cand: Candidate{
				Class:               ClassRangeOwnerChanged,
				TargetFile:          "v41-global-infrastructure-asns.tsv",
				EntryKey:            "AS13335",
				ASN:                 13335,
				ExpectedOwner:       "Cloudflare Inc.",
				ObservedOwner:       "Renamed Cloudflare",
				SourceStatus:        "AVAILABLE",
				IndependentFamilies: []string{"RIR_REGISTRATION", "BGP_ROUTING"},
				ZeroProtectedLoss:   &trueVal,
			},
		},
		{
			name: "private_category_duplicate_never_auto_deleted",
			cand: Candidate{
				Class:        ClassDuplicateRule,
				TargetFile:   "v41-static-overrides.tsv",
				EntryKey:     "10.0.0.0/24",
				Category:     "PRIVATE",
				Prefix:       "10.0.0.0/24",
				SourceStatus: "AVAILABLE",
				Duplicate: &DuplicateRuleEvidence{
					CoveringEntryKey: "10.0.0.0/8",
					CoveringPrefix:   "10.0.0.0/8",
					SameSemantics:    true,
				},
			},
		},
		{
			name: "explicit_mandatory_hard_flag_with_partial_overlap",
			cand: Candidate{
				Class:                  ClassObsoleteStaticOverride,
				TargetFile:             "v41-static-overrides.tsv",
				EntryKey:               "198.51.100.0/22|AS64570",
				MandatoryHardExclusion: true,
				Prefix:                 "198.51.100.0/22",
				SourceStatus:           "AVAILABLE",
				DisallowedSubprefixes:  []string{"198.51.101.0/24"},
			},
		},
	}

	cands := make([]Candidate, 0, len(tests))
	for _, tc := range tests {
		cands = append(cands, tc.cand)
		t.Run(tc.name, func(t *testing.T) {
			f := EvaluateCandidate(tc.cand, now)
			if !f.MandatoryHard {
				t.Fatal("expected mandatory_hard_exclusion=true")
			}
			if f.Disposition != DispositionOwnerReview {
				t.Fatalf("disposition = %s, want %s", f.Disposition, DispositionOwnerReview)
			}
			if f.AutoDelete {
				t.Fatal("mandatory hard exclusion MUST NEVER set auto_delete=true")
			}
			if f.ProposedAction != nil {
				t.Fatalf("mandatory hard exclusion MUST NEVER emit an automated cleanup action, got %v", f.ProposedAction)
			}
			if f.OwnerReview == nil {
				t.Fatal("expected non-nil OwnerReviewPacket with collected evidence")
			}
			if f.OwnerReview.ProtectionReason != "mandatory_hard_exclusion_never_auto_deleted" {
				t.Fatalf("protection_reason = %q", f.OwnerReview.ProtectionReason)
			}
			if f.OwnerReview.RecommendedAction != "OWNER_REVIEW_MANDATORY_HARD_EXCLUSION" {
				t.Fatalf("recommended_action = %q", f.OwnerReview.RecommendedAction)
			}
			if len(f.OwnerReview.Evidence) == 0 || f.OwnerReview.EvidenceFingerprint == "" || f.OwnerReview.ReviewID == "" {
				t.Fatalf("owner review packet missing evidence/fingerprint/id: %+v", f.OwnerReview)
			}
		})
	}

	plan := BuildCleanupPlan(cands, nil, now)
	if len(plan.ProposedActions) != 0 {
		t.Fatalf("expected 0 automated cleanup actions for mandatory hard exclusions, got %d", len(plan.ProposedActions))
	}
	if len(plan.OwnerReviews) != len(tests) {
		t.Fatalf("expected %d owner review packets, got %d", len(tests), len(plan.OwnerReviews))
	}
}

func TestVerifyCleanupInvariantsAndFailClosed(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	trueVal := true

	cleanCand := Candidate{
		Class:             ClassObsoleteStaticOverride,
		TargetFile:        "v41-static-overrides.tsv",
		EntryKey:          "198.51.100.0/24|AS64580",
		ASN:               64580,
		Prefix:            "198.51.100.0/24",
		OriginalRecord:    map[string]any{"cidr": "198.51.100.0/24", "asn": "AS64580"},
		SourceStatus:      "AVAILABLE",
		InCompanyRegistry: true,
		FixedInputCovered: &trueVal,
		BGPLossResilient:  &trueVal,
	}

	tests := []struct {
		name             string
		snap             CoverageSnapshot
		wantPassed       bool
		wantViolationSub string
	}{
		{
			name: "zero_loss_and_disjoint_invariants_pass",
			snap: CoverageSnapshot{
				BeforeRU:           mustSpace(t, "198.51.100.0/24", "2001:db8:100::/48"),
				AfterRU:            mustSpace(t, "198.51.100.0/24", "2001:db8:100::/48"),
				BeforeProtected:    mustSpace(t, "198.51.100.0/24", "2001:db8:100::/48"),
				PrivateSpace:       mustSpace(t, "10.0.0.0/8", "fc00::/7"),
				MandatoryHardSpace: mustSpace(t, "91.108.4.0/22", "2.57.184.180/32"),
			},
			wantPassed: true,
		},
		{
			name: "unexplained_protected_coverage_loss_fails_closed",
			snap: CoverageSnapshot{
				BeforeRU:           mustSpace(t, "198.51.100.0/23"),
				AfterRU:            mustSpace(t, "198.51.100.0/24"),
				BeforeProtected:    mustSpace(t, "198.51.100.0/23"),
				PrivateSpace:       mustSpace(t, "10.0.0.0/8"),
				MandatoryHardSpace: mustSpace(t, "91.108.4.0/22"),
			},
			wantPassed:       false,
			wantViolationSub: "unexplained_protected_coverage_loss",
		},
		{
			name: "ru_intersects_private_fails_closed",
			snap: CoverageSnapshot{
				BeforeRU:             mustSpace(t, "198.51.100.0/24"),
				AfterRU:              mustSpace(t, "198.51.100.0/24", "10.0.0.0/24"),
				BeforeProtected:      mustSpace(t, "198.51.100.0/24"),
				PrivateSpace:         mustSpace(t, "10.0.0.0/8"),
				MandatoryHardSpace:   mustSpace(t, "91.108.4.0/22"),
				ExpectedRestorations: mustSpace(t, "10.0.0.0/24"),
			},
			wantPassed:       false,
			wantViolationSub: "ru_intersects_private",
		},
		{
			name: "ru_intersects_mandatory_hard_fails_closed",
			snap: CoverageSnapshot{
				BeforeRU:             mustSpace(t, "198.51.100.0/24"),
				AfterRU:              mustSpace(t, "198.51.100.0/24", "91.108.4.0/24"),
				BeforeProtected:      mustSpace(t, "198.51.100.0/24"),
				PrivateSpace:         mustSpace(t, "10.0.0.0/8"),
				MandatoryHardSpace:   mustSpace(t, "91.108.4.0/22"),
				ExpectedRestorations: mustSpace(t, "91.108.4.0/24"),
			},
			wantPassed:       false,
			wantViolationSub: "ru_intersects_mandatory_hard_exclusions",
		},
		{
			name: "unexpected_direct_expansion_fails_closed",
			snap: CoverageSnapshot{
				BeforeRU:           mustSpace(t, "198.51.100.0/24"),
				AfterRU:            mustSpace(t, "198.51.100.0/24", "203.0.113.0/24"),
				BeforeProtected:    mustSpace(t, "198.51.100.0/24"),
				PrivateSpace:       mustSpace(t, "10.0.0.0/8"),
				MandatoryHardSpace: mustSpace(t, "91.108.4.0/22"),
			},
			wantPassed:       false,
			wantViolationSub: "unexpected_direct_expansion",
		},
		{
			name: "confirmed_restoration_of_erroneous_block_passes",
			snap: CoverageSnapshot{
				BeforeRU:             mustSpace(t, "198.51.100.0/24"),
				AfterRU:              mustSpace(t, "198.51.100.0/24", "198.51.110.0/24"),
				BeforeProtected:      mustSpace(t, "198.51.100.0/24"),
				PrivateSpace:         mustSpace(t, "10.0.0.0/8"),
				MandatoryHardSpace:   mustSpace(t, "91.108.4.0/22"),
				ExpectedRestorations: mustSpace(t, "198.51.110.0/24"),
			},
			wantPassed: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snapCopy := tc.snap
			plan := BuildCleanupPlan([]Candidate{cleanCand}, &snapCopy, now)
			if plan.Invariants == nil {
				t.Fatal("expected non-nil invariants result")
			}
			if plan.Invariants.Passed != tc.wantPassed {
				t.Fatalf("invariants.passed = %t, want %t (violations=%v)", plan.Invariants.Passed, tc.wantPassed, plan.Invariants.Violations)
			}
			if plan.Approved != tc.wantPassed {
				t.Fatalf("plan.approved = %t, want %t", plan.Approved, tc.wantPassed)
			}
			if tc.wantPassed {
				if len(plan.ProposedActions) != 1 {
					t.Fatalf("expected 1 approved action, got %d", len(plan.ProposedActions))
				}
			} else {
				if len(plan.ProposedActions) != 0 {
					t.Fatalf("expected fail-closed 0 proposed actions on invariant violation, got %d", len(plan.ProposedActions))
				}
				if tc.wantViolationSub != "" && !containsSubstring(plan.BlockedReason, tc.wantViolationSub) {
					t.Fatalf("blocked_reason = %q, want substring %q", plan.BlockedReason, tc.wantViolationSub)
				}
			}
		})
	}
}

func TestCleanupMetricsUnknownTracking(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	cands := []Candidate{
		{
			Class:        ClassRangeOwnerChanged,
			TargetFile:   "v41-reviewed-corporate-byoip.tsv",
			EntryKey:     "unknown-1",
			SourceStatus: "SOURCE_UNAVAILABLE",
		},
		{
			Class:         ClassRangeOwnerChanged,
			TargetFile:    "v41-reviewed-corporate-byoip.tsv",
			EntryKey:      "fresh-1",
			ExpectedOwner: "SameCorp",
			ObservedOwner: "SameCorp",
			SourceStatus:  "AVAILABLE",
		},
		{
			Class:                 ClassErroneousOrStaleBlock,
			TargetFile:            "v41-reviewed-rkn-ip-records.tsv",
			EntryKey:              "2.57.184.180/32",
			Prefix:                "2.57.184.180/32",
			SourceStatus:          "AVAILABLE",
			AbsentFromRKNSnapshot: true,
			RKNSnapshotVerified:   true,
		},
	}

	plan := BuildCleanupPlan(cands, nil, now)
	m := plan.Metrics
	if m.SampleSize != 3 || m.UnknownCount != 1 || m.KnownObservations != 2 {
		t.Fatalf("unexpected sample/unknown counts: %+v", m)
	}
	if m.ObservationComplete {
		t.Fatal("observation_complete must be false when unknown_count > 0")
	}
	if m.FreshCount != 1 || m.OwnerReviewCount != 1 || m.AutoCleanupCount != 0 {
		t.Fatalf("unexpected disposition counts: %+v", m)
	}
	if !m.Informational.InformationalOnly {
		t.Fatal("expected informational_only=true for IP/CIDR/ASN volume metrics")
	}
}

func TestScanRegistryDuplicatesAndRKNFreshness(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// Includes a broader different-ASN /23 covering a /24 and /25 of AS64500,
	// an exact duplicate /24 of AS64500, and a different-ASN /25 overlap.
	files := map[string]string{
		"v41-reviewed-operator-prefixes.tsv": "country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url\n" +
			"RU\t198.51.100.0/23\tAS64501\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/198.51.100.0/23\n" +
			"RU\t198.51.100.0/24\tAS64500\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/198.51.100.0/24\n" +
			"RU\t198.51.100.0/24\tAS64500\t2026-11-14\t2027-02-12\thttps://rdap.db.ripe.net/ip/198.51.100.0/24\n" +
			"RU\t198.51.100.128/25\tAS64500\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/198.51.100.128/25\n" +
			"RU\t198.51.100.0/25\tAS64502\t2026-11-13\t2027-02-11\thttps://rdap.db.ripe.net/ip/198.51.100.0/25\n",
		"v41-reviewed-rkn-ip-records.tsv": "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n" +
			"203.0.113.0/24\tDIRECT_IP_OR_SUBNET\t2026-12-31\thttps://registry.ctreserve.de/api/v3/snapshot/\n" +
			"203.0.113.10/32\tDIRECT_IP_OR_SUBNET\t2026-12-31\thttps://registry.ctreserve.de/api/v3/snapshot/\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cands, err := ScanRegistryDuplicates(dir, now)
	if err != nil {
		t.Fatalf("ScanRegistryDuplicates: %v", err)
	}
	rknCands := CandidatesFromRKNFreshness(map[string]any{
		"snapshot_checked":     true,
		"snapshot_error":       "",
		"unblocked_candidates": []any{"2.57.184.180/32"},
	}, now)
	cands = append(cands, rknCands...)

	plan := BuildCleanupPlan(cands, nil, now)
	// Exact duplicate 198.51.100.0/24|AS64500 + subsumed 198.51.100.128/25|AS64500 (found despite broader /23 AS64501).
	if plan.Metrics.AutoCleanupCount != 2 {
		t.Fatalf("expected 2 auto-cleanup duplicates (exact + same-ASN subsumption), got %d (findings=%+v)", plan.Metrics.AutoCleanupCount, plan.Findings)
	}
	// Different-semantics overlaps (AS64502 under AS64501/AS64500) must NOT be emitted as duplicate candidates.
	if plan.Metrics.RetainedCount != 0 {
		t.Fatalf("expected 0 different-semantics candidates, got %d (findings=%+v)", plan.Metrics.RetainedCount, plan.Findings)
	}
	if plan.Metrics.OwnerReviewCount != 2 {
		t.Fatalf("expected 2 mandatory hard exclusion owner reviews (RKN duplicate + RKN unblocked), got %d", plan.Metrics.OwnerReviewCount)
	}
	foundExact, foundSubsumed := false, false
	for _, f := range plan.Findings {
		if f.EntryKey == "198.51.100.0/24|AS64500" && f.Disposition == DispositionAutoCleanup {
			foundExact = true
			if f.Evidence["exact_duplicate"] != true || f.Evidence["strict_subsumption"] != false {
				t.Fatalf("exact duplicate must have exact_duplicate=true and strict_subsumption=false, got %v", f.Evidence)
			}
		}
		if f.EntryKey == "198.51.100.128/25|AS64500" && f.Disposition == DispositionAutoCleanup {
			foundSubsumed = true
			if f.Evidence["exact_duplicate"] != false || f.Evidence["strict_subsumption"] != true {
				t.Fatalf("strictly subsumed duplicate must have exact_duplicate=false and strict_subsumption=true, got %v", f.Evidence)
			}
		}
	}
	if !foundExact || !foundSubsumed {
		t.Fatalf("missing expected exact (%t) or subsumed (%t) duplicate findings: %+v", foundExact, foundSubsumed, plan.Findings)
	}
	for _, act := range plan.ProposedActions {
		if act["target_file"] == "v41-reviewed-rkn-ip-records.tsv" {
			t.Fatalf("mandatory hard exclusion file must never appear in proposed_actions: %v", act)
		}
	}
}

func TestCheckPrefixSubsumptionExactVsStrict(t *testing.T) {
	exact, subsumed, err := CheckPrefixSubsumption("198.51.100.0/24", "198.51.100.0/24")
	if err != nil || !exact || subsumed {
		t.Fatalf("exact match: got exact=%t subsumed=%t err=%v, want true/false/nil", exact, subsumed, err)
	}
	exact, subsumed, err = CheckPrefixSubsumption("198.51.100.128/25", "198.51.100.0/24")
	if err != nil || exact || !subsumed {
		t.Fatalf("strict subsumption: got exact=%t subsumed=%t err=%v, want false/true/nil", exact, subsumed, err)
	}
}

func TestBuildSplitActionDoesNotHardcodeUnverifiedChecks(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	trueVal := true

	// 1. Unverified static override partial split must not set PASS/ZERO checks.
	unverifiedOverride := EvaluateCandidate(Candidate{
		Class:                 ClassObsoleteStaticOverride,
		TargetFile:            "v41-static-overrides.tsv",
		EntryKey:              "198.51.100.0/22|AS64560",
		ASN:                   64560,
		Prefix:                "198.51.100.0/22",
		OriginalRecord:        map[string]any{"cidr": "198.51.100.0/22", "asn": "AS64560"},
		SourceStatus:          "AVAILABLE",
		DisallowedSubprefixes: []string{"198.51.101.0/24"},
	}, now)
	if unverifiedOverride.Disposition != DispositionSplitPrefix || unverifiedOverride.ProposedAction == nil {
		t.Fatalf("expected split finding, got %+v", unverifiedOverride)
	}
	checks, _ := unverifiedOverride.ProposedAction["mandatory_check_results"].(map[string]any)
	for _, key := range []string{"fixed_input_comparison", "bgp_loss_resilient", "coverage_delta", "coverage_delta_verified", "protected_coverage_lost"} {
		if _, exists := checks[key]; exists {
			t.Fatalf("unverified static override split must not fabricate %q in mandatory_check_results: %v", key, checks)
		}
	}

	// 2. Verified static override partial split populates only confirmed checks.
	verifiedOverride := EvaluateCandidate(Candidate{
		Class:                 ClassObsoleteStaticOverride,
		TargetFile:            "v41-static-overrides.tsv",
		EntryKey:              "198.51.100.0/22|AS64560",
		ASN:                   64560,
		Prefix:                "198.51.100.0/22",
		OriginalRecord:        map[string]any{"cidr": "198.51.100.0/22", "asn": "AS64560"},
		SourceStatus:          "AVAILABLE",
		FixedInputCovered:     &trueVal,
		BGPLossResilient:      &trueVal,
		ZeroProtectedLoss:     &trueVal,
		DisallowedSubprefixes: []string{"198.51.101.0/24"},
	}, now)
	vChecks, _ := verifiedOverride.ProposedAction["mandatory_check_results"].(map[string]any)
	if vChecks["fixed_input_comparison"] != "PASS" || vChecks["bgp_loss_resilient"] != "PASS" || vChecks["coverage_delta"] != "ZERO" || vChecks["protected_coverage_lost"] != 0 {
		t.Fatalf("verified static override split missing expected checks: %v", vChecks)
	}

	// 3. Unverified operator prefix split must not set coverage_delta_verified/fixed_input_comparison.
	unverifiedPrefix := EvaluateCandidate(Candidate{
		Class:                 ClassPrefixOriginMigrated,
		TargetFile:            "v41-reviewed-operator-prefixes.tsv",
		EntryKey:              "2001:db8:100::/46|AS64561",
		ASN:                   64561,
		Prefix:                "2001:db8:100::/46",
		OriginalRecord:        map[string]any{"country": "RU", "prefix": "2001:db8:100::/46", "origin_asn": "AS64561"},
		SourceStatus:          "AVAILABLE",
		ObservedOrigins:       []uint32{64599},
		IndependentFamilies:   []string{"RIS", "IPVERSE"},
		DisallowedSubprefixes: []string{"2001:db8:101::/48"},
	}, now)
	pChecks, _ := unverifiedPrefix.ProposedAction["mandatory_check_results"].(map[string]any)
	if len(pChecks) != 0 {
		t.Fatalf("unverified prefix split must not fabricate mandatory_check_results, got %v", pChecks)
	}
}

func TestZeroProtectedLossNilFailsClosed(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name            string
		cand            Candidate
		wantDisposition Disposition
	}{
		{
			name: "1_range_owner_changed_nil_zero_loss_owner_review",
			cand: Candidate{
				Class:               ClassRangeOwnerChanged,
				TargetFile:          "v41-reviewed-corporate-byoip.tsv",
				EntryKey:            "198.51.100.0/24|ExampleCorp",
				Prefix:              "198.51.100.0/24",
				ExpectedOwner:       "ExampleCorp",
				ObservedOwner:       "OtherCorp",
				SourceStatus:        "AVAILABLE",
				IndependentFamilies: []string{"RIR_REGISTRATION", "BGP_ROUTING"},
				ZeroProtectedLoss:   nil,
			},
			wantDisposition: DispositionOwnerReview,
		},
		{
			name: "2_prefix_origin_migrated_non_guard_nil_zero_loss_owner_review",
			cand: Candidate{
				Class:               ClassPrefixOriginMigrated,
				TargetFile:          "v41-reviewed-operator-prefixes.tsv",
				EntryKey:            "198.51.101.0/24|AS64501",
				ASN:                 64501,
				Prefix:              "198.51.101.0/24",
				SourceStatus:        "AVAILABLE",
				ObservedOrigins:     []uint32{64599},
				IndependentFamilies: []string{"RIS", "IPVERSE"},
				ConsecutiveChecks:   2,
				ZeroProtectedLoss:   nil,
			},
			wantDisposition: DispositionOwnerReview,
		},
		{
			name: "2_prefix_origin_migrated_global_guard_nil_zero_loss_auto_cleanup",
			cand: Candidate{
				Class:               ClassPrefixOriginMigrated,
				TargetFile:          "v41-reviewed-operator-prefixes.tsv",
				EntryKey:            "198.51.101.0/24|AS64501",
				ASN:                 64501,
				Prefix:              "198.51.101.0/24",
				OriginalRecord:      map[string]any{"country": "RU", "prefix": "198.51.101.0/24", "origin_asn": "AS64501"},
				SourceStatus:        "AVAILABLE",
				ObservedOrigins:     []uint32{13335},
				GlobalGuardASNs:     map[uint32]bool{13335: true},
				IndependentFamilies: []string{"RIS", "IPVERSE"},
				ConsecutiveChecks:   2,
				ZeroProtectedLoss:   nil,
			},
			wantDisposition: DispositionAutoCleanup,
		},
		{
			name: "3_bgp_ceased_nil_zero_loss_owner_review",
			cand: Candidate{
				Class:             ClassBGPAnnouncementsCeased,
				TargetFile:        "v41-reviewed-operator-prefixes.tsv",
				EntryKey:          "203.0.113.0/24|AS64510",
				ASN:               64510,
				Prefix:            "203.0.113.0/24",
				SourceStatus:      "AVAILABLE",
				UnannouncedDays:   95,
				ConsecutiveChecks: 4,
				IndependentRouting: &maintasn.IndependentRoutingStatus{
					SourceStatus: "AVAILABLE",
					Active:       false,
				},
				ZeroProtectedLoss: nil,
			},
			wantDisposition: DispositionOwnerReview,
		},
		{
			name: "4_dedicated_to_shared_nil_zero_loss_owner_review",
			cand: Candidate{
				Class:        ClassDedicatedToSharedHosting,
				TargetFile:   "geoip_RU_company_asn_policy.tsv",
				EntryKey:     "AS64520",
				ASN:          64520,
				PolicyClass:  "CORE_CORPORATE",
				CompanyGroup: "AcmeHost",
				SourceStatus: "AVAILABLE",
				MixedHosting: &maintasn.MixedHostingInput{
					ASN:                 64520,
					GroupName:           "AcmeHost",
					PolicyClass:         "CORE_CORPORATE",
					SourceStatus:        "AVAILABLE",
					IndependentFamilies: []string{"RIR_REGISTRATION", "BGP_ROUTING", "PEERINGDB"},
					OrgName:             "Acme VPS Hosting LLC",
					Holder:              "ACME-VPS-HOSTING",
					PeeringDBType:       "NSP",
				},
				ZeroProtectedLoss: nil,
			},
			wantDisposition: DispositionOwnerReview,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := EvaluateCandidate(tc.cand, now)
			if f.Disposition != tc.wantDisposition {
				t.Fatalf("disposition = %s, want %s (reason=%s)", f.Disposition, tc.wantDisposition, f.Reason)
			}
			if tc.wantDisposition == DispositionOwnerReview && (f.AutoDelete || f.ProposedAction != nil || f.OwnerReview == nil) {
				t.Fatalf("expected fail-closed owner review packet with no proposed action, got %+v", f)
			}
		})
	}
}

func TestCandidatesFromFindingsStateLiveSchema(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	findingsState := map[string]any{
		"schema": "v42-findings-state-v1",
		"findings": map[string]any{
			"AS64501:OWNER_CHANGED": map[string]any{
				"key":             "AS64501:OWNER_CHANGED",
				"type":            "OWNER_CHANGED",
				"asn":             64501,
				"status":          "CONFIRMED",
				"evidence":        "OldCorp LLC -> NewForeign Ltd",
				"last_researched": now.Format(time.RFC3339),
				"evidence_snapshot": map[string]any{
					"prev_holder":          "OldCorp LLC",
					"cur_holder":           "NewForeign Ltd",
					"independent_families": []any{"BGP_ROUTING", "RIR_REGISTRATION"},
				},
			},
			"AS64502:MOAS_OR_ORIGIN_CHANGE": map[string]any{
				"key":             "AS64502:MOAS_OR_ORIGIN_CHANGE",
				"type":            "MOAS_OR_ORIGIN_CHANGE",
				"asn":             64502,
				"status":          "CONFIRMED",
				"attempts":        2,
				"last_researched": now.Format(time.RFC3339),
				"evidence_snapshot": map[string]any{
					"prefix":           "198.51.100.0/24",
					"observed_origins": []any{64599},
				},
			},
			"AS64503:BGP_ANNOUNCEMENTS_DISAPPEARED": map[string]any{
				"key":             "AS64503:BGP_ANNOUNCEMENTS_DISAPPEARED",
				"type":            "BGP_ANNOUNCEMENTS_DISAPPEARED",
				"asn":             64503,
				"status":          "RECHECK_PENDING",
				"attempts":        4,
				"first_seen":      now.AddDate(0, 0, -100).Format(time.RFC3339),
				"last_researched": now.Format(time.RFC3339),
				"evidence_snapshot": map[string]any{
					"unannounced_days": 100,
					"independent_routing": map[string]any{
						"source_status":    "AVAILABLE",
						"active":           false,
						"v4_prefixes":      0,
						"v6_prefixes":      0,
						"ris_peers_seeing": 0,
					},
				},
			},
			"AS64504:POSSIBLE_MIXED_HOSTING": map[string]any{
				"key":             "AS64504:POSSIBLE_MIXED_HOSTING",
				"type":            "POSSIBLE_MIXED_HOSTING",
				"asn":             64504,
				"status":          "CONFIRMED",
				"last_researched": now.Format(time.RFC3339),
				"evidence_snapshot": map[string]any{
					"group_name":           "HostCorp",
					"policy_class":         "CORE_CORPORATE",
					"holder":               "HOSTCORP-VPS-HOSTING",
					"org_name":             "HostCorp VPS Colocation LLC",
					"peeringdb_type":       "NSP",
					"independent_families": []any{"RIR_REGISTRATION", "BGP_ROUTING", "PEERINGDB"},
				},
			},
		},
	}

	companyRows := map[string]map[string]any{
		"AS64501": {"asn": "AS64501", "group": "OldCorp"},
		"AS64502": {"asn": "AS64502", "group": "Group2"},
		"AS64503": {"asn": "AS64503", "group": "Group3"},
		"AS64504": {"asn": "AS64504", "group": "HostCorp"},
	}
	policyRows := map[string]map[string]any{
		"AS64504": {"asn": "AS64504", "policy_class": "CORE_CORPORATE", "group": "HostCorp"},
	}

	cands := CandidatesFromFindingsStateWithContext(findingsState, companyRows, policyRows, map[uint32]bool{13335: true}, now)
	if len(cands) != 4 {
		t.Fatalf("expected 4 candidates (classes 1..4), got %d: %+v", len(cands), cands)
	}
	plan := BuildCleanupPlan(cands, nil, now)
	if plan.Metrics.ConfirmedStaleCount != 4 || plan.Metrics.OwnerReviewCount != 4 {
		t.Fatalf("expected all 4 live findings confirmed and routed to owner review, got metrics=%+v findings=%+v", plan.Metrics, plan.Findings)
	}
	for _, wantClass := range []StalenessClass{
		ClassRangeOwnerChanged,
		ClassPrefixOriginMigrated,
		ClassBGPAnnouncementsCeased,
		ClassDedicatedToSharedHosting,
	} {
		if plan.Metrics.ByClass[wantClass] != 1 {
			t.Errorf("expected 1 finding for class %s, got %d", wantClass, plan.Metrics.ByClass[wantClass])
		}
	}
}

func containsSubstring(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexString(s, sub) >= 0)
}

func indexString(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
