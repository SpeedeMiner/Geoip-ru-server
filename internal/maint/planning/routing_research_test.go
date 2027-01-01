package planning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func routingResearchFixture(t *testing.T, outcome, family, ip, prefix string, now time.Time) map[string]any {
	t.Helper()
	obs := map[string]any{"domain": "example.test", "family": family, "ip": ip, "prefix": prefix, "outcome": outcome, "origin_asn": uint32(64512), "decision_reason": "MATCHED_COMPANY_ASN", "decision_source": "registry.tsv", "attribution_confidence": "MATCH_ONLY"}
	raw, _ := json.Marshal(obs)
	digest := sha256.Sum256(raw)
	id := hex.EncodeToString(digest[:])
	obs["observed_at"] = now.Format(time.RFC3339Nano)
	fetched := now.Add(time.Minute).Format(time.RFC3339Nano)
	requested := now.Format(time.RFC3339Nano)
	dat := strings.Repeat("a", 64)
	snap := map[string]any{"observation_id": id, "observation": obs, "origin_asn": uint32(64512), "dat_sha256": dat, "research_fingerprint": "0123456789abcdef", "research_requested_at": requested, "research_fetched_at": fetched}
	conf := map[string]any{"status": "CONFIRMED", "rules_version": findingsRules, "recommended_action": "INTERVAL_CORRECTION_REQUIRES_REVIEW", "evidence_snapshot": snap, "evidence_fingerprint": maintasn.FindingFingerprint(snap)}
	result := map[string]any{"asn": uint32(64512), "evidence_status": "SUFFICIENT", "announcement_status": "ACTIVE", "coverage": map[string]any{"coverage_status": "EXACT", "dat_sha256": dat}, "fingerprint": "0123456789abcdef", "dns_research_requested_at": requested, "active_" + family + "_prefixes": []string{prefix}, "decision_record": map[string]any{"rules_version": planningRules, "fetched_at": fetched, "conflicts": []string{}, "mandatory_source_errors": []string{}}, "routing_confirmations": []map[string]any{conf}}
	entry := map[string]any{"asn": uint32(64512), "dns_research_completed_at": requested, "dns_research_requested_dat_sha256": dat, "dns_routing_observations": map[string]any{id: obs}, "dns_research_results": map[string]any{fetched: result}}
	return map[string]any{"candidates": map[string]any{"64512": entry}}
}

func TestRoutingResearchActionsRequireConfirmedBoundEvidence(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("2001:db8::/32")})
	if err != nil {
		t.Fatal(err)
	}
	dat := strings.Repeat("a", 64)
	for _, tc := range []struct{ outcome, family, ip, prefix string }{{"FN", "ipv4", "198.51.100.1", "198.51.100.0/24"}, {"FP", "ipv6", "2001:db8::1", "2001:db8::/32"}} {
		t.Run(tc.outcome, func(t *testing.T) {
			state := routingResearchFixture(t, tc.outcome, tc.family, tc.ip, tc.prefix, now)
			actions := routingResearchActions(state, map[uint32]bool{64512: true}, nil, &ru, dat, now.Add(time.Hour))
			if len(actions) != 1 {
				t.Fatalf("missing action: %#v", actions)
			}
			if len(routingResearchActions(state, map[uint32]bool{64512: true}, nil, &ru, strings.Repeat("b", 64), now.Add(time.Hour))) != 0 {
				t.Fatal("accepted confirmation for a different release DAT")
			}
			if len(routingResearchActions(state, map[uint32]bool{64512: true}, nil, nil, dat, now.Add(time.Hour))) != 0 {
				t.Fatal("accepted confirmation without current DAT")
			}
			resolvedRU := ipset.Space{}
			if tc.outcome == "FN" {
				resolvedRU, err = ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix(tc.prefix)})
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(routingResearchActions(state, map[uint32]bool{64512: true}, nil, &resolvedRU, dat, now.Add(time.Hour))) != 0 {
				t.Fatal("accepted routing mismatch already resolved in current DAT")
			}
			obs := actions[0]["routing_observation"].(map[string]any)
			if obs["prefix"] != tc.prefix || obs["family"] != tc.family || obs["origin_asn"] != uint32(64512) {
				t.Fatal(obs)
			}
			plan := planMaintenanceReview(actions, nil, nil, nil, now.Add(time.Hour))
			if len(plan["selected_actions"].([]map[string]any)) != 0 || len(plan["blocked_actions"].([]map[string]any)) != 1 || plan["blocked_actions"].([]map[string]any)[0]["rejection_reason"] != "interval_correction_requires_review" {
				t.Fatalf("unsafe plan: %#v", plan)
			}
			if tc.outcome == "FN" && len(routingResearchActions(state, nil, nil, &ru, dat, now.Add(time.Hour))) != 0 {
				t.Fatal("new FN bypassed admission planner")
			}
			candidates := state["candidates"].(map[string]any)
			entry := candidates["64512"].(map[string]any)
			// A confirmed observation can be reviewed even if another address
			// in the same research request still requires retry.
			delete(entry, "dns_research_completed_at")
			if len(routingResearchActions(state, map[uint32]bool{64512: true}, nil, &ru, dat, now.Add(time.Hour))) != 1 {
				t.Fatal("partial confirmation was lost")
			}
			results := entry["dns_research_results"].(map[string]any)
			for _, raw := range results {
				result := raw.(map[string]any)
				for _, bad := range []string{"SOURCE_UNAVAILABLE", "EVIDENCE_INSUFFICIENT"} {
					result["evidence_status"] = bad
					if len(routingResearchActions(state, map[uint32]bool{64512: true}, nil, &ru, dat, now.Add(time.Hour))) != 0 {
						t.Fatalf("accepted %s", bad)
					}
				}
				result["evidence_status"] = "SUFFICIENT"
				result["lifecycle_status"] = "SOURCE_UNAVAILABLE"
				if len(routingResearchActions(state, map[uint32]bool{64512: true}, nil, &ru, dat, now.Add(time.Hour))) != 0 {
					t.Fatal("accepted unavailable lifecycle")
				}
				delete(result, "lifecycle_status")
				conf := result["routing_confirmations"].([]map[string]any)[0]
				conf["evidence_fingerprint"] = "0123456789abcdef"
				if len(routingResearchActions(state, map[uint32]bool{64512: true}, nil, &ru, dat, now.Add(time.Hour))) != 0 {
					t.Fatal("accepted tampered fingerprint")
				}
			}
		})
	}
}

func TestAdmissionRejectsFPOnlyDiscovery(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	entry := planningCandidate(64512, now, "Example", []string{"198.51.100.0/24"}, nil)
	entry["evidence_sources"] = []string{"dns-bgp-audit:fp"}
	_, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now)
	if reason != "dns_fp_requires_separate_admission_evidence" {
		t.Fatal(fmt.Sprint(reason))
	}
}

func TestNewFNUsesStandardAdmissionReview(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	masks, err := planningFixtureMasks(map[string][]string{"ru": {}, "private": {}, "effective": {}, "mandatory": {}, "admission": {}})
	if err != nil {
		t.Fatal(err)
	}
	entry := planningCandidate(64512, now, "Example Bank", []string{"198.51.100.0/24"}, nil)
	entry["evidence_sources"] = []string{"dns-bgp-audit:fn"}
	state := map[string]any{"candidates": map[string]any{"64512": entry}}
	plan, err := planAdmissionReview(state, nil, nil, masks, nil, now)
	if err != nil || len(plan["selected_asns"].([]uint32)) != 1 || plan["has_changes"] != false {
		t.Fatalf("valid FN was not passed to review: %#v %v", plan, err)
	}
	guarded, err := planAdmissionReview(state, nil, map[uint32]bool{64512: true}, masks, nil, now)
	if err != nil || len(guarded["selected_asns"].([]uint32)) != 0 {
		t.Fatalf("global guard bypassed: %#v %v", guarded, err)
	}
	entry["evidence_sources"] = []string{"dns-bgp-audit:fp"}
	_, _, reason := admissionReviewEvidence(entry, 64512, nil, nil, masks, now)
	if reason != "dns_fp_requires_separate_admission_evidence" {
		t.Fatalf("FP-only candidate accepted by review: %s", reason)
	}
}
