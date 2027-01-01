package asn

import (
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestConfirmRoutingObservationsFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ru, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	masks := researchCoverageMasks{RU: &ru, DatSHA: strings.Repeat("a", 64)}
	obs := map[string]any{"domain": "example.test", "ip": "198.51.100.1", "family": "ipv4", "prefix": "198.51.100.0/24", "outcome": "FN", "origin_asn": uint32(64512), "observed_at": now.Format(time.RFC3339Nano), "decision_reason": "MATCHED_COMPANY_ASN", "decision_source": "registry", "attribution_confidence": "MATCH_ONLY"}
	entry := map[string]any{"dns_routing_observations": map[string]any{"observation": obs}, "dns_research_requested_dat_sha256": masks.DatSHA}
	result := map[string]any{"evidence_status": "SUFFICIENT", "announcement_status": "ACTIVE", "coverage": map[string]any{"coverage_status": "EXACT", "dat_sha256": masks.DatSHA}, "fingerprint": "1234567890abcdef", "active_ipv4_prefixes": []string{"198.51.100.0/24"}, "decision_record": map[string]any{"fetched_at": now.Add(time.Minute).Format(time.RFC3339Nano), "mandatory_source_errors": []string{}, "conflicts": []string{}}}
	got := confirmRoutingObservations(64512, entry, result, masks, now)
	if len(got) != 1 || got[0]["status"] != "CONFIRMED" || got[0]["recommended_action"] != "INTERVAL_CORRECTION_REQUIRES_REVIEW" || got[0]["evidence_fingerprint"] != findingFingerprint(got[0]["evidence_snapshot"]) {
		t.Fatalf("invalid confirmation: %#v", got)
	}
	if pending := pendingRoutingObservations(64512, entry, masks, now); pending != 1 {
		t.Fatalf("unexpected pending count: %d", pending)
	}
	entry["dns_research_requested_dat_sha256"] = strings.Repeat("b", 64)
	if got := confirmRoutingObservations(64512, entry, result, masks, now); len(got) != 0 {
		t.Fatalf("accepted attribution from a different release: %#v", got)
	}
	entry["dns_research_requested_dat_sha256"] = masks.DatSHA
	second := map[string]any{}
	for key, value := range obs {
		second[key] = value
	}
	second["ip"], second["prefix"], second["decision_reason"] = "203.0.113.1", "203.0.113.0/24", "NEEDS_INVESTIGATION"
	entry["dns_routing_observations"].(map[string]any)["unresolved"] = second
	if pending := pendingRoutingObservations(64512, entry, masks, now); pending != 2 || len(confirmRoutingObservations(64512, entry, result, masks, now)) != 1 {
		t.Fatalf("unconfirmed observation was lost: %d", pending)
	}
	delete(entry["dns_routing_observations"].(map[string]any), "unresolved")
	for _, tc := range []struct {
		field string
		value any
	}{{"evidence_status", "SOURCE_UNAVAILABLE"}, {"lifecycle_status", "SOURCE_UNAVAILABLE"}, {"announcement_status", "UNKNOWN"}, {"active_ipv4_prefixes", []string{"203.0.113.0/24"}}} {
		old := result[tc.field]
		result[tc.field] = tc.value
		if got := confirmRoutingObservations(64512, entry, result, masks, now); len(got) != 0 {
			t.Fatalf("accepted %s=%v: %#v", tc.field, tc.value, got)
		}
		result[tc.field] = old
	}
	obs["decision_reason"] = "NEEDS_INVESTIGATION"
	if got := confirmRoutingObservations(64512, entry, result, masks, now); len(got) != 0 {
		t.Fatalf("accepted unresolved attribution: %#v", got)
	}
}
