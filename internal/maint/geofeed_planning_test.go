package maint

import (
	"testing"
	"time"
)

func TestGeofeedAdmissionRequiresRIR(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	entry := planningCandidate(64512, now, "Example Bank", []string{"192.0.2.0/24"}, []string{})
	entry["coverage"] = map[string]any{"coverage_status": "EXACT", "uncovered_v4_ips": "256", "uncovered_v6_ips": "0", "announced_v4_ips": "256"}
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now); reason != "" {
		t.Fatalf("baseline rejected: %s", reason)
	}
	decision := entry["decision_record"].(map[string]any)
	signals := decision["country_signals"].([]map[string]string)
	signals[1] = map[string]string{"source": "operator:geofeed", "issuer": "OPERATOR", "dataset": "GEOFEED", "upstream_lineage": "OPERATOR_GEOFEED", "source_family": "OPERATOR_GEOFEED", "target": "AS64512", "object_id": "AS64512", "observed_at": now.Format(time.RFC3339Nano), "claim_type": "REGIONAL_AFFILIATION", "value": "RU"}
	decision["sources"] = append(decision["sources"].([]string), "operator:geofeed")
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now); reason != "" {
		t.Fatalf("RIR and geofeed rejected: %s", reason)
	}
	signals[0] = map[string]string{"source": "peeringdb:website", "issuer": "PEERINGDB", "dataset": "NET", "upstream_lineage": "PEERINGDB", "source_family": "PEERINGDB", "target": "AS64512", "object_id": "AS64512", "observed_at": now.Format(time.RFC3339Nano), "claim_type": "REGIONAL_AFFILIATION", "value": "RU"}
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now); reason != "geofeed_requires_rir_regional_evidence" {
		t.Fatalf("geofeed qualified without RIR: %s", reason)
	}
}
