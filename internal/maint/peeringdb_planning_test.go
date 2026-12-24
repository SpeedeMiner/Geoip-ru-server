package maint

import (
	"testing"
	"time"
)

func TestPeeringDBIXPResearchDisposition(t *testing.T) {
	const stamp = "2026-12-22T12:00:00Z"
	claim := map[string]string{"source": "ripestat:rir-stats-country", "issuer": "RIR", "dataset": "DELEGATED", "upstream_lineage": "RIR_REGISTRATION", "source_family": "RIR_REGISTRATION", "target": "AS64512", "object_id": "AS64512", "observed_at": stamp, "claim_type": "REGIONAL_AFFILIATION", "value": "NL"}
	evidence := map[string]any{"asn": uint32(64512), "fetched_at": stamp, "registration_country": "NL",
		"sources":         []string{"ripestat:rir-stats-country", "ripestat:announced-prefixes"},
		"country_signals": []map[string]string{claim}, "ipv4_prefixes": []string{"192.0.2.0/24"},
		"ipv6_prefixes": []string{}, "discovery_sources": []string{"peeringdb:ixp:MSK-IX"}}
	row := evaluateResearchCandidate(evidence, nil, nil)
	if row["lifecycle_status"] != "MANUAL_REVIEW" || row["recommended_class"] != "SERVICE_OVERLAY_REVIEW" || row["automatic_admission"] != false {
		t.Fatalf("foreign IXP disposition: %+v", row)
	}
	fromQueue := map[string]any{"discovery_sources": []string{"peeringdb:ixp:MSK-IX"}}
	delete(evidence, "discovery_sources")
	evidence["mandatory_source_errors"] = []string{}
	applyResearchEvidence(fromQueue, evidence, nil, nil, researchCoverageMasks{})
	if fromQueue["lifecycle_status"] != "MANUAL_REVIEW" || fromQueue["recommended_class"] != "SERVICE_OVERLAY_REVIEW" {
		t.Fatalf("queue lost IXP provenance: %+v", fromQueue)
	}
	evidence["discovery_sources"] = []string{"peeringdb:ixp:MSK-IX"}
	row["evidence_sources"] = []string{"peeringdb:ixp:MSK-IX"}
	_, _, _, _, reason := validateAdmissionCandidate(row, 64512, nil, nil, nil, time.Now().UTC())
	if reason != "ixp_foreign_requires_overlay_review" {
		t.Fatalf("foreign candidate reached planner: %s", reason)
	}
	row = evaluateResearchCandidate(evidence, nil, map[uint32]bool{64512: true})
	if row["lifecycle_status"] != "REJECTED_POLICY" {
		t.Fatalf("guard overridden: %+v", row)
	}
	delete(evidence, "discovery_sources")
	row = evaluateResearchCandidate(evidence, nil, nil)
	if row["lifecycle_status"] != "REJECTED_POLICY" {
		t.Fatalf("ordinary foreign disposition changed: %+v", row)
	}
}
