package asn

import (
	"reflect"
	"testing"
	"time"
)

func TestResearchQueuePrioritizesNonRegionalNewCandidates(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	stamp := func(hoursAgo int) string {
		return now.Add(-time.Duration(hoursAgo) * time.Hour).Format(time.RFC3339Nano)
	}
	state := map[string]any{
		"admission_batches":    map[string]any{},
		"research_cursor":      0,
		"research_cursor_meta": map[string]any{"anchor_id": ""},
		"candidates": map[string]any{
			"64501": map[string]any{"lifecycle_status": "NEW", "registration_country": "US", "first_seen_at": stamp(5)},
			"64502": map[string]any{"lifecycle_status": "RESEARCH_PENDING", "discovery_sources": []string{"peeringdb:ixp:MSK-IX"}, "first_seen_at": stamp(4)},
			"64503": map[string]any{"lifecycle_status": "NEW", "registration_country": "RU", "first_seen_at": stamp(8)},
			"64504": map[string]any{"lifecycle_status": "RECHECK_PENDING", "registration_country": "KZ", "first_seen_at": stamp(3)},
			"64505": map[string]any{"lifecycle_status": "EVIDENCE_INSUFFICIENT", "last_researched_at": stamp(2), "next_recheck_at": stamp(1)},
			"64506": map[string]any{"lifecycle_status": "EVIDENCE_CONFLICTING", "last_researched_at": stamp(1), "next_recheck_at": stamp(1)},
		},
	}
	queue, start := researchQueue(state, now)
	want := []uint32{64501, 64502, 64503, 64504, 64505, 64506}
	if !reflect.DeepEqual(queue, want) || start != 0 {
		t.Fatalf("research queue = %v start=%d, want %v start=0", queue, start, want)
	}
}

func TestResearchQueueSchedulesKnownRoutingFinding(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	entry := map[string]any{"lifecycle_status": "PUBLISHED", "dns_research_requested_at": now.Add(-time.Minute).Format(time.RFC3339Nano)}
	state := map[string]any{"admission_batches": map[string]any{}, "research_cursor_meta": map[string]any{}, "candidates": map[string]any{"64512": entry}}
	queue, _ := researchQueue(state, now)
	if !reflect.DeepEqual(queue, []uint32{64512}) {
		t.Fatalf("expected known ASN to be researched: %v", queue)
	}
	entry["dns_research_completed_at"] = entry["dns_research_requested_at"]
	queue, _ = researchQueue(state, now)
	if len(queue) != 0 {
		t.Fatalf("completed request was repeated: %v", queue)
	}
}
