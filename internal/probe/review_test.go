package probe

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestReviewAdapterOutcomesAndPin(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	t.Setenv("V42_APPROVED_GLOBALPING_SERVICE_TARGETS", "")
	t.Setenv("V42_CHEBURCHECK_LIST_OPT_IN", "yes")
	t.Setenv("V42_APPROVED_CHEBURCHECK_TARGETS", `[{"id":"target","target":"other.com"}]`)
	t.Setenv("V42_RKN_TEST_OPT_IN", "yes")
	t.Setenv("V42_APPROVED_RKN_TEST_TARGETS", `[{"id":"target","domain":"example.com"}]`)
	t.Setenv("V42_OONI_NONCOMMERCIAL", "")
	pin := func() (map[string]string, error) {
		return map[string]string{"release_commit": strings.Repeat("a", 40), "manifest_sha256": strings.Repeat("b", 64)}, nil
	}
	calls := []string{}
	collect := func(name string, target exactTarget, extended bool, path string) error {
		calls = append(calls, name)
		if name == "RKN_TEST" {
			return fmt.Errorf("adapter failure with private details")
		}
		if name != "GLOBALPING" {
			t.Fatalf("unexpected adapter %s", name)
		}
		return writeReportJSON(path, map[string]any{
			"status": "OBSERVED", "reason": "TCP_OBSERVATIONS", "routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
			"target": target, "observations": []map[string]any{{"country": "RU", "reported_asn": 123, "network": "private-name", "outcome": "TCP_REPLY_OBSERVED"}},
			"measurement_id": "fixture", "measurement_updated_at_utc": now.Format(time.RFC3339),
		})
	}
	rep := buildReachabilityReview(gpTargetFixture, "target", now, pin, collect)
	sources := rep["sources"].(map[string]map[string]any)
	if sources["GLOBALPING"]["status"] != "OBSERVED" || sources["RKN_TEST"]["status"] != "UNKNOWN" || sources["CHEBURCHECK"]["status"] != "SKIPPED" || len(calls) != 2 {
		t.Fatalf("unexpected sources: %v", sources)
	}
	rows := rep["observations"].([]map[string]any)
	if len(rows) != 1 || rows[0]["network"] != nil || rep["routing_verdict"] != "UNKNOWN" || rep["status"] != "UNKNOWN" {
		t.Fatalf("unexpected evidence: %v", rep)
	}
	calls = nil
	rep = buildReachabilityReview(gpTargetFixture, "target", now, func() (map[string]string, error) {
		return nil, fmt.Errorf("unavailable")
	}, collect)
	if len(calls) != 0 || rep["reason"] != "RELEASE_PIN_UNAVAILABLE" {
		t.Fatalf("unbound collection: %v", rep)
	}
}
