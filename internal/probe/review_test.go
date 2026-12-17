package probe

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
		if name == "VPN_GATE_VOLUNTEER" {
			return writeReportJSON(path, map[string]any{
				"schema": 2, "status": "SKIPPED", "reason": "NO_SUPPORTED_PROFILES",
				"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
				"observations": []any{},
			})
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
	if sources["GLOBALPING"]["status"] != "OBSERVED" || sources["VPN_GATE_VOLUNTEER"]["status"] != "SKIPPED" || sources["RKN_TEST"]["status"] != "UNKNOWN" || sources["CHEBURCHECK"]["status"] != "SKIPPED" || len(calls) != 3 {
		t.Fatalf("unexpected sources: %v (calls=%v)", sources, calls)
	}
	if sources["VPN_GATE_VOLUNTEER"]["reason"] == "VPN_MEASUREMENT_NOT_IMPLEMENTED" {
		t.Fatalf("VPN_MEASUREMENT_NOT_IMPLEMENTED stub must not be present")
	}
	if h := rep["history"].(map[string]any); h["status"] == "UNAVAILABLE" {
		t.Fatalf("history status must not be unconditionally UNAVAILABLE, got %v", h)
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

func TestReviewP6CorrelationLevelsAndTTL48h(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	t.Setenv("V42_APPROVED_GLOBALPING_SERVICE_TARGETS", "")
	t.Setenv("V42_CHEBURCHECK_LIST_OPT_IN", "")
	t.Setenv("V42_RKN_TEST_OPT_IN", "")
	t.Setenv("V42_OONI_NONCOMMERCIAL", "")
	t.Setenv("GITHUB_RUN_ID", "123456789")
	t.Setenv("GITHUB_SHA", strings.Repeat("c", 40))

	pin := func() (map[string]string, error) {
		return map[string]string{"release_commit": strings.Repeat("a", 40), "manifest_sha256": strings.Repeat("b", 64)}, nil
	}
	collect := func(name string, target exactTarget, extended bool, path string) error {
		switch name {
		case "GLOBALPING":
			return writeReportJSON(path, map[string]any{
				"schema": "v42-public-globalping-v1", "status": "OBSERVED", "reason": "TCP_OBSERVATIONS",
				"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
				"target": target, "measurement_id": "gp-cur-1",
				"measurement_updated_at_utc": now.Add(-5 * time.Minute).Format(time.RFC3339),
				"observations": []map[string]any{
					{"country": "RU", "reported_asn": 8359, "network": "MTS", "outcome": "NO_TCP_REPLY_OBSERVED"},
					{"country": "RU", "reported_asn": 31133, "network": "MegaFon", "outcome": "NO_TCP_REPLY_OBSERVED"},
					{"country": "DE", "reported_asn": 24940, "network": "Hetzner", "outcome": "TCP_REPLY_OBSERVED"},
				},
			})
		case "VPN_GATE_VOLUNTEER":
			return writeReportJSON(path, map[string]any{
				"schema": 2, "status": "SKIPPED", "reason": "NO_SUPPORTED_PROFILES",
				"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
				"observations": []any{},
			})
		default:
			t.Fatalf("unexpected adapter %s", name)
			return nil
		}
	}

	// Start before the current measurement, as in a live adapter run.
	clockCalls := 0
	clock := func() time.Time {
		clockCalls++
		if clockCalls == 1 {
			return now.Add(-10 * time.Minute)
		}
		return now
	}
	// Prior history 8h earlier -> repeat window -> L3 + CORROBORATED_PUBLIC_EVIDENCE
	historyLoader := func(target exactTarget, p map[string]string, ext bool, asOf time.Time) ([]map[string]any, string, error) {
		return []map[string]any{
			{
				"schema": "v42-public-globalping-v1", "status": "OBSERVED",
				"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
				"target": target, "measurement_id": "gp-prev-1",
				"measurement_updated_at_utc": now.Add(-8 * time.Hour).Format(time.RFC3339),
				"observations": []any{
					map[string]any{"country": "RU", "reported_asn": 8359, "network": reviewNetworkPseudonym("MTS"), "outcome": "NO_TCP_REPLY_OBSERVED"},
					map[string]any{"country": "RU", "reported_asn": 31133, "network": reviewNetworkPseudonym("MegaFon"), "outcome": "NO_TCP_REPLY_OBSERVED"},
					map[string]any{"country": "DE", "reported_asn": 24940, "network": reviewNetworkPseudonym("Hetzner"), "outcome": "TCP_REPLY_OBSERVED"},
				},
			},
		}, "AVAILABLE", nil
	}

	rep, saved := buildReachabilityReviewWithHistory(gpTargetFixture, "target", clock, pin, collect, historyLoader)
	if rep["status"] != "CORROBORATED_PUBLIC_EVIDENCE" || rep["reason"] != "PUBLIC_EVIDENCE_ONLY" {
		t.Fatalf("expected CORROBORATED_PUBLIC_EVIDENCE, got status=%v reason=%v groups=%+v", rep["status"], rep["reason"], rep["groups"])
	}
	if rep["as_of"] != now.Format(time.RFC3339Nano) {
		t.Fatalf("expected post-collection as_of, got %v", rep["as_of"])
	}
	if rep["routing_verdict"] != "UNKNOWN" || rep["attested"] != false || rep["eligible_for_signed_quorum"] != false {
		t.Fatalf("advisory-only invariant violated: %v", rep)
	}
	groups := rep["groups"].([]map[string]any)
	if len(groups) != 1 || groups[0]["level"] != "L3" || groups[0]["repeated"] != true {
		t.Fatalf("expected 1 L3 repeated group, got %+v", groups)
	}
	if saved == nil || saved["schema"] != reviewHistorySchema {
		t.Fatalf("expected valid saved history document, got %+v", saved)
	}
	// Verify local history round-trip
	tmpDir := t.TempDir()
	histPath := filepath.Join(tmpDir, "history.json")
	rawSaved, err := json.Marshal(saved)
	if err != nil {
		t.Fatalf("marshal saved history: %v", err)
	}
	if err := os.WriteFile(histPath, rawSaved, 0o600); err != nil {
		t.Fatalf("write history: %v", err)
	}
	targetObj, _ := selectReviewTarget(gpTargetFixture, "target", now)
	loaded, state, err := loadLocalReviewHistory(histPath, *targetObj, map[string]string{
		"release_commit": strings.Repeat("a", 40), "manifest_sha256": strings.Repeat("b", 64),
	}, false)
	if err != nil || state != "AVAILABLE" || len(loaded) != 1 {
		t.Fatalf("local history round-trip failed: err=%v state=%s len=%d", err, state, len(loaded))
	}

	// Stale observation (> 48h) must be rejected and not corroborate
	staleCollect := func(name string, target exactTarget, extended bool, path string) error {
		if name == "VPN_GATE_VOLUNTEER" {
			return writeReportJSON(path, map[string]any{
				"schema": 2, "status": "SKIPPED", "reason": "NO_SUPPORTED_PROFILES",
				"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
				"observations": []any{},
			})
		}
		return writeReportJSON(path, map[string]any{
			"schema": "v42-public-globalping-v1", "status": "OBSERVED", "reason": "TCP_OBSERVATIONS",
			"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
			"target": target, "measurement_id": "gp-stale-1",
			"measurement_updated_at_utc": now.Add(-49 * time.Hour).Format(time.RFC3339),
			"observations": []map[string]any{
				{"country": "RU", "reported_asn": 8359, "network": "MTS", "outcome": "NO_TCP_REPLY_OBSERVED"},
				{"country": "RU", "reported_asn": 31133, "network": "MegaFon", "outcome": "NO_TCP_REPLY_OBSERVED"},
				{"country": "DE", "reported_asn": 24940, "network": "Hetzner", "outcome": "TCP_REPLY_OBSERVED"},
			},
		})
	}
	staleRep, _ := buildReachabilityReviewWithHistory(gpTargetFixture, "target", func() time.Time { return now }, pin, staleCollect, nil)
	if staleRep["status"] == "CORROBORATED_PUBLIC_EVIDENCE" {
		t.Fatalf("stale >48h evidence must not corroborate: %+v", staleRep)
	}
	staleGroups := staleRep["groups"].([]map[string]any)
	if len(staleGroups) != 1 || staleGroups[0]["stale_rejected_count"].(int) != 3 {
		t.Fatalf("expected 3 stale rejected observations, got %+v", staleGroups)
	}
}

func TestReviewUnavailableNeverNegativeEvidence(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	t.Setenv("V42_APPROVED_GLOBALPING_SERVICE_TARGETS", "")
	t.Setenv("V42_CHEBURCHECK_LIST_OPT_IN", "")
	t.Setenv("V42_RKN_TEST_OPT_IN", "")
	t.Setenv("V42_OONI_NONCOMMERCIAL", "")
	pin := func() (map[string]string, error) {
		return map[string]string{"release_commit": strings.Repeat("a", 40), "manifest_sha256": strings.Repeat("b", 64)}, nil
	}
	collect := func(name string, target exactTarget, extended bool, path string) error {
		if name == "VPN_GATE_VOLUNTEER" {
			return writeReportJSON(path, map[string]any{
				"schema": 2, "status": "SKIPPED", "reason": "NO_SUPPORTED_PROFILES",
				"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
				"observations": []any{},
			})
		}
		return writeReportJSON(path, map[string]any{
			"schema": "v42-public-globalping-v1", "status": "OBSERVED", "reason": "TCP_OBSERVATIONS",
			"routing_verdict": "UNKNOWN", "attested": false, "eligible_for_signed_quorum": false,
			"target": target, "measurement_id": "gp-unavail-1",
			"measurement_updated_at_utc": now.Add(-5 * time.Minute).Format(time.RFC3339),
			"observations": []map[string]any{
				{"country": "RU", "reported_asn": 8359, "network": "MTS", "outcome": "UNAVAILABLE"},
				{"country": "RU", "reported_asn": 31133, "network": "MegaFon", "outcome": "TIMEOUT"},
				{"country": "DE", "reported_asn": 24940, "network": "Hetzner", "outcome": "TCP_REPLY_OBSERVED"},
			},
		})
	}
	rep, _ := buildReachabilityReviewWithHistory(gpTargetFixture, "target", func() time.Time { return now }, pin, collect, nil)
	if rep["status"] == "CORROBORATED_PUBLIC_EVIDENCE" {
		t.Fatalf("UNAVAILABLE/TIMEOUT must never corroborate as negative evidence: %+v", rep)
	}
	groups := rep["groups"].([]map[string]any)
	if len(groups) != 1 || groups[0]["unavailable_rejected_count"].(int) != 2 {
		t.Fatalf("expected 2 unavailable rejected observations, got %+v", groups)
	}
}
