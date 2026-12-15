package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestASNMonitoringEvidence(t *testing.T) {
	fetch := func(endpoint string) (map[string]any, error) {
		switch {
		case strings.Contains(endpoint, "/as-overview/"):
			return map[string]any{"status": "ok", "data": map[string]any{"holder": "Example Cloud", "country": "KZ", "announced": true}}, nil
		case strings.Contains(endpoint, "/announced-prefixes/"):
			return map[string]any{"status": "ok", "data": map[string]any{"prefixes": []any{map[string]any{"prefix": "192.0.2.0/24"}, map[string]any{"prefix": "2001:db8::/48"}}}}, nil
		case strings.Contains(endpoint, "/prefix-overview/"):
			return map[string]any{"status": "ok", "data": map[string]any{"asns": []any{map[string]any{"asn": json.Number("64513")}}}}, nil
		default:
			return nil, fmt.Errorf("unexpected endpoint")
		}
	}
	hard, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")})
	if err != nil {
		t.Fatal(err)
	}
	target := asnMonitorTarget{asn: 64512, layer: "CORPORATE", group: "Example", class: "CORE_CORPORATE"}
	old := &asnSnapshot{ASN: 64512, Holder: "Old", Country: "RU", IPv4: []string{"192.0.2.0/25", "198.51.100.0/24"}, IPv6: []string{}}
	row := monitorASN(target, true, hard, old, fetch)
	if row.Status != "REVIEW_REQUIRED" || row.Snapshot == nil || row.Delta["added_ipv4"] != "128" || row.Delta["removed_ipv4"] != "256" || row.Delta["added_ipv6"] != "1208925819614629174706176" {
		t.Fatalf("unexpected monitoring result: %+v", row)
	}
	findings := map[string]bool{}
	for _, finding := range row.Findings {
		findings[finding["type"]] = true
	}
	for _, kind := range []string{"GLOBAL_GUARD_OVERLAP", "POSSIBLE_MIXED_HOSTING", "OWNER_CHANGED", "COUNTRY_CHANGED_SIGNAL", "HARD_EXCLUSION_OVERLAP", "NEW_PREFIXES_DETECTED", "MOAS_OR_ORIGIN_CHANGE"} {
		if !findings[kind] {
			t.Fatalf("missing finding %s", kind)
		}
	}
	badFetch := func(string) (map[string]any, error) { return nil, fmt.Errorf("unavailable") }
	if row := monitorASN(target, false, hard, old, badFetch); row.Status != "SOURCE_UNAVAILABLE" || row.Snapshot != nil || row.Delta != nil {
		t.Fatalf("failed source produced negative evidence: %+v", row)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if report := buildASNMonitoring(ctx, []asnMonitorTarget{target}, nil, hard, nil, fetch); report["status"] != "PARTIAL_BUDGET" || report["total_monitored"] != 0 {
		t.Fatalf("invalid deadline report: %+v", report)
	}
}
