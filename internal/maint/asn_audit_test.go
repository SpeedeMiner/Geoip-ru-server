package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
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

func TestASNInverseDiscovery(t *testing.T) {
	targets := []asnMonitorTarget{
		{asn: 64512, layer: "CORPORATE", group: "A", evidence: "ORG-EXAMPLE-RIPE"},
		{asn: 64513, layer: "CORPORATE", group: "B"},
		{asn: 64514, layer: "VERIFIED_SERVICE_OVERLAY"},
	}
	object := func(asn uint32, attr, handle string) map[string]any {
		return map[string]any{"type": "aut-num", "primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": fmt.Sprintf("AS%d", asn)}}}, "attributes": map[string]any{"attribute": []any{map[string]any{"name": attr, "value": handle}, map[string]any{"name": "as-name", "value": "Candidate"}}}}
	}
	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		if u.Host == "stat.ripe.net" && u.Query().Get("resource") == "AS64513" {
			return map[string]any{"status": "ok", "data": map[string]any{"records": []any{[]any{map[string]any{"key": "mnt-by", "value": "EXAMPLE-MNT"}, map[string]any{"key": "mnt-by", "value": "RIPE-NCC-HM-MNT"}}}}}, nil
		}
		handle, attr := u.Query().Get("query-string"), u.Query().Get("inverse-attribute")
		if u.Host != "rest.db.ripe.net" || u.Query().Get("type-filter") != "aut-num" || (handle != "ORG-EXAMPLE-RIPE" && handle != "EXAMPLE-MNT") {
			t.Fatalf("unexpected query %s", endpoint)
		}
		return map[string]any{"objects": map[string]any{"object": []any{object(64512, attr, handle), object(64514, attr, handle), object(64515, attr, handle), object(64516, attr, handle), object(64517, attr, "WRONG-HANDLE"), object(64516, attr, handle)}}}, nil
	}
	r := discoverASNSeeds(context.Background(), targets, map[uint32]bool{64515: true}, fetch, 20)
	rows := r["candidates"].([]map[string]any)
	if r["status"] != "PARTIAL_MIGRATION" || len(rows) != 1 || rows[0]["asn"] != uint32(64516) || rows[0]["evidence_status"] != "INSUFFICIENT" || rows[0]["automatic_admission"] != false || rows[0]["presumed_group"] != "A, B" || len(rows[0]["discovery_sources"].([]string)) != 2 {
		t.Fatalf("unexpected discovery: %+v", r)
	}
	if r["whois_seed_queries"] != 1 || r["inverse_queries"] != 2 {
		t.Fatalf("unexpected query counts: %+v", r)
	}
	bad := func(string) (map[string]any, error) { return nil, fmt.Errorf("unavailable") }
	if r := discoverASNSeeds(context.Background(), targets, nil, bad, 1); r["status"] != "SOURCE_UNAVAILABLE" || len(r["candidates"].([]map[string]any)) != 0 {
		t.Fatalf("failed source fabricated candidates: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := discoverASNSeeds(ctx, targets, nil, fetch, 20); r["status"] != "PARTIAL_BUDGET" || r["whois_seed_queries"] != 0 || r["inverse_queries"] != 0 {
		t.Fatalf("deadline ignored: %+v", r)
	}
}

func TestASNInverseDiscoveryLargeMaintainer(t *testing.T) {
	targets := []asnMonitorTarget{{asn: 64512, layer: "CORPORATE", group: "A", evidence: "GENERIC-MNT ORG-EXAMPLE-RIPE"}}
	fetch := func(endpoint string) (map[string]any, error) {
		if !strings.Contains(endpoint, "GENERIC-MNT") {
			t.Fatalf("query limit ignored: %s", endpoint)
		}
		return map[string]any{"objects": map[string]any{"object": make([]any, 101)}}, nil
	}
	r := discoverASNSeeds(context.Background(), targets, nil, fetch, 1)
	if r["inverse_queries"] != 1 || r["inverse_total"] != 2 || len(r["skipped_generic_handles"].([]string)) != 0 || len(r["candidates"].([]map[string]any)) != 0 {
		t.Fatalf("large maintainer without regional objects: %+v", r)
	}
}
