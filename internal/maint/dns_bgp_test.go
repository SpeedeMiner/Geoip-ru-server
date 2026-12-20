package maint

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestDNSBGPAuditControlSample(t *testing.T) {
	space, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")})
	if err != nil {
		t.Fatal(err)
	}
	domains := []controlDomain{
		{"direct.example", "fixture", "DIRECT_REQUIRED"},
		{"proxy.example", "fixture", "PROXY_REQUIRED"},
		{"domain.example", "fixture", "DOMAIN_POLICY"},
	}
	for _, tc := range []struct {
		name   string
		status string
	}{
		{"findings", "REVIEW_REQUIRED"},
		{"one source unavailable", "PARTIAL_SOURCE_UNAVAILABLE"},
		{"all source unavailable", "SOURCE_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetch := func(endpoint string) (map[string]any, error) {
				u, err := url.Parse(endpoint)
				if err != nil {
					t.Fatal(err)
				}
				if u.Host == "stat.ripe.net" {
					return decodeStateJSON([]byte(`{"data":{"asns":["123"]}}`))
				}
				if u.Host != "dns.google" {
					t.Fatal("unexpected source")
				}
				domain, kind := u.Query().Get("name"), u.Query().Get("type")
				if tc.name == "all source unavailable" || (tc.name == "one source unavailable" && domain == "domain.example") {
					return nil, fmt.Errorf("fixture outage")
				}
				if kind == "AAAA" {
					return decodeStateJSON([]byte(`{"Status":0,"Answer":[]}`))
				}
				ip := "192.0.2.1"
				if strings.HasPrefix(domain, "direct") {
					ip = "198.51.100.1"
				}
				return decodeStateJSON([]byte(fmt.Sprintf(`{"Status":0,"Answer":[{"type":1,"data":%q}]}`, ip)))
			}
			rep := buildDNSBGPAudit(domains, space, fetch, nil, time.Now(), "")
			if rep["status"] != tc.status || rep["advisory_only"] != true {
				t.Fatalf("unexpected report: %v", rep)
			}
			rows := rep["domains"].([]auditDomainRow)
			if tc.name == "findings" {
				if rows[0].IPv4.Outcome != "FN" || rows[1].IPv4.Outcome != "FP" || rows[2].IPv4.Outcome != "DOMAIN_POLICY" || rows[0].IPv6.Outcome != "UNKNOWN" || len(rep["findings"].([]map[string]any)) != 2 {
					t.Fatalf("incorrect outcomes: %v", rows)
				}
			}
		})
	}
}

func TestDNSBGPAuditECS(t *testing.T) {
	for _, subnet := range []string{"", "77.88.8.0/24"} {
		t.Run("subnet="+subnet, func(t *testing.T) {
			calls := 0
			fetch := func(endpoint string) (map[string]any, error) {
				u, err := url.Parse(endpoint)
				if err != nil {
					t.Fatal(err)
				}
				if u.Host == "dns.google" {
					calls++
					if u.Query().Get("edns_client_subnet") != subnet || u.Query().Has("edns_client_subnet") != (subnet != "") {
						t.Fatalf("unexpected ECS query %s", endpoint)
					}
					if subnet != "" && !strings.Contains(u.RawQuery, "edns_client_subnet=77.88.8.0%2F24") {
						t.Fatalf("unexpected encoding %s", endpoint)
					}
				}
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[]}`))
			}
			report := buildDNSBGPAudit([]controlDomain{{"example.org", "fixture", "DIRECT_REQUIRED"}}, ipset.Space{}, fetch, nil, time.Now(), subnet)
			value, present := report["ecs_subnet"]
			if calls != 2 || present != (subnet != "") || (present && value != subnet) {
				t.Fatalf("calls=%d, report=%v", calls, report)
			}
		})
	}
}

func TestDNSBGPAuditRejectsInvalidECS(t *testing.T) {
	for _, subnet := range []string{"not-a-cidr", "77.88.8.1/32", "77.88.8.1/24", "1.0.0.0/7", "2001:db8::/57", "::ffff:192.0.2.0/120"} {
		err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{ECSSubnet: subnet})
		if err == nil || !strings.Contains(err.Error(), "invalid ECS subnet") {
			t.Errorf("subnet %q: expected ECS validation error, got %v", subnet, err)
		}
	}
	for _, subnet := range []string{"77.0.0.0/8", "77.88.8.0/24", "2001:d00::/24", "2001:db8:1234:5600::/56"} {
		err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{ECSSubnet: subnet})
		if err != nil && strings.Contains(err.Error(), "invalid ECS subnet") {
			t.Errorf("subnet %q rejected: %v", subnet, err)
		}
	}
}
