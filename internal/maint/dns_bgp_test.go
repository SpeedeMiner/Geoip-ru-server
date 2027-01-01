package maint

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestDNSBGPAuditEnqueuesUnknownFNOrigins(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"geoip_RU_company_asns.tsv":          "AS64512\tAlpha\tAlpha Corp\tORG-ALPHA\n",
		"v41-global-infrastructure-asns.tsv": "ASN\tPOLICY\nAS64513\tDENY_GEOIP_ONLY\n",
		"v42-verified-service-overlay.tsv":   "asn\tservice\nAS64514\tSvc\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	statePath := filepath.Join(dir, "v42-asn-research-state.json")
	opts := DNSBGPAuditOptions{DataDir: dir, EnqueueResearchStatePath: statePath}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	report := map[string]any{"status": "REVIEW_REQUIRED", "domains": []auditDomainRow{
		{Domain: "b.example", Policy: "DIRECT_REQUIRED", ASNs: []string{"AS64512", "AS64513", "AS64514", "AS64515", "AS64515"}, IPv4: auditFamily{Outcome: "FN"}},
		{Domain: "a.example", Policy: "DIRECT_REQUIRED", ASNs: []string{"AS64515", "AS64516"}, IPv6: auditFamily{Outcome: "FN"}},
		{Domain: "proxy.example", Policy: "PROXY_REQUIRED", ASNs: []string{"AS64517"}, IPv4: auditFamily{Outcome: "FP"}},
	}}
	if err := enqueueDNSBGPTargets(report, opts, now); err != nil {
		t.Fatal(err)
	}
	if got := report["enqueued_fn_asns"].([]string); !slices.Equal(got, []string{"AS64515", "AS64516"}) {
		t.Fatalf("enqueued %v", got)
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		AutomaticAdmission bool `json:"automatic_admission"`
		Candidates         map[string]struct {
			Lifecycle          string   `json:"lifecycle_status"`
			AutomaticAdmission bool     `json:"automatic_admission"`
			Sources            []string `json:"evidence_sources"`
			Reasons            []string `json:"discovery_reasons"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if state.AutomaticAdmission || len(state.Candidates) != 2 {
		t.Fatalf("unexpected state: %s", raw)
	}
	for _, candidate := range state.Candidates {
		if candidate.Lifecycle != "NEW" || candidate.AutomaticAdmission || !slices.Contains(candidate.Sources, "dns-bgp-audit:fn") {
			t.Fatalf("unexpected candidate: %+v", candidate)
		}
	}
	if !slices.Contains(state.Candidates["64515"].Reasons, "dns-bgp-audit FN: a.example,b.example") {
		t.Fatalf("missing domain evidence: %s", raw)
	}
	if err := enqueueDNSBGPTargets(report, opts, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(statePath)
	if err != nil || !bytes.Equal(raw, after) || len(report["enqueued_fn_asns"].([]string)) != 0 {
		t.Fatalf("repeat changed state: %s, %v", after, err)
	}
	// New evidence updates an existing candidate.
	report["domains"] = []auditDomainRow{{Domain: "c.example", Policy: "DIRECT_REQUIRED", ASNs: []string{"AS64515"}, IPv6: auditFamily{Outcome: "FN"}}}
	if err := enqueueDNSBGPTargets(report, opts, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report["enqueued_fn_asns"].([]string), []string{"AS64515"}) {
		t.Fatalf("update not reported: %v", report["enqueued_fn_asns"])
	}
}

func TestDNSBGPAuditLeavesResearchStateUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v42-asn-research-state.json")
	original := []byte("{ \"unchanged\": true }\n")
	if err := os.WriteFile(path, original, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, report := range []map[string]any{
		{"status": "PASS", "domains": []auditDomainRow{{Policy: "DIRECT_REQUIRED", ASNs: []string{"AS64515"}, IPv4: auditFamily{Outcome: "TP"}}}},
		{"status": "SOURCE_UNAVAILABLE", "domains": []auditDomainRow{{Policy: "DIRECT_REQUIRED", ASNs: []string{"AS64515"}, IPv4: auditFamily{Outcome: "FN"}}}},
	} {
		if err := enqueueDNSBGPTargets(report, DNSBGPAuditOptions{EnqueueResearchStatePath: path}, time.Now()); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(raw, original) || len(report["enqueued_fn_asns"].([]string)) != 0 {
			t.Fatalf("state changed: %s, %v", raw, err)
		}
	}
}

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

func TestDNSBGPFindingBindsOnlyProblemIPToOrigin(t *testing.T) {
	space, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		if u.Host == "dns.google" {
			if u.Query().Get("type") == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db9::1"}]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"},{"type":1,"data":"198.51.100.1"}]}`))
		}
		switch u.Query().Get("resource") {
		case "192.0.2.1":
			return decodeStateJSON([]byte(`{"data":{"prefix":"192.0.2.0/24","asns":["64512"]}}`))
		case "198.51.100.1":
			return decodeStateJSON([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["64513"]}}`))
		default:
			return decodeStateJSON([]byte(`{"data":{"prefix":"2001:db9::/32","asns":["64514"]}}`))
		}
	}
	report := buildDNSBGPAudit([]controlDomain{{"example.org", "fixture", "DIRECT_REQUIRED"}}, space, fetch, nil, time.Now(), "")
	findings := report["findings"].([]map[string]any)
	if len(findings) != 2 {
		t.Fatalf("findings: %#v", findings)
	}
	for i, want := range []struct{ family, ip, prefix, asn string }{{"ipv4", "198.51.100.1", "198.51.100.0/24", "AS64513"}, {"ipv6", "2001:db9::1", "2001:db9::/32", "AS64514"}} {
		f := findings[i]
		if f["family"] != want.family || f["ip"] != want.ip || f["prefix"] != want.prefix || !slices.Equal(f["origin_asns"].([]string), []string{want.asn}) || f["decision_reason"] != "UNKNOWN" {
			t.Fatalf("finding %d: %#v", i, f)
		}
	}
}

func TestDNSBGPOriginRejectsUnrelatedPrefix(t *testing.T) {
	origin := resolveAuditOrigin(func(string) (map[string]any, error) {
		return decodeStateJSON([]byte(`{"data":{"prefix":"192.0.2.0/24","asns":["64512"]}}`))
	}, "198.51.100.1")
	if origin.prefix != "" || !slices.Equal(origin.asns, []string{"AS64512"}) {
		t.Fatalf("unexpected origin: %+v", origin)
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

func TestRepoControlDomainsTSVValid(t *testing.T) {
	rows, err := readControlDomains(filepath.Join("..", "..", ".github", "data", "v42-dns-audit-domains.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 57 {
		t.Fatalf("got %d control domains, want at least 57", len(rows))
	}
	policies := make(map[string]int)
	for _, row := range rows {
		if row.domain == "" || row.domain != strings.ToLower(row.domain) {
			t.Errorf("invalid domain %q", row.domain)
		}
		switch row.policy {
		case "DIRECT_REQUIRED", "PROXY_REQUIRED", "DOMAIN_POLICY", "UNKNOWN":
			policies[row.policy]++
		default:
			t.Errorf("invalid policy %q for %s", row.policy, row.domain)
		}
	}
	for _, policy := range []string{"DIRECT_REQUIRED", "PROXY_REQUIRED"} {
		if policies[policy] == 0 {
			t.Errorf("missing %s control domain", policy)
		}
	}
}
