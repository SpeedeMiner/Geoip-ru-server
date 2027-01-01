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

func TestDNSBGPAuditEnqueuesProblemOrigins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v42-asn-research-state.json")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	report := map[string]any{"status": "REVIEW_REQUIRED", "findings": []map[string]any{
		{"domain": "one.example", "outcome": "FN", "family": "ipv4", "ip": "192.0.2.1", "prefix": "192.0.2.0/24", "origin_asns": []string{"AS64512"}},
		{"domain": "two.example", "outcome": "FP", "family": "ipv6", "ip": "2001:db8::1", "prefix": "2001:db8::/32", "origin_asns": []string{"AS64513"}},
		{"domain": "invalid.example", "outcome": "FN", "family": "ipv4", "ip": "198.51.100.1", "prefix": "192.0.2.0/24", "origin_asns": []string{"AS64514"}},
	}}
	opts := DNSBGPAuditOptions{EnqueueResearchStatePath: path}
	if err := enqueueDNSBGPTargets(report, opts, now); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report["enqueued_fn_asns"].([]string), []string{"AS64512"}) || !slices.Equal(report["enqueued_fp_asns"].([]string), []string{"AS64513"}) {
		t.Fatalf("incorrect targets: %v", report)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	candidates := state["candidates"].(map[string]any)
	if len(candidates) != 2 {
		t.Fatalf("incorrect candidates: %s", raw)
	}
	for key, reason := range map[string]string{"64512": "dns-bgp-audit FN: domain=one.example family=ipv4 ip=192.0.2.1 prefix=192.0.2.0/24", "64513": "dns-bgp-audit FP: domain=two.example family=ipv6 ip=2001:db8::1 prefix=2001:db8::/32"} {
		entry := candidates[key].(map[string]any)
		b, _ := json.Marshal(entry["discovery_reasons"])
		if !strings.Contains(string(b), reason) || entry["automatic_admission"] != false {
			t.Fatalf("incorrect evidence: %s", raw)
		}
		observations, ok := entry["dns_routing_observations"].(map[string]any)
		if !ok || len(observations) != 1 {
			t.Fatalf("missing structured evidence: %s", raw)
		}
		for _, item := range observations {
			observation := item.(map[string]any)
			if fmt.Sprint(observation["origin_asn"]) != key || (key == "64512" && observation["family"] != "ipv4") || (key == "64513" && observation["family"] != "ipv6") {
				t.Fatalf("mismatched structured evidence: %#v", observation)
			}
		}
	}
	if err := enqueueDNSBGPTargets(report, opts, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatalf("repeat changed state: %v", err)
	}
	entry := candidates["64512"].(map[string]any)
	entry["lifecycle_status"] = "PUBLISHED"
	entry["dns_research_completed_at"] = entry["dns_research_requested_at"]
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	report["findings"] = []map[string]any{{"domain": "three.example", "outcome": "FN", "family": "ipv4", "ip": "198.51.100.1", "prefix": "198.51.100.0/24", "origin_asns": []string{"AS64512"}}}
	if err := enqueueDNSBGPTargets(report, opts, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	state, err = loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	entry = state["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["lifecycle_status"] != "PUBLISHED" || entry["dns_research_requested_at"] == entry["dns_research_completed_at"] {
		t.Fatalf("known ASN was not rescheduled: %#v", entry)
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

func TestDNSBGPAuditReschedulesFindingForChangedRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "research.json")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	report := map[string]any{"status": "REVIEW_REQUIRED", "release_dat_sha256": strings.Repeat("a", 64), "findings": []map[string]any{{"domain": "example.test", "outcome": "FN", "family": "ipv4", "ip": "198.51.100.1", "prefix": "198.51.100.0/24", "origin_asns": []string{"AS64512"}}}}
	opts := DNSBGPAuditOptions{EnqueueResearchStatePath: path}
	if err := enqueueDNSBGPTargets(report, opts, now); err != nil {
		t.Fatal(err)
	}
	if err := enqueueDNSBGPTargets(report, opts, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(report["enqueued_fn_asns"].([]string)) != 0 {
		t.Fatalf("unchanged release requeued: %#v", report)
	}
	report["release_dat_sha256"] = strings.Repeat("b", 64)
	if err := enqueueDNSBGPTargets(report, opts, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := state["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["dns_research_requested_dat_sha256"] != strings.Repeat("b", 64) || !researchTime(entry["dns_research_requested_at"]).Equal(now.Add(2*time.Hour)) {
		t.Fatalf("new release not scheduled: %#v", entry)
	}
}

func TestDNSBGPAuditControlSample(t *testing.T) {
	space, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")})
	if err != nil {
		t.Fatal(err)
	}
	domains := []controlDomain{
		{"direct.example", "fixture", "DIRECT_REQUIRED", ""},
		{"proxy.example", "fixture", "PROXY_REQUIRED", ""},
		{"domain.example", "fixture", "DOMAIN_POLICY", ""},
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
				if rows[0].IPv4.Outcome != "FN" || rows[1].IPv4.Outcome != "FP" || rows[2].IPv4.Outcome != "DOMAIN_POLICY" || rows[0].IPv6.Outcome != "NO_AAAA" || len(rep["findings"].([]map[string]any)) != 2 {
					t.Fatalf("incorrect outcomes: %v", rows)
				}
			}
		})
	}
}

func TestAuditMetricsIncludeUnknownPolicy(t *testing.T) {
	rows := []auditDomainRow{
		{IPv4: auditFamily{IPs: []string{"192.0.2.1"}, Outcome: "TP"}},
		{IPv4: auditFamily{IPs: []string{"198.51.100.1"}, Outcome: "UNKNOWN_POLICY"}},
		{IPv4: auditFamily{Outcome: "UNKNOWN"}},
	}
	metrics := auditMetrics(rows, false)
	if metrics["UNKNOWN"] != 2 || metrics["resolved_domains"] != 2 || metrics["total_domains"] != 3 {
		t.Fatalf("unknown observations omitted from sample: %v", metrics)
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
	report := buildDNSBGPAudit([]controlDomain{{"example.org", "fixture", "DIRECT_REQUIRED", ""}}, space, fetch, nil, time.Now(), "")
	findings := report["findings"].([]map[string]any)
	if len(findings) != 2 {
		t.Fatalf("findings: %#v", findings)
	}
	for i, want := range []struct{ family, ip, prefix, asn string }{{"ipv4", "198.51.100.1", "198.51.100.0/24", "AS64513"}, {"ipv6", "2001:db9::1", "2001:db9::/32", "AS64514"}} {
		f := findings[i]
		if f["family"] != want.family || f["ip"] != want.ip || f["prefix"] != want.prefix || !slices.Equal(f["origin_asns"].([]string), []string{want.asn}) || f["decision_reason"] != "NEEDS_INVESTIGATION" {
			t.Fatalf("finding %d: %#v", i, f)
		}
	}
}

func TestDNSBGPOriginRejectsUnrelatedPrefix(t *testing.T) {
	origin := resolveAuditOrigin(func(string) (map[string]any, error) {
		return decodeStateJSON([]byte(`{"data":{"prefix":"192.0.2.0/24","asns":["64512"]}}`))
	}, "198.51.100.1")
	if origin.prefix != "" || len(origin.asns) != 0 || !origin.invalidPrefix {
		t.Fatalf("unexpected origin: %+v", origin)
	}
}

func TestDNSBGPRejectsMappedIPv4AsIPv6(t *testing.T) {
	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, err
		}
		if u.Query().Get("type") == "AAAA" {
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"::ffff:192.0.2.1"}]}`))
		}
		return decodeStateJSON([]byte(`{"Status":0,"Answer":[]}`))
	}
	result := resolveAuditDNS(fetch, "example.test", "")
	if !result.sourceError || len(result.aaaa) != 0 {
		t.Fatalf("mapped IPv4 accepted as IPv6: %+v", result)
	}
}

func TestDNSBGPFindingUsesOnlyIncorrectDirectAddresses(t *testing.T) {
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
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db8::1"},{"type":28,"data":"2001:db9::1"}]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"},{"type":1,"data":"198.51.100.1"}]}`))
		}
		ip := u.Query().Get("resource")
		prefix, asn := "198.51.100.0/24", "64514"
		switch ip {
		case "192.0.2.1":
			prefix, asn = "192.0.2.0/24", "64512"
		case "2001:db8::1":
			prefix, asn = "2001:db8::/32", "64513"
		case "2001:db9::1":
			prefix = "2001:db9::/32"
		}
		return decodeStateJSON([]byte(fmt.Sprintf(`{"data":{"prefix":%q,"asns":[%q]}}`, prefix, asn)))
	}
	report := buildDNSBGPAudit([]controlDomain{{"proxy.example", "fixture", "PROXY_REQUIRED", ""}}, space, fetch, nil, time.Now(), "")
	findings := report["findings"].([]map[string]any)
	if len(findings) != 2 || findings[0]["ip"] != "192.0.2.1" || findings[1]["ip"] != "2001:db8::1" || !slices.Equal(findings[0]["origin_asns"].([]string), []string{"AS64512"}) || !slices.Equal(findings[1]["origin_asns"].([]string), []string{"AS64513"}) {
		t.Fatalf("incorrect FP findings: %#v", findings)
	}
}

func TestKazakhstanSharedCDNDomainsUseDomainPolicy(t *testing.T) {
	domains, err := readControlDomains("../../.github/data/v42-dns-audit-domains.tsv")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"kcell.kz": false, "activ.kz": false}
	for _, d := range domains {
		if _, ok := want[d.domain]; !ok {
			continue
		}
		if d.policy != "DOMAIN_POLICY" || !strings.Contains(d.notes, "AS13335") {
			t.Fatalf("missing reviewed classification: %+v", d)
		}
		for _, ip := range []string{"104.18.22.102", "2606:4700::6812:1666"} {
			family := evaluateAuditFamily(d.policy, []string{ip}, ipset.Space{}, "OK")
			if family.Outcome != "DOMAIN_POLICY" || family.Classification != "DOMAIN_SPECIFIC_POLICY_REVIEW" {
				t.Fatalf("IP membership treated as FN for %s: %+v", d.domain, family)
			}
		}
		want[d.domain] = true
	}
	for domain, found := range want {
		if !found {
			t.Fatalf("missing %s", domain)
		}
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
			report := buildDNSBGPAudit([]controlDomain{{"example.org", "fixture", "DIRECT_REQUIRED", ""}}, ipset.Space{}, fetch, nil, time.Now(), subnet)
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
