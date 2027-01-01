package maint

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	maintasn "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
	maintpr "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/pr"
)

func TestDNSBGPAuditNoAAAAVsUnknownDoesNotDistortMetrics(t *testing.T) {
	space, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	})
	if err != nil {
		t.Fatal(err)
	}
	domains := []controlDomain{
		{"tp-dual.example", "bank", "DIRECT_REQUIRED", ""},
		{"fn-v6.example", "bank", "DIRECT_REQUIRED", ""},
		{"no-aaaa-1.example", "gov", "DIRECT_REQUIRED", ""},
		{"no-aaaa-2.example", "gov", "DIRECT_REQUIRED", ""},
		{"no-aaaa-3.example", "retail", "DIRECT_REQUIRED", ""},
		{"dns-fail.example", "retail", "DIRECT_REQUIRED", ""},
		{"servfail.example", "retail", "DIRECT_REQUIRED", ""},
		{"tn-dual.example", "foreign_control", "PROXY_REQUIRED", ""},
		{"domain-pol.example", "telegram_policy", "DOMAIN_POLICY", "policy"},
	}
	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		if u.Host == "stat.ripe.net" {
			if strings.Contains(endpoint, "/network-info/") {
				return decodeStateJSON([]byte(`{"data":{"prefix":"2001:db8:2::/48","asns":["64512"]}}`))
			}
			if strings.Contains(endpoint, "/routing-status/") {
				return decodeStateJSON([]byte(`{"status":"ok","data":{"resource":"2001:db8:2::/48","more_specifics":[]}}`))
			}
		}
		name, kind := u.Query().Get("name"), u.Query().Get("type")
		switch name {
		case "dns-fail.example":
			if kind == "AAAA" {
				return nil, fmt.Errorf("resolver timeout")
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.10"}]}`))
		case "servfail.example":
			if kind == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":2}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.11"}]}`))
		case "tp-dual.example":
			if kind == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db8:1::1"}]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}`))
		case "fn-v6.example":
			if kind == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db8:2::1"}]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.2"}]}`))
		case "tn-dual.example":
			if kind == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db8:9::1"}]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"198.51.100.1"}]}`))
		default:
			if kind == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.99"}]}`))
		}
	}

	report := buildDNSBGPAudit(domains, space, fetch, nil, time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC), "")
	v6 := report["metrics"].(map[string]any)["ipv6"].(map[string]any)

	// Strict separation: 3 NO_AAAA != 2 UNKNOWN (dns-fail + servfail), 1 DOMAIN_POLICY.
	if v6["NO_AAAA"] != 3 {
		t.Fatalf("expected NO_AAAA=3, got %v", v6["NO_AAAA"])
	}
	if v6["UNKNOWN"] != 2 {
		t.Fatalf("expected UNKNOWN=2 (strictly excluding NO_AAAA), got %v", v6["UNKNOWN"])
	}
	if v6["DOMAIN_POLICY"] != 1 {
		t.Fatalf("expected DOMAIN_POLICY=1, got %v", v6["DOMAIN_POLICY"])
	}
	if v6["TP"] != 1 || v6["FN"] != 1 || v6["TN"] != 1 || v6["FP"] != 0 || v6["evaluated_domains"] != 3 {
		t.Fatalf("unexpected IPv6 confusion counts: %+v", v6)
	}
	// Precision = 1/(1+0) = 1.0, Recall = 1/(1+1) = 0.5 — completely unaffected by NO_AAAA or UNKNOWN.
	if v6["precision"] != 1.0 || v6["recall"] != 0.5 {
		t.Fatalf("NO_AAAA or UNKNOWN distorted precision/recall: precision=%v recall=%v", v6["precision"], v6["recall"])
	}
	rows := report["domains"].([]auditDomainRow)
	for _, r := range rows {
		switch r.Domain {
		case "no-aaaa-1.example", "no-aaaa-2.example", "no-aaaa-3.example":
			if r.IPv6.DNSStatus != "NO_AAAA" || r.IPv6.Outcome != "NO_AAAA" {
				t.Fatalf("expected NO_AAAA outcome for %s, got %+v", r.Domain, r.IPv6)
			}
		case "dns-fail.example":
			if r.IPv6.DNSStatus != "DNS_UNAVAILABLE" || r.IPv6.Outcome != "UNKNOWN" {
				t.Fatalf("expected UNKNOWN outcome for dns-fail, got %+v", r.IPv6)
			}
		case "servfail.example":
			if r.IPv6.DNSStatus != "SERVFAIL" || r.IPv6.Outcome != "UNKNOWN" {
				t.Fatalf("expected UNKNOWN outcome for servfail, got %+v", r.IPv6)
			}
		}
	}
}

func TestDNSBGPAuditDiscoversMissingAAAARoutesWithIPv6MoreSpecifics(t *testing.T) {
	space, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
	})
	if err != nil {
		t.Fatal(err)
	}
	domains := []controlDomain{
		{"covered-v4-missing-v6.example", "bank", "DIRECT_REQUIRED", ""},
	}
	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		if u.Host == "dns.google" {
			if u.Query().Get("type") == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db8:100:42::1"}]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.50"}]}`))
		}
		if strings.Contains(endpoint, "/network-info/") {
			if u.Query().Get("resource") == "2001:db8:100:42::1" {
				return decodeStateJSON([]byte(`{"data":{"prefix":"2001:db8:100::/40","asns":["64500"]}}`))
			}
			return decodeStateJSON([]byte(`{"data":{"prefix":"192.0.2.0/24","asns":["64500"]}}`))
		}
		if strings.Contains(endpoint, "/routing-status/") {
			return decodeStateJSON([]byte(`{"status":"ok","data":{"resource":"2001:db8:100::/40","more_specifics":[{"prefix":"2001:db8:100::/48","origin":64599}]}}`))
		}
		return nil, fmt.Errorf("unexpected endpoint %s", endpoint)
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	report := buildDNSBGPAudit(domains, space, fetch, nil, now, "")
	gaps := DiscoverMissingAAAARoutes(domains, space, fetch, "")
	if len(gaps) != 1 {
		t.Fatalf("expected 1 missing AAAA route gap, got %+v", gaps)
	}
	g := gaps[0]
	if g.Domain != "covered-v4-missing-v6.example" || g.MissingAAAAIP != "2001:db8:100:42::1" ||
		g.CoveringPrefix != "2001:db8:100::/40" || g.MoreSpecificPrefix != "2001:db8:100::/48" ||
		!slices.Equal(g.OriginASNs, []string{"AS64599"}) || !g.MoreSpecificConflict {
		t.Fatalf("unexpected missing AAAA gap attribution: %+v", g)
	}

	// Enqueue into research state and verify the more-specific origin AS64599 is enqueued with missing-aaaa tag.
	statePath := filepath.Join(t.TempDir(), "v42-asn-research-state.json")
	if err := enqueueDNSBGPTargets(report, DNSBGPAuditOptions{EnqueueResearchStatePath: statePath}, now); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report["enqueued_fn_asns"].([]string), []string{"AS64599"}) {
		t.Fatalf("expected more-specific AS64599 enqueued, got %v", report["enqueued_fn_asns"])
	}
	state, err := loadResearchProgress(statePath)
	if err != nil {
		t.Fatal(err)
	}
	entry := state["candidates"].(map[string]any)["64599"].(map[string]any)
	rawSources, _ := json.Marshal(entry["evidence_sources"])
	if !strings.Contains(string(rawSources), "dns-bgp-audit:missing-aaaa") {
		t.Fatalf("expected dns-bgp-audit:missing-aaaa source, got %s", rawSources)
	}
}

func TestControlDomainsValidationRejectsDuplicatesAndUppercase(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"uppercase domain", "domain\tcategory\texpected_policy\tnotes\nYandex.ru\tsearch\tDIRECT_REQUIRED\tupper\n"},
		{"duplicate domain", "domain\tcategory\texpected_policy\tnotes\nyandex.ru\tsearch\tDIRECT_REQUIRED\tone\nyandex.ru\tsearch\tDIRECT_REQUIRED\ttwo\n"},
		{"trailing dot", "domain\tcategory\texpected_policy\tnotes\nyandex.ru.\tsearch\tDIRECT_REQUIRED\tdot\n"},
		{"utf8 bom", "\xef\xbb\xbfdomain\tcategory\texpected_policy\tnotes\nyandex.ru\tsearch\tDIRECT_REQUIRED\tbom\n"},
		{"crlf", "domain\tcategory\texpected_policy\tnotes\r\nyandex.ru\tsearch\tDIRECT_REQUIRED\tcrlf\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".tsv")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ValidateControlDomainsFile(p); err == nil {
				t.Fatalf("expected validation failure for %s", tc.name)
			}
		})
	}

	// Validate actual repository control domains file.
	repoPath := filepath.Join("..", "..", ".github", "data", "v42-dns-audit-domains.tsv")
	count, err := ValidateControlDomainsFile(repoPath)
	if err != nil {
		t.Fatalf("repo v42-dns-audit-domains.tsv failed strict validation: %v", err)
	}
	if count < 238 {
		t.Fatalf("expected expanded control domains list, got %d", count)
	}
}

func TestPureIPv6AdmissionPRSyncWithInMemoryTransport(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	headSHA := strings.Repeat("a", 40)
	baseSHA := strings.Repeat("b", 40)
	fp := strings.Repeat("c", 64)
	state := map[string]any{
		"schema":        "v42-asn-research-state-v1",
		"state_version": 1,
		"candidates": map[string]any{
			"64520": map[string]any{
				"asn":                64520,
				"lifecycle_status":   "ADMISSION_PLANNED",
				"admission_batch_id": "adm-ipv6-only-1",
			},
		},
		"admission_batches": map[string]any{
			"adm-ipv6-only-1": map[string]any{
				"batch_id":             "adm-ipv6-only-1",
				"asns":                 []any{64520},
				"branch":               "auto/v42-asn-admission",
				"status":               "ADMISSION_PLANNED",
				"evidence_fingerprint": fp,
				"base_sha":             baseSHA,
			},
		},
	}
	transport := maintpr.NewInMemoryPRTransport(nil)
	res := maintpr.SyncManagedPR(state, transport, maintpr.SyncManagedPROptions{
		Kind:                "admission",
		Repo:                "SpeedeMiner/Geoip-ru-server",
		Branch:              "auto/v42-asn-admission",
		BatchID:             "adm-ipv6-only-1",
		HeadSHA:             headSHA,
		BaseSHA:             baseSHA,
		Title:               "chore(v42): admit pure-IPv6 ASN AS64520",
		Body:                fmt.Sprintf("{\"batch_uncovered_v4_ips\":0,\"batch_uncovered_v6_ips\":\"1208925819614629174706176\",\"ipv6_only_batch\":true,\"evidence_fingerprint\":%q}", fp),
		EvidenceFingerprint: fp,
		AutoMergeEnabled:    true,
		Now:                 now,
	})
	if res.Status != "PR_CREATED" || res.Action != "created" || !res.AutoMergeEnabled || transport.CreateCalls != 1 {
		t.Fatalf("expected pure-IPv6 PR created with auto-merge, got %+v (creates=%d)", res, transport.CreateCalls)
	}
}

func TestDNSBGPAuditDetectsGlobalGuardIPv6Subprefix(t *testing.T) {
	space, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
	})
	if err != nil {
		t.Fatal(err)
	}
	domains := []controlDomain{
		{"guard-subprefix.example", "bank", "DIRECT_REQUIRED", ""},
	}
	guards := map[uint32]bool{13335: true}

	fetch := func(endpoint string) (map[string]any, error) {
		u, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		if u.Host == "dns.google" {
			if u.Query().Get("type") == "AAAA" {
				return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":28,"data":"2001:db8:142::1"}]}`))
			}
			return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.50"}]}`))
		}
		if strings.Contains(endpoint, "/network-info/") {
			if u.Query().Get("resource") == "2001:db8:142::1" {
				return decodeStateJSON([]byte(`{"data":{"prefix":"2001:db8:100::/40","asns":["64500"]}}`))
			}
			return decodeStateJSON([]byte(`{"data":{"prefix":"192.0.2.0/24","asns":["64500"]}}`))
		}
		if strings.Contains(endpoint, "/routing-status/") {
			return decodeStateJSON([]byte(`{"status":"ok","data":{"resource":"2001:db8:100::/40","more_specifics":[{"prefix":"2001:db8:142::/48","origin":13335}]}}`))
		}
		return nil, fmt.Errorf("unexpected endpoint %s", endpoint)
	}

	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	report := buildDNSBGPAudit(domains, space, fetch, nil, now, "", guards)
	findings := report["findings"].([]map[string]any)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %+v", findings)
	}
	f := findings[0]
	if f["more_specific_conflict"] != true || f["more_specific_global_guard"] != true || f["has_global_guard_subprefix"] != true {
		t.Fatalf("expected Global Guard subprefix flags on finding, got %+v", f)
	}
	guardRoutes, ok := f["global_guard_routes"].([]maintasn.IPv6MoreSpecificRoute)
	if !ok || len(guardRoutes) != 1 || guardRoutes[0].OriginASN != 13335 || guardRoutes[0].Prefix != "2001:db8:142::/48" {
		t.Fatalf("expected AS13335 in global_guard_routes, got %+v", f["global_guard_routes"])
	}

	gaps := DiscoverMissingAAAARoutes(domains, space, fetch, "", guards)
	if len(gaps) != 1 || !gaps[0].MoreSpecificConflict || !gaps[0].MoreSpecificGlobalGuard || !gaps[0].HasGlobalGuardSubprefix || !slices.Equal(gaps[0].OriginASNs, []string{"AS13335"}) {
		t.Fatalf("unexpected Global Guard MissingAAAARouteGap: %+v", gaps)
	}

	// End-to-end RunDNSBGPAuditWithOptions loads v41-global-infrastructure-asns.tsv from DataDir.
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	guardTSV := "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.com\n"
	if err := os.WriteFile(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"), []byte(guardTSV), 0o600); err != nil {
		t.Fatal(err)
	}
	domainsPath := filepath.Join(dataDir, "v42-dns-audit-domains.tsv")
	if err := os.WriteFile(domainsPath, []byte("domain\tcategory\texpected_policy\tnotes\nguard-subprefix.example\tbank\tDIRECT_REQUIRED\ttest\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			doc, err := fetch(req.URL.String())
			if err != nil {
				return nil, err
			}
			body, err := json.Marshal(doc)
			if err != nil {
				return nil, err
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(string(body))),
				Request:    req,
			}, nil
		}),
	}
	outPath := filepath.Join(t.TempDir(), "audit.json")
	if err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{
		DataDir:     dataDir,
		ReleaseDir:  releaseDir,
		DomainsPath: domainsPath,
		OutPath:     outPath,
		HTTPClient:  httpClient,
		Now:         func() time.Time { return now },
	}); err != nil {
		t.Fatalf("RunDNSBGPAuditWithOptions failed: %v", err)
	}
	doc, err := readJSONMap(outPath)
	if err != nil {
		t.Fatal(err)
	}
	outFindings := doc["findings"].([]any)
	if len(outFindings) != 1 {
		t.Fatalf("expected 1 finding in written report, got %+v", outFindings)
	}
	of := outFindings[0].(map[string]any)
	if of["has_global_guard_subprefix"] != true || of["more_specific_global_guard"] != true || of["more_specific_conflict"] != true {
		t.Fatalf("RunDNSBGPAuditWithOptions did not record Global Guard subprefix flags: %+v", of)
	}
}
