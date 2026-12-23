package maint

import (
	"context"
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
)

func TestParseRUBlockedDomains(t *testing.T) {
	input := "# comment\ndomain:Example.COM\nfull:sub.example.org\nplain.example\n" +
		"regexp:^bad.example$\nkeyword:word.example\ninvalid host\n127.0.0.1\n123.456\n" +
		"domain:example.com # duplicate\nfull:-bad.example\ndomain:bad..example\n"
	got, err := parseRUBlockedDomains(strings.NewReader(input))
	if err != nil || !slices.Equal(got, []string{"example.com", "plain.example", "sub.example.org"}) {
		t.Fatalf("domains=%v err=%v", got, err)
	}
	if _, err := parseRUBlockedDomains(strings.NewReader("regexp:.*\n# empty\n")); err == nil {
		t.Fatal("empty source accepted")
	}
}

func TestRUBlockedDailyRotation(t *testing.T) {
	domains := make([]string, 2000)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%d.example", i)
	}
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	first := sampleRUBlocked(domains, 150, now)
	slices.Reverse(domains)
	if !slices.Equal(first, sampleRUBlocked(domains, 150, now.Add(12*time.Hour))) {
		t.Fatal("unstable sample")
	}
	seen := map[string]bool{}
	for day := range 7 {
		for _, domain := range sampleRUBlocked(domains, 150, now.AddDate(0, 0, day)) {
			seen[domain] = true
		}
	}
	if len(seen) != 1050 {
		t.Fatalf("weekly coverage=%d", len(seen))
	}
}

func TestRUBlockedAuditClassifications(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	write := func(dir, name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ru := write(releaseDir, "geoip_RU_registered_asns.txt", "# RU\nAS64515\n")
	by := write(releaseDir, "geoip_BY_KZ_registered_asns.txt", "# BY/KZ\nAS64516\n")
	write(releaseDir, corporateOriginIndex, "# regional index\n# rir_ru_asn_registry_sha256="+sha256HexFile(t, ru)+"\n# rir_by_kz_asn_registry_sha256="+sha256HexFile(t, by)+"\n192.0.2.0/24 # AS64515[RIR-RU]\n")
	source := write(t.TempDir(), "domains.txt", "domain:blocked.example\n")
	for _, tc := range []struct {
		name, ip               string
		asn                    uint32
		status, classification string
		expected               int
	}{
		{"RIR RU", "192.0.2.1", 64515, "PASS", "EXPECTED_DOMAIN_POLICY", 1},
		{"RIR BY/KZ", "192.0.2.1", 64516, "PASS", "EXPECTED_DOMAIN_POLICY", 1},
		{"company", "192.0.2.1", 64512, "PASS", "EXPECTED_DOMAIN_POLICY", 1},
		{"overlay", "192.0.2.1", 64514, "PASS", "EXPECTED_DOMAIN_POLICY", 1},
		{"foreign", "192.0.2.1", 64599, "REVIEW_REQUIRED", "FOREIGN_LEAK", 0},
		{"global guard", "192.0.2.1", 13335, "REVIEW_REQUIRED", "FOREIGN_LEAK", 0},
		{"outside DAT", "198.51.100.1", 13335, "PASS", "OK", 0},
		{"IPv6 foreign", "2001:db8:1::1", 64599, "REVIEW_REQUIRED", "FOREIGN_LEAK", 0},
		{"unknown origin", "192.0.2.1", 0, "SOURCE_UNAVAILABLE", "UNKNOWN_ORIGIN", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Host {
				case "dns.google":
					if r.URL.Query().Get("edns_client_subnet") != ruBlockedECS {
						return nil, fmt.Errorf("missing ECS")
					}
					kind := r.URL.Query().Get("type")
					if (kind == "AAAA") == strings.Contains(tc.ip, ":") {
						code := 1
						if kind == "AAAA" {
							code = 28
						}
						return jsonResponse(200, map[string]any{"Status": 0, "Answer": []any{map[string]any{"type": code, "data": tc.ip}}}), nil
					}
					return jsonResponse(200, map[string]any{"Status": 0, "Answer": []any{}}), nil
				case "stat.ripe.net":
					asns := []uint32{}
					if tc.asn != 0 {
						asns = append(asns, tc.asn)
					}
					return jsonResponse(200, map[string]any{"data": map[string]any{"asns": asns}}), nil
				default:
					return nil, fmt.Errorf("unexpected host %s", r.URL.Host)
				}
			})}
			out := filepath.Join(t.TempDir(), "report.json")
			err := RunRUBlockedFPAudit(RUBlockedFPAuditOptions{SourceFile: source, ReleaseDir: releaseDir, DataDir: dataDir, OutPath: out, HTTPClient: client, MaxDomains: 1})
			if err != nil {
				t.Fatal(err)
			}
			doc, err := readJSONMap(out)
			if err != nil {
				t.Fatal(err)
			}
			if doc["status"] != tc.status || doc["advisory_only"] != true || healthInt64(doc["expected_domain_policy_count"]) != int64(tc.expected) {
				t.Fatalf("report=%v", doc)
			}
			obs := doc["observations"].([]any)
			if len(obs) != 1 || obs[0].(map[string]any)["classification"] != tc.classification {
				t.Fatalf("observations=%v", obs)
			}
			alert, err := RunQualityAlert(QualityAlertOptions{DryRun: true, RUBlockedFPPath: out})
			if err != nil {
				t.Fatal(err)
			}
			if tc.status == "REVIEW_REQUIRED" {
				if alert.Status != "ALERT" || alert.Action != "CREATE" || len(alert.Findings) != 1 || alert.Findings[0].Category != "RU-BLOCKED Foreign IP Leak" || !strings.Contains(alert.Findings[0].Detail, fmt.Sprintf("AS%d", tc.asn)) {
					t.Fatalf("alert=%+v", alert)
				}
			} else if alert.Status != "CLEAN" {
				t.Fatalf("unexpected alert=%+v", alert)
			}
		})
	}
	// A stale or modified inventory must never be used to infer foreign ASNs.
	write(releaseDir, "geoip_RU_registered_asns.txt", "AS64599\n")
	if _, err := loadRUBlockedPolicy(releaseDir, dataDir); err == nil {
		t.Fatal("unbound RIR registry accepted")
	}
}

func TestRUBlockedSourceLimitsAndOutage(t *testing.T) {
	if _, err := readRUBlockedLimited(strings.NewReader("12345"), 4); err == nil {
		t.Fatal("oversize accepted")
	}
	if b, err := readRUBlockedLimited(strings.NewReader("1234"), 4); err != nil || string(b) != "1234" {
		t.Fatalf("%q %v", b, err)
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.String() != ruBlockedSource {
			return nil, fmt.Errorf("unexpected request")
		}
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"http://raw.githubusercontent.com/unsafe"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	if _, err := readRUBlockedSource(context.Background(), client, ""); err == nil {
		t.Fatal("HTTP redirect accepted")
	}
	out := filepath.Join(t.TempDir(), "report.json")
	if err := RunRUBlockedFPAudit(RUBlockedFPAuditOptions{HTTPClient: client, OutPath: out}); err != nil {
		t.Fatal(err)
	}
	doc, err := readJSONMap(out)
	if err != nil || doc["status"] != "SOURCE_UNAVAILABLE" {
		t.Fatalf("%v %v", doc, err)
	}
}

func TestRUBlockedOutputsCannotOverwriteInputs(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0755); err != nil {
		t.Fatal(err)
	}
	for _, opts := range []RUBlockedFPAuditOptions{
		{DataDir: data, OutPath: filepath.Join(data, "state.json")},
		{ReleaseDir: root, OutPath: filepath.Join(root, "manifest.json")},
		{SourceFile: filepath.Join(root, "source.json"), OutPath: filepath.Join(root, "source.json")},
		{DataDir: data, OutPath: filepath.Join(root, "report.json"), SummaryPath: filepath.Join(data, "registry.tsv")},
	} {
		if err := RunRUBlockedFPAudit(opts); err == nil {
			t.Fatalf("unsafe output accepted: %+v", opts)
		}
	}
}

func TestRUBlockedUnknownAndMixedOrigins(t *testing.T) {
	space, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		if u.Host == "stat.ripe.net" {
			return decodeStateJSON([]byte(`{"data":{"asns":[64512,13335]}}`))
		}
		if u.Query().Get("type") == "AAAA" {
			return decodeStateJSON([]byte(`{"Status":0}`))
		}
		return decodeStateJSON([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}`))
	}
	r := buildRUBlockedReport(context.Background(), []string{"mixed.example"}, space, ruBlockedPolicy{regional: map[uint32]bool{64512: true, 13335: true}, global: map[uint32]bool{13335: true}}, fetch)
	if r.Status != "REVIEW_REQUIRED" || len(r.ForeignLeaks) != 1 || r.ForeignLeaks[0].OriginASN != 13335 || r.ExpectedDomainPolicyCount != 1 {
		t.Fatalf("%+v", r)
	}
}
