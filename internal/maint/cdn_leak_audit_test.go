package maint

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"testing"
	"time"
)

func TestNewCDNFeedFormats(t *testing.T) {
	for _, tc := range []struct {
		name, format, body string
		want               []string
	}{
		{"apple", "geofeed_csv", "# comment\n192.0.2.129/25,US,US-CA,City,\n2001:db8::/32,US,,,", []string{"192.0.2.128/25", "2001:db8::/32"}},
		{"starlink", "geofeed_csv", "198.51.100.0/24,CA,CA-ON,Toronto,\n2001:db8:1::/48,CA,,,", []string{"198.51.100.0/24", "2001:db8:1::/48"}},
		{"bunny", "bunny_json", `["192.0.2.1","2001:db8::1","198.51.100.129/25","2001:db8:1::/48"]`, []string{"192.0.2.1/32", "2001:db8::1/128", "198.51.100.128/25", "2001:db8:1::/48"}},
		{"openai", "google_json", `{"creationTime":"today","prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"}]}`, []string{"192.0.2.0/24", "2001:db8::/32"}},
		{"azure", "azure_service_tags_json", `{"values":[{"properties":{"addressPrefixes":["192.0.2.0/24"]}},{"properties":{"addressPrefixes":["2001:db8::/32"]}}]}`, []string{"192.0.2.0/24", "2001:db8::/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCDNFeed([]byte(tc.body), tc.format)
			if err != nil {
				t.Fatal(err)
			}
			var values []string
			for _, p := range got {
				values = append(values, p.String())
			}
			if !reflect.DeepEqual(values, tc.want) {
				t.Fatalf("got %v, want %v", values, tc.want)
			}
		})
	}
	for _, tc := range []struct{ format, body string }{
		{"bunny_json", `["bad"]`}, {"bunny_json", `[]`}, {"google_json", `{"prefixes":[{}]}`},
		{"azure_service_tags_json", `{"values":[{"properties":{"addressPrefixes":["bad"]}}]}`},
		{"azure_service_tags_json", `{"values":[]}`}, {"geofeed_csv", "bad,US"},
	} {
		if _, err := parseCDNFeed([]byte(tc.body), tc.format); err == nil {
			t.Errorf("expected error for %s %s", tc.format, tc.body)
		}
	}
}

func TestCDNLeakAuditHTTPClientDefaultsToTimeout(t *testing.T) {
	if got := cdnLeakAuditHTTPClient(nil); got.Timeout != 15*time.Second {
		t.Fatalf("default HTTP timeout = %s, want 15s", got.Timeout)
	}
	override := &http.Client{}
	if got := cdnLeakAuditHTTPClient(override); got != override {
		t.Fatal("caller-provided HTTP client was not preserved")
	}
}

type cdnTestTransport func(*http.Request) (*http.Response, error)

func (f cdnTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAzureCDNResolutionAndFailure(t *testing.T) {
	old := "https://download.microsoft.com/download/old/ServiceTags_Public_20260101.json"
	newURL := "https://download.microsoft.com/download/new/ServiceTags_Public_20261221.json"
	page := `<a href="` + old + `">old</a><a href="` + newURL + `">new</a>`
	got, err := resolveAzureDownload([]byte(page))
	if err != nil || got != newURL {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{
		"https://download.microsoft.com.evil.test/ServiceTags_Public_20261221.json",
		"https://download.microsoft.com@evil.test/ServiceTags_Public_20261221.json",
		"http://download.microsoft.com/ServiceTags_Public_20261221.json",
		"https://download.microsoft.com/ServiceTags_Public_20261221.json.exe",
	} {
		if _, err := resolveAzureDownload([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	client := &http.Client{Transport: cdnTestTransport(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, page
		if r.URL.Host == "download.microsoft.com" {
			if r.URL.String() != newURL {
				t.Errorf("unexpected download %s", r.URL)
			}
			body = `{"values":[{"properties":{"addressPrefixes":["192.0.2.0/24"]}}]}`
		}
		if r.URL.Host == "example.test" {
			body = `["198.51.100.0/24"]`
		}
		if r.URL.Path == "/unavailable" {
			status, body = http.StatusServiceUnavailable, "down"
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil
	})}
	gotPrefixes, err := fetchCDNFeed(client, CDNFeedSpec{"azure_public", "https://www.microsoft.com/page", "azure_service_tags_json"})
	if err != nil || !reflect.DeepEqual(gotPrefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Fatalf("%v %v", gotPrefixes, err)
	}
	_, release := setupQualityAuditFixtures(t)
	out := filepath.Join(t.TempDir(), "report.json")
	err = RunCDNLeakAudit(CDNLeakAuditOptions{ReleaseDir: release, OutPath: out, HTTPClient: client, Feeds: []CDNFeedSpec{
		{"azure_public", "https://www.microsoft.com/unavailable", "azure_service_tags_json"},
		{"bunnycdn", "https://example.test/page", "bunny_json"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report cdnLeakReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if !report.AdvisoryOnly || report.Status != "PARTIAL_SOURCE_UNAVAILABLE" || report.Providers[0].Status != "SOURCE_UNAVAILABLE" || report.Providers[1].Status != "PASS" {
		t.Fatalf("%+v", report)
	}
	if _, err := readCDNURL(context.Background(), client, "https://www.microsoft.com/page", 4); err == nil {
		t.Fatal("expected size limit error")
	}
}

func TestCDNLeakAudit(t *testing.T) {
	_, release := setupQualityAuditFixtures(t)
	bodies := map[string]string{
		"/plain":   "192.0.2.129/25\n2001:db8:1::/49",
		"/fastly":  "{\"addresses\":[\"192.0.2.129/25\"],\"ipv6_addresses\":[\"2001:db8:1::/49\"]}",
		"/aws":     "{\"prefixes\":[{\"ip_prefix\":\"192.0.2.129/25\"}],\"ipv6_prefixes\":[{\"ipv6_prefix\":\"2001:db8:1::/49\"}]}",
		"/google":  "{\"prefixes\":[{\"ipv4Prefix\":\"192.0.2.129/25\"},{\"ipv6Prefix\":\"2001:db8:1::/49\"}]}",
		"/oracle":  "{\"regions\":[{\"cidrs\":[{\"cidr\":\"192.0.2.129/25\"},{\"cidr\":\"2001:db8:1::/49\"}]}]}",
		"/geofeed": "# RFC 8805\n\n 192.0.2.129/25,US,CA,, \n2001:db8:1::/49,US,,,\n",
		"/github":  "{\"web\":[\"192.0.2.129/25\"],\"api\":[\"\"],\"actions\":[\"2001:db8:1::/49\"]}",
		"/clean":   "198.51.100.0/24",
		"/invalid": "192.0.2.0/24\nbad",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "Geoip-ru-server-v42-cdn-audit/1.0" {
			t.Errorf("unexpected User-Agent %q", r.UserAgent())
		}
		if body, ok := bodies[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		http.Error(w, "unavailable", 503)
	}))
	defer srv.Close()
	feeds := []CDNFeedSpec{
		{"plain", srv.URL + "/plain", "plain"}, {"fastly", srv.URL + "/fastly", "fastly_json"},
		{"aws", srv.URL + "/aws", "aws_json"}, {"google", srv.URL + "/google", "google_json"}, {"oracle", srv.URL + "/oracle", "oracle_json"},
		{"digitalocean", srv.URL + "/geofeed", "geofeed_csv"}, {"github", srv.URL + "/github", "github_meta_json"},
	}
	clean := CDNFeedSpec{"clean", srv.URL + "/clean", "plain"}
	bad := CDNFeedSpec{"bad", srv.URL + "/invalid", "plain"}
	down := CDNFeedSpec{"down", srv.URL + "/down", "plain"}
	for _, tc := range []struct {
		name, status string
		feeds        []CDNFeedSpec
		total        int
	}{
		{"leak", "LEAK_DETECTED", feeds, 14},
		{"pass", "PASS", []CDNFeedSpec{clean}, 0},
		{"partial", "PARTIAL_SOURCE_UNAVAILABLE", []CDNFeedSpec{clean, bad}, 0},
		{"unavailable", "SOURCE_UNAVAILABLE", []CDNFeedSpec{bad, down}, 0},
		{"leak_priority", "LEAK_DETECTED", []CDNFeedSpec{bad, feeds[0]}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "report.json")
			err := RunCDNLeakAudit(CDNLeakAuditOptions{ReleaseDir: release, OutPath: out, Limit: 1, Feeds: tc.feeds, HTTPClient: srv.Client(), Now: func() time.Time { return time.Unix(0, 0) }})
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			var report cdnLeakReport
			if err = json.Unmarshal(data, &report); err != nil {
				t.Fatal(err)
			}
			if report.Status != tc.status || report.TotalOverlapCIDRs != tc.total || !report.AdvisoryOnly || report.Schema != "v42-cdn-leak-audit-v1" || report.GeneratedAt != "1970-01-01T00:00:00Z" {
				t.Fatalf("%+v", report)
			}
			for i, p := range report.Providers {
				if i > 0 && report.Providers[i-1].Name > p.Name {
					t.Fatal("unsorted providers")
				}
				if p.Status == "LEAK_DETECTED" && (p.OverlapCount != 2 || !reflect.DeepEqual(p.OverlapCIDRs, []string{"192.0.2.128/25"})) {
					t.Fatalf("%+v", p)
				}
			}
		})
	}
}
