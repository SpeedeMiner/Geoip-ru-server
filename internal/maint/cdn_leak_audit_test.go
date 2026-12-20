package maint

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"

	"testing"
	"time"
)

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
