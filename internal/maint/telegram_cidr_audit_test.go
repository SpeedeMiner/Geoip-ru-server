package maint

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func telegramTestCIDRs() []string {
	return []string{"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "149.154.160.0/20", "2001:b28:f23d::/48"}
}

func TestTelegramCIDRAudit(t *testing.T) {
	valid := strings.Join(telegramTestCIDRs(), "\n") + "\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/redirect":
			http.Redirect(w, r, "http://example.org/cidrs", http.StatusFound)
		case "/large":
			w.(http.Flusher).Flush()
			_, _ = fmt.Fprint(w, strings.Repeat("x", telegramCIDRLimit+1))
		default:
			_, _ = fmt.Fprint(w, valid)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name, url, local, status string
	}{
		{"drift", srv.URL, "91.108.16.0/22\n", "DRIFT"},
		{"match", srv.URL, valid, "PASS"},
		{"http", "http://example.org/cidrs", valid, "SOURCE_UNAVAILABLE"},
		{"unavailable", srv.URL + "/unavailable", valid, "SOURCE_UNAVAILABLE"},
		{"redirect to HTTP", srv.URL + "/redirect", valid, "SOURCE_UNAVAILABLE"},
		{"oversized", srv.URL + "/large", valid, "SOURCE_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			local, out := filepath.Join(dir, "local"), filepath.Join(dir, "out.json")
			if err := os.WriteFile(local, []byte(tc.local), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := RunTelegramCIDRAudit(TelegramCIDRAuditOptions{OfficialURL: tc.url, LocalPath: local, OutPath: out, HTTPClient: srv.Client()}); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			var report telegramCIDRReport
			if err := json.Unmarshal(raw, &report); err != nil {
				t.Fatal(err)
			}
			if report.Status != tc.status {
				t.Fatalf("status %q, want %q", report.Status, tc.status)
			}
			if tc.status == "DRIFT" {
				want := telegramTestCIDRs()
				sort.Strings(want)
				if !reflect.DeepEqual(report.UpstreamCIDRs, want) || report.UpstreamCount != len(want) || len(report.Added) != 5 || len(report.Removed) != 1 {
					t.Fatalf("incorrect drift report: %+v", report)
				}
			} else if len(report.UpstreamCIDRs) != 0 {
				t.Fatalf("unexpected sync CIDRs: %+v", report)
			}
		})
	}
}

func TestTelegramUpstreamValidation(t *testing.T) {
	valid := telegramTestCIDRs()
	for _, bad := range []string{
		"invalid", "91.108.4.1/22", "2001:B28:f23d::/48", "0.0.0.0/0", "::/0",
		"10.0.0.0/8", "192.168.0.0/16", "100.64.0.0/10", "100.0.0.0/9",
		"192.0.2.0/24", "198.18.0.0/15", "fc00::/7", "fe80::/10", "2001:db8::/32",
		"2002::/16", "ff00::/8", "::ffff:91.108.4.0/120", "", "91.108.4.0/22 # comment",
	} {
		t.Run(bad, func(t *testing.T) {
			input := append(append([]string{}, valid...), bad)
			if _, err := parseTelegramUpstream([]byte(strings.Join(input, "\n") + "\n")); err == nil {
				t.Fatalf("accepted %q", bad)
			}
		})
	}
	for _, count := range []int{4, 5, 50, 51} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var lines []string
			for i := 0; i < count; i++ {
				lines = append(lines, fmt.Sprintf("11.%d.0.0/16", i))
			}
			_, err := parseTelegramUpstream([]byte(strings.Join(lines, "\r\n") + "\r\n"))
			if (err == nil) != (count >= 5 && count <= 50) {
				t.Fatalf("count %d: %v", count, err)
			}
		})
	}
	duplicate := append(append([]string{}, valid...), valid[0])
	if _, err := parseTelegramUpstream([]byte(strings.Join(duplicate, "\n"))); err == nil {
		t.Fatal("accepted duplicate CIDR")
	}
}

func TestTelegramQualityAlerts(t *testing.T) {
	for _, tc := range []struct{ input, want string }{{"PASS", "CLEAN"}, {"SOURCE_UNAVAILABLE", "CLEAN"}, {"DRIFT", "ALERT"}, {"DRIFT_DETECTED", "ALERT"}} {
		t.Run(tc.input, func(t *testing.T) {
			r := EvaluateQualityAlerts(nil, nil, nil, nil, nil, map[string]any{"status": tc.input, "added_upstream": []string{"91.108.4.0/22"}, "removed_upstream": []string{}, "dat_overlap_cidrs": []string{}}, nil, nil)
			if r.Status != tc.want || (tc.want == "ALERT" && (len(r.Findings) != 3 || r.Findings[0].Category != "Telegram CIDR")) {
				t.Fatalf("unexpected alert: %+v", r)
			}
		})
	}
}
