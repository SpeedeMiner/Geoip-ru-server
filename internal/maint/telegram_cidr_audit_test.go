package maint

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTelegramCIDRAudit(t *testing.T) {
	for _, tc := range []struct {
		name, local, upstream, status string
		code                          int
		release                       bool
		added, removed, overlap       []string
	}{
		{"match", "192.0.2.0/24\n2001:db8:1::/48\n", "2001:db8:1::/48\n192.0.2.42/24\n", "PASS", 200, false, []string{}, []string{}, []string{}},
		{"drift", "192.0.2.0/24\n", "198.51.100.0/24\n", "DRIFT_DETECTED", 200, false, []string{"198.51.100.0/24"}, []string{"192.0.2.0/24"}, []string{}},
		{"overlap", "192.0.2.0/24\n", "192.0.2.0/24\n", "DRIFT_DETECTED", 200, true, []string{}, []string{}, []string{"192.0.2.0/24"}},
		{"unavailable", "192.0.2.0/24\n", "", "SOURCE_UNAVAILABLE", 503, false, []string{}, []string{}, []string{}},
		{"invalid", "192.0.2.0/24\n", "bad", "SOURCE_UNAVAILABLE", 200, false, []string{}, []string{}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.upstream))
			}))
			defer srv.Close()
			dir := t.TempDir()
			local := filepath.Join(dir, "local")
			out := filepath.Join(dir, "out.json")
			if err := os.WriteFile(local, []byte(tc.local), 0644); err != nil {
				t.Fatal(err)
			}
			release := ""
			if tc.release {
				_, release = setupQualityAuditFixtures(t)
			}
			if err := RunTelegramCIDRAudit(TelegramCIDRAuditOptions{OfficialURL: srv.URL, LocalPath: local, OutPath: out, ReleaseDir: release}); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			var report telegramCIDRReport
			if err = json.Unmarshal(b, &report); err != nil {
				t.Fatal(err)
			}
			if report.Status != tc.status || !reflect.DeepEqual(report.Added, tc.added) || !reflect.DeepEqual(report.Removed, tc.removed) || !reflect.DeepEqual(report.Overlap, tc.overlap) {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}
func TestTelegramQualityAlerts(t *testing.T) {
	for _, tc := range []struct{ input, want string }{{"PASS", "CLEAN"}, {"SOURCE_UNAVAILABLE", "CLEAN"}, {"DRIFT_DETECTED", "ALERT"}} {
		t.Run(tc.input, func(t *testing.T) {
			r := EvaluateQualityAlerts(nil, nil, nil, nil, nil, map[string]any{"status": tc.input, "added_upstream": []string{"192.0.2.0/24"}, "removed_upstream": []string{}, "dat_overlap_cidrs": []string{}}, nil)
			if r.Status != tc.want {
				t.Fatalf("got %+v", r)
			}
			if tc.want == "ALERT" && (len(r.Findings) != 3 || r.Findings[0].Category != "Telegram CIDR") {
				t.Fatalf("got %+v", r)
			}
		})
	}
}
