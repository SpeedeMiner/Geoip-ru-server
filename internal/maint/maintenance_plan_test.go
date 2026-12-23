package maint

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func telegramTestReport(now time.Time) telegramCIDRReport {
	cidrs := telegramTestCIDRs()
	sort.Strings(cidrs)
	return telegramCIDRReport{
		Schema: "v42-telegram-cidr-audit-v1", Status: "DRIFT",
		GeneratedAt: now.UTC().Format(time.RFC3339), OfficialURL: telegramOfficialURL,
		UpstreamCount: len(cidrs), UpstreamCIDRs: cidrs, Advisory: true,
	}
}

func TestTelegramMaintenancePlan(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	local := "# Official Telegram networks\r\n# Keep this header\r\n91.108.16.0/22\r\n91.108.8.0/22\r\n91.108.12.0/22\r\n149.154.160.0/20\r\n2001:b28:f23d::/48\r\n"
	for _, tc := range []struct {
		name   string
		change func(*telegramCIDRReport)
		want   bool
	}{
		{"valid drift", func(*telegramCIDRReport) {}, true},
		{"private", func(r *telegramCIDRReport) { r.UpstreamCIDRs[0] = "10.0.0.0/8"; sort.Strings(r.UpstreamCIDRs) }, false},
		{"noncanonical", func(r *telegramCIDRReport) { r.UpstreamCIDRs[0] = "91.108.12.1/22" }, false},
		{"too few", func(r *telegramCIDRReport) { r.UpstreamCIDRs = r.UpstreamCIDRs[:4]; r.UpstreamCount = 4 }, false},
		{"too many", func(r *telegramCIDRReport) {
			r.UpstreamCIDRs = nil
			for i := 0; i < 51; i++ {
				r.UpstreamCIDRs = append(r.UpstreamCIDRs, fmt.Sprintf("11.%d.0.0/16", i))
			}
			sort.Strings(r.UpstreamCIDRs)
			r.UpstreamCount = 51
		}, false},
		{"stale", func(r *telegramCIDRReport) { r.GeneratedAt = now.Add(-25 * time.Hour).Format(time.RFC3339) }, false},
		{"wrong source", func(r *telegramCIDRReport) { r.OfficialURL = "https://example.org/cidrs" }, false},
		{"wrong count", func(r *telegramCIDRReport) { r.UpstreamCount++ }, false},
		{"source unavailable", func(r *telegramCIDRReport) { r.Status = "SOURCE_UNAVAILABLE" }, false},
		{"pass", func(r *telegramCIDRReport) { r.Status = "PASS" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			data := writeDailyMaintFixtureDataDir(t, root)
			target := filepath.Join(data, telegramPlanFile)
			if err := os.WriteFile(target, []byte(local), 0o644); err != nil {
				t.Fatal(err)
			}
			report := telegramTestReport(now)
			tc.change(&report)
			audit, out := filepath.Join(root, "audit.json"), filepath.Join(root, "plan.json")
			if err := writeJSON(audit, report); err != nil {
				t.Fatal(err)
			}
			err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
				DataDir: data, TelegramCIDRPath: audit, OutPath: out, DryRun: true,
				Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			plan, err := readJSONMap(out)
			if err != nil {
				t.Fatal(err)
			}
			if (plan["has_changes"] == true) != tc.want {
				t.Fatalf("unexpected plan: %+v", plan)
			}
			if tc.want {
				actions := maintenanceTelegramActions(plan)
				if len(actions) != 1 || !maintenanceAutoMergeEligibleAt(plan, now) {
					t.Fatalf("sync action not eligible: %+v", plan)
				}
				updated := plan["updated_contents"].(map[string]any)[telegramPlanFile].(string)
				want := "# Official Telegram networks\n# Keep this header\n" + strings.Join(report.UpstreamCIDRs, "\n") + "\n"
				if updated != want || strings.Contains(updated, "\r") {
					t.Fatalf("unexpected content %q", updated)
				}
			}
			unchanged, err := os.ReadFile(target)
			if err != nil || string(unchanged) != local {
				t.Fatalf("planner modified input: %v", err)
			}
		})
	}
}

func TestTelegramNetworkFailureDoesNotFailDailyMaintenance(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	root := t.TempDir()
	data := writeDailyMaintFixtureDataDir(t, root)
	local := filepath.Join(data, telegramPlanFile)
	if err := os.WriteFile(local, []byte(strings.Join(telegramTestCIDRs(), "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	audit, out := filepath.Join(root, "audit.json"), filepath.Join(root, "plan.json")
	if err := RunTelegramCIDRAudit(TelegramCIDRAuditOptions{OfficialURL: srv.URL, LocalPath: local, OutPath: audit, HTTPClient: srv.Client()}); err != nil {
		t.Fatal(err)
	}
	if err := RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{DataDir: data, TelegramCIDRPath: audit, OutPath: out, DryRun: true}); err != nil {
		t.Fatal(err)
	}
	plan, err := readJSONMap(out)
	if err != nil || plan["has_changes"] != false || plan["telegram_cidr_audit_status"] != "SOURCE_UNAVAILABLE" {
		t.Fatalf("unexpected plan: %+v, %v", plan, err)
	}
}
