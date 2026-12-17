package policy_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

type holdTransport func(*http.Request) (*http.Response, error)

func (f holdTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The state supplied to the pinned policy reader comes from the real daily
// scheduler's durable JSON, including the initial and repeated scoped outage.
func TestCoreBlockPinnedHOLD(t *testing.T) {
	policy.CheckCoreBlockPinnedHOLD(t, func(t *testing.T, scope string, first, now time.Time, status, anchor string) map[string]any {
		t.Helper()
		dir := t.TempDir()
		data := "prefix\tprevious_release\treview_on\n" + scope + "\t" + strings.Repeat("a", 40) + "\t2026-12-01\n"
		if err := os.WriteFile(filepath.Join(dir, "v41-temporary-release-retention.tsv"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dir, "state.json")
		run := func(at time.Time, unavailable bool) {
			t.Helper()
			client := &http.Client{Transport: holdTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/data/prefix-overview/data.json" || req.URL.Query().Get("resource") != scope {
					t.Fatalf("unexpected request %s", req.URL)
				}
				if unavailable {
					return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(`{"status":"error"}`))}, nil
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"ok","data":{"resource":"` + scope + `","asns":[]}}`))}, nil
			})}
			if err := maint.RunReviewScheduleWithOptions(maint.ReviewScheduleOptions{DataDir: dir, StatePath: statePath, OutPath: filepath.Join(dir, "report.json"), AsOf: at.Format(time.RFC3339), Investigate: true, HTTPClient: client}); err != nil {
				t.Fatal(err)
			}
		}
		if anchor != "" {
			start, err := time.Parse(time.RFC3339, anchor)
			if err != nil {
				t.Fatal(err)
			}
			run(start, true)
		}
		run(now, status == "SOURCE_UNAVAILABLE")
		raw, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Entries map[string]map[string]any `json:"entries"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		entry := doc.Entries["v41-temporary-release-retention.tsv:"+scope]
		if entry == nil {
			t.Fatal("scheduler did not persist exact scope")
		}
		if anchor == "" {
			if _, ok := entry["first_failed_at"]; ok {
				t.Fatal("neutral observation opened a HOLD epoch")
			}
		} else {
			rawFirst, ok := entry["first_failed_at"].(string)
			if !ok {
				t.Fatal("scheduler lost failure epoch")
			}
			got, err := time.Parse(time.RFC3339, rawFirst)
			want, _ := time.Parse(time.RFC3339, anchor)
			if err != nil || !got.Equal(want) {
				t.Fatalf("failure epoch renewed: %s, want %s", got, want)
			}
		}
		return entry
	})
}
