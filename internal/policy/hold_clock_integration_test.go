package policy_test

import (
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/policy"
)

// Exercise the scope-bound failure clock used by maintenance before passing
// its result to the pinned policy reader. Publication-wide advisory health
// is not a confirmed failure of an individual prefix.
func TestCoreBlockPinnedHOLD(t *testing.T) {
	policy.CheckCoreBlockPinnedHOLD(t, func(t *testing.T, scope string, first, now time.Time, status, anchor string) map[string]any {
		t.Helper()
		var previous map[string]any
		if anchor != "" {
			start, err := time.Parse(time.RFC3339, anchor)
			if err != nil {
				t.Fatal(err)
			}
			previous, err = maint.RetentionFailureDiagnostics(nil, start.UTC(), true, nil, scope)
			if err != nil {
				t.Fatal(err)
			}
			previous["prefix"] = scope
			previous["checked_at"] = start.Format(time.RFC3339)
		}
		// Only an exact-scope confirmed failure may start a clock.
		// Stale or unavailable advisory observations do not qualify.
		confirmedFailure := status == "SOURCE_UNAVAILABLE"
		diag, err := maint.RetentionFailureDiagnostics(previous, now, confirmedFailure, nil, scope)
		if err != nil {
			t.Fatal(err)
		}
		if anchor == "" {
			if _, exists := diag["first_failed_at"]; exists {
				t.Fatal("neutral signal created a failure epoch")
			}
		} else {
			raw, ok := diag["first_failed_at"].(string)
			got, err := time.Parse(time.RFC3339, raw)
			want, _ := time.Parse(time.RFC3339, anchor)
			if !ok || err != nil || !got.Equal(want) {
				t.Fatalf("failure epoch renewed: %v, want %v", got, want)
			}
			if want.Equal(first) {
				expected := "FAILURE_WINDOW_OPEN"
				if now.Sub(first) > 48*time.Hour {
					expected = "FAILURE_WINDOW_EXPIRED"
				}
				if diag["hold_failure_state"] != expected {
					t.Fatalf("unexpected failure state: %v", diag)
				}
			}
		}
		// Use the reviewed state envelope, retaining the real clock output.
		diag["prefix"] = scope
		diag["checked_at"] = now.Format(time.RFC3339)
		diag["status"] = status
		diag["decision"] = status
		return diag
	})
}
