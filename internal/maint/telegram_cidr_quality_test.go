package maint

import "testing"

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
