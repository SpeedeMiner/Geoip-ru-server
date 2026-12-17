package maint

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReviewSchedulePersistsScopedFailureAcrossOutage(t *testing.T) {
	dir := t.TempDir()
	scope := "156.224.80.0/24"
	if err := os.WriteFile(filepath.Join(dir, "v41-temporary-release-retention.tsv"), []byte("prefix\tprevious_release\treview_on\n"+scope+"\t"+strings.Repeat("a", 40)+"\t2026-12-01\n"), 0600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	first := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	client := &http.Client{Transport: admissionTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Query().Get("resource") != scope {
			t.Fatalf("unexpected scope in mandatory source request: %s", req.URL)
		}
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(`{"status":"error"}`))}, nil
	})}
	for _, offset := range []time.Duration{0, 172799 * time.Second, 172800 * time.Second, 172801 * time.Second} {
		now := first.Add(offset)
		if err := RunReviewScheduleWithOptions(ReviewScheduleOptions{DataDir: dir, StatePath: state, OutPath: filepath.Join(dir, "report.json"), AsOf: now.Format(time.RFC3339), Investigate: true, HTTPClient: client}); err != nil {
			t.Fatal(err)
		}
		doc, err := readJSONMap(state)
		if err != nil {
			t.Fatal(err)
		}
		entries := doc["entries"].(map[string]any)
		entry := entries["v41-temporary-release-retention.tsv:"+scope].(map[string]any)
		if entry["prefix"] != scope || entry["first_failed_at"] != first.Format("2006-01-02T15:04:05+00:00") {
			t.Fatalf("offset %s: missing exact immutable failure anchor: %#v", offset, entry)
		}
		want := "FAILURE_WINDOW_OPEN"
		if offset > 48*time.Hour {
			want = "FAILURE_WINDOW_EXPIRED"
		}
		if entry["hold_failure_state"] != want {
			t.Fatalf("offset %s: got %#v, want %s", offset, entry, want)
		}
	}
}

func TestReviewScheduleDoesNotOpenHoldForInvalidScopedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"not-found", 404, `{"status":"error"}`},
		{"malformed", 200, `not-json`},
		{"wrong-schema", 200, `{"status":"ok","data":{}}`},
		{"wrong-scope", 200, `{"status":"ok","data":{"resource":"156.224.81.0/24","asns":[]}}`},
		{"duplicate-key", 200, `{"status":"ok","data":{"resource":"156.224.81.0/24","resource":"156.224.80.0/24","asns":[]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			scope := "156.224.80.0/24"
			if err := os.WriteFile(filepath.Join(dir, "v41-temporary-release-retention.tsv"), []byte("prefix\tprevious_release\treview_on\n"+scope+"\t"+strings.Repeat("a", 40)+"\t2026-12-01\n"), 0600); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(dir, "state.json")
			client := &http.Client{Transport: admissionTestTransport(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			if err := RunReviewScheduleWithOptions(ReviewScheduleOptions{DataDir: dir, StatePath: state, OutPath: filepath.Join(dir, "report.json"), AsOf: "2026-12-10T00:00:00Z", Investigate: true, HTTPClient: client}); err != nil {
				t.Fatal(err)
			}
			doc, err := readJSONMap(state)
			if err != nil {
				t.Fatal(err)
			}
			entry := doc["entries"].(map[string]any)["v41-temporary-release-retention.tsv:"+scope].(map[string]any)
			if _, exists := entry["first_failed_at"]; exists {
				t.Fatalf("invalid source created HOLD anchor: %#v", entry)
			}
			if entry["decision"] != "EVIDENCE_INSUFFICIENT" {
				t.Fatalf("invalid source must fail closed: %#v", entry)
			}
		})
	}
}

func TestAdvisoryAndContradictorySignalsCannotStartHold(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		advisory bool
		status   string
		scope    string
	}{
		{"advisory", true, "SOURCE_UNAVAILABLE", "156.224.80.0/24"},
		{"contradictory", false, "AVAILABLE", "156.224.80.0/24"},
		{"noncanonical", false, "SOURCE_UNAVAILABLE", "156.224.80.1/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := InvestigateReviewEntry(ReviewInvestigationRequest{File: "v41-temporary-release-retention.tsv", Entry: tc.scope, Prefix: tc.scope, DateField: "review_on", Date: "2026-12-01", AdvisoryOnly: tc.advisory, Probe: ReviewProbeEvidence{SourceStatus: tc.status, ConfirmedRetentionFailure: true}}, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, exists := res.HoldDiagnostics["first_failed_at"]; exists {
				t.Fatalf("unqualified observation opened HOLD: %+v", res)
			}
		})
	}
}

func TestReviewSchedulePreservesRecoveryWatermark(t *testing.T) {
	dir := t.TempDir()
	scope := "156.224.80.0/24"
	if err := os.WriteFile(filepath.Join(dir, "v41-temporary-release-retention.tsv"), []byte("prefix\tprevious_release\treview_on\n"+scope+"\t"+strings.Repeat("a", 40)+"\t2026-12-01\n"), 0600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	marker := map[string]any{"scope_kind": "PREFIX", "scope": scope, "verified_at": "2026-12-09T00:00:00Z", "confirmed_at": "2026-12-09T01:00:00Z", "basis": "FIXED_INPUT_WITHOUT_RETENTION"}
	if err := writeJSON(state, map[string]any{"schema": "v42-review-state-v1", "state_version": 1, "entries": map[string]any{"v41-temporary-release-retention.tsv:" + scope: map[string]any{"prefix": scope, "checked_at": "2026-12-09T01:00:00Z", "hold_failure_state": "NO_FAILURE", "hold_recovery": marker}}}); err != nil {
		t.Fatal(err)
	}
	for i, unavailable := range []bool{false, true} {
		client := &http.Client{Transport: admissionTestTransport(func(req *http.Request) (*http.Response, error) {
			if unavailable {
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"ok","data":{"resource":"` + scope + `","asns":[]}}`))}, nil
		})}
		now := time.Date(2026, 12, 10+i, 0, 0, 0, 0, time.UTC)
		if err := RunReviewScheduleWithOptions(ReviewScheduleOptions{DataDir: dir, StatePath: state, OutPath: filepath.Join(dir, "report.json"), AsOf: now.Format(time.RFC3339), Investigate: true, HTTPClient: client}); err != nil {
			t.Fatal(err)
		}
		doc, err := readJSONMap(state)
		if err != nil {
			t.Fatal(err)
		}
		entry := doc["entries"].(map[string]any)["v41-temporary-release-retention.tsv:"+scope].(map[string]any)
		if _, ok := entry["hold_recovery"].(map[string]any); !ok {
			t.Fatalf("recovery watermark lost: %#v", entry)
		}
		if i == 0 {
			if _, ok := entry["first_failed_at"]; ok {
				t.Fatalf("healthy observation opened epoch: %#v", entry)
			}
		} else if entry["first_failed_at"] != "2026-12-11T00:00:00+00:00" {
			t.Fatalf("subsequent failure did not create new epoch: %#v", entry)
		}
	}
}

func TestInvalidScopedEvidencePreservesButDoesNotAuthorizeEpoch(t *testing.T) {
	dir := t.TempDir()
	scope := "156.224.80.0/24"
	if err := os.WriteFile(filepath.Join(dir, "v41-temporary-release-retention.tsv"), []byte("prefix\tprevious_release\treview_on\n"+scope+"\t"+strings.Repeat("a", 40)+"\t2026-12-01\n"), 0600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	first := "2026-12-10T00:00:00+00:00"
	if err := writeJSON(state, map[string]any{"schema": "v42-review-state-v1", "state_version": 1, "entries": map[string]any{"v41-temporary-release-retention.tsv:" + scope: map[string]any{"prefix": scope, "checked_at": first, "first_failed_at": first, "decision": "SOURCE_UNAVAILABLE", "status": "SOURCE_UNAVAILABLE", "hold_failure_state": "FAILURE_WINDOW_OPEN"}}}); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: admissionTestTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"ok","data":{"resource":"wrong","asns":[]}}`))}, nil
	})}
	if err := RunReviewScheduleWithOptions(ReviewScheduleOptions{DataDir: dir, StatePath: state, OutPath: filepath.Join(dir, "report.json"), AsOf: "2026-12-11T00:00:00Z", Investigate: true, HTTPClient: client}); err != nil {
		t.Fatal(err)
	}
	doc, err := readJSONMap(state)
	if err != nil {
		t.Fatal(err)
	}
	entry := doc["entries"].(map[string]any)["v41-temporary-release-retention.tsv:"+scope].(map[string]any)
	if entry["first_failed_at"] != first || entry["status"] != "EVIDENCE_INSUFFICIENT" {
		t.Fatalf("invalid evidence must preserve clock and fail closed: %#v", entry)
	}
}
