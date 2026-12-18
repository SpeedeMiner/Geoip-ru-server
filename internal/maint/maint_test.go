package maint

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStateSyncDoesNotInventState(t *testing.T) {
	dir := t.TempDir()
	if err := RunStateSync(StateSyncOptions{Mode: "pull", StateDir: dir}); err == nil {
		t.Fatal("missing remote unexpectedly succeeded")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("invented state: %v, %v", entries, err)
	}
}

func TestCopyManagedStateStrict(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	name := StateFiles[0]
	raw := []byte(`{"state_version":12,"candidates":{"123":{"lifecycle_status":"PUBLISHED"}}}`)
	if err := os.WriteFile(filepath.Join(src, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyManagedState(src, dst, StateFiles); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, name))
	if err != nil || string(got) != string(raw) {
		t.Fatalf("state not preserved: %s %v", got, err)
	}
	for _, invalid := range []string{"null", "[]", "{", ""} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := copyManagedState(src, dst, StateFiles); err == nil {
			t.Fatalf("accepted corrupt state %q", invalid)
		}
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || string(got) != string(raw) {
			t.Fatalf("corrupt source replaced valid state: %s %v", got, err)
		}
	}
	if err := copyManagedState(src, filepath.Join(dst, "missing"), StateFiles); err == nil {
		t.Fatal("expected copy failure")
	}
}

func TestReviewScheduleDatesAndCorruption(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, spec := range reviewSpecs {
		columns := strings.Fields(spec.required)
		if spec.file == "v41-reviewed-operator-prefixes.tsv" {
			columns = append(columns, "review_after")
		}
		row := make([]string, len(columns))
		for i, col := range columns {
			row[i] = "fixture"
			if col == spec.dateCol {
				row[i] = "2027-01-15"
				if spec.dateCol == "checked_on" || spec.dateCol == "reviewed_at" {
					row[i] = "2026-12-15"
				}
			}
		}
		data := strings.Join(columns, "\t") + "\n" + strings.Join(row, "\t") + "\n"
		if err := os.WriteFile(filepath.Join(dir, spec.file), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, "v41-static-overrides.tsv")
	header := "cidr\tasn\treason\tadded_date\treview_after\n"
	row := "192.0.2.0/24\tAS123\tfixture\t2026-01-01\t"
	if err := os.WriteFile(p, []byte(header+row+"2026-12-15\n"+row+"2026-12-29\n"+row+"2026-12-30\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := buildReviewSchedule(dir, "", now)
	if err != nil || rep["status"] != "REVIEW_DUE" || rep["due_count"] != 2 {
		t.Fatalf("unexpected schedule %v %v", rep, err)
	}
	due := rep["due_items"].([]reviewItem)
	if due[0].Status != "OVERDUE" || due[1].Status != "DUE_SOON" || due[1].DaysDelta != 14 {
		t.Fatalf("unexpected due queue %v", due)
	}
	if err := os.WriteFile(p, []byte(header+row+"invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = buildReviewSchedule(dir, "", now)
	if err != nil || rep["status"] != "INCOMPLETE" {
		t.Fatalf("corrupt registry not reported: %v %v", rep, err)
	}
	state := filepath.Join(dir, "state.json")
	if err := os.WriteFile(state, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildReviewSchedule(dir, state, now); err == nil {
		t.Fatal("corrupt review state accepted")
	}
}

func TestClassifyFailureAndPlanIssueAction(t *testing.T) {
	if got := ClassifyFailure("HTTP 503 upstream timed out"); got != "transient_upstream" {
		t.Fatalf("got %s, want transient_upstream", got)
	}
	if got := ClassifyFailure("SHA256 checksum mismatch"); got != "integrity_mismatch" {
		t.Fatalf("got %s, want integrity_mismatch", got)
	}
	plan := PlanIssueAction("DEGRADED", false, 0)
	if plan["action"] != "create" {
		t.Fatalf("expected create, got %v", plan["action"])
	}
	plan = PlanIssueAction("HEALTHY", true, 42)
	if plan["action"] != "close" || plan["issue_number"] != 42 {
		t.Fatalf("expected close 42, got %v", plan)
	}
}

func TestAdmissionPreflightAndAuthBlocked(t *testing.T) {
	t.Setenv("AUTO_ADMISSION_TOKEN", "")
	pre := RunAdmissionPRPreflight("SpeedeMiner/Geoip-ru-server")
	if pre["token_ok"] != false {
		t.Fatalf("expected token_ok=false, got %v", pre)
	}
	dir := t.TempDir()
	stPath := filepath.Join(dir, "state.json")
	if err := RecordAuthorizationBlocked(stPath, filepath.Join(dir, "plan.json"), "missing token"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(stPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["authorization_blocked"] != true {
		t.Fatalf("expected authorization_blocked=true, got %v", doc)
	}
}

type admissionTestTransport func(*http.Request) (*http.Response, error)

func (f admissionTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAdmissionPreflightPermissions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		ok     bool
		reason string
	}{
		{"writer", 200, `{"permissions":{"push":true}}`, true, "ok"},
		{"read only", 200, `{"permissions":{"push":false}}`, false, "token_insufficient_permissions_403"},
		{"missing permissions", 200, `{}`, false, "token_insufficient_permissions_403"},
		{"expired", 401, `{}`, false, "token_expired_or_revoked_401"},
		{"forbidden", 403, `{}`, false, "token_insufficient_permissions_403"},
		{"unavailable", 503, `{}`, false, "token_preflight_api_error"},
		{"malformed", 200, `{`, false, "token_preflight_invalid_response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: admissionTestTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != "GET" || req.URL.String() != "https://api.github.com/repos/owner/repo" || req.Header.Get("Authorization") != "Bearer fixture" {
					t.Fatal("unexpected preflight request")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			doc := admissionPRPreflight("owner/repo", "fixture", client)
			if doc["token_ok"] != tc.ok || doc["reason"] != tc.reason {
				t.Fatalf("unexpected preflight: %v", doc)
			}
		})
	}
}

func TestManagedPRLocks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active string
		status int
		body   string
		locked bool
		fail   bool
	}{
		{"none", "", 200, `[]`, false, false},
		{"admission active", "auto/v42-asn-admission", 200, `[{"number":42,"state":"open","head":{"ref":"auto/v42-asn-admission"}}]`, true, false},
		{"maintenance active", "auto/v42-maintenance-actions", 200, `[{"number":42,"state":"open","head":{"ref":"auto/v42-maintenance-actions"}}]`, true, false},
		{"unavailable", "", 503, `{}`, false, true},
		{"null list", "", 200, `null`, false, true},
		{"malformed list", "", 200, `{`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: admissionTestTransport(func(req *http.Request) (*http.Response, error) {
				head := req.URL.Query().Get("head")
				if req.Method != "GET" || req.URL.Path != "/repos/owner/repo/pulls" || req.URL.Query().Get("state") != "open" || req.Header.Get("Authorization") != "Bearer fixture" {
					t.Fatal("unexpected reconciliation request")
				}
				body := tc.body
				if tc.active != "" && head != "owner:"+tc.active {
					body = "[]"
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			doc, err := admissionPRLocks("reconcile", "owner/repo", "fixture", client)
			if (err != nil) != tc.fail {
				t.Fatalf("unexpected error: %v", err)
			}
			if err == nil && doc["active_pr_locked"] != tc.locked {
				t.Fatalf("unexpected reconcile: %v", doc)
			}
		})
	}
}
