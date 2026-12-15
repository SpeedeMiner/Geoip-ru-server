package maint

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"os"
	"path/filepath"
	"testing"
)

func TestStateSyncPullLocalInit(t *testing.T) {
	dir := t.TempDir()
	err := RunStateSync(StateSyncOptions{
		Mode:     "pull",
		StateDir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range StateFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("missing initialized state file %s: %v", name, err)
		}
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
