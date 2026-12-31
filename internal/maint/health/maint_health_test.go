package health

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOpenHealthIssuesReturnsJSONParseError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "open-issues.json")
	if err := os.WriteFile(path, []byte(`[{"number":`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := loadOpenHealthIssues(http.DefaultClient, HealthCheckOptions{OpenIssuesPath: path}, "")
	if err == nil || !strings.Contains(err.Error(), "parse open health issues") {
		t.Fatalf("expected open issue JSON parse error, got %v", err)
	}
}

func TestLoadOpenHealthIssuesReturnsFetchError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "issue lookup unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	issues, err := loadOpenHealthIssues(server.Client(), HealthCheckOptions{
		Repo:       "owner/repo",
		APIBaseURL: server.URL,
	}, "test-token")
	if err == nil || !strings.Contains(err.Error(), "fetch open health issues") {
		t.Fatalf("expected open issue fetch error, got %v", err)
	}
	if issues != nil {
		t.Fatalf("failed issue lookup must not produce an empty issue view: %#v", issues)
	}
}

func TestRunHealthCheckDoesNotWriteIssuePlanWhenOpenIssueFetchFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "issue lookup unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	issuePlanPath := filepath.Join(t.TempDir(), "issue-plan.json")
	err := RunHealthCheckWithOptions(HealthCheckOptions{
		Repo:             "owner/repo",
		APIBaseURL:       server.URL,
		RawBaseURL:       server.URL,
		ReleasesBaseURL:  server.URL,
		CDNBaseURL:       server.URL,
		IssuePlanOutPath: issuePlanPath,
		DryRun:           true,
		HTTPClient:       server.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "fetch open health issues") {
		t.Fatalf("expected issue lookup failure, got %v", err)
	}
	if _, statErr := os.Stat(issuePlanPath); !os.IsNotExist(statErr) {
		t.Fatalf("failed issue lookup must not write a plan that could create a duplicate issue; stat error=%v", statErr)
	}
}

func TestFinishHealthRecoverReadbackReturnsReadbackError(t *testing.T) {
	want := "fetch open health issues: forbidden"
	res, err := finishHealthRecoverReadback(HealthRecoverResult{
		Action: "REPAIR_CDN",
		Status: "CDN_STALE",
	}, errors.New(want), filepath.Join(t.TempDir(), "health.json"))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected readback error %q to be returned, got %v", want, err)
	}
	if res.ReadbackHealthy {
		t.Fatal("failed readback must not be reported as healthy")
	}
}
