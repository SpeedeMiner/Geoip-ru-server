package maint

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestHealthFetcherFollowsPublicReleaseRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/asset" {
			http.Redirect(w, r, "/asset", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("verified asset"))
	}))
	defer server.Close()

	apiClient := admissionGitHubClient()
	fetch := makeHealthFetcher(apiClient, "", server.URL, "")
	raw, err := fetch("https://github.com/release", time.Second)
	if err != nil || string(raw) != "verified asset" {
		t.Fatalf("public release fetch = %q, %v", raw, err)
	}
	resp, err := apiClient.Get(server.URL + "/release")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("API client followed redirect: %d", resp.StatusCode)
	}
}

func TestInspectProductionHealth(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	repo := "owner/repo"
	sha, cdnSHA, source := strings.Repeat("a", 40), strings.Repeat("c", 40), strings.Repeat("b", 40)
	tag := "geoip-v41-snapshot-123.1"
	for _, tc := range []struct {
		name          string
		status        string
		action        string
		missingSource string
		missingFile   string
	}{
		{name: "healthy", status: "HEALTHY", action: "NONE"},
		{name: "stale CDN", status: "CDN_STALE", action: "REPAIR_CDN"},
		{name: "wrong release hash", status: "DELIVERY_MISMATCH", action: "NONE"},
		{name: "invalid guard", status: "SOURCE_UNAVAILABLE", action: "NONE"},
		{name: "unavailable source", status: "SOURCE_UNAVAILABLE", action: "NONE"},
		{name: "invalid generation", status: "DELIVERY_MISMATCH", action: "NONE"},
		{name: "CDN excludes v4 sidecar", status: "HEALTHY", action: "NONE", missingFile: "geoip_RU_v4.txt.sha256sum"},
		{name: "CDN excludes v6 sidecar", status: "HEALTHY", action: "NONE", missingFile: "geoip_RU_v6.txt.sha256sum"},
		{name: "release branch missing v4 sidecar", status: "SOURCE_UNAVAILABLE", action: "NONE", missingSource: "release_branch", missingFile: "geoip_RU_v4.txt.sha256sum"},
		{name: "release branch missing v6 sidecar", status: "SOURCE_UNAVAILABLE", action: "NONE", missingSource: "release_branch", missingFile: "geoip_RU_v6.txt.sha256sum"},
		{name: "github release missing v4 sidecar", status: "SOURCE_UNAVAILABLE", action: "NONE", missingSource: "github_release", missingFile: "geoip_RU_v4.txt.sha256sum"},
		{name: "github release missing v6 sidecar", status: "SOURCE_UNAVAILABLE", action: "NONE", missingSource: "github_release", missingFile: "geoip_RU_v6.txt.sha256sum"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := []byte(`{"unobserved_non_regional_ipv6_guard":{"status":"APPLIED","reason":null,"reason_code":null}}`)
			if tc.name == "invalid guard" {
				policy = []byte(`{"unobserved_non_regional_ipv6_guard":{"status":"SKIPPED","reason":"unavailable"}}`)
			}
			data := []byte("client fixture")
			manifest := replay.ReleaseManifest{
				Schema: replay.SchemaRIS, SourceCommit: source, RunAttempt: 1,
				WorkflowRun: "https://github.com/" + repo + "/actions/runs/123",
				Assets:      map[string]replay.ReleaseAsset{},
			}
			inventory, _ := replay.ExpectedInventory(manifest.Schema, false)
			for _, name := range inventory {
				raw := data
				if name == "geoip_RU_v41_manifest.json" {
					raw = policy
				}
				manifest.Assets[name] = replay.ReleaseAsset{Bytes: int64(len(raw)), SHA256: healthDigest(raw)}
			}
			manifestRaw, _ := json.Marshal(manifest)
			cdnSidecarRequests := 0
			fetch := func(u string, _ time.Duration) ([]byte, error) {
				if strings.HasSuffix(u, "/"+tc.missingFile) {
					switch tc.missingSource {
					case "release_branch":
						if strings.Contains(u, "/"+sha+"/") {
							return nil, fmt.Errorf("unavailable")
						}
					case "github_release":
						if strings.Contains(u, "/releases/download/"+rollingHealthTag+"/") {
							return nil, fmt.Errorf("unavailable")
						}
					default:
						if strings.Contains(u, "/"+cdnSHA+"/") || strings.Contains(u, "@cdn/") {
							cdnSidecarRequests++
							return nil, fmt.Errorf("unavailable")
						}
					}
				}
				switch {
				case strings.HasSuffix(u, "/"+pubgen.ManifestName):
					return manifestRaw, nil
				case strings.HasSuffix(u, "/"+pubgen.MarkerName):
					return []byte(tag + "\n"), nil
				case strings.HasSuffix(u, "/geoip_RU_v41_manifest.json"):
					return policy, nil
				case tc.name == "stale CDN" && strings.Contains(u, "/"+cdnSHA+"/"):
					return []byte("stale"), nil
				case tc.name == "wrong release hash" && strings.Contains(u, "/releases/download/"+rollingHealthTag+"/"):
					return []byte("wrong"), nil
				case tc.name == "unavailable source" && strings.HasSuffix(u, "/geoip_RU.dat"):
					return nil, fmt.Errorf("unavailable")
				default:
					return data, nil
				}
			}
			api := func(path string) (map[string]any, int, error) {
				ref := map[string]any{"object": map[string]any{"type": "commit", "sha": sha}}
				switch {
				case strings.HasPrefix(path, "/actions/workflows/"):
					return map[string]any{"workflow_runs": []any{map[string]any{"id": float64(123), "event": "schedule", "status": "completed", "conclusion": "success", "created_at": now.Format(time.RFC3339)}}}, 200, nil
				case path == "/git/ref/heads/v41-publication-pending":
					return nil, 404, fmt.Errorf("not found")
				case path == "/git/ref/heads/release":
					return map[string]any{"object": map[string]any{"type": "commit", "sha": sha}}, 200, nil
				case path == "/git/ref/heads/cdn":
					return map[string]any{"object": map[string]any{"type": "commit", "sha": cdnSHA}}, 200, nil
				case path == "/git/ref/tags/"+tag:
					ref["ref"] = "refs/tags/" + tag
					if tc.name == "invalid generation" {
						ref["ref"] = "wrong"
					}
					return ref, 200, nil
				case path == "/actions/runs/123/attempts/1":
					return map[string]any{"id": float64(123), "run_attempt": float64(1), "event": "schedule", "head_sha": source, "head_branch": "main", "path": ".github/workflows/geoip-v41.yml"}, 200, nil
				case path == "/releases/tags/locked-inputs-cas":
					return map[string]any{"id": float64(42), "tag_name": "locked-inputs-cas", "draft": false, "prerelease": true}, 200, nil
				case strings.HasPrefix(path, "/releases/42/assets?"):
					index := fmt.Sprintf("snapshot-%s-%s.json", sha, healthDigest(manifestRaw))
					return map[string]any{"assets": []map[string]any{{"name": index}}}, 200, nil
				case strings.HasPrefix(path, "/releases/tags/"):
					assets := []any{}
					for _, name := range healthClientFiles {
						assets = append(assets, map[string]any{"name": name, "updated_at": now.Format(time.RFC3339)})
					}
					return map[string]any{"tag_name": strings.TrimPrefix(path, "/releases/tags/"), "draft": false, "prerelease": false, "assets": assets}, 200, nil
				default:
					t.Fatalf("unexpected API path: %s", path)
					return nil, 500, fmt.Errorf("unexpected")
				}
			}
			rep := inspectProductionHealth(repo, now, fetch, api)
			if rep["status"] != tc.status {
				t.Fatalf("status = %v, want %s: %v", rep["status"], tc.status, rep["issues"])
			}
			if rep["recovery_action"] != tc.action {
				t.Fatalf("recovery_action = %v, want %s", rep["recovery_action"], tc.action)
			}
			if tc.name == "CDN excludes v4 sidecar" || tc.name == "CDN excludes v6 sidecar" {
				if len(rep["issues"].([]string)) != 0 || cdnSidecarRequests != 0 {
					t.Fatalf("CDN sidecar caused health issue or was fetched: issues=%v requests=%d", rep["issues"], cdnSidecarRequests)
				}
			}
			if (tc.status == "HEALTHY" || tc.action == "REPAIR_CDN") && (rep["generation"] == "" || len(rep["expected_hashes"].(map[string]string)) != len(healthClientFiles)) {
				t.Fatalf("report not bound to generation: %v", rep)
			}
		})
	}
}

type mockHealthServer struct {
	mu                          sync.Mutex
	repo                        string
	relSHA                      string
	sourceSHA                   string
	tag                         string
	now                         time.Time
	data                        []byte
	policy                      []byte
	manifestRaw                 []byte
	cdnStale                    bool
	cdnStaleRequestsBeforeFresh int
	cdnFetchCount               int
	latestRunFail               bool
	runAttempt                  int
	jobsStatus                  int
	latestFailLog               string
	authStateJSON               []byte
	dispatches                  []map[string]any
	repairRunID                 int64
	repairRunNonce              string
	repairSuccess               bool
	openIssues                  []map[string]any
	issueComments               []map[string]any
	closedIssues                []int
	labelsCreated               []string
	nextIssueNum                int
}

func newMockHealthServer(t *testing.T, now time.Time) (*mockHealthServer, *httptest.Server) {
	t.Helper()
	repo := "owner/repo"
	relSHA := strings.Repeat("a", 40)
	sourceSHA := strings.Repeat("b", 40)
	tag := "geoip-v41-snapshot-123.1"
	data := []byte("client fixture payload")
	policy := []byte(`{"generated_at":"2026-12-15T10:00:00Z","unobserved_non_regional_ipv6_guard":{"status":"APPLIED","reason":null,"reason_code":null}}`)
	manifest := replay.ReleaseManifest{
		Schema:       replay.SchemaRIS,
		SourceCommit: sourceSHA,
		RunAttempt:   1,
		WorkflowRun:  "https://github.com/" + repo + "/actions/runs/123",
		Assets:       map[string]replay.ReleaseAsset{},
	}
	inventory, err := replay.ExpectedInventory(manifest.Schema, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range inventory {
		raw := data
		if name == "geoip_RU_v41_manifest.json" {
			raw = policy
		}
		manifest.Assets[name] = replay.ReleaseAsset{Bytes: int64(len(raw)), SHA256: healthDigest(raw)}
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}

	m := &mockHealthServer{
		repo:          repo,
		relSHA:        relSHA,
		sourceSHA:     sourceSHA,
		tag:           tag,
		now:           now,
		data:          data,
		policy:        policy,
		manifestRaw:   manifestRaw,
		repairRunID:   999,
		repairSuccess: true,
		runAttempt:    1,
		nextIssueNum:  10,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		p := r.URL.Path
		q := r.URL.RawQuery

		writeObj := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}

		// Raw / Releases / jsDelivr fetches.
		switch {
		case strings.HasSuffix(p, "/"+pubgen.ManifestName):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(m.manifestRaw)
			return
		case strings.HasSuffix(p, "/"+pubgen.MarkerName):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(m.tag + "\n"))
			return
		case strings.HasSuffix(p, "/geoip_RU_v41_manifest.json"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(m.policy)
			return
		case strings.HasPrefix(p, "/gh/"+m.repo+"@cdn/"):
			w.WriteHeader(http.StatusOK)
			m.cdnFetchCount++
			if m.cdnStale || m.cdnFetchCount <= m.cdnStaleRequestsBeforeFresh {
				_, _ = w.Write([]byte("stale-cdn-bytes"))
			} else {
				_, _ = w.Write(m.data)
			}
			return
		case strings.HasPrefix(p, "/"+m.repo+"/"+m.relSHA+"/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(m.data)
			return
		case strings.HasPrefix(p, "/"+m.repo+"/releases/download/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(m.data)
			return
		}

		prefix := "/repos/" + m.repo
		if !strings.HasPrefix(p, prefix) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		suffix := strings.TrimPrefix(p, prefix)

		switch {
		case r.Method == http.MethodGet && suffix == "/actions/workflows/geoip-v41.yml/runs":
			if strings.Contains(q, "event=workflow_dispatch") {
				runs := []any{}
				if m.repairRunNonce != "" {
					runs = append(runs, map[string]any{
						"id":            float64(m.repairRunID),
						"display_title": pubgen.RepairPrefix + m.repairRunNonce,
						"event":         "workflow_dispatch",
						"head_branch":   "main",
					})
				}
				writeObj(http.StatusOK, map[string]any{"workflow_runs": runs})
				return
			}
			conclusion := "success"
			if m.latestRunFail {
				conclusion = "failure"
			}
			writeObj(http.StatusOK, map[string]any{
				"workflow_runs": []any{
					map[string]any{
						"id":          float64(123),
						"event":       "schedule",
						"status":      "completed",
						"conclusion":  conclusion,
						"run_attempt": float64(m.runAttempt),
						"head_sha":    m.sourceSHA,
						"created_at":  m.now.Add(-1 * time.Hour).Format(time.RFC3339),
					},
				},
			})
			return

		case r.Method == http.MethodPost && suffix == "/actions/workflows/geoip-v41.yml/dispatches":
			raw, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			m.dispatches = append(m.dispatches, payload)
			if inputs, ok := payload["inputs"].(map[string]any); ok {
				if nonce, ok := inputs["repair_nonce"].(string); ok {
					m.repairRunNonce = nonce
				}
				if m.repairSuccess {
					// Simulate CDN becoming fresh after repair completes.
					m.cdnStale = false
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return

		case r.Method == http.MethodGet && suffix == fmt.Sprintf("/actions/runs/%d", m.repairRunID):
			concl := "success"
			if !m.repairSuccess {
				concl = "failure"
			}
			writeObj(http.StatusOK, map[string]any{
				"id":         float64(m.repairRunID),
				"status":     "completed",
				"conclusion": concl,
			})
			return

		case r.Method == http.MethodGet && suffix == "/actions/runs/123/jobs":
			if m.jobsStatus != 0 {
				w.WriteHeader(m.jobsStatus)
				return
			}
			jobs := []any{}
			if m.latestRunFail {
				jobs = append(jobs, map[string]any{
					"name":       "build",
					"conclusion": "failure",
					"steps": []any{
						map[string]any{"name": "Fetch upstream", "conclusion": "failure"},
					},
				})
			}
			writeObj(http.StatusOK, map[string]any{"jobs": jobs})
			return

		case r.Method == http.MethodGet && suffix == "/actions/runs/123/attempts/1":
			writeObj(http.StatusOK, map[string]any{
				"id":          float64(123),
				"run_attempt": float64(1),
				"event":       "schedule",
				"head_sha":    m.sourceSHA,
				"head_branch": "main",
				"path":        ".github/workflows/geoip-v41.yml",
			})
			return

		case r.Method == http.MethodGet && suffix == "/git/ref/heads/v41-publication-pending":
			w.WriteHeader(http.StatusNotFound)
			return

		case r.Method == http.MethodGet && (suffix == "/git/ref/heads/release" || suffix == "/git/ref/heads/cdn"):
			writeObj(http.StatusOK, map[string]any{
				"ref":    "refs/heads/" + strings.TrimPrefix(suffix, "/git/ref/heads/"),
				"object": map[string]any{"type": "commit", "sha": m.relSHA},
			})
			return

		case r.Method == http.MethodGet && suffix == "/git/ref/tags/"+m.tag:
			writeObj(http.StatusOK, map[string]any{
				"ref":    "refs/tags/" + m.tag,
				"object": map[string]any{"type": "commit", "sha": m.relSHA},
			})
			return

		case r.Method == http.MethodGet && suffix == "/git/ref/heads/v42-maintenance-state":
			if len(m.authStateJSON) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeObj(http.StatusOK, map[string]any{
				"ref":    "refs/heads/v42-maintenance-state",
				"object": map[string]any{"type": "commit", "sha": strings.Repeat("c", 40)},
			})
			return

		case r.Method == http.MethodGet && suffix == "/contents/v42-production-health-state.json":
			if len(m.authStateJSON) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeObj(http.StatusOK, map[string]any{
				"content": base64.StdEncoding.EncodeToString(m.authStateJSON),
			})
			return

		case r.Method == http.MethodGet && suffix == "/releases/tags/locked-inputs-cas":
			writeObj(http.StatusOK, map[string]any{"id": float64(42), "tag_name": "locked-inputs-cas", "draft": false, "prerelease": true})
			return

		case r.Method == http.MethodGet && strings.HasPrefix(suffix, "/releases/42/assets"):
			index := fmt.Sprintf("snapshot-%s-%s.json", m.relSHA, healthDigest(m.manifestRaw))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]any{{"name": index}})
			return

		case r.Method == http.MethodGet && strings.HasPrefix(suffix, "/releases/tags/"):
			relTag := strings.TrimPrefix(suffix, "/releases/tags/")
			assets := []any{}
			for _, name := range healthClientFiles {
				assets = append(assets, map[string]any{
					"name":       name,
					"updated_at": m.now.Add(-30 * time.Minute).Format(time.RFC3339),
				})
			}
			writeObj(http.StatusOK, map[string]any{
				"tag_name":   relTag,
				"draft":      false,
				"prerelease": false,
				"assets":     assets,
			})
			return

		case r.Method == http.MethodGet && suffix == "/issues":
			writeObj(http.StatusOK, m.openIssues)
			return

		case r.Method == http.MethodPost && suffix == "/labels":
			raw, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			m.labelsCreated = append(m.labelsCreated, healthString(payload, "name"))
			writeObj(http.StatusCreated, payload)
			return

		case r.Method == http.MethodPost && suffix == "/issues":
			raw, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			num := m.nextIssueNum
			m.nextIssueNum++
			iss := map[string]any{
				"number": float64(num),
				"title":  payload["title"],
				"body":   payload["body"],
			}
			m.openIssues = append(m.openIssues, iss)
			writeObj(http.StatusCreated, iss)
			return

		case r.Method == http.MethodPost && strings.HasPrefix(suffix, "/issues/") && strings.HasSuffix(suffix, "/comments"):
			raw, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			m.issueComments = append(m.issueComments, map[string]any{
				"path": suffix,
				"body": payload["body"],
			})
			writeObj(http.StatusCreated, payload)
			return

		case r.Method == http.MethodPatch && strings.HasPrefix(suffix, "/issues/"):
			numStr := strings.TrimPrefix(suffix, "/issues/")
			var num int
			_, _ = fmt.Sscanf(numStr, "%d", &num)
			raw, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(raw, &payload)
			if healthString(payload, "state") == "closed" {
				m.closedIssues = append(m.closedIssues, num)
				filtered := make([]map[string]any, 0, len(m.openIssues))
				for _, iss := range m.openIssues {
					if int(healthInt64(iss["number"])) != num {
						filtered = append(filtered, iss)
					}
				}
				m.openIssues = filtered
			} else {
				for _, iss := range m.openIssues {
					if int(healthInt64(iss["number"])) == num {
						if title, ok := payload["title"]; ok {
							iss["title"] = title
						}
						if body, ok := payload["body"]; ok {
							iss["body"] = body
						}
					}
				}
			}
			writeObj(http.StatusOK, map[string]any{"number": num, "issue": payload})
			return

		default:
			t.Errorf("unexpected HTTP %s %s?%s", r.Method, p, q)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func TestProductionHealthE2ERepairCDNReadbackAndBareGitSync(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	mock, srv := newMockHealthServer(t, now)
	mock.cdnStale = true

	tmp := t.TempDir()
	bare := initBareStateRepo(t)

	stateBefore := filepath.Join(tmp, "state-before")
	stateDir := filepath.Join(tmp, "state")
	healthDir := filepath.Join(tmp, "health")
	if err := os.MkdirAll(stateBefore, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(stateDir, "v42-production-health-state.json")
	healthJSON := filepath.Join(healthDir, "health.json")
	healthMD := filepath.Join(healthDir, "health.md")
	issuePlanJSON := filepath.Join(healthDir, "issue_plan.json")
	summaryPath := filepath.Join(healthDir, "summary.md")

	// 1. Dry-run health check must NOT write managed state.
	if err := RunHealthCheckWithOptions(HealthCheckOptions{
		Repo:             mock.repo,
		StatePath:        statePath,
		OutPath:          healthJSON,
		MDOutPath:        healthMD,
		IssuePlanOutPath: issuePlanJSON,
		DryRun:           true,
		Now:              now,
		APIBaseURL:       srv.URL,
		RawBaseURL:       srv.URL,
		ReleasesBaseURL:  srv.URL,
		CDNBaseURL:       srv.URL,
		HTTPClient:       srv.Client(),
		Token:            "test-token",
	}); err != nil {
		t.Fatalf("dry-run health check failed: %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create state file")
	}

	// 2. Real health check on CDN_STALE plans REPAIR_CDN and updates managed state.
	if err := RunHealthCheckWithOptions(HealthCheckOptions{
		Repo:             mock.repo,
		StatePath:        statePath,
		OutPath:          healthJSON,
		MDOutPath:        healthMD,
		IssuePlanOutPath: issuePlanJSON,
		SummaryPath:      summaryPath,
		Now:              now,
		APIBaseURL:       srv.URL,
		RawBaseURL:       srv.URL,
		ReleasesBaseURL:  srv.URL,
		CDNBaseURL:       srv.URL,
		HTTPClient:       srv.Client(),
		Token:            "test-token",
	}); err != nil {
		t.Fatalf("health check failed: %v", err)
	}
	rep, err := readJSONMap(healthJSON)
	if err != nil {
		t.Fatal(err)
	}
	if rep["status"] != "CDN_STALE" || rep["recovery_action"] != "REPAIR_CDN" || rep["generation"] == "" {
		t.Fatalf("expected CDN_STALE + REPAIR_CDN + generation, got %v", rep)
	}

	// Verify state-sync diff detects the state change.
	var diffOut bytes.Buffer
	if err := RunStateDiff(stateBefore, stateDir, &diffOut); err != nil {
		t.Fatalf("state-sync diff failed: %v", err)
	}
	var diffRes StateDiffResult
	if err := json.Unmarshal(diffOut.Bytes(), &diffRes); err != nil || !diffRes.StateChanged {
		t.Fatalf("expected state_changed=true, got %s", diffOut.String())
	}

	// 3. Dry-run recover authorizes without dispatching.
	dryRec, err := RunHealthRecover(HealthRecoverOptions{
		Repo:            mock.repo,
		HealthPath:      healthJSON,
		StatePath:       statePath,
		Nonce:           "5001.1",
		DryRun:          true,
		Now:             now.Add(1 * time.Minute),
		APIBaseURL:      srv.URL,
		RawBaseURL:      srv.URL,
		ReleasesBaseURL: srv.URL,
		CDNBaseURL:      srv.URL,
		HTTPClient:      srv.Client(),
		Token:           "test-token",
		PollDelays:      []time.Duration{0},
	})
	if err != nil {
		t.Fatalf("dry-run recover failed: %v", err)
	}
	if dryRec.Dispatched || dryRec.Reason != "dry_run_authorized" || len(mock.dispatches) != 0 {
		t.Fatalf("dry-run recover should not dispatch: %+v dispatches=%d", dryRec, len(mock.dispatches))
	}

	// 4. Live recover dispatches REPAIR_CDN with nonce, correlates repair run, verifies readback HEALTHY.
	recRes, err := RunHealthRecover(HealthRecoverOptions{
		Repo:              mock.repo,
		HealthPath:        healthJSON,
		StatePath:         statePath,
		OutPath:           healthJSON,
		MDOutPath:         healthMD,
		IssuePlanOutPath:  issuePlanJSON,
		SummaryPath:       summaryPath,
		Nonce:             "5001.1",
		Now:               now.Add(2 * time.Minute),
		APIBaseURL:        srv.URL,
		RawBaseURL:        srv.URL,
		ReleasesBaseURL:   srv.URL,
		CDNBaseURL:        srv.URL,
		HTTPClient:        srv.Client(),
		Token:             "test-token",
		PollDelays:        []time.Duration{0},
		WatchPollInterval: time.Millisecond,
		WatchTimeout:      time.Second,
	})
	if err != nil {
		t.Fatalf("recover failed: %v", err)
	}
	if !recRes.Dispatched || !recRes.RepairSucceeded || !recRes.ReadbackHealthy || recRes.RecoveryRunID != 999 || recRes.ReadbackStatus != "HEALTHY" {
		t.Fatalf("unexpected recover result: %+v", recRes)
	}
	if len(mock.dispatches) != 1 {
		t.Fatalf("expected 1 workflow dispatch, got %d", len(mock.dispatches))
	}
	inputs, _ := mock.dispatches[0]["inputs"].(map[string]any)
	if inputs["repair_nonce"] != "5001.1" || inputs["repair_identity"] != rep["generation"] {
		t.Fatalf("unexpected dispatch inputs: %v", inputs)
	}

	// Verify state was updated to resolved + last_healthy_release + last_cdn_repair_run_id.
	st, err := readJSONMap(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st["active_incident"] != nil || healthInt64(st["last_cdn_repair_run_id"]) != 999 {
		t.Fatalf("expected resolved incident and last_cdn_repair_run_id=999, got %v", st)
	}
	if hist, ok := st["history"].([]any); !ok || len(hist) != 1 {
		t.Fatalf("expected 1 archived incident in history, got %v", st["history"])
	}

	// 5. Push managed state to temp bare git repo via state-sync push.
	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         mock.repo,
		Branch:       "v42-maintenance-state",
		StateDir:     stateDir,
		Workflow:     "v42-production-health",
		RemoteURL:    bare,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("state-sync push failed: %v", err)
	}

	// Pull back into a fresh dir to verify persistence.
	pullDir := filepath.Join(tmp, "pulled")
	if err := RunStateSync(StateSyncOptions{
		Mode:      "pull",
		Repo:      mock.repo,
		Branch:    "v42-maintenance-state",
		StateDir:  pullDir,
		Workflow:  "v42-production-health",
		RemoteURL: bare,
	}); err != nil {
		t.Fatalf("state-sync pull failed: %v", err)
	}
	pulled, err := readJSONMap(filepath.Join(pullDir, "v42-production-health-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if healthInt64(pulled["last_cdn_repair_run_id"]) != 999 {
		t.Fatalf("pulled state mismatch: %v", pulled)
	}

	// 6. Verify CDN repair budget cap: if authoritative state already has count=1 for generation, recover refuses.
	mock.cdnStale = true
	mock.authStateJSON, _ = json.Marshal(map[string]any{
		"schema":                      healthStateSchemaV1,
		"cdn_repair_generation":       rep["generation"],
		"cdn_repair_generation_count": 1,
	})
	// Even if a forged health.json asks for REPAIR_CDN, authoritative budget blocks it!
	_ = writeJSON(healthJSON, rep)
	if _, err := RunHealthRecover(HealthRecoverOptions{
		Repo:            mock.repo,
		HealthPath:      healthJSON,
		StatePath:       statePath,
		Nonce:           "5002.1",
		Now:             now.Add(5 * time.Minute),
		APIBaseURL:      srv.URL,
		RawBaseURL:      srv.URL,
		ReleasesBaseURL: srv.URL,
		CDNBaseURL:      srv.URL,
		HTTPClient:      srv.Client(),
		Token:           "test-token",
	}); err == nil || !strings.Contains(err.Error(), "budget exhausted") {
		t.Fatalf("expected CDN repair budget exhaustion error, got: %v", err)
	}
}

func TestProductionHealthE2ERetryBuildAndAlertLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	mock, srv := newMockHealthServer(t, now)
	mock.latestRunFail = true
	mock.latestFailLog = "ERROR: HTTP 503 service unavailable from upstream mirror"

	tmp := t.TempDir()
	statePath := filepath.Join(tmp, "v42-production-health-state.json")
	healthJSON := filepath.Join(tmp, "health.json")
	healthMD := filepath.Join(tmp, "health.md")
	issuePlanJSON := filepath.Join(tmp, "issue_plan.json")

	// 1. Confirmed transient failure -> RETRY_PENDING + RETRY_BUILD.
	if err := RunHealthCheckWithOptions(HealthCheckOptions{
		Repo:             mock.repo,
		StatePath:        statePath,
		OutPath:          healthJSON,
		MDOutPath:        healthMD,
		IssuePlanOutPath: issuePlanJSON,
		Now:              now,
		APIBaseURL:       srv.URL,
		RawBaseURL:       srv.URL,
		ReleasesBaseURL:  srv.URL,
		CDNBaseURL:       srv.URL,
		HTTPClient:       srv.Client(),
		Token:            "test-token",
		FailedLogFetcher: func(int64) string { return mock.latestFailLog },
	}); err != nil {
		t.Fatalf("transient check failed: %v", err)
	}
	rep, _ := readJSONMap(healthJSON)
	if rep["status"] != "RETRY_PENDING" || rep["recovery_action"] != "RETRY_BUILD" || rep["notify_owner"] != false {
		t.Fatalf("expected RETRY_PENDING + RETRY_BUILD + notify_owner=false, got %v", rep)
	}

	// A stale report must not authorize another attempt of the same run, and
	// missing live jobs must not allow a transient log to authorize dispatch.
	for _, tc := range []struct {
		name                string
		attempt, jobsStatus int
	}{
		{"changed attempt", 2, 0},
		{"jobs unavailable", 1, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock.mu.Lock()
			mock.runAttempt, mock.jobsStatus = tc.attempt, tc.jobsStatus
			mock.mu.Unlock()
			defer func() {
				mock.mu.Lock()
				mock.runAttempt, mock.jobsStatus = 1, 0
				mock.dispatches = nil
				mock.mu.Unlock()
			}()
			res, err := RunHealthRecover(HealthRecoverOptions{
				Repo: mock.repo, HealthPath: healthJSON, StatePath: statePath,
				APIBaseURL: srv.URL, HTTPClient: srv.Client(), Token: "test-token",
				FailedLogFetcher: func(int64) string { return mock.latestFailLog },
			})
			mock.mu.Lock()
			dispatches := len(mock.dispatches)
			mock.mu.Unlock()
			if err == nil || res.Dispatched || dispatches != 0 {
				t.Fatalf("unsafe retry authorized: %+v err=%v dispatches=%d", res, err, dispatches)
			}
		})
	}

	// 2. Recover dispatches RETRY_BUILD.
	recRes, err := RunHealthRecover(HealthRecoverOptions{
		Repo:             mock.repo,
		HealthPath:       healthJSON,
		StatePath:        statePath,
		Now:              now.Add(1 * time.Minute),
		APIBaseURL:       srv.URL,
		RawBaseURL:       srv.URL,
		ReleasesBaseURL:  srv.URL,
		CDNBaseURL:       srv.URL,
		HTTPClient:       srv.Client(),
		Token:            "test-token",
		FailedLogFetcher: func(int64) string { return mock.latestFailLog },
	})
	if err != nil {
		t.Fatalf("RETRY_BUILD recover failed: %v", err)
	}
	if !recRes.Dispatched || recRes.Action != "RETRY_BUILD" || len(mock.dispatches) != 1 {
		t.Fatalf("expected RETRY_BUILD dispatch, got %+v", recRes)
	}

	// 3. Second check with state retry_count=1 -> retry budget exhausted -> BUILD_FAILED + NONE + notify_owner=true.
	if err := RunHealthCheckWithOptions(HealthCheckOptions{
		Repo:             mock.repo,
		StatePath:        statePath,
		OutPath:          healthJSON,
		MDOutPath:        healthMD,
		IssuePlanOutPath: issuePlanJSON,
		Now:              now.Add(10 * time.Minute),
		APIBaseURL:       srv.URL,
		RawBaseURL:       srv.URL,
		ReleasesBaseURL:  srv.URL,
		CDNBaseURL:       srv.URL,
		HTTPClient:       srv.Client(),
		Token:            "test-token",
		FailedLogFetcher: func(int64) string { return mock.latestFailLog },
	}); err != nil {
		t.Fatalf("second check failed: %v", err)
	}
	rep2, _ := readJSONMap(healthJSON)
	if rep2["status"] != "BUILD_FAILED" || rep2["recovery_action"] != "NONE" || rep2["notify_owner"] != true {
		t.Fatalf("expected BUILD_FAILED + NONE + notify_owner=true, got %v", rep2)
	}

	// 4. Alert lifecycle: dry-run -> CREATE -> NOOP (dup) -> COMMENT (material change) -> CLOSE (recovery).
	alertDry, err := RunHealthAlert(HealthAlertOptions{
		Repo:       mock.repo,
		HealthPath: healthJSON,
		MDPath:     healthMD,
		DryRun:     true,
		APIBaseURL: srv.URL,
		HTTPClient: srv.Client(),
		Token:      "test-token",
	})
	if err != nil || alertDry.Action != "CREATE" || alertDry.Applied || len(mock.openIssues) != 0 {
		t.Fatalf("unexpected dry-run alert: %+v err=%v", alertDry, err)
	}

	alertCreate, err := RunHealthAlert(HealthAlertOptions{
		Repo:             mock.repo,
		HealthPath:       healthJSON,
		MDPath:           healthMD,
		IssuePlanOutPath: issuePlanJSON,
		APIBaseURL:       srv.URL,
		HTTPClient:       srv.Client(),
		Token:            "test-token",
	})
	if err != nil || alertCreate.Action != "CREATE" || !alertCreate.Applied || alertCreate.IssueNumber != 10 {
		t.Fatalf("expected CREATE issue #10, got %+v err=%v", alertCreate, err)
	}

	// Duplicate unchanged incident -> NOOP.
	alertDup, err := RunHealthAlert(HealthAlertOptions{
		Repo:       mock.repo,
		HealthPath: healthJSON,
		MDPath:     healthMD,
		APIBaseURL: srv.URL,
		HTTPClient: srv.Client(),
		Token:      "test-token",
	})
	if err != nil || alertDup.Action != "NOOP" || alertDup.Reason != "duplicate_unchanged_incident" {
		t.Fatalf("expected duplicate NOOP, got %+v err=%v", alertDup, err)
	}

	// Material state change (same fingerprint, different state_hash) -> COMMENT.
	rep2["state_hash"] = "deadbeef1234"
	_ = writeJSON(healthJSON, rep2)
	alertComment, err := RunHealthAlert(HealthAlertOptions{
		Repo:       mock.repo,
		HealthPath: healthJSON,
		APIBaseURL: srv.URL,
		HTTPClient: srv.Client(),
		Token:      "test-token",
	})
	if err != nil || alertComment.Action != "COMMENT" || !alertComment.Applied || alertComment.IssueNumber != 10 {
		t.Fatalf("expected COMMENT on #10, got %+v err=%v", alertComment, err)
	}

	// A new fingerprint reuses the active issue and closes any extra duplicates.
	mock.openIssues = append(mock.openIssues, map[string]any{"number": float64(11), "body": "older duplicate"})
	rep2["incident_fingerprint"] = "new-fingerprint"
	_ = writeJSON(healthJSON, rep2)
	alertSupersede, err := RunHealthAlert(HealthAlertOptions{
		Repo:       mock.repo,
		HealthPath: healthJSON,
		APIBaseURL: srv.URL,
		HTTPClient: srv.Client(),
		Token:      "test-token",
	})
	if err != nil || alertSupersede.Action != "COMMENT" || alertSupersede.Reason != "incident_superseded_in_place" || alertSupersede.IssueNumber != 10 || len(alertSupersede.ClosedIssues) != 1 || alertSupersede.ClosedIssues[0] != 11 {
		t.Fatalf("expected in-place superseding COMMENT and close #11, got %+v err=%v", alertSupersede, err)
	}
	alertSupersedeAgain, err := RunHealthAlert(HealthAlertOptions{
		Repo:       mock.repo,
		HealthPath: healthJSON,
		APIBaseURL: srv.URL,
		HTTPClient: srv.Client(),
		Token:      "test-token",
	})
	if err != nil || alertSupersedeAgain.Action != "NOOP" || alertSupersedeAgain.Reason != "duplicate_unchanged_incident" {
		t.Fatalf("expected unchanged superseded incident NOOP, got %+v err=%v", alertSupersedeAgain, err)
	}

	// Full recovery to HEALTHY -> CLOSE.
	mock.openIssues = append(mock.openIssues, map[string]any{"number": float64(12), "body": "duplicate alert"})
	mock.latestRunFail = false
	if err := RunHealthCheckWithOptions(HealthCheckOptions{
		Repo:            mock.repo,
		StatePath:       statePath,
		OutPath:         healthJSON,
		MDOutPath:       healthMD,
		Now:             now.Add(20 * time.Minute),
		APIBaseURL:      srv.URL,
		RawBaseURL:      srv.URL,
		ReleasesBaseURL: srv.URL,
		CDNBaseURL:      srv.URL,
		HTTPClient:      srv.Client(),
		Token:           "test-token",
	}); err != nil {
		t.Fatalf("recovery health check failed: %v", err)
	}
	alertClose, err := RunHealthAlert(HealthAlertOptions{
		Repo:       mock.repo,
		HealthPath: healthJSON,
		APIBaseURL: srv.URL,
		HTTPClient: srv.Client(),
		Token:      "test-token",
	})
	if err != nil || alertClose.Action != "CLOSE" || !alertClose.Applied || alertClose.IssueNumber != 10 || len(mock.closedIssues) != 3 || len(alertClose.ClosedIssues) != 2 {
		t.Fatalf("expected CLOSE on #10, got %+v closed=%v err=%v", alertClose, mock.closedIssues, err)
	}
}

func TestProductionHealthJSDelivrRetry(t *testing.T) {
	for _, failures := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("stale responses %d", failures), func(t *testing.T) {
			now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
			mock, srv := newMockHealthServer(t, now)
			mock.cdnStaleRequestsBeforeFresh = failures
			tmp := t.TempDir()
			healthJSON := filepath.Join(tmp, "health.json")
			if err := RunHealthCheckWithOptions(HealthCheckOptions{
				Repo:            mock.repo,
				StatePath:       filepath.Join(tmp, "state.json"),
				OutPath:         healthJSON,
				Now:             now,
				APIBaseURL:      srv.URL,
				RawBaseURL:      srv.URL,
				ReleasesBaseURL: srv.URL,
				CDNBaseURL:      srv.URL,
				CDNRetryDelays:  []time.Duration{0, 0},
				HTTPClient:      srv.Client(),
				Token:           "test-token",
			}); err != nil {
				t.Fatalf("health check failed: %v", err)
			}
			report, err := readJSONMap(healthJSON)
			if err != nil {
				t.Fatal(err)
			}
			if failures <= 2 {
				if report["status"] != "HEALTHY" || report["recovery_action"] != "NONE" {
					t.Fatalf("transient CDN lag caused an alert: status=%v recovery_action=%v", report["status"], report["recovery_action"])
				}
			} else if report["status"] != "CDN_STALE" || report["recovery_action"] != "REPAIR_CDN" {
				t.Fatalf("persistent CDN mismatch was not reported: status=%v recovery_action=%v", report["status"], report["recovery_action"])
			}
		})
	}
}

func TestProductionHealthPythonParity(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	shaHead := strings.Repeat("b", 40)
	tag := "geoip-v41-snapshot-123.1"

	// 1. Exact parity across all 15 failure classification scenarios vs Python v42_production_health.py.
	for _, tc := range []struct {
		name      string
		jobs      []HealthWorkflowJob
		log       string
		wantClass string
		transient bool
	}{
		{"source_health_fail", nil, `{"source_health":{"semantic_status":"fail"}}`, "MANDATORY_SOURCE_HEALTH_FAILED", false},
		{"auth_403", nil, "HTTP 403 permission denied", "AUTHORIZATION_ERROR", false},
		{"telegram", nil, "telegram private violation detected", "TELEGRAM_PRIVATE_VIOLATION", false},
		{"global_guard", nil, "global_infrastructure_guard failed", "GLOBAL_GUARD_VIOLATION", false},
		{"parity", nil, "dat/srs/mrs parity mismatch", "ARTIFACT_PARITY_MISMATCH", false},
		{"bounds", nil, "publication bounds ipv4_count exceeded", "PUBLICATION_BOUNDS_VIOLATION", false},
		{"policy_gate", nil, "hard policy gate failed", "POLICY_GATE_VIOLATION", false},
		{"corrupt", nil, "invalid json in upstream", "CORRUPTED_UPSTREAM_DATA", false},
		{"input_size", nil, "empty asset min_bytes violated", "INVALID_INPUT_SIZE", false},
		{"publish_job", []HealthWorkflowJob{{Name: "publish", Conclusion: "failure"}}, "error", "RELEASE_OR_CDN_ERROR", false},
		{"cdn_text", nil, "jsdelivr purge failed", "RELEASE_OR_CDN_ERROR", false},
		{"timeout", nil, "read timed out fetching upstream", "NETWORK_TIMEOUT", true},
		{"http_503", nil, "HTTP 503 service unavailable", "UPSTREAM_HTTP_TRANSIENT", true},
		{"conn_reset", nil, "connection reset by peer", "UPSTREAM_TEMPORARY_UNAVAILABLE", true},
		{"unknown", nil, "unexpected custom error", "UNKNOWN_FAILURE", false},
	} {
		got := ClassifyProductionFailure(&HealthWorkflowRun{ID: 1, HeadSHA: shaHead}, tc.jobs, tc.log)
		if got.FailureClass != tc.wantClass || got.IsConfirmedTransient != tc.transient {
			t.Fatalf("classify %s: got (%s, %v), want (%s, %v)", tc.name, got.FailureClass, got.IsConfirmedTransient, tc.wantClass, tc.transient)
		}
	}

	// 2. Exact byte-for-byte SHA-256 incident fingerprint parity with Python compute_incident_fingerprint.
	for _, tc := range []struct {
		status, fClass, job, step, sha, tag, want string
	}{
		{"CDN_STALE", "CDN_STALE", "", "", "", tag, "a7e2aed81c9c7214"},
		{"DELIVERY_MISMATCH", "DELIVERY_MISMATCH", "", "", "", tag, "12dad1ad3b2fd988"},
		{"RETRY_PENDING", "UPSTREAM_HTTP_TRANSIENT", "build", "Fetch upstream", shaHead, tag, "90eaeed8d7acad2e"},
		{"BUILD_FAILED", "NETWORK_TIMEOUT", "build", "Download", shaHead, tag, "46b64d1f39b180e2"},
	} {
		got := ComputeIncidentFingerprint(tc.status, tc.fClass, tc.job, tc.step, tc.sha, tc.tag)
		if got != tc.want {
			t.Fatalf("fingerprint(%s/%s) = %s, want %s", tc.status, tc.fClass, got, tc.want)
		}
	}

	// 3. Exact issue plan parity with Python plan_issue_action.
	fp := "12dad1ad3b2fd988"
	for _, tc := range []struct {
		name       string
		report     map[string]any
		openIssues []map[string]any
		wantAction string
		wantReason string
		wantNum    int
	}{
		{"healthy_no_issues", map[string]any{"status": "HEALTHY", "notify_owner": false}, nil, "NOOP", "healthy_no_open_issues", 0},
		{"healthy_close", map[string]any{"status": "HEALTHY", "notify_owner": false}, []map[string]any{{"number": 42, "body": "old"}}, "CLOSE", "confirmed_healthy_recovery", 42},
		{"notify_false_noop", map[string]any{"status": "RETRY_PENDING", "notify_owner": false, "incident_fingerprint": fp, "state_hash": "aaaa1111bbbb"}, nil, "NOOP", "notify_owner_false", 0},
		{"create_new", map[string]any{"status": "DELIVERY_MISMATCH", "notify_owner": true, "incident_fingerprint": fp, "state_hash": "aaaa1111bbbb"}, nil, "CREATE", "new_substantial_incident", 0},
		{"dup_noop", map[string]any{"status": "DELIVERY_MISMATCH", "notify_owner": true, "incident_fingerprint": fp, "state_hash": "aaaa1111bbbb"}, []map[string]any{{"number": 7, "body": "<!-- v42-health-fingerprint:" + fp + " -->\n<!-- v42-health-state-hash:aaaa1111bbbb -->"}}, "NOOP", "duplicate_unchanged_incident", 7},
		{"material_comment", map[string]any{"status": "DELIVERY_MISMATCH", "notify_owner": true, "incident_fingerprint": fp, "state_hash": "cccc2222dddd"}, []map[string]any{{"number": 7, "body": "<!-- v42-health-fingerprint:" + fp + " -->\n<!-- v42-health-state-hash:aaaa1111bbbb -->"}}, "COMMENT", "material_state_change", 7},
	} {
		got := PlanProductionIssueAction(tc.report, tc.openIssues)
		if healthString(got, "action") != tc.wantAction || healthString(got, "reason") != tc.wantReason || int(healthInt64(got["issue_number"])) != tc.wantNum {
			t.Fatalf("plan %s: got %+v, want (%s, %s, %d)", tc.name, got, tc.wantAction, tc.wantReason, tc.wantNum)
		}
	}

	// 4. Exact state update parity + error input guards.
	gen := strings.Repeat("a", 40) + ":" + strings.Repeat("c", 64) + ":123:1:" + tag
	st0 := DefaultProductionHealthState()
	st1 := UpdateHealthState(st0, map[string]any{
		"status":               "CDN_STALE",
		"recovery_action":      "REPAIR_CDN",
		"incident_fingerprint": "a7e2aed81c9c7214",
		"state_hash":           "111122223333",
		"generation":           gen,
		"snapshot_tag":         tag,
		"expected_hashes":      map[string]string{"geoip_RU.dat": strings.Repeat("d", 64)},
	}, now, 0)
	if healthInt64(st1["cdn_repair_generation_count"]) != 1 || healthInt64(st1["active_incident"].(map[string]any)["cdn_repair_count"]) != 1 {
		t.Fatalf("unexpected state after CDN_STALE: %v", st1)
	}
	st2 := UpdateHealthState(st1, map[string]any{
		"status":          "HEALTHY",
		"recovery_action": "NONE",
		"generation":      gen,
		"snapshot_tag":    tag,
		"expected_hashes": map[string]string{"geoip_RU.dat": strings.Repeat("d", 64)},
	}, now, 999)
	if st2["active_incident"] != nil || len(st2["history"].([]any)) != 1 || healthInt64(st2["last_cdn_repair_run_id"]) != 999 {
		t.Fatalf("unexpected state after HEALTHY: %v", st2)
	}

	// Error inputs.
	if err := RunHealthCheckWithOptions(HealthCheckOptions{Repo: "bad repo"}); err == nil {
		t.Fatal("expected error for invalid repo")
	}
	if _, err := RunHealthRecover(HealthRecoverOptions{Repo: "owner/repo"}); err == nil {
		t.Fatal("expected error for missing --health")
	}
	if _, err := RunHealthAlert(HealthAlertOptions{Repo: "owner/repo"}); err == nil {
		t.Fatal("expected error for missing --health")
	}
}
