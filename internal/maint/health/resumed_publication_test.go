package health

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/cas"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
)

func TestCompletedPublicationPin(t *testing.T) {
	tag, sha, digest := "geoip-v41-snapshot-500.1", strings.Repeat("a", 40), strings.Repeat("b", 64)
	log := fmt.Sprintf("2026-12-15T10:00:00Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED %s %s %s\n2026-12-15T10:01:00Z PUBLICATION_GENERATION: VERIFIED %s %s\n", tag, sha, digest, tag, sha)
	for _, tc := range []struct {
		name, conclusion, log string
		ok                    bool
	}{
		{"verified resumed publication", "success", log, true},
		{"failed step", "failure", log, false},
		{"missing evidence", "success", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/example/repo/actions/runs/501/attempts/2/jobs":
					fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":999,"name":"publish","status":"completed","conclusion":"success","steps":[{"name":%q,"conclusion":"success"},{"name":%q,"conclusion":%q}]}]}`, cas.StageStepName, cas.CompleteStepName, tc.conclusion)
				case "/repos/example/repo/actions/jobs/999/logs":
					fmt.Fprint(w, tc.log)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			pin, err := completedPublicationPin(server.Client(), server.URL, "example/repo", "", 501, 2)
			if (err == nil) != tc.ok {
				t.Fatalf("pin=%+v err=%v", pin, err)
			}
			if tc.ok && pin != (cas.Pin{SnapshotTag: tag, ReleaseCommit: sha, ManifestSHA256: digest}) {
				t.Fatalf("unexpected pin: %+v", pin)
			}
		})
	}
}

func TestRunHealthRecoverCASPublicationIdentity(t *testing.T) {
	const repo = "example/repo"
	tag, releaseSHA, sourceSHA := "geoip-v41-snapshot-500.1", strings.Repeat("a", 40), strings.Repeat("b", 40)
	manifest := []byte(fmt.Sprintf(`{"source_commit":%q,"workflow_run":"https://github.com/example/repo/actions/runs/500","run_attempt":1}`, sourceSHA))
	gen, err := pubgen.ManifestGeneration(repo, releaseSHA, tag, manifest)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, originalConclusion string
		resumed, goodEvidence    bool
		wantID, wantAttempt      string
		wantErr                  bool
	}{
		{"direct manifest match", "success", false, false, "500", "1", false},
		{"resumed publication", "failure", true, true, "501", "2", false},
		{"missing publication evidence", "failure", true, false, "", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var dispatched map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := r.URL.Path
				switch {
				case strings.HasSuffix(p, "/git/ref/heads/v41-publication-pending"), strings.HasSuffix(p, "/git/ref/heads/v42-maintenance-state"):
					http.NotFound(w, r)
				case strings.HasSuffix(p, "/actions/workflows/geoip-v41.yml/runs"):
					runs := []any{map[string]any{"id": 500, "run_attempt": 1, "head_branch": "main", "event": "schedule", "status": "completed", "conclusion": tc.originalConclusion}}
					if tc.resumed {
						runs = append([]any{map[string]any{"id": 501, "run_attempt": 2, "head_branch": "main", "event": "schedule", "status": "completed", "conclusion": "success"}}, runs...)
					}
					json.NewEncoder(w).Encode(map[string]any{"workflow_runs": runs})
				case strings.HasSuffix(p, "/git/ref/heads/release"):
					json.NewEncoder(w).Encode(map[string]any{"object": map[string]any{"type": "commit", "sha": releaseSHA}})
				case strings.HasSuffix(p, "/git/ref/tags/"+tag):
					json.NewEncoder(w).Encode(map[string]any{"ref": "refs/tags/" + tag, "object": map[string]any{"type": "commit", "sha": releaseSHA}})
				case strings.HasSuffix(p, "/actions/runs/500/attempts/1"):
					json.NewEncoder(w).Encode(map[string]any{"id": 500, "run_attempt": 1, "head_sha": sourceSHA, "head_branch": "main", "path": ".github/workflows/geoip-v41.yml", "event": "schedule"})
				case strings.HasSuffix(p, "/actions/runs/501/attempts/2/jobs"):
					fmt.Fprintf(w, `{"total_count":1,"jobs":[{"id":999,"name":"publish","status":"completed","conclusion":"success","steps":[{"name":%q,"conclusion":"success"},{"name":%q,"conclusion":"success"}]}]}`, cas.StageStepName, cas.CompleteStepName)
				case strings.HasSuffix(p, "/actions/jobs/999/logs"):
					digest := gen.Digest
					if !tc.goodEvidence {
						digest = strings.Repeat("c", 64)
					}
					fmt.Fprintf(w, "2026-12-15T10:00:00Z PUBLICATION_GENERATION: CANDIDATE_VERIFIED %s %s %s\n2026-12-15T10:01:00Z PUBLICATION_GENERATION: VERIFIED %s %s\n", tag, releaseSHA, digest, tag, releaseSHA)
				case strings.HasSuffix(p, "/actions/workflows/locked-inputs-cas.yml/dispatches") && r.Method == http.MethodPost:
					if err := json.NewDecoder(r.Body).Decode(&dispatched); err != nil {
						t.Error(err)
					}
					w.WriteHeader(http.StatusNoContent)
				case strings.HasSuffix(p, "/"+pubgen.ManifestName):
					w.Write(manifest)
				case strings.HasSuffix(p, "/"+pubgen.MarkerName):
					fmt.Fprintln(w, tag)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, p)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			reportPath, statePath := filepath.Join(dir, "health.json"), filepath.Join(dir, "state.json")
			report := map[string]any{"schema": healthReportSchemaV1, "repo": repo, "status": "CAS_UNSEEDED", "recovery_action": "RESEED_CAS", "generation": gen.Token(), "snapshot_tag": tag, "cas_observation_status": "MISSING", "cas_reseed_count_for_gen": 0}
			write := func(path string, v any) {
				t.Helper()
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(reportPath, report)
			write(statePath, map[string]any{"cas_reseed_generation": gen.Token(), "cas_reseed_generation_count": 1})
			result, err := RunHealthRecover(HealthRecoverOptions{Repo: repo, HealthPath: reportPath, StatePath: statePath, APIBaseURL: server.URL, RawBaseURL: server.URL, ReleasesBaseURL: server.URL, HTTPClient: server.Client()})
			if (err != nil) != tc.wantErr {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if tc.wantErr {
				if dispatched != nil || result.Dispatched {
					t.Fatal("unverified run was dispatched")
				}
				return
			}
			inputs, _ := dispatched["inputs"].(map[string]any)
			if !result.Dispatched || inputs["production_run_id"] != tc.wantID || inputs["production_run_attempt"] != tc.wantAttempt {
				t.Fatalf("result=%+v dispatch=%v", result, dispatched)
			}
		})
	}
}
