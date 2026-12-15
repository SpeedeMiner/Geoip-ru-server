package maint

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestInspectProductionHealth(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	repo := "owner/repo"
	sha, source := strings.Repeat("a", 40), strings.Repeat("b", 40)
	tag := "geoip-v41-snapshot-123.1"
	for _, tc := range []struct {
		name   string
		status string
	}{
		{"healthy", "HEALTHY"},
		{"stale CDN", "CDN_STALE"},
		{"wrong release hash", "DELIVERY_MISMATCH"},
		{"invalid guard", "SOURCE_UNAVAILABLE"},
		{"unavailable source", "SOURCE_UNAVAILABLE"},
		{"invalid generation", "DELIVERY_MISMATCH"},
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
			fetch := func(u string, _ time.Duration) ([]byte, error) {
				switch {
				case strings.HasSuffix(u, "/"+pubgen.ManifestName):
					return manifestRaw, nil
				case strings.HasSuffix(u, "/"+pubgen.MarkerName):
					return []byte(tag + "\n"), nil
				case strings.HasSuffix(u, "/geoip_RU_v41_manifest.json"):
					return policy, nil
				case tc.name == "stale CDN" && strings.Contains(u, "cdn.jsdelivr.net"):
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
					return map[string]any{"workflow_runs": []any{map[string]any{"event": "schedule", "status": "completed", "conclusion": "success", "created_at": now.Format(time.RFC3339)}}}, 200, nil
				case path == "/git/ref/heads/v41-publication-pending":
					return nil, 404, fmt.Errorf("not found")
				case path == "/git/ref/heads/release" || path == "/git/ref/heads/cdn":
					return ref, 200, nil
				case path == "/git/ref/tags/"+tag:
					ref["ref"] = "refs/tags/" + tag
					if tc.name == "invalid generation" {
						ref["ref"] = "wrong"
					}
					return ref, 200, nil
				case path == "/actions/runs/123/attempts/1":
					return map[string]any{"id": float64(123), "run_attempt": float64(1), "event": "schedule", "head_sha": source, "head_branch": "main", "path": ".github/workflows/geoip-v41.yml"}, 200, nil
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
			if tc.status == "HEALTHY" && (rep["generation"] == "" || len(rep["expected_hashes"].(map[string]string)) != len(healthClientFiles)) {
				t.Fatalf("healthy report not bound to generation: %v", rep)
			}
			if tc.status != "HEALTHY" && rep["recovery_action"] != "NONE" {
				t.Fatal("unverified recovery action")
			}
		})
	}
}
