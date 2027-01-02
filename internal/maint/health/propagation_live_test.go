package health

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestLiveHealthCDNPropagation(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	const repo = "example/repo"
	const tag = "geoip-v41-snapshot-500.1"
	sha, source := strings.Repeat("a", 40), strings.Repeat("b", 40)
	policy := []byte(`{"unobserved_non_regional_ipv6_guard":{"status":"APPLIED"}}`)
	assets := map[string]replay.ReleaseAsset{}
	files := map[string][]byte{}
	inventory, err := replay.ExpectedInventory(replay.SchemaRIS, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range inventory {
		body := []byte("x")
		if name == "geoip_RU_v41_manifest.json" {
			body = policy
		}
		files[name] = body
		assets[name] = replay.ReleaseAsset{Bytes: int64(len(body)), SHA256: Digest(body)}
	}
	manifest, err := json.Marshal(replay.ReleaseManifest{Schema: replay.SchemaRIS, Assets: assets, SourceCommit: source, WorkflowRun: "https://github.com/" + repo + "/actions/runs/500", RunAttempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                   string
		age                    time.Duration
		badOrigin              bool
		status, action         string
		assetTimestamp         string
		manifestTimestamp      string
		badRolling, healthyCDN bool
	}{
		{name: "fresh", age: 5 * time.Minute, status: "CDN_PROPAGATING", action: "NONE"},
		{name: "expired", age: 20 * time.Minute, status: "CDN_STALE", action: "REPAIR_CDN"},
		{name: "origin mismatch", age: 5 * time.Minute, badOrigin: true, status: "DELIVERY_MISMATCH", action: "NONE"},
		{name: "unchanged rolling asset", age: time.Hour, assetTimestamp: now.Add(-31 * time.Hour).Format(time.RFC3339), healthyCDN: true, status: "HEALTHY", action: "NONE"},
		{name: "old rolling manifest", age: time.Hour, assetTimestamp: now.Add(-31 * time.Hour).Format(time.RFC3339), manifestTimestamp: now.Add(-31 * time.Hour).Format(time.RFC3339), healthyCDN: true, status: "RELEASE_STALE", action: "NONE"},
		{name: "corrupt rolling asset", age: time.Hour, assetTimestamp: now.Add(-31 * time.Hour).Format(time.RFC3339), badRolling: true, healthyCDN: true, status: "RELEASE_STALE", action: "NONE"},
		{name: "missing asset timestamp", age: time.Hour, assetTimestamp: "missing", healthyCDN: true, status: "RELEASE_STALE", action: "NONE"},
		{name: "future asset timestamp", age: time.Hour, assetTimestamp: now.Add(time.Hour).Format(time.RFC3339), healthyCDN: true, status: "RELEASE_STALE", action: "NONE"},
		{name: "invalid manifest timestamp", age: time.Hour, assetTimestamp: now.Add(-31 * time.Hour).Format(time.RFC3339), manifestTimestamp: "invalid", healthyCDN: true, status: "RELEASE_STALE", action: "NONE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetch := func(url string, _ time.Duration) ([]byte, error) {
				if strings.HasSuffix(url, "/"+pubgen.ManifestName) {
					return manifest, nil
				}
				if strings.HasSuffix(url, "/"+pubgen.MarkerName) {
					return []byte(tag + "\n"), nil
				}
				name := url[strings.LastIndex(url, "/")+1:]
				if (!tc.healthyCDN && strings.Contains(url, "cdn.jsdelivr.net/")) || (tc.badOrigin && strings.Contains(url, "raw.githubusercontent.com/") && name == "geoip_RU.dat") || (tc.badRolling && strings.Contains(url, "/"+rollingHealthTag+"/") && name == "geoip_PRIVATE.srs") {
					return []byte("stale"), nil
				}
				if body, ok := files[name]; ok {
					return body, nil
				}
				return nil, fmt.Errorf("unexpected fetch %s", url)
			}
			api := func(path string) (map[string]any, int, error) {
				switch {
				case strings.HasPrefix(path, "/actions/workflows/geoip-v41.yml/runs"):
					return map[string]any{"workflow_runs": []any{map[string]any{"event": "schedule", "status": "completed", "conclusion": "success", "created_at": now.Add(-time.Hour).Format(time.RFC3339)}}}, 200, nil
				case path == "/git/ref/heads/v41-publication-pending":
					return nil, http.StatusNotFound, fmt.Errorf("not found")
				case path == "/git/ref/heads/release", path == "/git/ref/heads/cdn":
					return map[string]any{"object": map[string]any{"type": "commit", "sha": sha}}, 200, nil
				case path == "/git/ref/tags/"+tag:
					return map[string]any{"ref": "refs/tags/" + tag, "object": map[string]any{"type": "commit", "sha": sha}}, 200, nil
				case path == "/actions/runs/500/attempts/1":
					return map[string]any{"id": float64(500), "run_attempt": float64(1), "head_sha": source, "head_branch": "main", "path": ".github/workflows/geoip-v41.yml", "event": "schedule"}, 200, nil
				case path == "/releases/tags/locked-inputs-cas":
					return map[string]any{"id": 1, "tag_name": "locked-inputs-cas", "draft": false, "prerelease": true}, 200, nil
				case strings.HasPrefix(path, "/releases/1/assets?"):
					return map[string]any{"assets": []map[string]any{{"name": fmt.Sprintf("snapshot-%s-%s.json", sha, Digest(manifest))}}}, 200, nil
				case path == "/releases/tags/"+tag || path == "/releases/tags/"+rollingHealthTag:
					name := strings.TrimPrefix(path, "/releases/tags/")
					manifestTimestamp := now.Add(-tc.age).Format(time.RFC3339)
					if name == rollingHealthTag && tc.manifestTimestamp != "" {
						manifestTimestamp = tc.manifestTimestamp
					}
					list := []any{map[string]any{"name": pubgen.ManifestName, "updated_at": manifestTimestamp}}
					for _, file := range healthClientFiles {
						timestamp := now.Add(-tc.age).Format(time.RFC3339)
						if name == rollingHealthTag && file == "geoip_PRIVATE.srs" && tc.assetTimestamp != "" {
							timestamp = tc.assetTimestamp
							if timestamp == "missing" {
								timestamp = ""
							}
						}
						list = append(list, map[string]any{"name": file, "updated_at": timestamp})
					}
					return map[string]any{"tag_name": name, "draft": false, "prerelease": false, "assets": list}, 200, nil
				default:
					return nil, 500, fmt.Errorf("unexpected API %s", path)
				}
			}
			report := inspectProductionHealthWithOptions(repo, now, fetch, api, inspectHealthOpts{CDNRetryDelays: []time.Duration{}})
			if report["status"] != tc.status || report["recovery_action"] != tc.action {
				t.Fatalf("unexpected live report: %#v", report)
			}
			if tc.status == "CDN_PROPAGATING" && (report["notify_owner"] != false || report["health_state"] != "DEGRADED") {
				t.Fatalf("unexpected propagation report: %#v", report)
			}
		})
	}
}
