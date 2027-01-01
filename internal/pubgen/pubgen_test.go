package pubgen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestDefaultFetchWithBackoff(t *testing.T) {
	t.Run("recovers after transient 503 responses", func(t *testing.T) {
		attempts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			if attempts < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("generation"))
		}))
		defer server.Close()

		got, err := defaultFetchWithBackoff(server.URL, time.Second, []time.Duration{0, 0, 0}, nil)
		if err != nil || string(got) != "generation" || attempts != 3 {
			t.Fatalf("fetch = %q, err=%v, attempts=%d", got, err, attempts)
		}
	})

	t.Run("does not retry 404", func(t *testing.T) {
		attempts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		_, err := defaultFetchWithBackoff(server.URL, time.Second, []time.Duration{0, 0, 0}, nil)
		if err == nil || err.Error() != fmt.Sprintf("HTTP 404 fetching %s", server.URL) || attempts != 1 {
			t.Fatalf("err=%v, attempts=%d", err, attempts)
		}
	})

	t.Run("returns final 503 after exhausting retries", func(t *testing.T) {
		attempts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()

		_, err := defaultFetchWithBackoff(server.URL, time.Second, []time.Duration{0, 0, 0}, nil)
		if err == nil || err.Error() != fmt.Sprintf("HTTP 503 fetching %s", server.URL) || attempts != 4 {
			t.Fatalf("err=%v, attempts=%d", err, attempts)
		}
	})
}

func TestValidTagAndManifestGeneration(t *testing.T) {
	for _, tag := range []string{"v41.0", "v41.3", "geoip-v41-snapshot-123.1"} {
		if !ValidTag(tag) {
			t.Errorf("expected valid tag %q", tag)
		}
	}
	for _, tag := range []string{"v41.00", "geoip-v41-snapshot-0.1", "geoip-v41-snapshot-1.0", "v42.1"} {
		if ValidTag(tag) {
			t.Errorf("expected invalid tag %q", tag)
		}
	}
	raw, _ := json.Marshal(map[string]any{
		"source_commit": strings.Repeat("a", 40),
		"workflow_run":  "https://github.com/example/geoip/actions/runs/123",
		"run_attempt":   1,
	})
	gen, err := ManifestGeneration("example/geoip", strings.Repeat("b", 40), "geoip-v41-snapshot-123.1", raw)
	if err != nil || gen.RunID != 123 || gen.Attempt != 1 {
		t.Fatalf("ManifestGeneration: gen=%+v err=%v", gen, err)
	}
	if _, err := ManifestGeneration("example/geoip", strings.Repeat("b", 40), "geoip-v41-snapshot-123.2", raw); err == nil {
		t.Fatal("expected mismatch for wrong attempt tag")
	}
}

type pruneTestAPI struct {
	releases       []map[string]any
	releaseDeletes []int64
	tagDeletes     []string
}

func (a *pruneTestAPI) ListSnapshotReleases(string) ([]map[string]any, error) { return a.releases, nil }
func (a *pruneTestAPI) DeleteSnapshotRelease(_ string, id int64) error {
	a.releaseDeletes = append(a.releaseDeletes, id)
	return nil
}
func (a *pruneTestAPI) DeleteSnapshotTag(_ string, tag string) error {
	a.tagDeletes = append(a.tagDeletes, tag)
	return nil
}

func pruneFixture() []map[string]any {
	var releases []map[string]any
	for i := 1; i <= 6; i++ {
		releases = append(releases, map[string]any{
			"id": float64(i), "tag_name": fmt.Sprintf("geoip-v41-snapshot-%d.1", i), "draft": false,
			"published_at": time.Date(2025, 1, i, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		})
	}
	return releases
}

func TestPruneSnapshotsKeepOrderingAndBatchCap(t *testing.T) {
	api := &pruneTestAPI{releases: pruneFixture()}
	got, err := PruneSnapshots("owner/repo", 2, 2, false, nil, api)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Kept, []string{"geoip-v41-snapshot-6.1", "geoip-v41-snapshot-5.1"}) {
		t.Fatalf("kept order = %v", got.Kept)
	}
	if !slices.Equal(got.Deleted, []string{"geoip-v41-snapshot-1.1", "geoip-v41-snapshot-2.1"}) || len(api.releaseDeletes) != 2 || len(api.tagDeletes) != 2 {
		t.Fatalf("batch cap/deletes: result=%+v release=%v tags=%v", got, api.releaseDeletes, api.tagDeletes)
	}
}

func TestPruneSnapshotsNumericTieBreak(t *testing.T) {
	stamp := "2025-02-01T00:00:00Z"
	api := &pruneTestAPI{releases: []map[string]any{
		{"id": float64(1), "tag_name": "geoip-v41-snapshot-9.2", "draft": false, "published_at": stamp},
		{"id": float64(2), "tag_name": "geoip-v41-snapshot-10.1", "draft": false, "published_at": stamp},
		{"id": float64(3), "tag_name": "geoip-v41-snapshot-10.2", "draft": false, "published_at": stamp},
	}}
	got, err := PruneSnapshots("owner/repo", 1, 1, true, nil, api)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Kept, []string{"geoip-v41-snapshot-10.2"}) || !slices.Equal(got.Deleted, []string{"geoip-v41-snapshot-9.2"}) {
		t.Fatalf("numeric tie-break ordering = %+v", got)
	}
}

func TestPruneSnapshotsProtectsTagsIgnoresUnsafeAndDrafts(t *testing.T) {
	releases := pruneFixture()
	releases = append(releases,
		map[string]any{"id": float64(7), "tag_name": "locked-inputs-cas", "draft": false, "published_at": "2025-01-07T00:00:00Z"},
		map[string]any{"id": float64(8), "tag_name": "v41.3", "draft": false, "published_at": "2025-01-08T00:00:00Z"},
		map[string]any{"id": float64(9), "tag_name": "latest-geoip-client-v41", "draft": false, "published_at": "2025-01-09T00:00:00Z"},
		map[string]any{"id": float64(10), "tag_name": "geoip-v41-snapshot-10.1", "draft": true, "published_at": "2025-01-10T00:00:00Z"},
		map[string]any{"id": float64(11), "tag_name": "geoip-v41-snapshot-11.1", "published_at": "2025-01-11T00:00:00Z"},
	)
	api := &pruneTestAPI{releases: releases}
	got, err := PruneSnapshots("owner/repo", 1, 20, false, []string{"geoip-v41-snapshot-2.1", "v41.3"}, api)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Protected, []string{"geoip-v41-snapshot-2.1"}) {
		t.Fatalf("protected = %v", got.Protected)
	}
	if slices.Contains(api.tagDeletes, "geoip-v41-snapshot-2.1") || slices.Contains(got.Deleted, "geoip-v41-snapshot-2.1") {
		t.Fatalf("protected tag deleted: %+v", got)
	}
	for _, tag := range []string{"locked-inputs-cas", "v41.3", "latest-geoip-client-v41", "geoip-v41-snapshot-10.1", "geoip-v41-snapshot-11.1"} {
		if slices.Contains(got.Deleted, tag) || slices.Contains(api.tagDeletes, tag) {
			t.Errorf("ineligible tag %q was deleted", tag)
		}
	}
}

func TestPruneSnapshotsDryRunDoesNotDelete(t *testing.T) {
	api := &pruneTestAPI{releases: pruneFixture()}
	got, err := PruneSnapshots("owner/repo", 1, 3, true, nil, api)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Deleted) != 3 || len(api.releaseDeletes) != 0 || len(api.tagDeletes) != 0 {
		t.Fatalf("dry run result=%+v release deletes=%v tag deletes=%v", got, api.releaseDeletes, api.tagDeletes)
	}
}

func TestSelectRepairRunAndVerifyCurrentRepair(t *testing.T) {
	runs := []map[string]any{
		{"displayTitle": RepairPrefix + "99.1", "event": "workflow_dispatch", "headBranch": "main", "databaseId": float64(42)},
		{"displayTitle": RepairPrefix + "100.1", "event": "push", "headBranch": "main", "databaseId": float64(43)},
	}
	id, ok, err := SelectRepairRun(runs, "99.1")
	if err != nil || !ok || id != 42 {
		t.Fatalf("SelectRepairRun: id=%d ok=%v err=%v", id, ok, err)
	}
	if _, ok, err := SelectRepairRun(runs, "100.1"); err != nil || ok {
		t.Fatalf("expected non-dispatch run ignored: ok=%v err=%v", ok, err)
	}

	sha := strings.Repeat("b", 40)
	src := strings.Repeat("a", 40)
	raw, _ := json.Marshal(map[string]any{
		"source_commit": src,
		"workflow_run":  "https://github.com/example/geoip/actions/runs/99",
		"run_attempt":   1,
	})
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	identity := sha + ":" + digest + ":99:1:geoip-v41-snapshot-99.1"

	fetch := func(u string, _ time.Duration) ([]byte, error) {
		if strings.HasSuffix(u, MarkerName) {
			return []byte("geoip-v41-snapshot-99.1\n"), nil
		}
		return raw, nil
	}
	api := func(p string) (map[string]any, error) {
		switch {
		case strings.HasSuffix(p, "/git/ref/heads/release"):
			return map[string]any{"ref": "refs/heads/release", "object": map[string]any{"type": "commit", "sha": sha}}, nil
		case strings.HasSuffix(p, "/git/ref/tags/geoip-v41-snapshot-99.1"):
			return map[string]any{"ref": "refs/tags/geoip-v41-snapshot-99.1", "object": map[string]any{"type": "commit", "sha": sha}}, nil
		default:
			return map[string]any{
				"id": float64(99), "run_attempt": float64(1), "head_sha": src,
				"head_branch": "main", "path": ".github/workflows/geoip-v41.yml", "event": "schedule",
			}, nil
		}
	}
	gen, gotRaw, err := VerifyCurrentRepair("example/geoip", identity, fetch, api)
	if err != nil || gen.Token() != identity || string(gotRaw) != string(raw) {
		t.Fatalf("VerifyCurrentRepair: gen=%+v err=%v", gen, err)
	}
}

func TestTransientGitHubError(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"HTTP 500", true}, {"HTTP 502", true}, {"HTTP 503", true}, {"HTTP 504", true}, {"HTTP 429", true},
		{"HTTP 403 secondary rate limit", true}, {"connection reset", true},
		{"gh api DELETE failed: exit status 1: unexpected end of JSON input", true},
		{"broken pipe", true},
		{"tls handshake timeout", true},
		{"http2: client connection lost", true},
		{"server closed idle connection", true},
		{"stream error: stream ID 1; INTERNAL_ERROR", true},
		{"HTTP 404", false}, {"HTTP 422", false}, {"HTTP 403 forbidden", false},
	} {
		if got := transientGitHubError(tc.text); got != tc.want {
			t.Errorf("%q: got %v", tc.text, got)
		}
	}
}

func TestGhDeleteRetriesTransientJSONEOF(t *testing.T) {
	sleep := func(time.Duration) {}

	t.Run("retries unexpected end of JSON input and succeeds", func(t *testing.T) {
		attempts := 0
		err := ghDeleteWithRunner("repos/example/geoip/releases/assets/1", false, sleep, func(context.Context, string) ([]byte, error) {
			attempts++
			if attempts == 1 {
				return []byte("unexpected end of JSON input"), errors.New("exit status 1")
			}
			return nil, nil
		})
		if err != nil || attempts != 2 {
			t.Fatalf("err=%v attempts=%d, want nil and 2", err, attempts)
		}
	})

	t.Run("returns ErrSnapshotTagNotFound when retry sees HTTP 404 with tolerate404", func(t *testing.T) {
		attempts := 0
		err := ghDeleteWithRunner("repos/example/geoip/releases/assets/1", true, sleep, func(context.Context, string) ([]byte, error) {
			attempts++
			if attempts == 1 {
				return []byte("unexpected end of JSON input"), errors.New("exit status 1")
			}
			return []byte("gh: Not Found (HTTP 404)"), errors.New("exit status 1")
		})
		if !errors.Is(err, ErrSnapshotTagNotFound) || attempts != 2 {
			t.Fatalf("err=%v attempts=%d, want ErrSnapshotTagNotFound and 2", err, attempts)
		}
	})

	t.Run("does not retry deterministic HTTP 422", func(t *testing.T) {
		attempts := 0
		err := ghDeleteWithRunner("repos/example/geoip/releases/assets/1", false, sleep, func(context.Context, string) ([]byte, error) {
			attempts++
			return []byte("gh: Unprocessable Entity (HTTP 422)"), errors.New("exit status 1")
		})
		if err == nil || attempts != 1 {
			t.Fatalf("err=%v attempts=%d, want non-nil error and 1", err, attempts)
		}
	})
}

func TestReconcileSnapshotRetries(t *testing.T) {
	created, published := false, false
	creates, uploads, publishes := 0, 0, 0
	assets := map[string]bool{}
	read := func() (map[string]any, error) {
		if !created {
			return nil, nil
		}
		var list []any
		for n := range assets {
			list = append(list, map[string]any{"name": n, "state": "uploaded"})
		}
		return map[string]any{"tagName": "v41.1", "isDraft": !published, "isPrerelease": false, "assets": list}, nil
	}
	err := ReconcileSnapshot("v41.1", []string{"a", "b"}, read,
		func() error { creates++; created = creates == 2; return nil },
		func(p []string) error {
			uploads++
			if uploads == 1 {
				assets[p[0]] = true
			} else {
				if len(p) != 1 || p[0] != "b" {
					t.Fatalf("unexpected retry: %v", p)
				}
				assets[p[0]] = true
			}
			return nil
		},
		func() error { publishes++; published = publishes == 2; return nil },
		func(_ string, _ map[string]any) error { return nil }, func(time.Duration) {})
	if err != nil || creates != 2 || uploads != 2 || publishes != 2 {
		t.Fatalf("err=%v creates=%d uploads=%d publishes=%d", err, creates, uploads, publishes)
	}
}

func TestReconcileRollingRetriesAndSkips(t *testing.T) {
	assets := map[string]map[string]any{"a": {"name": "a", "id": float64(1), "good": true}, "b": {"name": "b", "id": float64(2)}}
	deletes, uploads := 0, 0
	read := func() (map[string]any, error) {
		list := []any{}
		for _, a := range assets {
			list = append(list, a)
		}
		return map[string]any{"tagName": "rolling", "isDraft": false, "isPrerelease": false, "assets": list}, nil
	}
	api := RollingFuncs{Read: read, Create: func() error { return nil }, Update: func() error { return nil },
		Delete: func(id int64) error {
			if id != 2 {
				t.Fatalf("unexpected deletion %d", id)
			}
			deletes++
			delete(assets, "b")
			return errors.New("HTTP 500")
		},
		Upload: func(p string) error {
			uploads++
			if uploads == 1 {
				return errors.New("HTTP 500")
			}
			assets[p] = map[string]any{"name": p, "id": float64(3), "good": true}
			return nil
		},
		Verify: func(_ string, a map[string]any) error {
			if a["good"] != true {
				return errors.New("mismatch")
			}
			return nil
		},
	}
	if err := ReconcileRolling("rolling", []string{"a", "b"}, api, func(time.Duration) {}); err != nil || deletes != 1 || uploads != 2 {
		t.Fatalf("err=%v deletes=%d uploads=%d", err, deletes, uploads)
	}
}

func TestReconcileRollingRetriesTransientJSONEOFDelete(t *testing.T) {
	assets := map[string]map[string]any{
		"a": {"name": "a", "id": float64(1), "good": true},
		"b": {"name": "b", "id": float64(2)},
	}
	reads, deletes, uploads := 0, 0, 0
	rereadAfterDelete := false
	read := func() (map[string]any, error) {
		reads++
		if deletes == 1 && assets["b"] == nil {
			rereadAfterDelete = true
		}
		list := []any{}
		for _, a := range assets {
			list = append(list, a)
		}
		return map[string]any{"tagName": "rolling", "isDraft": false, "isPrerelease": false, "assets": list}, nil
	}
	api := RollingFuncs{
		Read:   read,
		Create: func() error { return nil },
		Update: func() error { return nil },
		Delete: func(id int64) error {
			if id != 2 {
				t.Fatalf("unexpected deletion %d", id)
			}
			deletes++
			delete(assets, "b")
			return errors.New("gh api DELETE failed: exit status 1: unexpected end of JSON input")
		},
		Upload: func(p string) error {
			uploads++
			assets[p] = map[string]any{"name": p, "id": float64(3), "good": true}
			return nil
		},
		Verify: func(_ string, a map[string]any) error {
			if a["good"] != true {
				return errors.New("mismatch")
			}
			return nil
		},
	}
	if err := ReconcileRolling("rolling", []string{"a", "b"}, api, func(time.Duration) {}); err != nil || deletes != 1 || uploads != 1 || !rereadAfterDelete {
		t.Fatalf("err=%v reads=%d deletes=%d uploads=%d rereadAfterDelete=%v", err, reads, deletes, uploads, rereadAfterDelete)
	}
}

func TestReconciliationExhaustsRetries(t *testing.T) {
	sleep := func(time.Duration) {}
	creates := 0
	err := ReconcileSnapshot("v41.1", []string{"a"}, func() (map[string]any, error) { return nil, nil },
		func() error { creates++; return nil }, func([]string) error { return nil }, func() error { return nil }, func(string, map[string]any) error { return nil }, sleep)
	if err == nil || creates != 4 {
		t.Fatalf("snapshot err=%v creates=%d", err, creates)
	}
	uploads := 0
	read := func() (map[string]any, error) {
		return map[string]any{"tagName": "rolling", "isDraft": false, "isPrerelease": false, "assets": []any{}}, nil
	}
	api := RollingFuncs{Read: read, Create: func() error { return nil }, Update: func() error { return nil }, Delete: func(int64) error { return nil }, Upload: func(string) error { uploads++; return nil }, Verify: func(string, map[string]any) error { return nil }}
	if err := ReconcileRolling("rolling", []string{"a"}, api, sleep); err == nil || uploads != 4 {
		t.Fatalf("rolling err=%v uploads=%d", err, uploads)
	}
}

func TestReconcileSnapshotIdempotent(t *testing.T) {
	created := false
	uploaded := 0
	published := false
	state := func() (map[string]any, error) {
		if !created {
			return nil, nil
		}
		assets := []any{}
		if uploaded > 0 {
			assets = append(assets, map[string]any{"name": "a.dat", "size": float64(1), "state": "uploaded"})
		}
		return map[string]any{"tagName": "v41.1", "isDraft": !published, "isPrerelease": false, "assets": assets}, nil
	}
	err := ReconcileSnapshot(
		"v41.1",
		[]string{"/tmp/a.dat"},
		state,
		func() error { created = true; return nil },
		func(paths []string) error { uploaded = len(paths); return nil },
		func() error { published = true; return nil },
		func(_ string, _ map[string]any) error { return nil },
		func(time.Duration) {},
	)
	if err != nil || !created || uploaded != 1 || !published {
		t.Fatalf("ReconcileSnapshot: err=%v created=%v uploaded=%d published=%v", err, created, uploaded, published)
	}
}

func rollingPolicyFixture(t *testing.T, root, policy string, schema int) []byte {
	t.Helper()
	policyName := "geoip_RU_v41_manifest.json"
	if err := os.WriteFile(filepath.Join(root, policyName), []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	names, err := replay.ExpectedInventory(schema, true)
	if err != nil {
		t.Fatal(err)
	}
	assets := make(map[string]replay.ReleaseAsset)
	for _, name := range names {
		assets[name] = replay.ReleaseAsset{Bytes: 1, SHA256: strings.Repeat("a", 64)}
	}
	sum := sha256.Sum256([]byte(policy))
	assets[policyName] = replay.ReleaseAsset{Bytes: int64(len(policy)), SHA256: hex.EncodeToString(sum[:])}
	body, err := json.Marshal(replay.ReleaseManifest{Schema: schema, Assets: assets})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ManifestName), body, 0600); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestRollingPathsForCandidate(t *testing.T) {
	native := fmt.Sprintf(`{"schema":2,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v2","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("a", 64))
	for _, tc := range []struct {
		name, policy, mode string
		schema             int
		want               bool
	}{
		{"empty rejected", `{}`, "v42", replay.SchemaRIS, false},
		{"core_blocks false rejected", `{"core_blocks":false}`, "v42", replay.SchemaRIS, false},
		{"legacy rejected", `{}`, "legacy", replay.SchemaV2, false},
		{"native core", native, "v42", replay.SchemaRIS, true},
		{"core legacy mismatch", native, "legacy", replay.SchemaRIS, false},
		{"core schema mismatch", native, "v42", replay.SchemaV2, false},
		{"invalid marker", `{"core_blocks":"true"}`, "v42", replay.SchemaRIS, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			rollingPolicyFixture(t, root, tc.policy, tc.schema)
			got, err := RollingPathsForCandidate(root, tc.mode)
			if (err == nil) != tc.want {
				t.Fatalf("want success=%v: %v", tc.want, err)
			}
			if !tc.want {
				return
			}
			want, err := RollingPaths(tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("rolling inventory mismatch: %v", got)
			}
			for _, name := range append(slices.Clone(replay.CoreAssets), "antifilter-subnet.lst") {
				if !slices.Contains(got, name) {
					t.Fatalf("missing required asset %s", name)
				}
			}
		})
	}
}

func TestLivePublicationAssetVerification(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell for the offline gh fixture")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(`#!/bin/sh
case "$1:$2" in
  api:repos/example/geoip/releases/tags/*) printf '%s\n' "$TEST_RELEASE" ;;
  api:repos/example/geoip/releases/1/assets*) printf '%s\n' "$TEST_ASSETS" ;;
  *) exit 1 ;;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tag := range []string{"v41.1", "latest-geoip-client-v41"} {
		t.Run(tag, func(t *testing.T) {
			root := t.TempDir()
			paths := []string{"geoip_RU.dat"}
			if tag == "latest-geoip-client-v41" {
				var err error
				paths, err = RollingPaths("v42")
				if err != nil {
					t.Fatal(err)
				}
			}
			payload := []byte("nonempty client asset")
			sum := sha256.Sum256(payload)
			var assets []map[string]any
			for _, rel := range paths {
				p := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, payload, 0600); err != nil {
					t.Fatal(err)
				}
				assets = append(assets, map[string]any{"name": filepath.Base(p), "size": len(payload), "state": "uploaded", "digest": "sha256:" + hex.EncodeToString(sum[:])})
			}
			if tag == "latest-geoip-client-v41" {
				rollingPolicyFixture(t, root, fmt.Sprintf(`{"schema":2,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v2","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("a", 64)), replay.SchemaRIS)
				for _, asset := range assets {
					name := asset["name"].(string)
					if name != ManifestName && name != "geoip_RU_v41_manifest.json" {
						continue
					}
					desc, err := replay.DescribeAsset(filepath.Join(root, name), replay.MaxAssetBytes)
					if err != nil {
						t.Fatal(err)
					}
					asset["size"], asset["digest"] = desc.Bytes, "sha256:"+desc.SHA256
				}
			}
			meta, _ := json.Marshal(map[string]any{"id": 1, "tag_name": tag, "draft": false, "prerelease": false})
			inventory, _ := json.Marshal(assets)
			t.Setenv("TEST_RELEASE", string(meta))
			t.Setenv("TEST_ASSETS", string(inventory))
			verify := func() error {
				if tag == "latest-geoip-client-v41" {
					return VerifyRollingInventory("example/geoip", root, "v42")
				}
				return ReconcileSnapshotLive("example/geoip", tag, "", "", []string{filepath.Join(root, paths[0])})
			}
			if err := verify(); err != nil {
				t.Fatalf("valid nonempty assets rejected: %v", err)
			}
			payload[0] ^= 1
			if err := os.WriteFile(filepath.Join(root, paths[0]), payload, 0600); err != nil {
				t.Fatal(err)
			}
			if err := verify(); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("expected digest mismatch, got %v", err)
			}
		})
	}
}

func TestRollingPathsNativeUpstream(t *testing.T) {
	root := t.TempDir()
	policy := fmt.Sprintf(`{"schema":2,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v2","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("a", 64))
	rollingPolicyFixture(t, root, policy, replay.SchemaRIS)
	got, err := RollingPathsForCandidate(root, "v42")
	if err != nil {
		t.Fatal(err)
	}
	want, err := RollingPaths("v42")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("native rolling inventory mismatch: %v", got)
	}
	if _, err := RollingPathsForCandidate(root, "legacy"); err == nil {
		t.Fatal("legacy mode accepted native upstream")
	}
	rollingPolicyFixture(t, root, strings.Replace(policy, "v42-core-v2", "v42-core-v1", 1), replay.SchemaRIS)
	if _, err := RollingPathsForCandidate(root, "v42"); err == nil {
		t.Fatal("v42-core-v1 accepted")
	}
	rollingPolicyFixture(t, root, policy, replay.SchemaV2)
	if _, err := RollingPathsForCandidate(root, "v42"); err == nil {
		t.Fatal("schema 2 accepted")
	}
}

type rollingAssetPruneTestAPI struct {
	release      map[string]any
	deletedAsset []int64
}

func (a *rollingAssetPruneTestAPI) GetRollingRelease(string, string) (map[string]any, error) {
	return a.release, nil
}
func (a *rollingAssetPruneTestAPI) DeleteRollingAsset(_ string, id int64) error {
	a.deletedAsset = append(a.deletedAsset, id)
	return nil
}

func TestPruneRollingAssets(t *testing.T) {
	root := t.TempDir()
	policy := fmt.Sprintf(`{"schema":2,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v2","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("a", 64))
	rollingPolicyFixture(t, root, policy, replay.SchemaRIS)
	paths, err := RollingPathsForCandidate(root, "v42")
	if err != nil {
		t.Fatal(err)
	}
	keep := filepath.Base(paths[0])
	api := &rollingAssetPruneTestAPI{release: map[string]any{
		"tag_name": "latest-geoip-client-v41",
		"draft":    false,
		"assets": []any{
			map[string]any{"id": float64(11), "name": keep},
			map[string]any{"id": float64(14), "name": "manifest.json"},
			map[string]any{"id": float64(12), "name": "geoip_RU_v38_pinned_antifilter.txt"},
			map[string]any{"id": float64(13), "name": "antifilter-ipv4.lst"},
		},
	}}

	result, err := PruneRollingAssets("example/geoip", root, "v42", true, api)
	if err != nil {
		t.Fatal(err)
	}
	if !result.DryRun || !slices.Equal(result.Deleted, []string{"antifilter-ipv4.lst", "geoip_RU_v38_pinned_antifilter.txt"}) {
		t.Fatalf("unexpected dry-run result: %+v", result)
	}
	if len(api.deletedAsset) != 0 {
		t.Fatalf("dry run deleted assets: %v", api.deletedAsset)
	}

	result, err = PruneRollingAssets("example/geoip", root, "v42", false, api)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(api.deletedAsset, []int64{12, 13}) {
		t.Fatalf("deleted ids = %v", api.deletedAsset)
	}
	if !slices.Contains(result.Kept, keep) || !slices.Contains(result.Kept, "manifest.json") || !slices.Equal(result.Deleted, []string{"antifilter-ipv4.lst", "geoip_RU_v38_pinned_antifilter.txt"}) {
		t.Fatalf("allowlist protection failed: %+v", result)
	}

	api.release["assets"] = []any{map[string]any{"id": float64(11), "name": keep}}
	result, err = PruneRollingAssets("example/geoip", root, "v42", false, api)
	if err != nil || len(result.Deleted) != 0 || len(api.deletedAsset) != 2 {
		t.Fatalf("second pass should be idempotent: result=%+v err=%v deleted=%v", result, err, api.deletedAsset)
	}
}

func TestRollingPathsRejectsLegacy(t *testing.T) {
	if _, err := RollingPaths("legacy"); err == nil {
		t.Fatal("legacy mode accepted")
	}
}

func TestDefaultRollingAssetPrunePaginates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell for the offline gh fixture")
	}
	root := t.TempDir()
	policy := fmt.Sprintf(`{"schema":2,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v2","core_blocks":true,"normalized_manifest_sha256":%q,"input_sha256":{}}`, strings.Repeat("a", 64))
	rollingPolicyFixture(t, root, policy, replay.SchemaRIS)
	paths, err := RollingPathsForCandidate(root, "v42")
	if err != nil {
		t.Fatal(err)
	}
	first := make([]map[string]any, 100)
	for i := range first {
		first[i] = map[string]any{"id": i + 1, "name": fmt.Sprintf("obsolete-%03d", i)}
	}
	pages, err := json.Marshal([]any{first, []any{map[string]any{"id": 101, "name": "obsolete-second-page"}, map[string]any{"id": 102, "name": filepath.Base(paths[0])}}})
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "pages.json"), pages, 0600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncase \"$*\" in\n 'api repos/example/geoip/releases/tags/latest-geoip-client-v41') echo '{\"id\":42,\"tag_name\":\"latest-geoip-client-v41\",\"draft\":false,\"assets\":[]}' ;;\n 'api --paginate --slurp repos/example/geoip/releases/42/assets?per_page=100') cat \"$FIXTURE_DIR/pages.json\" ;;\n 'api --method DELETE repos/example/geoip/releases/assets/'*) echo \"$4\" >> \"$FIXTURE_DIR/deleted\" ;;\n *) exit 1 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FIXTURE_DIR", bin)
	result, err := PruneRollingAssets("example/geoip", root, "v42", false, DefaultRollingAssetPruneAPI())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Deleted) != 101 || !slices.Contains(result.Deleted, "obsolete-second-page") || !slices.Contains(result.Kept, filepath.Base(paths[0])) || len(result.Errors) != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	deleted, err := os.ReadFile(filepath.Join(bin, "deleted"))
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Fields(string(deleted))) != 101 || !strings.Contains(string(deleted), "/101\n") {
		t.Fatalf("unexpected deletes: %s", deleted)
	}
}
