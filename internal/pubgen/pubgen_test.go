package pubgen

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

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
