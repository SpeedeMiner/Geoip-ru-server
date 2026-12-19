package pubgen

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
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
	for _, tc := range []struct {
		name, policy, mode string
		schema             int
		core, want         bool
	}{
		{"historical", `{}`, "v42", replay.SchemaRIS, false, true},
		{"explicit historical", `{"core_blocks":false}`, "v42", replay.SchemaRIS, false, true},
		{"legacy", `{}`, "legacy", replay.SchemaV2, false, true},
		{"core", `{"core_blocks":true}`, "v42", replay.SchemaRIS, true, true},
		{"core legacy mismatch", `{"core_blocks":true}`, "legacy", replay.SchemaRIS, false, false},
		{"core schema mismatch", `{"core_blocks":true}`, "v42", replay.SchemaV2, false, false},
		{"invalid marker", `{"core_blocks":"true"}`, "v42", replay.SchemaRIS, false, false},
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
			if tc.core {
				for _, name := range replay.BlockBundleMembers {
					if name != "antifilter-subnet.lst" {
						want = slices.DeleteFunc(want, func(p string) bool { return p == name })
					}
				}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("rolling inventory mismatch: %v", got)
			}
			for _, name := range append(slices.Clone(replay.CoreAssets), "antifilter-subnet.lst") {
				if !slices.Contains(got, name) {
					t.Fatalf("missing mandatory asset %s", name)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "geoip_RU_v41_manifest.json"), []byte("tampered"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := RollingPathsForCandidate(root, tc.mode); err == nil {
				t.Fatal("unbound policy accepted")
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
				rollingPolicyFixture(t, root, `{}`, replay.SchemaRIS)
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

func TestRollingPathsCoreUpstream(t *testing.T) {
	root := t.TempDir()
	policy := `{"schema":2,"source_profile":"v42-authoritative-core","pipeline_contract":"v42-core-v1","core_blocks":true,"normalized_manifest_sha256":"` + strings.Repeat("a", 64) + `","input_sha256":{}}`
	rollingPolicyFixture(t, root, policy, replay.SchemaRIS)
	got, err := RollingPathsForCandidate(root, "v42")
	if err != nil {
		t.Fatal(err)
	}
	want, err := RollingPaths("v42")
	if err != nil {
		t.Fatal(err)
	}
	want = slices.DeleteFunc(want, func(name string) bool {
		return name == "hydra-geoip.dat" || name == "w1zardz-ru-ipv4.txt" ||
			(name != "antifilter-subnet.lst" && slices.Contains(replay.BlockBundleMembers, name))
	})
	if !slices.Equal(got, want) {
		t.Fatalf("Core rolling inventory mismatch: %v", got)
	}
	if _, err := RollingPathsForCandidate(root, "legacy"); err == nil {
		t.Fatal("legacy mode accepted Core upstream")
	}
	native := strings.Replace(policy, "v42-core-v1", "v42-core-v2", 1)
	rollingPolicyFixture(t, root, native, replay.SchemaRIS)
	got, err = RollingPathsForCandidate(root, "v42")
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("native rolling inventory mismatch: %v, %v", got, err)
	}
	rollingPolicyFixture(t, root, policy, replay.SchemaV2)
	if _, err := RollingPathsForCandidate(root, "v42"); err == nil {
		t.Fatal("schema 2 accepted Core upstream")
	}
}
