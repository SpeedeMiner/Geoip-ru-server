package gate

import (
	"encoding/json"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"os"
	"path/filepath"
	"testing"
)

func TestCoreGuardProfile(t *testing.T) {
	dir := t.TempDir()
	path := mustWrite(t, dir, "manifest.json", []byte(`{"schema_version":"v42-core-v2","source_profile":"core-v42"}`))
	digest, err := replay.SHA256FileHex(path)
	if err != nil {
		t.Fatal(err)
	}
	newManifest := func(profile, contract string, inputs map[string]string) map[string]json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"schema": 2, "source_profile": profile, "pipeline_contract": contract,
			"normalized_manifest_sha256": digest, "input_sha256": inputs,
		})
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := newManifest("v42-authoritative-core", "v42-core-v2", map[string]string{})
	if core, err := coreGuardProfile(m, dir); err != nil || !core {
		t.Fatalf("bound Core rejected: %v", err)
	}
	mixed := newManifest("v42-authoritative-core", "v42-core-v2", map[string]string{"unexpected_source": ""})
	if _, err := coreGuardProfile(mixed, dir); err == nil {
		t.Fatal("unknown input accepted")
	}
	mixed = newManifest("v42-authoritative-core", "v42-core-v2", map[string]string{})
	mixed["unexpected_attribution"] = json.RawMessage(`{}`)
	if _, err := coreGuardProfile(mixed, dir); err == nil {
		t.Fatal("unknown manifest section accepted")
	}
	for _, mixed := range []map[string]json.RawMessage{
		newManifest("legacy", "v42-core-v2", map[string]string{}),
		newManifest("v42-authoritative-core", "unknown", map[string]string{}),
	} {
		if _, err := coreGuardProfile(mixed, dir); err == nil {
			t.Fatal("unsupported profile accepted")
		}
	}
	if _, err := coreGuardProfile(m, ""); err == nil {
		t.Fatal("unbound Core accepted")
	}
	if _, err := coreGuardProfile(map[string]json.RawMessage{}, ""); err == nil {
		t.Fatal("missing profile accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"schema_version":"v42-normalized-v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := coreGuardProfile(m, dir); err == nil {
		t.Fatal("mixed normalized manifest accepted")
	}
	if err := os.WriteFile(path, []byte(`{"schema_version":"v42-core-v2","source_profile":"core-v42"}`), 0600); err != nil {
		t.Fatal(err)
	}
	digest, err = replay.SHA256FileHex(path)
	if err != nil {
		t.Fatal(err)
	}
	native := newManifest("v42-authoritative-core", "v42-core-v2", map[string]string{})
	if core, err := coreGuardProfile(native, dir); err != nil || !core {
		t.Fatalf("native Core rejected: %v", err)
	}
	if _, err := coreGuardProfile(newManifest("v42-authoritative-core", "v42-core-v1", map[string]string{}), dir); err == nil {
		t.Fatal("mixed version accepted")
	}
	bound := newManifest("v42-authoritative-core", "v42-core-v2", map[string]string{})
	bound["source_health"] = json.RawMessage(`{"status":"PASS"}`)
	bound["block_diagnostic_state"] = json.RawMessage(`{"status":"RETAINED"}`)
	bound["predecessor_release_sha"] = json.RawMessage(`"0123456789abcdef0123456789abcdef01234567"`)
	bound["temporary_hold"] = json.RawMessage(`{"active":false}`)
	if core, err := coreGuardProfile(bound, dir); err != nil || !core {
		t.Fatalf("health-bound Core manifest rejected: core=%v err=%v", core, err)
	}
}
