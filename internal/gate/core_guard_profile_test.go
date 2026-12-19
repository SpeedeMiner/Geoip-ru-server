package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCoreGuardProfile(t *testing.T) {
	dir := t.TempDir()
	path := mustWrite(t, dir, "manifest.json", []byte(`{"schema_version":"v42-core-v1","source_profile":"core-v42"}`))
	digest, err := shaFileHex(path)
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
	m := newManifest("v42-authoritative-core", "v42-core-v1", map[string]string{})
	if core, err := coreGuardProfile(m, dir); err != nil || !core {
		t.Fatalf("bound Core rejected: %v", err)
	}
	for _, key := range coreDiscoveryKeys {
		mixed := newManifest("v42-authoritative-core", "v42-core-v1", map[string]string{key: ""})
		if _, err := coreGuardProfile(mixed, dir); err == nil {
			t.Fatalf("mixed input %s accepted", key)
		}
	}
	for _, mixed := range []map[string]json.RawMessage{
		newManifest("legacy", "v42-core-v1", map[string]string{}),
		newManifest("v42-authoritative-core", "unknown", map[string]string{}),
	} {
		if _, err := coreGuardProfile(mixed, dir); err == nil {
			t.Fatal("unsupported profile accepted")
		}
	}
	if _, err := coreGuardProfile(m, ""); err == nil {
		t.Fatal("unbound Core accepted")
	}
	historical := newManifest("v42-authoritative-core", "v42-normalized-v1", map[string]string{"hydra_geoip": "bound"})
	if core, err := coreGuardProfile(historical, ""); err != nil || core {
		t.Fatalf("historical dispatch changed: %v", err)
	}
	if core, err := coreGuardProfile(map[string]json.RawMessage{}, ""); err != nil || core {
		t.Fatalf("legacy dispatch changed: %v", err)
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
	digest, err = shaFileHex(path)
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
}
