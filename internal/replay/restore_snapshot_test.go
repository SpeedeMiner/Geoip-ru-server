package replay

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestSnapshotBundle(t *testing.T, path string, members map[string][]byte) {
	t.Helper()
	var raw bytes.Buffer
	z := gzip.NewWriter(&raw)
	tw := tar.NewWriter(z)
	for name, payload := range members {
		h := &tar.Header{Name: name, Size: int64(len(payload)), Mode: 0o644, Typeflag: tar.TypeReg,
			ModTime: time.Unix(0, 0)}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), z.Close()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRISContentsAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, risArchive)
	v4 := []byte("pinned v4")
	manifest, err := json.Marshal(map[string]any{"schema": 1, "min_peers_seeing": 5, "sources": map[string]any{
		"4": map[string]any{"status": "available", "sha256": snapshotHash(v4), "bytes": len(v4),
			"url": "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz"},
		"6": map[string]any{"status": "unknown", "url": "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	members := map[string][]byte{risManifest: manifest, "riswhoisdump.IPv4.gz": v4}
	writeTestSnapshotBundle(t, path, members)
	pin, _, err := SHA256File(path)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "verified")
	if err := RestoreRIS(path, pin, out); err != nil {
		t.Fatal(err)
	}
	if err := RestoreRIS(path, pin, out); err == nil {
		t.Fatal("overwrote existing RIS restore")
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(manifest, &meta); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy.json")
	policyBytes, err := json.Marshal(map[string]any{"global_infrastructure_guard": map[string]any{
		"ris_inputs_sha256": pin, "ris_sources": meta["sources"],
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, policyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestorePolicyRIS(path, policy, filepath.Join(dir, "policy-verified")); err != nil {
		t.Fatal(err)
	}
	policyBytes = bytes.Replace(policyBytes, []byte("unknown"), []byte("changed"), 1)
	if err := os.WriteFile(policy, policyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	wrongPolicyOutput := filepath.Join(dir, "wrong-policy")
	if err := RestorePolicyRIS(path, policy, wrongPolicyOutput); err == nil {
		t.Fatal("accepted mismatched RIS source metadata")
	}
	if _, err := os.Stat(wrongPolicyOutput); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore exposed output after metadata mismatch: %v", err)
	}
	members["riswhoisdump.IPv4.gz"] = []byte("edited v4")
	writeTestSnapshotBundle(t, path, members)
	badPin, _, err := SHA256File(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expectedPin := range []string{pin, badPin} {
		rejected := filepath.Join(dir, "rejected")
		err := RestoreRIS(path, expectedPin, rejected)
		var status *ExitCodeError
		if !errors.As(err, &status) || status.Code != 2 {
			t.Fatalf("corrupt archive accepted or returned wrong code: %v", err)
		}
		if _, err := os.Stat(rejected); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected restore unexpectedly exposed output: %v", err)
		}
	}
}

func TestRestoreSnapshotRejectsCorruptManifestBeforeOutput(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "manifest.json")
	raw := []byte("{\"schema\":3}\n")
	if err := os.WriteFile(manifest, append(bytes.Clone(raw), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "rejected")
	err := RestoreSnapshot(SnapshotRestoreOptions{Inputs: root, Output: out, Manifest: manifest,
		ManifestSHA: snapshotHash(raw), Source: "0123456789abcdef0123456789abcdef01234567"})
	var status *ExitCodeError
	if !errors.As(err, &status) || status.Code != 2 {
		t.Fatalf("corrupt manifest accepted or returned wrong code: %v", err)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore exposed output after manifest corruption: %v", err)
	}
}

func TestSnapshotCoreProvenanceInventory(t *testing.T) {
	names := []string{upstreamArchive}
	for archive, members := range snapshotMembers {
		if archive == "v41-block-inputs.tar.gz" {
			members = []string{"antifilter-subnet.lst"}
		}
		names = append(names, members...)
	}
	prov, _ := writeBundleFixture(t, t.TempDir(), names)
	raw, err := os.ReadFile(prov)
	if err != nil {
		t.Fatal(err)
	}
	rows, alias, err := snapshotProvenance(raw, BundleScopeCoreBlock, BundleScopeUpstream)
	if err != nil || alias || len(rows) != len(names) {
		t.Fatalf("Core inventory: %d, %v, %v", len(rows), alias, err)
	}
	if _, _, err := snapshotProvenance(raw, BundleScopeBlock, BundleScopeUpstream); err == nil {
		t.Fatal("historical profile accepted reduced inventory")
	}
	prov, _ = writeBundleFixture(t, t.TempDir(), append(names, liveResolver))
	raw, err = os.ReadFile(prov)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := snapshotProvenance(raw, BundleScopeCoreBlock, BundleScopeUpstream); err == nil {
		t.Fatal("Core snapshot accepted historical resolver row")
	}
}

// The profile must come from the generation policy, never from missing files.
func TestSnapshotReducedUpstreamProvenance(t *testing.T) {
	names := []string{upstreamArchive}
	for archive := range snapshotMembers {
		names = append(names, snapshotMemberNames(archive, BundleScopeCoreBlock, BundleScopeCoreUpstream)...)
	}
	for _, tc := range []struct {
		names []string
		ok    bool
	}{
		{names, true},
		{append(append([]string(nil), names...), "hydra-geoip.dat"), false},
		{append(append([]string(nil), names...), "loyalsoldier-by.dat"), false},
		{append(append([]string(nil), names...), liveResolver), false},
	} {
		prov, _ := writeBundleFixture(t, t.TempDir(), tc.names)
		raw, err := os.ReadFile(prov)
		if err != nil {
			t.Fatal(err)
		}
		rows, alias, err := snapshotProvenance(raw, BundleScopeCoreBlock, BundleScopeCoreUpstream)
		if (err == nil) != tc.ok || alias || (tc.ok && len(rows) != len(names)) {
			t.Fatalf("unexpected reduced inventory result: %d, %v, %v", len(rows), alias, err)
		}
		if _, _, err := snapshotProvenance(raw, BundleScopeCoreBlock, BundleScopeUpstream); err == nil {
			t.Fatal("historical restore accepted reduced upstream inventory")
		}
	}
}
