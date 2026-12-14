package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/golden"
)

func TestCLISubcommandsAndExitCodes(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Unknown subcommand -> 1
	if code := run([]string{"unknown"}, &stdout, &stderr); code != exitIOError {
		t.Fatalf("expected exit 1 for unknown subcommand, got %d", code)
	}

	// verify-golden happy path -> 0, tampered -> 2
	dir := t.TempDir()
	gdir := filepath.Join(dir, "golden")
	_ = os.MkdirAll(gdir, 0755)
	row := []byte(`{"case":"baseline","status":"measured"}`)
	canon, _ := golden.CanonicalJSONPython(row)
	hRow := sha256.Sum256(canon)
	tsv := []byte("case\trow_sha256\nbaseline\t" + hex.EncodeToString(hRow[:]) + "\n")
	_ = os.WriteFile(filepath.Join(gdir, "expected_loo.tsv"), tsv, 0644)
	hTSV := sha256.Sum256(tsv)
	man, _ := json.Marshal(golden.Manifest{Schema: "v42-loo-golden-v1", SnapshotID: "s.1", ExpectedLOOSHA256: hex.EncodeToString(hTSV[:])})
	_ = os.WriteFile(filepath.Join(gdir, "manifest.v1.json"), man, 0644)
	rep := filepath.Join(dir, "report.json")
	_ = os.WriteFile(rep, []byte(`{"schema":"v42-policy-shadow-materialized-v1","status":"measured","baseline":{"case":"baseline","status":"measured"},"scenarios":[]}`), 0644)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--golden-dir", gdir, "--report", rep, "--json-summary"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
	}

	// Tampered TSV -> exit 2
	_ = os.WriteFile(filepath.Join(gdir, "expected_loo.tsv"), []byte("bad"), 0644)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-golden", "--golden-dir", gdir, "--report", rep}, &stdout, &stderr); code != exitIntegrity {
		t.Fatalf("expected exit 2 on tampered TSV, got %d", code)
	}
}
