package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaintStateSyncMergeFixtureCLI(t *testing.T) {
	dir := t.TempDir()
	remoteDir := filepath.Join(dir, "remote")
	localDir := filepath.Join(dir, "local")
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatal(err)
	}

	remoteResearch := `{
  "schema": "v42-asn-research-state-v1",
  "state_version": 3,
  "updated_at": "2026-12-15T10:00:00+00:00",
  "research_cursor": 0,
  "research_cursor_meta": {
    "cycle_generation": 2,
    "index": 0,
    "processed_count": 50,
    "state_version": 3,
    "updated_at": "2026-12-15T10:00:00+00:00"
  },
  "handle_states": {
    "MNT-TEST": {
      "handle": "MNT-TEST",
      "status": "completed",
      "updated_at": "2026-12-15T10:00:00+00:00",
      "version": 2
    }
  },
  "candidates": {}
}
`
	localResearch := `{
  "schema": "v42-asn-research-state-v1",
  "state_version": 2,
  "updated_at": "2026-12-15T09:00:00+00:00",
  "research_cursor": 45,
  "research_cursor_meta": {
    "cycle_generation": 1,
    "index": 45,
    "processed_count": 45,
    "state_version": 2,
    "updated_at": "2026-12-15T09:00:00+00:00"
  },
  "retry_handles": [
    {
      "handle": "MNT-TEST",
      "status": "retry",
      "updated_at": "2026-12-15T08:00:00+00:00",
      "version": 1
    }
  ],
  "candidates": {
    "65200": {
      "asn": 65200,
      "first_seen_at": "2026-12-15T09:00:00+00:00",
      "lifecycle_status": "NEW"
    }
  }
}
`
	remotePath := filepath.Join(remoteDir, "v42-asn-research-state.json")
	localPath := filepath.Join(localDir, "v42-asn-research-state.json")
	if err := os.WriteFile(remotePath, []byte(remoteResearch), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, []byte(localResearch), 0o600); err != nil {
		t.Fatal(err)
	}

	fixtureContent := `{
  "schema": "v42-state-merge-fixture-v1",
  "as_of": "2026-12-15T12:00:00+00:00",
  "remote_dir": "remote",
  "local_dir": "local",
  "files": ["v42-asn-research-state.json"],
  "expected_remote_versions": {
    "v42-asn-research-state.json": 3
  },
  "hold_checks": [
    {
      "scope": "156.224.80.0/24",
      "previous": {
        "prefix": "156.224.80.0/24",
        "first_failed_at": "2026-12-13T11:59:59+00:00",
        "checked_at": "2026-12-14T12:00:00+00:00",
        "status": "SOURCE_UNAVAILABLE",
        "decision": "EVIDENCE_INSUFFICIENT"
      },
      "confirmed_failure": true
    }
  ]
}
`
	fixturePath := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(fixturePath, []byte(fixtureContent), 0o600); err != nil {
		t.Fatal(err)
	}

	runOnce := func() string {
		var out, errBuf bytes.Buffer
		code := run([]string{"maint", "state-sync", "merge", "--dry-run-fixture", fixturePath}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("unexpected exit %d: stderr=%s", code, errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("unexpected stderr: %s", errBuf.String())
		}
		return out.String()
	}

	out1 := runOnce()
	out2 := runOnce()
	if out1 != out2 {
		t.Fatalf("CLI output not deterministic across repeated runs")
	}
	if strings.Contains(out1, "\r\n") {
		t.Fatal("CLI output contains CRLF")
	}

	// Zero mutations to input files.
	for path, want := range map[string]string{
		remotePath:  remoteResearch,
		localPath:   localResearch,
		fixturePath: fixtureContent,
	} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("input file mutated: %s", path)
		}
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(out1), &doc); err != nil {
		t.Fatalf("invalid JSON stdout: %v", err)
	}
	if doc["dry_run"] != true || doc["has_writes"] != false {
		t.Fatalf("expected dry_run=true, has_writes=false: %v", doc)
	}
	fileRes := doc["files"].(map[string]any)["v42-asn-research-state.json"].(map[string]any)
	if fileRes["idempotent"] != true || fileRes["changed"] != true || int(fileRes["merged_version"].(float64)) != 4 {
		t.Fatalf("unexpected merge metadata: %v", fileRes)
	}
	merged := fileRes["merged"].(map[string]any)
	if int(merged["research_cursor"].(float64)) != 0 {
		t.Fatalf("cursor rolled back: %v", merged["research_cursor"])
	}
	if merged["handle_states"].(map[string]any)["MNT-TEST"].(map[string]any)["status"] != "completed" {
		t.Fatalf("completed handle resurrected: %v", merged["handle_states"])
	}
	holdRes := doc["hold_checks"].([]any)[0].(map[string]any)["diagnostics"].(map[string]any)
	if holdRes["hold_failure_state"] != "FAILURE_WINDOW_EXPIRED" || holdRes["first_failed_at"] != "2026-12-13T11:59:59+00:00" {
		t.Fatalf("expected expired HOLD without renewal, got %v", holdRes)
	}

	// Negative CLI tests: writer flags rejected, CAS version mismatch rejected, duplicate keys rejected, traversal rejected.
	for _, args := range [][]string{
		{"maint", "state-sync", "merge"},
		{"maint", "state-sync", "merge", "--dry-run-fixture", fixturePath, "--repo", "owner/repo"},
		{"maint", "state-sync", "merge", "--dry-run-fixture", fixturePath, "--state-dir", dir},
		{"maint", "state-sync", "push", "--dry-run-fixture", fixturePath},
	} {
		var out, errBuf bytes.Buffer
		if code := run(args, &out, &errBuf); code == exitOK {
			t.Fatalf("expected failure for args %v", args)
		}
	}

	// CAS expected_remote_versions mismatch fails closed.
	casBadPath := filepath.Join(dir, "cas_bad.json")
	_ = os.WriteFile(casBadPath, []byte(strings.ReplaceAll(fixtureContent, `"v42-asn-research-state.json": 3`, `"v42-asn-research-state.json": 99`)), 0o600)
	var out, errBuf bytes.Buffer
	if code := run([]string{"maint", "state-sync", "merge", "--dry-run-fixture", casBadPath}, &out, &errBuf); code == exitOK || !strings.Contains(errBuf.String(), "optimistic CAS conflict") {
		t.Fatalf("expected CAS conflict error, got code=%d stderr=%s", code, errBuf.String())
	}

	// Path traversal in fixture rejected.
	travPath := filepath.Join(dir, "trav.json")
	_ = os.WriteFile(travPath, []byte(`{"schema":"v42-state-merge-fixture-v1","remote_dir":"../outside"}`), 0o600)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"maint", "state-sync", "merge", "--dry-run-fixture", travPath}, &out, &errBuf); code == exitOK {
		t.Fatalf("expected path traversal rejection")
	}

	// Duplicate JSON key in state file rejected.
	dupDir := filepath.Join(dir, "dup")
	_ = os.MkdirAll(dupDir, 0o755)
	_ = os.WriteFile(filepath.Join(dupDir, "v42-findings-state.json"), []byte(`{"state_version":1,"state_version":2}`), 0o600)
	dupFix := filepath.Join(dir, "dup_fix.json")
	_ = os.WriteFile(dupFix, []byte(`{"schema":"v42-state-merge-fixture-v1","local_dir":"dup","files":["v42-findings-state.json"]}`), 0o600)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"maint", "state-sync", "merge", "--dry-run-fixture", dupFix}, &out, &errBuf); code == exitOK {
		t.Fatalf("expected duplicate JSON key rejection")
	}
}

func TestMaintStateSyncDiffAndDryRunCLI(t *testing.T) {
	before := t.TempDir()
	after := t.TempDir()
	if err := os.WriteFile(filepath.Join(before, "v42-review-state.json"), []byte(`{"state_version":1,"entries":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(after, "v42-review-state.json"), []byte(`{"entries":{},"state_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unmanaged files in after must be ignored.
	if err := os.WriteFile(filepath.Join(after, "unrelated.json"), []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"maint", "state-sync", "diff", "--before-dir", before, "--after-dir", after}, &out, &errBuf); code != exitOK {
		t.Fatalf("diff failed: code=%d stderr=%s", code, errBuf.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc["state_changed"] != false {
		t.Fatalf("expected state_changed=false, got %s %v", out.String(), err)
	}

	// Mutating a managed state file yields state_changed=true.
	if err := os.WriteFile(filepath.Join(after, "v42-review-state.json"), []byte(`{"entries":{"1.2.3.0/24":{"status":"OK"}},"state_version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"maint", "state-sync", "diff", "--before-dir", before, "--after-dir", after}, &out, &errBuf); code != exitOK {
		t.Fatalf("diff changed failed: code=%d stderr=%s", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc["state_changed"] != true {
		t.Fatalf("expected state_changed=true, got %s %v", out.String(), err)
	}

	// Dry-run push accepts valid state and rejects corrupt JSON.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"maint", "state-sync", "push", "--repo", "SpeedeMiner/Geoip-ru-server", "--state-dir", after, "--dry-run"}, &out, &errBuf); code != exitOK {
		t.Fatalf("dry-run push failed: code=%d stderr=%s", code, errBuf.String())
	}

	// Corrupt JSON fails closed in both diff and push --dry-run.
	if err := os.WriteFile(filepath.Join(after, "v42-review-state.json"), []byte(`{"state_version":1,"state_version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"maint", "state-sync", "diff", "--before-dir", before, "--after-dir", after}, &out, &errBuf); code == exitOK {
		t.Fatalf("expected diff to reject corrupt JSON")
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"maint", "state-sync", "push", "--repo", "SpeedeMiner/Geoip-ru-server", "--state-dir", after, "--dry-run"}, &out, &errBuf); code == exitOK {
		t.Fatalf("expected dry-run push to reject corrupt JSON")
	}
}
