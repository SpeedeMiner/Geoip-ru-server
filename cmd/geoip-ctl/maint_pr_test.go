package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaintAdmissionPRDryRunFixtureCLI(t *testing.T) {
	dir := t.TempDir()
	fixturePath := filepath.Join(dir, "admission-pr-fixture.json")
	fixtureJSON := `{
  "schema": "v42-pr-lifecycle-fixture-v1",
  "mode": "reconcile",
  "as_of": "2026-12-15T12:00:00Z",
  "current_main_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "known_main_asns": [64505],
  "published_manifest": {"source_commit": "dddddddddddddddddddddddddddddddddddddddd"},
  "published_release_confirmed": true,
  "published_snapshot_tag": "geoip-v41-snapshot-test",
  "ancestor_pairs": [["cccccccccccccccccccccccccccccccccccccccc", "dddddddddddddddddddddddddddddddddddddddd"]],
  "has_valid_token": true,
  "github_prs": [
    {
      "number": 105,
      "state": "MERGED",
      "headRefName": "auto/v42-asn-admission",
      "headRefOid": "1111111111111111111111111111111111111111",
      "baseRefOid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "merge_commit_sha": "cccccccccccccccccccccccccccccccccccccccc",
      "author_login": "github-actions[bot]"
    }
  ],
  "state": {
    "candidates": {
      "64505": {"asn": 64505, "lifecycle_status": "PR_CREATED", "last_researched_at": "2026-12-14T12:00:00Z"},
      "64506": {"asn": 64506, "lifecycle_status": "ADMISSION_PLANNED", "last_researched_at": "2026-12-14T12:00:00Z"}
    },
    "admission_batches": {
      "b-merged": {"batch_id": "b-merged", "asns": [64505], "status": "PR_CREATED", "pr_number": 105, "branch": "auto/v42-asn-admission", "head_sha": "1111111111111111111111111111111111111111"},
      "b-create": {"batch_id": "b-create", "asns": [64506], "status": "ADMISSION_PLANNED"}
    }
  },
  "sync_op": {
    "batch_id": "b-create",
    "repo": "SpeedeMiner/Geoip-ru-server",
    "head_sha": "2222222222222222222222222222222222222222",
    "base_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "title": "feat(v42): automated ASN admission",
    "body": "batch body",
    "evidence_fingerprint": "fp-cli-1",
    "max_retries": 3,
    "transient_create_fails": 2
  }
}
`
	if err := os.WriteFile(fixturePath, []byte(fixtureJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}

	var out1, err1 bytes.Buffer
	code1 := runMaint([]string{"admission-pr", "reconcile", "--dry-run-fixture", fixturePath}, &out1, &err1)
	if code1 != exitOK {
		t.Fatalf("expected exitOK, got %d stderr=%s", code1, err1.String())
	}

	var out2, err2 bytes.Buffer
	code2 := runMaint([]string{"admission-pr", "reconcile", "--dry-run-fixture", fixturePath}, &out2, &err2)
	if code2 != exitOK {
		t.Fatalf("expected exitOK on repeat, got %d stderr=%s", code2, err2.String())
	}
	if !bytes.Equal(out1.Bytes(), out2.Bytes()) {
		t.Fatalf("expected deterministic stdout across repeated dry-run-fixture runs")
	}

	// Verify input fixture file was NOT mutated.
	afterBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatalf("fixture file was unexpectedly mutated")
	}

	var report map[string]any
	if err := json.Unmarshal(out1.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON stdout: %v", err)
	}
	if report["dry_run"] != true || report["has_writes"] != false || report["idempotent"] != true {
		t.Fatalf("unexpected report flags: dry_run=%v has_writes=%v idempotent=%v", report["dry_run"], report["has_writes"], report["idempotent"])
	}
	syncRes := report["sync_op_result"].(map[string]any)
	first := syncRes["first"].(map[string]any)
	second := syncRes["second"].(map[string]any)
	if first["status"] != "PR_CREATED" || first["action"] != "created" {
		t.Fatalf("expected first sync_op created, got %+v", first)
	}
	if second["status"] != "PR_CREATED" || second["action"] != "noop_already_synced" {
		t.Fatalf("expected second sync_op noop_already_synced, got %+v", second)
	}
}

func TestMaintAdmissionPRMaintenanceDryRunFixtureAndFlagGuards(t *testing.T) {
	dir := t.TempDir()
	maintFixture := filepath.Join(dir, "maint-pr-fixture.json")
	content := `{
  "schema": "v42-pr-lifecycle-fixture-v1",
  "mode": "reconcile-maintenance",
  "as_of": "2026-12-15T12:00:00Z",
  "current_main_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "github_prs": [
    {
      "number": 310,
      "state": "CLOSED",
      "headRefName": "auto/v42-maintenance-actions",
      "headRefOid": "1111111111111111111111111111111111111111",
      "baseRefOid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  ],
  "state": {
    "actions": {
      "a1": {"action_id": "a1", "execution_status": "PR_CREATED"}
    },
    "batches": {
      "mb-1": {"batch_id": "mb-1", "action_ids": ["a1"], "status": "PR_CREATED", "pr_number": 310, "branch": "auto/v42-maintenance-actions", "head_sha": "1111111111111111111111111111111111111111", "evidence_fingerprint": "mfp-cli"}
    }
  }
}
`
	if err := os.WriteFile(maintFixture, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runMaint([]string{"admission-pr", "reconcile-maintenance", "--dry-run-fixture", maintFixture}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exitOK, got %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"CLOSED_WITHOUT_MERGE"`) || !strings.Contains(stdout.String(), `"idempotent": true`) {
		t.Fatalf("unexpected maintenance fixture output: %s", stdout.String())
	}

	// Reject combining --dry-run-fixture with --repo, --output, or preflight op.
	for _, args := range [][]string{
		{"admission-pr", "reconcile", "--dry-run-fixture", maintFixture, "--repo", "SpeedeMiner/Geoip-ru-server"},
		{"admission-pr", "reconcile", "--dry-run-fixture", maintFixture, "--output", filepath.Join(dir, "out.json")},
		{"admission-pr", "preflight", "--dry-run-fixture", maintFixture},
		{"admission-pr", "reconcile", "--dry-run-fixture", maintFixture}, // mode mismatch!
	} {
		var o, e bytes.Buffer
		if rc := runMaint(args, &o, &e); rc == exitOK {
			t.Fatalf("expected non-zero exit for args %v", args)
		}
	}

	// Reject duplicate JSON keys in fixture.
	dupFixture := filepath.Join(dir, "dup.json")
	if err := os.WriteFile(dupFixture, []byte(`{"schema":"v42-pr-lifecycle-fixture-v1","schema":"v42-pr-lifecycle-fixture-v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var o, e bytes.Buffer
	if rc := runMaint([]string{"admission-pr", "reconcile", "--dry-run-fixture", dupFixture}, &o, &e); rc == exitOK {
		t.Fatalf("expected error on duplicate JSON keys")
	}
}
