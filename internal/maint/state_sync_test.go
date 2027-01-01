package maint

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initBareStateRepo(t *testing.T) string {
	t.Helper()
	bare := filepath.Join(t.TempDir(), "remote.git")
	cmd := exec.Command("git", "init", "--bare", bare)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare failed: %v\n%s", err, out)
	}
	return bare
}

func bareBranchHead(t *testing.T, bare, branch string) string {
	t.Helper()
	out, err := exec.Command("git", "--git-dir", bare, "rev-parse", "--verify", "refs/heads/"+branch).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func bareShowFile(t *testing.T, bare, branch, name string) map[string]any {
	t.Helper()
	out, err := exec.Command("git", "--git-dir", bare, "show", "refs/heads/"+branch+":"+name).Output()
	if err != nil {
		t.Fatalf("git show %s:%s failed: %v", branch, name, err)
	}
	m, err := DecodeStateJSONStrict(out)
	if err != nil {
		t.Fatalf("decode remote %s: %v", name, err)
	}
	return m
}

func commitRawFileToBare(t *testing.T, bare, branch, name string, data []byte, msg string) {
	t.Helper()
	wt := t.TempDir()
	if bareBranchHead(t, bare, branch) != "" {
		if out, err := exec.Command("git", "clone", "--branch", branch, bare, wt).CombinedOutput(); err != nil {
			t.Fatalf("clone failed: %v\n%s", err, out)
		}
	} else {
		if out, err := exec.Command("git", "-C", wt, "init", "-b", branch).CombinedOutput(); err != nil {
			t.Fatalf("init failed: %v\n%s", err, out)
		}
		if out, err := exec.Command("git", "-C", wt, "remote", "add", "origin", bare).CombinedOutput(); err != nil {
			t.Fatalf("remote add failed: %v\n%s", err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(wt, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-C", wt, "config", "user.name", "test-bot"},
		{"-C", wt, "config", "user.email", "test@example.com"},
		{"-C", wt, "add", "--", name},
		{"-C", wt, "commit", "-m", msg},
		{"-C", wt, "push", "origin", "HEAD:refs/heads/" + branch},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
}

func TestRunStateSyncSemanticMergeAndIdempotency(t *testing.T) {
	bare := initBareStateRepo(t)
	stateDir := t.TempDir()
	seedPath := filepath.Join(t.TempDir(), "seed-research.json")
	seedJSON := `{
  "schema": "v42-asn-research-state-v1",
  "state_version": 1,
  "updated_at": "2026-12-15T08:00:00+00:00",
  "candidates": {}
}
`
	if err := os.WriteFile(seedPath, []byte(seedJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pull on empty remote with seed falls back to seed file without creating remote branch.
	if err := RunStateSync(StateSyncOptions{
		Mode:         "pull",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		StateDir:     stateDir,
		SeedResearch: seedPath,
		RemoteURL:    bare,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("pull with seed failed: %v", err)
	}
	if bareBranchHead(t, bare, "v42-maintenance-state") != "" {
		t.Fatal("pull unexpectedly created remote branch")
	}

	// Dry-run push validates local state and does not write to remote.
	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		StateDir:     stateDir,
		DryRun:       true,
		RemoteURL:    bare,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("dry-run push failed: %v", err)
	}
	if bareBranchHead(t, bare, "v42-maintenance-state") != "" {
		t.Fatal("dry-run push mutated remote branch")
	}

	// Authoritative remote state with newer cursor cycle, completed handle, HOLD anchor, and recovery epoch.
	remoteResearch := []byte(`{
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
    "MNT-DONE": {
      "handle": "MNT-DONE",
      "status": "completed",
      "updated_at": "2026-12-15T10:00:00+00:00",
      "version": 2
    }
  },
  "candidates": {
    "65100": {
      "asn": 65100,
      "first_seen_at": "2026-12-10T00:00:00+00:00",
      "lifecycle_status": "PUBLISHED",
      "updated_at": "2026-12-15T10:00:00+00:00"
    }
  }
}
`)
	remoteReview := []byte(`{
  "schema": "v42-review-state-v1",
  "state_version": 2,
  "updated_at": "2026-12-15T10:00:00+00:00",
  "entries": {
    "v41-temporary-release-retention.tsv:156.224.80.0/24": {
      "prefix": "156.224.80.0/24",
      "checked_at": "2026-12-15T10:00:00+00:00",
      "first_failed_at": "2026-12-14T08:00:00+00:00",
      "status": "SOURCE_UNAVAILABLE",
      "decision": "EVIDENCE_INSUFFICIENT",
      "history": [
        {"checked_at": "2026-12-14T08:00:00+00:00", "decision": "EVIDENCE_INSUFFICIENT"}
      ]
    }
  }
}
`)
	commitRawFileToBare(t, bare, "v42-maintenance-state", "v42-asn-research-state.json", remoteResearch, "seed remote research")
	commitRawFileToBare(t, bare, "v42-maintenance-state", "v42-review-state.json", remoteReview, "seed remote review")

	// Local writer has stale cursor/handle + a new candidate 65200 + a later failure anchor on the same prefix.
	localResearch := []byte(`{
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
      "handle": "MNT-DONE",
      "status": "retry",
      "updated_at": "2026-12-15T08:00:00+00:00",
      "version": 1
    }
  ],
  "candidates": {
    "65200": {
      "asn": 65200,
      "first_seen_at": "2026-12-15T09:00:00+00:00",
      "lifecycle_status": "NEW",
      "updated_at": "2026-12-15T09:00:00+00:00"
    }
  }
}
`)
	localReview := []byte(`{
  "schema": "v42-review-state-v1",
  "state_version": 2,
  "updated_at": "2026-12-15T11:00:00+00:00",
  "entries": {
    "v41-temporary-release-retention.tsv:156.224.80.0/24": {
      "prefix": "156.224.80.0/24",
      "checked_at": "2026-12-15T11:00:00+00:00",
      "first_failed_at": "2026-12-15T11:00:00+00:00",
      "status": "SOURCE_UNAVAILABLE",
      "decision": "EVIDENCE_INSUFFICIENT",
      "history": [
        {"checked_at": "2026-12-15T11:00:00+00:00", "decision": "EVIDENCE_INSUFFICIENT"}
      ]
    }
  }
}
`)
	if err := os.WriteFile(filepath.Join(stateDir, "v42-asn-research-state.json"), localResearch, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "v42-review-state.json"), localReview, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		StateDir:     stateDir,
		Workflow:     "v42-quality-audit",
		RemoteURL:    bare,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("semantic merge push failed: %v", err)
	}

	mergedRes := bareShowFile(t, bare, "v42-maintenance-state", "v42-asn-research-state.json")
	if stateInt(mergedRes["state_version"]) != 4 {
		t.Fatalf("expected state_version=4, got %v", mergedRes["state_version"])
	}
	if stateInt(mergedRes["research_cursor"]) != 0 {
		t.Fatalf("stale cursor overwrote newer cycle: got %v", mergedRes["research_cursor"])
	}
	hs := mergedRes["handle_states"].(map[string]any)
	if hs["MNT-DONE"].(map[string]any)["status"] != "completed" {
		t.Fatalf("completed handle resurrected: %v", hs["MNT-DONE"])
	}
	cands := mergedRes["candidates"].(map[string]any)
	if _, ok := cands["65100"]; !ok {
		t.Fatalf("remote candidate 65100 lost: %v", cands)
	}
	if _, ok := cands["65200"]; !ok {
		t.Fatalf("local candidate 65200 lost: %v", cands)
	}

	mergedRev := bareShowFile(t, bare, "v42-maintenance-state", "v42-review-state.json")
	entry := mergedRev["entries"].(map[string]any)["v41-temporary-release-retention.tsv:156.224.80.0/24"].(map[string]any)
	if entry["first_failed_at"] != "2026-12-14T08:00:00+00:00" {
		t.Fatalf("earliest HOLD anchor was renewed: got %v", entry["first_failed_at"])
	}
	if hist, ok := entry["history"].([]any); !ok || len(hist) != 2 {
		t.Fatalf("expected merged history of 2 entries, got %v", entry["history"])
	}

	// Re-pushing the exact synced local directory must be a strict no-op (same remote SHA).
	headAfterMerge := bareBranchHead(t, bare, "v42-maintenance-state")
	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		StateDir:     stateDir,
		Workflow:     "v42-quality-audit",
		RemoteURL:    bare,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("idempotent re-push failed: %v", err)
	}
	if got := bareBranchHead(t, bare, "v42-maintenance-state"); got != headAfterMerge {
		t.Fatalf("idempotent re-push created spurious commit: before=%s after=%s", headAfterMerge, got)
	}
}

func TestRunStateSyncConcurrentConflictRetry(t *testing.T) {
	bare := initBareStateRepo(t)
	baseFindings := []byte(`{
  "schema": "v42-findings-state-v1",
  "state_version": 1,
  "updated_at": "2026-12-15T08:00:00+00:00",
  "findings": {
    "F-BASE": {"id": "F-BASE", "status": "OPEN", "updated_at": "2026-12-15T08:00:00+00:00"}
  }
}
`)
	commitRawFileToBare(t, bare, "v42-maintenance-state", "v42-findings-state.json", baseFindings, "init findings")

	localDir := t.TempDir()
	localFindings := []byte(`{
  "schema": "v42-findings-state-v1",
  "state_version": 1,
  "updated_at": "2026-12-15T09:00:00+00:00",
  "findings": {
    "F-BASE": {"id": "F-BASE", "status": "OPEN", "updated_at": "2026-12-15T08:00:00+00:00"},
    "F-WRITER-A": {"id": "F-WRITER-A", "status": "OPEN", "updated_at": "2026-12-15T09:00:00+00:00"}
  }
}
`)
	if err := os.WriteFile(filepath.Join(localDir, "v42-findings-state.json"), localFindings, 0o600); err != nil {
		t.Fatal(err)
	}

	attempts := 0
	err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		StateDir:     localDir,
		Workflow:     "v42-daily-maintenance",
		MaxRetries:   3,
		RemoteURL:    bare,
		NoRetryDelay: true,
		OnBeforePush: func(attempt int) {
			attempts = attempt
			if attempt == 1 {
				// Inject concurrent Writer B commit before Writer A pushes.
				writerB := []byte(`{
  "schema": "v42-findings-state-v1",
  "state_version": 2,
  "updated_at": "2026-12-15T09:30:00+00:00",
  "findings": {
    "F-BASE": {"id": "F-BASE", "status": "OPEN", "updated_at": "2026-12-15T08:00:00+00:00"},
    "F-WRITER-B": {"id": "F-WRITER-B", "status": "OPEN", "updated_at": "2026-12-15T09:30:00+00:00"}
  }
}
`)
				commitRawFileToBare(t, bare, "v42-maintenance-state", "v42-findings-state.json", writerB, "concurrent writer B")
			}
		},
	})
	if err != nil {
		t.Fatalf("concurrent push retry failed: %v", err)
	}
	if attempts < 2 {
		t.Fatalf("expected conflict retry on attempt 2, got attempts=%d", attempts)
	}
	merged := bareShowFile(t, bare, "v42-maintenance-state", "v42-findings-state.json")
	findings := merged["findings"].(map[string]any)
	for _, id := range []string{"F-BASE", "F-WRITER-A", "F-WRITER-B"} {
		if _, ok := findings[id]; !ok {
			t.Fatalf("missing finding %s after concurrent merge: %v", id, findings)
		}
	}
}

func TestRunStateSyncCorruptionRecovery(t *testing.T) {
	bare := initBareStateRepo(t)
	goodHealth := []byte(`{"schema":"v42-production-health-state-v1","state_version":1,"updated_at":"2026-12-15T08:00:00+00:00"}` + "\n")
	commitRawFileToBare(t, bare, "v42-maintenance-state", "v42-production-health-state.json", goodHealth, "good health")
	commitRawFileToBare(t, bare, "v42-maintenance-state", "v42-production-health-state.json", []byte("{corrupt"), "corrupt health")

	// Pull without recovery must fail closed and write .corrupted.bak.
	pullDir := t.TempDir()
	err := RunStateSync(StateSyncOptions{
		Mode:         "pull",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		StateDir:     pullDir,
		RemoteURL:    bare,
		NoRetryDelay: true,
	})
	if !errors.Is(err, ErrStateCorruption) {
		t.Fatalf("expected ErrStateCorruption, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(pullDir, "v42-production-health-state.json.corrupted.bak")); statErr != nil {
		t.Fatalf("expected .corrupted.bak backup file: %v", statErr)
	}

	// Pull WITH AllowCorruptedRecovery recovers good commit from git history.
	recDir := t.TempDir()
	if err := RunStateSync(StateSyncOptions{
		Mode:                   "pull",
		Repo:                   "SpeedeMiner/Geoip-ru-server",
		StateDir:               recDir,
		RemoteURL:              bare,
		AllowCorruptedRecovery: true,
		NoRetryDelay:           true,
	}); err != nil {
		t.Fatalf("pull with recovery failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(recDir, "v42-production-health-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeStateJSONStrict(raw)
	if err != nil || stateInt(m["state_version"]) != 1 {
		t.Fatalf("unexpected recovered state: %v %v", m, err)
	}
}

func TestRunStateDiff(t *testing.T) {
	before := t.TempDir()
	after := t.TempDir()
	if err := os.WriteFile(filepath.Join(before, "v42-findings-state.json"), []byte(`{"state_version":1,"findings":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Formatting-only difference in after must report state_changed=false.
	if err := os.WriteFile(filepath.Join(after, "v42-findings-state.json"), []byte("{\n  \"findings\": {},\n  \"state_version\": 1\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := RunStateDiff(before, after, &buf); err != nil {
		t.Fatal(err)
	}
	var res StateDiffResult
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.StateChanged || len(res.ChangedFiles) != 0 {
		t.Fatalf("formatting-only change reported state_changed=true: %+v", res)
	}

	// Real semantic change must report state_changed=true.
	if err := os.WriteFile(filepath.Join(after, "v42-findings-state.json"), []byte(`{"state_version":2,"findings":{"F1":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := RunStateDiff(before, after, &buf); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.StateChanged || len(res.ChangedFiles) != 1 || res.ChangedFiles[0] != "v42-findings-state.json" {
		t.Fatalf("expected changed v42-findings-state.json, got %+v", res)
	}
}

func TestDNSRoutingVerificationPersistsOnManagedBranch(t *testing.T) {
	bare := initBareStateRepo(t)
	stateDir := t.TempDir()
	older := []byte(`{"schema":"v42-dns-bgp-audit-v1","generated_at":"2026-12-01T00:00:00Z","domains":[],"routing_verification":[{"domain":"one.example","family":"ipv4","ip":"192.0.2.1","outcome":"FN","status":"RESOLVED","observed_run":"https://example.test/runs/1","observed_attempt":1,"verified_run":"https://example.test/runs/2"}]}`)
	commitRawFileToBare(t, bare, "v42-maintenance-state", "dns_bgp_audit_prev.json", older, "existing audit")
	newer := []byte(`{"schema":"v42-dns-bgp-audit-v1","generated_at":"2026-12-02T00:00:00Z","domains":[],"routing_verification":[{"domain":"two.example","family":"ipv6","ip":"2001:db8::1","outcome":"FP","status":"WAITING_FIX","observed_run":"https://example.test/runs/2","observed_attempt":1,"verified_run":"https://example.test/runs/3"}]}`)
	if err := os.WriteFile(filepath.Join(stateDir, "dns_bgp_audit_prev.json"), newer, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunStateSync(StateSyncOptions{Mode: "push", Repo: "SpeedeMiner/Geoip-ru-server", StateDir: stateDir, Workflow: "v42-quality-audit", RemoteURL: bare, NoRetryDelay: true}); err != nil {
		t.Fatal(err)
	}
	got := bareShowFile(t, bare, "v42-maintenance-state", "dns_bgp_audit_prev.json")
	items, ok := got["routing_verification"].([]any)
	if !ok || len(items) != 2 {
		t.Fatalf("verification results lost during managed-state sync: %#v", got)
	}
}
