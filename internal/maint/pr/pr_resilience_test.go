package pr

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReconcileStuckCandidatesAndTimeouts(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	freshTS := now.Add(-2 * time.Hour).Format(time.RFC3339)
	timedOutTS := now.Add(-30 * time.Hour).Format(time.RFC3339)

	admState := map[string]any{
		"candidates": map[string]any{
			"64601": map[string]any{"asn": 64601, "lifecycle_status": "CI_PENDING", "admission_batch_id": "b-ci-timeout", "last_researched_at": freshTS, "state_changed_at": timedOutTS},
			"64602": map[string]any{"asn": 64602, "lifecycle_status": "PR_PENDING", "admission_batch_id": "b-pr-pending", "last_researched_at": freshTS, "state_changed_at": freshTS},
			"64603": map[string]any{"asn": 64603, "lifecycle_status": "CI_FAILED", "admission_batch_id": "b-terminal", "last_researched_at": freshTS, "state_changed_at": timedOutTS},
			"64604": map[string]any{"asn": 64604, "lifecycle_status": "MERGE_PENDING", "admission_batch_id": "b-active-fresh", "last_researched_at": freshTS, "state_changed_at": freshTS},
		},
		"admission_batches": map[string]any{
			"b-ci-timeout": map[string]any{
				"batch_id": "b-ci-timeout", "asns": []any{64601}, "status": "CI_PENDING",
				"pr_number": 301, "branch": ManagedAdmissionBranch, "head_sha": testSHAHead1, "base_sha": testSHABase1,
				"updated_at": timedOutTS,
			},
			"b-pr-pending": map[string]any{
				"batch_id": "b-pr-pending", "asns": []any{64602}, "status": "PR_PENDING", "pr_number": nil,
			},
			"b-terminal": map[string]any{
				"batch_id": "b-terminal", "asns": []any{64603}, "status": "CLOSED_WITHOUT_MERGE",
			},
			"b-active-fresh": map[string]any{
				"batch_id": "b-active-fresh", "asns": []any{64604}, "status": "PR_CREATED",
				"pr_number": 304, "branch": ManagedAdmissionBranch, "head_sha": testSHAHead2, "base_sha": testSHABase1,
				"updated_at": freshTS,
			},
		},
	}

	in := AdmissionReconcileInput{
		GitHubPRs: []ManagedPR{
			{
				Number: 301, State: "OPEN", HeadRefName: ManagedAdmissionBranch,
				HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, AuthorLogin: "github-actions[bot]",
				StatusCheckRollup: []PRCheckRun{{Name: "build", Status: "IN_PROGRESS", HeadSHA: testSHAHead1}},
			},
			{
				Number: 304, State: "OPEN", HeadRefName: ManagedAdmissionBranch,
				HeadRefOid: testSHAHead2, BaseRefOid: testSHABase1, AuthorLogin: "github-actions[bot]",
				StatusCheckRollup: allGreenChecks(testSHAHead2),
			},
		},
		CurrentMainSHA:           testSHABase1,
		IntermediateStateTimeout: 24 * time.Hour,
		Now:                      now,
	}

	res := ReconcileAdmissionState(admState, in)
	if !res.Mutated {
		t.Fatal("expected mutation on timed-out/stuck reconciliation")
	}
	batches := admState["admission_batches"].(map[string]any)
	cands := admState["candidates"].(map[string]any)

	if batches["b-ci-timeout"].(map[string]any)["status"] != "TIMED_OUT_REQUEUED" {
		t.Fatalf("b-ci-timeout status = %v, want TIMED_OUT_REQUEUED", batches["b-ci-timeout"].(map[string]any)["status"])
	}
	if batches["b-pr-pending"].(map[string]any)["status"] != "REQUEUED_NO_PR" {
		t.Fatalf("b-pr-pending status = %v, want REQUEUED_NO_PR", batches["b-pr-pending"].(map[string]any)["status"])
	}
	for _, asn := range []string{"64601", "64602", "64603"} {
		if st := cands[asn].(map[string]any)["lifecycle_status"]; st != "AUTO_APPROVED" {
			t.Fatalf("candidate %s status = %v, want AUTO_APPROVED", asn, st)
		}
	}
	if st := cands["64604"].(map[string]any)["lifecycle_status"]; st != "MERGE_PENDING" {
		t.Fatalf("fresh candidate 64604 should stay MERGE_PENDING, got %v", st)
	}

	// Idempotency check.
	fp1, err := StateFingerprint(admState)
	if err != nil {
		t.Fatal(err)
	}
	res2 := ReconcileAdmissionState(admState, in)
	fp2, err := StateFingerprint(admState)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Mutated || fp1 != fp2 {
		t.Fatalf("expected idempotent second pass, got mutated=%v fp1=%s fp2=%s", res2.Mutated, fp1, fp2)
	}

	// Maintenance timed-out batch releases lock and requeues actions.
	mntState := map[string]any{
		"actions": map[string]any{
			"a-1": map[string]any{"action_id": "a-1", "execution_status": "CI_PENDING"},
		},
		"batches": map[string]any{
			"mb-timeout": map[string]any{
				"batch_id": "mb-timeout", "action_ids": []any{"a-1"}, "status": "CI_PENDING",
				"pr_number": 401, "branch": ManagedMaintenanceBranch, "head_sha": testSHAHead1, "base_sha": testSHABase1,
				"updated_at": timedOutTS,
			},
		},
	}
	mRes := ReconcileMaintenanceState(mntState, MaintenanceReconcileInput{
		GitHubPRs: []ManagedPR{{
			Number: 401, State: "OPEN", HeadRefName: ManagedMaintenanceBranch,
			HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, AuthorLogin: "github-actions[bot]",
			StatusCheckRollup: []PRCheckRun{{Name: "build", Status: "IN_PROGRESS", HeadSHA: testSHAHead1}},
		}},
		IntermediateStateTimeout: 24 * time.Hour,
		Now:                      now,
	})
	if mRes.ActivePRLocked {
		t.Fatalf("timed-out maintenance batch must release lock, got lock_reason=%q", mRes.LockReason)
	}
	if mntState["batches"].(map[string]any)["mb-timeout"].(map[string]any)["status"] != "TIMED_OUT_REQUEUED" {
		t.Fatalf("mb-timeout status = %v", mntState["batches"].(map[string]any)["mb-timeout"].(map[string]any)["status"])
	}
	if mntState["actions"].(map[string]any)["a-1"].(map[string]any)["execution_status"] != "REQUEUED" {
		t.Fatalf("a-1 status = %v", mntState["actions"].(map[string]any)["a-1"].(map[string]any)["execution_status"])
	}
}

func TestStaleManagedPRRefreshAndRebase(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// Reconcile marks an auto-merge-enabled PR behind main as stale and unlocked.
	state := map[string]any{
		"actions": map[string]any{
			"a-1": map[string]any{"action_id": "a-1", "execution_status": "MERGE_PENDING"},
		},
		"batches": map[string]any{
			"mb-stale": map[string]any{
				"batch_id": "mb-stale", "action_ids": []any{"a-1"}, "status": "MERGE_PENDING",
				"pr_number": 501, "branch": ManagedMaintenanceBranch, "head_sha": testSHAHead1, "base_sha": testSHABase1,
				"updated_at": now.Add(-time.Hour).Format(time.RFC3339),
			},
		},
	}
	rec := ReconcileMaintenanceState(state, MaintenanceReconcileInput{
		GitHubPRs: []ManagedPR{{
			Number: 501, State: "OPEN", HeadRefName: ManagedMaintenanceBranch,
			HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, AuthorLogin: "github-actions[bot]",
			AutoMergeRequest:  true,
			StatusCheckRollup: allGreenChecks(testSHAHead1),
		}},
		CurrentMainSHA: testSHABase2,
		Now:            now,
	})
	if rec.ActivePRLocked || !rec.NeedsReplanOnNewBase || !reflect.DeepEqual(rec.StalePRNumbers, []int{501}) {
		t.Fatalf("expected unlocked stale PR refresh, got %+v", rec)
	}

	// End-to-end RunManagedPRPublish rebases onto new main commit and updates PR in place.
	repo, remote, data, _, oldBase := setupAdmissionFixtureRepo(t)
	newFile := filepath.Join(data, "unrelated-note.txt")
	if err := os.WriteFile(newFile, []byte("advance main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"add", "--", ".github/data/unrelated-note.txt"},
		{"-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "advance main"},
		{"push", "origin", "main"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	newBaseBytes, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	newBase := strings.TrimSpace(string(newBaseBytes))

	byoipBefore := "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n198.51.100.0/24\tExample\thttps://example.org/proof\t2026-01-01\t2026-12-30\n"
	byoipAfter := "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n198.51.100.0/24\tExample\thttps://example.org/proof\t2026-01-01\t2027-03-30\n"
	if err := os.WriteFile(filepath.Join(data, planningBYOIPFile), []byte(byoipBefore), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"add", "--", ".github/data/" + planningBYOIPFile},
		{"-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "add byoip"},
		{"push", "origin", "main"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	newBaseBytes, err = exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	newBase = strings.TrimSpace(string(newBaseBytes))

	// Existing open managed PR points to oldBase with AutoMergeRequest enabled.
	existing := ManagedPR{
		Number: 555, NodeID: "memory-pr-555", State: "OPEN",
		HeadRefName: ManagedMaintenanceBranch, HeadRefOid: testSHAHead1, BaseRefOid: oldBase,
		AuthorLogin: "github-actions[bot]", AutoMergeRequest: true,
		StatusCheckRollup: allGreenChecks(testSHAHead1),
	}
	transport := NewInMemoryPRTransport([]ManagedPR{existing})
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	if err := writeJSON(statePath, map[string]any{
		"schema": "v42-maintenance-actions-v1", "state_version": 1, "actions": map[string]any{},
		"batches": map[string]any{
			"old-batch": map[string]any{"batch_id": "old-batch", "branch": ManagedMaintenanceBranch, "head_sha": testSHAHead1, "base_sha": oldBase, "pr_number": 555, "status": "MERGE_PENDING"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(dir, "plan.json")
	if err := writeJSON(planPath, map[string]any{
		"has_changes": true, "batch_id": "refresh-batch", "base_sha": newBase,
		"evidence_fingerprint": "fp-refresh-1",
		"actions":              []any{map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile, "execution_status": "MANUAL_REVIEW"}},
		"selected_actions":     []any{map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile, "execution_status": "MANUAL_REVIEW"}},
		"touched_files":        []any{".github/data/" + planningBYOIPFile},
		"updated_contents":     map[string]any{planningBYOIPFile: byoipAfter},
	}); err != nil {
		t.Fatal(err)
	}

	res, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind: "maintenance", Repo: "owner/repo", RepoDir: repo, RemoteURL: remote,
		StatePath: statePath, PlanPath: planPath, Transport: transport,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunManagedPRPublish failed: %v", err)
	}
	if res.Status != "PR_CREATED" || res.Action != "updated" || res.PRNumber != 555 || res.BaseSHA != newBase {
		t.Fatalf("expected in-place update on PR 555 with new base %s, got %+v", newBase, res)
	}
	if transport.CreateCalls != 0 || transport.UpdateCalls != 1 {
		t.Fatalf("expected 0 create and 1 update, got create=%d update=%d", transport.CreateCalls, transport.UpdateCalls)
	}
}

func TestAutoCloseFindingsAfterPublishedDBConfirmation(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	findingKey := "AS64599:GLOBAL_GUARD_OVERLAP"

	newState := func() (map[string]any, map[string]any) {
		mnt := map[string]any{
			"actions": map[string]any{
				"act-gg": map[string]any{
					"action_id":        "act-gg",
					"action_type":      "REMOVE_STALE_RULE",
					"source":           "findings",
					"source_key":       findingKey,
					"execution_status": "PR_CREATED",
				},
			},
			"batches": map[string]any{
				"mb-gg": map[string]any{
					"batch_id": "mb-gg", "action_ids": []any{"act-gg"}, "status": "PR_CREATED",
					"pr_number": 601, "branch": ManagedMaintenanceBranch, "head_sha": testSHAHead1, "base_sha": testSHABase1,
				},
			},
		}
		findings := map[string]any{
			"findings": map[string]any{
				findingKey: map[string]any{"key": findingKey, "status": "POLICY_VIOLATION", "recommended_action": "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP"},
			},
			"corrective_actions": map[string]any{
				findingKey: map[string]any{"key": findingKey, "status": "OPEN"},
			},
		}
		return mnt, findings
	}

	mergedPR := []ManagedPR{{
		Number: 601, State: "MERGED", HeadRefName: ManagedMaintenanceBranch,
		HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, MergeCommitOid: testSHAMerge1,
	}}
	manifest := map[string]any{"source_commit": testSHARel1}
	isAnc := func(a, b string) bool { return a == testSHAMerge1 && b == testSHARel1 }

	// 1. Merged, release not confirmed -> stays APPLIED, finding stays open.
	mnt, findings := newState()
	res1 := ReconcileMaintenanceState(mnt, MaintenanceReconcileInput{
		GitHubPRs: mergedPR, PublishedManifest: manifest, PublishedReleaseConfirmed: false,
		IsAncestor: isAnc, FindingsState: findings, Now: now,
	})
	if mnt["batches"].(map[string]any)["mb-gg"].(map[string]any)["status"] != "APPLIED" || len(res1.AutoClosedFindings) != 0 {
		t.Fatalf("expected APPLIED without auto-close before release, got batch=%v closed=%v", mnt["batches"].(map[string]any)["mb-gg"].(map[string]any)["status"], res1.AutoClosedFindings)
	}

	// 2. Release confirmed, but DB fix verifier returns false -> stays APPLIED, finding stays open.
	res2 := ReconcileMaintenanceState(mnt, MaintenanceReconcileInput{
		GitHubPRs: mergedPR, PublishedManifest: manifest, PublishedReleaseConfirmed: true,
		VerifyPublishedFix: func(map[string]any, []map[string]any) bool { return false },
		IsAncestor:         isAnc, FindingsState: findings, Now: now,
	})
	if mnt["batches"].(map[string]any)["mb-gg"].(map[string]any)["status"] != "APPLIED" || len(res2.AutoClosedFindings) != 0 {
		t.Fatalf("expected APPLIED when DB fix not yet confirmed, got closed=%v", res2.AutoClosedFindings)
	}

	// 3. Release confirmed AND DB fix verified -> PUBLISHED and finding auto-closed.
	res3 := ReconcileMaintenanceState(mnt, MaintenanceReconcileInput{
		GitHubPRs: mergedPR, PublishedManifest: manifest, PublishedReleaseConfirmed: true,
		VerifyPublishedFix: func(map[string]any, []map[string]any) bool { return true },
		IsAncestor:         isAnc, FindingsState: findings, Now: now,
	})
	if mnt["batches"].(map[string]any)["mb-gg"].(map[string]any)["status"] != "PUBLISHED" {
		t.Fatalf("expected PUBLISHED, got %v", mnt["batches"].(map[string]any)["mb-gg"].(map[string]any)["status"])
	}
	if !reflect.DeepEqual(res3.AutoClosedFindings, []string{findingKey}) {
		t.Fatalf("expected auto-closed %s, got %v", findingKey, res3.AutoClosedFindings)
	}
	fEntry := findings["findings"].(map[string]any)[findingKey].(map[string]any)
	if fEntry["status"] != "RESOLVED" || fEntry["sub_status"] != "PUBLISHED_FIX_CONFIRMED" || fEntry["published_merge_sha"] != testSHAMerge1 {
		t.Fatalf("unexpected resolved finding state: %+v", fEntry)
	}
	if findings["corrective_actions"].(map[string]any)[findingKey].(map[string]any)["status"] != "PUBLISHED" {
		t.Fatalf("expected corrective action PUBLISHED, got %+v", findings["corrective_actions"].(map[string]any)[findingKey])
	}

	// Admission VerifyPublishedEntry gate keeps batch in PUBLICATION_PENDING until DB contains the ASN.
	adm := map[string]any{
		"candidates": map[string]any{"64701": map[string]any{"asn": 64701, "lifecycle_status": "PUBLICATION_PENDING"}},
		"admission_batches": map[string]any{
			"b-adm": map[string]any{"batch_id": "b-adm", "asns": []any{64701}, "status": "PUBLICATION_PENDING", "merge_sha": testSHAMerge1},
		},
	}
	ReconcileAdmissionState(adm, AdmissionReconcileInput{
		KnownMainASNs: map[int]bool{64701: true}, PublishedManifest: manifest, PublishedReleaseConfirmed: true,
		VerifyPublishedEntry: func(int) bool { return false }, IsAncestor: isAnc, Now: now,
	})
	if adm["admission_batches"].(map[string]any)["b-adm"].(map[string]any)["status"] != "PUBLICATION_PENDING" {
		t.Fatalf("expected PUBLICATION_PENDING when VerifyPublishedEntry=false")
	}
	ReconcileAdmissionState(adm, AdmissionReconcileInput{
		KnownMainASNs: map[int]bool{64701: true}, PublishedManifest: manifest, PublishedReleaseConfirmed: true,
		VerifyPublishedEntry: func(asn int) bool { return asn == 64701 }, IsAncestor: isAnc, Now: now,
	})
	if adm["admission_batches"].(map[string]any)["b-adm"].(map[string]any)["status"] != "PUBLISHED" {
		t.Fatalf("expected PUBLISHED when VerifyPublishedEntry=true")
	}
}
