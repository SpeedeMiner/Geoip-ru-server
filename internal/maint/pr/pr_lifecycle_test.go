package pr

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

const (
	testSHAHead1  = "1111111111111111111111111111111111111111"
	testSHAHead2  = "2222222222222222222222222222222222222222"
	testSHABase1  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSHABase2  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testSHAMerge1 = "cccccccccccccccccccccccccccccccccccccccc"
	testSHARel1   = "dddddddddddddddddddddddddddddddddddddddd"
)

func allGreenChecks(headSHA string) []PRCheckRun {
	return []PRCheckRun{
		{Name: "build", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: headSHA},
		{Name: "lint", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: headSHA},
		{Name: "pr-evidence", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: headSHA},
		{Name: "publish-preflight", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: headSHA},
	}
}

func TestIsValidSHA40(t *testing.T) {
	if !IsValidSHA40(testSHAHead1) {
		t.Fatalf("expected valid sha40")
	}
	for _, bad := range []string{
		"",
		"abc123",
		"111111111111111111111111111111111111111G",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		testSHAHead1 + "0",
	} {
		if IsValidSHA40(bad) {
			t.Fatalf("expected invalid sha40 for %q", bad)
		}
	}
}

func TestCheckManagedBranchSafety(t *testing.T) {
	ok, reason := CheckManagedBranchSafety(nil, ManagedAdmissionBranch, testSHAHead1, testSHABase1, nil)
	if !ok || reason != "ok" {
		t.Fatalf("empty PR list should be safe, got ok=%v reason=%q", ok, reason)
	}

	// Duplicate open PRs on managed branch must lock.
	dup := []ManagedPR{
		{Number: 10, State: "OPEN", HeadRefName: ManagedAdmissionBranch, HeadRefOid: testSHAHead1, AuthorLogin: "github-actions[bot]"},
		{Number: 11, State: "OPEN", HeadRefName: ManagedAdmissionBranch, HeadRefOid: testSHAHead1, AuthorLogin: "github-actions[bot]"},
	}
	if ok, reason := CheckManagedBranchSafety(dup, ManagedAdmissionBranch, testSHAHead1, "", nil); ok || reason != "duplicate_pr_detected" {
		t.Fatalf("expected duplicate_pr_detected, got ok=%v reason=%q", ok, reason)
	}

	// Foreign author must lock.
	foreign := []ManagedPR{
		{Number: 12, State: "OPEN", HeadRefName: ManagedAdmissionBranch, HeadRefOid: testSHAHead1, AuthorLogin: "untrusted-user"},
	}
	if ok, reason := CheckManagedBranchSafety(foreign, ManagedAdmissionBranch, testSHAHead1, "", nil); ok || reason != "foreign_pr_detected:untrusted-user" {
		t.Fatalf("expected foreign_pr_detected, got ok=%v reason=%q", ok, reason)
	}

	// Manual commit / head SHA mismatch must lock.
	manual := []ManagedPR{
		{Number: 13, State: "OPEN", HeadRefName: ManagedAdmissionBranch, HeadRefOid: testSHAHead2, AuthorLogin: "github-actions[bot]"},
	}
	if ok, reason := CheckManagedBranchSafety(manual, ManagedAdmissionBranch, testSHAHead1, "", nil); ok || reason != "manual_commits_on_managed_branch" {
		t.Fatalf("expected manual_commits_on_managed_branch, got ok=%v reason=%q", ok, reason)
	}

	// Base SHA mismatch must lock when expectedBaseSHA is enforced.
	baseDrift := []ManagedPR{
		{Number: 14, State: "OPEN", HeadRefName: ManagedAdmissionBranch, HeadRefOid: testSHAHead1, BaseRefOid: testSHABase2, AuthorLogin: "github-actions[bot]"},
	}
	if ok, reason := CheckManagedBranchSafety(baseDrift, ManagedAdmissionBranch, testSHAHead1, testSHABase1, nil); ok || reason != "base_sha_mismatch" {
		t.Fatalf("expected base_sha_mismatch, got ok=%v reason=%q", ok, reason)
	}

	// Auto-merge or CI in progress must lock.
	inCI := []ManagedPR{
		{
			Number: 15, State: "OPEN", HeadRefName: ManagedAdmissionBranch, HeadRefOid: testSHAHead1, AuthorLogin: "github-actions[bot]",
			StatusCheckRollup: []PRCheckRun{{Name: "build", Status: "IN_PROGRESS"}},
		},
	}
	if ok, reason := CheckManagedBranchSafety(inCI, ManagedAdmissionBranch, testSHAHead1, "", nil); ok || reason != "ci_or_automerge_in_progress" {
		t.Fatalf("expected ci_or_automerge_in_progress, got ok=%v reason=%q", ok, reason)
	}
}

func TestEvaluatePRChecksExactSHA(t *testing.T) {
	// All green on exact head SHA -> SUCCESS.
	pr := ManagedPR{
		Number:            20,
		State:             "OPEN",
		HeadRefOid:        testSHAHead1,
		StatusCheckRollup: allGreenChecks(testSHAHead1),
	}
	eval := EvaluatePRChecks(pr, testSHAHead1)
	if eval.Status != "SUCCESS" || eval.HeadSHAMismatch || len(eval.StaleCheckNames) != 0 {
		t.Fatalf("expected SUCCESS on exact SHA, got %+v", eval)
	}

	// Stale check run from an older head SHA must be ignored and keep status PENDING.
	stalePR := ManagedPR{
		Number:     21,
		State:      "OPEN",
		HeadRefOid: testSHAHead2,
		StatusCheckRollup: []PRCheckRun{
			{Name: "build", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: testSHAHead2},
			{Name: "lint", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: testSHAHead2},
			{Name: "pr-evidence", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: testSHAHead1}, // stale!
			{Name: "publish-preflight", Status: "COMPLETED", Conclusion: "SUCCESS", HeadSHA: testSHAHead2},
		},
	}
	evalStale := EvaluatePRChecks(stalePR, testSHAHead2)
	if evalStale.Status != "PENDING" {
		t.Fatalf("expected PENDING when required check is from stale SHA, got %+v", evalStale)
	}
	if len(evalStale.StaleCheckNames) != 1 || evalStale.StaleCheckNames[0] != "pr-evidence" {
		t.Fatalf("expected stale evidence check, got %v", evalStale.StaleCheckNames)
	}

	// Spoofed headRefOid mismatching expectedHeadSHA must fail-closed (never SUCCESS).
	spoofed := ManagedPR{
		Number:            22,
		State:             "OPEN",
		HeadRefOid:        testSHAHead2,
		StatusCheckRollup: allGreenChecks(testSHAHead2),
	}
	evalSpoof := EvaluatePRChecks(spoofed, testSHAHead1)
	if !evalSpoof.HeadSHAMismatch || evalSpoof.Status == "SUCCESS" {
		t.Fatalf("expected HeadSHAMismatch and non-SUCCESS, got %+v", evalSpoof)
	}
}

func TestReconcileAdmissionLifecycleAndIdempotency(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	freshTS := now.Add(-24 * time.Hour).Format(time.RFC3339)
	staleTS := now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)

	state := map[string]any{
		"candidates": map[string]any{
			"64501": map[string]any{"asn": 64501, "lifecycle_status": "ADMISSION_PLANNED", "last_researched_at": freshTS},
			"64502": map[string]any{"asn": 64502, "lifecycle_status": "PR_CREATED", "last_researched_at": staleTS},
			"64503": map[string]any{"asn": 64503, "lifecycle_status": "PR_CREATED", "last_researched_at": freshTS},
			"64504": map[string]any{"asn": 64504, "lifecycle_status": "PR_CREATED", "last_researched_at": freshTS},
			"64505": map[string]any{"asn": 64505, "lifecycle_status": "PR_CREATED", "last_researched_at": freshTS},
			"64506": map[string]any{"asn": 64506, "lifecycle_status": "BLOCKED_AUTHORIZATION", "last_researched_at": freshTS},
		},
		"admission_batches": map[string]any{
			"b1-no-pr": map[string]any{
				"batch_id": "b1-no-pr", "asns": []any{64501}, "status": "ADMISSION_PLANNED", "pr_number": nil,
			},
			"b2-missing-pr": map[string]any{
				"batch_id": "b2-missing-pr", "asns": []any{64502}, "status": "PR_CREATED", "pr_number": 999,
			},
			"b3-open-green": map[string]any{
				"batch_id": "b3-open-green", "asns": []any{64503}, "status": "PR_CREATED", "pr_number": 103,
				"branch": ManagedAdmissionBranch, "head_sha": testSHAHead1, "base_sha": testSHABase1,
			},
			"b4-closed": map[string]any{
				"batch_id": "b4-closed", "asns": []any{64504}, "status": "PR_CREATED", "pr_number": 104,
				"branch": ManagedAdmissionBranch, "head_sha": testSHAHead1, "evidence_fingerprint": "fp-closed-1",
			},
			"b5-merged": map[string]any{
				"batch_id": "b5-merged", "asns": []any{64505}, "status": "PR_CREATED", "pr_number": 105,
				"branch": ManagedAdmissionBranch, "head_sha": testSHAHead1,
			},
			"b6-auth-blocked": map[string]any{
				"batch_id": "b6-auth-blocked", "asns": []any{64506}, "status": "BLOCKED_AUTHORIZATION",
			},
		},
	}

	in := AdmissionReconcileInput{
		GitHubPRs: []ManagedPR{
			{
				Number: 103, State: "OPEN", HeadRefName: ManagedAdmissionBranch,
				HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, AuthorLogin: "github-actions[bot]",
				StatusCheckRollup: allGreenChecks(testSHAHead1),
			},
			{
				Number: 104, State: "CLOSED", HeadRefName: ManagedAdmissionBranch,
				HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, AuthorLogin: "github-actions[bot]",
			},
			{
				Number: 105, State: "MERGED", HeadRefName: ManagedAdmissionBranch,
				HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, MergeCommitOid: testSHAMerge1,
			},
		},
		CurrentMainSHA:            testSHABase2, // differs from 103 base -> needs_replan_on_new_base
		KnownMainASNs:             map[int]bool{64505: true},
		PublishedManifest:         map[string]any{"source_commit": testSHARel1},
		PublishedReleaseConfirmed: false, // first pass: not yet published
		IsAncestor:                func(a, b string) bool { return a == testSHAMerge1 && b == testSHARel1 },
		HasValidToken:             true,
		Now:                       now,
	}

	res := ReconcileAdmissionState(state, in)
	if !res.Mutated {
		t.Fatalf("expected first reconcile to mutate state")
	}
	if !res.NeedsReplanOnNewBase {
		t.Fatalf("expected needs_replan_on_new_base when base SHA moved")
	}

	batches := state["admission_batches"].(map[string]any)
	cands := state["candidates"].(map[string]any)
	if batches["b1-no-pr"].(map[string]any)["status"] != "REQUEUED_NO_PR" {
		t.Fatalf("b1 status = %v", batches["b1-no-pr"].(map[string]any)["status"])
	}
	if cands["64501"].(map[string]any)["lifecycle_status"] != "AUTO_APPROVED" {
		t.Fatalf("64501 fresh candidate should requeue to AUTO_APPROVED, got %v", cands["64501"].(map[string]any)["lifecycle_status"])
	}
	if batches["b2-missing-pr"].(map[string]any)["status"] != "REQUEUED_PR_MISSING" {
		t.Fatalf("b2 status = %v", batches["b2-missing-pr"].(map[string]any)["status"])
	}
	if cands["64502"].(map[string]any)["lifecycle_status"] != "RECHECK_PENDING" {
		t.Fatalf("64502 stale candidate should requeue to RECHECK_PENDING, got %v", cands["64502"].(map[string]any)["lifecycle_status"])
	}
	if batches["b3-open-green"].(map[string]any)["status"] != "MERGE_PENDING" {
		t.Fatalf("b3 status = %v", batches["b3-open-green"].(map[string]any)["status"])
	}
	if batches["b4-closed"].(map[string]any)["status"] != "CLOSED_WITHOUT_MERGE" {
		t.Fatalf("b4 status = %v", batches["b4-closed"].(map[string]any)["status"])
	}
	if batches["b4-closed"].(map[string]any)["reopen_cooldown_until"] == "" {
		t.Fatalf("expected reopen_cooldown_until on closed PR batch")
	}
	if batches["b5-merged"].(map[string]any)["status"] != "PUBLICATION_PENDING" {
		t.Fatalf("b5 status = %v", batches["b5-merged"].(map[string]any)["status"])
	}
	if batches["b6-auth-blocked"].(map[string]any)["status"] != "SUPERSEDED_REQUEUED" {
		t.Fatalf("b6 status = %v", batches["b6-auth-blocked"].(map[string]any)["status"])
	}

	// Strict idempotency: second pass on identical inputs yields identical fingerprint & zero mutations.
	fp1, err := StateFingerprint(state)
	if err != nil {
		t.Fatal(err)
	}
	res2 := ReconcileAdmissionState(state, in)
	fp2, err := StateFingerprint(state)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Mutated || fp1 != fp2 {
		t.Fatalf("reconcile must be strictly idempotent: mutated=%v fp1=%s fp2=%s", res2.Mutated, fp1, fp2)
	}

	// Confirm publication on next pass -> b5 transitions from PUBLICATION_PENDING to PUBLISHED.
	in.PublishedReleaseConfirmed = true
	in.PublishedSnapshotTag = "geoip-v41-snapshot-test"
	res3 := ReconcileAdmissionState(state, in)
	if !res3.Mutated || batches["b5-merged"].(map[string]any)["status"] != "PUBLISHED" {
		t.Fatalf("expected b5 PUBLISHED after release confirmation, got status=%v", batches["b5-merged"].(map[string]any)["status"])
	}
}

func TestReconcileSecuritySpoofingGuards(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	state := map[string]any{
		"candidates": map[string]any{
			"64510": map[string]any{"asn": 64510, "lifecycle_status": "PR_CREATED"},
		},
		"admission_batches": map[string]any{
			"b-spoof": map[string]any{
				"batch_id": "b-spoof", "asns": []any{64510}, "status": "PR_CREATED", "pr_number": 500,
				"branch": ManagedAdmissionBranch, "head_sha": testSHAHead1, "base_sha": testSHABase1,
			},
		},
	}
	// Spoofed head SHA + foreign author + wrong branch: must lock and never become MERGE_PENDING.
	res := ReconcileAdmissionState(state, AdmissionReconcileInput{
		GitHubPRs: []ManagedPR{
			{
				Number: 500, State: "OPEN", HeadRefName: "attacker/branch",
				HeadRefOid: testSHAHead2, BaseRefOid: testSHABase1, AuthorLogin: "attacker",
				StatusCheckRollup: allGreenChecks(testSHAHead2),
			},
		},
		HasValidToken: true,
		Now:           now,
	})
	if !res.ActivePRLocked {
		t.Fatalf("expected ActivePRLocked on spoofed PR")
	}
	batch := state["admission_batches"].(map[string]any)["b-spoof"].(map[string]any)
	if batch["status"] == "MERGE_PENDING" {
		t.Fatalf("spoofed PR must never advance to MERGE_PENDING")
	}
}

func TestReconcileMaintenanceLifecycleAndIdempotency(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	state := map[string]any{
		"actions": map[string]any{
			"act-1": map[string]any{"action_id": "act-1", "execution_status": "PR_CREATED"},
			"act-2": map[string]any{"action_id": "act-2", "execution_status": "PR_CREATED"},
			"act-3": map[string]any{"action_id": "act-3", "execution_status": "PLANNED"},
		},
		"batches": map[string]any{
			"m1-closed": map[string]any{
				"batch_id": "m1-closed", "action_ids": []any{"act-1"}, "status": "PR_CREATED", "pr_number": 301,
				"branch": ManagedMaintenanceBranch, "head_sha": testSHAHead1, "evidence_fingerprint": "mfp-1",
			},
			"m2-merged": map[string]any{
				"batch_id": "m2-merged", "action_ids": []any{"act-2"}, "status": "PR_CREATED", "pr_number": 302,
				"branch": ManagedMaintenanceBranch, "head_sha": testSHAHead1,
			},
			"m3-no-pr": map[string]any{
				"batch_id": "m3-no-pr", "action_ids": []any{"act-3"}, "status": "PLANNED", "pr_number": nil,
			},
		},
	}

	in := MaintenanceReconcileInput{
		GitHubPRs: []ManagedPR{
			{Number: 301, State: "CLOSED", HeadRefName: ManagedMaintenanceBranch, HeadRefOid: testSHAHead1},
			{Number: 302, State: "MERGED", HeadRefName: ManagedMaintenanceBranch, HeadRefOid: testSHAHead1, MergeCommitOid: testSHAMerge1},
		},
		PublishedManifest:         map[string]any{"source_commit": testSHARel1},
		PublishedReleaseConfirmed: false,
		IsAncestor:                func(a, b string) bool { return a == testSHAMerge1 && b == testSHARel1 },
		HasValidToken:             true,
		Now:                       now,
	}

	res1 := ReconcileMaintenanceState(state, in)
	if !res1.Mutated {
		t.Fatalf("expected first maintenance reconcile to mutate")
	}
	batches := state["batches"].(map[string]any)
	if batches["m1-closed"].(map[string]any)["status"] != "CLOSED_WITHOUT_MERGE" {
		t.Fatalf("m1 status = %v", batches["m1-closed"].(map[string]any)["status"])
	}
	if batches["m2-merged"].(map[string]any)["status"] != "APPLIED" {
		t.Fatalf("m2 status = %v", batches["m2-merged"].(map[string]any)["status"])
	}
	if batches["m3-no-pr"].(map[string]any)["status"] != "REQUEUED_NO_PR" {
		t.Fatalf("m3 status = %v", batches["m3-no-pr"].(map[string]any)["status"])
	}

	fp1, _ := StateFingerprint(state)
	res2 := ReconcileMaintenanceState(state, in)
	fp2, _ := StateFingerprint(state)
	if res2.Mutated || fp1 != fp2 {
		t.Fatalf("maintenance reconcile must be strictly idempotent: mutated=%v", res2.Mutated)
	}

	// Confirm publication -> m2 transitions APPLIED -> PUBLISHED.
	in.PublishedReleaseConfirmed = true
	res3 := ReconcileMaintenanceState(state, in)
	if !res3.Mutated || batches["m2-merged"].(map[string]any)["status"] != "PUBLISHED" {
		t.Fatalf("expected m2 PUBLISHED, got %v", batches["m2-merged"].(map[string]any)["status"])
	}
}

func TestSyncManagedPRRetriesCooldownAndIdempotency(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	freshTS := now.Add(-2 * time.Hour).Format(time.RFC3339)

	// 1. Transient errors retried up to MaxRetries and succeed on attempt 3.
	state := map[string]any{
		"candidates": map[string]any{
			"64520": map[string]any{"asn": 64520, "lifecycle_status": "ADMISSION_PLANNED", "last_researched_at": freshTS},
		},
		"admission_batches": map[string]any{
			"b-retry": map[string]any{"batch_id": "b-retry", "asns": []any{64520}, "status": "ADMISSION_PLANNED"},
		},
	}
	tr := NewInMemoryPRTransport(nil)
	tr.FailQueue["create"] = []error{
		&PRAPIError{StatusCode: 503, Message: "service unavailable"},
		&PRAPIError{StatusCode: 502, Message: "bad gateway"},
	}
	opts := SyncManagedPROptions{
		Kind:                "admission",
		Repo:                "SpeedeMiner/Geoip-ru-server",
		BatchID:             "b-retry",
		HeadSHA:             testSHAHead1,
		BaseSHA:             testSHABase1,
		Title:               "feat(v42): automated ASN admission",
		Body:                "body",
		EvidenceFingerprint: "fp-retry-1",
		MaxRetries:          3,
		Now:                 now,
	}
	r1 := SyncManagedPR(state, tr, opts)
	if r1.Status != "PR_CREATED" || r1.Action != "created" || tr.CreateCalls != 3 {
		t.Fatalf("expected PR_CREATED on 3rd attempt, got %+v (create_calls=%d)", r1, tr.CreateCalls)
	}

	// 2. Idempotent repeat: second sync with identical inputs is a no-op (no duplicate PR, no update).
	r2 := SyncManagedPR(state, tr, opts)
	if r2.Status != "PR_CREATED" || r2.Action != "noop_already_synced" || tr.CreateCalls != 3 || tr.UpdateCalls != 0 {
		t.Fatalf("expected noop_already_synced on repeat, got %+v (create=%d update=%d)", r2, tr.CreateCalls, tr.UpdateCalls)
	}

	// 3. Auth error (401) is NEVER retried and transitions immediately to BLOCKED_AUTHORIZATION.
	stateAuth := map[string]any{
		"candidates": map[string]any{
			"64521": map[string]any{"asn": 64521, "lifecycle_status": "ADMISSION_PLANNED", "last_researched_at": freshTS},
		},
		"admission_batches": map[string]any{
			"b-auth": map[string]any{"batch_id": "b-auth", "asns": []any{64521}, "status": "ADMISSION_PLANNED"},
		},
	}
	trAuth := NewInMemoryPRTransport(nil)
	trAuth.FailQueue["create"] = []error{&PRAPIError{StatusCode: 401, Message: "bad credentials"}}
	rAuth := SyncManagedPR(stateAuth, trAuth, SyncManagedPROptions{
		Kind: "admission", Repo: "SpeedeMiner/Geoip-ru-server", BatchID: "b-auth",
		HeadSHA: testSHAHead1, BaseSHA: testSHABase1, MaxRetries: 3, Now: now,
	})
	if rAuth.Status != "BLOCKED_AUTHORIZATION" || trAuth.CreateCalls != 1 {
		t.Fatalf("auth error must not retry and must set BLOCKED_AUTHORIZATION, got %+v calls=%d", rAuth, trAuth.CreateCalls)
	}
	if stateAuth["admission_batches"].(map[string]any)["b-auth"].(map[string]any)["status"] != "BLOCKED_AUTHORIZATION" {
		t.Fatalf("batch should be BLOCKED_AUTHORIZATION")
	}

	// 4. Exhausted transient retries roll back cleanly (never stuck in PR_PENDING).
	stateEx := map[string]any{
		"candidates": map[string]any{
			"64522": map[string]any{"asn": 64522, "lifecycle_status": "ADMISSION_PLANNED", "last_researched_at": freshTS},
		},
		"admission_batches": map[string]any{
			"b-ex": map[string]any{"batch_id": "b-ex", "asns": []any{64522}, "status": "ADMISSION_PLANNED"},
		},
	}
	trEx := NewInMemoryPRTransport(nil)
	trEx.FailQueue["create"] = []error{
		&PRAPIError{StatusCode: 503, Message: "timeout"},
		&PRAPIError{StatusCode: 503, Message: "timeout"},
		&PRAPIError{StatusCode: 503, Message: "timeout"},
	}
	rEx := SyncManagedPR(stateEx, trEx, SyncManagedPROptions{
		Kind: "admission", Repo: "SpeedeMiner/Geoip-ru-server", BatchID: "b-ex",
		HeadSHA: testSHAHead1, BaseSHA: testSHABase1, MaxRetries: 3, Now: now,
	})
	if rEx.Status != "PR_CREATE_FAILED" || trEx.CreateCalls != 3 {
		t.Fatalf("expected PR_CREATE_FAILED after 3 attempts, got %+v calls=%d", rEx, trEx.CreateCalls)
	}
	if stateEx["admission_batches"].(map[string]any)["b-ex"].(map[string]any)["status"] != "PUSH_OR_PR_FAILED" {
		t.Fatalf("expected rollback to PUSH_OR_PR_FAILED")
	}

	// 5. Closed-without-merge cooldown prevents infinite reopening until cooldown expires.
	stateCD := map[string]any{
		"candidates": map[string]any{
			"64523": map[string]any{"asn": 64523, "lifecycle_status": "ADMISSION_PLANNED", "last_researched_at": freshTS},
		},
		"admission_batches": map[string]any{
			"b-prev-closed": map[string]any{
				"batch_id":              "b-prev-closed",
				"status":                "CLOSED_WITHOUT_MERGE",
				"evidence_fingerprint":  "fp-cd-1",
				"reopen_cooldown_until": now.Add(12 * time.Hour).Format(time.RFC3339),
			},
			"b-new": map[string]any{
				"batch_id": "b-new", "asns": []any{64523}, "status": "ADMISSION_PLANNED",
			},
		},
	}
	trCD := NewInMemoryPRTransport(nil)
	rCD := SyncManagedPR(stateCD, trCD, SyncManagedPROptions{
		Kind: "admission", Repo: "SpeedeMiner/Geoip-ru-server", BatchID: "b-new",
		HeadSHA: testSHAHead1, BaseSHA: testSHABase1, EvidenceFingerprint: "fp-cd-1", Now: now,
	})
	if rCD.Status != "COOLDOWN_ACTIVE" || trCD.CreateCalls != 0 {
		t.Fatalf("expected COOLDOWN_ACTIVE with 0 create calls, got %+v calls=%d", rCD, trCD.CreateCalls)
	}
	// After cooldown expires, creation is permitted.
	rAfterCD := SyncManagedPR(stateCD, trCD, SyncManagedPROptions{
		Kind: "admission", Repo: "SpeedeMiner/Geoip-ru-server", BatchID: "b-new",
		HeadSHA: testSHAHead1, BaseSHA: testSHABase1, EvidenceFingerprint: "fp-cd-1",
		Now: now.Add(13 * time.Hour),
	})
	if rAfterCD.Status != "PR_CREATED" || trCD.CreateCalls != 1 {
		t.Fatalf("expected PR_CREATED after cooldown expiry, got %+v calls=%d", rAfterCD, trCD.CreateCalls)
	}
}

func TestPRTransportAndReconcileConcurrentRace(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	tr := NewInMemoryPRTransport([]ManagedPR{
		{
			Number: 400, State: "OPEN", HeadRefName: ManagedAdmissionBranch,
			HeadRefOid: testSHAHead1, BaseRefOid: testSHABase1, AuthorLogin: "github-actions[bot]",
			EvidenceHash: "fp-race",
		},
	})
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			st := map[string]any{
				"candidates": map[string]any{
					"64599": map[string]any{"asn": 64599, "lifecycle_status": "ADMISSION_PLANNED"},
				},
				"admission_batches": map[string]any{
					"b-race": map[string]any{"batch_id": "b-race", "asns": []any{64599}, "status": "ADMISSION_PLANNED"},
				},
			}
			res := SyncManagedPR(st, tr, SyncManagedPROptions{
				Kind: "admission", Repo: "SpeedeMiner/Geoip-ru-server", BatchID: "b-race",
				HeadSHA: testSHAHead1, BaseSHA: testSHABase1, EvidenceFingerprint: "fp-race", Now: now,
			})
			if res.Status != "PR_CREATED" || res.Action != "noop_already_synced" {
				errs <- fmt.Errorf("worker %d unexpected result: %+v", id, res)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if tr.CreateCalls != 0 || tr.UpdateCalls != 0 {
		t.Fatalf("expected 0 create/update calls during idempotent concurrent sync, got create=%d update=%d", tr.CreateCalls, tr.UpdateCalls)
	}
}
