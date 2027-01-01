package pr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestSyncManagedPRAutoMerge(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		kind       string
		failure    error
		enabled    bool
		wantEnable bool
	}{
		{"admission enabled", "admission", nil, true, true},
		{"admission permission fallback", "admission", &PRAPIError{StatusCode: 403, Message: "Resource not accessible"}, true, false},
		{"maintenance enabled", "maintenance", nil, true, true},
		{"maintenance permission fallback", "maintenance", &PRAPIError{StatusCode: 403, Message: "Resource not accessible"}, true, false},
		{"maintenance disabled", "maintenance", nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := map[string]any{
				"admission_batches": map[string]any{"batch": map[string]any{}},
				"batches":           map[string]any{"batch": map[string]any{}},
			}
			tr := NewInMemoryPRTransport(nil)
			if tc.failure != nil {
				tr.FailQueue["enable_auto_merge"] = []error{tc.failure}
			}
			res := SyncManagedPR(state, tr, SyncManagedPROptions{
				Kind: tc.kind, Repo: "owner/repo", BatchID: "batch", HeadSHA: testSHAHead1,
				BaseSHA: testSHABase1, AutoMergeEnabled: tc.enabled, Now: now,
			})
			if res.Status != "PR_CREATED" || res.Action != "created" {
				t.Fatalf("publication failed: %+v", res)
			}
			if got := tr.PRs[res.PRNumber].AutoMergeRequest; got != tc.wantEnable {
				t.Fatalf("auto-merge request = %v, want %v", got, tc.wantEnable)
			}
			key := "admission_batches"
			if tc.kind == "maintenance" {
				key = "batches"
			}
			batch := state[key].(map[string]any)["batch"].(map[string]any)
			if batch["auto_merge_enabled"] != tc.wantEnable {
				t.Fatalf("bound auto-merge = %v, want %v", batch["auto_merge_enabled"], tc.wantEnable)
			}
			if tc.failure != nil {
				if res.AutoMergeReason != "token_insufficient_permissions_403" {
					t.Fatalf("fallback reason = %q", res.AutoMergeReason)
				}
				raw, err := json.Marshal(res)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]any
				if err := json.Unmarshal(raw, &fields); err != nil || fields["auto_merge_reason"] == nil || fields["auto_merge_reason"] == "" {
					t.Fatalf("missing fallback reason: %s, %v", raw, err)
				}
			}
		})
	}
}

func TestMaintenanceAutoMergeEligibility(t *testing.T) {
	plan := func() map[string]any {
		return map[string]any{
			"blockers": []any{},
			"actions": []any{
				map[string]any{"action_type": "RENEW_REVIEW_DATE", "execution_status": "MANUAL_REVIEW"},
				map[string]any{"action_type": "RENEW_REVIEW_DATE", "execution_status": "MANUAL_REVIEW"},
			},
			"touched_files": []any{".github/data/v41-reviewed-corporate-byoip.tsv"},
		}
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
		want   bool
	}{
		{"renewals only", func(map[string]any) {}, true},
		{"blocker", func(p map[string]any) { p["blockers"] = []any{"blocked"} }, false},
		{"manual blocker", func(p map[string]any) { p["manual_blockers"] = []any{"review"} }, false},
		{"manual review blocker", func(p map[string]any) { p["manual_review_blockers"] = []any{"review"} }, false},
		{"malformed blockers", func(p map[string]any) { p["blockers"] = "unknown" }, false},
		{"no blockers field", func(p map[string]any) { delete(p, "blockers") }, true},
		{"empty actions", func(p map[string]any) { p["actions"] = []any{} }, false},
		{"malformed actions", func(p map[string]any) { p["actions"] = []any{"RENEW_REVIEW_DATE"} }, false},
		{"rejected renewal", func(p map[string]any) {
			p["actions"].([]any)[0].(map[string]any)["execution_status"] = "REJECTED_POLICY"
		}, false},
		{"malformed status", func(p map[string]any) {
			p["actions"].([]any)[0].(map[string]any)["execution_status"] = 42
		}, false},
		{"missing files", func(p map[string]any) { delete(p, "touched_files") }, false},
		{"empty files", func(p map[string]any) { p["touched_files"] = []any{} }, false},
		{"empty filename", func(p map[string]any) { p["touched_files"] = []any{nil} }, false},
		{"malformed files", func(p map[string]any) { p["touched_files"] = []any{42} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := plan()
			tc.change(p)
			if got := maintenanceAutoMergeEligible(p); got != tc.want {
				t.Fatalf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
	for _, action := range []string{"REMOVE_STALE_RULE", "RECLASSIFY_POLICY_CLASS", "ADD_LOCAL_CLOUD", "REMOVE_LOCAL_CLOUD", "UPDATE_OVERLAY_EXCLUSIONS", "UPDATE_VERIFIED_PREFIXES", "UNKNOWN"} {
		t.Run(action, func(t *testing.T) {
			p := plan()
			p["actions"].([]any)[1].(map[string]any)["action_type"] = action
			if maintenanceAutoMergeEligible(p) {
				t.Fatal("mixed batch accepted")
			}
		})
	}
	for _, file := range []string{companyPlanFile, policyPlanFile, "v41-global-infrastructure-asns.tsv", "v41-reviewed-rkn-ip-records.tsv"} {
		t.Run(file, func(t *testing.T) {
			p := plan()
			p["touched_files"] = []any{".github/data/" + file}
			if maintenanceAutoMergeEligible(p) {
				t.Fatal("protected file accepted")
			}
		})
	}
}

func TestTelegramMaintenanceAutoMerge(t *testing.T) {
	now := time.Now().UTC()
	local := append([]string{}, telegramTestCIDRs()...)
	local[0] = "91.108.16.0/22"
	sort.Strings(local)
	action, err := telegramSyncAction(telegramTestReport(now), local, now)
	if err != nil || action == nil {
		t.Fatalf("create sync action: %v", err)
	}
	action["execution_status"] = "MANUAL_REVIEW"
	for _, tc := range []struct {
		name   string
		change func(map[string]any, map[string]any)
		want   bool
	}{
		{"sync only", func(_, _ map[string]any) {}, true},
		{"mixed renewal", func(p, _ map[string]any) {
			p["actions"] = append(p["actions"].([]any), map[string]any{"action_type": "RENEW_REVIEW_DATE"})
			p["touched_files"] = append(p["touched_files"].([]any), ".github/data/"+planningBYOIPFile)
		}, true},
		{"blocker", func(p, _ map[string]any) { p["blockers"] = []string{"blocked"} }, false},
		{"blocked action", func(p, _ map[string]any) { p["blocked_count"] = 1 }, false},
		{"wrong target", func(_, a map[string]any) { a["target_file"] = policyPlanFile }, false},
		{"wrong source", func(_, a map[string]any) { a["source_key"] = "https://example.org/" }, false},
		{"bad fingerprint", func(_, a map[string]any) { a["evidence_fingerprint"] = "wrong" }, false},
		{"stale", func(_, a map[string]any) { a["evidence_fetched_at"] = now.Add(-25 * time.Hour).Format(time.RFC3339) }, false},
		{"private", func(_, a map[string]any) {
			a["proposed_record"] = map[string]any{"cidrs": []string{"10.0.0.0/8"}}
		}, false},
		{"missing target", func(p, _ map[string]any) { p["touched_files"] = []string{".github/data/" + planningBYOIPFile} }, false},
		{"other action", func(p, _ map[string]any) {
			p["actions"] = append(p["actions"].([]any), map[string]any{"action_type": "REMOVE_STALE_RULE"})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(action)
			if err != nil {
				t.Fatal(err)
			}
			var a map[string]any
			if err := json.Unmarshal(raw, &a); err != nil {
				t.Fatal(err)
			}
			p := map[string]any{"actions": []any{a}, "touched_files": []any{".github/data/" + telegramPlanFile}}
			tc.change(p, a)
			if got := maintenanceAutoMergeEligibleAt(p, now); got != tc.want {
				t.Fatalf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCorrectiveGlobalGuardOverlapAutoMerge(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name     string
		target   string
		reason   string
		blockers []string
		want     bool
	}{
		{
			name:   "approved corrective cause",
			target: ".github/data/" + companyPlanFile,
			reason: "Remove AS64497 due to OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
			want:   true,
		},
		{
			name:   "other removal cause",
			target: ".github/data/" + companyPlanFile,
			reason: "Remove stale rule after review",
		},
		{
			name:     "corrective cause with blocker",
			target:   ".github/data/" + companyPlanFile,
			reason:   "Remove AS64497 due to OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
			blockers: []string{"needs review"},
		},
		{
			name:   "corrective policy registry",
			target: ".github/data/" + policyPlanFile,
			reason: "Remove AS64497 due to OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP",
			want:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := map[string]any{
				"actions": []any{map[string]any{
					"action_type":      "REMOVE_STALE_RULE",
					"source":           "findings",
					"target_file":      tc.target,
					"reason":           tc.reason,
					"execution_status": "MANUAL_REVIEW",
				}},
				"touched_files": []string{tc.target},
			}
			if tc.blockers != nil {
				plan["blockers"] = tc.blockers
			}
			if got := maintenanceAutoMergeEligibleAt(plan, now); got != tc.want {
				t.Fatalf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestManagedTelegramPublishChecksStagedContent(t *testing.T) {
	for _, tampered := range []bool{false, true} {
		t.Run(fmt.Sprint("tampered=", tampered), func(t *testing.T) {
			repo, remote, data, _, _ := setupAdmissionFixtureRepo(t)
			local := append([]string{}, telegramTestCIDRs()...)
			local[0] = "91.108.16.0/22"
			sort.Strings(local)
			before := "# Official\n" + strings.Join(local, "\n") + "\n"
			if err := os.WriteFile(filepath.Join(data, telegramPlanFile), []byte(before), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{
				{"add", "--", ".github/data/" + telegramPlanFile},
				{"-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "Telegram fixture"},
				{"push", "origin", "main"},
			} {
				cmd := exec.Command("git", args...)
				cmd.Dir = repo
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v: %s", args, err, out)
				}
			}
			baseBytes, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			action, err := telegramSyncAction(telegramTestReport(now), local, now)
			if err != nil || action == nil {
				t.Fatalf("create action: %v", err)
			}
			action["execution_status"] = "MANUAL_REVIEW"
			updated, err := telegramSyncContents(before, []map[string]any{action}, now)
			if err != nil {
				t.Fatal(err)
			}
			if tampered {
				updated = strings.Replace(updated, "# Official", "# Changed header", 1)
			}
			plan := map[string]any{
				"has_changes": true, "batch_id": "telegram-test", "base_sha": strings.TrimSpace(string(baseBytes)),
				"actions": []any{action}, "selected_actions": []any{action},
				"touched_files":    []any{".github/data/" + telegramPlanFile},
				"updated_contents": map[string]any{telegramPlanFile: updated},
			}
			dir := t.TempDir()
			planPath := filepath.Join(dir, "plan.json")
			if err := writeJSON(planPath, plan); err != nil {
				t.Fatal(err)
			}
			transport := NewInMemoryPRTransport(nil)
			res, err := RunManagedPRPublish(ManagedPRPublishOptions{
				Kind: "maintenance", Repo: "owner/repo", RepoDir: repo, RemoteURL: remote,
				StatePath: filepath.Join(dir, "state.json"), PlanPath: planPath, Transport: transport,
				Now: func() time.Time { return now },
			})
			if err != nil || res.Status != "PR_CREATED" || res.AutoMergeEnabled == tampered {
				t.Fatalf("publish = %+v, err = %v", res, err)
			}
		})
	}
}

func TestMaintenanceReviewDatesOnly(t *testing.T) {
	for _, tc := range []struct {
		name, target, before, after string
		want                        bool
	}{
		{"review after", planningBYOIPFile, "prefix\tcompany\treview_after\n192.0.2.0/24\tExample\t2026-12-01\n", "prefix\tcompany\treview_after\n192.0.2.0/24\tExample\t2027-01-01\n", true},
		{"review on", planningRetentionFile, "prefix\treview_on\n192.0.2.0/24\t2026-12-01\n", "prefix\treview_on\n192.0.2.0/24\t2027-01-01\n", true},
		{"checked on", planningRegionalFile, "prefix\tchecked_on\n192.0.2.0/24\t2026-12-01\n", "prefix\tchecked_on\n192.0.2.0/24\t2026-12-15\n", true},
		{"prefix changed", planningBYOIPFile, "prefix\treview_after\n192.0.2.0/24\t2026-12-01\n", "prefix\treview_after\n192.0.3.0/24\t2027-01-01\n", false},
		{"policy changed", overlayPlanFile, "asn\treason\treviewed_at\nAS64497\told\t2026-12-01\n", "asn\treason\treviewed_at\nAS64497\tnew\t2026-12-15\n", false},
		{"row added", planningRetentionFile, "prefix\treview_on\n192.0.2.0/24\t2026-12-01\n", "prefix\treview_on\n192.0.2.0/24\t2027-01-01\n192.0.3.0/24\t2027-01-01\n", false},
		{"date moved backwards", planningRetentionFile, "prefix\treview_on\n192.0.2.0/24\t2026-12-01\n", "prefix\treview_on\n192.0.2.0/24\t2026-11-01\n", false},
		{"invalid date", planningRetentionFile, "prefix\treview_on\n192.0.2.0/24\t2026-12-01\n", "prefix\treview_on\n192.0.2.0/24\tinvalid\n", false},
		{"unknown file", "other.tsv", "review_on\n2026-12-01\n", "review_on\n2027-01-01\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := maintenanceReviewDatesOnly(tc.target, tc.before, tc.after); got != tc.want {
				t.Fatalf("dates only = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestManagedMaintenancePublishAutoMerge(t *testing.T) {
	for _, tc := range []struct {
		name       string
		action     string
		changeData bool
		stageExtra bool
		failure    error
		want       bool
	}{
		{"renewal", "RENEW_REVIEW_DATE", false, false, nil, true},
		{"mixed removal", "REMOVE_STALE_RULE", false, false, nil, false},
		{"mixed reclassification", "RECLASSIFY_POLICY_CLASS", false, false, nil, false},
		{"changed non-date field", "RENEW_REVIEW_DATE", true, false, nil, false},
		{"unrelated staged file", "RENEW_REVIEW_DATE", false, true, nil, false},
		{"permission fallback", "RENEW_REVIEW_DATE", false, false, &PRAPIError{StatusCode: 403, Message: "Resource not accessible"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, remote, dataDir, _, base := setupAdmissionFixtureRepo(t)
			original, err := os.ReadFile(filepath.Join(dataDir, overlayPlanFile))
			if err != nil {
				t.Fatal(err)
			}
			updated := strings.Replace(string(original), "2026-12-01", "2026-12-15", 1)
			if tc.changeData {
				updated = strings.Replace(updated, "Overlay test", "Changed policy", 1)
			}
			if tc.stageExtra {
				if err := os.WriteFile(filepath.Join(repo, "extra.txt"), []byte("unrelated\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command("git", "-C", repo, "add", "--", "extra.txt").CombinedOutput(); err != nil {
					t.Fatalf("stage extra file: %v: %s", err, out)
				}
			}
			actions := []any{map[string]any{"action_type": "RENEW_REVIEW_DATE"}}
			if tc.action != "RENEW_REVIEW_DATE" {
				actions = append(actions, map[string]any{"action_type": tc.action})
			}
			plan := map[string]any{
				"has_changes": true, "batch_id": "maintenance-test", "base_sha": base,
				"actions": actions, "selected_actions": actions,
				"touched_files":    []any{".github/data/" + overlayPlanFile},
				"updated_contents": map[string]any{overlayPlanFile: updated},
			}
			dir := t.TempDir()
			planPath := filepath.Join(dir, "plan.json")
			if err := writeJSON(planPath, plan); err != nil {
				t.Fatal(err)
			}
			tr := NewInMemoryPRTransport(nil)
			if tc.failure != nil {
				tr.FailQueue["enable_auto_merge"] = []error{tc.failure}
			}
			res, err := RunManagedPRPublish(ManagedPRPublishOptions{
				Kind: "maintenance", Repo: "owner/repo", RepoDir: repo, RemoteURL: remote,
				StatePath: filepath.Join(dir, "state.json"), PlanPath: planPath, Transport: tr,
			})
			if err != nil || res.Status != "PR_CREATED" || res.AutoMergeEnabled != tc.want {
				t.Fatalf("result = %+v, err = %v", res, err)
			}
			if tc.failure != nil && res.AutoMergeReason != "token_insufficient_permissions_403" {
				t.Fatalf("fallback reason = %q", res.AutoMergeReason)
			}
			if tr.PRs[res.PRNumber].AutoMergeRequest != tc.want {
				t.Fatalf("unexpected remote auto-merge state: %+v", tr.PRs[res.PRNumber])
			}
		})
	}
}

func TestManagedCorrectiveRemovalPublishAutoMerge(t *testing.T) {
	for _, tc := range []struct {
		name       string
		addBadLine bool
		want       bool
	}{
		{"global guard ASN removal", false, true},
		{"additional policy row blocks auto-merge", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, remote, dataDir, companyTXT, base := setupAdmissionFixtureRepo(t)
			companyPath := filepath.Join(dataDir, companyPlanFile)
			policyPath := filepath.Join(dataDir, policyPlanFile)
			company, err := os.ReadFile(companyPath)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := os.ReadFile(policyPath)
			if err != nil {
				t.Fatal(err)
			}
			companyAfter := strings.Replace(string(company), "AS64496\tExisting\tExisting Corp\thttps://stat.ripe.net/AS64496\n", "", 1)
			policyAfter := strings.Replace(string(policy), "AS64496\tCORE_CORPORATE\tExisting\tDedicated corporate/first-party origin\n", "", 1)
			if tc.addBadLine {
				policyAfter += "AS64500\tCORE_CORPORATE\tOther\tmanual row\n"
			}
			actions := []any{
				map[string]any{"action_type": "REMOVE_STALE_RULE", "source": "findings", "target_file": companyPlanFile, "subject_asn": 64496, "reason": "Remove AS64496 due to OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP", "execution_status": "MANUAL_REVIEW"},
				map[string]any{"action_type": "REMOVE_STALE_RULE", "source": "findings", "target_file": policyPlanFile, "subject_asn": 64496, "reason": "Remove policy AS64496 due to OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP", "execution_status": "MANUAL_REVIEW"},
			}
			plan := map[string]any{
				"has_changes": true, "batch_id": "corrective-test", "base_sha": base,
				"actions": actions, "selected_actions": actions,
				"touched_files": []any{".github/data/" + companyPlanFile, companyTXTPlanFile, ".github/data/" + policyPlanFile},
				"updated_contents": map[string]any{
					companyPlanFile: companyAfter, companyTXTPlanFile: companyAfter, policyPlanFile: policyAfter,
				},
			}
			if !maintenanceAutoMergeEligibleAt(plan, time.Now()) {
				t.Fatal("corrective maintenance plan was not eligible")
			}
			if !maintenanceCorrectiveRemovalsOnly(companyPlanFile, string(company), companyAfter, []map[string]any{
				actions[0].(map[string]any), actions[1].(map[string]any),
			}) {
				t.Fatal("company registry removal failed content safety check")
			}
			dir := t.TempDir()
			planPath := filepath.Join(dir, "plan.json")
			if err := writeJSON(planPath, plan); err != nil {
				t.Fatal(err)
			}
			result, err := RunManagedPRPublish(ManagedPRPublishOptions{
				Kind: "maintenance", Repo: "owner/repo", RepoDir: repo, RemoteURL: remote,
				StatePath: filepath.Join(dir, "state.json"), PlanPath: planPath, Transport: NewInMemoryPRTransport(nil),
			})
			if err != nil || result.Status != "PR_CREATED" || result.AutoMergeEnabled != tc.want {
				t.Fatalf("publish = %+v, err = %v", result, err)
			}
			actualCompany, err := os.ReadFile(filepath.Join(dataDir, companyPlanFile))
			actualTXT, txtErr := os.ReadFile(companyTXT)
			if err != nil || txtErr != nil || string(actualCompany) != string(actualTXT) {
				t.Fatalf("company TSV/TXT mismatch: TSV err=%v TXT err=%v", err, txtErr)
			}
		})
	}
}

func TestAdmissionAutoMergeEligibility(t *testing.T) {
	plan := func() map[string]any {
		return map[string]any{
			"selected_asns":     []any{64512, 64513},
			"admission_classes": map[string]any{"64512": "SHARED_INFRA", "64513": "CORE_CORPORATE"},
			"selected_entries": []any{
				map[string]any{"asn": 64512, "recommended_class": "SHARED_INFRA", "false_direct_risk": "HIGH", "decision_record": map[string]any{}},
				map[string]any{"asn": 64513, "recommended_class": "CORE_CORPORATE", "false_direct_risk": "LOW", "decision_record": map[string]any{}},
			},
			"actions": []any{
				map[string]any{"asn": 64512, "action_type": "ADD_ASN", "recommended_class": "SHARED_INFRA", "policy_class": "SHARED_INFRA"},
				map[string]any{"asn": 64513, "action_type": "ADD_ASN", "recommended_class": "CORE_CORPORATE", "policy_class": "CORE_CORPORATE"},
			},
			"blockers": []any{},
		}
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
		want   bool
	}{
		{"eligible", func(map[string]any) {}, true},
		{"core risk", func(p map[string]any) {
			p["selected_entries"].([]any)[1].(map[string]any)["false_direct_risk"] = "MEDIUM"
		}, false},
		{"local cloud", func(p map[string]any) {
			p["admission_classes"].(map[string]any)["64513"] = "LOCAL_CLOUD"
			p["selected_entries"].([]any)[1].(map[string]any)["recommended_class"] = "LOCAL_CLOUD"
			p["actions"].([]any)[1].(map[string]any)["recommended_class"] = "LOCAL_CLOUD"
			p["actions"].([]any)[1].(map[string]any)["policy_class"] = "SHARED_INFRA"
		}, false},
		{"plan blocker", func(p map[string]any) { p["blockers"] = []any{"manual review"} }, false},
		{"candidate blocker", func(p map[string]any) {
			p["selected_entries"].([]any)[0].(map[string]any)["manual_blockers"] = []any{"conflict"}
		}, false},
		{"decision conflict", func(p map[string]any) {
			p["selected_entries"].([]any)[0].(map[string]any)["decision_record"].(map[string]any)["conflicts"] = []any{"conflict"}
		}, false},
		{"missing risk", func(p map[string]any) { delete(p["selected_entries"].([]any)[1].(map[string]any), "false_direct_risk") }, false},
		{"missing candidate", func(p map[string]any) { p["selected_entries"] = p["selected_entries"].([]any)[:1] }, false},
		{"extra action", func(p map[string]any) {
			p["actions"] = append(p["actions"].([]any), map[string]any{"asn": 64514, "action_type": "ADD_ASN"})
		}, false},
		{"policy mismatch", func(p map[string]any) { p["actions"].([]any)[1].(map[string]any)["policy_class"] = "SHARED_INFRA" }, false},
		{"malformed blockers", func(p map[string]any) { p["blockers"] = "unknown" }, false},
		{"mandatory hard exclusion on action", func(p map[string]any) {
			p["actions"].([]any)[1].(map[string]any)["mandatory_hard_exclusion"] = true
		}, false},
		{"mandatory hard exclusion on entry", func(p map[string]any) {
			p["selected_entries"].([]any)[1].(map[string]any)["mandatory_hard_exclusion"] = true
		}, false},
		{"immutable hard exclusion target on action", func(p map[string]any) {
			p["actions"].([]any)[1].(map[string]any)["target_file"] = ".github/data/v41-global-infrastructure-asns.tsv"
		}, false},
		{"hard exclusion keyword in action reason", func(p map[string]any) {
			p["actions"].([]any)[1].(map[string]any)["reason"] = "allow_as714 override"
		}, false},
		{"inconsistent false_direct_risk between entry and action", func(p map[string]any) {
			p["actions"].([]any)[1].(map[string]any)["false_direct_risk"] = "HIGH"
		}, false},
		{"core risk high", func(p map[string]any) {
			p["selected_entries"].([]any)[1].(map[string]any)["false_direct_risk"] = "HIGH"
		}, false},
		{"action carries valid low risk directly", func(p map[string]any) {
			p["actions"].([]any)[1].(map[string]any)["false_direct_risk"] = "LOW"
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := plan()
			tc.change(p)
			if got := admissionAutoMergeEligible(p); got != tc.want {
				t.Fatalf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestManagedAdmissionPublishAutoMerge(t *testing.T) {
	for _, tc := range []struct {
		name        string
		class       string
		uncovered   uint64
		failure     error
		wantEnabled bool
	}{
		{"core enabled", "CORE_CORPORATE", 256, nil, true},
		{"shared enabled", "SHARED_INFRA", 1, nil, true},
		{"shared deferred", "SHARED_INFRA", 0, nil, false},
		{"local cloud manual", "LOCAL_CLOUD", 256, nil, false},
		{"permission fallback", "CORE_CORPORATE", 256, &PRAPIError{StatusCode: 403, Message: "Resource not accessible"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repoDir, remote, dataDir, companyTXT, base := setupAdmissionFixtureRepo(t)
			now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
			dir := t.TempDir()
			statePath, planPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "plan.json")
			candidate := makeAdmissionStateCandidate(64512, now, "Example", "Example", tc.class, []string{"198.51.100.0/24"}, nil, tc.uncovered)
			if err := writeJSON(statePath, map[string]any{"candidates": map[string]any{"64512": candidate}}); err != nil {
				t.Fatal(err)
			}
			if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{StatePath: statePath, DataDir: dataDir, CompanyTXTPath: companyTXT, BaseSHA: base, OutPath: planPath, Now: func() time.Time { return now }}); err != nil {
				t.Fatal(err)
			}
			tr := NewInMemoryPRTransport(nil)
			if tc.failure != nil {
				tr.FailQueue["enable_auto_merge"] = []error{tc.failure}
			}
			res, err := RunManagedPRPublish(ManagedPRPublishOptions{Kind: "admission", Repo: "owner/repo", RepoDir: repoDir, RemoteURL: remote, StatePath: statePath, PlanPath: planPath, Transport: tr, Now: func() time.Time { return now }})
			if err != nil || res.AutoMergeEnabled != tc.wantEnabled {
				t.Fatalf("result = %+v, err = %v", res, err)
			}
			if tc.class == "SHARED_INFRA" {
				if tc.uncovered == 0 && (res.Status != "NO_CHANGES" || res.Reason != "deferred_shared_infra_batch" || tr.CreateCalls != 0) {
					t.Fatalf("unexpected publication: %+v", res)
				}
				if tc.uncovered != 0 && res.Status != "PR_CREATED" {
					t.Fatalf("publication failed: %+v", res)
				}
			} else if res.Status != "PR_CREATED" {
				t.Fatalf("publication failed: %+v", res)
			}
			if tc.failure != nil && res.AutoMergeReason != "token_insufficient_permissions_403" {
				t.Fatalf("missing reason: %+v", res)
			}
		})
	}
}

func TestSyncManagedPRAutoMergeAfterUpdate(t *testing.T) {
	state := map[string]any{"admission_batches": map[string]any{"batch": map[string]any{}}}
	tr := NewInMemoryPRTransport(nil)
	opts := SyncManagedPROptions{Kind: "admission", Repo: "owner/repo", BatchID: "batch", HeadSHA: testSHAHead1, BaseSHA: testSHABase1}
	if res := SyncManagedPR(state, tr, opts); res.Status != "PR_CREATED" || res.AutoMergeEnabled {
		t.Fatalf("create = %+v", res)
	}
	opts.HeadSHA, opts.ExpectedPrevHeadSHA, opts.AutoMergeEnabled = testSHAHead2, testSHAHead1, true
	if res := SyncManagedPR(state, tr, opts); res.Action != "updated" || !res.AutoMergeEnabled {
		t.Fatalf("update = %+v", res)
	}
	if res := SyncManagedPR(state, tr, opts); res.Action != "noop_already_synced" || !res.AutoMergeEnabled || tr.EnableAutoMergeCalls != 1 {
		t.Fatalf("repeat = %+v, calls = %d", res, tr.EnableAutoMergeCalls)
	}
	opts.AutoMergeEnabled = false
	if res := SyncManagedPR(state, tr, opts); res.Status != "LOCKED" {
		t.Fatalf("unexpected active auto-merge accepted: %+v", res)
	}
}

func TestSyncManagedPRDoesNotEnableWithoutBatch(t *testing.T) {
	tr := NewInMemoryPRTransport(nil)
	res := SyncManagedPR(map[string]any{}, tr, SyncManagedPROptions{
		Kind: "admission", Repo: "owner/repo", BatchID: "missing", HeadSHA: testSHAHead1, BaseSHA: testSHABase1, AutoMergeEnabled: true,
	})
	if res.Status != "STATE_BIND_FAILED" || tr.EnableAutoMergeCalls != 0 {
		t.Fatalf("result = %+v, auto-merge calls = %d", res, tr.EnableAutoMergeCalls)
	}
}

func TestGitHubEnableAutoMerge(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response string
		wantErr  bool
	}{
		{"success", `{"data":{"enablePullRequestAutoMerge":{"pullRequest":{"id":"PR_node","number":12,"repository":{"nameWithOwner":"owner/repo"},"autoMergeRequest":{"mergeMethod":"SQUASH"}}}}}`, false},
		{"graphql permission error", `{"errors":[{"message":"Resource not accessible by integration"}]}`, true},
		{"repository disabled", `{"errors":[{"message":"Auto merge is not allowed for this repository"}]}`, true},
		{"unconfirmed mutation", `{"data":{"enablePullRequestAutoMerge":null}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("missing authorization")
				}
				if r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/pulls/12" {
					_, _ = w.Write([]byte(`{"number":12,"node_id":"PR_node","state":"open","head":{"sha":"1111111111111111111111111111111111111111"},"base":{"ref":"main","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`))
					return
				}
				if r.Method != http.MethodPost || r.URL.Path != "/graphql" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					return
				}
				calls++
				var req struct {
					Query     string            `json:"query"`
					Variables map[string]string `json:"variables"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !strings.Contains(req.Query, "enablePullRequestAutoMerge") || req.Variables["id"] != "PR_node" || req.Variables["method"] != "SQUASH" || req.Variables["head"] != testSHAHead1 || !strings.Contains(req.Query, "expectedHeadOid") {
					t.Errorf("invalid mutation: %+v, %v", req, err)
				}
				_, _ = w.Write([]byte(tc.response))
			}))
			defer srv.Close()
			tr := NewGitHubPRTransport("test-token", srv.URL)
			err := tr.EnableAutoMerge("owner/repo", 12, "PR_node", "SQUASH")
			if (err != nil) != tc.wantErr || calls != 1 {
				t.Fatalf("err = %v, calls = %d", err, calls)
			}
		})
	}
}

func TestGitHubAutoMergeRejectsChangedHead(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			return
		}
		_, _ = w.Write([]byte(`{"number":12,"node_id":"PR_node","state":"open","head":{"sha":"2222222222222222222222222222222222222222"}}`))
	}))
	defer srv.Close()
	tr := NewGitHubPRTransport("test-token", srv.URL)
	err := tr.enableAutoMergeAtHead("owner/repo", 12, "PR_node", "SQUASH", testSHAHead1, testSHABase1)
	if err == nil || autoMergeFailureReason(err) != "auto_merge_head_changed" || posts != 0 {
		t.Fatalf("err = %v, mutations = %d", err, posts)
	}
}

func TestGitHubAutoMergeRejectsRetargetedPR(t *testing.T) {
	for _, base := range []string{`{"ref":"other","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, `{"ref":"main","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`} {
		t.Run(base, func(t *testing.T) {
			posts := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts++
					return
				}
				_, _ = w.Write([]byte(`{"number":12,"node_id":"PR_node","state":"open","head":{"sha":"1111111111111111111111111111111111111111"},"base":` + base + `}`))
			}))
			defer srv.Close()
			tr := NewGitHubPRTransport("test-token", srv.URL)
			if err := tr.enableAutoMergeAtHead("owner/repo", 12, "PR_node", "SQUASH", testSHAHead1, testSHABase1); err == nil || posts != 0 {
				t.Fatalf("err = %v, mutations = %d", err, posts)
			}
		})
	}
}

func TestSyncManagedPRGraphQLFailureKeepsPublication(t *testing.T) {
	pull := `{"number":12,"node_id":"PR_node","html_url":"https://github.com/owner/repo/pull/12","state":"open","user":{"login":"github-actions[bot]"},"head":{"ref":"auto/v42-asn-admission","sha":"1111111111111111111111111111111111111111"},"base":{"ref":"main","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`
	mutations := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo":
			_, _ = w.Write([]byte(`{"permissions":{"push":true}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/pulls":
			_, _ = w.Write([]byte(`[]`))
		case (r.Method == http.MethodPost && r.URL.Path == "/repos/owner/repo/pulls") || (r.Method == http.MethodGet && r.URL.Path == "/repos/owner/repo/pulls/12"):
			_, _ = w.Write([]byte(pull))
		case r.Method == http.MethodPost && r.URL.Path == "/graphql":
			mutations++
			_, _ = w.Write([]byte(`{"errors":[{"message":"Auto merge is not allowed for this repository"}]}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	state := map[string]any{"admission_batches": map[string]any{"batch": map[string]any{}}}
	res := SyncManagedPR(state, NewGitHubPRTransport("test-token", srv.URL), SyncManagedPROptions{
		Kind: "admission", Repo: "owner/repo", BatchID: "batch", HeadSHA: testSHAHead1, BaseSHA: testSHABase1, AutoMergeEnabled: true,
	})
	batch := state["admission_batches"].(map[string]any)["batch"].(map[string]any)
	if res.Status != "PR_CREATED" || res.AutoMergeEnabled || res.AutoMergeReason != "repository_auto_merge_disabled" || batch["auto_merge_enabled"] != false || mutations != 1 {
		t.Fatalf("result = %+v, batch = %+v, mutations = %d", res, batch, mutations)
	}
}
