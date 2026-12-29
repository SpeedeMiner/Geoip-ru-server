package maint

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func setupAdmissionFixtureRepo(t *testing.T, differentHeaders ...bool) (repoDir, bareDir, dataDir, companyTXT, baseSHA string) {
	t.Helper()
	root := t.TempDir()
	bareDir = filepath.Join(root, "remote.git")
	repoDir = filepath.Join(root, "work")

	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run(bareDir, "init", "--bare", "--initial-branch=main")
	run(repoDir, "init", "--initial-branch=main")

	dataDir = filepath.Join(repoDir, ".github", "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	companyContent := "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64496\tExisting\tExisting Corp\thttps://stat.ripe.net/AS64496\n"
	policyContent := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64496\tCORE_CORPORATE\tExisting\tDedicated corporate/first-party origin\n"
	overlayContent := "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64497\tOverlaySvc\tRU\tOverlay test\t2026-12-01\thttps://stat.ripe.net/AS64497\t-\n"
	guardContent := "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.com\n"

	if err := os.WriteFile(filepath.Join(dataDir, companyPlanFile), []byte(companyContent), 0o644); err != nil {
		t.Fatal(err)
	}
	companyTXT = filepath.Join(repoDir, companyTXTPlanFile)
	companyTXTContent := companyContent
	if len(differentHeaders) > 0 && differentHeaders[0] {
		companyTXTContent = "# Curated Russian-company origin ASN allowlist.\n# Format: ASN<TAB>GROUP<TAB>ENTITY<TAB>EVIDENCE\n" + strings.TrimPrefix(companyContent, "# ASN\tGROUP\tENTITY\tEVIDENCE\n")
	}
	if err := os.WriteFile(companyTXT, []byte(companyTXTContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, policyPlanFile), []byte(policyContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, overlayPlanFile), []byte(overlayContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"), []byte(guardContent), 0o644); err != nil {
		t.Fatal(err)
	}

	run(repoDir, "add", ".")
	run(repoDir, "commit", "-m", "initial")
	baseSHA = run(repoDir, "rev-parse", "HEAD")
	run(repoDir, "remote", "add", "origin", bareDir)
	run(repoDir, "push", "-u", "origin", "main")
	return repoDir, bareDir, dataDir, companyTXT, baseSHA
}

func makeAdmissionStateCandidate(asn uint32, stamp time.Time, org, group, class string, v4, v6 []string, uncoveredV4 uint64) map[string]any {
	c := planningCandidate(asn, stamp, org, v4, v6)
	c["proposed_group"] = group
	c["recommended_class"] = class
	c["false_direct_risk"] = "LOW"
	c["lifecycle_status"] = "AUTO_APPROVED"
	c["coverage"] = map[string]any{
		"coverage_status":  "EXACT",
		"uncovered_v4_ips": uncoveredV4,
		"uncovered_v6_ips": "0",
		"announced_v4_ips": uncoveredV4,
	}
	return c
}

type mockGitHubPRServer struct {
	mu          sync.Mutex
	tokenOK     bool
	tokenStatus int
	createErr   int
	updateErr   int
	redirect    bool
	prs         map[int]map[string]any
	nextNum     int
	bareDir     string
	baseSHA     string
	createCalls int
	updateCalls int
	server      *httptest.Server
}

func newMockGitHubPRServer(t *testing.T, bareDir, baseSHA string) *mockGitHubPRServer {
	t.Helper()
	m := &mockGitHubPRServer{
		tokenOK:     true,
		tokenStatus: http.StatusOK,
		prs:         map[int]map[string]any{},
		nextNum:     301,
		bareDir:     bareDir,
		baseSHA:     baseSHA,
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockGitHubPRServer) branchHeadSHA(branch string) string {
	cmd := exec.Command("git", "-C", m.bareDir, "rev-parse", "refs/heads/"+branch)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (m *mockGitHubPRServer) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.redirect {
		w.Header().Set("Location", "https://evil.example/steal")
		w.WriteHeader(http.StatusFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path

	// GET /repos/owner/repo
	if r.Method == http.MethodGet && path == "/repos/SpeedeMiner/Geoip-ru-server" {
		if m.tokenStatus != http.StatusOK {
			w.WriteHeader(m.tokenStatus)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "auth error"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"permissions": map[string]any{"push": m.tokenOK},
		})
		return
	}

	// GET /repos/owner/repo/pulls
	if r.Method == http.MethodGet && path == "/repos/SpeedeMiner/Geoip-ru-server/pulls" {
		headParam := r.URL.Query().Get("head")
		_, wantBranch, _ := strings.Cut(headParam, ":")
		stateFilter := r.URL.Query().Get("state")
		out := []map[string]any{}
		for _, pr := range m.prs {
			head := pr["head"].(map[string]any)
			if wantBranch != "" && head["ref"] != wantBranch {
				continue
			}
			if stateFilter == "open" && pr["state"] != "open" {
				continue
			}
			// Reflect live head SHA from bare repo if branch exists.
			if live := m.branchHeadSHA(head["ref"].(string)); live != "" && pr["state"] == "open" {
				head["sha"] = live
			}
			out = append(out, pr)
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	}

	// GET /repos/owner/repo/commits/{sha}/check-runs
	if r.Method == http.MethodGet && strings.Contains(path, "/check-runs") {
		_ = json.NewEncoder(w).Encode(map[string]any{"check_runs": []any{}})
		return
	}

	// POST /repos/owner/repo/pulls
	if r.Method == http.MethodPost && path == "/repos/SpeedeMiner/Geoip-ru-server/pulls" {
		m.createCalls++
		if m.createErr != 0 {
			w.WriteHeader(m.createErr)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "pr create rejected"})
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		num := m.nextNum
		m.nextNum++
		headSHA := m.branchHeadSHA(req["head"])
		pr := map[string]any{
			"number":   num,
			"html_url": fmt.Sprintf("https://github.com/SpeedeMiner/Geoip-ru-server/pull/%d", num),
			"state":    "open",
			"body":     req["body"],
			"user":     map[string]any{"login": "github-actions[bot]"},
			"head":     map[string]any{"ref": req["head"], "sha": headSHA},
			"base":     map[string]any{"ref": req["base"], "sha": m.baseSHA},
		}
		m.prs[num] = pr
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(pr)
		return
	}

	// PATCH /repos/owner/repo/pulls/{num}
	if r.Method == http.MethodPatch && strings.HasPrefix(path, "/repos/SpeedeMiner/Geoip-ru-server/pulls/") {
		m.updateCalls++
		if m.updateErr != 0 {
			w.WriteHeader(m.updateErr)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "pr update rejected"})
			return
		}
		var num int
		_, _ = fmt.Sscanf(strings.TrimPrefix(path, "/repos/SpeedeMiner/Geoip-ru-server/pulls/"), "%d", &num)
		pr, ok := m.prs[num]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		pr["body"] = req["body"]
		head := pr["head"].(map[string]any)
		if live := m.branchHeadSHA(head["ref"].(string)); live != "" {
			head["sha"] = live
		}
		_ = json.NewEncoder(w).Encode(pr)
		return
	}

	w.WriteHeader(http.StatusNotFound)
}

func TestRunASNAdmissionPlan_SelectionLimitsGuardsAndDryRun(t *testing.T) {
	_, _, dataDir, companyTXT, baseSHA := setupAdmissionFixtureRepo(t)
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "v42-asn-research-state.json")
	planPath := filepath.Join(stateDir, "admission_plan.json")

	state := map[string]any{
		"schema":        "v42-asn-research-state-v1",
		"state_version": 1,
		"candidates": map[string]any{
			"64512": makeAdmissionStateCandidate(64512, now.Add(-2*time.Hour), "Alpha Bank", "Alpha", "CORE_CORPORATE", []string{"198.51.100.0/24"}, []string{"2001:db8:1::/48"}, 256),
			"64513": makeAdmissionStateCandidate(64513, now.Add(-2*time.Hour), "Beta Cloud", "Beta", "LOCAL_CLOUD", []string{"203.0.113.0/24"}, nil, 256),
			"13335": makeAdmissionStateCandidate(13335, now.Add(-2*time.Hour), "Cloudflare", "CF", "CORE_CORPORATE", []string{"192.0.2.0/24"}, nil, 256),
			"64514": makeAdmissionStateCandidate(64514, now.Add(-2*time.Hour), "Huge Corp", "Huge", "CORE_CORPORATE", []string{"198.18.0.0/15"}, nil, 2_000_000),
		},
	}
	if err := writeJSON(statePath, state); err != nil {
		t.Fatal(err)
	}
	beforeRaw, _ := os.ReadFile(statePath)

	// 1. Dry-run with max_batch_asns=1 should select AS64512, defer AS64513 (cap), AS13335 (guard), AS64514 (budget), and not mutate state.
	if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath:       statePath,
		DataDir:         dataDir,
		CompanyTXTPath:  companyTXT,
		BaseSHA:         baseSHA,
		MaxBatchASNs:    1,
		SetMaxBatchASNs: true,
		DryRun:          true,
		OutPath:         planPath,
		Now:             func() time.Time { return now },
	}); err != nil {
		t.Fatal(err)
	}
	afterDryRaw, _ := os.ReadFile(statePath)
	if !bytes.Equal(beforeRaw, afterDryRaw) {
		t.Fatal("dry_run mutated research state")
	}
	plan, err := readJSONMap(planPath)
	if err != nil {
		t.Fatal(err)
	}
	if plan["has_changes"] != true {
		t.Fatalf("expected has_changes=true, got %+v", plan)
	}
	sel := toIntSlice(plan["selected_asns"])
	if len(sel) != 1 || sel[0] != 64512 {
		t.Fatalf("expected selected_asns=[64512], got %v", sel)
	}
	updated := plan["updated_contents"].(map[string]any)
	if updated[companyPlanFile] != updated[companyTXTPlanFile] {
		t.Fatal("company TSV and TXT updated_contents out of sync")
	}
	if !strings.Contains(updated[companyPlanFile].(string), "AS64512\tAlpha\tAlpha Bank\thttps://rdap.db.ripe.net/autnum/64512") {
		t.Fatalf("unexpected company TSV line: %s", updated[companyPlanFile])
	}
	if !strings.Contains(updated[policyPlanFile].(string), "AS64512\tCORE_CORPORATE\tAlpha\tDedicated corporate/first-party origin") {
		t.Fatalf("unexpected policy TSV line: %s", updated[policyPlanFile])
	}

	// Verify deferred reasons for guard, cap, and budget.
	deferredReasons := map[int]string{}
	for _, item := range plan["deferred"].([]any) {
		m := item.(map[string]any)
		deferredReasons[stateInt(m["asn"])] = researchText(m["reason"])
	}
	if deferredReasons[13335] != "global_guard_forbidden" {
		t.Fatalf("expected global_guard_forbidden for 13335, got %v", deferredReasons)
	}
	if deferredReasons[64513] != "batch_asn_cap_reached" {
		t.Fatalf("expected batch_asn_cap_reached for 64513, got %v", deferredReasons)
	}
	if deferredReasons[64514] != "exceeds_single_asn_ipv4_budget" {
		t.Fatalf("expected exceeds_single_asn_ipv4_budget for 64514, got %v", deferredReasons)
	}

	// 2. Reject max_batch_asns > 25.
	if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath:       statePath,
		DataDir:         dataDir,
		CompanyTXTPath:  companyTXT,
		MaxBatchASNs:    26,
		SetMaxBatchASNs: true,
		OutPath:         planPath,
		Now:             func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected error for max_batch_asns=26")
	}

	// 3. Blocker in audit report blocks all candidates.
	auditPath := filepath.Join(stateDir, "asn_audit.json")
	if err := writeJSON(auditPath, map[string]any{"status": "BLOCKED", "blockers": []string{"source_down"}}); err != nil {
		t.Fatal(err)
	}
	if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath:      statePath,
		AuditPath:      auditPath,
		DataDir:        dataDir,
		CompanyTXTPath: companyTXT,
		DryRun:         true,
		OutPath:        planPath,
		Now:            func() time.Time { return now },
	}); err != nil {
		t.Fatal(err)
	}
	blockedPlan, _ := readJSONMap(planPath)
	if blockedPlan["has_changes"] != false {
		t.Fatalf("expected has_changes=false when audit has blockers, got %+v", blockedPlan)
	}
}

func TestManagedPRPublish_AdmissionSynchronizesDifferentRegistryHeaders(t *testing.T) {
	repoDir, bareDir, dataDir, companyTXT, baseSHA := setupAdmissionFixtureRepo(t, true)
	tsvPath := filepath.Join(dataDir, companyPlanFile)
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if bytes.Equal(read(tsvPath), read(companyTXT)) {
		t.Fatal("fixture must have different registry headers")
	}
	if err := os.Remove(companyTXT); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	workDir := t.TempDir()
	statePath := filepath.Join(workDir, "state.json")
	planPath := filepath.Join(workDir, "plan.json")
	state := map[string]any{
		"schema": "v42-asn-research-state-v1", "state_version": 1,
		"candidates": map[string]any{
			"64512": makeAdmissionStateCandidate(64512, now.Add(-time.Hour), "Alpha Bank", "Alpha", "CORE_CORPORATE", []string{"198.51.100.0/24"}, nil, 256),
		},
	}
	if err := writeJSON(statePath, state); err != nil {
		t.Fatal(err)
	}
	if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath: statePath, DataDir: dataDir, CompanyTXTPath: companyTXT,
		BaseSHA: baseSHA, OutPath: planPath, Now: func() time.Time { return now },
	}); err != nil {
		t.Fatal(err)
	}
	plan, err := readJSONMap(planPath)
	if err != nil {
		t.Fatal(err)
	}
	updated, ok := plan["updated_contents"].(map[string]any)
	if !ok {
		t.Fatalf("updated_contents has type %T", plan["updated_contents"])
	}
	if updated[companyPlanFile] != updated[companyTXTPlanFile] {
		t.Fatal("planner did not derive the root mirror from the canonical TSV")
	}
	// Reproduce a stale plan created while the TSV and TXT had different
	// headers. The publisher must normalize both targets from the canonical TSV.
	updated[companyTXTPlanFile] = "stale, independently generated TXT\n"
	if err := writeJSON(planPath, plan); err != nil {
		t.Fatal(err)
	}
	srv := newMockGitHubPRServer(t, bareDir, baseSHA)
	res, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind: "admission", Repo: "SpeedeMiner/Geoip-ru-server", RepoDir: repoDir,
		StatePath: statePath, PlanPath: planPath, Token: "test-token",
		APIBaseURL: srv.server.URL, RemoteURL: bareDir, Now: func() time.Time { return now },
	})
	if err != nil || res.Status != "PR_CREATED" {
		t.Fatalf("publish failed: %+v err=%v", res, err)
	}
	if !bytes.Equal(read(tsvPath), read(companyTXT)) {
		t.Fatal("published company registries differ")
	}
}

func TestManagedPRPublish_AdmissionCreateUpdateRollbackLockAndAuthBlocked(t *testing.T) {
	repoDir, bareDir, dataDir, companyTXT, baseSHA := setupAdmissionFixtureRepo(t)
	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	srv := newMockGitHubPRServer(t, bareDir, baseSHA)

	workDir := t.TempDir()
	stateBeforeDir := filepath.Join(workDir, "before")
	stateDir := filepath.Join(workDir, "state")
	if err := os.MkdirAll(stateBeforeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(stateDir, "v42-asn-research-state.json")
	planPath := filepath.Join(workDir, "admission_plan.json")

	initialState := map[string]any{
		"schema":        "v42-asn-research-state-v1",
		"state_version": 1,
		"candidates": map[string]any{
			"64512": makeAdmissionStateCandidate(64512, now.Add(-1*time.Hour), "Alpha Bank", "Alpha", "CORE_CORPORATE", []string{"198.51.100.0/24"}, nil, 256),
		},
	}
	if err := writeJSON(statePath, initialState); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(stateBeforeDir, "v42-asn-research-state.json"), initialState); err != nil {
		t.Fatal(err)
	}

	// Generate real admission plan (non-dry-run).
	if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath:      statePath,
		DataDir:        dataDir,
		CompanyTXTPath: companyTXT,
		BaseSHA:        baseSHA,
		OutPath:        planPath,
		Now:            func() time.Time { return now },
	}); err != nil {
		t.Fatal(err)
	}

	// A. Dry-run publish makes zero PRs and zero git pushes.
	dryRes, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "admission",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		DryRun:     true,
		Token:      "test-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now },
	})
	if err != nil || dryRes.Status != "DRY_RUN" || srv.createCalls != 0 {
		t.Fatalf("unexpected dry-run publish: %+v err=%v calls=%d", dryRes, err, srv.createCalls)
	}

	// B. Real create PR via mock HTTP + bare git repo.
	createRes, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "admission",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		OutPath:    filepath.Join(workDir, "publish_create.json"),
		Token:      "test-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now },
	})
	if err != nil || createRes.Status != "PR_CREATED" || createRes.Action != "created" || createRes.PRNumber != 301 {
		t.Fatalf("unexpected create publish: %+v err=%v", createRes, err)
	}
	if srv.branchHeadSHA(ManagedAdmissionBranch) != createRes.HeadSHA {
		t.Fatalf("bare repo branch SHA mismatch: got %s want %s", srv.branchHeadSHA(ManagedAdmissionBranch), createRes.HeadSHA)
	}

	// Verify state-sync diff detects change and state-sync push pushes to bare state branch.
	var diffBuf bytes.Buffer
	if err := RunStateDiff(stateBeforeDir, stateDir, &diffBuf); err != nil {
		t.Fatal(err)
	}
	var diffRes StateDiffResult
	if err := json.Unmarshal(diffBuf.Bytes(), &diffRes); err != nil || !diffRes.StateChanged {
		t.Fatalf("expected state_changed=true, got %s err=%v", diffBuf.String(), err)
	}
	if err := RunStateSync(StateSyncOptions{
		Mode:         "push",
		Repo:         "SpeedeMiner/Geoip-ru-server",
		Branch:       "v42-maintenance-state",
		StateDir:     stateDir,
		Workflow:     "v42-daily-maintenance",
		RemoteURL:    bareDir,
		NoRetryDelay: true,
	}); err != nil {
		t.Fatalf("state-sync push failed: %v", err)
	}

	// C. Update existing PR when a second candidate is added on the same base SHA.
	stAfterCreate, _ := readJSONMap(statePath)
	cands := stAfterCreate["candidates"].(map[string]any)
	cands["64513"] = makeAdmissionStateCandidate(64513, now.Add(-30*time.Minute), "Beta Cloud", "Beta", "LOCAL_CLOUD", []string{"203.0.113.0/24"}, nil, 256)
	if err := writeJSON(statePath, stAfterCreate); err != nil {
		t.Fatal(err)
	}
	if err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath:      statePath,
		DataDir:        dataDir,
		CompanyTXTPath: companyTXT,
		BaseSHA:        baseSHA,
		OutPath:        planPath,
		Now:            func() time.Time { return now.Add(5 * time.Minute) },
	}); err != nil {
		t.Fatal(err)
	}
	updateRes, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "admission",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		Token:      "test-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now.Add(5 * time.Minute) },
	})
	if err != nil || updateRes.Status != "PR_CREATED" || updateRes.Action != "updated" || updateRes.PRNumber != 301 || srv.updateCalls != 1 {
		t.Fatalf("unexpected update publish: %+v err=%v updateCalls=%d", updateRes, err, srv.updateCalls)
	}

	// D. Active PR lock when foreign author owns the open managed PR.
	srv.mu.Lock()
	srv.prs[301]["user"] = map[string]any{"login": "untrusted-user"}
	srv.mu.Unlock()
	lockRes, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "admission",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		Token:      "test-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now.Add(10 * time.Minute) },
	})
	if err != nil || lockRes.Status != "LOCKED" || !strings.HasPrefix(lockRes.Reason, "foreign_pr_detected") {
		t.Fatalf("expected LOCKED for foreign PR, got %+v err=%v", lockRes, err)
	}

	// E. Auth-blocked on 401 preflight.
	srv.mu.Lock()
	srv.prs = map[int]map[string]any{}
	srv.tokenStatus = http.StatusUnauthorized
	srv.mu.Unlock()
	authRes, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "admission",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		Token:      "expired-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now.Add(15 * time.Minute) },
	})
	if err != nil || authRes.Status != "BLOCKED_AUTHORIZATION" {
		t.Fatalf("expected BLOCKED_AUTHORIZATION, got %+v err=%v", authRes, err)
	}

	// F. Rollback on PR create failure (HTTP 422): candidate must not remain stuck in ADMISSION_PLANNED.
	srv.mu.Lock()
	srv.tokenStatus = http.StatusOK
	srv.createErr = http.StatusUnprocessableEntity
	srv.mu.Unlock()
	failRes, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "admission",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		Token:      "test-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now.Add(20 * time.Minute) },
	})
	if err != nil || failRes.Status != "PR_CREATE_FAILED" {
		t.Fatalf("expected PR_CREATE_FAILED, got %+v err=%v", failRes, err)
	}
	stAfterRollback, _ := readJSONMap(statePath)
	planDoc, _ := readJSONMap(planPath)
	batchID := researchText(planDoc["batch_id"])
	batch := stAfterRollback["admission_batches"].(map[string]any)[batchID].(map[string]any)
	if batch["status"] != "PUSH_OR_PR_FAILED" {
		t.Fatalf("expected batch status PUSH_OR_PR_FAILED after rollback, got %v", batch["status"])
	}
	cand64513 := stAfterRollback["candidates"].(map[string]any)["64513"].(map[string]any)
	if cand64513["lifecycle_status"] != "AUTO_APPROVED" && cand64513["lifecycle_status"] != "RECHECK_PENDING" {
		t.Fatalf("candidate 64513 stuck after rollback: %v", cand64513["lifecycle_status"])
	}

	// G. Redirect must never be followed (no writer credential leak).
	srv.mu.Lock()
	srv.createErr = 0
	srv.redirect = true
	srv.mu.Unlock()
	tr := NewGitHubPRTransport("secret-writer-token", srv.server.URL)
	if _, err := tr.PreflightToken("SpeedeMiner/Geoip-ru-server"); err == nil {
		t.Fatal("expected error on 302 redirect, got nil")
	}
}

func TestManagedPRPublish_MaintenanceAndForbidAddASN(t *testing.T) {
	repoDir, bareDir, dataDir, _, baseSHA := setupAdmissionFixtureRepo(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	srv := newMockGitHubPRServer(t, bareDir, baseSHA)

	workDir := t.TempDir()
	statePath := filepath.Join(workDir, "v42-maintenance-actions-state.json")
	planPath := filepath.Join(workDir, "maintenance_plan.json")

	// 1. Maintenance plan containing ADD_ASN must be strictly rejected.
	badPlan := map[string]any{
		"has_changes":          true,
		"batch_id":             "mnt-20261215T120000Z-abcdef123456",
		"evidence_fingerprint": strings.Repeat("a", 64),
		"base_sha":             baseSHA,
		"selected_actions":     []any{map[string]any{"action_id": "act-1", "action_type": "ADD_ASN"}},
		"updated_contents":     map[string]any{policyPlanFile: "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\n"},
	}
	if err := writeJSON(planPath, badPlan); err != nil {
		t.Fatal(err)
	}
	if _, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "maintenance",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		Token:      "test-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now },
	}); err == nil || !strings.Contains(err.Error(), "ADD_ASN") {
		t.Fatalf("expected ADD_ASN rejection, got %v", err)
	}

	// 2. Valid maintenance plan (RECLASSIFY_POLICY_CLASS) opens PR on auto/v42-maintenance-actions.
	updatedPol := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64496\tSHARED_INFRA\tExisting\tShared hosting\n"
	goodPlan := map[string]any{
		"has_changes":          true,
		"batch_id":             "mnt-20261215T120000Z-abcdef123456",
		"evidence_fingerprint": strings.Repeat("b", 64),
		"rules_version":        planningRules,
		"base_sha":             baseSHA,
		"touched_files":        []any{".github/data/" + policyPlanFile},
		"selected_action_ids":  []any{"act-reclass-1"},
		"selected_actions":     []any{map[string]any{"action_id": "act-reclass-1", "action_type": "RECLASSIFY_POLICY_CLASS"}},
		"updated_contents":     map[string]any{policyPlanFile: updatedPol},
	}
	if err := writeJSON(planPath, goodPlan); err != nil {
		t.Fatal(err)
	}
	pubRes, err := RunManagedPRPublish(ManagedPRPublishOptions{
		Kind:       "maintenance",
		Repo:       "SpeedeMiner/Geoip-ru-server",
		RepoDir:    repoDir,
		DataDir:    dataDir,
		StatePath:  statePath,
		PlanPath:   planPath,
		Token:      "test-token",
		APIBaseURL: srv.server.URL,
		RemoteURL:  bareDir,
		Now:        func() time.Time { return now },
	})
	if err != nil || pubRes.Status != "PR_CREATED" || pubRes.Action != "created" || pubRes.PRNumber != 301 {
		t.Fatalf("unexpected maintenance publish: %+v err=%v", pubRes, err)
	}
	if srv.branchHeadSHA(ManagedMaintenanceBranch) != pubRes.HeadSHA {
		t.Fatalf("maintenance branch SHA mismatch")
	}

	// 3. Reconcile maintenance state via mock HTTP server.
	recOut := filepath.Join(workDir, "reconcile_maintenance.json")
	if err := RunAdmissionPRReconcileWithOptions(ManagedPRReconcileOptions{
		Mode:          "reconcile-maintenance",
		Repo:          "SpeedeMiner/Geoip-ru-server",
		StatePath:     statePath,
		MainSHA:       baseSHA,
		HasValidToken: true,
		OutPath:       recOut,
		Token:         "test-token",
		APIBaseURL:    srv.server.URL,
		RepoDir:       repoDir,
		Now:           func() time.Time { return now.Add(time.Minute) },
	}); err != nil {
		t.Fatalf("reconcile-maintenance failed: %v", err)
	}
	recDoc, _ := readJSONMap(recOut)
	if recDoc["active_pr_locked"] != true {
		t.Fatalf("expected active_pr_locked=true during CI_PENDING, got %+v", recDoc)
	}
}
