package ciguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWorkflowCarriesSplitPlaintextAssets(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(raw)
	for _, name := range []string{"geoip_RU_v4.txt", "geoip_RU_v4.txt.sha256sum", "geoip_RU_v6.txt", "geoip_RU_v6.txt.sha256sum"} {
		if !strings.Contains(workflow, "            "+name+"\n") {
			t.Errorf("assembled candidate artifact omits %s", name)
		}
	}
	if !strings.Contains(workflow, "sha256sum -c geoip_RU.dat.sha256sum geoip_RU.srs.sha256sum geoip_PRIVATE.srs.sha256sum geoip_RU.mrs.sha256sum geoip_RU.txt.sha256sum geoip_RU_v4.txt.sha256sum geoip_RU_v6.txt.sha256sum") {
		t.Fatal("production build does not validate split plaintext checksum sidecars")
	}
}

func TestOrderContractT30(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	_, rest, ok := strings.Cut(wf, "  candidate:\n")
	if !ok {
		t.Fatal("missing candidate job")
	}
	candidate, _, ok := strings.Cut(rest, "  pr-baseline:\n")
	if !ok {
		t.Fatal("missing pr-baseline job")
	}
	bindIdx := strings.Index(candidate, "--bind-health")
	manIdx := strings.Index(candidate, "release-manifest create")
	revIdx := strings.Index(candidate, "report corporate-review")
	if revIdx < 0 {
		revIdx = strings.Index(candidate, "v41_corporate_review_report.py")
	}
	uploadIdx := strings.Index(candidate, "Upload v41 validated build artifact")
	if bindIdx < 0 || manIdx <= bindIdx || revIdx <= bindIdx || uploadIdx <= manIdx {
		t.Fatalf("T30 ordering violated: bind=%d man=%d rev=%d upload=%d", bindIdx, manIdx, revIdx, uploadIdx)
	}

	_, pRest, ok := strings.Cut(wf, "  publish-preflight:")
	if !ok {
		t.Fatal("missing publish-preflight job")
	}
	staging, _, ok := strings.Cut(pRest, "  publish:")
	if !ok {
		t.Fatal("missing publish job")
	}
	if strings.Index(staging, "--check-health") >= strings.Index(staging, "--check-only") {
		t.Fatal("staging must run --check-health before --check-only")
	}
	candScript, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "verify_v41_publication_candidate.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(candScript), `if [[ "$stage" == publish || "$pr_preflight" == true ]]; then`) ||
		!strings.Contains(string(candScript), "validate reviewed-ipv6") ||
		!strings.Contains(string(candScript), `--normalized "${NORMALIZED_DIR:-normalized}"`) {
		t.Fatal("fresh publication and passive preflight must share the profile-bound reviewed admission verifier")
	}
	if strings.Contains(string(candScript), "--report-only") {
		t.Fatal("verify_v41_publication_candidate.sh must never pass --report-only")
	}
}

func TestPublishStepOrderingAndAggregateGates(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	_, pubRest, _ := strings.Cut(wf, "\n  publish:\n")
	steps := strings.Split(pubRest, "\n      - name: ")
	names := []string{
		"publish_v41_git_refs.sh",
		"publish_v41_snapshot_release.sh",
		"promote_v41_release.sh",
		"pubgen reconcile-rolling --body-file",
	}
	prev := -1
	for i, name := range names {
		idx := -1
		for j, s := range steps {
			if strings.Contains(s, name) {
				idx = j
				break
			}
		}
		if idx <= prev {
			t.Fatalf("publish step %q out of order: idx=%d prev=%d", name, idx, prev)
		}
		if i < len(names)-1 {
			if regexp.MustCompile(`(?m)^\s+(if|continue-on-error):`).MatchString(steps[idx]) {
				t.Fatalf("critical publish step %q must not have if/continue-on-error", name)
			}
		} else if !strings.Contains(steps[idx], "if: steps.rolling_state.outputs.verified != 'true'") {
			t.Fatal("rolling release publish step must be gated by rolling_state.outputs.verified != 'true'")
		}
		prev = idx
	}

	_, buildRest, _ := strings.Cut(wf, "\n  build:\n")
	build, _, _ := strings.Cut(buildRest, "\n  tests:")
	for _, gate := range []string{"changes", "assemble", "candidate", "tests", "pr-baseline", "pr-evidence", "offline-replay"} {
		if !strings.Contains(build, "require_success "+gate) {
			t.Errorf("build job missing require_success %s", gate)
		}
	}
}

func TestV41PullRequestsUseLintForRaceTests(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf, err := ParseWorkflow("geoip-v41.yml", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	tests := wf.Jobs["tests"]
	if tests == nil || !strings.Contains(tests.If, "github.event_name != 'pull_request'") ||
		!strings.Contains(tests.If, "github.event_name != 'schedule'") {
		t.Fatalf("v41 tests job must skip pull requests and redundant schedules: %#v", tests)
	}
	build := wf.Jobs["build"]
	if build == nil || !strings.Contains(build.Steps[0].Run, "TESTS_RESULT") ||
		!strings.Contains(build.Steps[0].Run, "GITHUB_EVENT_NAME\" == pull_request || \"$GITHUB_EVENT_NAME\" == schedule") {
		t.Fatal("build must accept skipped tests only on pull requests and redundant schedules")
	}
	lintRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41-lint.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseWorkflow("geoip-v41-lint.yml", string(lintRaw)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lintRaw), "go test -mod=readonly -race -count=1 ./internal/... ./cmd/...") ||
		!strings.Contains(string(lintRaw), `git diff --name-only HEAD^1 HEAD`) ||
		!strings.Contains(string(lintRaw), "go_changed == 'true'") {
		t.Fatal("required lint job must scope the full race suite to Go changes")
	}
}

func TestV41PushPathFilterAndProductionJobGates(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "\r") {
		t.Fatal("workflow must use LF line endings")
	}
	wf, err := ParseWorkflow("geoip-v41.yml", text)
	if err != nil {
		t.Fatal(err)
	}
	changes := wf.Jobs["changes"]
	if changes == nil {
		t.Fatal("missing changes job")
	}
	var filter string
	checkoutsBeforeFilter := 0
	for _, step := range changes.Steps {
		if step.ID == "filter" {
			filter = step.Run
			break
		}
		if strings.HasPrefix(step.Uses, "actions/checkout@") {
			checkoutsBeforeFilter++
			if step.With["fetch-depth"] != "0" || step.With["filter"] != "blob:none" {
				t.Errorf("changes checkout before filter must retain full commit history with blob filtering; with=%v", step.With)
			}
		}
	}
	if checkoutsBeforeFilter != 1 {
		t.Errorf("changes must not overwrite checkout history before filter; found %d checkouts", checkoutsBeforeFilter)
	}
	for _, required := range []string{
		`"$EVENT_NAME" == schedule || "$EVENT_NAME" == workflow_dispatch || -n "$PENDING_SHA"`,
		`git diff --name-only "origin/${base_ref}...HEAD"`,
		`git diff --name-only "$BEFORE...$PUSH_SHA"`,
		`git fetch --no-tags --filter=blob:none origin "$BEFORE" || true`,
		"git merge-base --is-ancestor",
		"internal/policy/**", "internal/replay/**", "internal/gate/**", "internal/emit/**",
		"internal/bgpindex/**", "internal/ipset/**", "internal/sourcehealth/**", "internal/upstream/**",
		"internal/pubgen/**", "internal/fileutil/**", "internal/geoipproto/**", "cmd/geoip-ctl/**",
		".github/data/geoip_RU_company_*", ".github/data/v41-*", ".github/data/v42-verified-service-overlay.tsv",
		".github/data/v42-temporary-hold-policy.json", ".github/scripts/*",
	} {
		if !strings.Contains(filter, required) {
			t.Errorf("changes filter missing %q", required)
		}
	}
	for _, irrelevant := range []string{"internal/cas/**", "internal/maint/**", "README.md", "AGENTS.md", "docs/**", ".github/workflows/v42-*.yml"} {
		if strings.Contains(filter, irrelevant) {
			t.Errorf("push path filter must not include irrelevant path %q", irrelevant)
		}
	}
	// Execute the actual filter with a controlled git diff, including mixed changes.
	dir := t.TempDir()
	git := "#!/bin/bash\nif [[ $1 == diff ]]; then printf '%s\\n' \"$TEST_CHANGED\"; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(git), 0755); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ event, files, pending, want string }{
		{"push", "internal/policy/example_test.go", "", "false"},
		{"push", "cmd/geoip-ctl/example_test.go", "", "false"},
		{"push", "internal/ciguard/example.go", "", "false"},
		{"push", "internal/audit/example.go", "", "false"},
		{"push", "internal/policy/example_test.go\ninternal/emit/output.go", "", "true"},
		{"push", "internal/policy/example_test.go", "pending", "true"},
		{"pull_request", "internal/policy/example_test.go", "", "true"},
		{"pull_request", "cmd/geoip-ctl/example_test.go", "", "true"},
	}
	for _, path := range []string{"internal/policy/a.go", "internal/replay/a.go", "internal/emit/a.go", "internal/ipset/a.go", "internal/bgpindex/a.go", "internal/gate/a.go", "internal/sourcehealth/a.go", "internal/pubgen/a.go", "cmd/geoip-ctl/main.go", ".github/data/v41-a.tsv", ".github/scripts/a.sh", "go.mod", "go.sum", "geoip_RU_company_asns.txt"} {
		cases = append(cases, struct{ event, files, pending, want string }{"push", path, "", "true"})
	}
	for _, tc := range cases {
		t.Run(tc.event+"/"+strings.ReplaceAll(tc.files, "\n", "+")+"/"+tc.pending, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "output")
			cmd := exec.Command("bash", "-c", filter)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "EVENT_NAME="+tc.event, "TEST_CHANGED="+tc.files, "PENDING_SHA="+tc.pending, "BEFORE=old", "PUSH_SHA=new", "GITHUB_REF=refs/heads/main", "GITHUB_BASE_REF=main", "GITHUB_OUTPUT="+out)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("filter: %v: %s", err, b)
			}
			b, err := os.ReadFile(out)
			if err != nil || string(b) != "relevant="+tc.want+"\n" {
				t.Fatalf("output %q, err=%v; want %s", b, err, tc.want)
			}
		})
	}
	for _, name := range []string{"tests", "assemble", "candidate", "build", "publish", "dispatch-cas", "dispatch-health"} {
		job := wf.Jobs[name]
		if job == nil || !strings.Contains(job.If, "github.event_name == 'push'") ||
			!strings.Contains(job.If, "needs.changes.outputs.relevant != 'true'") ||
			!strings.Contains(job.If, "needs.changes.outputs.pending_sha == ''") {
			t.Errorf("%s must skip irrelevant pushes unless publication is pending; if=%q", name, job.If)
		}
	}
}

func TestRollingWriteProbeAndNonForceTagPush(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	_, probeRest, _ := strings.Cut(wf, "      - name: Check whether rolling assets already match the generation")
	probe, _, _ := strings.Cut(probeRest, "      - name: Publish GitHub Release")
	if !strings.Contains(probe, "verify-rolling-inventory") || strings.Contains(probe, "verify_v41_rolling_release.sh") || !strings.Contains(probe, "refs/heads/release") {
		t.Fatal("rolling write probe must use verify-rolling-inventory, not public redirect")
	}
	gitRefs, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "publish_v41_git_refs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gitRefs), `--force-with-lease="$tag_ref`) || strings.Contains(string(gitRefs), "push --force ") {
		t.Fatal("snapshot tag push must never force-update")
	}
	if !strings.Contains(string(gitRefs), `refspecs+=("$target:$tag_ref")`) || !strings.Contains(string(gitRefs), `leases=(--force-with-lease="$pending_ref:")`) {
		t.Fatal("publish_v41_git_refs.sh missing atomic non-force tag refspec or pending lease")
	}
	promote, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "promote_v41_release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(promote), `--force-with-lease="refs/heads/release:$PREVIOUS_RELEASE_SHA"`) {
		t.Fatal("promote_v41_release.sh missing release branch CAS lease")
	}
}

func TestAuditWorkflowNoBranchSwitches(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wfText := string(raw)
	for _, tok := range []string{"github.head_ref", "GITHUB_HEAD_REF", "post72-replay", "publication607-replay"} {
		if strings.Contains(wfText, tok) {
			t.Errorf("geoip-v41.yml must not contain %q", tok)
		}
	}
	wf, err := ParseWorkflow("geoip-v41.yml", wfText)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"Build DIRECT GeoIP with Go v42",
		"Validate pipeline inputs and DIRECT protobuf",
		"Validate overlay and enforce current-build v41 hard/DIRECT policy before release publication (parallel)",
		"Compile and verify sing-box and RU-only mihomo rule-sets from the Full DAT",
	} {
		found := false
		for _, s := range wf.Jobs["assemble"].Steps {
			if s.Name == name {
				found = true
				if s.ContinueErr {
					t.Errorf("required assemble step %q must not have continue-on-error", name)
				}
				break
			}
		}
		if !found {
			t.Errorf("missing required assemble step %q", name)
		}
	}
	for _, s := range wf.Jobs["assemble"].Steps {
		if s.Name != "Validate overlay and enforce current-build v41 hard/DIRECT policy before release publication (parallel)" {
			continue
		}
		for _, required := range []string{
			`"$GEOIP_CTL" validate pre-publish`,
			`--geoip "$V41_OUTPUT_FILE"`,
			`--reference "$V41_OUTPUT_FILE"`,
			`--telegram-feed "$TELEGRAM_OFFICIAL_INPUT"`,
			`--quality "$V41_QUALITY_REPORT"`,
			`grep -q '^PRE_PUBLICATION_V41_HARD_POLICY_GATE$' "$V41_QUALITY_REPORT"`,
		} {
			if !strings.Contains(s.Run, required) {
				t.Errorf("pre-publication step missing %q", required)
			}
		}
	}
}
