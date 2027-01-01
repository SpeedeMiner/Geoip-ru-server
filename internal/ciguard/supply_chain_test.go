package ciguard

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
)

var (
	allowedActions = map[string]struct{}{
		"actions/checkout":            {},
		"actions/cache":               {},
		"actions/cache/restore":       {},
		"actions/cache/save":          {},
		"actions/upload-artifact":     {},
		"actions/download-artifact":   {},
		"softprops/action-gh-release": {},
	}

	toolPins = map[string]struct{}{
		"sing-box": {}, "mihomo": {}, "xray": {}, "go-sdk": {},
	}

	writeScopes = map[string]map[string]string{
		"v42-dependabot-automerge.yml/automerge":              {"contents": "write", "pull-requests": "write"},
		"locked-inputs-cas.yml/seed":                          {"contents": "write"},
		"geoip-v41.yml/publish":                               {"contents": "write", "actions": "read"},
		"geoip-v41.yml/dispatch-cas":                          {"actions": "write"},
		"geoip-v41.yml/dispatch-health":                       {"actions": "write"},
		"geoip-v41.yml/repair-generation":                     {"contents": "write", "actions": "read"},
		"v42-daily-maintenance.yml/persist-managed-state":     {"contents": "write"},
		"v42-production-health.yml/recover-health":            {"contents": "read", "actions": "write", "issues": "read"},
		"v42-production-health.yml/alert-health":              {"contents": "read", "issues": "write"},
		"v42-production-health.yml/persist-health-state":      {"contents": "write"},
		"v42-quality-audit.yml/persist-quality-state":         {"contents": "write"},
		"v42-quality-audit.yml/alert-quality":                 {"contents": "read", "issues": "write"},
		"v42-fuzz-ipset.yml/alert-fuzz-failure":               {"contents": "read", "issues": "write"},
		"v42-daily-maintenance.yml/alert-maintenance-failure": {"contents": "read", "issues": "write"},
		"v42-toolchain-update.yml/alert-toolchain-failure":    {"contents": "read", "issues": "write"},
	}

	sha1HexRe        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	versionCommentRe = regexp.MustCompile(`^# v\d+(\.\d+)*$`)
	pipInstRe        = regexp.MustCompile(`\bpip\s+install\b`)
	uncheckedRe      = regexp.MustCompile(`\bgo\s+install\b.*@latest\b|\bcurl\b.*\|\s*(?:sudo\s+)?(?:ba)?sh\b`)
	toolPinRe        = regexp.MustCompile(`(?m)^\s+([a-z-]+)\) v41_fetch_compiler '(https://[^']+)' "\$archive" '([0-9a-f]{64})' ;;$`)
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

type actionPin struct {
	sha     string
	comment string
}

func actionGroup(action string) string {
	if action == "actions/cache/restore" || action == "actions/cache/save" {
		return "actions/cache"
	}
	return action
}

func validateWorkflow(name, src string) error {
	return validateWorkflowWithPins(name, src, map[string]actionPin{})
}

func validateWorkflowWithPins(name, src string, seen map[string]actionPin) error {
	wf, err := ParseWorkflow(name, src)
	if err != nil {
		return err
	}
	if !wf.HasPerms || !(len(wf.Permissions) == 0 || (len(wf.Permissions) == 1 && wf.Permissions["contents"] == "read")) {
		return fmt.Errorf("%s: non-minimal or missing workflow permissions: %v", name, wf.Permissions)
	}
	for jName, job := range wf.Jobs {
		if !job.HasPerms {
			return fmt.Errorf("%s/%s: missing explicit job permissions", name, jName)
		}
		for _, v := range job.Permissions {
			if v != "none" && v != "read" && v != "write" {
				return fmt.Errorf("%s/%s: invalid permission value %q", name, jName, v)
			}
		}
		key := name + "/" + jName
		if want, ok := writeScopes[key]; ok {
			if !maps.Equal(job.Permissions, want) {
				return fmt.Errorf("%s: unexpected writer scopes: got %v want %v", key, job.Permissions, want)
			}
		} else {
			for _, v := range job.Permissions {
				if v == "write" {
					return fmt.Errorf("%s: unexpected write permission: %v", key, job.Permissions)
				}
			}
		}
	}

	if name == "v42-quality-audit.yml" {
		persist := wf.Jobs["persist-quality-state"]
		if persist == nil || persist.If != "always() && !cancelled() && github.ref == 'refs/heads/main' && needs.quality-audit.result == 'success' && (needs.quality-audit.outputs.state_changed == 'true' || needs.positive-discovery.result == 'success')" ||
			!slices.Equal(persist.Needs, []string{"build-ctl", "quality-audit", "positive-discovery"}) {
			return fmt.Errorf("quality state persistence must retain its main/success/change gates and consume optional discovery: if=%q needs=%v", persist.If, persist.Needs)
		}
		alert := wf.Jobs["alert-quality"]
		if alert == nil || alert.If != "${{ always() && !cancelled() && github.ref == 'refs/heads/main' && needs.quality-audit.result == 'success' && needs.persist-quality-state.result != 'cancelled' }}" {
			return fmt.Errorf("quality alert must run only on main after a successful quality audit")
		}
	}

	if name == "locked-inputs-cas.yml" {
		guard := "github.ref == 'refs/heads/main' && github.repository == 'SpeedeMiner/Geoip-ru-server' && github.event_name == 'workflow_dispatch'"
		writerGuard := guard + " && needs.resolve.outputs.eligible == 'true'"
		if len(wf.Jobs) != 4 || wf.Jobs["build-ctl"] == nil || wf.Jobs["resolve"] == nil || wf.Jobs["seed"] == nil || wf.Jobs["verify"] == nil {
			return fmt.Errorf("CAS workflow must isolate the trusted service writer")
		}
		if wf.Jobs["resolve"].If != guard || wf.Jobs["seed"].If != writerGuard || wf.Jobs["verify"].If != writerGuard {
			return fmt.Errorf("CAS workflow must isolate the trusted service writer")
		}
		for job, dependencies := range map[string][]string{
			"resolve": {"build-ctl"},
			"seed":    {"build-ctl", "resolve"},
			"verify":  {"build-ctl", "resolve", "seed"},
		} {
			got := append([]string(nil), wf.Jobs[job].Needs...)
			sort.Strings(got)
			sort.Strings(dependencies)
			if !slices.Equal(got, dependencies) {
				return fmt.Errorf("CAS job %s has unexpected dependencies: %v", job, got)
			}
		}
		if !maps.Equal(wf.Jobs["build-ctl"].Permissions, map[string]string{"contents": "read"}) ||
			wf.Jobs["build-ctl"].If != guard || len(wf.Jobs["build-ctl"].Needs) != 0 ||
			!maps.Equal(wf.Jobs["resolve"].Permissions, map[string]string{"contents": "read", "actions": "read"}) ||
			!maps.Equal(wf.Jobs["verify"].Permissions, map[string]string{"contents": "read"}) {
			return fmt.Errorf("CAS workflow must isolate the trusted service writer")
		}
		if wf.Jobs["seed"].Concurrency["group"] != "locked-inputs-cas-writer" || wf.Jobs["seed"].Concurrency["cancel-in-progress"] != false {
			return fmt.Errorf("CAS workflow must isolate the trusted service writer")
		}
		for _, j := range wf.Jobs {
			for _, s := range j.Steps {
				if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != "false" {
					return fmt.Errorf("CAS checkout must not persist credentials")
				}
			}
		}
	}

	for _, ref := range wf.UsesRefs {
		if strings.HasPrefix(ref.Value, "./") {
			if !regexp.MustCompile(`^\./\.github/actions/[a-zA-Z0-9_-]+$`).MatchString(ref.Value) {
				return fmt.Errorf("%s:%d: invalid local action %s", name, ref.Line, ref.Value)
			}
			continue
		}
		idx := strings.LastIndexByte(ref.Value, '@')
		if idx < 0 {
			return fmt.Errorf("%s:%d: unpinned action %s", name, ref.Line, ref.Value)
		}
		action, sha := ref.Value[:idx], ref.Value[idx+1:]
		if !sha1HexRe.MatchString(sha) {
			return fmt.Errorf("%s:%d: unpinned action %s", name, ref.Line, ref.Value)
		}
		if _, ok := allowedActions[action]; !ok {
			return fmt.Errorf("%s:%d: unallowed action %s", name, ref.Line, ref.Value)
		}
		if !versionCommentRe.MatchString(ref.Comment) {
			return fmt.Errorf("%s:%d: missing or invalid version comment for %s (got %q)", name, ref.Line, ref.Value, ref.Comment)
		}
		group := actionGroup(action)
		pin := actionPin{sha: sha, comment: ref.Comment}
		if previous, ok := seen[group]; ok && previous != pin {
			return fmt.Errorf("%s:%d: action %s pin drift: got %s %s, want %s %s", name, ref.Line, group, sha, ref.Comment, previous.sha, previous.comment)
		}
		seen[group] = pin
	}

	for _, j := range wf.Jobs {
		for _, s := range j.Steps {
			if strings.Contains(s.Run, "--system-site-packages") {
				return fmt.Errorf("%s: non-isolated venv", name)
			}
			joined := strings.ReplaceAll(s.Run, "\\\n", " ")
			for _, line := range strings.Split(joined, "\n") {
				if pipInstRe.MatchString(line) &&
					!(strings.Contains(line, "--require-hashes") && strings.Contains(line, "--no-deps") && strings.Contains(line, "--only-binary=:all:")) {
					return fmt.Errorf("%s: unlocked pip install", name)
				}
				if uncheckedRe.MatchString(line) {
					return fmt.Errorf("%s: unchecked executable installer", name)
				}
			}
		}
	}
	return nil
}

func TestAllWorkflowsSupplyChain(t *testing.T) {
	root := repoRoot(t)
	paths, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no workflow files found: %v", err)
	}
	sort.Strings(paths)
	seen := map[string]actionPin{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateWorkflowWithPins(filepath.Base(p), string(raw), seen); err != nil {
			t.Errorf("%v", err)
		}
	}
	paths, err = filepath.Glob(filepath.Join(root, ".github", "actions", "*", "action.yml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no local action files found: %v", err)
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		// Reuse workflow validation, including shell checks and the shared pin registry.
		parts := strings.SplitN(string(raw), "  steps:\n", 2)
		if len(parts) != 2 || !strings.Contains(parts[0], "  using: composite\n") {
			t.Errorf("%s: expected composite action steps", p)
			continue
		}
		var body strings.Builder
		body.WriteString("permissions: {}\njobs:\n  action:\n    permissions: {}\n    steps:\n")
		for _, line := range strings.Split(parts[1], "\n") {
			body.WriteString("  " + line + "\n")
		}
		if err := validateWorkflowWithPins(p, body.String(), seen); err != nil {
			t.Error(err)
		}
	}
}

func TestPinnedRuleCompilersAreNotHardcodedOutsideInstaller(t *testing.T) {
	root := repoRoot(t)
	paths := []string{}
	for _, pattern := range []string{
		filepath.Join(root, ".github", "workflows", "*.yml"),
		filepath.Join(root, ".github", "scripts", "*.sh"),
	} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, matches...)
	}
	slices.Sort(paths)
	singBoxPath := regexp.MustCompile(`sing-box-[0-9]+(\.[0-9]+){2}-linux-amd64`)
	mihomoDigest := regexp.MustCompile(`--mihomo-sha256\s+[0-9a-f]{64}`)
	installer := filepath.Join(root, ".github", "scripts", "install_v41_rule_compilers.sh")
	for _, path := range paths {
		if path == installer {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if match := singBoxPath.Find(raw); match != nil {
			t.Errorf("%s: hardcoded sing-box archive path %q", filepath.Base(path), match)
		}
		if match := mihomoDigest.Find(raw); match != nil {
			t.Errorf("%s: hardcoded mihomo binary digest %q", filepath.Base(path), match)
		}
	}
}

func TestNegativeWorkflowCases(t *testing.T) {
	good := "permissions: {}\njobs:\n  test:\n    permissions: {contents: read}\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # v7.0.1\n"
	if err := validateWorkflow("fixture.yml", good); err != nil {
		t.Fatalf("valid fixture failed: %v", err)
	}
	bads := []string{
		strings.Replace(good, "permissions: {}", "permissions: {contents: write}", 1),
		strings.Replace(good, "    permissions: {contents: read}\n", "", 1),
		strings.Replace(good, "contents: read", "contents: write", 1),
		strings.Replace(good, "0123456789abcdef0123456789abcdef01234567", "v7", 1),
		strings.Replace(good, "# v7.0.1", "", 1),
		strings.Replace(good, "# v7.0.1", "# version 7.0.1", 1),
		strings.Replace(good, "actions/checkout", "third-party/action", 1),
		good + "      - run: pip install ruff\n",
		good + "      - run: python -m venv --system-site-packages env\n",
	}
	for i, bad := range bads {
		if err := validateWorkflow("fixture.yml", bad); err == nil {
			t.Errorf("case %d: expected error for bad workflow", i)
		}
	}
}

func TestActionPinDriftAcrossWorkflows(t *testing.T) {
	first := "permissions: {}\njobs:\n  test:\n    permissions: {contents: read}\n    steps:\n      - uses: actions/cache@0123456789abcdef0123456789abcdef01234567 # v6.1.0\n"
	for _, second := range []string{
		strings.Replace(first, "0123456789abcdef0123456789abcdef01234567", "fedcba9876543210fedcba9876543210fedcba98", 1),
		strings.Replace(first, "# v6.1.0", "# v6.2.0", 1),
	} {
		seen := map[string]actionPin{}
		if err := validateWorkflowWithPins("first.yml", first, seen); err != nil {
			t.Fatal(err)
		}
		if err := validateWorkflowWithPins("second.yml", second, seen); err == nil {
			t.Error("expected cross-workflow action pin drift rejection")
		}
	}
}

func TestDependabotAutomergeWorkflowIsHardened(t *testing.T) {
	path := filepath.Join(repoRoot(t), ".github", "workflows", "v42-dependabot-automerge.yml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, want := range []string{
		"workflow_run:",
		"workflows: [\"GeoIP v41 workflow syntax and source lint\"]",
		"types: [completed]",
		"permissions: {contents: read}",
		"github.event.workflow_run.conclusion == 'success'",
		"github.event.workflow_run.actor.login == 'dependabot[bot]'",
		"github.event.workflow_run.event == 'pull_request'",
		"github.event.workflow_run.head_sha",
		"pulls?state=open&base=main&per_page=100",
		"jq -r -n --arg sha \"$EVENT_HEAD_SHA\"",
		".head.sha == $sha and .user.login == \"dependabot[bot]\"",
		"pull_request_target:",
		"jq -r '.user.login'",
		"jq -r '.head.sha'",
		"--match-head-commit",
		"sed '/<details>/,/<\\/details>/d'",
		"bump_re=",
		"from_major=\"${from%%.*}\"",
		"version-update:semver-(patch|minor)",
		"::notice::Major update requires manual review; skipping auto-merge",
		"gh pr merge --repo \"$REPOSITORY\" --auto --squash \"$PR_NUMBER\" --match-head-commit \"$EVENT_HEAD_SHA\"",
	} {
		if want == "pull_request_target:" {
			if strings.Contains(src, want) {
				t.Errorf("workflow must not use %q", want)
			}
			continue
		}
		if !strings.Contains(src, want) {
			t.Errorf("workflow missing required marker %q", want)
		}
	}
	for _, line := range strings.Split(src, "\n") {
		if strings.Contains(line, "jq ") && strings.Contains(line, "--arg") && !strings.Contains(line, " -n ") {
			t.Errorf("jq call using --arg without stdin must use -n: %q", line)
		}
	}
	if strings.Contains(src, "uses: actions/checkout") || strings.Contains(src, "git checkout") || strings.Contains(src, "checkout@") {
		t.Fatal("workflow must not check out or execute PR head code")
	}
	wf, err := ParseWorkflow("v42-dependabot-automerge.yml", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Fatalf("workflow top-level permissions must be contents: read, got %v", wf.Permissions)
	}
	if !strings.Contains(src, "gh pr merge --repo \"$REPOSITORY\" --auto --squash") {
		t.Fatal("workflow must enable squash auto-merge with gh")
	}
}

func TestCASWriterGuard(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "locked-inputs-cas.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if err := validateWorkflow("locked-inputs-cas.yml", src); err != nil {
		t.Fatal(err)
	}
	for _, repl := range [][2]string{
		{"github.event_name == 'workflow_dispatch'", "true"},
		{"github.ref == 'refs/heads/main'", "true"},
		{"github.repository == 'SpeedeMiner/Geoip-ru-server'", "true"},
		{"cancel-in-progress: false", "cancel-in-progress: true"},
		{"persist-credentials: false", "persist-credentials: true"},
		{"contents: read", "contents: write"},
	} {
		bad := strings.Replace(src, repl[0], repl[1], 1)
		if bad == src {
			t.Fatalf("mutation %q did not change source", repl[0])
		}
		if err := validateWorkflow("locked-inputs-cas.yml", bad); err == nil {
			t.Errorf("expected CAS guard rejection for mutation %q", repl[0])
		}
	}
}

func TestCASDispatchBoundary(t *testing.T) {
	root := repoRoot(t)
	prodRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf, err := ParseWorkflow("geoip-v41.yml", string(prodRaw))
	if err != nil {
		t.Fatal(err)
	}
	dispatch := wf.Jobs["dispatch-cas"]
	if dispatch == nil {
		t.Fatal("missing dispatch-cas job")
	}
	if !strings.Contains(dispatch.If, "needs.publish.result == 'success'") ||
		!strings.Contains(dispatch.If, "needs.changes.outputs.relevant != 'true'") ||
		!strings.Contains(dispatch.If, "needs.changes.outputs.pending_sha == ''") ||
		!slices.Contains(dispatch.Needs, "changes") || !dispatch.ContinueErr ||
		!maps.Equal(dispatch.Permissions, map[string]string{"actions": "write"}) {
		t.Fatalf("unexpected dispatch-cas boundary: if=%q continue=%v perms=%v", dispatch.If, dispatch.ContinueErr, dispatch.Permissions)
	}
	if wf.Jobs["publish"].Outputs["generation_verified"] != "${{ steps.complete_generation.outcome == 'success' }}" {
		t.Fatal("publish generation_verified output mismatch")
	}
}

func TestHealthDispatchBoundary(t *testing.T) {
	root := repoRoot(t)
	prodRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf, err := ParseWorkflow("geoip-v41.yml", string(prodRaw))
	if err != nil {
		t.Fatal(err)
	}
	dispatch := wf.Jobs["dispatch-health"]
	if dispatch == nil {
		t.Fatal("missing dispatch-health job")
	}
	if !strings.Contains(dispatch.If, "github.ref == 'refs/heads/main'") ||
		!strings.Contains(dispatch.If, "github.event_name != 'pull_request'") ||
		!strings.Contains(dispatch.If, "needs.publish.result == 'success'") ||
		!strings.Contains(dispatch.If, "needs.publish.result == 'failure'") ||
		!strings.Contains(dispatch.If, "needs.build.result == 'failure'") ||
		!slices.Contains(dispatch.Needs, "changes") || !slices.Contains(dispatch.Needs, "build") ||
		!slices.Contains(dispatch.Needs, "publish") || !dispatch.ContinueErr ||
		!maps.Equal(dispatch.Permissions, map[string]string{"actions": "write"}) {
		t.Fatalf("unexpected dispatch-health boundary: if=%q needs=%v continue=%v perms=%v", dispatch.If, dispatch.Needs, dispatch.ContinueErr, dispatch.Permissions)
	}
}

func TestReleaseArchiveRegistry(t *testing.T) {
	root := repoRoot(t)
	installer := filepath.Join(root, ".github", "scripts", "install_v41_rule_compilers.sh")
	raw, err := os.ReadFile(installer)
	if err != nil {
		t.Fatal(err)
	}
	matches := toolPinRe.FindAllStringSubmatch(string(raw), -1)
	if len(matches) != len(toolPins) {
		t.Fatalf("expected %d tool pins, got %d", len(toolPins), len(matches))
	}
	got := map[string]struct{}{}
	for _, m := range matches {
		if !strings.Contains(m[2], "/releases/download/") || strings.Contains(m[2], "/latest/") {
			t.Errorf("tool %s URL not pinned to immutable release: %s", m[1], m[2])
		}
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(m[3]) {
			t.Errorf("tool %s has invalid pinned SHA-256: %s", m[1], m[3])
		}
		got[m[1]] = struct{}{}
	}
	if !maps.Equal(got, toolPins) {
		t.Fatalf("tool pin registry mismatch: got %v want %v", got, toolPins)
	}
	if runtime.GOOS != "windows" {
		if out, err := exec.Command("bash", "-n", installer).CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v: %s", installer, err, string(out))
		}
	}
}

func TestCDNWorkflowsOrderingAndReleaseNotes(t *testing.T) {
	root := repoRoot(t)
	prodRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "geoip-v41.yml"))
	if err != nil {
		t.Fatal(err)
	}
	prod, err := ParseWorkflow("geoip-v41.yml", string(prodRaw))
	if err != nil {
		t.Fatal(err)
	}
	if prod.Jobs["repair-generation"] == nil {
		t.Fatal("production workflow must retain its guarded CDN repair-generation job")
	}
	pub := prod.Jobs["publish"]
	shipIdx, cdnIdx := -1, -1
	var rollingIdxs []int
	for i, s := range pub.Steps {
		if s.Name == "Publish GitHub Release" {
			shipIdx = i
		}
		if s.ID == "cdn_ref" {
			cdnIdx = i
		}
		if strings.HasSuffix(strings.TrimSpace(s.Run), "/verify_v41_rolling_release.sh") {
			rollingIdxs = append(rollingIdxs, i)
		}
	}
	if shipIdx < 0 || cdnIdx <= shipIdx || pub.Steps[cdnIdx].ContinueErr ||
		strings.TrimSpace(pub.Steps[cdnIdx].Run) != "bash ../.github/scripts/deliver_v41_cdn.sh" {
		t.Fatalf("CDN delivery ordering invalid: ship=%d cdn=%d", shipIdx, cdnIdx)
	}
	for _, rIdx := range rollingIdxs {
		if rIdx <= shipIdx || rIdx >= cdnIdx {
			t.Fatalf("Full rolling release read-back (%d) must occur between ship (%d) and cdn (%d)", rIdx, shipIdx, cdnIdx)
		}
	}
	if pub.Steps[cdnIdx].Env["SNAPSHOT_SHA"] != "${{ steps.snapshot_ref.outputs.snapshot_sha }}" ||
		pub.Steps[cdnIdx].Env["V41_CDN_FALLBACK_TAG"] != "${{ steps.snapshot_ref.outputs.snapshot }}" {
		t.Fatal("Production CDN must verify exact snapshot SHA and versioned fallback")
	}

	// Verify docs/V41_ROLLING_RELEASE_NOTES.md hides nothing and advertises only V41_CDN_FILES.
	cdnFilesRaw, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "v41_cdn_files.sh"))
	if err != nil {
		t.Fatal(err)
	}
	notesRaw, err := os.ReadFile(filepath.Join(root, "docs", "V41_ROLLING_RELEASE_NOTES.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`https://cdn\.jsdelivr\.net/gh/SpeedeMiner/Geoip-ru-server@cdn/([A-Za-z0-9_.-]+)`).FindAllStringSubmatch(string(notesRaw), -1) {
		if !strings.Contains(string(cdnFilesRaw), m[1]) {
			t.Errorf("release notes advertises non-CDN file %q", m[1])
		}
	}
}

func TestManagedWriterBoundaries(t *testing.T) {
	root := repoRoot(t)
	for _, tc := range []struct {
		wf      string
		compute string
	}{
		{"v42-daily-maintenance.yml", "daily-maintenance"},
	} {
		raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", tc.wf))
		if err != nil {
			t.Fatal(err)
		}
		wf, err := ParseWorkflow(tc.wf, string(raw))
		if err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(wf.Jobs[tc.compute].Permissions, map[string]string{"contents": "read", "pull-requests": "read"}) {
			t.Errorf("%s/%s: unexpected permissions %v", tc.wf, tc.compute, wf.Jobs[tc.compute].Permissions)
		}
		if !maps.Equal(wf.Jobs["publish-managed-pr"].Permissions, map[string]string{"contents": "read"}) {
			t.Errorf("%s/publish-managed-pr: unexpected permissions", tc.wf)
		}
		if !maps.Equal(wf.Jobs["publish-admission-pr"].Permissions, map[string]string{"contents": "read"}) {
			t.Errorf("%s/publish-admission-pr: unexpected permissions", tc.wf)
		}
		if tc.wf == "v42-daily-maintenance.yml" && !maps.Equal(wf.Jobs["publish-review-after-pr"].Permissions, map[string]string{"contents": "read"}) {
			t.Errorf("%s/publish-review-after-pr: unexpected permissions %v", tc.wf, wf.Jobs["publish-review-after-pr"].Permissions)
		}
		if !maps.Equal(wf.Jobs["persist-managed-state"].Permissions, map[string]string{"contents": "write"}) {
			t.Errorf("%s/persist-managed-state: unexpected permissions", tc.wf)
		}
	}

	// Quality audit writer boundary
	qRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-quality-audit.yml"))
	if err != nil {
		t.Fatal(err)
	}
	qwf, err := ParseWorkflow("v42-quality-audit.yml", string(qRaw))
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(qwf.Jobs["quality-audit"].Permissions, map[string]string{"contents": "read", "actions": "read"}) ||
		!maps.Equal(qwf.Jobs["persist-quality-state"].Permissions, map[string]string{"contents": "write"}) {
		t.Fatal("v42-quality-audit.yml writer boundary mismatch")
	}

	// Production health writer boundary
	hRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-production-health.yml"))
	if err != nil {
		t.Fatal(err)
	}
	hwf, err := ParseWorkflow("v42-production-health.yml", string(hRaw))
	if err != nil {
		t.Fatal(err)
	}
	hSrc := string(hRaw)
	if strings.Contains(hSrc, "workflow_run:") ||
		!strings.Contains(hSrc, "schedule:\n    - cron: '30 4 * * *'") ||
		!strings.Contains(hSrc, "workflow_dispatch:") ||
		strings.Contains(hSrc, "github.event_name != 'workflow_run'") ||
		!strings.Contains(hSrc, "github.ref == 'refs/heads/main'") {
		t.Fatal("v42-production-health.yml must retain its daily watchdog and workflow_dispatch without a workflow_run trigger")
	}
	if !maps.Equal(hwf.Jobs["health-check"].Permissions, map[string]string{"contents": "read", "actions": "read", "issues": "read"}) ||
		!maps.Equal(hwf.Jobs["recover-health"].Permissions, map[string]string{"contents": "read", "actions": "write", "issues": "read"}) ||
		!maps.Equal(hwf.Jobs["alert-health"].Permissions, map[string]string{"contents": "read", "issues": "write"}) ||
		!maps.Equal(hwf.Jobs["persist-health-state"].Permissions, map[string]string{"contents": "write"}) {
		t.Fatal("v42-production-health.yml writer boundary mismatch")
	}
}

func TestCDNInventoryAllowsExistingPrePlaintextTree(t *testing.T) {
	root := repoRoot(t)
	filesRaw, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "v41_cdn_files.sh"))
	if err != nil {
		t.Fatal(err)
	}
	branchRaw, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "publish_v41_cdn_branch.sh"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"geoip_PRIVATE.srs", "geoip_RU.dat", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum", "geoip_RU.srs"}
	arrayRE := regexp.MustCompile(`(?m)^readonly -a V41_PRE_PLAINTEXT_CDN_FILES=\(([^)]*)\)$`)
	match := arrayRE.FindSubmatch(filesRaw)
	if len(match) != 2 {
		t.Fatal("missing explicit pre-plaintext CDN inventory")
	}
	if got := strings.Fields(string(match[1])); !slices.Equal(got, want) {
		t.Fatalf("pre-plaintext CDN inventory = %v, want %v", got, want)
	}
	if !strings.Contains(string(branchRaw), `"$previous_inventory" != "$pre_plaintext"`) {
		t.Fatal("publisher does not accept the explicit pre-plaintext CDN inventory")
	}
}

func TestCDNInventoryAllowsPreNoSidecarTree(t *testing.T) {
	root := repoRoot(t)
	filesRaw, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "v41_cdn_files.sh"))
	if err != nil {
		t.Fatal(err)
	}
	branchRaw, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "publish_v41_cdn_branch.sh"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"geoip_PRIVATE.srs", "geoip_RU.dat", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum", "geoip_RU.srs", "geoip_RU.txt", "geoip_RU.txt.sha256sum", "geoip_RU_v4.txt", "geoip_RU_v6.txt"}
	arrayRE := regexp.MustCompile(`(?m)^readonly -a V41_PRE_NO_SIDECAR_CDN_FILES=\(([^)]*)\)$`)
	match := arrayRE.FindSubmatch(filesRaw)
	if len(match) != 2 {
		t.Fatal("missing explicit pre-no-sidecar CDN inventory")
	}
	if got := strings.Fields(string(match[1])); !slices.Equal(got, want) {
		t.Fatalf("pre-no-sidecar CDN inventory = %v, want %v", got, want)
	}
	if !strings.Contains(string(branchRaw), `"$previous_inventory" != "$pre_no_sidecar"`) {
		t.Fatal("publisher does not accept the explicit pre-no-sidecar CDN inventory")
	}
}

func TestSplitPlaintextCDNAndReleaseInventories(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "scripts", "v41_cdn_files.sh"))
	if err != nil {
		t.Fatal(err)
	}
	arrays := map[string][]string{
		"V41_CLIENT_BINARIES": {"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs", "geoip_RU.txt", "geoip_RU_v4.txt", "geoip_RU_v6.txt"},
		"V41_CLIENT_ASSETS":   {"geoip_RU.dat", "geoip_RU.dat.sha256sum", "geoip_RU.srs", "geoip_RU.srs.sha256sum", "geoip_PRIVATE.srs", "geoip_PRIVATE.srs.sha256sum", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum", "geoip_RU.txt", "geoip_RU.txt.sha256sum", "geoip_RU_v4.txt", "geoip_RU_v4.txt.sha256sum", "geoip_RU_v6.txt", "geoip_RU_v6.txt.sha256sum"},
		"V41_CDN_FILES":       {"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs", "geoip_RU.txt", "geoip_RU_v4.txt", "geoip_RU_v6.txt"},
	}
	for name, want := range arrays {
		re := regexp.MustCompile(`(?m)^readonly -a ` + name + `=\(([^)]*)\)$`)
		match := re.FindSubmatch(raw)
		if len(match) != 2 {
			t.Fatalf("missing %s", name)
		}
		if got := strings.Fields(string(match[1])); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
}

func TestZeroPythonRepository(t *testing.T) {
	root := repoRoot(t)
	badExts := map[string]bool{".py": true, ".pyi": true}
	badNames := map[string]bool{"pyproject.toml": true, "setup.py": true, "pipfile": true, "pipfile.lock": true}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if badExts[filepath.Ext(lower)] || badNames[lower] || (strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt")) {
			t.Errorf("forbidden Python file or dependency remains: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	pyCallRe := regexp.MustCompile(`(?i)\b(?:python3?|setup-python|pip\s+install|pytest|requirements-ci-tests\.txt|pyproject\.toml)\b`)
	for _, glob := range []string{
		filepath.Join(root, ".github", "workflows", "*.yml"),
		filepath.Join(root, ".github", "scripts", "*.sh"),
	} {
		matches, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range matches {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			for i, line := range strings.Split(string(raw), "\n") {
				if pyCallRe.MatchString(line) {
					t.Errorf("%s:%d: forbidden Python reference: %s", filepath.Base(p), i+1, strings.TrimSpace(line))
				}
			}
		}
	}
}

func TestLatestCompilerDiscovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires bash and jq")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("requires jq")
	}
	installer := filepath.Join(repoRoot(t), ".github", "scripts", "install_v41_rule_compilers.sh")
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tool := range []struct{ name, repo, asset string }{
		{"sing-box", "SagerNet/sing-box", "sing-box-2.3.4-linux-amd64.tar.gz"},
		{"mihomo", "MetaCubeX/mihomo", "mihomo-linux-amd64-compatible-v2.3.4.gz"},
		{"xray", "XTLS/Xray-core", "Xray-linux-64.zip"},
	} {
		url := "https://github.com/" + tool.repo + "/releases/download/v2.3.4/" + tool.asset
		asset := fmt.Sprintf(`{"name":%q,"digest":%q,"browser_download_url":%q}`, tool.asset, digest, url)
		good := `{"tag_name":"v2.3.4","draft":false,"prerelease":false,"assets":[` + asset + `]}`
		for _, tc := range []struct {
			name, response string
			valid          bool
		}{
			{"stable", good, true},
			{"prerelease", strings.Replace(good, `"prerelease":false`, `"prerelease":true`, 1), false},
			{"draft", strings.Replace(good, `"draft":false`, `"draft":true`, 1), false},
			{"wrong tag", strings.Replace(good, `"tag_name":"v2.3.4"`, `"tag_name":"v2.3.4-rc.1"`, 1), false},
			{"missing digest", strings.Replace(good, digest, "", 1), false},
			{"wrong asset", strings.Replace(good, tool.asset, "other.gz", 1), false},
			{"duplicate asset", strings.Replace(good, asset, asset+","+asset, 1), false},
			{"wrong URL", strings.Replace(good, url, "https://example.com/file", 1), false},
			{"invalid JSON", "not JSON", false},
		} {
			t.Run(tool.name+"/"+tc.name, func(t *testing.T) {
				cmd := exec.Command("bash", "-c", `source "$1"; response="$3"; endpoint="$4"; curl() { [[ "${@: -1}" == "$endpoint" ]] || return 1; printf '%s' "$response"; }; v41_latest_compiler "$2"`, "bash", installer, tool.name, tc.response, "https://api.github.com/repos/"+tool.repo+"/releases/latest")
				out, err := cmd.CombinedOutput()
				if tc.valid {
					want := strings.Join([]string{tool.name, "v2.3.4", digest, url}, "\t")
					if err != nil || strings.TrimSpace(string(out)) != want {
						t.Fatalf("discovery: %v, %s", err, out)
					}
				} else if err == nil {
					t.Fatalf("accepted invalid release: %s", out)
				}
			})
		}
	}

	t.Run("go-sdk/current minor only", func(t *testing.T) {
		installer := filepath.Join(repoRoot(t), ".github", "scripts", "install_v41_rule_compilers.sh")
		assetName := "go-1.26.13-linux-x64.tar.gz"
		url := "https://github.com/actions/go-versions/releases/download/1.26.13-123456/" + assetName
		digest := "sha256:" + strings.Repeat("b", 64)
		asset := fmt.Sprintf(`{"name":%q,"digest":%q,"browser_download_url":%q}`, assetName, digest, url)
		response := `[{"tag_name":"1.26.13-123456","draft":false,"prerelease":false,"assets":[` + asset + `]},` +
			`{"tag_name":"1.27.2-999999","draft":false,"prerelease":false,"assets":[]}]`
		cmd := exec.Command("bash", "-c", `source "$1"; response="$3"; endpoint="$4"; curl() { [[ "${@: -1}" == "$endpoint" ]] || return 1; printf '%s' "$response"; }; v41_latest_compiler go-sdk`, "bash", installer, "go-sdk", response, "https://api.github.com/repos/actions/go-versions/releases?per_page=100")
		cmd.Dir = repoRoot(t)
		out, err := cmd.CombinedOutput()
		want := strings.Join([]string{"go-sdk", "1.26.13", digest, url}, "\t")
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("Go patch discovery: %v, %s", err, out)
		}
	})

	t.Run("go-sdk/current patch and newer minor with authenticated discovery", func(t *testing.T) {
		installer := filepath.Join(repoRoot(t), ".github", "scripts", "install_v41_rule_compilers.sh")
		digest := "sha256:" + strings.Repeat("b", 64)
		release := func(version string) (string, string) {
			tag := version + "-123456"
			asset := "go-" + version + "-linux-x64.tar.gz"
			url := "https://github.com/actions/go-versions/releases/download/" + tag + "/" + asset
			return fmt.Sprintf(`{"tag_name":%q,"draft":false,"prerelease":false,"assets":[{"name":%q,"digest":%q,"browser_download_url":%q}]}`, tag, asset, digest, url), url
		}
		patch, patchURL := release("1.26.13")
		minor, minorURL := release("1.27.2")
		response := "[" + minor + "," + patch + "]"
		cmd := exec.Command("bash", "-c", `source "$1"; response="$2"; curl() { [[ " $* " == *" --header Authorization: Bearer test-token "* ]] || return 1; printf '%s' "$response"; }; v41_latest_compiler go-sdk`, "bash", installer, response)
		cmd.Dir = repoRoot(t)
		cmd.Env = append(os.Environ(), "GH_TOKEN=test-token")
		out, err := cmd.CombinedOutput()
		want := strings.Join([]string{"go-sdk", "1.26.13", digest, patchURL}, "\t") + "\n" + strings.Join([]string{"go-sdk", "1.27.2", digest, minorURL}, "\t")
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("Go discovery: %v, %s", err, out)
		}
	})
}

func TestV42ToolchainUpdateWorkflowBoundary(t *testing.T) {
	root := repoRoot(t)
	path := filepath.Join(root, ".github", "workflows", "v42-toolchain-update.yml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if err := validateWorkflow("v42-toolchain-update.yml", src); err != nil {
		t.Fatal(err)
	}
	wf, err := ParseWorkflow("v42-toolchain-update.yml", src)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(wf.Triggers, []string{"schedule", "workflow_dispatch"}) ||
		wf.Concurrency["group"] != "v42-toolchain-update" || wf.Concurrency["cancel-in-progress"] != false ||
		wf.Jobs["check-and-pr"].If != "github.ref == 'refs/heads/main'" ||
		!maps.Equal(wf.Jobs["check-and-pr"].Permissions, map[string]string{"contents": "read"}) {
		t.Fatalf("unexpected toolchain updater boundary: triggers=%v concurrency=%v job=%+v", wf.Triggers, wf.Concurrency, wf.Jobs["check-and-pr"])
	}
	alert := wf.Jobs["alert-toolchain-failure"]
	if alert == nil || !slices.Equal(alert.Needs, []string{"check-and-pr"}) ||
		alert.If != "always() && !cancelled() && github.event_name == 'schedule' && github.ref == 'refs/heads/main'" ||
		!maps.Equal(alert.Permissions, map[string]string{"contents": "read", "issues": "write"}) {
		t.Fatalf("unexpected toolchain failure alert boundary: %+v", alert)
	}
	for _, want := range []string{
		"cron: '15 2 1 * *'", "workflow_dispatch:", "dry_run:",
		"concurrency:", "group: v42-toolchain-update", "cancel-in-progress: false",
		"if: github.ref == 'refs/heads/main'", "AUTO_ADMISSION_TOKEN",
		"sha256sum --check --status", "chore/v42-toolchain-update",
		"gh pr merge --repo \"$REPOSITORY\" \"$pr\" --auto --squash",
		"<!-- v42-toolchain-update-alert -->", "Skipped Go major/minor update: $old -> $version",
		"go_minor_skipped", "needs.check-and-pr.result", "gh issue close", "v42-toolchain-go-minor-notice",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("workflow missing required marker %q", want)
		}
	}
	for _, forbidden := range []string{"geoip-v41.yml", ".github/data/", "go 1.27", "python"} {
		if strings.Contains(src, forbidden) {
			t.Errorf("workflow must not contain out-of-scope marker %q", forbidden)
		}
	}
}

func TestV42FuzzAlertAutoClosesResolvedIssue(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-fuzz-ipset.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf, err := ParseWorkflow("v42-fuzz-ipset.yml", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	alert := wf.Jobs["alert-fuzz-failure"]
	if alert == nil || alert.If != "always() && !cancelled() && github.event_name == 'schedule' && github.ref == 'refs/heads/main'" ||
		!maps.Equal(alert.Permissions, map[string]string{"contents": "read", "issues": "write"}) {
		t.Fatalf("unexpected fuzz alert boundary: %+v", alert)
	}
	joined := ""
	for _, step := range alert.Steps {
		joined += step.Run
	}
	for _, want := range []string{"<!-- v42-ipset-fuzz-alert -->", "needs.fuzz.result", "gh issue close", "passed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("fuzz alert missing %q", want)
		}
	}
}

func TestWorkflowArtifactDownloadsHaveUploads(t *testing.T) {
	root := repoRoot(t)
	paths, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		wf, err := ParseWorkflow(name, string(raw))
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		uploads := map[string]bool{}
		for _, job := range wf.Jobs {
			for _, step := range job.Steps {
				if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.With["name"] != "" {
					uploads[step.With["name"]] = true
				}
			}
		}
		for jobName, job := range wf.Jobs {
			for _, step := range job.Steps {
				if strings.HasPrefix(step.Uses, "actions/download-artifact@") && step.With["name"] != "" && !uploads[step.With["name"]] {
					t.Errorf("%s/%s downloads artifact %q without an upload of the same name", name, jobName, step.With["name"])
				}
			}
		}
	}
}

func TestV42DailyMaintenanceDateGuardAndStateFallback(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-daily-maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if strings.Contains(src, "check_date_only") || !strings.Contains(src, "maint publish-review-after-pr") {
		t.Fatal("review-after date guard and PR lifecycle must be owned by geoip-ctl")
	}

	wf, err := ParseWorkflow("v42-daily-maintenance.yml", src)
	if err != nil {
		t.Fatal(err)
	}
	persist := wf.Jobs["persist-managed-state"]
	if persist == nil || !strings.Contains(persist.If, "needs.daily-maintenance.result == 'success'") ||
		!strings.Contains(persist.If, "needs.asn-auto-admission.result != 'cancelled'") ||
		strings.Contains(persist.If, "needs.asn-auto-admission.result == 'success'") ||
		!strings.Contains(persist.If, "needs.publish-managed-pr.result == 'failure'") ||
		!strings.Contains(persist.If, "needs.publish-admission-pr.result == 'failure'") {
		t.Fatalf("persist-managed-state must run after daily maintenance when admission fails: %+v", persist)
	}
	fallbackDaily, fallbackManaged, admissionDownloads := false, false, 0
	for _, step := range persist.Steps {
		if !strings.HasPrefix(step.Uses, "actions/download-artifact@") {
			continue
		}
		if step.With["name"] == "v42-daily-maintenance-state-${{ github.run_id }}" {
			fallbackDaily = strings.Contains(step.If, "steps.download-managed-post.outcome == 'failure'")
		}
		if step.With["name"] == "v42-daily-maintenance-state-post-${{ github.run_id }}" {
			fallbackManaged = (strings.Contains(step.If, "needs.publish-managed-pr.result == 'success'") || strings.Contains(step.If, "needs.publish-managed-pr.result == 'failure'")) && step.ContinueErr
		}
		if strings.Contains(step.With["name"], "asn-auto-admission") {
			admissionDownloads++
			if strings.Contains(step.With["name"], "-post-") {
				if !strings.Contains(step.If, "needs.publish-admission-pr.result == 'success'") || !strings.Contains(step.If, "needs.publish-admission-pr.result == 'failure'") || !step.ContinueErr || strings.Contains(step.If, "outputs.state_updated") {
					t.Errorf("post-publish ASN download %q must be failure-safe and independent of job outputs: %q", step.With["name"], step.If)
				}
			} else if !strings.Contains(step.If, "needs.asn-auto-admission.result == 'success'") || !strings.Contains(step.If, "steps.download-admission-post.outcome == 'failure'") {
				t.Errorf("ASN fallback download %q must cover a missing post-publish artifact after successful admission: %q", step.With["name"], step.If)
			}
		}
	}
	if !fallbackDaily || !fallbackManaged || admissionDownloads != 2 {
		t.Fatalf("maintenance fallback or ASN success guards missing: daily=%v post-publish=%v ASN downloads=%d", fallbackDaily, fallbackManaged, admissionDownloads)
	}
}

func extractShellFunction(t *testing.T, src, name string) string {
	t.Helper()
	header := name + "() {"
	start := strings.Index(src, header)
	if start < 0 {
		t.Fatalf("shell function %s not found", name)
	}
	end := strings.Index(src[start:], "\n}")
	if end < 0 {
		t.Fatalf("shell function %s is not terminated", name)
	}
	return src[start : start+end+len("\n}")]
}

func TestV42ToolchainUpdateCurrentVersions(t *testing.T) {
	root := repoRoot(t)
	workflow, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-toolchain-update.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(workflow)
	start := strings.Index(src, "          current_version() {")
	if start < 0 {
		t.Fatal("workflow current_version function not found")
	}
	end := strings.Index(src[start:], "\n          }")
	if end < 0 {
		t.Fatal("workflow current_version function is not terminated")
	}
	function := src[start : start+end+len("\n          }")]
	lines := strings.Split(function, "\n")
	for i := range lines {
		lines[i] = strings.TrimPrefix(lines[i], "          ")
	}
	installer := filepath.Join(root, ".github", "scripts", "install_v41_rule_compilers.sh")
	installerRaw, err := os.ReadFile(installer)
	if err != nil {
		t.Fatal(err)
	}
	pinnedBlock := extractShellFunction(t, string(installerRaw), "v41_fetch_pinned_tool")
	matches := toolPinRe.FindAllStringSubmatch(pinnedBlock, -1)
	if len(matches) != len(toolPins) {
		t.Fatalf("expected %d tool pins in v41_fetch_pinned_tool, got %d", len(toolPins), len(matches))
	}
	goSDKVerRe := regexp.MustCompile(`/releases/download/[^/]+/go-([0-9]+\.[0-9]+\.[0-9]+)-linux-x64\.tar\.gz$`)
	compilerVerRe := regexp.MustCompile(`/releases/download/v([0-9]+\.[0-9]+\.[0-9]+)/`)
	pinnedVersions := make(map[string]string, len(matches))
	for _, m := range matches {
		tool, url := m[1], m[2]
		var vm []string
		if tool == "go-sdk" {
			vm = goSDKVerRe.FindStringSubmatch(url)
		} else {
			vm = compilerVerRe.FindStringSubmatch(url)
		}
		if len(vm) != 2 {
			t.Fatalf("could not extract version for %s from pinned URL %q", tool, url)
		}
		pinnedVersions[tool] = vm[1]
	}

	goModRaw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	goModMatch := regexp.MustCompile(`(?m)^go\s+([0-9]+\.[0-9]+\.[0-9]+)\s*$`).FindSubmatch(goModRaw)
	if len(goModMatch) != 2 {
		t.Fatal("could not extract go version from go.mod")
	}
	if pinnedVersions["go-sdk"] != string(goModMatch[1]) {
		t.Fatalf("go-sdk pin %q does not match go.mod version %q", pinnedVersions["go-sdk"], string(goModMatch[1]))
	}

	var wantBuf strings.Builder
	for _, tool := range []string{"sing-box", "mihomo", "xray", "go-sdk"} {
		v, ok := pinnedVersions[tool]
		if !ok {
			t.Fatalf("missing pinned version for %s", tool)
		}
		fmt.Fprintf(&wantBuf, "%s=%s\n", tool, v)
	}
	want := wantBuf.String()

	if runtime.GOOS == "windows" {
		t.Skip("requires bash")
	}
	code := "installer=\"$1\"\n" + strings.Join(lines, "\n") + `
for tool in sing-box mihomo xray go-sdk; do
  old="$(current_version "$tool")"
  [[ -n "$old" && "$old" != *$'\n'* && "$old" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
    printf '%s: invalid current version (%q)\n' "$tool" "$old" >&2
    exit 1
  }
  printf '%s=%s\n' "$tool" "$old"
done
`
	cmd := exec.Command("bash", "-c", code, "bash", installer)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("current_version against installer: %v, %s", err, out)
	}
	if string(out) != want {
		t.Fatalf("unexpected current versions:\n%s\nwant:\n%s", out, want)
	}
}

func TestV42ToolchainUpdateAwkScopedToPinnedTool(t *testing.T) {
	root := repoRoot(t)
	wfRaw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "v42-toolchain-update.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wfSrc := string(wfRaw)

	// Verify current_digest() scopes its awk lookup to v41_fetch_pinned_tool().
	digestStart := strings.Index(wfSrc, "          current_digest() {")
	if digestStart < 0 {
		t.Fatal("workflow current_digest function not found")
	}
	digestEnd := strings.Index(wfSrc[digestStart:], "\n          }")
	if digestEnd < 0 {
		t.Fatal("workflow current_digest function is not terminated")
	}
	digestBlock := wfSrc[digestStart : digestStart+digestEnd+len("\n          }")]
	for _, want := range []string{
		`/^v41_fetch_pinned_tool\(\) \{/`,
		`in_pinned && /^}/`,
		`in_pinned && $1 == tool ")" && $2 == "v41_fetch_compiler"`,
	} {
		if !strings.Contains(digestBlock, want) {
			t.Errorf("current_digest missing required scope guard %q", want)
		}
	}

	// Verify the pin-replacement awk block is strictly scoped to v41_fetch_pinned_tool()
	// and enforces that exactly one line is replaced.
	awkStart := strings.Index(wfSrc, `            awk -v tool="$tool" -v url="$url" -v digest="${digest#sha256:}" '`)
	if awkStart < 0 {
		t.Fatal("workflow pin replacement awk block not found")
	}
	awkEnd := strings.Index(wfSrc[awkStart:], `            ' "$installer" > "$RUNNER_TEMP/install_v41_rule_compilers.sh"`)
	if awkEnd < 0 {
		t.Fatal("workflow pin replacement awk block is not terminated")
	}
	awkBlock := wfSrc[awkStart : awkStart+awkEnd+len(`            ' "$installer" > "$RUNNER_TEMP/install_v41_rule_compilers.sh"`)]
	for _, want := range []string{
		`/^v41_fetch_pinned_tool\(\) \{/ { in_pinned=1 }`,
		`in_pinned && /^}/ { in_pinned=0 }`,
		`in_pinned && $1 == tool ")" && $2 == "v41_fetch_compiler"`,
		`replaced++`,
		`END { if (replaced != 1) exit 1 }`,
	} {
		if !strings.Contains(awkBlock, want) {
			t.Errorf("pin replacement awk missing required guard %q", want)
		}
	}

	// Verify install_v41_rule_compilers.sh keeps repo mappings intact in v41_latest_compiler().
	installerPath := filepath.Join(root, ".github", "scripts", "install_v41_rule_compilers.sh")
	installerRaw, err := os.ReadFile(installerPath)
	if err != nil {
		t.Fatal(err)
	}
	latestBlock := extractShellFunction(t, string(installerRaw), "v41_latest_compiler")
	for _, want := range []string{
		"sing-box) repo=SagerNet/sing-box ;;",
		"mihomo) repo=MetaCubeX/mihomo ;;",
		"xray) repo=XTLS/Xray-core ;;",
	} {
		if !strings.Contains(latestBlock, want) {
			t.Errorf("v41_latest_compiler missing %q", want)
		}
	}
	if strings.Contains(latestBlock, "v41_fetch_compiler") {
		t.Error("v41_latest_compiler must not contain v41_fetch_compiler")
	}

	// Verify v41_mihomo_bin_sha256() matches PinnedMihomoLinuxSHA256 in internal/emit/mrs.go.
	mihomoBlock := extractShellFunction(t, string(installerRaw), "v41_mihomo_bin_sha256")
	mihomoScriptMatch := regexp.MustCompile(`'([0-9a-f]{64})'`).FindStringSubmatch(mihomoBlock)
	if len(mihomoScriptMatch) != 2 {
		t.Fatal("could not extract SHA-256 from v41_mihomo_bin_sha256")
	}
	mrsRaw, err := os.ReadFile(filepath.Join(root, "internal", "emit", "mrs.go"))
	if err != nil {
		t.Fatal(err)
	}
	mrsMatch := regexp.MustCompile(`PinnedMihomoLinuxSHA256\s*=\s*"([0-9a-f]{64})"`).FindSubmatch(mrsRaw)
	if len(mrsMatch) != 2 {
		t.Fatal("could not extract PinnedMihomoLinuxSHA256 from internal/emit/mrs.go")
	}
	if mihomoScriptMatch[1] != string(mrsMatch[1]) {
		t.Fatalf("mihomo binary SHA-256 drift: installer=%s mrs.go=%s", mihomoScriptMatch[1], string(mrsMatch[1]))
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Execute the extracted awk replacement against a temporary copy of the installer.
	srcDir := t.TempDir()
	outDir := t.TempDir()
	tmpInstaller := filepath.Join(srcDir, "install_v41_rule_compilers.sh")
	if err := os.WriteFile(tmpInstaller, installerRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	newURL := "https://github.com/SagerNet/sing-box/releases/download/v1.99.0/sing-box-1.99.0-linux-amd64.tar.gz"
	newDigest := strings.Repeat("a", 64)
	runAwk := fmt.Sprintf("set -euo pipefail\nRUNNER_TEMP=%q\ninstaller=%q\ntool=%q\nurl=%q\ndigest=%q\n%s\n",
		outDir, tmpInstaller, "sing-box", newURL, "sha256:"+newDigest, awkBlock)
	if out, err := exec.Command("bash", "-c", runAwk).CombinedOutput(); err != nil {
		t.Fatalf("scoped awk replacement failed: %v: %s", err, out)
	}
	updatedRaw, err := os.ReadFile(filepath.Join(outDir, "install_v41_rule_compilers.sh"))
	if err != nil {
		t.Fatal(err)
	}
	updatedSrc := string(updatedRaw)
	updatedPinned := extractShellFunction(t, updatedSrc, "v41_fetch_pinned_tool")
	if !strings.Contains(updatedPinned, newURL) || !strings.Contains(updatedPinned, newDigest) {
		t.Fatalf("v41_fetch_pinned_tool was not updated:\n%s", updatedPinned)
	}
	updatedLatest := extractShellFunction(t, updatedSrc, "v41_latest_compiler")
	if updatedLatest != latestBlock {
		t.Fatalf("v41_latest_compiler was unexpectedly modified:\n%s", updatedLatest)
	}

	// Verify unknown tool triggers END { if (replaced != 1) exit 1 }.
	runUnknown := fmt.Sprintf("set -euo pipefail\nRUNNER_TEMP=%q\ninstaller=%q\ntool=%q\nurl=%q\ndigest=%q\n%s\n",
		outDir, tmpInstaller, "unknown-tool", newURL, "sha256:"+newDigest, awkBlock)
	if out, err := exec.Command("bash", "-c", runUnknown).CombinedOutput(); err == nil {
		t.Fatalf("expected awk to fail when replaced != 1, got output: %s", out)
	}
}

func TestQualityAlertWriterBoundary(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "v42-quality-audit.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if err := validateWorkflow("v42-quality-audit.yml", src); err != nil {
		t.Fatal(err)
	}
	for _, replacement := range [][2]string{
		{"always() && !cancelled() && github.ref == 'refs/heads/main' && needs.quality-audit.result == 'success' && (needs.quality-audit.outputs.state_changed == 'true' || needs.positive-discovery.result == 'success')", "true"},
		{"issues: write", "issues: write\n      actions: write"},
	} {
		bad := strings.Replace(src, replacement[0], replacement[1], 1)
		if bad == src {
			t.Fatalf("mutation did not match %q", replacement[0])
		}
		if err := validateWorkflow("v42-quality-audit.yml", bad); err == nil {
			t.Errorf("expected rejection of %q", replacement[0])
		}
	}
}
