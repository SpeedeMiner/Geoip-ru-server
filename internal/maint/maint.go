package maint

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// StateFiles is the canonical 7-file managed state set synced on v42-maintenance-state.
var StateFiles = []string{
	"v42-asn-research-state.json",
	"v42-findings-state.json",
	"v42-review-state.json",
	"v42-maintenance-actions-state.json",
	"v42-production-health-state.json",
	"asn_audit_prev.json",
	"dns_bgp_audit_prev.json",
}

func writeJSON(path string, v any) error {
	if path == "" {
		return fmt.Errorf("output path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readJSONMap(path string) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeStateJSON(b)
}

func decodeStateJSON(b []byte) (map[string]any, error) {
	var m map[string]any
	if !json.Valid(b) {
		return nil, fmt.Errorf("invalid state JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, fmt.Errorf("state must be a JSON object")
	}
	return m, nil
}

// =========================================================================
// 1. State sync (v42-maintenance-state branch)
// =========================================================================

// StateSyncOptions configures geoip-ctl maint state-sync pull|push.
type StateSyncOptions struct {
	Mode                   string // pull | push
	Repo                   string
	Branch                 string
	StateDir               string
	Workflow               string
	Summary                string
	DryRun                 bool
	StateFile              []string
	SeedResearch           string
	MaxRetries             int
	AllowCorruptedRecovery bool

	// Test-only overrides (not exposed as production CLI flags).
	RemoteURL    string
	RetryDelay   time.Duration
	NoRetryDelay bool
	OnBeforePush func(attempt int)
}

// StateDiffResult reports whether any canonical managed state file changed.
type StateDiffResult struct {
	StateChanged bool     `json:"state_changed"`
	ChangedFiles []string `json:"changed_files"`
}

func atomicWriteFile(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// copyManagedState validates all available authoritative files before copying any.
func copyManagedState(srcDir, dstDir string, files []string) error {
	staged := make(map[string][]byte)
	for _, name := range files {
		src := filepath.Join(srcDir, name)
		b, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read state %s: %w", name, err)
		}
		if _, err := DecodeStateJSONStrict(b); err != nil {
			return fmt.Errorf("corrupt state %s: %w", name, err)
		}
		staged[name] = b
	}
	for name, b := range staged {
		dst := filepath.Join(dstDir, name)
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			return err
		}
	}
	return nil
}

func recoverStateFromGitHistory(git func(...string) *exec.Cmd, repoDir, ref, relPath string, maxDepth int) map[string]any {
	if maxDepth <= 0 {
		maxDepth = 10
	}
	out, err := git("-C", repoDir, "log", fmt.Sprintf("-n%d", maxDepth), "--format=%H", ref, "--", relPath).Output()
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		sha := strings.TrimSpace(line)
		if sha == "" {
			continue
		}
		raw, err := git("-C", repoDir, "show", sha+":"+relPath).Output()
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		if parsed, err := DecodeStateJSONStrict(raw); err == nil {
			return parsed
		}
	}
	return nil
}

func remoteBranchSHA(git func(...string) *exec.Cmd, remote, branch string) (string, bool, error) {
	out, err := git("ls-remote", "--exit-code", "--heads", remote, "refs/heads/"+branch).Output()
	if err == nil {
		fields := strings.Fields(strings.TrimSpace(string(out)))
		if len(fields) > 0 {
			return fields[0], true, nil
		}
		return "", false, fmt.Errorf("cannot read authoritative state branch")
	}
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 2 {
		return "", false, nil
	}
	return "", false, fmt.Errorf("cannot read authoritative state branch")
}

// RunStateDiff compares canonical managed state files between beforeDir and afterDir
// and writes a deterministic JSON summary to stdout without mutating any files.
func RunStateDiff(beforeDir, afterDir string, stdout io.Writer) error {
	if beforeDir == "" || afterDir == "" {
		return fmt.Errorf("--before-dir and --after-dir are required")
	}
	changed := []string{}
	for _, name := range StateFiles {
		var beforeData, afterData map[string]any
		if b, err := os.ReadFile(filepath.Join(beforeDir, name)); err == nil {
			beforeData, err = DecodeStateJSONStrict(b)
			if err != nil {
				return fmt.Errorf("invalid before state %s: %w", name, err)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if b, err := os.ReadFile(filepath.Join(afterDir, name)); err == nil {
			afterData, err = DecodeStateJSONStrict(b)
			if err != nil {
				return fmt.Errorf("invalid after state %s: %w", name, err)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if afterData == nil {
			continue
		}
		if beforeData == nil {
			changed = append(changed, name)
			continue
		}
		beforeFP, err := StateFingerprint(beforeData)
		if err != nil {
			return err
		}
		afterFP, err := StateFingerprint(afterData)
		if err != nil {
			return err
		}
		if beforeFP != afterFP {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	res := StateDiffResult{
		StateChanged: len(changed) > 0,
		ChangedFiles: changed,
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	_, err = stdout.Write(append(b, '\n'))
	return err
}

// RunStateSync pulls or pushes managed JSON state files to/from the dedicated state branch
// using strict JSON validation, deterministic semantic merge, and optimistic CAS retries.
func RunStateSync(opts StateSyncOptions) error {
	if opts.Branch == "" {
		opts.Branch = "v42-maintenance-state"
	}
	if opts.Branch != "v42-maintenance-state" || !validAdmissionRepo(opts.Repo) || opts.StateDir == "" {
		return fmt.Errorf("valid --repo, --state-dir and the managed state branch are required")
	}
	files := opts.StateFile
	if len(files) == 0 {
		files = StateFiles
	}
	for _, name := range files {
		if !IsManagedStateFile(name) {
			return fmt.Errorf("unexpected managed state file %q", name)
		}
	}
	if opts.Mode != "pull" && opts.Mode != "push" {
		return fmt.Errorf("unknown state-sync mode %q", opts.Mode)
	}
	if err := os.MkdirAll(opts.StateDir, 0o755); err != nil {
		return err
	}
	token := strings.TrimSpace(os.Getenv("GH_TOKEN"))
	if opts.Mode == "push" && !opts.DryRun && opts.RemoteURL == "" && token == "" {
		return fmt.Errorf("GH_TOKEN required for state push")
	}
	// Use the same per-command auth header as the previous state-sync workflow.
	// Keep the credential out of the command arguments and remote config.
	git := func(args ...string) *exec.Cmd {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if token != "" && opts.RemoteURL == "" {
			auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
			cmd.Env = append(cmd.Env, "GIT_CONFIG_PARAMETERS='http.https://github.com/.extraheader=AUTHORIZATION: basic "+auth+"'")
		}
		return cmd
	}
	remote := opts.RemoteURL
	if remote == "" {
		remote = "https://github.com/" + opts.Repo + ".git"
	}

	if opts.Mode == "pull" {
		return runStateSyncPull(opts, files, remote, git)
	}
	return runStateSyncPush(opts, files, remote, git)
}

func runStateSyncPull(opts StateSyncOptions, files []string, remote string, git func(...string) *exec.Cmd) error {
	_, remoteExists, err := remoteBranchSHA(git, remote, opts.Branch)
	if err != nil {
		return err
	}
	if remoteExists {
		tmp, err := os.MkdirTemp("", "v42-state-pull-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		depth := "1"
		if opts.AllowCorruptedRecovery {
			depth = "10"
		}
		if err := git("clone", "--depth", depth, "--branch", opts.Branch, remote, tmp).Run(); err != nil {
			return fmt.Errorf("cannot clone authoritative state branch: %w", err)
		}
		staged := make(map[string][]byte)
		for _, name := range files {
			src := filepath.Join(tmp, name)
			b, err := os.ReadFile(src)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("read state %s: %w", name, err)
			}
			if _, parseErr := DecodeStateJSONStrict(b); parseErr != nil {
				_ = atomicWriteFile(filepath.Join(opts.StateDir, name+".corrupted.bak"), b, 0o600)
				if opts.AllowCorruptedRecovery {
					if recovered := recoverStateFromGitHistory(git, tmp, "HEAD", name, 10); recovered != nil {
						canon, err := CanonicalStateBytes(recovered)
						if err != nil {
							return err
						}
						staged[name] = canon
						continue
					}
				}
				return fmt.Errorf("%w: corrupted authoritative state file %s: %v", ErrStateCorruption, name, parseErr)
			}
			staged[name] = b
		}
		for name, b := range staged {
			if err := atomicWriteFile(filepath.Join(opts.StateDir, name), b, 0o600); err != nil {
				return err
			}
		}
	}

	if opts.SeedResearch != "" {
		researchDest := filepath.Join(opts.StateDir, "v42-asn-research-state.json")
		if _, err := os.Stat(researchDest); os.IsNotExist(err) {
			seedBytes, err := os.ReadFile(opts.SeedResearch)
			if err == nil {
				if _, parseErr := DecodeStateJSONStrict(seedBytes); parseErr != nil {
					return fmt.Errorf("%w: corrupted seed research state %s: %v", ErrStateCorruption, opts.SeedResearch, parseErr)
				}
				if err := atomicWriteFile(researchDest, seedBytes, 0o600); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func runStateSyncPush(opts StateSyncOptions, files []string, remote string, git func(...string) *exec.Cmd) error {
	localCandidates := []string{}
	for _, name := range files {
		if _, err := os.Stat(filepath.Join(opts.StateDir, name)); err == nil {
			localCandidates = append(localCandidates, name)
		}
	}
	sort.Strings(localCandidates)
	if len(localCandidates) == 0 {
		return nil
	}

	validLocal := map[string]map[string]any{}
	corruptedLocal := map[string]string{}
	for _, name := range localCandidates {
		b, err := os.ReadFile(filepath.Join(opts.StateDir, name))
		if err != nil {
			corruptedLocal[name] = err.Error()
			continue
		}
		parsed, err := DecodeStateJSONStrict(b)
		if err != nil {
			corruptedLocal[name] = err.Error()
		} else {
			validLocal[name] = parsed
		}
	}
	if opts.DryRun {
		if len(corruptedLocal) > 0 {
			return fmt.Errorf("%w: corrupted local state file(s): %v", ErrStateCorruption, sortedKeys(mapFromStringKeys(corruptedLocal)))
		}
		return nil
	}
	if len(corruptedLocal) > 0 && len(validLocal) == 0 {
		return fmt.Errorf("%w: all local state files are corrupted", ErrStateCorruption)
	}

	maxRetries := opts.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 5
	}
	retryDelay := opts.RetryDelay
	if retryDelay == 0 && !opts.NoRetryDelay {
		retryDelay = 200 * time.Millisecond
	}

	var lastErr string
	for attempt := 1; attempt <= maxRetries; attempt++ {
		pushed, err := attemptStateSyncPush(opts, remote, git, localCandidates, validLocal, corruptedLocal, attempt)
		if err == nil {
			if pushed {
				return nil
			}
			// Pushed == false with nil err means either no changes (done) or retryable conflict.
			return nil
		}
		if !isRetryablePushError(err) {
			return err
		}
		lastErr = err.Error()
		if retryDelay > 0 && attempt < maxRetries {
			sleepDur := retryDelay * time.Duration(attempt)
			if sleepDur > 2*time.Second {
				sleepDur = 2 * time.Second
			}
			time.Sleep(sleepDur)
		}
	}
	return fmt.Errorf("%w: failed to push persistent state after %d attempts: %s", ErrCASConflict, maxRetries, lastErr)
}

type retryablePushErr struct{ msg string }

func (e retryablePushErr) Error() string { return e.msg }

func isRetryablePushError(err error) bool {
	_, ok := err.(retryablePushErr)
	return ok
}

func attemptStateSyncPush(
	opts StateSyncOptions,
	remote string,
	git func(...string) *exec.Cmd,
	localCandidates []string,
	validLocal map[string]map[string]any,
	corruptedLocal map[string]string,
	attempt int,
) (bool, error) {
	tmp, err := os.MkdirTemp("", "v42-state-push-*")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)

	_, remoteExists, err := remoteBranchSHA(git, remote, opts.Branch)
	if err != nil {
		return false, err
	}
	if !remoteExists {
		if len(corruptedLocal) > 0 {
			return false, fmt.Errorf("%w: corrupted local state file(s) with no remote fallback", ErrStateCorruption)
		}
		if err := git("-C", tmp, "init", "-b", opts.Branch).Run(); err != nil {
			return false, err
		}
		if err := git("-C", tmp, "remote", "add", "origin", remote).Run(); err != nil {
			return false, err
		}
	} else {
		depth := "1"
		if opts.AllowCorruptedRecovery {
			depth = "10"
		}
		if err := git("clone", "--depth", depth, "--branch", opts.Branch, remote, tmp).Run(); err != nil {
			return false, retryablePushErr{msg: fmt.Sprintf("clone failed: %v", err)}
		}
	}

	// If a local file was corrupted, verify remote has a valid copy so we preserve remote.
	for cName := range corruptedLocal {
		rBytes, err := os.ReadFile(filepath.Join(tmp, cName))
		if err != nil {
			return false, fmt.Errorf("%w: both local and remote are invalid for %s", ErrStateCorruption, cName)
		}
		if _, err := DecodeStateJSONStrict(rBytes); err != nil {
			return false, fmt.Errorf("%w: both local and remote are invalid for %s", ErrStateCorruption, cName)
		}
	}

	writtenFiles := []string{}
	for _, name := range localCandidates {
		localData, ok := validLocal[name]
		if !ok {
			continue
		}
		dst := filepath.Join(tmp, name)
		oldBytes, err := os.ReadFile(dst)
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
		var merged map[string]any
		if err == nil {
			remoteData, parseErr := DecodeStateJSONStrict(oldBytes)
			if parseErr != nil {
				if opts.AllowCorruptedRecovery {
					remoteData = recoverStateFromGitHistory(git, tmp, "HEAD", name, 10)
				}
				if remoteData == nil {
					return false, fmt.Errorf("%w: corrupted remote state file %s: %v", ErrStateCorruption, name, parseErr)
				}
			}
			rFP, err1 := StateFingerprint(remoteData)
			lFP, err2 := StateFingerprint(localData)
			if err1 == nil && err2 == nil && rFP == lFP {
				// Identical to authoritative remote: do not rewrite or bump state_version.
				continue
			}
			merged, err = MergeStateFile(name, remoteData, localData)
			if err != nil {
				return false, err
			}
			mSemFP, err1 := SemanticStateFingerprint(merged)
			rSemFP, err2 := SemanticStateFingerprint(remoteData)
			if err1 == nil && err2 == nil && mSemFP == rSemFP && stateInt(merged["state_version"]) == stateInt(remoteData["state_version"]) {
				// Strictly stale local state: authoritative remote already supersedes it.
				continue
			}
		} else {
			merged = cloneStateMap(localData)
		}
		encode := CanonicalStateBytes
		if name == "v42-asn-research-state.json" {
			encode = compactResearchStateBytes
		}
		canon, err := encode(merged)
		if err != nil {
			return false, err
		}
		if err := atomicWriteFile(dst, canon, 0o644); err != nil {
			return false, err
		}
		writtenFiles = append(writtenFiles, name)
	}
	if len(writtenFiles) == 0 {
		return false, nil
	}

	if err := git(append([]string{"-C", tmp, "add", "--"}, writtenFiles...)...).Run(); err != nil {
		return false, err
	}
	if err := git("-C", tmp, "diff", "--cached", "--quiet").Run(); err == nil {
		return false, nil
	}
	if err := git("-C", tmp, "config", "user.name", "github-actions[bot]").Run(); err != nil {
		return false, err
	}
	if err := git("-C", tmp, "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com").Run(); err != nil {
		return false, err
	}
	msg := "chore(v42-state): sync managed state [skip ci]"
	if opts.Workflow != "" {
		msg = "chore(v42-state): sync managed state (" + opts.Workflow + ") [skip ci]"
	}
	if err := git("-C", tmp, "commit", "-m", msg).Run(); err != nil {
		return false, err
	}
	shaOut, err := git("-C", tmp, "rev-parse", "HEAD").Output()
	if err != nil {
		return false, err
	}
	commitSHA := strings.TrimSpace(string(shaOut))

	if opts.OnBeforePush != nil {
		opts.OnBeforePush(attempt)
	}

	pushOut, pushErr := git("-C", tmp, "push", "origin", "HEAD:refs/heads/"+opts.Branch).CombinedOutput()
	if pushErr != nil {
		return false, retryablePushErr{msg: strings.TrimSpace(string(pushOut))}
	}

	confirmedSHA, _, err := remoteBranchSHA(git, remote, opts.Branch)
	if err != nil {
		return false, retryablePushErr{msg: err.Error()}
	}
	if confirmedSHA != "" && confirmedSHA != commitSHA {
		// Verify our commit is an ancestor if a concurrent push landed milliseconds later.
		if err := git("-C", tmp, "fetch", "origin", opts.Branch).Run(); err != nil {
			return false, retryablePushErr{msg: fmt.Sprintf("remote SHA verification fetch failed: %v", err)}
		}
		if err := git("-C", tmp, "merge-base", "--is-ancestor", commitSHA, "FETCH_HEAD").Run(); err != nil {
			return false, retryablePushErr{msg: fmt.Sprintf("remote SHA mismatch: expected %s, got %s", commitSHA, confirmedSHA)}
		}
	}

	// Sync merged files back into local state dir so local checkpoint matches authoritative remote.
	for _, name := range writtenFiles {
		mergedBytes, err := os.ReadFile(filepath.Join(tmp, name))
		if err != nil {
			return false, err
		}
		if err := atomicWriteFile(filepath.Join(opts.StateDir, name), mergedBytes, 0o600); err != nil {
			return false, err
		}
	}
	return true, nil
}

// =========================================================================
// 2. Production Health
// =========================================================================

// ClassifyFailure maps raw workflow/log failure text to a deterministic class.
func ClassifyFailure(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "timeout") || strings.Contains(r, "timed out") ||
		strings.Contains(r, "connection reset") || strings.Contains(r, "502") ||
		strings.Contains(r, "503") || strings.Contains(r, "504"):
		return "transient_upstream"
	case strings.Contains(r, "sha256") || strings.Contains(r, "checksum") || strings.Contains(r, "mismatch"):
		return "integrity_mismatch"
	case strings.Contains(r, "permission") || strings.Contains(r, "403") || strings.Contains(r, "401"):
		return "auth_error"
	default:
		return "unknown"
	}
}

// PlanIssueAction returns create/comment/close/noop based on health status and open issue.
func PlanIssueAction(status string, hasOpenIssue bool, issueNum int) map[string]any {
	action := "noop"
	switch status {
	case "HEALTHY":
		if hasOpenIssue {
			action = "close"
		}
	case "DEGRADED", "UNHEALTHY":
		if hasOpenIssue {
			action = "comment"
		} else {
			action = "create"
		}
	}
	var num any
	if issueNum > 0 {
		num = issueNum
	}
	return map[string]any{
		"action":       action,
		"issue_number": num,
		"status":       status,
	}
}

// =========================================================================
// 3. Review Schedule & DNS/BGP Audit
// =========================================================================

type reviewSpec struct {
	file, dateCol, identifiers, required string
	advisory, nonEmpty                   bool
}

var reviewSpecs = []reviewSpec{
	{"v41-reviewed-operator-prefixes.tsv", "review_after", "prefix origin_asn", "country prefix origin_asn", true, true},
	{"v41-legacy-retention.tsv", "review_on", "prefix", "prefix previous_release review_on", true, true},
	{"v41-temporary-release-retention.tsv", "review_on", "prefix", "prefix previous_release review_on", false, false},
	{"v41-static-overrides.tsv", "review_after", "cidr asn", "cidr asn reason added_date review_after", false, false},
	{"v41-reviewed-corporate-byoip.tsv", "review_after", "prefix company", "prefix company evidence_url checked_on review_after", false, false},
	{"v41-reviewed-reachable-cdn.tsv", "review_after", "address provider", "address provider provider_evidence ru_asn ru_measurement verified_on review_after", false, false},
	{"v41-reviewed-unreachable.tsv", "review_after", "cidr kind", "cidr kind evidence verified_on review_after", false, false},
	{"v41-routing-fixtures.tsv", "review_after", "service address", "service address expected evidence_type evidence_url verified_date review_after", false, true},
	{"v41-regional-admission-exclusions.tsv", "checked_on", "prefix origin_asn", "prefix delegated_country assignment_country origin_asn checked_on", true, true},
	{"v41-reviewed-ipv6-admission-exclusions.tsv", "checked_on", "prefix origin_asn", "prefix origin_asn assignment_country basis checked_on rdap_url geofeed_url", true, true},
	{"v42-verified-service-overlay.tsv", "reviewed_at", "asn service", "asn service country reason reviewed_at source_evidence", true, true},
}

type reviewItem struct {
	File          string            `json:"file"`
	Entry         string            `json:"entry"`
	DateField     string            `json:"date_field"`
	Date          string            `json:"date"`
	Status        string            `json:"status"`
	AdvisoryOnly  bool              `json:"advisory_only"`
	DaysDelta     int               `json:"days_delta"`
	Investigation any               `json:"last_investigation"`
	Row           map[string]string `json:"-"`
}

func reviewDateStatus(date, today time.Time, checked bool) string {
	if checked {
		if today.Sub(date) > 90*24*time.Hour {
			return "AGED"
		}
		return "OK"
	}
	if !date.After(today) {
		return "OVERDUE"
	}
	if !date.After(today.AddDate(0, 0, 14)) {
		return "DUE_SOON"
	}
	return "OK"
}

func reviewDaysDelta(date, today time.Time) int {
	if date.IsZero() {
		return 0
	}
	return int(date.Sub(today).Hours() / 24)
}

func readReviewRegistry(path string, spec reviewSpec, today time.Time, entries map[string]any) ([]reviewItem, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	header, err := r.Read()
	if err != nil {
		return nil, 0, err
	}
	header[0] = strings.TrimPrefix(header[0], "\ufeff")
	columns := make(map[string]int)
	for i, name := range header {
		if _, ok := columns[name]; ok {
			return nil, 0, fmt.Errorf("duplicate registry column")
		}
		columns[name] = i
	}
	for _, name := range strings.Fields(spec.required) {
		if _, ok := columns[name]; !ok {
			return nil, 0, fmt.Errorf("missing column %s", name)
		}
	}
	items := []reviewItem{}
	count := 0
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		nonEmpty := false
		for i := range row {
			row[i] = strings.TrimSpace(row[i])
			nonEmpty = nonEmpty || row[i] != ""
		}
		if !nonEmpty {
			continue
		}
		dateValue := ""
		if index, ok := columns[spec.dateCol]; ok {
			dateValue = row[index]
		}
		var date time.Time
		if dateValue != "" {
			date, err = time.Parse(time.DateOnly, dateValue)
			if err != nil {
				return nil, 0, fmt.Errorf("invalid date in %s", spec.file)
			}
		} else if spec.file != "v41-reviewed-operator-prefixes.tsv" {
			return nil, 0, fmt.Errorf("missing date in %s", spec.file)
		}
		var labels []string
		for _, name := range strings.Fields(spec.identifiers) {
			if value := row[columns[name]]; value != "" {
				labels = append(labels, value)
			}
		}
		if len(labels) == 0 {
			return nil, 0, fmt.Errorf("missing review identifier")
		}
		label := strings.Join(labels, " | ")
		previous := entries[spec.file+":"+label]
		status := "UNDATED"
		if !date.IsZero() {
			status = reviewDateStatus(date, today, spec.dateCol == "checked_on" || spec.dateCol == "reviewed_at")
		}
		if prev, ok := previous.(map[string]any); ok && spec.file == "v41-legacy-retention.tsv" && prev["status"] == "HISTORICAL_REVIEW_COMPLETED" {
			status = "HISTORICAL_COMPLETED"
		}
		rowMap := make(map[string]string, len(header))
		for col, idx := range columns {
			if idx < len(row) {
				rowMap[col] = row[idx]
			}
		}
		items = append(items, reviewItem{
			File: spec.file, Entry: label, DateField: spec.dateCol,
			Date: dateValue, Status: status, AdvisoryOnly: spec.advisory,
			DaysDelta: reviewDaysDelta(date, today), Investigation: previous,
			Row: rowMap,
		})
		count++
	}
	return items, count, nil
}

func buildReviewSchedule(dataDir, statePath string, now time.Time) (map[string]any, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	entries := map[string]any{}
	if statePath != "" {
		state, err := readJSONMap(statePath)
		if err == nil {
			var ok bool
			entries, ok = state["entries"].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("review state has no valid entries object")
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	counts := map[string]int{"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0, "UNDATED": 0, "MISSING_FILE": 0, "CORRUPTED_FILE": 0, "INCOMPLETE_REGISTRY": 0, "DEFERRED_BUDGET": 0}
	due := []reviewItem{}
	files := []map[string]any{}
	incomplete, mandatoryOverdue, mandatoryDue := false, false, false
	for _, spec := range reviewSpecs {
		items, rows, err := readReviewRegistry(filepath.Join(dataDir, spec.file), spec, today, entries)
		status := "PASS"
		switch {
		case os.IsNotExist(err):
			status = "MISSING_FILE"
		case err != nil:
			status = "CORRUPTED_FILE"
		case rows == 0 && spec.nonEmpty:
			status = "INCOMPLETE_REGISTRY"
		}
		if status != "PASS" {
			incomplete = true
			counts[status]++
			files = append(files, map[string]any{"file": spec.file, "status": status, "rows": rows})
			continue
		}
		fc := map[string]int{"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0}
		for _, item := range items {
			counts[item.Status]++
			fc[item.Status]++
			if item.Status != "OK" && item.Status != "HISTORICAL_COMPLETED" {
				due = append(due, item)
				if !item.AdvisoryOnly {
					mandatoryDue = true
					mandatoryOverdue = mandatoryOverdue || item.Status == "OVERDUE"
				}
			}
		}
		if fc["OVERDUE"] > 0 && !spec.advisory {
			status = "REVIEW_DUE"
		} else if fc["OVERDUE"]+fc["DUE_SOON"]+fc["AGED"] > 0 {
			status = "ADVISORY"
		}
		files = append(files, map[string]any{"file": spec.file, "status": status, "rows": rows, "counts": fc})
	}
	priority := func(item reviewItem) int {
		switch {
		case !item.AdvisoryOnly && item.Status == "OVERDUE":
			return 0
		case !item.AdvisoryOnly && item.Status == "DUE_SOON":
			return 1
		case item.Status == "OVERDUE":
			return 2
		case item.Status == "AGED":
			return 3
		default:
			return 4
		}
	}
	sort.Slice(due, func(i, j int) bool {
		a, b := due[i], due[j]
		if priority(a) != priority(b) {
			return priority(a) < priority(b)
		}
		if a.DaysDelta != b.DaysDelta {
			return a.DaysDelta < b.DaysDelta
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Entry < b.Entry
	})
	status := "PASS"
	switch {
	case incomplete:
		status = "INCOMPLETE"
	case mandatoryOverdue:
		status = "REVIEW_DUE"
	case mandatoryDue:
		status = "INCOMPLETE"
	case len(due) > 0:
		status = "ADVISORY"
	}
	// Date inspection alone is not evidence of ownership, reachability or
	// admission. Do not synthesize maintenance actions from elapsed dates.
	return map[string]any{
		"schema": "v42-review-schedule-v3", "as_of": today.Format(time.DateOnly),
		"effective_as_of": now.UTC().Format(time.RFC3339), "soon_days": 14,
		"status": status, "counts": counts, "files": files,
		"due_count": len(due), "due_items": due, "actionable_items": due,
		"investigations": []any{}, "proposed_maintenance_actions": []any{},
		"investigation_status": "NOT_PERFORMED",
	}, nil
}

// RunReviewSchedule reads the ten dated registries and reports actual due items.
func RunReviewSchedule(statePath, outPath, summaryPath string) error {
	return RunReviewScheduleWithOptions(ReviewScheduleOptions{
		StatePath:   statePath,
		OutPath:     outPath,
		SummaryPath: summaryPath,
	})
}

// =========================================================================
// 4. ASN Audit & Auto-Admission
// =========================================================================

// RunASNAdmissionPlan builds an admission plan JSON from managed research state and audit report.
func RunASNAdmissionPlan(statePath, auditPath, outPath string) error {
	return RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{
		StatePath: statePath,
		AuditPath: auditPath,
		OutPath:   outPath,
	})
}

// RecordAuthorizationBlockedWithKind annotates admission or maintenance state when AUTO_ADMISSION_TOKEN is unavailable.
func RecordAuthorizationBlockedWithKind(kind, statePath, planPath, reason string) error {
	if statePath == "" {
		return fmt.Errorf("--state is required")
	}
	var (
		st  map[string]any
		err error
	)
	if kind == "maintenance" {
		st, err = loadMaintenanceActionsState(statePath)
	} else {
		st, err = loadAdmissionResearchState(statePath)
	}
	if err != nil {
		return err
	}
	before, err := json.Marshal(st)
	if err != nil {
		return err
	}
	var plan map[string]any
	if planPath != "" {
		plan, err = readJSONMap(planPath)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("read plan %s: %w", planPath, err)
		}
	}
	now := time.Now().UTC()
	batchID := ""
	if plan != nil {
		batchID = researchText(plan["batch_id"])
	}
	if kind == "maintenance" {
		RecordMaintenanceAuthBlocked(st, batchID, plan, reason, now)
	} else {
		RecordAdmissionAuthBlocked(st, batchID, plan, reason, now)
	}
	st["authorization_blocked"] = true
	st["authorization_reason"] = reason
	_, err = persistStateIfChanged(statePath, st, before, now)
	return err
}

// RecordAuthorizationBlocked annotates research state when AUTO_ADMISSION_TOKEN is unavailable.
func RecordAuthorizationBlocked(statePath, planPath, reason string) error {
	return RecordAuthorizationBlockedWithKind("admission", statePath, planPath, reason)
}

// =========================================================================
// 5. Maintenance Actions
// =========================================================================

// RunMaintenanceActionsFromReports builds a maintenance plan JSON from audit/review reports.
func RunMaintenanceActionsFromReports(statePath, asnAuditPath, reviewPath, outPath string) error {
	return RunMaintenanceActionsFromReportsWithOptions(MaintenanceActionsOptions{
		StatePath:    statePath,
		ASNAuditPath: asnAuditPath,
		ReviewPath:   reviewPath,
		OutPath:      outPath,
	})
}

// =========================================================================
// 6. Admission PR Preflight & Reconcile
// =========================================================================

// admissionGitHubClient never follows redirects carrying a writer credential.
func admissionGitHubClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func validAdmissionRepo(repo string) bool {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, ch := range part {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-", ch) {
				return false
			}
		}
	}
	return true
}

func admissionGitHubGET(client *http.Client, repo, suffix, token string, dest any) (int, error) {
	if !validAdmissionRepo(repo) {
		return 0, fmt.Errorf("invalid repository")
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+repo+suffix, nil)
	if err != nil {
		return 0, fmt.Errorf("invalid API request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("GitHub API unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("GitHub API status %d", resp.StatusCode)
	}
	const maxBody = 4 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return resp.StatusCode, fmt.Errorf("GitHub API response unavailable or oversized")
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		return resp.StatusCode, fmt.Errorf("invalid GitHub API response")
	}
	return resp.StatusCode, nil
}

// RunAdmissionPRPreflight checks the actual repository push permission.
func RunAdmissionPRPreflight(repo string) map[string]any {
	return admissionPRPreflight(repo, strings.TrimSpace(os.Getenv("AUTO_ADMISSION_TOKEN")), admissionGitHubClient())
}

func admissionPRPreflight(repo, token string, client *http.Client) map[string]any {
	doc := map[string]any{
		"repository": repo,
		"token_ok":   false,
		"reason":     "missing_auto_admission_token",
	}
	if token == "" {
		return doc
	}
	var meta struct {
		Permissions struct {
			Push bool `json:"push"`
		} `json:"permissions"`
	}
	status, err := admissionGitHubGET(client, repo, "", token, &meta)
	switch {
	case status == http.StatusUnauthorized:
		doc["reason"] = "token_expired_or_revoked_401"
	case status == http.StatusForbidden:
		doc["reason"] = "token_insufficient_permissions_403"
	case err != nil && status == http.StatusOK:
		doc["reason"] = "token_preflight_invalid_response"
	case err != nil:
		doc["reason"] = "token_preflight_api_error"
	case !meta.Permissions.Push:
		doc["reason"] = "token_insufficient_permissions_403"
	default:
		doc["token_ok"] = true
		doc["reason"] = "ok"
	}
	return doc
}

// RunAdmissionPRReconcile checks open managed PRs in both writer branches.
// Publication/state lifecycle reconciliation must also be completed before enabling writers.
func RunAdmissionPRReconcile(mode, repo, outPath string) error {
	doc, err := admissionPRLocks(mode, repo, strings.TrimSpace(os.Getenv("GH_TOKEN")), admissionGitHubClient())
	if err != nil {
		return err
	}
	return writeJSON(outPath, doc)
}

func admissionPRLocks(mode, repo, token string, client *http.Client) (map[string]any, error) {
	if !validAdmissionRepo(repo) || token == "" {
		return nil, fmt.Errorf("repository and read-only GH_TOKEN required for managed PR reconciliation")
	}
	if mode != "reconcile" && mode != "reconcile-maintenance" {
		return nil, fmt.Errorf("unknown reconciliation mode")
	}
	owner, _, _ := strings.Cut(repo, "/")
	numbers := []int{}
	for _, branch := range []string{"auto/v42-asn-admission", "auto/v42-maintenance-actions"} {
		var prs []struct {
			Number int    `json:"number"`
			State  string `json:"state"`
			Head   struct {
				Ref string `json:"ref"`
			} `json:"head"`
		}
		suffix := "/pulls?state=open&per_page=100&head=" + url.QueryEscape(owner+":"+branch)
		if _, err := admissionGitHubGET(client, repo, suffix, token, &prs); err != nil {
			return nil, err
		}
		if prs == nil {
			return nil, fmt.Errorf("invalid managed PR list")
		}
		for _, pr := range prs {
			if pr.Number <= 0 || pr.State != "open" || pr.Head.Ref != branch {
				return nil, fmt.Errorf("unexpected managed PR metadata")
			}
			numbers = append(numbers, pr.Number)
		}
	}
	var number any
	if len(numbers) > 0 {
		number = numbers[0]
	}
	return map[string]any{
		"schema":           1,
		"mode":             mode,
		"checked_at":       time.Now().UTC().Format(time.RFC3339),
		"active_pr_locked": len(numbers) > 0,
		"active_pr_number": number,
		"active_prs":       numbers,
	}, nil
}
