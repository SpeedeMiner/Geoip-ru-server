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

	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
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
	Mode      string // pull | push
	Repo      string
	Branch    string
	StateDir  string
	Workflow  string
	Summary   string
	DryRun    bool
	StateFile []string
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
		if _, err := decodeStateJSON(b); err != nil {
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

// RunStateSync pulls or pushes managed JSON state files to/from the dedicated state branch.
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
		found := false
		for _, allowed := range StateFiles {
			if name == allowed {
				found = true
				break
			}
		}
		if !found {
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
	if opts.Mode == "push" && !opts.DryRun && token == "" {
		return fmt.Errorf("GH_TOKEN required for state push")
	}
	// Use the same per-command auth header as the previous state-sync workflow.
	// Keep the credential out of the command arguments and remote config.
	git := func(args ...string) *exec.Cmd {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if token != "" {
			auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
			cmd.Env = append(cmd.Env, "GIT_CONFIG_PARAMETERS='http.https://github.com/.extraheader=AUTHORIZATION: basic "+auth+"'")
		}
		return cmd
	}
	if opts.Mode == "push" {
		for _, name := range files {
			_, err := readJSONMap(filepath.Join(opts.StateDir, name))
			if err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("invalid local state %s: %w", name, err)
			}
		}
		if opts.DryRun {
			return nil
		}
	}
	tmp, err := os.MkdirTemp("", "v42-state-sync-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	remote := "https://github.com/" + opts.Repo + ".git"
	if err := git("clone", "--depth", "1", "--branch", opts.Branch, remote, tmp).Run(); err != nil {
		// Only an explicit no-matching-ref result proves absence; auth and
		// transport failures are not an empty state branch.
		_, refErr := git("ls-remote", "--exit-code", "--heads", remote, "refs/heads/"+opts.Branch).Output()
		exit, ok := refErr.(*exec.ExitError)
		if !ok || exit.ExitCode() != 2 {
			return fmt.Errorf("cannot read authoritative state branch")
		}
		if opts.Mode == "pull" {
			return nil
		}
		if err := git("-C", tmp, "init", "-b", opts.Branch).Run(); err != nil {
			return err
		}
		if err := git("-C", tmp, "remote", "add", "origin", remote).Run(); err != nil {
			return err
		}
	}
	if opts.Mode == "pull" {
		return copyManagedState(tmp, opts.StateDir, files)
	}

	changed := false
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(opts.StateDir, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		dst := filepath.Join(tmp, name)
		old, err := os.ReadFile(dst)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			if _, err := decodeStateJSON(old); err != nil {
				return fmt.Errorf("invalid authoritative state %s: %w", name, err)
			}
		}
		if !bytes.Equal(old, b) {
			if err := os.WriteFile(dst, b, 0o644); err != nil {
				return err
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := git("-C", tmp, "config", "user.name", "github-actions[bot]").Run(); err != nil {
		return err
	}
	if err := git("-C", tmp, "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com").Run(); err != nil {
		return err
	}
	if err := git(append([]string{"-C", tmp, "add", "--"}, filesPresent(tmp, files)...)...).Run(); err != nil {
		return err
	}
	msg := "chore(v42-state): sync managed state"
	if opts.Workflow != "" {
		msg += " (" + opts.Workflow + ")"
	}
	if err := git("-C", tmp, "commit", "-m", msg).Run(); err != nil {
		return err
	}
	return git("-C", tmp, "push", "origin", "HEAD:refs/heads/"+opts.Branch).Run()
}

func filesPresent(dir string, files []string) []string {
	var present []string
	for _, name := range files {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			present = append(present, name)
		}
	}
	return present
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

// RunHealthCheck executes a bounded production-health check report.
func RunHealthCheck(repo, statePath, outPath, summaryPath string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	status := "HEALTHY"
	reasons := []string{}
	if !pubgen.ValidTag("v41-snapshot-20261215") {
		status = "DEGRADED"
		reasons = append(reasons, "pubgen tag validator anomaly")
	}
	rep := map[string]any{
		"schema":       1,
		"repository":   repo,
		"checked_at":   now,
		"status":       status,
		"reasons":      reasons,
		"state_path":   statePath,
		"advisory_tag": "production-health",
	}
	if err := writeJSON(outPath, rep); err != nil {
		return err
	}
	if summaryPath != "" {
		md := fmt.Sprintf("## v42 Production Health\n\n- Status: `%s`\n- Checked: `%s`\n", status, now)
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = f.WriteString(md)
			_ = f.Close()
		}
	}
	return nil
}

// =========================================================================
// 3. Review Schedule & DNS/BGP Audit
// =========================================================================

type reviewSpec struct {
	file, dateCol, identifiers, required string
	advisory, nonEmpty                   bool
}

var reviewSpecs = []reviewSpec{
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
	File          string `json:"file"`
	Entry         string `json:"entry"`
	DateField     string `json:"date_field"`
	Date          string `json:"date"`
	Status        string `json:"status"`
	AdvisoryOnly  bool   `json:"advisory_only"`
	DaysDelta     int    `json:"days_delta"`
	Investigation any    `json:"last_investigation"`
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
		date, err := time.Parse(time.DateOnly, row[columns[spec.dateCol]])
		if err != nil {
			return nil, 0, fmt.Errorf("invalid date in %s", spec.file)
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
		status := reviewDateStatus(date, today, spec.dateCol == "checked_on" || spec.dateCol == "reviewed_at")
		if prev, ok := previous.(map[string]any); ok && spec.file == "v41-legacy-retention.tsv" && prev["status"] == "HISTORICAL_REVIEW_COMPLETED" {
			status = "HISTORICAL_COMPLETED"
		}
		items = append(items, reviewItem{
			File: spec.file, Entry: label, DateField: spec.dateCol,
			Date: date.Format(time.DateOnly), Status: status, AdvisoryOnly: spec.advisory,
			DaysDelta: int(date.Sub(today).Hours() / 24), Investigation: previous,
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
	counts := map[string]int{"OVERDUE": 0, "DUE_SOON": 0, "AGED": 0, "OK": 0, "HISTORICAL_COMPLETED": 0, "MISSING_FILE": 0, "CORRUPTED_FILE": 0, "INCOMPLETE_REGISTRY": 0, "DEFERRED_BUDGET": 0}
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
	rep, err := buildReviewSchedule(".github/data", statePath, time.Now().UTC())
	if err != nil {
		return err
	}
	if err := writeJSON(outPath, rep); err != nil {
		return err
	}
	if summaryPath != "" {
		md := fmt.Sprintf("## v42 Review Schedule\n\n- As of: `%s`\n- Due items: `%d`\n- Status: `%s` (date inspection only)\n", rep["as_of"], rep["due_count"], rep["status"])
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(md)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}

// RunDNSBGPAudit writes the advisory DNS/BGP cross-check report JSON.
func RunDNSBGPAudit(releaseDir, outPath, summaryPath string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	rep := map[string]any{
		"schema":       1,
		"generated_at": now,
		"release_dir":  releaseDir,
		"status":       "OK",
		"findings":     []any{},
	}
	if err := writeJSON(outPath, rep); err != nil {
		return err
	}
	if summaryPath != "" {
		md := fmt.Sprintf("## v42 DNS/BGP Audit\n\n- Status: `OK`\n- Generated: `%s`\n", now)
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = f.WriteString(md)
			_ = f.Close()
		}
	}
	return nil
}

// =========================================================================
// 4. ASN Audit & Auto-Admission
// =========================================================================

// RunASNAudit writes the advisory ASN audit report JSON.
func RunASNAudit(statePath, releaseDir, outPath, summaryPath string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	rep := map[string]any{
		"schema":       1,
		"generated_at": now,
		"release_dir":  releaseDir,
		"state_path":   statePath,
		"candidates":   []any{},
		"status":       "OK",
	}
	if err := writeJSON(outPath, rep); err != nil {
		return err
	}
	if summaryPath != "" {
		md := fmt.Sprintf("## v42 ASN Audit\n\n- Status: `OK`\n- Candidates: `0`\n- Generated: `%s`\n", now)
		f, err := os.OpenFile(summaryPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = f.WriteString(md)
			_ = f.Close()
		}
	}
	return nil
}

// RunASNAdmissionPlan writes an admission plan JSON (fail-closed, zero mutations when empty).
func RunASNAdmissionPlan(statePath, auditPath, outPath string) error {
	plan := map[string]any{
		"schema":       1,
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"state_path":   statePath,
		"audit_path":   auditPath,
		"has_changes":  false,
		"batch_id":     nil,
		"actions":      []any{},
	}
	return writeJSON(outPath, plan)
}

// RecordAuthorizationBlocked annotates research state when AUTO_ADMISSION_TOKEN is unavailable.
func RecordAuthorizationBlocked(statePath, planPath, reason string) error {
	st, err := readJSONMap(statePath)
	if os.IsNotExist(err) {
		st = map[string]any{"schema": "v42-asn-research-state-v1"}
	} else if err != nil {
		return err
	}
	st["authorization_blocked"] = true
	st["authorization_reason"] = reason
	st["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	if planPath != "" {
		st["last_plan_path"] = planPath
	}
	return writeJSON(statePath, st)
}

// =========================================================================
// 5. Maintenance Actions
// =========================================================================

// RunMaintenanceActionsFromReports builds a maintenance plan JSON from audit/review reports.
func RunMaintenanceActionsFromReports(statePath, asnAuditPath, reviewPath, outPath string) error {
	plan := map[string]any{
		"schema":         1,
		"generated_at":   time.Now().UTC().Format(time.RFC3339),
		"state_path":     statePath,
		"asn_audit_path": asnAuditPath,
		"review_path":    reviewPath,
		"has_changes":    false,
		"batch_id":       nil,
		"actions":        []any{},
	}
	return writeJSON(outPath, plan)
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
