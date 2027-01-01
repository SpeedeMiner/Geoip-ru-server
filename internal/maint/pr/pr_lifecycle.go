package pr

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// ManagedAdmissionBranch is the dedicated branch for automated ASN admission PRs.
	ManagedAdmissionBranch = "auto/v42-asn-admission"
	// ManagedMaintenanceBranch is the dedicated branch for automated maintenance PRs.
	ManagedMaintenanceBranch = "auto/v42-maintenance-actions"

	// DefaultMaxEvidenceAgeDays matches pinned v42 admission evidence freshness.
	DefaultMaxEvidenceAgeDays = 14
	// DefaultClosedPRCooldown prevents infinite PR reopening after a closed-without-merge PR.
	DefaultClosedPRCooldown = 24 * time.Hour
	// DefaultIntermediateStateTimeout bounds how long a batch or candidate may stay
	// in an intermediate PR/CI state before deterministic requeue.
	DefaultIntermediateStateTimeout = 24 * time.Hour
)

// RequiredPRChecks is the pinned set of required CI checks on managed PRs.
var RequiredPRChecks = []string{"build", "lint", "pr-evidence", "publish-preflight"}

// AllowedManagedPRAuthors lists the only authors permitted to own open managed PRs.
var AllowedManagedPRAuthors = map[string]bool{
	"github-actions[bot]": true,
	"app/github-actions":  true,
	"SpeedeMiner":         true,
}

var admissionTerminalOrHandledStatuses = map[string]bool{
	"PUBLISHED":            true,
	"REQUEUED_NO_PR":       true,
	"REQUEUED_PR_MISSING":  true,
	"TIMED_OUT_REQUEUED":   true,
	"CLOSED_WITHOUT_MERGE": true,
	"SUPERSEDED_REQUEUED":  true,
	"PUSH_OR_PR_FAILED":    true,
}

var maintenanceTerminalOrHandledStatuses = map[string]bool{
	"PUBLISHED":            true,
	"REQUEUED_NO_PR":       true,
	"REQUEUED_PR_MISSING":  true,
	"TIMED_OUT_REQUEUED":   true,
	"CLOSED_WITHOUT_MERGE": true,
	"SUPERSEDED_REQUEUED":  true,
	"PUSH_OR_PR_FAILED":    true,
}

var activeAdmissionPRStatuses = map[string]bool{
	"ADMISSION_PLANNED":  true,
	"VALIDATION_PENDING": true,
	"VALIDATION_FAILED":  true,
	"PR_CREATED":         true,
	"PR_PENDING":         true,
	"CI_PENDING":         true,
	"CI_FAILED":          true,
	"MERGE_PENDING":      true,
}

// PRCheckRun models a GitHub check-run or commit status entry.
type PRCheckRun struct {
	Name       string `json:"name,omitempty"`
	Context    string `json:"context,omitempty"`
	Status     string `json:"status,omitempty"`
	Conclusion string `json:"conclusion,omitempty"`
	State      string `json:"state,omitempty"`
	HeadSHA    string `json:"head_sha,omitempty"`
}

// ManagedPR models a GitHub pull request snapshot used for deterministic reconciliation.
type ManagedPR struct {
	Number            int          `json:"number"`
	NodeID            string       `json:"node_id,omitempty"`
	URL               string       `json:"url,omitempty"`
	State             string       `json:"state"`
	HeadRefName       string       `json:"headRefName,omitempty"`
	HeadRefOid        string       `json:"headRefOid,omitempty"`
	BaseRefOid        string       `json:"baseRefOid,omitempty"`
	MergeCommitOid    string       `json:"merge_commit_sha,omitempty"`
	AuthorLogin       string       `json:"author_login,omitempty"`
	AutoMergeRequest  bool         `json:"auto_merge_request,omitempty"`
	Body              string       `json:"body,omitempty"`
	EvidenceHash      string       `json:"evidence_fingerprint,omitempty"`
	StatusCheckRollup []PRCheckRun `json:"statusCheckRollup,omitempty"`
	ClosedAt          string       `json:"closed_at,omitempty"`
	MergedAt          string       `json:"merged_at,omitempty"`
	UpdatedAt         string       `json:"updated_at,omitempty"`
}

// PRCheckEvaluation summarizes check-run status bound to an exact head SHA.
type PRCheckEvaluation struct {
	Status          string            `json:"status"`
	Checks          map[string]string `json:"checks"`
	FailedChecks    []string          `json:"failed_checks"`
	StaleCheckNames []string          `json:"stale_check_names,omitempty"`
	HeadSHAMismatch bool              `json:"head_sha_mismatch,omitempty"`
}

// IsValidSHA40 reports whether s is a 40-character lowercase hexadecimal Git SHA.
func IsValidSHA40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// CheckManagedBranchSafety verifies that a managed branch has no duplicate,
// foreign, manually-modified, base-drifted, or mid-CI/auto-merge open PRs.
func CheckManagedBranchSafety(
	openPRs []ManagedPR,
	managedBranch string,
	expectedHeadSHA string,
	expectedBaseSHA string,
	allowedAuthors map[string]bool,
) (bool, string) {
	if allowedAuthors == nil {
		allowedAuthors = AllowedManagedPRAuthors
	}
	var matching []ManagedPR
	for _, pr := range openPRs {
		if strings.ToUpper(strings.TrimSpace(pr.State)) != "OPEN" {
			continue
		}
		ref := pr.HeadRefName
		if ref == "" {
			ref = managedBranch
		}
		if ref == managedBranch {
			matching = append(matching, pr)
		}
	}
	if len(matching) > 1 {
		return false, "duplicate_pr_detected"
	}
	if len(matching) == 0 {
		return true, "ok"
	}
	pr := matching[0]
	if pr.AuthorLogin != "" && !allowedAuthors[pr.AuthorLogin] {
		return false, "foreign_pr_detected:" + pr.AuthorLogin
	}
	if expectedHeadSHA != "" && pr.HeadRefOid != "" && pr.HeadRefOid != expectedHeadSHA {
		return false, "manual_commits_on_managed_branch"
	}
	if expectedBaseSHA != "" && pr.BaseRefOid != "" && pr.BaseRefOid != expectedBaseSHA {
		return false, "base_sha_mismatch"
	}
	if pr.AutoMergeRequest {
		return false, "ci_or_automerge_in_progress"
	}
	for _, item := range pr.StatusCheckRollup {
		st := strings.ToUpper(strings.TrimSpace(item.Status))
		switch st {
		case "QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED":
			return false, "ci_or_automerge_in_progress"
		}
	}
	return true, "ok"
}

// CheckManagedBranchSafetyForRefresh mirrors CheckManagedBranchSafety except
// that a single safe managed PR whose baseRefOid lags behind freshBaseSHA may
// be refreshed/rebased even if auto-merge was previously requested.
func CheckManagedBranchSafetyForRefresh(
	openPRs []ManagedPR,
	managedBranch string,
	expectedHeadSHA string,
	freshBaseSHA string,
	allowedAuthors map[string]bool,
) (bool, string) {
	if allowedAuthors == nil {
		allowedAuthors = AllowedManagedPRAuthors
	}
	var matching []ManagedPR
	for _, pr := range openPRs {
		if strings.ToUpper(strings.TrimSpace(pr.State)) != "OPEN" {
			continue
		}
		ref := pr.HeadRefName
		if ref == "" {
			ref = managedBranch
		}
		if ref == managedBranch {
			matching = append(matching, pr)
		}
	}
	if len(matching) > 1 {
		return false, "duplicate_pr_detected"
	}
	if len(matching) == 0 {
		return true, "ok"
	}
	pr := matching[0]
	if pr.AuthorLogin != "" && !allowedAuthors[pr.AuthorLogin] {
		return false, "foreign_pr_detected:" + pr.AuthorLogin
	}
	if expectedHeadSHA != "" && pr.HeadRefOid != "" && pr.HeadRefOid != expectedHeadSHA {
		return false, "manual_commits_on_managed_branch"
	}
	for _, item := range pr.StatusCheckRollup {
		st := strings.ToUpper(strings.TrimSpace(item.Status))
		switch st {
		case "QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED":
			return false, "ci_or_automerge_in_progress"
		}
	}
	staleBase := freshBaseSHA != "" && pr.BaseRefOid != "" && pr.BaseRefOid != freshBaseSHA
	if pr.AutoMergeRequest && !staleBase {
		return false, "ci_or_automerge_in_progress"
	}
	return true, "ok"
}

// EvaluatePRChecks classifies PR check runs against RequiredPRChecks while
// enforcing exact head SHA binding. Check runs belonging to a different commit
// SHA are ignored and reported in StaleCheckNames.
func EvaluatePRChecks(pr ManagedPR, expectedHeadSHA string) PRCheckEvaluation {
	eval := PRCheckEvaluation{
		Status: "PENDING",
		Checks: map[string]string{},
	}
	targetSHA := expectedHeadSHA
	if targetSHA != "" && pr.HeadRefOid != targetSHA {
		eval.HeadSHAMismatch = true
	}
	if targetSHA == "" {
		targetSHA = pr.HeadRefOid
	}

	staleSeen := map[string]bool{}
	for _, item := range pr.StatusCheckRollup {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = strings.TrimSpace(item.Context)
		}
		if name == "" {
			continue
		}
		// Exact-SHA guard: ignore check runs pinned to a different commit SHA.
		if item.HeadSHA != "" {
			if (targetSHA != "" && item.HeadSHA != targetSHA) ||
				(pr.HeadRefOid != "" && item.HeadSHA != pr.HeadRefOid) {
				if !staleSeen[name] {
					staleSeen[name] = true
					eval.StaleCheckNames = append(eval.StaleCheckNames, name)
				}
				continue
			}
		}
		status := strings.ToUpper(strings.TrimSpace(item.Status))
		conclusion := strings.ToUpper(strings.TrimSpace(item.Conclusion))
		if conclusion == "" {
			conclusion = strings.ToUpper(strings.TrimSpace(item.State))
		}
		switch {
		case conclusion == "SUCCESS" || conclusion == "NEUTRAL" || conclusion == "SKIPPED":
			eval.Checks[name] = "SUCCESS"
		case isFailedCheckConclusion(conclusion):
			eval.Checks[name] = conclusion
		case isPendingCheckStatus(status) || conclusion == "PENDING":
			eval.Checks[name] = "PENDING"
		case status == "COMPLETED" && conclusion != "":
			eval.Checks[name] = conclusion
		default:
			eval.Checks[name] = "PENDING"
		}
	}
	sort.Strings(eval.StaleCheckNames)

	for name, st := range eval.Checks {
		if isFailedCheckConclusion(st) {
			eval.FailedChecks = append(eval.FailedChecks, name)
		}
	}
	sort.Strings(eval.FailedChecks)
	if len(eval.FailedChecks) > 0 {
		eval.Status = "FAILED"
		return eval
	}
	if eval.HeadSHAMismatch {
		eval.Status = "PENDING"
		return eval
	}
	if len(eval.Checks) == 0 {
		eval.Status = "PENDING"
		return eval
	}
	for _, req := range RequiredPRChecks {
		if eval.Checks[req] != "SUCCESS" {
			eval.Status = "PENDING"
			return eval
		}
	}
	for _, st := range eval.Checks {
		if st == "PENDING" {
			eval.Status = "PENDING"
			return eval
		}
	}
	eval.Status = "SUCCESS"
	return eval
}

func isFailedCheckConclusion(c string) bool {
	switch c {
	case "FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE", "CANCELLED", "ERROR":
		return true
	default:
		return false
	}
}

func isPendingCheckStatus(s string) bool {
	switch s {
	case "QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED":
		return true
	default:
		return false
	}
}

// IsMergePublished reports whether mergeSHA is confirmed included in a published
// release manifest whose source_commit is equal to or a descendant of mergeSHA.
func IsMergePublished(
	mergeSHA string,
	publishedManifest map[string]any,
	publishedReleaseConfirmed bool,
	isAncestor func(ancestor, descendant string) bool,
) bool {
	if !publishedReleaseConfirmed || publishedManifest == nil || !IsValidSHA40(mergeSHA) {
		return false
	}
	srcCommit := strings.TrimSpace(researchText(publishedManifest["source_commit"]))
	if !IsValidSHA40(srcCommit) {
		return false
	}
	if mergeSHA == srcCommit {
		return true
	}
	if isAncestor != nil {
		return isAncestor(mergeSHA, srcCommit)
	}
	return false
}

func appendUniqueError(batch map[string]any, reason string) bool {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return false
	}
	existing := toStringSlice(batch["error_reasons"])
	for _, e := range existing {
		if e == reason {
			return false
		}
	}
	existing = append(existing, reason)
	out := make([]any, len(existing))
	for i, s := range existing {
		out[i] = s
	}
	batch["error_reasons"] = out
	return true
}

func toStringSlice(v any) []string {
	switch raw := v.(type) {
	case []string:
		return append([]string{}, raw...)
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func toIntSlice(v any) []int {
	switch raw := v.(type) {
	case []int:
		return append([]int{}, raw...)
	case []any:
		out := make([]int, 0, len(raw))
		for _, item := range raw {
			if n := stateInt(item); n > 0 {
				out = append(out, n)
			}
		}
		return out
	default:
		return nil
	}
}

func stringMapEqual(a any, b map[string]string) bool {
	am, ok := a.(map[string]any)
	if !ok {
		if len(b) == 0 && a == nil {
			return true
		}
		return false
	}
	if len(am) != len(b) {
		return false
	}
	for k, v := range b {
		av, exists := am[k]
		if !exists || fmt.Sprint(av) != v {
			return false
		}
	}
	return true
}

func clonePRMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = clonePRValue(v)
	}
	return out
}

func clonePRValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return clonePRMap(tv)
	case []any:
		cp := make([]any, len(tv))
		for i, elem := range tv {
			cp[i] = clonePRValue(elem)
		}
		return cp
	default:
		return v
	}
}

func isCandidateEvidenceFresh(cand map[string]any, now time.Time, maxAgeDays int) bool {
	if maxAgeDays <= 0 {
		maxAgeDays = DefaultMaxEvidenceAgeDays
	}
	dec, _ := cand["decision_record"].(map[string]any)
	tsRaw := ""
	if dec != nil {
		tsRaw = strings.TrimSpace(researchText(dec["evidence_timestamp"]))
	}
	if tsRaw == "" {
		tsRaw = strings.TrimSpace(researchText(cand["last_researched_at"]))
	}
	if tsRaw == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, tsRaw)
	if err != nil {
		return false
	}
	age := now.UTC().Sub(ts.UTC())
	if age < -5*time.Minute {
		return false
	}
	return age <= time.Duration(maxAgeDays)*24*time.Hour
}

// =========================================================================
// Admission Lifecycle Transitions (in-memory)
// =========================================================================

// RecordAdmissionValidationOutcome updates an admission batch and its candidates
// after pre-PR local validation gates pass or fail.
func RecordAdmissionValidationOutcome(
	state map[string]any,
	batchID string,
	passed bool,
	errorReason string,
	now time.Time,
) error {
	batches := ensureMap(state, "admission_batches")
	batch, ok := batches[batchID].(map[string]any)
	if !ok {
		return fmt.Errorf("unknown admission batch %q", batchID)
	}
	nowUTC := now.UTC()
	nowISO := nowUTC.Format(time.RFC3339)
	newStatus := "ADMISSION_PLANNED"
	nextAt := nowUTC.Add(6 * time.Hour).Format(time.RFC3339)
	if !passed {
		newStatus = "VALIDATION_FAILED"
		nextAt = nowUTC.Add(24 * time.Hour).Format(time.RFC3339)
	}
	changed := researchText(batch["status"]) != newStatus
	batch["status"] = newStatus
	if !passed && errorReason != "" {
		if appendUniqueError(batch, errorReason) {
			changed = true
		}
	}
	if changed {
		batch["updated_at"] = nowISO
		batch["next_check_at"] = nextAt
	}
	cands, _ := state["candidates"].(map[string]any)
	for _, asn := range toIntSlice(batch["asns"]) {
		cand, ok := cands[strconv.Itoa(asn)].(map[string]any)
		if !ok {
			continue
		}
		if researchText(cand["lifecycle_status"]) != newStatus || (!passed && errorReason != "" && researchText(cand["deferred_reason"]) != errorReason) {
			cand["lifecycle_status"] = newStatus
			cand["state_changed_at"] = nowISO
			cand["next_recheck_at"] = nextAt
			if !passed && errorReason != "" {
				cand["deferred_reason"] = errorReason
			}
		}
	}
	return nil
}

// RecordAdmissionAuthBlocked preserves an admission batch/plan as BLOCKED_AUTHORIZATION
// without creating a PR.
func RecordAdmissionAuthBlocked(
	state map[string]any,
	batchID string,
	plan map[string]any,
	reason string,
	now time.Time,
) string {
	if reason == "" {
		reason = "missing_auto_admission_token"
	}
	nowUTC := now.UTC()
	nowISO := nowUTC.Format(time.RFC3339)
	nextAt := nowUTC.Add(24 * time.Hour).Format(time.RFC3339)
	batches := ensureMap(state, "admission_batches")
	cands := ensureMap(state, "candidates")

	targetID := batchID
	var asns []int
	if targetID != "" {
		if batch, ok := batches[targetID].(map[string]any); ok {
			changed := researchText(batch["status"]) != "BLOCKED_AUTHORIZATION"
			batch["status"] = "BLOCKED_AUTHORIZATION"
			if appendUniqueError(batch, reason) {
				changed = true
			}
			if changed {
				batch["updated_at"] = nowISO
				batch["next_check_at"] = nextAt
			}
			asns = toIntSlice(batch["asns"])
		}
	}
	if len(asns) == 0 && plan != nil && plan["has_changes"] == true {
		if targetID == "" {
			targetID = researchText(plan["batch_id"])
		}
		if targetID == "" {
			fp := researchText(plan["evidence_fingerprint"])
			if len(fp) > 12 {
				fp = fp[:12]
			}
			targetID = fmt.Sprintf("adm-%s-%s", nowUTC.Format("20060102T150405Z"), fp)
		}
		asns = toIntSlice(plan["selected_asns"])
		asnsAny := make([]any, len(asns))
		for i, a := range asns {
			asnsAny[i] = a
		}
		branch := researchText(plan["branch"])
		if branch == "" {
			branch = ManagedAdmissionBranch
		}
		createdAt := researchText(plan["created_at"])
		if createdAt == "" {
			createdAt = nowISO
		}
		batches[targetID] = map[string]any{
			"batch_id":               targetID,
			"asns":                   asnsAny,
			"branch":                 branch,
			"pr_number":              nil,
			"pr_url":                 "",
			"head_sha":               "",
			"base_sha":               researchText(plan["base_sha"]),
			"evidence_fingerprint":   researchText(plan["evidence_fingerprint"]),
			"created_at":             createdAt,
			"updated_at":             nowISO,
			"status":                 "BLOCKED_AUTHORIZATION",
			"ci_status":              "NOT_STARTED",
			"ci_checks":              map[string]any{},
			"auto_merge_enabled":     false,
			"merge_sha":              "",
			"publication_status":     "NOT_STARTED",
			"published_snapshot_tag": "",
			"published_at":           "",
			"error_reasons":          []any{reason},
			"next_check_at":          nextAt,
		}
	}
	for _, asn := range asns {
		cand, ok := cands[strconv.Itoa(asn)].(map[string]any)
		if !ok {
			continue
		}
		if researchText(cand["lifecycle_status"]) != "BLOCKED_AUTHORIZATION" || researchText(cand["deferred_reason"]) != reason {
			cand["lifecycle_status"] = "BLOCKED_AUTHORIZATION"
			cand["admission_batch_id"] = targetID
			cand["deferred_reason"] = reason
			cand["state_changed_at"] = nowISO
			cand["next_recheck_at"] = nextAt
		}
	}
	return targetID
}

// RollbackUncreatedAdmissionPR rolls back an admission batch whose PR could not
// be pushed or created, never leaving candidates stuck in PR_PENDING.
func RollbackUncreatedAdmissionPR(
	state map[string]any,
	batchID string,
	reason string,
	isAuthError bool,
	maxEvidenceAgeDays int,
	now time.Time,
) {
	if isAuthError {
		RecordAdmissionAuthBlocked(state, batchID, nil, reason, now)
		return
	}
	batches := ensureMap(state, "admission_batches")
	batch, ok := batches[batchID].(map[string]any)
	if !ok {
		return
	}
	nowUTC := now.UTC()
	nowISO := nowUTC.Format(time.RFC3339)
	changed := researchText(batch["status"]) != "PUSH_OR_PR_FAILED"
	batch["status"] = "PUSH_OR_PR_FAILED"
	if appendUniqueError(batch, reason) {
		changed = true
	}
	if changed {
		batch["updated_at"] = nowISO
	}
	cands, _ := state["candidates"].(map[string]any)
	for _, asn := range toIntSlice(batch["asns"]) {
		cand, ok := cands[strconv.Itoa(asn)].(map[string]any)
		if !ok {
			continue
		}
		newSt := "RECHECK_PENDING"
		if isCandidateEvidenceFresh(cand, nowUTC, maxEvidenceAgeDays) {
			newSt = "AUTO_APPROVED"
		}
		cand["lifecycle_status"] = newSt
		cand["deferred_reason"] = reason
		cand["state_changed_at"] = nowISO
		cand["next_recheck_at"] = nowISO
		delete(cand, "admission_batch_id")
		delete(cand, "pr_number")
	}
}

// RecordAdmissionPRCreated binds a confirmed PR number, URL, and exact 40-char
// head/base SHAs to an admission batch. Idempotent if already bound identically.
func RecordAdmissionPRCreated(
	state map[string]any,
	batchID string,
	prNumber int,
	prURL string,
	headSHA string,
	baseSHA string,
	autoMergeEnabled bool,
	now time.Time,
) error {
	if prNumber <= 0 {
		return fmt.Errorf("invalid pr_number: %d", prNumber)
	}
	if !IsValidSHA40(headSHA) || !IsValidSHA40(baseSHA) {
		return fmt.Errorf("head_sha and base_sha must be 40-char lowercase hex SHAs")
	}
	batches := ensureMap(state, "admission_batches")
	batch, ok := batches[batchID].(map[string]any)
	if !ok {
		return fmt.Errorf("unknown admission batch: %s", batchID)
	}
	alreadySynced := stateInt(batch["pr_number"]) == prNumber &&
		researchText(batch["pr_url"]) == prURL &&
		researchText(batch["head_sha"]) == headSHA &&
		researchText(batch["base_sha"]) == baseSHA &&
		batch["auto_merge_enabled"] == autoMergeEnabled &&
		researchText(batch["status"]) == "PR_CREATED"
	if alreadySynced {
		return nil
	}

	nowUTC := now.UTC()
	nowISO := nowUTC.Format(time.RFC3339)
	nextAt := nowUTC.Add(24 * time.Hour).Format(time.RFC3339)
	batch["pr_number"] = prNumber
	batch["pr_url"] = prURL
	batch["head_sha"] = headSHA
	batch["base_sha"] = baseSHA
	batch["auto_merge_enabled"] = autoMergeEnabled
	batch["ci_status"] = "PENDING"
	batch["status"] = "PR_CREATED"
	batch["updated_at"] = nowISO
	batch["next_check_at"] = nextAt

	cands, _ := state["candidates"].(map[string]any)
	for _, asn := range toIntSlice(batch["asns"]) {
		cand, ok := cands[strconv.Itoa(asn)].(map[string]any)
		if !ok {
			continue
		}
		cand["lifecycle_status"] = "PR_CREATED"
		cand["admission_batch_id"] = batchID
		cand["pr_number"] = prNumber
		cand["state_changed_at"] = nowISO
		cand["next_recheck_at"] = nextAt
	}
	return nil
}

// =========================================================================
// Maintenance Lifecycle Transitions (in-memory)
// =========================================================================

// RecordMaintenanceValidationOutcome updates a maintenance batch and its actions
// after pre-PR validation gates pass or fail.
func RecordMaintenanceValidationOutcome(
	state map[string]any,
	batchID string,
	passed bool,
	errorReason string,
	now time.Time,
) error {
	batches := ensureMap(state, "batches")
	batch, ok := batches[batchID].(map[string]any)
	if !ok {
		return fmt.Errorf("unknown maintenance batch %q", batchID)
	}
	nowISO := now.UTC().Format(time.RFC3339)
	newStatus := "PLANNED"
	if !passed {
		newStatus = "VALIDATION_FAILED"
	}
	changed := researchText(batch["status"]) != newStatus
	batch["status"] = newStatus
	if !passed && errorReason != "" {
		if appendUniqueError(batch, errorReason) {
			changed = true
		}
	}
	if changed {
		batch["updated_at"] = nowISO
	}
	actionsMap, _ := state["actions"].(map[string]any)
	for _, aid := range toStringSlice(batch["action_ids"]) {
		act, ok := actionsMap[aid].(map[string]any)
		if !ok {
			continue
		}
		if researchText(act["execution_status"]) != newStatus {
			act["execution_status"] = newStatus
			act["updated_at"] = nowISO
		}
	}
	return nil
}

// RecordMaintenanceAuthBlocked preserves a maintenance batch/plan as BLOCKED_AUTHORIZATION.
func RecordMaintenanceAuthBlocked(
	state map[string]any,
	batchID string,
	plan map[string]any,
	reason string,
	now time.Time,
) string {
	if reason == "" {
		reason = "missing_auto_admission_token"
	}
	nowISO := now.UTC().Format(time.RFC3339)
	batches := ensureMap(state, "batches")
	actionsMap := ensureMap(state, "actions")

	bid := batchID
	if bid == "" && plan != nil {
		bid = researchText(plan["batch_id"])
	}
	if bid != "" {
		if batch, ok := batches[bid].(map[string]any); ok {
			changed := researchText(batch["status"]) != "BLOCKED_AUTHORIZATION"
			batch["status"] = "BLOCKED_AUTHORIZATION"
			if appendUniqueError(batch, reason) {
				changed = true
			}
			if changed {
				batch["updated_at"] = nowISO
			}
			for _, aid := range toStringSlice(batch["action_ids"]) {
				if act, ok := actionsMap[aid].(map[string]any); ok && researchText(act["execution_status"]) != "BLOCKED_AUTHORIZATION" {
					act["execution_status"] = "BLOCKED_AUTHORIZATION"
					act["updated_at"] = nowISO
				}
			}
			return bid
		}
	}
	if plan != nil && plan["has_changes"] == true && bid != "" {
		actionIDs := []any{}
		if rawActs, ok := plan["selected_actions"].([]any); ok {
			for _, raw := range rawActs {
				act, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				aid := researchText(act["action_id"])
				if aid == "" {
					continue
				}
				actionIDs = append(actionIDs, aid)
				cp := clonePRMap(act)
				cp["execution_status"] = "BLOCKED_AUTHORIZATION"
				cp["updated_at"] = nowISO
				actionsMap[aid] = cp
			}
		}
		branch := researchText(plan["branch"])
		if branch == "" {
			branch = ManagedMaintenanceBranch
		}
		touched := []any{}
		for _, f := range toStringSlice(plan["touched_files"]) {
			touched = append(touched, f)
		}
		batches[bid] = map[string]any{
			"batch_id":             bid,
			"action_ids":           actionIDs,
			"touched_files":        touched,
			"branch":               branch,
			"pr_number":            nil,
			"pr_url":               "",
			"head_sha":             "",
			"base_sha":             researchText(plan["base_sha"]),
			"evidence_fingerprint": researchText(plan["evidence_fingerprint"]),
			"status":               "BLOCKED_AUTHORIZATION",
			"error_reasons":        []any{reason},
			"created_at":           nowISO,
			"updated_at":           nowISO,
		}
	}
	return bid
}

// RollbackUncreatedMaintenancePR rolls back a maintenance batch whose PR could not
// be pushed or created.
func RollbackUncreatedMaintenancePR(
	state map[string]any,
	batchID string,
	reason string,
	isAuthError bool,
	now time.Time,
) {
	if isAuthError {
		RecordMaintenanceAuthBlocked(state, batchID, nil, reason, now)
		return
	}
	batches := ensureMap(state, "batches")
	batch, ok := batches[batchID].(map[string]any)
	if !ok {
		return
	}
	nowISO := now.UTC().Format(time.RFC3339)
	changed := researchText(batch["status"]) != "PUSH_OR_PR_FAILED"
	batch["status"] = "PUSH_OR_PR_FAILED"
	if appendUniqueError(batch, reason) {
		changed = true
	}
	if changed {
		batch["updated_at"] = nowISO
	}
	actionsMap, _ := state["actions"].(map[string]any)
	for _, aid := range toStringSlice(batch["action_ids"]) {
		if act, ok := actionsMap[aid].(map[string]any); ok {
			act["execution_status"] = "REQUEUED"
			act["updated_at"] = nowISO
		}
	}
}

// RecordMaintenancePRCreated binds a confirmed PR number, URL, and exact 40-char
// head/base SHAs to a maintenance batch. Idempotent if already bound identically.
func RecordMaintenancePRCreated(
	state map[string]any,
	batchID string,
	prNumber int,
	prURL string,
	headSHA string,
	baseSHA string,
	autoMergeEnabled bool,
	now time.Time,
) error {
	if prNumber <= 0 {
		return fmt.Errorf("invalid pr_number: %d", prNumber)
	}
	if !IsValidSHA40(headSHA) || !IsValidSHA40(baseSHA) {
		return fmt.Errorf("head_sha and base_sha must be 40-char lowercase hex SHAs")
	}
	batches := ensureMap(state, "batches")
	batch, ok := batches[batchID].(map[string]any)
	if !ok {
		return fmt.Errorf("unknown maintenance batch: %s", batchID)
	}
	alreadySynced := stateInt(batch["pr_number"]) == prNumber &&
		researchText(batch["pr_url"]) == prURL &&
		researchText(batch["head_sha"]) == headSHA &&
		researchText(batch["base_sha"]) == baseSHA &&
		batch["auto_merge_enabled"] == autoMergeEnabled &&
		researchText(batch["status"]) == "PR_CREATED"
	if alreadySynced {
		return nil
	}

	nowISO := now.UTC().Format(time.RFC3339)
	batch["pr_number"] = prNumber
	batch["pr_url"] = prURL
	batch["head_sha"] = headSHA
	batch["base_sha"] = baseSHA
	batch["auto_merge_enabled"] = autoMergeEnabled
	batch["ci_status"] = "PENDING"
	batch["status"] = "PR_CREATED"
	batch["updated_at"] = nowISO

	actionsMap, _ := state["actions"].(map[string]any)
	for _, aid := range toStringSlice(batch["action_ids"]) {
		if act, ok := actionsMap[aid].(map[string]any); ok {
			act["execution_status"] = "PR_CREATED"
			act["pr_number"] = prNumber
			act["pr_url"] = prURL
			act["head_sha"] = headSHA
			act["updated_at"] = nowISO
		}
	}
	return nil
}

// =========================================================================
// Admission & Maintenance Reconciliation (in-memory, exact-SHA, idempotent)
// =========================================================================

// AdmissionReconcileInput configures ReconcileAdmissionState.
type AdmissionReconcileInput struct {
	GitHubPRs                 []ManagedPR
	CurrentMainSHA            string
	KnownMainASNs             map[int]bool
	PublishedManifest         map[string]any
	PublishedReleaseConfirmed bool
	PublishedSnapshotTag      string
	IsAncestor                func(ancestor, descendant string) bool
	HasValidToken             bool
	TokenError                string
	MaxEvidenceAgeDays        int
	ClosedPRCooldown          time.Duration
	IntermediateStateTimeout  time.Duration
	VerifyPublishedEntry      func(asn int) bool
	AllowedAuthors            map[string]bool
	Now                       time.Time
}

// AdmissionReconcileResult summarizes deterministic admission reconciliation.
type AdmissionReconcileResult struct {
	Actions                []map[string]any `json:"actions"`
	ActivePRLocked         bool             `json:"active_pr_locked"`
	LockReason             string           `json:"lock_reason"`
	NeedsReplanOnNewBase   bool             `json:"needs_replan_on_new_base"`
	StalePRNumbers         []int            `json:"stale_pr_numbers,omitempty"`
	RequeuedASNs           []int            `json:"requeued_asns"`
	RecheckASNs            []int            `json:"recheck_asns"`
	PublishedASNs          []int            `json:"published_asns"`
	PublicationPendingASNs []int            `json:"publication_pending_asns"`
	OpenManagedPRNumber    int              `json:"open_managed_pr_number,omitempty"`
	Mutated                bool             `json:"mutated"`
	RequiredChecks         []string         `json:"required_checks"`
}

// ReconcileAdmissionState reconciles admission batches and candidates against
// GitHub PR snapshots and published release state in-memory. It is strictly
// idempotent: calling it again with the same inputs produces zero new mutations.
func ReconcileAdmissionState(state map[string]any, in AdmissionReconcileInput) AdmissionReconcileResult {
	nowUTC := in.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	nowISO := nowUTC.Format(time.RFC3339)
	cooldown := in.ClosedPRCooldown
	if cooldown <= 0 {
		cooldown = DefaultClosedPRCooldown
	}
	interTimeout := in.IntermediateStateTimeout
	if interTimeout <= 0 {
		interTimeout = DefaultIntermediateStateTimeout
	}
	maxAge := in.MaxEvidenceAgeDays
	if maxAge <= 0 {
		maxAge = DefaultMaxEvidenceAgeDays
	}
	allowedAuthors := in.AllowedAuthors
	if allowedAuthors == nil {
		allowedAuthors = AllowedManagedPRAuthors
	}
	knownMain := in.KnownMainASNs
	if knownMain == nil {
		knownMain = map[int]bool{}
	}

	prByNumber := make(map[int]ManagedPR, len(in.GitHubPRs))
	var openManagedPRs []ManagedPR
	var latestOpenPR *ManagedPR
	for _, pr := range in.GitHubPRs {
		if pr.Number <= 0 {
			continue
		}
		prByNumber[pr.Number] = pr
		if strings.ToUpper(strings.TrimSpace(pr.State)) == "OPEN" {
			ref := pr.HeadRefName
			if ref == "" {
				ref = ManagedAdmissionBranch
			}
			if ref == ManagedAdmissionBranch {
				openManagedPRs = append(openManagedPRs, pr)
				if latestOpenPR == nil || pr.Number > latestOpenPR.Number {
					cp := pr
					latestOpenPR = &cp
				}
			}
		}
	}

	res := AdmissionReconcileResult{
		Actions:                []map[string]any{},
		RequeuedASNs:           []int{},
		RecheckASNs:            []int{},
		PublishedASNs:          []int{},
		PublicationPendingASNs: []int{},
		RequiredChecks:         append([]string{}, RequiredPRChecks...),
	}
	if latestOpenPR != nil {
		res.OpenManagedPRNumber = latestOpenPR.Number
	}

	// Branch-wide safety check for duplicate or foreign open managed PRs.
	if len(openManagedPRs) > 1 {
		res.ActivePRLocked = true
		res.LockReason = "duplicate_pr_detected"
	} else if len(openManagedPRs) == 1 {
		if openManagedPRs[0].AuthorLogin != "" && !allowedAuthors[openManagedPRs[0].AuthorLogin] {
			res.ActivePRLocked = true
			res.LockReason = "foreign_pr_detected:" + openManagedPRs[0].AuthorLogin
		}
	}

	batches := ensureMap(state, "admission_batches")
	cands := ensureMap(state, "candidates")

	requeuedSet := map[int]bool{}
	recheckSet := map[int]bool{}
	publishedSet := map[int]bool{}
	pubPendingSet := map[int]bool{}

	requeueASN := func(asn int, reason string, forceRecheck bool, cooldownUntil string) {
		cand, ok := cands[strconv.Itoa(asn)].(map[string]any)
		if !ok {
			return
		}
		fresh := !forceRecheck && isCandidateEvidenceFresh(cand, nowUTC, maxAge)
		newSt := "RECHECK_PENDING"
		if fresh {
			newSt = "AUTO_APPROVED"
		}
		cand["lifecycle_status"] = newSt
		cand["deferred_reason"] = reason
		cand["state_changed_at"] = nowISO
		cand["next_recheck_at"] = nowISO
		if cooldownUntil != "" {
			cand["cooldown_until"] = cooldownUntil
		}
		delete(cand, "admission_batch_id")
		delete(cand, "pr_number")
		if newSt == "AUTO_APPROVED" {
			requeuedSet[asn] = true
		} else {
			recheckSet[asn] = true
		}
		res.Mutated = true
	}

	batchIDs := make([]string, 0, len(batches))
	for id := range batches {
		batchIDs = append(batchIDs, id)
	}
	sort.Strings(batchIDs)

	activeBatchASNs := map[int]bool{}
	for _, batchID := range batchIDs {
		batch, ok := batches[batchID].(map[string]any)
		if !ok {
			continue
		}
		bStatus := researchText(batch["status"])
		asns := toIntSlice(batch["asns"])

		if admissionTerminalOrHandledStatuses[bStatus] {
			continue
		}

		if bStatus == "BLOCKED_AUTHORIZATION" {
			if in.HasValidToken {
				batch["status"] = "SUPERSEDED_REQUEUED"
				batch["updated_at"] = nowISO
				for _, asn := range asns {
					requeueASN(asn, "authorization_restored", false, "")
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": batchID,
					"action":   "requeue_after_auth_restored",
					"asns":     asns,
				})
				res.Mutated = true
			} else {
				errReason := in.TokenError
				if errReason == "" {
					errReason = "authorization_blocked"
				}
				if appendUniqueError(batch, errReason) {
					batch["updated_at"] = nowISO
					batch["next_check_at"] = nowUTC.Add(24 * time.Hour).Format(time.RFC3339)
					res.Mutated = true
				}
			}
			continue
		}

		prNum := stateInt(batch["pr_number"])
		if (bStatus == "VALIDATION_PENDING" || bStatus == "ADMISSION_PLANNED" || bStatus == "PR_PENDING" || bStatus == "VALIDATION_FAILED") && prNum == 0 {
			batch["status"] = "REQUEUED_NO_PR"
			batch["updated_at"] = nowISO
			appendUniqueError(batch, "pr_not_created")
			for _, asn := range asns {
				requeueASN(asn, "pr_not_created", false, "")
			}
			res.Actions = append(res.Actions, map[string]any{
				"batch_id": batchID,
				"action":   "requeue_uncreated_pr",
				"asns":     asns,
			})
			res.Mutated = true
			continue
		}

		if bStatus == "ADMITTED" || bStatus == "PUBLICATION_PENDING" {
			mergeSHA := researchText(batch["merge_sha"])
			pubOK := IsMergePublished(mergeSHA, in.PublishedManifest, in.PublishedReleaseConfirmed, in.IsAncestor)
			allInMain := len(asns) > 0
			allInPublishedDB := allInMain
			for _, asn := range asns {
				if !knownMain[asn] {
					allInMain = false
					break
				}
				if in.VerifyPublishedEntry != nil && !in.VerifyPublishedEntry(asn) {
					allInPublishedDB = false
				}
			}
			if pubOK && allInMain && allInPublishedDB {
				batch["status"] = "PUBLISHED"
				batch["publication_status"] = "PUBLISHED"
				batch["published_at"] = nowISO
				if in.PublishedSnapshotTag != "" {
					batch["published_snapshot_tag"] = in.PublishedSnapshotTag
				}
				batch["updated_at"] = nowISO
				for _, asn := range asns {
					if cand, ok := cands[strconv.Itoa(asn)].(map[string]any); ok {
						cand["lifecycle_status"] = "PUBLISHED"
						cand["publication_status"] = "PUBLISHED"
						cand["published_at"] = nowISO
						if in.PublishedSnapshotTag != "" {
							cand["published_snapshot_tag"] = in.PublishedSnapshotTag
						}
						cand["state_changed_at"] = nowISO
					}
					publishedSet[asn] = true
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": batchID,
					"action":   "confirmed_published",
					"asns":     asns,
				})
				res.Mutated = true
			} else {
				batchChanged := researchText(batch["status"]) != "PUBLICATION_PENDING" ||
					researchText(batch["publication_status"]) != "PUBLICATION_PENDING"
				if batchChanged {
					batch["status"] = "PUBLICATION_PENDING"
					batch["publication_status"] = "PUBLICATION_PENDING"
					batch["next_check_at"] = nowUTC.Add(6 * time.Hour).Format(time.RFC3339)
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				for _, asn := range asns {
					if cand, ok := cands[strconv.Itoa(asn)].(map[string]any); ok && researchText(cand["lifecycle_status"]) != "PUBLICATION_PENDING" {
						cand["lifecycle_status"] = "PUBLICATION_PENDING"
						cand["publication_status"] = "PUBLICATION_PENDING"
						cand["state_changed_at"] = nowISO
						cand["next_recheck_at"] = nowUTC.Add(6 * time.Hour).Format(time.RFC3339)
						res.Mutated = true
					}
					pubPendingSet[asn] = true
				}
			}
			continue
		}

		pr, found := prByNumber[prNum]
		if prNum == 0 || !found {
			batch["status"] = "REQUEUED_PR_MISSING"
			batch["updated_at"] = nowISO
			appendUniqueError(batch, "pr_missing_on_github")
			for _, asn := range asns {
				requeueASN(asn, "pr_missing_on_github", false, "")
			}
			res.Actions = append(res.Actions, map[string]any{
				"batch_id": batchID,
				"action":   "requeue_missing_pr",
				"asns":     asns,
			})
			res.Mutated = true
			continue
		}

		prState := strings.ToUpper(strings.TrimSpace(pr.State))
		switch prState {
		case "OPEN":
			for _, asn := range asns {
				activeBatchASNs[asn] = true
			}
			expectedBranch := researchText(batch["branch"])
			if expectedBranch == "" {
				expectedBranch = ManagedAdmissionBranch
			}
			securityLocked := false
			if pr.HeadRefName != "" && pr.HeadRefName != expectedBranch {
				if appendUniqueError(batch, "branch_mismatch") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "branch_mismatch"
				}
				securityLocked = true
			}
			if pr.AuthorLogin != "" && !allowedAuthors[pr.AuthorLogin] {
				reason := "foreign_pr_detected:" + pr.AuthorLogin
				if appendUniqueError(batch, reason) {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = reason
				}
				securityLocked = true
			}
			expectedHead := researchText(batch["head_sha"])
			if expectedHead != "" && pr.HeadRefOid != expectedHead {
				if appendUniqueError(batch, "head_sha_mismatch") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "head_sha_mismatch"
				}
				securityLocked = true
			}

			eval := EvaluatePRChecks(pr, expectedHead)
			if len(eval.StaleCheckNames) > 0 {
				if appendUniqueError(batch, "stale_check_sha_ignored") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
			}

			targetStatus := "CI_PENDING"
			targetCI := "PENDING"
			actionName := "wait_ci_pending"
			nextDelta := time.Hour
			if !securityLocked {
				switch eval.Status {
				case "FAILED":
					targetStatus = "CI_FAILED"
					targetCI = "FAILED"
					actionName = "ci_failed"
					nextDelta = 24 * time.Hour
				case "SUCCESS":
					targetStatus = "MERGE_PENDING"
					targetCI = "SUCCESS"
					actionName = "merge_pending"
					nextDelta = time.Hour
				}
			}

			if !securityLocked && (targetStatus == "CI_PENDING" || targetStatus == "MERGE_PENDING" || targetStatus == "CI_FAILED") {
				if isIntermediateTimedOut(batch, nowUTC, interTimeout) {
					timeoutReason := "intermediate_state_timeout:" + targetStatus
					batch["status"] = "TIMED_OUT_REQUEUED"
					batch["updated_at"] = nowISO
					appendUniqueError(batch, timeoutReason)
					for _, asn := range asns {
						delete(activeBatchASNs, asn)
						requeueASN(asn, "intermediate_state_timeout_"+strings.ToLower(targetStatus), false, "")
					}
					res.Actions = append(res.Actions, map[string]any{
						"batch_id":  batchID,
						"action":    "requeue_timed_out_batch",
						"pr_number": prNum,
						"asns":      asns,
					})
					res.Mutated = true
					continue
				}
			}

			staleBase := !securityLocked && in.CurrentMainSHA != "" && pr.BaseRefOid != "" && pr.BaseRefOid != in.CurrentMainSHA
			if targetStatus == "CI_PENDING" {
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "ci_in_progress"
				}
			} else if targetStatus == "MERGE_PENDING" && pr.AutoMergeRequest && !staleBase {
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "auto_merge_in_progress"
				}
			}

			batchChanged := researchText(batch["status"]) != targetStatus ||
				researchText(batch["ci_status"]) != targetCI ||
				!stringMapEqual(batch["ci_checks"], eval.Checks)
			if targetStatus == "CI_FAILED" && len(eval.FailedChecks) > 0 {
				if appendUniqueError(batch, "ci_failed:"+strings.Join(eval.FailedChecks, ",")) {
					batchChanged = true
				}
			}
			if batchChanged {
				batch["ci_checks"] = toAnyStringMap(eval.Checks)
				batch["ci_status"] = targetCI
				batch["status"] = targetStatus
				batch["updated_at"] = nowISO
				batch["next_check_at"] = nowUTC.Add(nextDelta).Format(time.RFC3339)
				res.Mutated = true
			}

			for _, asn := range asns {
				cand, ok := cands[strconv.Itoa(asn)].(map[string]any)
				if !ok {
					continue
				}
				candTarget := targetStatus
				candReason := ""
				candNext := nowUTC.Add(nextDelta).Format(time.RFC3339)
				if targetStatus == "CI_FAILED" {
					candReason = "ci_failed:" + strings.Join(eval.FailedChecks, ",")
					if !isCandidateEvidenceFresh(cand, nowUTC, maxAge) {
						candTarget = "RECHECK_PENDING"
						candNext = nowISO
					}
				}
				if researchText(cand["lifecycle_status"]) != candTarget || (candReason != "" && researchText(cand["deferred_reason"]) != candReason) {
					cand["lifecycle_status"] = candTarget
					if candReason != "" {
						cand["deferred_reason"] = candReason
					}
					cand["state_changed_at"] = nowISO
					cand["next_recheck_at"] = candNext
					res.Mutated = true
				}
			}

			act := map[string]any{
				"batch_id":  batchID,
				"action":    actionName,
				"pr_number": prNum,
			}
			if len(eval.FailedChecks) > 0 {
				act["failed_checks"] = eval.FailedChecks
			}
			res.Actions = append(res.Actions, act)

			if staleBase && targetStatus != "CI_PENDING" {
				res.NeedsReplanOnNewBase = true
				res.StalePRNumbers = append(res.StalePRNumbers, prNum)
				if appendUniqueError(batch, "base_sha_changed") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id":     batchID,
					"action":       "refresh_stale_pr",
					"pr_number":    prNum,
					"old_base_sha": pr.BaseRefOid,
					"new_base_sha": in.CurrentMainSHA,
				})
			}

		case "CLOSED":
			cooldownUntil := nowUTC.Add(cooldown).Format(time.RFC3339)
			batch["status"] = "CLOSED_WITHOUT_MERGE"
			batch["closed_without_merge_at"] = nowISO
			batch["reopen_cooldown_until"] = cooldownUntil
			batch["updated_at"] = nowISO
			appendUniqueError(batch, "pr_closed_without_merge")
			for _, asn := range asns {
				requeueASN(asn, "pr_closed_without_merge", true, cooldownUntil)
			}
			res.Actions = append(res.Actions, map[string]any{
				"batch_id":              batchID,
				"action":                "recheck_closed_pr",
				"asns":                  asns,
				"reopen_cooldown_until": cooldownUntil,
			})
			res.Mutated = true

		case "MERGED":
			mergeSHA := strings.TrimSpace(pr.MergeCommitOid)
			batch["merge_sha"] = mergeSHA
			batch["updated_at"] = nowISO
			var missingInMain, presentASNs []int
			for _, asn := range asns {
				if knownMain[asn] {
					presentASNs = append(presentASNs, asn)
				} else {
					missingInMain = append(missingInMain, asn)
				}
			}
			if len(missingInMain) > 0 {
				batch["status"] = "RECHECK_PENDING"
				appendUniqueError(batch, "merged_pr_missing_from_main")
				for _, asn := range missingInMain {
					requeueASN(asn, "merged_pr_missing_from_main", true, "")
				}
				res.Mutated = true
			}
			pubOK := IsMergePublished(mergeSHA, in.PublishedManifest, in.PublishedReleaseConfirmed, in.IsAncestor)
			allInPublishedDB := true
			if in.VerifyPublishedEntry != nil {
				for _, asn := range presentASNs {
					if !in.VerifyPublishedEntry(asn) {
						allInPublishedDB = false
						break
					}
				}
			}
			if len(presentASNs) > 0 && pubOK && allInPublishedDB {
				batch["status"] = "PUBLISHED"
				batch["publication_status"] = "PUBLISHED"
				batch["published_at"] = nowISO
				if in.PublishedSnapshotTag != "" {
					batch["published_snapshot_tag"] = in.PublishedSnapshotTag
				}
				for _, asn := range presentASNs {
					if cand, ok := cands[strconv.Itoa(asn)].(map[string]any); ok {
						cand["lifecycle_status"] = "PUBLISHED"
						cand["publication_status"] = "PUBLISHED"
						if researchText(cand["admitted_at"]) == "" {
							cand["admitted_at"] = nowISO
						}
						cand["published_at"] = nowISO
						if in.PublishedSnapshotTag != "" {
							cand["published_snapshot_tag"] = in.PublishedSnapshotTag
						}
						cand["state_changed_at"] = nowISO
					}
					publishedSet[asn] = true
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": batchID,
					"action":   "merged_and_published",
					"asns":     presentASNs,
				})
				res.Mutated = true
			} else if len(presentASNs) > 0 {
				batch["status"] = "PUBLICATION_PENDING"
				batch["publication_status"] = "PUBLICATION_PENDING"
				batch["next_check_at"] = nowUTC.Add(6 * time.Hour).Format(time.RFC3339)
				for _, asn := range presentASNs {
					if cand, ok := cands[strconv.Itoa(asn)].(map[string]any); ok {
						cand["lifecycle_status"] = "PUBLICATION_PENDING"
						cand["publication_status"] = "PUBLICATION_PENDING"
						if researchText(cand["admitted_at"]) == "" {
							cand["admitted_at"] = nowISO
						}
						cand["state_changed_at"] = nowISO
						cand["next_recheck_at"] = nowUTC.Add(6 * time.Hour).Format(time.RFC3339)
					}
					pubPendingSet[asn] = true
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": batchID,
					"action":   "merged_publication_pending",
					"asns":     presentASNs,
				})
				res.Mutated = true
			}
		}
	}

	// Reconcile orphaned active candidates without a matching open batch.
	candKeys := make([]string, 0, len(cands))
	for k := range cands {
		candKeys = append(candKeys, k)
	}
	sort.Strings(candKeys)
	for _, key := range candKeys {
		cand, ok := cands[key].(map[string]any)
		if !ok {
			continue
		}
		asn, err := strconv.Atoi(key)
		if err != nil || asn <= 0 || activeBatchASNs[asn] {
			continue
		}
		st := researchText(cand["lifecycle_status"])
		if !activeAdmissionPRStatuses[st] {
			continue
		}
		if knownMain[asn] {
			target := "PUBLICATION_PENDING"
			if in.PublishedReleaseConfirmed {
				target = "PUBLISHED"
			}
			cand["lifecycle_status"] = target
			cand["publication_status"] = target
			if researchText(cand["admitted_at"]) == "" {
				cand["admitted_at"] = nowISO
			}
			cand["state_changed_at"] = nowISO
			if in.PublishedReleaseConfirmed {
				publishedSet[asn] = true
			} else {
				pubPendingSet[asn] = true
			}
			res.Mutated = true
		} else {
			bid := researchText(cand["admission_batch_id"])
			linkedBatch, hasBatch := batches[bid].(map[string]any)
			terminalOrMissingBatch := bid == "" || !hasBatch || admissionTerminalOrHandledStatuses[researchText(linkedBatch["status"])]
			if latestOpenPR == nil {
				requeueASN(asn, "orphaned_"+strings.ToLower(st), false, "")
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": "",
					"action":   "requeue_orphaned_candidate",
					"asns":     []int{asn},
				})
			} else if terminalOrMissingBatch || isCandidateIntermediateTimedOut(cand, nowUTC, interTimeout) {
				requeueASN(asn, "stuck_"+strings.ToLower(st), false, "")
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": bid,
					"action":   "requeue_stuck_candidate",
					"asns":     []int{asn},
				})
			}
		}
	}

	res.RequeuedASNs = sortedIntKeys(requeuedSet)
	res.RecheckASNs = sortedIntKeys(recheckSet)
	res.PublishedASNs = sortedIntKeys(publishedSet)
	res.PublicationPendingASNs = sortedIntKeys(pubPendingSet)
	return res
}

// MaintenanceReconcileInput configures ReconcileMaintenanceState.
type MaintenanceReconcileInput struct {
	GitHubPRs                 []ManagedPR
	CurrentMainSHA            string
	PublishedManifest         map[string]any
	PublishedReleaseConfirmed bool
	IsAncestor                func(ancestor, descendant string) bool
	HasValidToken             bool
	TokenError                string
	ClosedPRCooldown          time.Duration
	IntermediateStateTimeout  time.Duration
	VerifyPublishedFix        func(batch map[string]any, actions []map[string]any) bool
	FindingsState             map[string]any
	AllowedAuthors            map[string]bool
	Now                       time.Time
}

// MaintenanceReconcileResult summarizes deterministic maintenance reconciliation.
type MaintenanceReconcileResult struct {
	Actions              []map[string]any `json:"actions"`
	ActivePRLocked       bool             `json:"active_pr_locked"`
	LockReason           string           `json:"lock_reason"`
	NeedsReplanOnNewBase bool             `json:"needs_replan_on_new_base"`
	StalePRNumbers       []int            `json:"stale_pr_numbers,omitempty"`
	PublishedActionIDs   []string         `json:"published_action_ids,omitempty"`
	AutoClosedFindings   []string         `json:"auto_closed_findings,omitempty"`
	OpenManagedPRNumber  int              `json:"open_managed_pr_number,omitempty"`
	Mutated              bool             `json:"mutated"`
	RequiredChecks       []string         `json:"required_checks"`
}

// ReconcileMaintenanceState reconciles maintenance batches and actions against
// GitHub PR snapshots and published release state in-memory. Strictly idempotent.
func ReconcileMaintenanceState(state map[string]any, in MaintenanceReconcileInput) MaintenanceReconcileResult {
	nowUTC := in.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	nowISO := nowUTC.Format(time.RFC3339)
	cooldown := in.ClosedPRCooldown
	if cooldown <= 0 {
		cooldown = DefaultClosedPRCooldown
	}
	interTimeout := in.IntermediateStateTimeout
	if interTimeout <= 0 {
		interTimeout = DefaultIntermediateStateTimeout
	}
	allowedAuthors := in.AllowedAuthors
	if allowedAuthors == nil {
		allowedAuthors = AllowedManagedPRAuthors
	}

	prByNumber := make(map[int]ManagedPR, len(in.GitHubPRs))
	var openManagedPRs []ManagedPR
	var latestOpenPR *ManagedPR
	for _, pr := range in.GitHubPRs {
		if pr.Number <= 0 {
			continue
		}
		prByNumber[pr.Number] = pr
		if strings.ToUpper(strings.TrimSpace(pr.State)) == "OPEN" {
			ref := pr.HeadRefName
			if ref == "" {
				ref = ManagedMaintenanceBranch
			}
			if ref == ManagedMaintenanceBranch {
				openManagedPRs = append(openManagedPRs, pr)
				if latestOpenPR == nil || pr.Number > latestOpenPR.Number {
					cp := pr
					latestOpenPR = &cp
				}
			}
		}
	}

	res := MaintenanceReconcileResult{
		Actions:        []map[string]any{},
		RequiredChecks: append([]string{}, RequiredPRChecks...),
	}
	if latestOpenPR != nil {
		res.OpenManagedPRNumber = latestOpenPR.Number
	}
	if len(openManagedPRs) > 1 {
		res.ActivePRLocked = true
		res.LockReason = "duplicate_pr_detected"
	} else if len(openManagedPRs) == 1 {
		if openManagedPRs[0].AuthorLogin != "" && !allowedAuthors[openManagedPRs[0].AuthorLogin] {
			res.ActivePRLocked = true
			res.LockReason = "foreign_pr_detected:" + openManagedPRs[0].AuthorLogin
		}
	}

	batches := ensureMap(state, "batches")
	actionsMap := ensureMap(state, "actions")

	batchIDs := make([]string, 0, len(batches))
	for id := range batches {
		batchIDs = append(batchIDs, id)
	}
	sort.Strings(batchIDs)

	for _, batchID := range batchIDs {
		batch, ok := batches[batchID].(map[string]any)
		if !ok {
			continue
		}
		bStatus := researchText(batch["status"])
		actionIDs := toStringSlice(batch["action_ids"])

		if maintenanceTerminalOrHandledStatuses[bStatus] {
			continue
		}

		if bStatus == "BLOCKED_AUTHORIZATION" {
			if in.HasValidToken {
				batch["status"] = "SUPERSEDED_REQUEUED"
				batch["updated_at"] = nowISO
				for _, aid := range actionIDs {
					if act, ok := actionsMap[aid].(map[string]any); ok {
						act["execution_status"] = "REQUEUED"
						act["updated_at"] = nowISO
					}
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": batchID,
					"action":   "requeue_after_auth_restored",
				})
				res.Mutated = true
			} else if in.TokenError != "" {
				if appendUniqueError(batch, in.TokenError) {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
			}
			continue
		}

		prNum := stateInt(batch["pr_number"])
		if (bStatus == "PLANNED" || bStatus == "VALIDATION_PENDING" || bStatus == "PR_PENDING" || bStatus == "VALIDATION_FAILED") && prNum == 0 {
			batch["status"] = "REQUEUED_NO_PR"
			batch["updated_at"] = nowISO
			appendUniqueError(batch, "pr_not_created")
			for _, aid := range actionIDs {
				if act, ok := actionsMap[aid].(map[string]any); ok {
					act["execution_status"] = "REQUEUED"
					act["updated_at"] = nowISO
				}
			}
			res.Actions = append(res.Actions, map[string]any{
				"batch_id": batchID,
				"action":   "requeue_uncreated_pr",
			})
			res.Mutated = true
			continue
		}

		collectBatchActions := func() []map[string]any {
			list := make([]map[string]any, 0, len(actionIDs))
			for _, aid := range actionIDs {
				if act, ok := actionsMap[aid].(map[string]any); ok {
					list = append(list, act)
				}
			}
			return list
		}

		if bStatus == "APPLIED" || bStatus == "MERGED" {
			mergeSHA := researchText(batch["merge_sha"])
			batchActions := collectBatchActions()
			if IsMergePublished(mergeSHA, in.PublishedManifest, in.PublishedReleaseConfirmed, in.IsAncestor) {
				if in.VerifyPublishedFix != nil && !in.VerifyPublishedFix(batch, batchActions) {
					if appendUniqueError(batch, "published_fix_not_confirmed_in_db") {
						batch["updated_at"] = nowISO
						res.Mutated = true
					}
					continue
				}
				batch["status"] = "PUBLISHED"
				batch["updated_at"] = nowISO
				for _, aid := range actionIDs {
					if act, ok := actionsMap[aid].(map[string]any); ok {
						act["execution_status"] = "PUBLISHED"
						act["updated_at"] = nowISO
					}
					res.PublishedActionIDs = append(res.PublishedActionIDs, aid)
				}
				closed := autoClosePublishedFindings(in.FindingsState, batchActions, mergeSHA, nowISO)
				if len(closed) > 0 {
					res.AutoClosedFindings = append(res.AutoClosedFindings, closed...)
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id": batchID,
					"action":   "confirmed_published",
				})
				res.Mutated = true
			}
			continue
		}

		pr, found := prByNumber[prNum]
		if prNum == 0 || !found {
			batch["status"] = "REQUEUED_PR_MISSING"
			batch["updated_at"] = nowISO
			appendUniqueError(batch, "pr_missing_on_github")
			for _, aid := range actionIDs {
				if act, ok := actionsMap[aid].(map[string]any); ok {
					act["execution_status"] = "REQUEUED"
					act["updated_at"] = nowISO
				}
			}
			res.Actions = append(res.Actions, map[string]any{
				"batch_id": batchID,
				"action":   "requeue_missing_pr",
			})
			res.Mutated = true
			continue
		}

		prState := strings.ToUpper(strings.TrimSpace(pr.State))
		switch prState {
		case "OPEN":
			expectedBranch := researchText(batch["branch"])
			if expectedBranch == "" {
				expectedBranch = ManagedMaintenanceBranch
			}
			securityLocked := false
			if pr.HeadRefName != "" && pr.HeadRefName != expectedBranch {
				if appendUniqueError(batch, "branch_mismatch") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "branch_mismatch"
				}
				securityLocked = true
			}
			if pr.AuthorLogin != "" && !allowedAuthors[pr.AuthorLogin] {
				reason := "foreign_pr_detected:" + pr.AuthorLogin
				if appendUniqueError(batch, reason) {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = reason
				}
				securityLocked = true
			}
			expectedHead := researchText(batch["head_sha"])
			if expectedHead != "" && pr.HeadRefOid != expectedHead {
				if appendUniqueError(batch, "head_sha_mismatch") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "head_sha_mismatch"
				}
				securityLocked = true
			}

			eval := EvaluatePRChecks(pr, expectedHead)
			if len(eval.StaleCheckNames) > 0 {
				if appendUniqueError(batch, "stale_check_sha_ignored") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
			}

			targetStatus := "CI_PENDING"
			targetCI := "PENDING"
			actionName := "wait_ci_pending"
			if !securityLocked {
				switch eval.Status {
				case "FAILED":
					targetStatus = "CI_FAILED"
					targetCI = "FAILED"
					actionName = "ci_failed"
				case "SUCCESS":
					targetStatus = "MERGE_PENDING"
					targetCI = "SUCCESS"
					actionName = "merge_pending"
				}
			}
			if !securityLocked && (targetStatus == "CI_PENDING" || targetStatus == "MERGE_PENDING" || targetStatus == "CI_FAILED") {
				if isIntermediateTimedOut(batch, nowUTC, interTimeout) {
					timeoutReason := "intermediate_state_timeout:" + targetStatus
					batch["status"] = "TIMED_OUT_REQUEUED"
					batch["updated_at"] = nowISO
					appendUniqueError(batch, timeoutReason)
					for _, aid := range actionIDs {
						if act, ok := actionsMap[aid].(map[string]any); ok {
							act["execution_status"] = "REQUEUED"
							act["updated_at"] = nowISO
						}
					}
					res.Actions = append(res.Actions, map[string]any{
						"batch_id":  batchID,
						"action":    "requeue_timed_out_batch",
						"pr_number": prNum,
					})
					res.Mutated = true
					continue
				}
			}
			staleBase := !securityLocked && in.CurrentMainSHA != "" && pr.BaseRefOid != "" && pr.BaseRefOid != in.CurrentMainSHA
			if targetStatus == "CI_PENDING" {
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "ci_in_progress"
				}
			} else if targetStatus == "MERGE_PENDING" && pr.AutoMergeRequest && !staleBase {
				res.ActivePRLocked = true
				if res.LockReason == "" {
					res.LockReason = "auto_merge_in_progress"
				}
			}

			batchChanged := researchText(batch["status"]) != targetStatus ||
				researchText(batch["ci_status"]) != targetCI ||
				!stringMapEqual(batch["ci_checks"], eval.Checks)
			if batchChanged {
				batch["ci_checks"] = toAnyStringMap(eval.Checks)
				batch["ci_status"] = targetCI
				batch["status"] = targetStatus
				batch["updated_at"] = nowISO
				res.Mutated = true
			}
			for _, aid := range actionIDs {
				if act, ok := actionsMap[aid].(map[string]any); ok && researchText(act["execution_status"]) != targetStatus {
					act["execution_status"] = targetStatus
					act["updated_at"] = nowISO
					res.Mutated = true
				}
			}
			act := map[string]any{
				"batch_id": batchID,
				"action":   actionName,
			}
			if len(eval.FailedChecks) > 0 {
				act["failed_checks"] = eval.FailedChecks
			}
			res.Actions = append(res.Actions, act)

			if staleBase && targetStatus != "CI_PENDING" {
				res.NeedsReplanOnNewBase = true
				res.StalePRNumbers = append(res.StalePRNumbers, prNum)
				if appendUniqueError(batch, "base_sha_changed") {
					batch["updated_at"] = nowISO
					res.Mutated = true
				}
				res.Actions = append(res.Actions, map[string]any{
					"batch_id":     batchID,
					"action":       "refresh_stale_pr",
					"pr_number":    prNum,
					"old_base_sha": pr.BaseRefOid,
					"new_base_sha": in.CurrentMainSHA,
				})
			}

		case "CLOSED":
			cooldownUntil := nowUTC.Add(cooldown).Format(time.RFC3339)
			batch["status"] = "CLOSED_WITHOUT_MERGE"
			batch["closed_without_merge_at"] = nowISO
			batch["reopen_cooldown_until"] = cooldownUntil
			batch["updated_at"] = nowISO
			appendUniqueError(batch, "pr_closed_without_merge")
			for _, aid := range actionIDs {
				if act, ok := actionsMap[aid].(map[string]any); ok {
					act["execution_status"] = "REQUEUED"
					act["cooldown_until"] = cooldownUntil
					act["updated_at"] = nowISO
				}
			}
			res.Actions = append(res.Actions, map[string]any{
				"batch_id":              batchID,
				"action":                "closed_without_merge",
				"reopen_cooldown_until": cooldownUntil,
			})
			res.Mutated = true

		case "MERGED":
			mergeSHA := strings.TrimSpace(pr.MergeCommitOid)
			batch["merge_sha"] = mergeSHA
			batchActions := collectBatchActions()
			pubOK := IsMergePublished(mergeSHA, in.PublishedManifest, in.PublishedReleaseConfirmed, in.IsAncestor)
			fixVerified := in.VerifyPublishedFix == nil || in.VerifyPublishedFix(batch, batchActions)
			newSt := "APPLIED"
			if pubOK && fixVerified {
				newSt = "PUBLISHED"
			} else if pubOK && !fixVerified {
				appendUniqueError(batch, "published_fix_not_confirmed_in_db")
			}
			batch["status"] = newSt
			batch["updated_at"] = nowISO
			for _, aid := range actionIDs {
				if act, ok := actionsMap[aid].(map[string]any); ok {
					act["execution_status"] = newSt
					act["merge_sha"] = mergeSHA
					act["updated_at"] = nowISO
				}
				if newSt == "PUBLISHED" {
					res.PublishedActionIDs = append(res.PublishedActionIDs, aid)
				}
			}
			if newSt == "PUBLISHED" {
				closed := autoClosePublishedFindings(in.FindingsState, batchActions, mergeSHA, nowISO)
				if len(closed) > 0 {
					res.AutoClosedFindings = append(res.AutoClosedFindings, closed...)
				}
			}
			res.Actions = append(res.Actions, map[string]any{
				"batch_id": batchID,
				"action":   "merged_" + strings.ToLower(newSt),
			})
			res.Mutated = true
		}
	}

	sort.Strings(res.AutoClosedFindings)
	return res
}

func parseLifecycleTime(raw any) time.Time {
	s := strings.TrimSpace(researchText(raw))
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func isIntermediateTimedOut(batch map[string]any, now time.Time, timeout time.Duration) bool {
	if timeout <= 0 || batch == nil {
		return false
	}
	ts := parseLifecycleTime(batch["updated_at"])
	if ts.IsZero() {
		ts = parseLifecycleTime(batch["created_at"])
	}
	if ts.IsZero() {
		return false
	}
	return now.Sub(ts) >= timeout
}

func isCandidateIntermediateTimedOut(cand map[string]any, now time.Time, timeout time.Duration) bool {
	if timeout <= 0 || cand == nil {
		return false
	}
	ts := parseLifecycleTime(cand["state_changed_at"])
	if ts.IsZero() {
		ts = parseLifecycleTime(cand["updated_at"])
	}
	if ts.IsZero() {
		return false
	}
	return now.Sub(ts) >= timeout
}

func autoClosePublishedFindings(findingsState map[string]any, actions []map[string]any, mergeSHA, nowISO string) []string {
	if findingsState == nil || len(actions) == 0 {
		return nil
	}
	findings, ok := findingsState["findings"].(map[string]any)
	if !ok || findings == nil {
		return nil
	}
	corrective, _ := findingsState["corrective_actions"].(map[string]any)
	closedSet := map[string]bool{}
	for _, act := range actions {
		if researchText(act["source"]) != "findings" {
			continue
		}
		key := strings.TrimSpace(researchText(act["source_key"]))
		if key == "" {
			continue
		}
		f, ok := findings[key].(map[string]any)
		if !ok || f == nil {
			continue
		}
		if researchText(f["status"]) != "RESOLVED" {
			f["status"] = "RESOLVED"
			f["sub_status"] = "PUBLISHED_FIX_CONFIRMED"
			f["recommended_action"] = "NONE"
			f["next_recheck"] = ""
			f["resolved_at"] = nowISO
			f["updated_at"] = nowISO
			f["published_merge_sha"] = mergeSHA
			f["corrective_action_status"] = "PUBLISHED"
			closedSet[key] = true
		}
		if corrective != nil {
			if ca, ok := corrective[key].(map[string]any); ok && ca != nil && researchText(ca["status"]) != "PUBLISHED" {
				ca["status"] = "PUBLISHED"
				ca["updated_at"] = nowISO
			}
		}
	}
	if len(closedSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(closedSet))
	for k := range closedSet {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedIntKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
