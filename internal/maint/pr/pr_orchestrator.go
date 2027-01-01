package pr

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

const (
	// DefaultMaxPRRetries bounds transient API/CI retry attempts.
	DefaultMaxPRRetries = 3
	// HardMaxPRRetries caps caller-supplied retry counts so retries stay bounded.
	HardMaxPRRetries = 5
)

// PRAPIErrorClass classifies GitHub PR/API errors into auth, transient, or permanent.
type PRAPIErrorClass string

const (
	PRAPIErrorNone      PRAPIErrorClass = ""
	PRAPIErrorAuth      PRAPIErrorClass = "auth"
	PRAPIErrorTransient PRAPIErrorClass = "transient"
	PRAPIErrorPermanent PRAPIErrorClass = "permanent"
)

// PRAPIError carries a sanitized status code and reason for retry/auth classification.
type PRAPIError struct {
	StatusCode int
	Message    string
}

func (e *PRAPIError) Error() string {
	if e == nil {
		return ""
	}
	if e.StatusCode > 0 {
		return fmt.Sprintf("github api error (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("github api error: %s", e.Message)
}

// ClassifyPRAPIError maps an HTTP status code or error message to an error class
// and deterministic reason code without leaking credentials.
func ClassifyPRAPIError(statusCode int, message string) (PRAPIErrorClass, string) {
	low := strings.ToLower(strings.TrimSpace(message))
	if statusCode == 401 ||
		strings.Contains(low, "401") ||
		strings.Contains(low, "bad credentials") ||
		strings.Contains(low, "token expired") ||
		strings.Contains(low, "revoked") ||
		strings.Contains(low, "requires authentication") {
		return PRAPIErrorAuth, "token_expired_or_revoked_401"
	}
	if statusCode == 403 ||
		strings.Contains(low, "403") ||
		strings.Contains(low, "resource not accessible") ||
		strings.Contains(low, "insufficient") ||
		strings.Contains(low, "permission") ||
		strings.Contains(low, "not permitted") ||
		strings.Contains(low, "forbidden") {
		return PRAPIErrorAuth, "token_insufficient_permissions_403"
	}
	if statusCode == 429 || statusCode == 500 || statusCode == 502 || statusCode == 503 || statusCode == 504 ||
		strings.Contains(low, "timeout") ||
		strings.Contains(low, "timed out") ||
		strings.Contains(low, "connection reset") ||
		strings.Contains(low, "rate limit") ||
		strings.Contains(low, "temporarily unavailable") ||
		strings.Contains(low, "eof") ||
		strings.Contains(low, "502") ||
		strings.Contains(low, "503") ||
		strings.Contains(low, "504") {
		return PRAPIErrorTransient, "transient_github_api_error"
	}
	return PRAPIErrorPermanent, "permanent_github_api_error"
}

func classifyErr(err error) (PRAPIErrorClass, string) {
	if err == nil {
		return PRAPIErrorNone, ""
	}
	var apiErr *PRAPIError
	if errors.As(err, &apiErr) {
		return ClassifyPRAPIError(apiErr.StatusCode, apiErr.Message)
	}
	return ClassifyPRAPIError(0, err.Error())
}

// TokenPreflightResult reports whether the writer token is valid and has push rights.
type TokenPreflightResult struct {
	TokenOK bool   `json:"token_ok"`
	Reason  string `json:"reason"`
}

// CreatePRRequest describes an isolated PR creation call.
type CreatePRRequest struct {
	Repo         string `json:"repo"`
	BaseBranch   string `json:"base_branch"`
	HeadBranch   string `json:"head_branch"`
	HeadSHA      string `json:"head_sha"`
	BaseSHA      string `json:"base_sha"`
	Title        string `json:"title"`
	Body         string `json:"body"`
	EvidenceHash string `json:"evidence_fingerprint"`
	AuthorLogin  string `json:"author_login"`
}

// UpdatePRRequest describes an isolated PR update call.
type UpdatePRRequest struct {
	Repo         string `json:"repo"`
	PRNumber     int    `json:"pr_number"`
	HeadSHA      string `json:"head_sha"`
	BaseSHA      string `json:"base_sha"`
	Body         string `json:"body"`
	EvidenceHash string `json:"evidence_fingerprint"`
}

// PRTransport abstracts GitHub PR operations for isolated in-memory/mock testing.
type PRTransport interface {
	PreflightToken(repo string) (TokenPreflightResult, error)
	ListManagedPRs(repo, branch string) ([]ManagedPR, error)
	CreatePR(req CreatePRRequest) (ManagedPR, error)
	UpdatePR(req UpdatePRRequest) (ManagedPR, error)
	EnableAutoMerge(repo string, prNumber int, nodeID string, method string) error
}

// ClosedPRCooldownActive reports whether a prior CLOSED_WITHOUT_MERGE batch with
// the same evidence_fingerprint is still within its reopen_cooldown_until window.
func ClosedPRCooldownActive(state map[string]any, kind, evidenceFingerprint string, now time.Time) (bool, string) {
	if strings.TrimSpace(evidenceFingerprint) == "" || state == nil {
		return false, ""
	}
	batchKey := "admission_batches"
	if kind == "maintenance" {
		batchKey = "batches"
	}
	batches, ok := state[batchKey].(map[string]any)
	if !ok {
		return false, ""
	}
	nowUTC := now.UTC()
	var latestUntil time.Time
	var latestStr string
	for _, raw := range batches {
		batch, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if researchText(batch["status"]) != "CLOSED_WITHOUT_MERGE" {
			continue
		}
		if researchText(batch["evidence_fingerprint"]) != evidenceFingerprint {
			continue
		}
		untilStr := researchText(batch["reopen_cooldown_until"])
		if untilStr == "" {
			continue
		}
		until, err := time.Parse(time.RFC3339, untilStr)
		if err != nil {
			continue
		}
		if nowUTC.Before(until.UTC()) && (latestUntil.IsZero() || until.UTC().After(latestUntil)) {
			latestUntil = until.UTC()
			latestStr = untilStr
		}
	}
	if !latestUntil.IsZero() {
		return true, latestStr
	}
	return false, ""
}

// SyncManagedPROptions configures an isolated create/update/noop PR lifecycle sync.
type SyncManagedPROptions struct {
	Kind                   string // "admission" or "maintenance"
	Repo                   string
	Branch                 string
	BatchID                string
	HeadSHA                string
	BaseSHA                string
	ExpectedPrevHeadSHA    string
	expectedAltPrevHeadSHA string
	Title                  string
	Body                   string
	EvidenceFingerprint    string
	AutoMergeEnabled       bool
	AllowStaleRefresh      bool
	MaxRetries             int
	MaxEvidenceAgeDays     int
	AllowedAuthors         map[string]bool
	Now                    time.Time
}

// SyncManagedPRResult summarizes the outcome of SyncManagedPR.
type SyncManagedPRResult struct {
	Status           string `json:"status"`
	Action           string `json:"action"`
	Reason           string `json:"reason"`
	BatchID          string `json:"batch_id"`
	PRNumber         int    `json:"pr_number,omitempty"`
	PRURL            string `json:"pr_url,omitempty"`
	HeadSHA          string `json:"head_sha,omitempty"`
	BaseSHA          string `json:"base_sha,omitempty"`
	Attempts         int    `json:"attempts"`
	CooldownUntil    string `json:"cooldown_until,omitempty"`
	AutoMergeEnabled bool   `json:"auto_merge_enabled"`
	AutoMergeReason  string `json:"auto_merge_reason,omitempty"`
}

func autoMergeFailureReason(err error) string {
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "auto-merge head changed") {
		return "auto_merge_head_changed"
	}
	if strings.Contains(message, "auto-merge base changed") {
		return "auto_merge_base_changed"
	}
	if (strings.Contains(message, "auto merge") || strings.Contains(message, "auto-merge") || strings.Contains(message, "automerge")) &&
		(strings.Contains(message, "disabled") || strings.Contains(message, "not allowed") || strings.Contains(message, "not enabled")) {
		return "repository_auto_merge_disabled"
	}
	_, reason := classifyErr(err)
	return reason
}

func boundedRetryLimit(maxRetries int) int {
	if maxRetries <= 0 {
		return DefaultMaxPRRetries
	}
	if maxRetries > HardMaxPRRetries {
		return HardMaxPRRetries
	}
	return maxRetries
}

func retryTransient[T any](maxAttempts int, fn func() (T, error)) (T, int, error) {
	var zero T
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		val, err := fn()
		if err == nil {
			return val, attempt, nil
		}
		lastErr = err
		class, _ := classifyErr(err)
		if class != PRAPIErrorTransient {
			return zero, attempt, err
		}
	}
	return zero, maxAttempts, lastErr
}

// SyncManagedPR executes token preflight, closed-PR cooldown checks, branch
// safety verification, exact-SHA binding, bounded transient retries, and
// idempotent PR creation or update using an isolated PRTransport.
func SyncManagedPR(state map[string]any, transport PRTransport, opts SyncManagedPROptions) SyncManagedPRResult {
	nowUTC := opts.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	kind := opts.Kind
	if kind != "maintenance" {
		kind = "admission"
	}
	branch := opts.Branch
	if branch == "" {
		if kind == "maintenance" {
			branch = ManagedMaintenanceBranch
		} else {
			branch = ManagedAdmissionBranch
		}
	}
	maxAttempts := boundedRetryLimit(opts.MaxRetries)
	res := SyncManagedPRResult{BatchID: opts.BatchID}

	if transport == nil {
		res.Status = "TRANSPORT_MISSING"
		res.Reason = "pr_transport_required"
		return res
	}
	if !IsValidSHA40(opts.HeadSHA) || !IsValidSHA40(opts.BaseSHA) {
		res.Status = "INVALID_SHA"
		res.Reason = "head_sha_and_base_sha_must_be_sha40"
		return res
	}

	rollback := func(reason string, isAuth bool) {
		if kind == "maintenance" {
			RollbackUncreatedMaintenancePR(state, opts.BatchID, reason, isAuth, nowUTC)
		} else {
			RollbackUncreatedAdmissionPR(state, opts.BatchID, reason, isAuth, opts.MaxEvidenceAgeDays, nowUTC)
		}
	}
	bind := func(pr ManagedPR) bool {
		eligible := (kind == "admission" || kind == "maintenance") && opts.AutoMergeEnabled
		if pr.AutoMergeRequest && !eligible {
			res.Status = "LOCKED"
			res.Reason = "unexpected_auto_merge_in_progress"
			return false
		}
		res.AutoMergeEnabled = pr.AutoMergeRequest
		// Bind the published PR before requesting a remote auto-merge.
		if err := bindPRCreated(state, kind, opts.BatchID, pr, opts.HeadSHA, opts.BaseSHA, res.AutoMergeEnabled, nowUTC); err != nil {
			res.Status = "STATE_BIND_FAILED"
			res.Reason = err.Error()
			return false
		}
		if eligible && !res.AutoMergeEnabled {
			authors := opts.AllowedAuthors
			if authors == nil {
				authors = AllowedManagedPRAuthors
			}
			if pr.AuthorLogin == "" || !authors[pr.AuthorLogin] {
				res.AutoMergeReason = "auto_merge_author_unverified"
			} else {
				var err error
				if bound, ok := transport.(interface {
					enableAutoMergeAtHead(string, int, string, string, string, string) error
				}); ok {
					err = bound.enableAutoMergeAtHead(opts.Repo, pr.Number, pr.NodeID, "SQUASH", opts.HeadSHA, opts.BaseSHA)
				} else {
					err = transport.EnableAutoMerge(opts.Repo, pr.Number, pr.NodeID, "SQUASH")
				}
				if err != nil {
					res.AutoMergeReason = autoMergeFailureReason(err)
				} else {
					res.AutoMergeEnabled = true
					if err := bindPRCreated(state, kind, opts.BatchID, pr, opts.HeadSHA, opts.BaseSHA, true, nowUTC); err != nil {
						res.Status = "STATE_BIND_FAILED"
						res.Reason = err.Error()
						return false
					}
				}
			}
		}
		return true
	}

	// 1. Token preflight with bounded transient retries.
	pf, pfAttempts, err := retryTransient(maxAttempts, func() (TokenPreflightResult, error) {
		return transport.PreflightToken(opts.Repo)
	})
	res.Attempts += pfAttempts
	if err != nil {
		class, reason := classifyErr(err)
		isAuth := class == PRAPIErrorAuth
		rollback(reason, isAuth)
		if isAuth {
			res.Status = "BLOCKED_AUTHORIZATION"
		} else {
			res.Status = "PREFLIGHT_FAILED"
		}
		res.Reason = reason
		return res
	}
	if !pf.TokenOK {
		reason := pf.Reason
		if reason == "" {
			reason = "missing_auto_admission_token"
		}
		rollback(reason, true)
		res.Status = "BLOCKED_AUTHORIZATION"
		res.Reason = reason
		return res
	}

	// 2. List open managed PRs with bounded transient retries.
	openPRs, listAttempts, err := retryTransient(maxAttempts, func() ([]ManagedPR, error) {
		return transport.ListManagedPRs(opts.Repo, branch)
	})
	res.Attempts += listAttempts
	if err != nil {
		class, reason := classifyErr(err)
		isAuth := class == PRAPIErrorAuth
		rollback(reason, isAuth)
		if isAuth {
			res.Status = "BLOCKED_AUTHORIZATION"
		} else {
			res.Status = "PR_LIST_FAILED"
		}
		res.Reason = reason
		return res
	}

	// Filter to OPEN PRs on this managed branch.
	var matchingOpen []ManagedPR
	for _, pr := range openPRs {
		if strings.ToUpper(strings.TrimSpace(pr.State)) != "OPEN" {
			continue
		}
		ref := pr.HeadRefName
		if ref == "" {
			ref = branch
		}
		if ref == branch {
			matchingOpen = append(matchingOpen, pr)
		}
	}

	// 3. Idempotent no-op check: if the sole open managed PR already has the exact
	// same head_sha, base_sha, and evidence_fingerprint (and allowed author), do not
	// create a duplicate or issue a redundant update.
	if len(matchingOpen) == 1 {
		existing := matchingOpen[0]
		allowedAuthors := opts.AllowedAuthors
		if allowedAuthors == nil {
			allowedAuthors = AllowedManagedPRAuthors
		}
		if existing.AuthorLogin == "" || allowedAuthors[existing.AuthorLogin] {
			if existing.HeadRefOid == opts.HeadSHA &&
				existing.BaseRefOid == opts.BaseSHA &&
				(opts.EvidenceFingerprint == "" || existing.EvidenceHash == opts.EvidenceFingerprint) {
				if !bind(existing) {
					return res
				}
				res.Status = "PR_CREATED"
				res.Action = "noop_already_synced"
				res.Reason = "ok"
				res.PRNumber = existing.Number
				res.PRURL = existing.URL
				res.HeadSHA = existing.HeadRefOid
				res.BaseSHA = existing.BaseRefOid
				return res
			}
		}
	}

	// 4. Managed branch safety check before create/update.
	expectedPrev := opts.ExpectedPrevHeadSHA
	if expectedPrev == "" {
		expectedPrev = findPreviousBranchHeadSHA(state, kind, branch)
	}
	var safe bool
	var reason string
	if opts.AllowStaleRefresh {
		safe, reason = CheckManagedBranchSafetyForRefresh(openPRs, branch, expectedPrev, opts.BaseSHA, opts.AllowedAuthors)
		if !safe && reason == "manual_commits_on_managed_branch" && opts.expectedAltPrevHeadSHA != "" {
			safe, reason = CheckManagedBranchSafetyForRefresh(openPRs, branch, opts.expectedAltPrevHeadSHA, opts.BaseSHA, opts.AllowedAuthors)
		}
	} else {
		safe, reason = CheckManagedBranchSafety(openPRs, branch, expectedPrev, "", opts.AllowedAuthors)
	}
	if !safe {
		res.Status = "LOCKED"
		res.Reason = reason
		return res
	}

	// 5. If creating a new PR, enforce closed-without-merge cooldown guard.
	if len(matchingOpen) == 0 {
		if active, until := ClosedPRCooldownActive(state, kind, opts.EvidenceFingerprint, nowUTC); active {
			res.Status = "COOLDOWN_ACTIVE"
			res.Action = "skipped_closed_pr_cooldown"
			res.Reason = "closed_without_merge_cooldown_active"
			res.CooldownUntil = until
			return res
		}
		created, cAttempts, err := retryTransient(maxAttempts, func() (ManagedPR, error) {
			return transport.CreatePR(CreatePRRequest{
				Repo:         opts.Repo,
				BaseBranch:   "main",
				HeadBranch:   branch,
				HeadSHA:      opts.HeadSHA,
				BaseSHA:      opts.BaseSHA,
				Title:        opts.Title,
				Body:         opts.Body,
				EvidenceHash: opts.EvidenceFingerprint,
				AuthorLogin:  "github-actions[bot]",
			})
		})
		res.Attempts += cAttempts
		if err != nil {
			class, reason := classifyErr(err)
			isAuth := class == PRAPIErrorAuth
			rollback(reason, isAuth)
			if isAuth {
				res.Status = "BLOCKED_AUTHORIZATION"
			} else {
				res.Status = "PR_CREATE_FAILED"
			}
			res.Reason = reason
			return res
		}
		if created.HeadRefOid != opts.HeadSHA || created.BaseRefOid != opts.BaseSHA {
			rollback("created_pr_sha_mismatch", false)
			res.Status = "SHA_MISMATCH"
			res.Reason = "created_pr_sha_mismatch"
			return res
		}
		if !bind(created) {
			return res
		}
		res.Status = "PR_CREATED"
		res.Action = "created"
		res.Reason = "ok"
		res.PRNumber = created.Number
		res.PRURL = created.URL
		res.HeadSHA = created.HeadRefOid
		res.BaseSHA = created.BaseRefOid
		return res
	}

	// 6. Update the existing safe managed PR with bounded retries.
	existing := matchingOpen[0]
	updated, uAttempts, err := retryTransient(maxAttempts, func() (ManagedPR, error) {
		return transport.UpdatePR(UpdatePRRequest{
			Repo:         opts.Repo,
			PRNumber:     existing.Number,
			HeadSHA:      opts.HeadSHA,
			BaseSHA:      opts.BaseSHA,
			Body:         opts.Body,
			EvidenceHash: opts.EvidenceFingerprint,
		})
	})
	res.Attempts += uAttempts
	if err != nil {
		class, reason := classifyErr(err)
		isAuth := class == PRAPIErrorAuth
		rollback(reason, isAuth)
		if isAuth {
			res.Status = "BLOCKED_AUTHORIZATION"
		} else {
			res.Status = "PR_UPDATE_FAILED"
		}
		res.Reason = reason
		return res
	}
	if updated.HeadRefOid != opts.HeadSHA || updated.BaseRefOid != opts.BaseSHA {
		rollback("updated_pr_sha_mismatch", false)
		res.Status = "SHA_MISMATCH"
		res.Reason = "updated_pr_sha_mismatch"
		return res
	}
	if !bind(updated) {
		return res
	}
	res.Status = "PR_CREATED"
	res.Action = "updated"
	res.Reason = "ok"
	res.PRNumber = updated.Number
	res.PRURL = updated.URL
	res.HeadSHA = updated.HeadRefOid
	res.BaseSHA = updated.BaseRefOid
	return res
}

func bindPRCreated(state map[string]any, kind, batchID string, pr ManagedPR, headSHA, baseSHA string, autoMerge bool, now time.Time) error {
	if kind == "maintenance" {
		return RecordMaintenancePRCreated(state, batchID, pr.Number, pr.URL, headSHA, baseSHA, autoMerge, now)
	}
	return RecordAdmissionPRCreated(state, batchID, pr.Number, pr.URL, headSHA, baseSHA, autoMerge, now)
}

func findPreviousBranchHeadSHA(state map[string]any, kind, branch string) string {
	batchKey := "admission_batches"
	if kind == "maintenance" {
		batchKey = "batches"
	}
	batches, ok := state[batchKey].(map[string]any)
	if !ok {
		return ""
	}
	var ids []string
	for id := range batches {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	prev := ""
	for _, id := range ids {
		b, ok := batches[id].(map[string]any)
		if !ok {
			continue
		}
		if researchText(b["branch"]) == branch {
			if h := researchText(b["head_sha"]); h != "" {
				prev = h
			}
		}
	}
	return prev
}

// =========================================================================
// Thread-safe In-Memory PR Transport (for isolated tests and dry-run fixtures)
// =========================================================================

// InMemoryPRTransport simulates GitHub PR APIs in memory without network calls.
type InMemoryPRTransport struct {
	mu                   sync.Mutex
	Preflight            TokenPreflightResult
	PRs                  map[int]ManagedPR
	NextPRNumber         int
	FailQueue            map[string][]error // keyed by "preflight", "list", "create", "update", "enable_auto_merge"
	CreateCalls          int
	UpdateCalls          int
	ListCalls            int
	PreflightCalls       int
	EnableAutoMergeCalls int
}

// NewInMemoryPRTransport creates a ready-to-use isolated transport.
func NewInMemoryPRTransport(initialPRs []ManagedPR) *InMemoryPRTransport {
	t := &InMemoryPRTransport{
		Preflight:    TokenPreflightResult{TokenOK: true, Reason: "ok"},
		PRs:          map[int]ManagedPR{},
		NextPRNumber: 200,
		FailQueue:    map[string][]error{},
	}
	for _, pr := range initialPRs {
		t.PRs[pr.Number] = pr
		if pr.Number >= t.NextPRNumber {
			t.NextPRNumber = pr.Number + 1
		}
	}
	return t
}

func (t *InMemoryPRTransport) popFailLocked(op string) error {
	q := t.FailQueue[op]
	if len(q) == 0 {
		return nil
	}
	err := q[0]
	t.FailQueue[op] = q[1:]
	return err
}

func (t *InMemoryPRTransport) PreflightToken(repo string) (TokenPreflightResult, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.PreflightCalls++
	if err := t.popFailLocked("preflight"); err != nil {
		return TokenPreflightResult{}, err
	}
	return t.Preflight, nil
}

func (t *InMemoryPRTransport) ListManagedPRs(repo, branch string) ([]ManagedPR, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ListCalls++
	if err := t.popFailLocked("list"); err != nil {
		return nil, err
	}
	var out []ManagedPR
	for _, pr := range t.PRs {
		if strings.ToUpper(strings.TrimSpace(pr.State)) == "OPEN" && (pr.HeadRefName == "" || pr.HeadRefName == branch) {
			out = append(out, pr)
		}
	}
	return out, nil
}

func (t *InMemoryPRTransport) CreatePR(req CreatePRRequest) (ManagedPR, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.CreateCalls++
	if err := t.popFailLocked("create"); err != nil {
		return ManagedPR{}, err
	}
	num := t.NextPRNumber
	t.NextPRNumber++
	author := req.AuthorLogin
	if author == "" {
		author = "github-actions[bot]"
	}
	pr := ManagedPR{
		Number:       num,
		NodeID:       fmt.Sprintf("memory-pr-%d", num),
		URL:          fmt.Sprintf("https://github.com/%s/pull/%d", req.Repo, num),
		State:        "OPEN",
		HeadRefName:  req.HeadBranch,
		HeadRefOid:   req.HeadSHA,
		BaseRefOid:   req.BaseSHA,
		AuthorLogin:  author,
		Body:         req.Body,
		EvidenceHash: req.EvidenceHash,
	}
	t.PRs[num] = pr
	return pr, nil
}

func (t *InMemoryPRTransport) UpdatePR(req UpdatePRRequest) (ManagedPR, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.UpdateCalls++
	if err := t.popFailLocked("update"); err != nil {
		return ManagedPR{}, err
	}
	pr, ok := t.PRs[req.PRNumber]
	if !ok {
		return ManagedPR{}, &PRAPIError{StatusCode: 404, Message: "pull request not found"}
	}
	pr.HeadRefOid = req.HeadSHA
	pr.BaseRefOid = req.BaseSHA
	pr.Body = req.Body
	pr.EvidenceHash = req.EvidenceHash
	t.PRs[req.PRNumber] = pr
	return pr, nil
}

// EnableAutoMerge simulates the GitHub auto-merge request for a specific PR.
func (t *InMemoryPRTransport) EnableAutoMerge(repo string, prNumber int, nodeID string, method string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.EnableAutoMergeCalls++
	if err := t.popFailLocked("enable_auto_merge"); err != nil {
		return err
	}
	pr, ok := t.PRs[prNumber]
	if !ok || pr.NodeID == "" || pr.NodeID != nodeID || !strings.EqualFold(pr.State, "OPEN") || method != "SQUASH" {
		return &PRAPIError{StatusCode: 400, Message: "invalid auto-merge request"}
	}
	pr.AutoMergeRequest = true
	t.PRs[prNumber] = pr
	return nil
}

// =========================================================================
// Live GitHub REST PR Transport (strict no-redirect writer credential boundary)
// =========================================================================

// GitHubPRTransport implements PRTransport over GitHub REST API v3 using a
// non-redirecting HTTP client so writer tokens never leak across redirects.
type GitHubPRTransport struct {
	APIBaseURL string
	Token      string
	HTTPClient *http.Client
}

// NewGitHubPRTransport creates a GitHub REST PRTransport with a non-redirecting client.
func NewGitHubPRTransport(token, apiBaseURL string) *GitHubPRTransport {
	base := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if base == "" {
		base = "https://api.github.com"
	}
	return &GitHubPRTransport{
		APIBaseURL: base,
		Token:      strings.TrimSpace(token),
		HTTPClient: admissionGitHubClient(),
	}
}

func (t *GitHubPRTransport) client() *http.Client {
	if t.HTTPClient != nil {
		return t.HTTPClient
	}
	return admissionGitHubClient()
}

func (t *GitHubPRTransport) apiBase() string {
	base := strings.TrimRight(strings.TrimSpace(t.APIBaseURL), "/")
	if base == "" {
		return "https://api.github.com"
	}
	return base
}

func (t *GitHubPRTransport) doJSON(method, repo, suffix string, reqBody any, dest any) (int, error) {
	if !validAdmissionRepo(repo) {
		return 0, &PRAPIError{StatusCode: 400, Message: "invalid repository"}
	}
	return t.doJSONAt(method, t.apiBase()+"/repos/"+repo+suffix, reqBody, dest)
}

func (t *GitHubPRTransport) doJSONAt(method, endpoint string, reqBody any, dest any) (int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, endpoint, bodyReader)
	if err != nil {
		return 0, fmt.Errorf("invalid API request")
	}
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := t.client().Do(req)
	if err != nil {
		return 0, &PRAPIError{StatusCode: 0, Message: "github api connection error: " + err.Error()}
	}
	defer resp.Body.Close()

	const maxBody = 4 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return resp.StatusCode, &PRAPIError{StatusCode: resp.StatusCode, Message: "github api response unavailable or oversized"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := fmt.Sprintf("http status %d", resp.StatusCode)
		var errDoc struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &errDoc) == nil && strings.TrimSpace(errDoc.Message) != "" {
			msg = strings.TrimSpace(errDoc.Message)
		}
		return resp.StatusCode, &PRAPIError{StatusCode: resp.StatusCode, Message: msg}
	}
	if dest != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dest); err != nil {
			return resp.StatusCode, &PRAPIError{StatusCode: resp.StatusCode, Message: "invalid github api response"}
		}
	}
	return resp.StatusCode, nil
}

type ghRESTPull struct {
	Number         int    `json:"number"`
	NodeID         string `json:"node_id"`
	HTMLURL        string `json:"html_url"`
	URL            string `json:"url"`
	State          string `json:"state"`
	Draft          bool   `json:"draft"`
	Body           string `json:"body"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	ClosedAt       string `json:"closed_at"`
	MergedAt       string `json:"merged_at"`
	UpdatedAt      string `json:"updated_at"`
	AutoMerge      any    `json:"auto_merge"`
	User           struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"base"`
}

func extractEvidenceHashFromBody(body string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, `"evidence_fingerprint":`) {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, `"evidence_fingerprint":`))
			val = strings.Trim(val, `", `)
			if len(val) == 64 {
				return val
			}
		}
	}
	return ""
}

func (t *GitHubPRTransport) fetchCheckRuns(repo, headSHA string) []PRCheckRun {
	if !IsValidSHA40(headSHA) {
		return nil
	}
	var doc struct {
		CheckRuns []struct {
			Name       string `json:"name"`
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
			HeadSHA    string `json:"head_sha"`
		} `json:"check_runs"`
	}
	if _, err := t.doJSON(http.MethodGet, repo, "/commits/"+headSHA+"/check-runs?per_page=100", nil, &doc); err != nil {
		return nil
	}
	out := make([]PRCheckRun, 0, len(doc.CheckRuns))
	for _, cr := range doc.CheckRuns {
		out = append(out, PRCheckRun{
			Name:       cr.Name,
			Status:     cr.Status,
			Conclusion: cr.Conclusion,
			HeadSHA:    cr.HeadSHA,
		})
	}
	return out
}

func (t *GitHubPRTransport) mapRESTPull(repo string, p ghRESTPull, includeChecks bool) ManagedPR {
	st := strings.ToUpper(strings.TrimSpace(p.State))
	if strings.TrimSpace(p.MergedAt) != "" {
		st = "MERGED"
	}
	prURL := p.HTMLURL
	if prURL == "" {
		prURL = p.URL
	}
	m := ManagedPR{
		Number:           p.Number,
		NodeID:           p.NodeID,
		URL:              prURL,
		State:            st,
		HeadRefName:      p.Head.Ref,
		HeadRefOid:       p.Head.SHA,
		BaseRefOid:       p.Base.SHA,
		MergeCommitOid:   p.MergeCommitSHA,
		AuthorLogin:      p.User.Login,
		AutoMergeRequest: p.AutoMerge != nil,
		Body:             p.Body,
		EvidenceHash:     extractEvidenceHashFromBody(p.Body),
		ClosedAt:         p.ClosedAt,
		MergedAt:         p.MergedAt,
		UpdatedAt:        p.UpdatedAt,
	}
	if includeChecks && st == "OPEN" && p.Head.SHA != "" {
		m.StatusCheckRollup = t.fetchCheckRuns(repo, p.Head.SHA)
	}
	return m
}

// PreflightToken checks repository push permission via GitHub REST API.
func (t *GitHubPRTransport) PreflightToken(repo string) (TokenPreflightResult, error) {
	if t.Token == "" {
		return TokenPreflightResult{TokenOK: false, Reason: "missing_auto_admission_token"}, nil
	}
	var meta struct {
		Permissions struct {
			Push bool `json:"push"`
		} `json:"permissions"`
	}
	if _, err := t.doJSON(http.MethodGet, repo, "", nil, &meta); err != nil {
		return TokenPreflightResult{}, err
	}
	if !meta.Permissions.Push {
		return TokenPreflightResult{TokenOK: false, Reason: "token_insufficient_permissions_403"}, nil
	}
	return TokenPreflightResult{TokenOK: true, Reason: "ok"}, nil
}

// ListAllManagedPRs lists PRs for the given branch with the specified state filter ("open" or "all").
func (t *GitHubPRTransport) ListAllManagedPRs(repo, branch, stateFilter string) ([]ManagedPR, error) {
	if stateFilter == "" {
		stateFilter = "open"
	}
	owner, _, _ := strings.Cut(repo, "/")
	suffix := "/pulls?state=" + url.QueryEscape(stateFilter) + "&per_page=100&head=" + url.QueryEscape(owner+":"+branch)
	var raw []ghRESTPull
	if _, err := t.doJSON(http.MethodGet, repo, suffix, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]ManagedPR, 0, len(raw))
	for _, p := range raw {
		if p.Number <= 0 {
			continue
		}
		out = append(out, t.mapRESTPull(repo, p, true))
	}
	return out, nil
}

// ListManagedPRs lists open PRs for the given managed branch.
func (t *GitHubPRTransport) ListManagedPRs(repo, branch string) ([]ManagedPR, error) {
	return t.ListAllManagedPRs(repo, branch, "open")
}

// CreatePR opens a new managed PR via GitHub REST API.
func (t *GitHubPRTransport) CreatePR(req CreatePRRequest) (ManagedPR, error) {
	base := req.BaseBranch
	if base == "" {
		base = "main"
	}
	payload := map[string]any{
		"title": req.Title,
		"body":  req.Body,
		"head":  req.HeadBranch,
		"base":  base,
	}
	var created ghRESTPull
	if _, err := t.doJSON(http.MethodPost, req.Repo, "/pulls", payload, &created); err != nil {
		return ManagedPR{}, err
	}
	m := t.mapRESTPull(req.Repo, created, false)
	if m.EvidenceHash == "" {
		m.EvidenceHash = req.EvidenceHash
	}
	return m, nil
}

// UpdatePR updates an existing managed PR's body via GitHub REST API.
func (t *GitHubPRTransport) UpdatePR(req UpdatePRRequest) (ManagedPR, error) {
	payload := map[string]any{
		"body": req.Body,
	}
	var updated ghRESTPull
	if _, err := t.doJSON(http.MethodPatch, req.Repo, fmt.Sprintf("/pulls/%d", req.PRNumber), payload, &updated); err != nil {
		return ManagedPR{}, err
	}
	m := t.mapRESTPull(req.Repo, updated, false)
	if m.EvidenceHash == "" {
		m.EvidenceHash = req.EvidenceHash
	}
	return m, nil
}

// EnableAutoMerge requests a squash merge after GitHub's required checks pass.
func (t *GitHubPRTransport) EnableAutoMerge(repo string, prNumber int, nodeID string, method string) error {
	return t.enableAutoMergeAtHead(repo, prNumber, nodeID, method, "", "")
}

func (t *GitHubPRTransport) enableAutoMergeAtHead(repo string, prNumber int, nodeID, method, expectedHead, expectedBase string) error {
	if !validAdmissionRepo(repo) || prNumber <= 0 || strings.TrimSpace(nodeID) == "" || method != "SQUASH" {
		return &PRAPIError{StatusCode: 400, Message: "invalid auto-merge request"}
	}
	// Bind the node to the requested repository and PR before the mutation.
	var pull ghRESTPull
	if _, err := t.doJSON(http.MethodGet, repo, fmt.Sprintf("/pulls/%d", prNumber), nil, &pull); err != nil {
		return err
	}
	if pull.Number != prNumber || pull.NodeID != nodeID || !strings.EqualFold(pull.State, "open") || pull.Draft {
		return &PRAPIError{StatusCode: 400, Message: "auto-merge pull request binding mismatch"}
	}
	if !IsValidSHA40(pull.Head.SHA) || (expectedHead != "" && pull.Head.SHA != expectedHead) {
		return &PRAPIError{StatusCode: 400, Message: "auto-merge head changed"}
	}
	if pull.Base.Ref != "main" || !IsValidSHA40(pull.Base.SHA) || (expectedBase != "" && pull.Base.SHA != expectedBase) {
		return &PRAPIError{StatusCode: 400, Message: "auto-merge base changed"}
	}
	base := t.apiBase()
	if strings.HasSuffix(base, "/api/v3") {
		base = strings.TrimSuffix(base, "/v3")
	}
	const mutation = `mutation($id: ID!, $method: PullRequestMergeMethod!, $head: GitObjectID!) {
		enablePullRequestAutoMerge(input: {pullRequestId: $id, mergeMethod: $method, expectedHeadOid: $head}) {
			pullRequest { id number repository { nameWithOwner } autoMergeRequest { mergeMethod } }
		}
	}`
	var result struct {
		Data struct {
			Enable struct {
				Pull struct {
					ID         string `json:"id"`
					Number     int    `json:"number"`
					Repository struct {
						Name string `json:"nameWithOwner"`
					} `json:"repository"`
					AutoMerge *struct {
						Method string `json:"mergeMethod"`
					} `json:"autoMergeRequest"`
				} `json:"pullRequest"`
			} `json:"enablePullRequestAutoMerge"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_, err := t.doJSONAt(http.MethodPost, base+"/graphql", map[string]any{
		"query": mutation, "variables": map[string]string{"id": nodeID, "method": method, "head": pull.Head.SHA},
	}, &result)
	if err != nil {
		return err
	}
	if len(result.Errors) > 0 {
		return &PRAPIError{Message: result.Errors[0].Message}
	}
	p := result.Data.Enable.Pull
	if p.ID != nodeID || p.Number != prNumber || !strings.EqualFold(p.Repository.Name, repo) || p.AutoMerge == nil || p.AutoMerge.Method != method {
		return &PRAPIError{Message: "invalid auto-merge response"}
	}
	return nil
}

// =========================================================================
// End-to-End Managed PR Publish & Reconcile (Git + GitHub API + State)
// =========================================================================

// ManagedPRPublishOptions configures RunManagedPRPublish.
type ManagedPRPublishOptions struct {
	Kind           string // "admission" or "maintenance"
	Repo           string
	RepoDir        string
	DataDir        string
	CompanyTXTPath string
	StatePath      string
	PlanPath       string
	Branch         string
	OutPath        string
	DryRun         bool
	Token          string
	APIBaseURL     string
	RemoteURL      string // Test-only override for bare git repo
	Transport      PRTransport
	Now            func() time.Time
}

func buildAdmissionPRBody(plan map[string]any, batchID string) string {
	asns := toIntSlice(plan["selected_asns"])
	asnLabels := make([]string, 0, len(asns))
	for _, a := range asns {
		asnLabels = append(asnLabels, fmt.Sprintf("AS%d", a))
	}
	payload := map[string]any{
		"batch_id":               batchID,
		"evidence_fingerprint":   researchText(plan["evidence_fingerprint"]),
		"base_sha":               researchText(plan["base_sha"]),
		"selected_asns":          asns,
		"admission_classes":      plan["admission_classes"],
		"batch_uncovered_v4_ips": plan["batch_uncovered_v4_ips"],
		"batch_uncovered_v6_ips": plan["batch_uncovered_v6_ips"],
		"batch_v6_prefixes":      plan["batch_v6_prefixes"],
		"batch_v6_slash48_units": plan["batch_v6_slash48_units"],
		"ipv6_only_batch":        plan["ipv6_only_batch"],
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	lines := []string{
		"Automated GeoIP v42 ASN admission batch.",
		"",
		fmt.Sprintf("- **Batch ID**: `%s`", batchID),
		fmt.Sprintf("- **Base SHA**: `%s`", researchText(plan["base_sha"])),
		fmt.Sprintf("- **Evidence Fingerprint**: `%s`", researchText(plan["evidence_fingerprint"])),
		fmt.Sprintf("- **Selected ASNs**: %s", strings.Join(asnLabels, ", ")),
		"",
		"```json",
		string(b),
		"```",
	}
	return strings.Join(lines, "\n") + "\n"
}

// admissionAutoMergeEligible requires a complete, consistent selection with no
// explicit blockers and delegates per-action policy evaluation to
// EvaluateActionAutoMergePolicy.
func admissionAutoMergeEligible(plan map[string]any) bool {
	return admissionAutoMergeEligibleAt(plan, time.Now().UTC())
}

func admissionAutoMergeEligibleAt(plan map[string]any, now time.Time) bool {
	noBlockers := func(m map[string]any, keys ...string) bool {
		for _, key := range keys {
			if raw := m[key]; raw != nil {
				items, err := planningDecode[[]string](raw)
				if err != nil || len(items) != 0 {
					return false
				}
			}
		}
		if raw := m["manual_review_required"]; raw != nil && raw != false {
			return false
		}
		return true
	}
	if plan["blockers"] == nil || !noBlockers(plan, "blockers", "manual_blockers", "manual_review_blockers") {
		return false
	}
	asns, err := planningDecode[[]uint32](plan["selected_asns"])
	if err != nil || len(asns) == 0 || len(asns) > DefaultMaxAdmissionBatchASNs {
		return false
	}
	classes, err := planningDecode[map[string]string](plan["admission_classes"])
	if err != nil || len(classes) != len(asns) {
		return false
	}
	entries, err := planningDecode[[]map[string]any](plan["selected_entries"])
	if err != nil || len(entries) != len(asns) {
		return false
	}
	actions, err := planningDecode[[]map[string]any](plan["actions"])
	if err != nil || len(actions) != len(asns) {
		return false
	}
	wanted := map[uint32]string{}
	for _, asn := range asns {
		class := strings.TrimSpace(classes[fmt.Sprint(asn)])
		if asn == 0 || wanted[asn] != "" || class == "" {
			return false
		}
		wanted[asn] = class
	}
	entriesByASN := make(map[uint32]map[string]any, len(entries))
	for _, entry := range entries {
		asn, ok := planningASN(entry["asn"])
		class := wanted[asn]
		dec, hasDecision := entry["decision_record"].(map[string]any)
		if !ok || class == "" || entriesByASN[asn] != nil || entry["recommended_class"] != class ||
			!hasDecision ||
			IsMandatoryHardExclusionAction(entry) || IsMandatoryHardExclusionAction(dec) ||
			!noBlockers(entry, "blockers", "manual_blockers", "manual_review_blockers") ||
			!noBlockers(dec, "conflicts", "mandatory_source_errors", "blockers", "manual_blockers", "manual_review_blockers") {
			return false
		}
		entriesByASN[asn] = entry
	}
	seen := map[uint32]bool{}
	for _, action := range actions {
		asn, ok := planningASN(action["asn"])
		if !ok || wanted[asn] == "" || seen[asn] || action["action_type"] != "ADD_ASN" ||
			action["recommended_class"] != wanted[asn] || action["policy_class"] != admissionPolicyClassForTSV(wanted[asn]) ||
			!noBlockers(action, "blockers", "manual_blockers", "manual_review_blockers") {
			return false
		}
		evalAction := clonePRMap(action)
		entry := entriesByASN[asn]
		actRisk := strings.TrimSpace(researchText(evalAction["false_direct_risk"]))
		entryRisk := strings.TrimSpace(researchText(entry["false_direct_risk"]))
		if actRisk != "" && entryRisk != "" && actRisk != entryRisk {
			return false
		}
		if actRisk == "" && entryRisk != "" {
			evalAction["false_direct_risk"] = entryRisk
		}
		if !EvaluateActionAutoMergePolicy(evalAction, "admission", now).AutoMerge {
			return false
		}
		seen[asn] = true
	}
	return true
}

// maintenanceAutoMergeEligible permits unblocked renewals and Telegram syncs.
func maintenanceAutoMergeEligible(plan map[string]any) bool {
	return maintenanceAutoMergeEligibleAt(plan, time.Now().UTC())
}

func maintenanceTelegramActions(plan map[string]any) []map[string]any {
	actions, err := planningDecode[[]map[string]any](plan["actions"])
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, action := range actions {
		if action["action_type"] == "SYNC_TELEGRAM_OFFICIAL_CIDRS" {
			out = append(out, action)
		}
	}
	return out
}

const (
	groundTruthPanelFile = "v42-ground-truth-panel.tsv"
	controlDomainsFile   = "v42-dns-audit-domains.tsv"
)

func planHasRegressionFixtureUpdates(plan map[string]any) bool {
	if plan == nil {
		return false
	}
	reg, ok := plan["regression_fixtures"].(map[string]any)
	if !ok || reg == nil {
		return false
	}
	return reg["has_changes"] == true
}

func maintenanceAutoMergeEligibleAt(plan map[string]any, now time.Time) bool {
	if planHasRegressionFixtureUpdates(plan) {
		return false
	}
	if rawFiles, err := planningDecode[[]string](plan["touched_files"]); err == nil {
		for _, file := range rawFiles {
			base := filepath.Base(strings.ReplaceAll(file, "\\", "/"))
			if base == groundTruthPanelFile || base == controlDomainsFile {
				return false
			}
		}
	}
	for _, key := range []string{"blockers", "manual_blockers", "manual_review_blockers", "blocked_actions", "conflicts"} {
		if plan[key] == nil {
			continue
		}
		items, err := planningDecode[[]string](plan[key])
		if err != nil || len(items) != 0 {
			return false
		}
	}
	if plan["blocked_count"] != nil {
		count, err := planningDecode[int](plan["blocked_count"])
		if err != nil || count != 0 {
			return false
		}
	}
	actions, err := planningDecode[[]map[string]any](plan["actions"])
	if err != nil || len(actions) == 0 {
		return false
	}
	syncCount := 0
	correctiveCount := 0
	for _, action := range actions {
		decision := EvaluateActionAutoMergePolicy(action, "maintenance", now)
		if !decision.AutoMerge {
			return false
		}
		switch action["action_type"] {
		case "RENEW_REVIEW_DATE":
		case "SYNC_TELEGRAM_OFFICIAL_CIDRS":
			syncCount++
		case "REMOVE_STALE_RULE":
			if isCorrectiveGlobalGuardRemoval(action) {
				correctiveCount++
			}
		case "ADJUST_STATIC_OVERRIDE", "UPDATE_VERIFIED_PREFIXES":
		default:
			return false
		}
		if status := action["execution_status"]; status != nil {
			if status != "MANUAL_REVIEW" {
				return false
			}
		}
	}
	if plan["touched_files"] == nil {
		return false
	}
	files, err := planningDecode[[]string](plan["touched_files"])
	if err != nil || len(files) == 0 {
		return false
	}
	telegramFile := false
	for _, file := range files {
		if strings.TrimSpace(file) == "" {
			return false
		}
		if file == ".github/data/"+telegramPlanFile {
			telegramFile = true
		}
		name := filepath.Base(strings.ReplaceAll(file, "\\", "/"))
		if name == "" {
			return false
		}
		if planningImmutableFiles[name] {
			return false
		}
		if name == telegramPlanFile && file != ".github/data/"+telegramPlanFile {
			return false
		}
		switch strings.ToLower(name) {
		case "geoip_ru_company_asns.tsv":
			if correctiveCount == 0 {
				return false
			}
		case "geoip_ru_company_asn_policy.tsv":
			if correctiveCount == 0 {
				return false
			}
		case "v41-global-infrastructure-asns.tsv", "v41-reviewed-rkn-ip-records.tsv":
			return false
		}
		if correctiveCount > 0 && file != ".github/data/"+companyPlanFile && file != companyTXTPlanFile && file != ".github/data/"+policyPlanFile && file != ".github/data/"+overlayPlanFile {
			return false
		}
	}
	return syncCount <= 1 && telegramFile == (syncCount == 1) && (correctiveCount == 0 || syncCount == 0)
}

func maintenanceCorrectiveRemovalsOnly(target, before, after string, actions []map[string]any) bool {
	name := filepath.Base(strings.ReplaceAll(target, "\\", "/"))
	if name != companyPlanFile && name != policyPlanFile && name != overlayPlanFile && name != filepath.Base(companyTXTPlanFile) {
		return false
	}
	allowed := map[string]bool{}
	for _, action := range actions {
		if action["action_type"] != "REMOVE_STALE_RULE" || action["source"] != "findings" {
			continue
		}
		reason, _ := action["reason"].(string)
		if !strings.Contains(reason, "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP") {
			continue
		}
		actionTarget := filepath.Base(strings.ReplaceAll(researchText(action["target_file"]), "\\", "/"))
		if actionTarget != name && !(name == filepath.Base(companyTXTPlanFile) && actionTarget == companyPlanFile) {
			continue
		}
		asnNum, ok := planningASN(action["subject_asn"])
		if !ok {
			continue
		}
		allowed[fmt.Sprintf("AS%d", asnNum)] = true
	}
	if len(allowed) == 0 {
		return false
	}
	oldLines := strings.Split(strings.TrimSuffix(before, "\n"), "\n")
	newLines := strings.Split(strings.TrimSuffix(after, "\n"), "\n")
	if len(oldLines) == 0 || len(newLines) == 0 || oldLines[0] != newLines[0] {
		return false
	}
	oldIndex, newIndex, removed := 1, 1, false
	for oldIndex < len(oldLines) {
		if newIndex < len(newLines) && oldLines[oldIndex] == newLines[newIndex] {
			oldIndex++
			newIndex++
			continue
		}
		fields := strings.Split(oldLines[oldIndex], "\t")
		if len(fields) == 0 || !allowed[strings.TrimSpace(fields[0])] {
			return false
		}
		removed = true
		oldIndex++
	}
	return removed && newIndex == len(newLines)
}

// maintenanceReviewDatesOnly checks the actual registry bytes against the base.
// A renewal may advance the scheduled date in existing rows only.
func maintenanceReviewDatesOnly(target, before, after string) bool {
	dateColumn := ""
	for _, spec := range reviewSpecs {
		if spec.file == target {
			dateColumn = spec.dateCol
			break
		}
	}
	oldLines, newLines := strings.Split(before, "\n"), strings.Split(after, "\n")
	if dateColumn == "" || len(oldLines) != len(newLines) || oldLines[0] != newLines[0] {
		return false
	}
	header := strings.Split(strings.TrimSuffix(oldLines[0], "\r"), "\t")
	dateIndex := -1
	for i, column := range header {
		if column == dateColumn {
			if dateIndex >= 0 {
				return false
			}
			dateIndex = i
		}
	}
	if dateIndex < 0 {
		return false
	}
	changed := false
	for i := 1; i < len(oldLines); i++ {
		if oldLines[i] == newLines[i] {
			continue
		}
		if strings.HasSuffix(oldLines[i], "\r") != strings.HasSuffix(newLines[i], "\r") {
			return false
		}
		oldFields := strings.Split(strings.TrimSuffix(oldLines[i], "\r"), "\t")
		newFields := strings.Split(strings.TrimSuffix(newLines[i], "\r"), "\t")
		if len(oldFields) != len(header) || len(newFields) != len(header) {
			return false
		}
		for j := range header {
			if j != dateIndex && oldFields[j] != newFields[j] {
				return false
			}
		}
		oldDate, oldOK := planningISODate(oldFields[dateIndex])
		newDate, newOK := planningISODate(newFields[dateIndex])
		if !oldOK || !newOK || !newDate.After(oldDate) {
			return false
		}
		changed = true
	}
	return changed
}

func buildMaintenancePRBody(plan map[string]any, batchID string) string {
	touched := toStringSlice(plan["touched_files"])
	touchedLabels := make([]string, 0, len(touched))
	for _, f := range touched {
		touchedLabels = append(touchedLabels, "`"+f+"`")
	}
	actionIDs := toStringSlice(plan["selected_action_ids"])
	actionTypes := []string{}
	if rawActs, ok := plan["selected_actions"].([]any); ok {
		for _, raw := range rawActs {
			if m, ok := raw.(map[string]any); ok {
				actionTypes = append(actionTypes, researchText(m["action_type"]))
			}
		}
	}
	payload := map[string]any{
		"batch_id":             batchID,
		"evidence_fingerprint": researchText(plan["evidence_fingerprint"]),
		"rules_version":        researchText(plan["rules_version"]),
		"base_sha":             researchText(plan["base_sha"]),
		"touched_files":        touched,
		"action_ids":           actionIDs,
		"action_types":         actionTypes,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	lines := []string{
		"Automated GeoIP v42 maintenance & review-schedule corrective action batch.",
		"",
		fmt.Sprintf("- **Batch ID**: `%s`", batchID),
		fmt.Sprintf("- **Base SHA**: `%s`", researchText(plan["base_sha"])),
		fmt.Sprintf("- **Evidence Fingerprint**: `%s`", researchText(plan["evidence_fingerprint"])),
		fmt.Sprintf("- **Touched Files**: %s", strings.Join(touchedLabels, ", ")),
		"",
		"```json",
		string(b),
		"```",
	}
	return strings.Join(lines, "\n") + "\n"
}

func resolveManagedPlanTargets(kind string, plan map[string]any) (map[string]string, []string, error) {
	rawUpdated, ok := plan["updated_contents"].(map[string]any)
	if !ok || len(rawUpdated) == 0 {
		return nil, nil, fmt.Errorf("plan has no updated_contents")
	}
	if kind == "maintenance" {
		for _, field := range []string{"selected_actions", "actions"} {
			if list, ok := plan[field].([]any); ok {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok && researchText(m["action_type"]) == "ADD_ASN" {
						return nil, nil, fmt.Errorf("maintenance PR strictly forbids ADD_ASN")
					}
				}
			}
		}
	}
	allowedAdmission := map[string]bool{
		companyPlanFile:    true,
		companyTXTPlanFile: true,
		policyPlanFile:     true,
	}
	targets := make(map[string]string, len(rawUpdated))
	relPaths := make([]string, 0, len(rawUpdated))
	for name, val := range rawUpdated {
		if strings.Contains(name, "/") || strings.Contains(name, `\`) || strings.Contains(name, "..") {
			return nil, nil, fmt.Errorf("invalid plan target filename %q", name)
		}
		text, ok := val.(string)
		if !ok {
			return nil, nil, fmt.Errorf("plan updated_contents[%q] must be string", name)
		}
		if kind == "admission" {
			if !allowedAdmission[name] {
				return nil, nil, fmt.Errorf("disallowed admission target file %q", name)
			}
		} else {
			telegramTarget := name == telegramPlanFile && len(maintenanceTelegramActions(plan)) == 1
			regFixtureTarget := (name == groundTruthPanelFile || name == controlDomainsFile) && planHasRegressionFixtureUpdates(plan)
			if planningImmutableFiles[name] || (!planningCoverageFiles[name] && !telegramTarget && !regFixtureTarget) {
				return nil, nil, fmt.Errorf("disallowed maintenance target file %q", name)
			}
		}
		rel := ".github/data/" + name
		if name == companyTXTPlanFile {
			rel = companyTXTPlanFile
		} else if name == groundTruthPanelFile {
			rel = ".github/eval/" + groundTruthPanelFile
		}
		targets[rel] = text
		relPaths = append(relPaths, rel)
	}
	if kind == "admission" {
		// The TSV is the canonical company registry. Older or interrupted plans
		// may contain a TXT value generated from a different starting file, so
		// never let the two copies reach the writer with independent contents.
		canonical, ok := targets[".github/data/"+companyPlanFile]
		if !ok {
			return nil, nil, fmt.Errorf("admission plan missing canonical company registry %q", companyPlanFile)
		}
		targets[companyTXTPlanFile] = canonical
		foundTXT := false
		for _, rel := range relPaths {
			if rel == companyTXTPlanFile {
				foundTXT = true
				break
			}
		}
		if !foundTXT {
			relPaths = append(relPaths, companyTXTPlanFile)
		}
	}
	sort.Strings(relPaths)
	return targets, relPaths, nil
}

func ensureManagedBatchRecord(state map[string]any, kind string, plan map[string]any, batchID, branch string, now time.Time) {
	nowISO := now.UTC().Format(time.RFC3339)
	if kind == "maintenance" {
		batches := ensureMap(state, "batches")
		if _, exists := batches[batchID]; exists {
			return
		}
		actionIDs := []any{}
		for _, id := range toStringSlice(plan["selected_action_ids"]) {
			actionIDs = append(actionIDs, id)
		}
		touched := []any{}
		for _, f := range toStringSlice(plan["touched_files"]) {
			touched = append(touched, f)
		}
		batches[batchID] = map[string]any{
			"batch_id":             batchID,
			"action_ids":           actionIDs,
			"touched_files":        touched,
			"branch":               branch,
			"pr_number":            nil,
			"pr_url":               "",
			"head_sha":             "",
			"base_sha":             researchText(plan["base_sha"]),
			"evidence_fingerprint": researchText(plan["evidence_fingerprint"]),
			"status":               "PLANNED",
			"error_reasons":        []any{},
			"created_at":           nowISO,
			"updated_at":           nowISO,
		}
		return
	}
	batches := ensureMap(state, "admission_batches")
	if _, exists := batches[batchID]; exists {
		return
	}
	asns := toIntSlice(plan["selected_asns"])
	asnsAny := make([]any, len(asns))
	for i, a := range asns {
		asnsAny[i] = a
	}
	batches[batchID] = map[string]any{
		"batch_id":               batchID,
		"asns":                   asnsAny,
		"branch":                 branch,
		"pr_number":              nil,
		"pr_url":                 "",
		"head_sha":               "",
		"base_sha":               researchText(plan["base_sha"]),
		"evidence_fingerprint":   researchText(plan["evidence_fingerprint"]),
		"created_at":             nowISO,
		"updated_at":             nowISO,
		"status":                 "ADMISSION_PLANNED",
		"ci_status":              "NOT_STARTED",
		"ci_checks":              map[string]any{},
		"auto_merge_enabled":     false,
		"merge_sha":              "",
		"publication_status":     "NOT_STARTED",
		"published_snapshot_tag": "",
		"published_at":           "",
		"error_reasons":          []any{},
		"next_check_at":          now.UTC().Add(6 * time.Hour).Format(time.RFC3339),
	}
}

// RunManagedPRPublish applies a validated admission or maintenance plan onto
// its dedicated managed branch, pushes with --force-with-lease, creates or
// updates the managed PR via GitHub API, and persists the updated state.
func RunManagedPRPublish(opts ManagedPRPublishOptions) (SyncManagedPRResult, error) {
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	kind := opts.Kind
	if kind != "maintenance" {
		kind = "admission"
	}
	branch := opts.Branch
	if branch == "" {
		if kind == "maintenance" {
			branch = ManagedMaintenanceBranch
		} else {
			branch = ManagedAdmissionBranch
		}
	}
	if !validAdmissionRepo(opts.Repo) {
		return SyncManagedPRResult{}, fmt.Errorf("valid --repo is required")
	}
	if opts.PlanPath == "" || opts.StatePath == "" {
		return SyncManagedPRResult{}, fmt.Errorf("--plan and --state are required")
	}
	repoDir := opts.RepoDir
	if repoDir == "" {
		repoDir = "."
	}

	plan, err := readJSONMap(opts.PlanPath)
	if err != nil {
		return SyncManagedPRResult{}, fmt.Errorf("read plan: %w", err)
	}
	batchID := researchText(plan["batch_id"])
	res := SyncManagedPRResult{BatchID: batchID}

	var state map[string]any
	if kind == "maintenance" {
		state, err = loadMaintenanceActionsState(opts.StatePath)
	} else {
		state, err = loadAdmissionResearchState(opts.StatePath)
	}
	if err != nil {
		return res, err
	}
	stateBefore, err := json.Marshal(state)
	if err != nil {
		return res, err
	}
	saveState := func() error {
		if opts.DryRun {
			return nil
		}
		_, sErr := persistStateIfChanged(opts.StatePath, state, stateBefore, now)
		return sErr
	}
	finish := func(r SyncManagedPRResult) (SyncManagedPRResult, error) {
		if sErr := saveState(); sErr != nil {
			return r, sErr
		}
		if opts.OutPath != "" {
			if wErr := writeJSON(opts.OutPath, r); wErr != nil {
				return r, wErr
			}
		}
		return r, nil
	}

	if plan["has_changes"] != true {
		res.Status = "NO_CHANGES"
		res.Action = "noop_empty_plan"
		res.Reason = "empty_plan"
		if plan["reason"] == "deferred_shared_infra_batch" {
			res.Reason = "deferred_shared_infra_batch"
		}
		return finish(res)
	}
	targets, relPaths, err := resolveManagedPlanTargets(kind, plan)
	if err != nil {
		return res, err
	}
	if batchID == "" {
		return res, fmt.Errorf("plan missing batch_id")
	}
	fp := researchText(plan["evidence_fingerprint"])
	ensureManagedBatchRecord(state, kind, plan, batchID, branch, now)

	rollback := func(reason string, isAuth bool) {
		if kind == "maintenance" {
			RollbackUncreatedMaintenancePR(state, batchID, reason, isAuth, now)
		} else {
			RollbackUncreatedAdmissionPR(state, batchID, reason, isAuth, DefaultMaxEvidenceAgeDays, now)
		}
	}

	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("AUTO_ADMISSION_TOKEN"))
	}
	transport := opts.Transport
	if transport == nil {
		if token == "" {
			if kind == "maintenance" {
				RecordMaintenanceAuthBlocked(state, batchID, plan, "missing_auto_admission_token", now)
			} else {
				RecordAdmissionAuthBlocked(state, batchID, plan, "missing_auto_admission_token", now)
			}
			res.Status = "BLOCKED_AUTHORIZATION"
			res.Reason = "missing_auto_admission_token"
			return finish(res)
		}
		transport = NewGitHubPRTransport(token, opts.APIBaseURL)
	}

	// 1. Preflight writer token before touching git or remote.
	pf, pfAttempts, err := retryTransient(DefaultMaxPRRetries, func() (TokenPreflightResult, error) {
		return transport.PreflightToken(opts.Repo)
	})
	res.Attempts += pfAttempts
	if err != nil {
		class, reason := classifyErr(err)
		isAuth := class == PRAPIErrorAuth
		rollback(reason, isAuth)
		if isAuth {
			res.Status = "BLOCKED_AUTHORIZATION"
		} else {
			res.Status = "PREFLIGHT_FAILED"
		}
		res.Reason = reason
		return finish(res)
	}
	if !pf.TokenOK {
		reason := pf.Reason
		if reason == "" {
			reason = "missing_auto_admission_token"
		}
		rollback(reason, true)
		res.Status = "BLOCKED_AUTHORIZATION"
		res.Reason = reason
		return finish(res)
	}

	// 2. Check open managed PR safety & closed-PR cooldown before mutating git.
	openPRs, listAttempts, err := retryTransient(DefaultMaxPRRetries, func() ([]ManagedPR, error) {
		return transport.ListManagedPRs(opts.Repo, branch)
	})
	res.Attempts += listAttempts
	if err != nil {
		class, reason := classifyErr(err)
		isAuth := class == PRAPIErrorAuth
		rollback(reason, isAuth)
		if isAuth {
			res.Status = "BLOCKED_AUTHORIZATION"
		} else {
			res.Status = "PR_LIST_FAILED"
		}
		res.Reason = reason
		return finish(res)
	}
	prevHead := findPreviousBranchHeadSHA(state, kind, branch)
	planBaseSHA := strings.TrimSpace(researchText(plan["base_sha"]))
	allowStaleRefresh := false
	if len(openPRs) == 1 && planBaseSHA != "" && openPRs[0].BaseRefOid != "" && openPRs[0].BaseRefOid != planBaseSHA {
		allowStaleRefresh = true
	}
	var safe bool
	var safeReason string
	if allowStaleRefresh {
		safe, safeReason = CheckManagedBranchSafetyForRefresh(openPRs, branch, prevHead, planBaseSHA, nil)
	} else {
		safe, safeReason = CheckManagedBranchSafety(openPRs, branch, prevHead, "", nil)
	}
	if !safe {
		res.Status = "LOCKED"
		res.Reason = safeReason
		return finish(res)
	}
	if len(openPRs) == 0 {
		if active, until := ClosedPRCooldownActive(state, kind, fp, now); active {
			res.Status = "COOLDOWN_ACTIVE"
			res.Action = "skipped_closed_pr_cooldown"
			res.Reason = "closed_without_merge_cooldown_active"
			res.CooldownUntil = until
			return finish(res)
		}
	}

	if opts.DryRun {
		res.Status = "DRY_RUN"
		res.Action = "dry_run_validated"
		res.Reason = "ok"
		return finish(res)
	}

	// 3. Isolated git operations using per-command auth header (never persisted in .git/config).
	remote := opts.RemoteURL
	if remote == "" {
		remote = "https://github.com/" + opts.Repo + ".git"
	}
	git := func(args ...string) *exec.Cmd {
		full := append([]string{"-C", repoDir}, args...)
		cmd := exec.Command("git", full...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if token != "" && opts.RemoteURL == "" {
			auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
			cmd.Env = append(cmd.Env, "GIT_CONFIG_PARAMETERS='http.https://github.com/.extraheader=AUTHORIZATION: basic "+auth+"'")
		}
		return cmd
	}
	runGit := func(args ...string) (string, error) {
		out, gErr := git(args...).CombinedOutput()
		return strings.TrimSpace(string(out)), gErr
	}

	if out, gErr := runGit("fetch", remote, "main"); gErr != nil {
		class, authReason := ClassifyPRAPIError(0, out)
		isAuth := class == PRAPIErrorAuth
		reason := "git_fetch_failed"
		if isAuth {
			reason = authReason
		}
		rollback(reason, isAuth)
		if isAuth {
			res.Status = "BLOCKED_AUTHORIZATION"
		} else {
			res.Status = "FETCH_FAILED"
		}
		res.Reason = reason
		return finish(res)
	}
	freshBaseSHA, gErr := runGit("rev-parse", "FETCH_HEAD")
	if gErr != nil || !IsValidSHA40(freshBaseSHA) {
		rollback("git_base_sha_unavailable", false)
		res.Status = "FETCH_FAILED"
		res.Reason = "git_base_sha_unavailable"
		return finish(res)
	}
	if planBaseSHA != "" && planBaseSHA != freshBaseSHA {
		rollback("base_sha_changed", false)
		res.Status = "BASE_SHA_CHANGED"
		res.Reason = "base_sha_changed"
		return finish(res)
	}

	if _, gErr := runGit("checkout", "-B", branch, freshBaseSHA); gErr != nil {
		rollback("git_checkout_failed", false)
		res.Status = "CHECKOUT_FAILED"
		res.Reason = "git_checkout_failed"
		return finish(res)
	}

	for _, rel := range relPaths {
		dst := filepath.Join(repoDir, filepath.FromSlash(rel))
		if wErr := atomicWriteFile(dst, []byte(targets[rel]), 0o644); wErr != nil {
			rollback("registry_write_failed", false)
			res.Status = "WRITE_FAILED"
			res.Reason = "registry_write_failed"
			return finish(res)
		}
	}

	if kind == "admission" {
		// Post-write invariant: company TSV and TXT must match byte-for-byte and contain zero global guard ASNs.
		tsvBytes, err1 := os.ReadFile(filepath.Join(repoDir, ".github", "data", companyPlanFile))
		txtBytes, err2 := os.ReadFile(filepath.Join(repoDir, companyTXTPlanFile))
		if err1 != nil || err2 != nil || !bytes.Equal(tsvBytes, txtBytes) {
			rollback("company_registry_sync_mismatch", false)
			res.Status = "VALIDATION_FAILED"
			res.Reason = "company_registry_sync_mismatch"
			return finish(res)
		}
		if _, _, err := readASNMonitorTargets(filepath.Join(repoDir, ".github", "data")); err != nil {
			rollback("post_write_registry_validation_failed", false)
			res.Status = "VALIDATION_FAILED"
			res.Reason = "post_write_registry_validation_failed"
			return finish(res)
		}
		_ = RecordAdmissionValidationOutcome(state, batchID, true, "", now)
	} else {
		_ = RecordMaintenanceValidationOutcome(state, batchID, true, "", now)
	}

	addArgs := append([]string{"add", "--"}, relPaths...)
	if _, gErr := runGit(addArgs...); gErr != nil {
		rollback("git_add_failed", false)
		res.Status = "COMMIT_FAILED"
		res.Reason = "git_add_failed"
		return finish(res)
	}
	maintenanceChangesSafe := false
	if kind == "maintenance" && maintenanceAutoMergeEligibleAt(plan, now) {
		// Inspect the staged blobs against the exact base, including any changes
		// already staged before this operation.
		allowed := make(map[string]bool, len(relPaths))
		for _, rel := range relPaths {
			allowed[rel] = true
		}
		changed, diffErr := git("diff", "--cached", "--name-only", "--no-renames", "-z", freshBaseSHA, "--").Output()
		maintenanceChangesSafe = diffErr == nil && len(changed) > 0
		actions, actionsErr := planningDecode[[]map[string]any](plan["actions"])
		corrective, invalidRemoval := false, actionsErr != nil
		verifiedOverrideTargets := map[string]bool{}
		verifiedPrefixTargets := map[string]bool{}
		for _, action := range actions {
			kind := researchText(action["action_type"])
			baseTarget := actionTargetBase(action)
			if isCorrectiveGlobalGuardRemoval(action) {
				corrective = true
				continue
			}
			if kind == "REMOVE_STALE_RULE" {
				if isZeroDeltaOverrideRemoval(action) {
					verifiedOverrideTargets[baseTarget] = true
					continue
				}
				invalidRemoval = true
			}
			if kind == "ADJUST_STATIC_OVERRIDE" && isZeroDeltaOverrideRemoval(action) && baseTarget == planningStaticFile {
				verifiedOverrideTargets[baseTarget] = true
			}
			if kind == "UPDATE_VERIFIED_PREFIXES" && EvaluateActionAutoMergePolicy(action, "maintenance", now).AutoMerge {
				verifiedPrefixTargets[baseTarget] = true
			}
		}
		corrective = corrective && !invalidRemoval
		changedCompanyTSV := false
		for _, rel := range strings.Split(string(changed), "\x00") {
			if rel == "" {
				continue
			}
			base := filepath.Base(strings.ReplaceAll(rel, "\\", "/"))
			if !allowed[rel] || planningImmutableFiles[base] {
				maintenanceChangesSafe = false
				break
			}
			before, beforeErr := git("show", freshBaseSHA+":"+rel).Output()
			after, afterErr := git("show", ":"+rel).Output()
			valid := beforeErr == nil && afterErr == nil
			if valid && rel == ".github/data/"+telegramPlanFile {
				expected, err := telegramSyncContents(string(before), maintenanceTelegramActions(plan), now)
				valid = err == nil && expected == string(after)
			} else if valid && corrective {
				valid = maintenanceCorrectiveRemovalsOnly(rel, string(before), string(after), actions)
				changedCompanyTSV = changedCompanyTSV || rel == ".github/data/"+companyPlanFile
			} else if valid && verifiedOverrideTargets[base] {
				valid = base != companyPlanFile && base != companyTXTPlanFile && base != policyPlanFile && base != overlayPlanFile && string(after) == targets[rel]
			} else if valid && verifiedPrefixTargets[base] {
				valid = isAllowedVerifiedPrefixTarget(base) && string(after) == targets[rel]
			} else if valid {
				valid = maintenanceReviewDatesOnly(base, string(before), string(after))
			}
			if !valid {
				maintenanceChangesSafe = false
				break
			}
		}
		if maintenanceChangesSafe && corrective && changedCompanyTSV {
			tsv, tsvErr := git("show", ":.github/data/"+companyPlanFile).Output()
			txt, txtErr := git("show", ":"+companyTXTPlanFile).Output()
			maintenanceChangesSafe = tsvErr == nil && txtErr == nil && bytes.Equal(tsv, txt)
		}
	}
	if _, diffErr := runGit("diff", "--cached", "--quiet"); diffErr == nil {
		rollback("no_staged_changes", false)
		res.Status = "NO_CHANGES"
		res.Reason = "no_staged_changes"
		return finish(res)
	}

	commitMsg := "feat(v42): automated corporate ASN admission"
	prTitle := "feat(v42): automated ASN admission"
	prBody := ""
	if kind == "maintenance" {
		commitMsg = "chore(v42): automated maintenance and review action"
		prTitle = "chore(v42): automated maintenance & review schedule update"
		prBody = buildMaintenancePRBody(plan, batchID)
	} else {
		prBody = buildAdmissionPRBody(plan, batchID)
	}

	if _, gErr := runGit(
		"-c", "user.name=github-actions[bot]",
		"-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
		"commit", "-m", commitMsg,
	); gErr != nil {
		rollback("git_commit_failed", false)
		res.Status = "COMMIT_FAILED"
		res.Reason = "git_commit_failed"
		return finish(res)
	}
	headSHA, gErr := runGit("rev-parse", "HEAD")
	if gErr != nil || !IsValidSHA40(headSHA) {
		rollback("git_head_sha_unavailable", false)
		res.Status = "COMMIT_FAILED"
		res.Reason = "git_head_sha_unavailable"
		return finish(res)
	}

	remoteSHA, remoteExists, lsErr := remoteBranchSHA(git, remote, branch)
	if lsErr != nil {
		rollback("git_ls_remote_failed", false)
		res.Status = "PUSH_FAILED"
		res.Reason = "git_ls_remote_failed"
		return finish(res)
	}
	var pushArgs []string
	if remoteExists && remoteSHA != "" {
		pushArgs = []string{"push", fmt.Sprintf("--force-with-lease=refs/heads/%s:%s", branch, remoteSHA), remote, "HEAD:refs/heads/" + branch}
	} else {
		pushArgs = []string{"push", remote, "HEAD:refs/heads/" + branch}
	}
	if out, gErr := runGit(pushArgs...); gErr != nil {
		class, authReason := ClassifyPRAPIError(0, out)
		isAuth := class == PRAPIErrorAuth
		reason := "git_push_failed"
		if isAuth {
			reason = authReason
		}
		rollback(reason, isAuth)
		if isAuth {
			res.Status = "BLOCKED_AUTHORIZATION"
		} else {
			res.Status = "PUSH_FAILED"
		}
		res.Reason = reason
		return finish(res)
	}

	// 4. Create or update managed PR via SyncManagedPR.
	// ExpectedPrevHeadSHA is set to headSHA because we already verified prevHead
	// before pushing and the remote managed branch now points at headSHA.
	syncRes := SyncManagedPR(state, transport, SyncManagedPROptions{
		Kind:                   kind,
		Repo:                   opts.Repo,
		Branch:                 branch,
		BatchID:                batchID,
		HeadSHA:                headSHA,
		BaseSHA:                freshBaseSHA,
		ExpectedPrevHeadSHA:    headSHA,
		expectedAltPrevHeadSHA: prevHead,
		Title:                  prTitle,
		Body:                   prBody,
		EvidenceFingerprint:    fp,
		AutoMergeEnabled: (kind == "admission" && admissionAutoMergeEligibleAt(plan, now)) ||
			(kind == "maintenance" && maintenanceAutoMergeEligibleAt(plan, now) && maintenanceChangesSafe),
		AllowStaleRefresh:  allowStaleRefresh,
		MaxRetries:         DefaultMaxPRRetries,
		MaxEvidenceAgeDays: DefaultMaxEvidenceAgeDays,
		Now:                now,
	})
	syncRes.Attempts += res.Attempts
	return finish(syncRes)
}

// ManagedPRReconcileOptions configures RunAdmissionPRReconcileWithOptions.
type ManagedPRReconcileOptions struct {
	Mode              string // "reconcile" or "reconcile-maintenance"
	Repo              string
	StatePath         string
	FindingsStatePath string
	PRsJSONPath       string
	MainSHA           string
	DataDir           string
	ManifestPath      string
	ReleaseDir        string
	ReleaseConfirmed  bool
	SnapshotTag       string
	HasValidToken     bool
	TokenError        string
	DryRun            bool
	OutPath           string
	Token             string
	APIBaseURL        string
	RepoDir           string
	Now               func() time.Time
}

// RunAdmissionPRReconcileWithOptions reconciles managed admission or maintenance
// PR state against GitHub PR snapshots and published release state. When StatePath
// is empty, it falls back to read-only branch lock inspection.
func RunAdmissionPRReconcileWithOptions(opts ManagedPRReconcileOptions) error {
	if opts.StatePath == "" {
		return RunAdmissionPRReconcile(opts.Mode, opts.Repo, opts.OutPath)
	}
	if opts.Mode != "reconcile" && opts.Mode != "reconcile-maintenance" {
		return fmt.Errorf("unknown reconciliation mode %q", opts.Mode)
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	branch := ManagedAdmissionBranch
	if opts.Mode == "reconcile-maintenance" {
		branch = ManagedMaintenanceBranch
	}

	var prs []ManagedPR
	if opts.PRsJSONPath != "" {
		raw, err := os.ReadFile(opts.PRsJSONPath)
		if err != nil {
			if !os.IsNotExist(err) {
				return fmt.Errorf("read prs-json: %w", err)
			}
		} else if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &prs); err != nil {
				return fmt.Errorf("parse prs-json: %w", err)
			}
		}
	} else {
		token := strings.TrimSpace(opts.Token)
		if token == "" {
			token = strings.TrimSpace(os.Getenv("GH_TOKEN"))
		}
		if !validAdmissionRepo(opts.Repo) || token == "" {
			return fmt.Errorf("repository and read-only GH_TOKEN required for managed PR reconciliation")
		}
		tr := NewGitHubPRTransport(token, opts.APIBaseURL)
		fetched, err := tr.ListAllManagedPRs(opts.Repo, branch, "all")
		if err != nil {
			return err
		}
		prs = fetched
	}

	var manifest map[string]any
	if opts.ManifestPath != "" {
		if m, err := readJSONMap(opts.ManifestPath); err == nil {
			manifest = m
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read manifest: %w", err)
		}
	} else if opts.ReleaseDir != "" {
		relManPath := filepath.Join(opts.ReleaseDir, replay.ReleaseManifestName)
		if m, err := readJSONMap(relManPath); err == nil {
			manifest = m
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read manifest: %w", err)
		}
	}

	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".github/data"
	}
	var snap *publishedReleaseSnapshot
	if opts.ReleaseDir != "" && opts.ReleaseConfirmed {
		snap = loadPublishedReleaseSnapshot(opts.ReleaseDir, dataDir)
	}

	repoDir := opts.RepoDir
	if repoDir == "" {
		repoDir = "."
	}
	isAnc := func(ancestor, descendant string) bool {
		if !IsValidSHA40(ancestor) || !IsValidSHA40(descendant) {
			return false
		}
		cmd := exec.Command("git", "-C", repoDir, "merge-base", "--is-ancestor", ancestor, descendant)
		return cmd.Run() == nil
	}

	if opts.Mode == "reconcile" {
		state, err := loadAdmissionResearchState(opts.StatePath)
		if err != nil {
			return err
		}
		before, err := json.Marshal(state)
		if err != nil {
			return err
		}
		knownMain := map[int]bool{}
		if targets, _, tErr := readASNMonitorTargets(dataDir); tErr == nil {
			for _, t := range targets {
				knownMain[int(t.asn)] = true
			}
		}
		var verifyEntry func(asn int) bool
		if snap != nil {
			verifyEntry = snap.verifyPublishedEntry(state)
		}
		res := ReconcileAdmissionState(state, AdmissionReconcileInput{
			GitHubPRs:                 prs,
			CurrentMainSHA:            opts.MainSHA,
			KnownMainASNs:             knownMain,
			PublishedManifest:         manifest,
			PublishedReleaseConfirmed: opts.ReleaseConfirmed,
			PublishedSnapshotTag:      opts.SnapshotTag,
			IsAncestor:                isAnc,
			HasValidToken:             opts.HasValidToken,
			TokenError:                opts.TokenError,
			VerifyPublishedEntry:      verifyEntry,
			Now:                       now,
		})
		if res.Mutated && !opts.DryRun {
			if _, err := persistStateIfChanged(opts.StatePath, state, before, now); err != nil {
				return err
			}
		}
		return writeJSON(opts.OutPath, res)
	}

	state, err := loadMaintenanceActionsState(opts.StatePath)
	if err != nil {
		return err
	}
	before, err := json.Marshal(state)
	if err != nil {
		return err
	}
	var findingsState map[string]any
	var findingsBefore []byte
	if opts.FindingsStatePath != "" {
		if fState, fErr := loadFindingsProgress(opts.FindingsStatePath); fErr == nil {
			findingsState = fState
			findingsBefore, err = json.Marshal(findingsState)
			if err != nil {
				return err
			}
		} else if !os.IsNotExist(fErr) {
			return fmt.Errorf("load findings-state: %w", fErr)
		}
	}
	var verifyFix func(batch map[string]any, actions []map[string]any) bool
	if snap != nil {
		verifyFix = snap.verifyPublishedFix(manifest, findingsState, isAnc)
	}
	res := ReconcileMaintenanceState(state, MaintenanceReconcileInput{
		GitHubPRs:                 prs,
		CurrentMainSHA:            opts.MainSHA,
		PublishedManifest:         manifest,
		PublishedReleaseConfirmed: opts.ReleaseConfirmed,
		FindingsState:             findingsState,
		IsAncestor:                isAnc,
		HasValidToken:             opts.HasValidToken,
		TokenError:                opts.TokenError,
		VerifyPublishedFix:        verifyFix,
		Now:                       now,
	})
	if res.Mutated && !opts.DryRun {
		if _, err := persistStateIfChanged(opts.StatePath, state, before, now); err != nil {
			return err
		}
	}
	if len(res.AutoClosedFindings) > 0 && findingsState != nil && !opts.DryRun {
		if _, err := persistStateIfChanged(opts.FindingsStatePath, findingsState, findingsBefore, now); err != nil {
			return err
		}
	}
	return writeJSON(opts.OutPath, res)
}
