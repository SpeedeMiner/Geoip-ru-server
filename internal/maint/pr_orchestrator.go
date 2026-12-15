package maint

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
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
	Kind                string // "admission" or "maintenance"
	Repo                string
	Branch              string
	BatchID             string
	HeadSHA             string
	BaseSHA             string
	ExpectedPrevHeadSHA string
	Title               string
	Body                string
	EvidenceFingerprint string
	AutoMergeEnabled    bool
	MaxRetries          int
	MaxEvidenceAgeDays  int
	AllowedAuthors      map[string]bool
	Now                 time.Time
}

// SyncManagedPRResult summarizes the outcome of SyncManagedPR.
type SyncManagedPRResult struct {
	Status        string `json:"status"`
	Action        string `json:"action"`
	Reason        string `json:"reason"`
	BatchID       string `json:"batch_id"`
	PRNumber      int    `json:"pr_number,omitempty"`
	PRURL         string `json:"pr_url,omitempty"`
	HeadSHA       string `json:"head_sha,omitempty"`
	BaseSHA       string `json:"base_sha,omitempty"`
	Attempts      int    `json:"attempts"`
	CooldownUntil string `json:"cooldown_until,omitempty"`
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
				if err := bindPRCreated(state, kind, opts.BatchID, existing, opts.HeadSHA, opts.BaseSHA, opts.AutoMergeEnabled, nowUTC); err != nil {
					res.Status = "STATE_BIND_FAILED"
					res.Reason = err.Error()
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
	if safe, reason := CheckManagedBranchSafety(openPRs, branch, expectedPrev, "", opts.AllowedAuthors); !safe {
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
		if err := bindPRCreated(state, kind, opts.BatchID, created, opts.HeadSHA, opts.BaseSHA, opts.AutoMergeEnabled, nowUTC); err != nil {
			res.Status = "STATE_BIND_FAILED"
			res.Reason = err.Error()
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
	if err := bindPRCreated(state, kind, opts.BatchID, updated, opts.HeadSHA, opts.BaseSHA, opts.AutoMergeEnabled, nowUTC); err != nil {
		res.Status = "STATE_BIND_FAILED"
		res.Reason = err.Error()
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
	mu             sync.Mutex
	Preflight      TokenPreflightResult
	PRs            map[int]ManagedPR
	NextPRNumber   int
	FailQueue      map[string][]error // keyed by "preflight", "list", "create", "update"
	CreateCalls    int
	UpdateCalls    int
	ListCalls      int
	PreflightCalls int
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
