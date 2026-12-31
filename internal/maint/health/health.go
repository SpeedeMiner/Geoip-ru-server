package health

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// IsUnavailableSource identifies statuses that cannot be treated as negative evidence.
func IsUnavailableSource(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "", "UNAVAILABLE", "SOURCE_UNAVAILABLE", "TIMEOUT", "TIMED_OUT", "ERROR", "UNKNOWN", "RATE_LIMITED":
		return true
	default:
		return false
	}
}

// Digest returns the lowercase SHA-256 digest used by health bindings.
func Digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

const (
	defaultHealthIssueLabel   = "production-health"
	healthLifecycleSchema     = "v42-production-health-v2"
	cdnPropagationGraceWindow = 15 * time.Minute
	DefaultHealthIssueLabel   = defaultHealthIssueLabel
)

var (
	reSourceHealthFail = regexp.MustCompile(`"source_health"\s*:\s*\{[^}]*"semantic_status"\s*:\s*"fail"`)
	reHTTPTransient    = regexp.MustCompile(`\b(429|502|503|504)\b`)
)

// HealthWorkflowStep represents a job step in a production workflow run.
type HealthWorkflowStep struct {
	Name       string `json:"name"`
	Conclusion string `json:"conclusion"`
}

// HealthWorkflowJob represents a job in a production workflow run.
type HealthWorkflowJob struct {
	Name       string               `json:"name"`
	Conclusion string               `json:"conclusion"`
	Steps      []HealthWorkflowStep `json:"steps,omitempty"`
}

// HealthWorkflowRun captures the latest production workflow run metadata.
type HealthWorkflowRun struct {
	ID            int64  `json:"id,omitempty"`
	Event         string `json:"event,omitempty"`
	Status        string `json:"status,omitempty"`
	Conclusion    string `json:"conclusion,omitempty"`
	Attempt       int    `json:"attempt,omitempty"`
	HeadSHA       string `json:"head_sha,omitempty"`
	FailureReason string `json:"failure_reason,omitempty"`
}

// HealthFailureClassification holds both the coarse 4-class category and the
// detailed v42 subclass for a failed production run.
type HealthFailureClassification struct {
	RunID                int64    `json:"run_id,omitempty"`
	Event                string   `json:"event,omitempty"`
	RunAttempt           int      `json:"run_attempt"`
	HeadSHA              string   `json:"head_sha,omitempty"`
	FailedJobs           []string `json:"failed_jobs"`
	FailedSteps          []string `json:"failed_steps"`
	CoarseClass          string   `json:"coarse_class"`  // transient_upstream | integrity_mismatch | auth_error | unknown
	FailureClass         string   `json:"failure_class"` // detailed v42 failure class
	IsConfirmedTransient bool     `json:"is_confirmed_transient"`
}

// ClassifyProductionFailure deterministically classifies a failed production
// run into coarse (transient_upstream / integrity_mismatch / auth_error / unknown)
// and detailed v42 failure classes.
func ClassifyProductionFailure(run *HealthWorkflowRun, jobs []HealthWorkflowJob, failedLogExcerpt string) HealthFailureClassification {
	res := HealthFailureClassification{
		RunAttempt:  1,
		FailedJobs:  []string{},
		FailedSteps: []string{},
	}
	var failureReason string
	if run != nil {
		res.RunID = run.ID
		res.Event = run.Event
		if run.Attempt > 0 {
			res.RunAttempt = run.Attempt
		}
		res.HeadSHA = run.HeadSHA
		failureReason = run.FailureReason
	}
	for _, job := range jobs {
		if strings.EqualFold(job.Conclusion, "failure") {
			if job.Name != "" {
				res.FailedJobs = append(res.FailedJobs, job.Name)
			}
			for _, step := range job.Steps {
				if strings.EqualFold(step.Conclusion, "failure") && step.Name != "" {
					res.FailedSteps = append(res.FailedSteps, step.Name)
				}
			}
		}
	}

	combined := strings.ToLower(strings.Join([]string{
		failureReason,
		strings.Join(res.FailedJobs, " "),
		strings.Join(res.FailedSteps, " "),
		failedLogExcerpt,
	}, " "))

	containsAny := func(tokens ...string) bool {
		for _, tok := range tokens {
			if strings.Contains(combined, tok) {
				return true
			}
		}
		return false
	}

	switch {
	case reSourceHealthFail.MatchString(combined):
		res.FailureClass = "MANDATORY_SOURCE_HEALTH_FAILED"
		res.CoarseClass = "integrity_mismatch"
	case containsAny("401", "403", "bad credentials", "resource not accessible", "permission denied", "authorization"):
		res.FailureClass = "AUTHORIZATION_ERROR"
		res.CoarseClass = "auth_error"
	case containsAny("telegram", "private violation", "geoip_private", "private.mrs"):
		res.FailureClass = "TELEGRAM_PRIVATE_VIOLATION"
		res.CoarseClass = "integrity_mismatch"
	case containsAny("global guard", "global_guard", "global_infrastructure_guard", "global infrastructure"):
		res.FailureClass = "GLOBAL_GUARD_VIOLATION"
		res.CoarseClass = "integrity_mismatch"
	case containsAny("dat/srs/mrs", "srs/mrs", "parity", "checksum sidecar", "sha256 mismatch", "sha256", "checksum", "mismatch"):
		res.FailureClass = "ARTIFACT_PARITY_MISMATCH"
		res.CoarseClass = "integrity_mismatch"
	case containsAny("bounds", "ipv4_count", "cidr_count", "publication bounds"):
		res.FailureClass = "PUBLICATION_BOUNDS_VIOLATION"
		res.CoarseClass = "integrity_mismatch"
	case containsAny("policy", "hard policy gate", "gate", "fixture"):
		res.FailureClass = "POLICY_GATE_VIOLATION"
		res.CoarseClass = "integrity_mismatch"
	case containsAny("corrupt", "invalid json", "malformed", "truncated", "invalid cidr", "parse error"):
		res.FailureClass = "CORRUPTED_UPSTREAM_DATA"
		res.CoarseClass = "integrity_mismatch"
	case containsAny("input size", "oversize", "empty asset", "min_bytes", "max_bytes", "too small", "too large"):
		res.FailureClass = "INVALID_INPUT_SIZE"
		res.CoarseClass = "integrity_mismatch"
	case sliceContains(res.FailedJobs, "publish") && !sliceContains(res.FailedJobs, "build"):
		res.FailureClass = "RELEASE_OR_CDN_ERROR"
		res.CoarseClass = "transient_upstream"
	case containsAny("jsdelivr", "cdn", "gh release", "release upload"):
		res.FailureClass = "RELEASE_OR_CDN_ERROR"
		res.CoarseClass = "transient_upstream"
	case containsAny("timeout", "timed out", "connection timed out", "read timed out", "etimedout"):
		res.FailureClass = "NETWORK_TIMEOUT"
		res.CoarseClass = "transient_upstream"
		res.IsConfirmedTransient = true
	case reHTTPTransient.MatchString(combined) || containsAny("too many requests", "bad gateway", "service unavailable", "gateway timeout"):
		res.FailureClass = "UPSTREAM_HTTP_TRANSIENT"
		res.CoarseClass = "transient_upstream"
		res.IsConfirmedTransient = true
	case containsAny("upstream unavailable", "connection reset", "temporary failure in name resolution", "econnreset"):
		res.FailureClass = "UPSTREAM_TEMPORARY_UNAVAILABLE"
		res.CoarseClass = "transient_upstream"
		res.IsConfirmedTransient = true
	default:
		res.FailureClass = "UNKNOWN_FAILURE"
		res.CoarseClass = "unknown"
	}
	return res
}

func sliceContains(xs []string, target string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, target) {
			return true
		}
	}
	return false
}

// SliceContains reports whether target occurs in xs.
func SliceContains(xs []string, target string) bool { return sliceContains(xs, target) }

// HealthSourceObservation represents one delivery endpoint (release_branch,
// github_release, snapshot_release, cdn_branch, jsdelivr) in fixture/mock mode.
type HealthSourceObservation struct {
	Name        string            `json:"name"`
	IsCDN       bool              `json:"is_cdn"`
	Required    bool              `json:"required"`
	Status      string            `json:"status"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR
	Hashes      map[string]string `json:"hashes,omitempty"`
	ErrorDetail string            `json:"error_detail,omitempty"`
}

// ProductionHealthInput holds all deterministic inputs for EvaluateProductionHealth.
type ProductionHealthInput struct {
	Repo                  string                    `json:"repo"`
	WorkflowMetaStatus    string                    `json:"workflow_meta_status,omitempty"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR
	LatestRun             *HealthWorkflowRun        `json:"latest_run,omitempty"`
	RunJobs               []HealthWorkflowJob       `json:"run_jobs,omitempty"`
	FailedLogExcerpt      string                    `json:"failed_log_excerpt,omitempty"`
	ActiveRunInProgress   bool                      `json:"active_run_in_progress,omitempty"`
	ScheduleOK            *bool                     `json:"schedule_ok,omitempty"`
	ReleaseStale          bool                      `json:"release_stale,omitempty"`
	ReleasePublishedAt    string                    `json:"release_published_at,omitempty"`
	PendingSHA            string                    `json:"pending_sha,omitempty"`
	SnapshotTag           string                    `json:"snapshot_tag,omitempty"`
	GenerationToken       string                    `json:"generation_token,omitempty"`
	GenerationError       string                    `json:"generation_error,omitempty"`
	ExpectedHashes        map[string]string         `json:"expected_hashes,omitempty"`
	Sources               []HealthSourceObservation `json:"sources,omitempty"`
	IPv6GuardStatus       string                    `json:"ipv6_guard_status,omitempty"` // APPLIED, UNAVAILABLE, TIMEOUT, ERROR, NOT_APPLIED
	IPv6GuardReason       string                    `json:"ipv6_guard_reason,omitempty"`
	CDNRepairCountForGen  int                       `json:"cdn_repair_count_for_gen,omitempty"`
	BuildRetryCountForRun int                       `json:"build_retry_count_for_run,omitempty"`
	CASObservationStatus  string                    `json:"cas_observation_status,omitempty"` // SEEDED, MISSING, IN_PROGRESS, UNAVAILABLE
	CASReseedCountForGen  int                       `json:"cas_reseed_count_for_gen,omitempty"`
}

// cdnWithinGrace requires a trustworthy, non-future timestamp for this generation.
func cdnWithinGrace(timestamp string, now time.Time, repairs int) bool {
	when, err := time.Parse(time.RFC3339, timestamp)
	return err == nil && !when.After(now) && now.Sub(when) <= cdnPropagationGraceWindow && repairs == 0
}

// ProductionHealthReport is the deterministic evaluation output.
type ProductionHealthReport struct {
	Schema                  string                      `json:"schema"`
	CheckedAt               string                      `json:"checked_at"`
	Repo                    string                      `json:"repo"`
	HealthState             string                      `json:"health_state"` // HEALTHY | DEGRADED | UNHEALTHY | UNKNOWN_UNAVAILABLE
	Status                  string                      `json:"status"`       // detailed status
	PublicationState        string                      `json:"publication_state"`
	RecoveryAction          string                      `json:"recovery_action"`
	NotifyOwner             bool                        `json:"notify_owner"`
	ActiveRunInProgress     bool                        `json:"active_run_in_progress"`
	AllRequiredVerified     bool                        `json:"all_required_verified"`
	UnavailableSourcesCount int                         `json:"unavailable_sources_count"`
	UnavailableSources      []string                    `json:"unavailable_sources"`
	CASObservationStatus    string                      `json:"cas_observation_status,omitempty"`
	CASReseedCountForGen    int                         `json:"cas_reseed_count_for_gen,omitempty"`
	OriginMismatches        []string                    `json:"origin_mismatches"`
	CDNStaleFiles           []string                    `json:"cdn_stale_files"`
	PendingSHA              string                      `json:"pending_sha"`
	SnapshotTag             string                      `json:"snapshot_tag"`
	Generation              string                      `json:"generation"`
	FailureClassification   HealthFailureClassification `json:"failure_classification"`
	IncidentFingerprint     string                      `json:"incident_fingerprint"`
	StateHash               string                      `json:"state_hash"`
	Issues                  []string                    `json:"issues"`
}

// EvaluateProductionHealth deterministically evaluates production health.
// Strict invariant: sources in unavailable/timeout/error are NEVER treated as
// integrity mismatches or negative delivery evidence; they yield
// UNKNOWN_UNAVAILABLE (SOURCE_UNAVAILABLE) with RecoveryAction=NONE.
func EvaluateProductionHealth(in ProductionHealthInput, now time.Time) ProductionHealthReport {
	nowUTC := now.UTC()
	status := "HEALTHY"
	recoveryAction := "NONE"
	issues := []string{}
	unavailSources := []string{}
	originMismatches := []string{}
	cdnStaleFiles := []string{}

	setStatus := func(next string) {
		if status == "HEALTHY" {
			status = next
		}
	}

	failureInfo := ClassifyProductionFailure(in.LatestRun, in.RunJobs, in.FailedLogExcerpt)

	// 1. Workflow metadata & latest run status.
	metaStatus := in.WorkflowMetaStatus
	if metaStatus == "" {
		metaStatus = "AVAILABLE"
	}
	if IsUnavailableSource(metaStatus) {
		unavailSources = append(unavailSources, "workflow_metadata:"+metaStatus)
		issues = append(issues, "production workflow metadata unavailable")
		setStatus("SOURCE_UNAVAILABLE")
	} else {
		if in.LatestRun != nil && strings.EqualFold(in.LatestRun.Status, "completed") && !strings.EqualFold(in.LatestRun.Conclusion, "success") {
			switch failureInfo.CoarseClass {
			case "auth_error":
				setStatus("AUTHORIZATION_ERROR")
				issues = append(issues, "latest production run failed with authorization error")
			case "integrity_mismatch":
				if failureInfo.FailureClass == "POLICY_GATE_VIOLATION" ||
					failureInfo.FailureClass == "TELEGRAM_PRIVATE_VIOLATION" ||
					failureInfo.FailureClass == "GLOBAL_GUARD_VIOLATION" {
					setStatus("POLICY_VIOLATION")
				} else {
					setStatus("BUILD_FAILED")
				}
				issues = append(issues, "latest production run failed: "+failureInfo.FailureClass)
			case "transient_upstream":
				if failureInfo.IsConfirmedTransient && in.BuildRetryCountForRun < 1 && !in.ActiveRunInProgress {
					setStatus("RETRY_PENDING")
					recoveryAction = "RETRY_BUILD"
				} else {
					setStatus("BUILD_FAILED")
				}
				issues = append(issues, "latest production run failed (transient): "+failureInfo.FailureClass)
			default:
				setStatus("UNKNOWN_FAILURE")
				issues = append(issues, "latest production run did not succeed")
			}
		}
		if in.ScheduleOK != nil && !*in.ScheduleOK && !in.ActiveRunInProgress {
			setStatus("SCHEDULE_MISSING")
			issues = append(issues, "daily production schedule missing within 30h")
		}
		if in.ActiveRunInProgress && status == "HEALTHY" {
			status = "RUN_IN_PROGRESS"
		}
	}

	// 2. Generation & release freshness.
	if in.GenerationError != "" {
		setStatus("DELIVERY_MISMATCH")
		issues = append(issues, "publication generation error: "+in.GenerationError)
	}
	if in.ReleaseStale {
		setStatus("RELEASE_STALE")
		issues = append(issues, "rolling release assets are stale (>30h)")
	}

	// 3. Origin and CDN delivery verification.
	expectedFiles := make([]string, 0, len(in.ExpectedHashes))
	for name := range in.ExpectedHashes {
		expectedFiles = append(expectedFiles, name)
	}
	sort.Strings(expectedFiles)

	if len(expectedFiles) == 0 {
		unavailSources = append(unavailSources, "release_manifest:UNAVAILABLE")
		issues = append(issues, "expected release manifest hashes unavailable")
		setStatus("SOURCE_UNAVAILABLE")
	} else {
		sources := append([]HealthSourceObservation{}, in.Sources...)
		sort.Slice(sources, func(i, j int) bool { return sources[i].Name < sources[j].Name })
		for _, src := range sources {
			if !src.Required && len(src.Hashes) == 0 && src.Status == "" {
				continue
			}
			if IsUnavailableSource(src.Status) {
				detail := src.ErrorDetail
				if detail == "" {
					detail = strings.ToLower(src.Status)
					if detail == "" {
						detail = "unavailable"
					}
				}
				msg := src.Name + ":" + detail
				unavailSources = append(unavailSources, msg)
				issues = append(issues, msg)
				continue
			}
			for _, fname := range expectedFiles {
				exp := in.ExpectedHashes[fname]
				got, ok := src.Hashes[fname]
				if !ok || got == "" {
					msg := fname + ":" + src.Name + "_missing_asset"
					if src.IsCDN {
						cdnStaleFiles = append(cdnStaleFiles, msg)
					} else {
						originMismatches = append(originMismatches, msg)
					}
				} else if got != exp {
					msg := fname + ":" + src.Name + "_hash_mismatch"
					if src.IsCDN {
						cdnStaleFiles = append(cdnStaleFiles, msg)
					} else {
						originMismatches = append(originMismatches, msg)
					}
				}
			}
		}
	}

	sort.Strings(originMismatches)
	sort.Strings(cdnStaleFiles)
	sort.Strings(unavailSources)

	originHealthy := len(expectedFiles) > 0 && len(originMismatches) == 0 && in.GenerationError == ""
	for _, u := range unavailSources {
		if strings.HasPrefix(u, "release_branch:") || strings.HasPrefix(u, "github_release:") || strings.HasPrefix(u, "snapshot_release:") || strings.HasPrefix(u, "release_manifest:") {
			originHealthy = false
		}
	}

	if len(originMismatches) > 0 {
		issues = append(issues, originMismatches...)
		if status == "HEALTHY" || status == "SOURCE_UNAVAILABLE" {
			status = "DELIVERY_MISMATCH"
		}
	}
	if len(cdnStaleFiles) > 0 {
		issues = append(issues, cdnStaleFiles...)
		if status == "HEALTHY" && originHealthy {
			status = "CDN_STALE"
			if in.CDNRepairCountForGen < 1 && !in.ActiveRunInProgress {
				recoveryAction = "REPAIR_CDN"
			}
		}
	}
	if len(unavailSources) > 0 && (status == "HEALTHY" || status == "CDN_STALE") {
		status = "SOURCE_UNAVAILABLE"
		recoveryAction = "NONE"
	}

	// 4. Pending publication marker.
	if in.PendingSHA != "" {
		recoveryAction = "NONE"
		issues = append(issues, "publication generation pending: "+in.PendingSHA)
		if !in.ActiveRunInProgress && status != "POLICY_VIOLATION" {
			status = "PUBLISH_FAILED"
		} else if status == "HEALTHY" {
			status = "RUN_IN_PROGRESS"
		}
	}

	// 5. IPv6 policy guard verification.
	ipv6Status := strings.ToUpper(strings.TrimSpace(in.IPv6GuardStatus))
	if ipv6Status != "" && ipv6Status != "APPLIED" {
		if IsUnavailableSource(ipv6Status) {
			unavailSources = append(unavailSources, "ipv6_guard:"+strings.ToLower(ipv6Status))
			issues = append(issues, "IPv6 guard verification unavailable: "+ipv6Status)
			if status == "HEALTHY" || status == "CDN_STALE" {
				status = "SOURCE_UNAVAILABLE"
				recoveryAction = "NONE"
			}
		} else {
			issues = append(issues, fmt.Sprintf("IPv6 guard not applied: %s (%s)", ipv6Status, in.IPv6GuardReason))
			if status == "HEALTHY" || status == "SOURCE_UNAVAILABLE" || status == "CDN_STALE" {
				status = "POLICY_VIOLATION"
				recoveryAction = "NONE"
			}
		}
	}

	// An unavailable CAS API is not evidence that the verified snapshot is missing.
	casStatus := strings.ToUpper(strings.TrimSpace(in.CASObservationStatus))
	casUnavailableOnly := false
	if casStatus == "UNAVAILABLE" || casStatus == "TIMEOUT" || casStatus == "ERROR" {
		unavailSources = append(unavailSources, "locked_inputs_cas:"+strings.ToLower(casStatus))
		issues = append(issues, "locked-inputs-cas observation unavailable")
		if status == "HEALTHY" || status == "CDN_STALE" {
			status = "SOURCE_UNAVAILABLE"
			recoveryAction = "NONE"
			casUnavailableOnly = true
		}
	} else if status == "HEALTHY" && casStatus == "MISSING" && in.SnapshotTag != "" && in.GenerationToken != "" {
		status = "CAS_UNSEEDED"
		issues = append(issues, "verified snapshot is missing from locked-inputs-cas: "+in.SnapshotTag)
		if in.CASReseedCountForGen < 1 {
			recoveryAction = "RESEED_CAS"
		}
	}
	if status == "CDN_STALE" && len(unavailSources) == 0 && !in.ActiveRunInProgress && in.PendingSHA == "" && cdnWithinGrace(in.ReleasePublishedAt, nowUTC, in.CDNRepairCountForGen) {
		status = "CDN_PROPAGATING"
		recoveryAction = "NONE"
	}

	sort.Strings(unavailSources)
	allRequiredVerified := len(expectedFiles) > 0 && len(unavailSources) == 0 && in.PendingSHA == "" && in.GenerationError == "" && (ipv6Status == "" || ipv6Status == "APPLIED")

	// Map detailed status to canonical 4-value health state.
	healthState := "HEALTHY"
	switch status {
	case "HEALTHY":
		if !allRequiredVerified {
			healthState = "UNKNOWN_UNAVAILABLE"
			status = "SOURCE_UNAVAILABLE"
		}
	case "SOURCE_UNAVAILABLE":
		healthState = "UNKNOWN_UNAVAILABLE"
	case "CDN_PROPAGATING", "CDN_STALE", "RELEASE_STALE", "SCHEDULE_MISSING", "RUN_IN_PROGRESS", "RETRY_PENDING", "CAS_UNSEEDED":
		healthState = "DEGRADED"
	default:
		healthState = "UNHEALTHY"
	}

	notifyOwner := false
	switch status {
	case "BUILD_FAILED", "PUBLISH_FAILED", "RELEASE_STALE", "DELIVERY_MISMATCH",
		"POLICY_VIOLATION", "UNKNOWN_FAILURE", "SCHEDULE_MISSING", "AUTHORIZATION_ERROR", "SOURCE_UNAVAILABLE":
		notifyOwner = true
	case "CDN_STALE":
		notifyOwner = in.CDNRepairCountForGen >= 1
	case "CAS_UNSEEDED":
		notifyOwner = in.CASReseedCountForGen >= 1
	}
	if casUnavailableOnly {
		notifyOwner = false
	}

	pubState := "FAILED"
	switch {
	case in.PendingSHA != "" && in.ActiveRunInProgress:
		pubState = "IN_PROGRESS"
	case in.PendingSHA != "" || len(originMismatches) > 0 || len(cdnStaleFiles) > 0:
		pubState = "DEGRADED"
	case healthState == "HEALTHY" && originHealthy && len(unavailSources) == 0:
		pubState = "VERIFIED"
	case status == "CAS_UNSEEDED" && originHealthy:
		pubState = "VERIFIED"
	case healthState == "UNKNOWN_UNAVAILABLE":
		pubState = "UNKNOWN"
	}

	sortedIssues := append([]string{}, issues...)
	sort.Strings(sortedIssues)
	hashBytes, _ := json.Marshal(map[string]any{
		"health_state":    healthState,
		"status":          status,
		"recovery_action": recoveryAction,
		"issues":          sortedIssues,
	})
	stateHash := Digest(hashBytes)[:12]

	fp := ""
	if healthState != "HEALTHY" && status != "RUN_IN_PROGRESS" {
		failedJob := ""
		if len(failureInfo.FailedJobs) > 0 {
			failedJob = failureInfo.FailedJobs[0]
		}
		failedStep := ""
		if len(failureInfo.FailedSteps) > 0 {
			failedStep = failureInfo.FailedSteps[0]
		}
		fpRaw := fmt.Sprintf("%s|%s|%s|%s|%s|%s",
			status, failureInfo.FailureClass, failedJob, failedStep, failureInfo.HeadSHA, in.SnapshotTag)
		fp = Digest([]byte(fpRaw))[:16]
	}

	gen := ""
	if healthState == "HEALTHY" {
		gen = in.GenerationToken
	}

	return ProductionHealthReport{
		Schema:                  healthLifecycleSchema,
		CheckedAt:               nowUTC.Format(time.RFC3339),
		Repo:                    in.Repo,
		HealthState:             healthState,
		Status:                  status,
		PublicationState:        pubState,
		RecoveryAction:          recoveryAction,
		NotifyOwner:             notifyOwner,
		ActiveRunInProgress:     in.ActiveRunInProgress,
		AllRequiredVerified:     allRequiredVerified,
		UnavailableSourcesCount: len(unavailSources),
		UnavailableSources:      unavailSources,
		CASObservationStatus:    casStatus,
		CASReseedCountForGen:    in.CASReseedCountForGen,
		OriginMismatches:        originMismatches,
		CDNStaleFiles:           cdnStaleFiles,
		PendingSHA:              in.PendingSHA,
		SnapshotTag:             in.SnapshotTag,
		Generation:              gen,
		FailureClassification:   failureInfo,
		IncidentFingerprint:     fp,
		StateHash:               stateHash,
		Issues:                  sortedIssues,
	}
}

// HealthOpenIssue represents an existing open alert issue in mock/fixture mode.
type HealthOpenIssue struct {
	Number int    `json:"number"`
	Title  string `json:"title,omitempty"`
	Body   string `json:"body"`
}

// HealthIncidentRecord tracks an active or resolved incident in state.
type HealthIncidentRecord struct {
	Fingerprint        string `json:"fingerprint"`
	HealthState        string `json:"health_state"`
	Status             string `json:"status"`
	FailureClass       string `json:"failure_class"`
	HeadSHA            string `json:"head_sha,omitempty"`
	RetryCount         int    `json:"retry_count"`
	CDNRepairCount     int    `json:"cdn_repair_count"`
	LastRecoveryAction string `json:"last_recovery_action"`
	LastStateHash      string `json:"last_state_hash"`
	OpenedAt           string `json:"opened_at"`
	UpdatedAt          string `json:"updated_at"`
	ResolvedAt         string `json:"resolved_at,omitempty"`
	FinalState         string `json:"final_state,omitempty"`
}

// ProductionHealthState is the persistent incident/recovery state.
type ProductionHealthState struct {
	Schema                 string                 `json:"schema"`
	UpdatedAt              string                 `json:"updated_at"`
	ActiveIncident         *HealthIncidentRecord  `json:"active_incident"`
	CDNRepairGeneration    string                 `json:"cdn_repair_generation,omitempty"`
	CDNRepairGenerationCnt int                    `json:"cdn_repair_generation_count,omitempty"`
	LastHealthyGeneration  string                 `json:"last_healthy_generation,omitempty"`
	LastHealthySnapshotTag string                 `json:"last_healthy_snapshot_tag,omitempty"`
	LastHealthyVerifiedAt  string                 `json:"last_healthy_verified_at,omitempty"`
	History                []HealthIncidentRecord `json:"history"`
}

// HealthIssuePlan is the deterministic issue lifecycle action.
type HealthIssuePlan struct {
	Action              string `json:"action"` // create | comment | close | noop
	IssueNumber         int    `json:"issue_number,omitempty"`
	Label               string `json:"label"`
	Reason              string `json:"reason"`
	FingerprintMarker   string `json:"fingerprint_marker,omitempty"`
	StateHashMarker     string `json:"state_hash_marker,omitempty"`
	PrematureCloseGuard bool   `json:"premature_close_guard,omitempty"`
}

func cloneHealthState(s ProductionHealthState) ProductionHealthState {
	out := s
	if out.Schema == "" {
		out.Schema = "v42-production-health-state-v1"
	}
	if s.ActiveIncident != nil {
		cp := *s.ActiveIncident
		out.ActiveIncident = &cp
	}
	out.History = append([]HealthIncidentRecord{}, s.History...)
	return out
}

// ReconcileHealthIncident updates incident state and plans the idempotent issue
// action (create/comment/close/noop) while preventing duplicate issues and
// premature closure on partial recovery or unavailable checks.
func ReconcileHealthIncident(prev ProductionHealthState, report ProductionHealthReport, openIssues []HealthOpenIssue, now time.Time) (ProductionHealthState, HealthIssuePlan) {
	nowISO := now.UTC().Format(time.RFC3339)
	next := cloneHealthState(prev)

	fpMarker := ""
	if report.IncidentFingerprint != "" {
		fpMarker = fmt.Sprintf("<!-- v42-health-fingerprint:%s -->", report.IncidentFingerprint)
	}
	hashMarker := fmt.Sprintf("<!-- v42-health-state-hash:%s -->", report.StateHash)

	// Sort open issues deterministically by issue number.
	issues := append([]HealthOpenIssue{}, openIssues...)
	sort.Slice(issues, func(i, j int) bool { return issues[i].Number < issues[j].Number })

	// 1. Strict full-recovery check before closing any incident.
	fullyRecovered := report.HealthState == "HEALTHY" &&
		report.Status == "HEALTHY" &&
		report.AllRequiredVerified &&
		report.UnavailableSourcesCount == 0 &&
		report.PendingSHA == "" &&
		!report.ActiveRunInProgress

	if fullyRecovered {
		if next.ActiveIncident != nil {
			resolved := *next.ActiveIncident
			resolved.FinalState = "RESOLVED"
			resolved.ResolvedAt = nowISO
			resolved.UpdatedAt = nowISO
			next.History = append(next.History, resolved)
			if len(next.History) > 20 {
				next.History = next.History[len(next.History)-20:]
			}
			next.ActiveIncident = nil
		}
		next.LastHealthyGeneration = report.Generation
		next.LastHealthySnapshotTag = report.SnapshotTag
		next.LastHealthyVerifiedAt = nowISO
		next.UpdatedAt = nowISO

		if len(issues) > 0 {
			return next, HealthIssuePlan{
				Action:      "close",
				IssueNumber: issues[0].Number,
				Label:       defaultHealthIssueLabel,
				Reason:      "confirmed_full_healthy_recovery",
			}
		}
		return next, HealthIssuePlan{
			Action: "noop",
			Label:  defaultHealthIssueLabel,
			Reason: "healthy_no_open_issues",
		}
	}

	// 2. Active run in progress: preserve active incident, never close prematurely.
	if report.Status == "RUN_IN_PROGRESS" || report.Status == "CDN_PROPAGATING" {
		next.UpdatedAt = nowISO
		return next, HealthIssuePlan{
			Action:              "noop",
			Label:               defaultHealthIssueLabel,
			Reason:              "run_in_progress_defer_close",
			PrematureCloseGuard: len(issues) > 0 || next.ActiveIncident != nil,
		}
	}

	// 3. UNKNOWN_UNAVAILABLE: never close an open incident, never escalate to
	// destructive action; deduplicate if already reported.
	if report.HealthState == "UNKNOWN_UNAVAILABLE" {
		next.UpdatedAt = nowISO
		if next.ActiveIncident != nil {
			// Preserve existing active incident without clearing or overwriting its root cause.
			if next.ActiveIncident.LastStateHash != report.StateHash {
				next.ActiveIncident.UpdatedAt = nowISO
			}
		}
		if len(issues) > 0 {
			existing := issues[0]
			if strings.Contains(existing.Body, hashMarker) {
				return next, HealthIssuePlan{
					Action:              "noop",
					IssueNumber:         existing.Number,
					Label:               defaultHealthIssueLabel,
					Reason:              "unavailable_checks_preserve_open_incident",
					FingerprintMarker:   fpMarker,
					StateHashMarker:     hashMarker,
					PrematureCloseGuard: true,
				}
			}
			return next, HealthIssuePlan{
				Action:              "comment",
				IssueNumber:         existing.Number,
				Label:               defaultHealthIssueLabel,
				Reason:              "unavailable_checks_defer_recovery_close",
				FingerprintMarker:   fpMarker,
				StateHashMarker:     hashMarker,
				PrematureCloseGuard: true,
			}
		}
		// No open issue yet: create one for sustained source outage only if notify_owner is true.
		if !report.NotifyOwner {
			return next, HealthIssuePlan{
				Action: "noop",
				Label:  defaultHealthIssueLabel,
				Reason: "notify_owner_false",
			}
		}
		return next, HealthIssuePlan{
			Action:            "create",
			Label:             defaultHealthIssueLabel,
			Reason:            "source_unavailable_alert",
			FingerprintMarker: fpMarker,
			StateHashMarker:   hashMarker,
		}
	}

	// 4. DEGRADED or UNHEALTHY: update active incident idempotently.
	sameIncident := next.ActiveIncident != nil && (next.ActiveIncident.Fingerprint == report.IncidentFingerprint ||
		((next.ActiveIncident.Status == "RETRY_PENDING" || next.ActiveIncident.Status == "BUILD_FAILED") &&
			(report.Status == "RETRY_PENDING" || report.Status == "BUILD_FAILED") &&
			next.ActiveIncident.HeadSHA != "" &&
			next.ActiveIncident.HeadSHA == report.FailureClassification.HeadSHA))

	if sameIncident {
		inc := next.ActiveIncident
		// Strictly idempotent: if state hash and status are identical, do not increment counters.
		materialChange := inc.LastStateHash != report.StateHash || inc.Status != report.Status
		if materialChange {
			inc.HealthState = report.HealthState
			inc.Status = report.Status
			inc.LastStateHash = report.StateHash
			inc.UpdatedAt = nowISO
			if report.RecoveryAction == "RETRY_BUILD" {
				inc.RetryCount++
				inc.LastRecoveryAction = "RETRY_BUILD"
			} else if report.RecoveryAction == "REPAIR_CDN" {
				inc.CDNRepairCount++
				inc.LastRecoveryAction = "REPAIR_CDN"
			}
		}
	} else {
		retryCnt, cdnCnt := 0, 0
		if report.RecoveryAction == "RETRY_BUILD" {
			retryCnt = 1
		}
		if report.RecoveryAction == "REPAIR_CDN" {
			cdnCnt = 1
		}
		next.ActiveIncident = &HealthIncidentRecord{
			Fingerprint:        report.IncidentFingerprint,
			HealthState:        report.HealthState,
			Status:             report.Status,
			FailureClass:       report.FailureClassification.FailureClass,
			HeadSHA:            report.FailureClassification.HeadSHA,
			RetryCount:         retryCnt,
			CDNRepairCount:     cdnCnt,
			LastRecoveryAction: report.RecoveryAction,
			LastStateHash:      report.StateHash,
			OpenedAt:           nowISO,
			UpdatedAt:          nowISO,
		}
	}
	next.UpdatedAt = nowISO

	if !report.NotifyOwner {
		return next, HealthIssuePlan{
			Action:            "noop",
			Label:             defaultHealthIssueLabel,
			Reason:            "notify_owner_false",
			FingerprintMarker: fpMarker,
			StateHashMarker:   hashMarker,
		}
	}

	// Deduplicate against open issues carrying the incident fingerprint marker.
	for _, iss := range issues {
		if fpMarker != "" && strings.Contains(iss.Body, fpMarker) {
			if strings.Contains(iss.Body, hashMarker) {
				return next, HealthIssuePlan{
					Action:            "noop",
					IssueNumber:       iss.Number,
					Label:             defaultHealthIssueLabel,
					Reason:            "duplicate_unchanged_incident",
					FingerprintMarker: fpMarker,
					StateHashMarker:   hashMarker,
				}
			}
			return next, HealthIssuePlan{
				Action:            "comment",
				IssueNumber:       iss.Number,
				Label:             defaultHealthIssueLabel,
				Reason:            "material_state_change",
				FingerprintMarker: fpMarker,
				StateHashMarker:   hashMarker,
			}
		}
	}

	return next, HealthIssuePlan{
		Action:            "create",
		Label:             defaultHealthIssueLabel,
		Reason:            "new_substantial_incident",
		FingerprintMarker: fpMarker,
		StateHashMarker:   hashMarker,
	}
}
