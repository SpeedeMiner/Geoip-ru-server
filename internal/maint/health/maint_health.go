package health

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/cas"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/pubgen"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

var healthClientFiles = []string{
	"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs", "geoip_RU.mrs.sha256sum", "geoip_RU.txt", "geoip_RU.txt.sha256sum", "geoip_RU_v4.txt", "geoip_RU_v4.txt.sha256sum", "geoip_RU_v6.txt", "geoip_RU_v6.txt.sha256sum",
}

var healthCDNFiles = []string{
	"geoip_RU.dat", "geoip_RU.srs", "geoip_PRIVATE.srs", "geoip_RU.mrs", "geoip_RU.txt", "geoip_RU_v4.txt", "geoip_RU_v6.txt",
}

var (
	healthSHA40   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	healthSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	healthRunIDRe = regexp.MustCompile(`^[1-9][0-9]*$`)
)

const (
	rollingHealthTag            = "latest-geoip-client-v41"
	RollingHealthTag            = rollingHealthTag
	defaultHealthWorkflow       = "geoip-v41.yml"
	defaultHealthRef            = "main"
	defaultMaxReleaseAgeHours   = 30
	defaultMaxScheduleAgeHours  = 30
	healthStateSchemaV1         = "v42-production-health-state-v1"
	healthReportSchemaV1        = "v42-production-health-v1"
	healthIssueCloseCommentText = "Production health verified HEALTHY. Closing alert issue."
)

var healthValidStatuses = map[string]bool{
	"HEALTHY":             true,
	"BUILD_FAILED":        true,
	"PUBLISH_FAILED":      true,
	"RELEASE_STALE":       true,
	"DELIVERY_MISMATCH":   true,
	"CDN_STALE":           true,
	"CDN_PROPAGATING":     true,
	"SOURCE_UNAVAILABLE":  true,
	"RETRY_PENDING":       true,
	"POLICY_VIOLATION":    true,
	"UNKNOWN_FAILURE":     true,
	"SCHEDULE_MISSING":    true,
	"RUN_IN_PROGRESS":     true,
	"AUTHORIZATION_ERROR": true,
	"CAS_UNSEEDED":        true,
}

var healthConfirmedTransientClasses = map[string]bool{
	"UPSTREAM_TEMPORARY_UNAVAILABLE": true,
	"UPSTREAM_HTTP_TRANSIENT":        true,
	"NETWORK_TIMEOUT":                true,
}

type HealthAPI func(string) (map[string]any, int, error)
type healthAPI = HealthAPI

// HealthCheckOptions configures geoip-ctl maint health check.
type HealthCheckOptions struct {
	Repo               string
	StatePath          string
	OutPath            string
	SummaryPath        string
	MDOutPath          string
	IssuePlanOutPath   string
	FailedLogPath      string
	OpenIssuesPath     string
	PriorRetries       int
	Readback           bool
	ExpectedGeneration string
	RecoveryRunID      int64
	RepairFailed       bool
	DryRun             bool
	Now                time.Time

	// Test/mock overrides (not exposed as production CLI flags).
	APIBaseURL       string
	RawBaseURL       string
	ReleasesBaseURL  string
	CDNBaseURL       string
	CDNRetryDelays   []time.Duration
	CDNPurgeURL      string
	HTTPClient       *http.Client
	Token            string
	FailedLogFetcher func(runID int64) string
}

// HealthRecoverOptions configures geoip-ctl maint health recover.
type HealthRecoverOptions struct {
	Repo             string
	HealthPath       string
	StatePath        string
	OutPath          string
	MDOutPath        string
	IssuePlanOutPath string
	SummaryPath      string
	FailedLogPath    string
	Nonce            string
	Workflow         string
	Ref              string
	DryRun           bool
	Now              time.Time

	// Test/mock overrides.
	APIBaseURL        string
	RawBaseURL        string
	ReleasesBaseURL   string
	CDNBaseURL        string
	HTTPClient        *http.Client
	Token             string
	FailedLogFetcher  func(runID int64) string
	PollDelays        []time.Duration
	WatchPollInterval time.Duration
	WatchTimeout      time.Duration
}

// HealthRecoverResult reports the outcome of RunHealthRecover.
type HealthRecoverResult struct {
	Action          string `json:"action"`
	Status          string `json:"status"`
	Dispatched      bool   `json:"dispatched"`
	DryRun          bool   `json:"dry_run"`
	Nonce           string `json:"nonce,omitempty"`
	Generation      string `json:"generation,omitempty"`
	RecoveryRunID   int64  `json:"recovery_run_id,omitempty"`
	RepairSucceeded bool   `json:"repair_succeeded,omitempty"`
	ReadbackStatus  string `json:"readback_status,omitempty"`
	ReadbackHealthy bool   `json:"readback_healthy,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// HealthAlertOptions configures geoip-ctl maint health alert.
type HealthAlertOptions struct {
	Repo             string
	HealthPath       string
	MDPath           string
	IssuePlanOutPath string
	SummaryPath      string
	DryRun           bool

	// Test/mock overrides.
	APIBaseURL string
	HTTPClient *http.Client
	Token      string
}

// HealthAlertResult reports the outcome of RunHealthAlert.
type HealthAlertResult struct {
	Action       string `json:"action"`
	IssueNumber  int    `json:"issue_number,omitempty"`
	ClosedIssues []int  `json:"closed_issues,omitempty"`
	Label        string `json:"label"`
	Reason       string `json:"reason"`
	DryRun       bool   `json:"dry_run"`
	Applied      bool   `json:"applied"`
}

type inspectHealthOpts struct {
	State                map[string]any
	PriorRetries         int
	ExpectedGeneration   string
	RepairFailed         bool
	FailedLog            string
	FailedLogFetcher     func(runID int64) string
	CASReseedCountForGen int
	CDNRetryDelays       []time.Duration
	CDNBaseURL           string
	CDNPurgeURL          string
	HTTPClient           *http.Client
}

func healthFetchWithClient(client *http.Client, rawURL string, timeout time.Duration) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-health/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, replay.MaxAssetBytes+1))
	if err != nil || len(b) > replay.MaxAssetBytes {
		return nil, fmt.Errorf("unavailable or oversized health asset")
	}
	return b, nil
}

func makeHealthFetcher(client *http.Client, rawBase, releasesBase, cdnBase string) pubgen.FetchFunc {
	// Public release downloads redirect to asset storage. Keep the API client
	// redirect policy intact and use a separate client for these unauthenticated GETs.
	if client != nil {
		publicClient := *client
		publicClient.CheckRedirect = nil
		client = &publicClient
	}
	return func(rawURL string, timeout time.Duration) ([]byte, error) {
		target := rawURL
		if rawBase != "" && strings.HasPrefix(target, "https://raw.githubusercontent.com") {
			target = strings.TrimRight(rawBase, "/") + strings.TrimPrefix(target, "https://raw.githubusercontent.com")
		} else if releasesBase != "" && strings.HasPrefix(target, "https://github.com") {
			target = strings.TrimRight(releasesBase, "/") + strings.TrimPrefix(target, "https://github.com")
		} else if cdnBase != "" && strings.HasPrefix(target, "https://cdn.jsdelivr.net") {
			target = strings.TrimRight(cdnBase, "/") + strings.TrimPrefix(target, "https://cdn.jsdelivr.net")
		}
		return healthFetchWithClient(client, target, timeout)
	}
}

func healthGitHubRequest(client *http.Client, apiBase, method, repo, suffix, token string, payload any, dest any) (int, error) {
	if !validAdmissionRepo(repo) {
		return 0, fmt.Errorf("invalid repository")
	}
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	if client == nil {
		client = admissionGitHubClient()
	}
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, strings.TrimRight(apiBase, "/")+"/repos/"+repo+suffix, body)
	if err != nil {
		return 0, fmt.Errorf("invalid API request")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Geoip-ru-server-v42-health/1.0")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("GitHub API unavailable: %w", err)
	}
	defer resp.Body.Close()
	const maxBody = 4 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		return resp.StatusCode, fmt.Errorf("GitHub API response unavailable or oversized")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("GitHub API status %d", resp.StatusCode)
	}
	if dest != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dest); err != nil {
			return resp.StatusCode, fmt.Errorf("invalid GitHub API response")
		}
	}
	return resp.StatusCode, nil
}

// completedPublicationPin requires a complete job inventory and the same publication
// evidence consumed by CAS before trusting a resumed production attempt.
func completedPublicationPin(client *http.Client, apiBase, repo, token string, id, attempt int64) (cas.Pin, error) {
	var jobs struct {
		Total int `json:"total_count"`
		Jobs  []struct {
			ID                       int64 `json:"id"`
			Name, Status, Conclusion string
			Steps                    []struct{ Name, Conclusion string } `json:"steps"`
		} `json:"jobs"`
	}
	path := fmt.Sprintf("/actions/runs/%d/attempts/%d/jobs?per_page=100", id, attempt)
	if _, err := healthGitHubRequest(client, apiBase, http.MethodGet, repo, path, token, nil, &jobs); err != nil || jobs.Total != len(jobs.Jobs) {
		return cas.Pin{}, fmt.Errorf("publication jobs unavailable or incomplete")
	}
	var jobID int64
	for _, job := range jobs.Jobs {
		if job.Name != "publish" {
			continue
		}
		if jobID != 0 || job.ID <= 0 || job.Status != "completed" || job.Conclusion != "success" {
			return cas.Pin{}, fmt.Errorf("publication job invalid")
		}
		jobID = job.ID
		for _, name := range []string{cas.StageStepName, cas.CompleteStepName} {
			count := 0
			for _, step := range job.Steps {
				if step.Name == name && step.Conclusion == "success" {
					count++
				} else if step.Name == name {
					return cas.Pin{}, fmt.Errorf("publication step failed")
				}
			}
			if count != 1 {
				return cas.Pin{}, fmt.Errorf("publication step missing or ambiguous")
			}
		}
	}
	if jobID == 0 {
		return cas.Pin{}, fmt.Errorf("publication job missing")
	}
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(apiBase, "/")+fmt.Sprintf("/repos/%s/actions/jobs/%d/logs", repo, jobID), nil)
	if err != nil {
		return cas.Pin{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return cas.Pin{}, err
	}
	defer resp.Body.Close()
	const maxLog = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLog+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > maxLog {
		return cas.Pin{}, fmt.Errorf("publication log unavailable")
	}
	return cas.PublicationPin(string(raw))
}

func defaultHealthFailedLogFetcher(repo string) func(runID int64) string {
	return func(runID int64) string {
		if runID <= 0 {
			return ""
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "gh", "run", "view", strconv.FormatInt(runID, 10), "--repo", repo, "--log-failed")
		out, err := cmd.Output()
		if err != nil || len(out) == 0 {
			return ""
		}
		lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
		if len(lines) > 120 {
			lines = lines[len(lines)-120:]
		}
		return strings.Join(lines, "\n")
	}
}

func healthString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func healthInt64(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	case json.Number:
		n, err := x.Int64()
		if err == nil {
			return n
		}
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err == nil {
			return n
		}
	}
	return 0
}

func healthDigest(raw []byte) string {
	return Digest(raw)
}

func healthRef(doc map[string]any) string {
	obj, _ := doc["object"].(map[string]any)
	sha := healthString(obj, "sha")
	if obj["type"] != "commit" || !healthSHA40.MatchString(sha) {
		return ""
	}
	return sha
}

func observeLockedInputsCAS(api HealthAPI, releaseSHA string, rawManifest []byte) string {
	checkInProgress := func() string {
		doc, _, err := api("/actions/workflows/locked-inputs-cas.yml/runs?branch=main&per_page=10")
		if err != nil {
			return "UNAVAILABLE"
		}
		runs, ok := doc["workflow_runs"].([]any)
		if !ok {
			return "UNAVAILABLE"
		}
		for _, item := range runs {
			run, ok := item.(map[string]any)
			if !ok {
				return "UNAVAILABLE"
			}
			switch strings.ToLower(healthString(run, "status")) {
			case "queued", "in_progress", "waiting", "pending", "requested":
				return "IN_PROGRESS"
			}
		}
		return "MISSING"
	}
	release, code, err := api("/releases/tags/locked-inputs-cas")
	if err != nil {
		if code == http.StatusNotFound {
			return checkInProgress()
		}
		return "UNAVAILABLE"
	}
	releaseID := healthInt64(release["id"])
	if releaseID <= 0 || healthString(release, "tag_name") != "locked-inputs-cas" || release["draft"] != false || release["prerelease"] != true {
		return "UNAVAILABLE"
	}
	want := fmt.Sprintf("snapshot-%s-%s.json", releaseSHA, healthDigest(rawManifest))
	for page := 1; page <= 1000; page++ {
		assetsDoc, _, err := api(fmt.Sprintf("/releases/%d/assets?per_page=100&page=%d", releaseID, page))
		if err != nil {
			return "UNAVAILABLE"
		}
		assets, ok := assetsDoc["assets"].([]map[string]any)
		if !ok {
			return "UNAVAILABLE"
		}
		for _, asset := range assets {
			if healthString(asset, "name") == want {
				return "SEEDED"
			}
		}
		if len(assets) < 100 {
			return checkInProgress()
		}
	}
	return "UNAVAILABLE"
}

func parseCASProductionRunID(repo, workflowRun string) (int64, error) {
	prefix := "https://github.com/" + repo + "/actions/runs/"
	suffix, ok := strings.CutPrefix(workflowRun, prefix)
	if !ok {
		return 0, fmt.Errorf("invalid workflow run URL")
	}
	if !healthRunIDRe.MatchString(suffix) {
		return 0, fmt.Errorf("invalid workflow run ID")
	}
	runID, err := strconv.ParseInt(suffix, 10, 64)
	if err != nil || runID <= 0 {
		return 0, fmt.Errorf("invalid workflow run ID")
	}
	return runID, nil
}

// ComputeIncidentFingerprint computes the deterministic 16-hex incident fingerprint
// matching the v42 Python production health monitor.
func ComputeIncidentFingerprint(status, failureClass, failedJob, failedStep, headSHA, snapshotTag string) string {
	if failureClass == "" {
		failureClass = status
	}
	snap := ""
	switch status {
	case "CDN_STALE", "DELIVERY_MISMATCH", "RELEASE_STALE":
		snap = snapshotTag
	}
	payload := map[string]string{
		"failed_job":    failedJob,
		"failed_step":   failedStep,
		"failure_class": failureClass,
		"head_sha":      headSHA,
		"snapshot_tag":  snap,
		"status":        status,
	}
	raw, _ := json.Marshal(payload)
	return healthDigest(raw)[:16]
}

// DefaultProductionHealthState returns an empty v42-production-health-state-v1 map.
func DefaultProductionHealthState() map[string]any {
	return map[string]any{
		"schema":               healthStateSchemaV1,
		"updated_at":           "",
		"active_incident":      nil,
		"last_healthy_release": nil,
		"history":              []any{},
	}
}

func loadProductionHealthStateMap(path string) (map[string]any, error) {
	if path == "" {
		return DefaultProductionHealthState(), nil
	}
	data, err := readJSONMap(path)
	if os.IsNotExist(err) {
		return DefaultProductionHealthState(), nil
	}
	if err != nil {
		return nil, err
	}
	if _, ok := data["schema"]; !ok {
		data["schema"] = healthStateSchemaV1
	}
	if _, ok := data["updated_at"]; !ok {
		data["updated_at"] = ""
	}
	if _, ok := data["active_incident"]; !ok {
		data["active_incident"] = nil
	}
	if _, ok := data["last_healthy_release"]; !ok {
		data["last_healthy_release"] = nil
	}
	if _, ok := data["history"].([]any); !ok {
		data["history"] = []any{}
	}
	return data, nil
}

func parseHealthWorkflowJobs(doc map[string]any) []HealthWorkflowJob {
	if doc == nil {
		return nil
	}
	rawJobs, _ := doc["jobs"].([]any)
	out := make([]HealthWorkflowJob, 0, len(rawJobs))
	for _, item := range rawJobs {
		jm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		job := HealthWorkflowJob{
			Name:       healthString(jm, "name"),
			Conclusion: healthString(jm, "conclusion"),
		}
		if rawSteps, ok := jm["steps"].([]any); ok {
			for _, rs := range rawSteps {
				sm, ok := rs.(map[string]any)
				if !ok {
					continue
				}
				job.Steps = append(job.Steps, HealthWorkflowStep{
					Name:       healthString(sm, "name"),
					Conclusion: healthString(sm, "conclusion"),
				})
			}
		}
		out = append(out, job)
	}
	return out
}

func failureClassificationToMap(fc HealthFailureClassification) map[string]any {
	var runID any
	if fc.RunID > 0 {
		runID = fc.RunID
	}
	failedJobs := fc.FailedJobs
	if failedJobs == nil {
		failedJobs = []string{}
	}
	failedSteps := fc.FailedSteps
	if failedSteps == nil {
		failedSteps = []string{}
	}
	return map[string]any{
		"run_id":                 runID,
		"event":                  fc.Event,
		"run_attempt":            fc.RunAttempt,
		"head_sha":               fc.HeadSHA,
		"failed_jobs":            failedJobs,
		"failed_steps":           failedSteps,
		"failure_class":          fc.FailureClass,
		"is_confirmed_transient": fc.IsConfirmedTransient,
	}
}

func inspectProductionHealth(repo string, now time.Time, fetch pubgen.FetchFunc, api HealthAPI) map[string]any {
	return inspectProductionHealthWithOptions(repo, now, fetch, api, inspectHealthOpts{})
}

// inspectProductionHealthWithOptions observes the real generation, both releases,
// the client hashes across origin & CDN, the IPv6 policy guard, production run cadence,
// failure classification, and bounded recovery planning.
func inspectProductionHealthWithOptions(repo string, now time.Time, fetch pubgen.FetchFunc, api HealthAPI, opts inspectHealthOpts) map[string]any {
	nowUTC := now.UTC()
	status := "HEALTHY"
	recoveryAction := "NONE"
	issues := []string{}
	add := func(next, issue string) {
		if status == "HEALTHY" {
			status = next
		}
		issues = append(issues, issue)
	}

	effectiveBuildRetries := opts.PriorRetries
	if activeInc, ok := opts.State["active_incident"].(map[string]any); ok {
		if rc := int(healthInt64(activeInc["retry_count"])); rc > effectiveBuildRetries {
			effectiveBuildRetries = rc
		}
	}

	failureInfo := HealthFailureClassification{
		RunAttempt:  1,
		FailedJobs:  []string{},
		FailedSteps: []string{},
	}
	expected := map[string]string{}
	ipv6Guard := map[string]any{"status": "UNKNOWN", "reason_code": "POLICY_MANIFEST_UNVERIFIED"}
	generationToken := ""
	pubGenerationToken := ""
	generationError := ""
	pendingSHA := ""
	originMismatches := []string{}
	originUnavailable := []string{}
	cdnStaleFiles := []string{}
	cdnUnavailable := []string{}
	rollingManifestUpdatedAt := ""
	staleRollingAssets := map[string]bool{}
	rollingManifestFresh := false
	originHealthy := false
	active := false
	casUnavailableOnly := false
	effectiveCASReseeds := opts.CASReseedCountForGen
	effectiveCDNRetries := opts.PriorRetries

	report := map[string]any{
		"schema":                 healthReportSchemaV1,
		"checked_at":             nowUTC.Format(time.RFC3339),
		"repo":                   repo,
		"recovery_action":        "NONE",
		"generation":             "",
		"publication_generation": "",
		"snapshot_tag":           "",
		"pending_sha":            "",
		"expected_hashes":        expected,
		"ipv6_guard":             ipv6Guard,
	}

	defer func() {
		notifyOwner := false
		switch status {
		case "BUILD_FAILED", "PUBLISH_FAILED", "RELEASE_STALE", "DELIVERY_MISMATCH",
			"POLICY_VIOLATION", "UNKNOWN_FAILURE", "SCHEDULE_MISSING", "AUTHORIZATION_ERROR", "SOURCE_UNAVAILABLE":
			notifyOwner = true
		case "CDN_STALE":
			notifyOwner = effectiveCDNRetries >= 1
		case "CAS_UNSEEDED":
			notifyOwner = effectiveCASReseeds >= 1
		}
		if g, ok := report["ipv6_guard"].(map[string]any); ok && healthString(g, "status") != "APPLIED" {
			notifyOwner = true
		}
		if casUnavailableOnly {
			notifyOwner = false
		}

		pubState := "FAILED"
		switch {
		case pendingSHA != "" && active:
			pubState = "IN_PROGRESS"
		case pendingSHA != "" || len(originMismatches) > 0 || len(cdnStaleFiles) > 0:
			pubState = "DEGRADED"
		case generationToken != "" && originHealthy && len(cdnUnavailable) == 0:
			pubState = "VERIFIED"
		}

		sortedIssues := append([]string{}, issues...)
		sort.Strings(sortedIssues)
		hashPayload := map[string]any{
			"issues":          sortedIssues,
			"recovery_action": recoveryAction,
			"status":          status,
		}
		rawHash, _ := json.Marshal(hashPayload)
		stateHash := healthDigest(rawHash)[:12]

		fp := ""
		if status != "HEALTHY" && status != "RUN_IN_PROGRESS" {
			failedJob := ""
			if len(failureInfo.FailedJobs) > 0 {
				failedJob = failureInfo.FailedJobs[0]
			}
			failedStep := ""
			if len(failureInfo.FailedSteps) > 0 {
				failedStep = failureInfo.FailedSteps[0]
			}
			fp = ComputeIncidentFingerprint(
				status,
				failureInfo.FailureClass,
				failedJob,
				failedStep,
				failureInfo.HeadSHA,
				healthString(report, "snapshot_tag"),
			)
		}

		report["status"] = status
		healthState := "UNHEALTHY"
		switch status {
		case "HEALTHY":
			healthState = "HEALTHY"
		case "SOURCE_UNAVAILABLE":
			healthState = "UNKNOWN_UNAVAILABLE"
		case "CDN_PROPAGATING", "CDN_STALE", "RELEASE_STALE", "SCHEDULE_MISSING", "RUN_IN_PROGRESS", "RETRY_PENDING", "CAS_UNSEEDED":
			healthState = "DEGRADED"
		}
		report["health_state"] = healthState
		report["recovery_action"] = recoveryAction
		report["notify_owner"] = notifyOwner
		report["active_run_in_progress"] = active
		report["failure_classification"] = failureClassificationToMap(failureInfo)
		report["incident_fingerprint"] = fp
		report["state_hash"] = stateHash
		report["publication_state"] = pubState
		report["publication_generation"] = pubGenerationToken
		if generationToken != "" && generationError == "" && pendingSHA == "" {
			report["generation"] = generationToken
		} else {
			report["generation"] = ""
		}
		report["issues"] = issues
		report["reasons"] = issues
	}()

	// 1. Inspect latest geoip-v41.yml workflow runs, schedule cadence, and failure classification.
	runs, _, err := api("/actions/workflows/geoip-v41.yml/runs?branch=main&per_page=50")
	scheduled := false
	if err != nil {
		add("SOURCE_UNAVAILABLE", "production workflow metadata unavailable")
	} else {
		rows, ok := runs["workflow_runs"].([]any)
		var latestRunMap map[string]any
		for _, row := range rows {
			run, _ := row.(map[string]any)
			event := healthString(run, "event")
			if (event != "push" && event != "schedule" && event != "workflow_dispatch") ||
				strings.HasPrefix(healthString(run, "display_title"), pubgen.RepairPrefix) {
				continue
			}
			runStatus := strings.ToLower(healthString(run, "status"))
			switch runStatus {
			case "queued", "in_progress", "waiting", "pending", "requested":
				active = true
			}
			if event == "schedule" {
				when, err := time.Parse(time.RFC3339, healthString(run, "created_at"))
				if err == nil && !when.After(nowUTC) && nowUTC.Sub(when) <= defaultMaxScheduleAgeHours*time.Hour {
					scheduled = true
				}
			}
			if latestRunMap == nil {
				latestRunMap = run
			}
		}

		if !ok || latestRunMap == nil {
			add("SOURCE_UNAVAILABLE", "no verified production run")
		} else {
			if !scheduled && !active {
				add("SCHEDULE_MISSING", "daily production schedule missing within 30h")
			}
			runStatus := strings.ToLower(healthString(latestRunMap, "status"))
			conclusion := strings.ToLower(healthString(latestRunMap, "conclusion"))
			switch {
			case runStatus == "queued" || runStatus == "in_progress" || runStatus == "waiting" || runStatus == "pending" || runStatus == "requested":
				active = true
				if status == "HEALTHY" {
					status = "RUN_IN_PROGRESS"
				}
			case runStatus == "completed" && conclusion != "success":
				runID := healthInt64(latestRunMap["id"])
				if runID == 0 {
					runID = healthInt64(latestRunMap["databaseId"])
				}
				attempt := int(healthInt64(latestRunMap["run_attempt"]))
				if attempt <= 0 {
					attempt = int(healthInt64(latestRunMap["attempt"]))
				}
				if attempt <= 0 {
					attempt = 1
				}
				headSHA := healthString(latestRunMap, "head_sha")
				if headSHA == "" {
					headSHA = healthString(latestRunMap, "headSha")
				}
				hwRun := &HealthWorkflowRun{
					ID:            runID,
					Event:         healthString(latestRunMap, "event"),
					Status:        runStatus,
					Conclusion:    conclusion,
					Attempt:       attempt,
					HeadSHA:       headSHA,
					FailureReason: healthString(latestRunMap, "failure_reason"),
				}
				var jobs []HealthWorkflowJob
				if runID > 0 {
					if jobsDoc, _, jErr := api(fmt.Sprintf("/actions/runs/%d/jobs", runID)); jErr == nil {
						jobs = parseHealthWorkflowJobs(jobsDoc)
					}
				}
				logExcerpt := opts.FailedLog
				if logExcerpt == "" && opts.FailedLogFetcher != nil && runID > 0 {
					logExcerpt = opts.FailedLogFetcher(runID)
				}
				failureInfo = ClassifyProductionFailure(hwRun, jobs, logExcerpt)
				fClass := failureInfo.FailureClass
				switch {
				case fClass == "AUTHORIZATION_ERROR":
					status = "AUTHORIZATION_ERROR"
					issues = append(issues, fmt.Sprintf("Authorization failure in run %d: %s", runID, fClass))
				case fClass == "POLICY_GATE_VIOLATION" ||
					fClass == "GLOBAL_GUARD_VIOLATION" ||
					fClass == "TELEGRAM_PRIVATE_VIOLATION" ||
					fClass == "ARTIFACT_PARITY_MISMATCH" ||
					fClass == "PUBLICATION_BOUNDS_VIOLATION" ||
					fClass == "MANDATORY_SOURCE_HEALTH_FAILED":
					status = "POLICY_VIOLATION"
					issues = append(issues, fmt.Sprintf("Production gate/policy violation in run %d: %s", runID, fClass))
				case sliceContains(failureInfo.FailedJobs, "publish") && !sliceContains(failureInfo.FailedJobs, "build"):
					status = "PUBLISH_FAILED"
					issues = append(issues, fmt.Sprintf("Latest production run %d failed in publish job (%s)", runID, fClass))
				case failureInfo.IsConfirmedTransient:
					if active {
						status = "RUN_IN_PROGRESS"
						issues = append(issues, fmt.Sprintf("Transient failure %s in run %d; another run is already in progress", fClass, runID))
					} else if effectiveBuildRetries >= 1 {
						status = "BUILD_FAILED"
						issues = append(issues, fmt.Sprintf("Production build failed in run %d (%s; retry budget exhausted)", runID, fClass))
					} else {
						status = "RETRY_PENDING"
						recoveryAction = "RETRY_BUILD"
						issues = append(issues, fmt.Sprintf("Confirmed transient failure in run %d (%s; scheduling bounded retry)", runID, fClass))
					}
				case fClass == "UNKNOWN_FAILURE":
					status = "UNKNOWN_FAILURE"
					issues = append(issues, fmt.Sprintf("Production run %d failed with unknown cause", runID))
				default:
					status = "BUILD_FAILED"
					issues = append(issues, fmt.Sprintf("Production build failed in run %d (%s)", runID, fClass))
				}
			case active && status == "HEALTHY":
				status = "RUN_IN_PROGRESS"
			}
		}
	}

	// 2. Inspect git refs (release, cdn, pending).
	rel, _, relErr := api("/git/ref/heads/release")
	cdn, _, cdnErr := api("/git/ref/heads/cdn")
	relSHA, cdnSHA := healthRef(rel), healthRef(cdn)
	if relErr != nil || cdnErr != nil || relSHA == "" || cdnSHA == "" {
		add("SOURCE_UNAVAILABLE", "release or CDN ref unavailable")
		return report
	}
	pending, code, pendingErr := api("/git/ref/heads/v41-publication-pending")
	if pendingErr == nil {
		pSHA := healthRef(pending)
		if pSHA == "" {
			add("SOURCE_UNAVAILABLE", "invalid pending publication ref")
		} else {
			pendingSHA = pSHA
			report["pending_sha"] = pendingSHA
		}
	} else if code != http.StatusNotFound {
		add("SOURCE_UNAVAILABLE", "pending publication ref unavailable")
	}

	// 3. Inspect release manifest, snapshot tag, and immutable publication generation.
	releaseBase := "https://raw.githubusercontent.com/" + repo + "/" + relSHA + "/"
	cdnBase := "https://raw.githubusercontent.com/" + repo + "/" + cdnSHA + "/"
	rollingBase := "https://github.com/" + repo + "/releases/download/" + rollingHealthTag + "/"
	rawManifest, err := fetch(releaseBase+pubgen.ManifestName, 15*time.Second)
	if err != nil || len(rawManifest) > replay.MaxManifestBytes {
		add("SOURCE_UNAVAILABLE", "release manifest unavailable")
		return report
	}
	var manifest replay.ReleaseManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		add("DELIVERY_MISMATCH", "invalid release manifest")
		return report
	}
	inventory, err := replay.ExpectedInventory(manifest.Schema, false)
	if err != nil || len(manifest.Assets) != len(inventory) {
		add("DELIVERY_MISMATCH", "invalid release manifest inventory")
		return report
	}
	for _, name := range inventory {
		spec, ok := manifest.Assets[name]
		if !ok || spec.Bytes <= 0 || spec.Bytes > replay.MaxAssetBytes || !healthSHA256.MatchString(spec.SHA256) {
			add("DELIVERY_MISMATCH", "invalid release manifest asset "+name)
			return report
		}
	}

	marker, err := fetch(releaseBase+pubgen.MarkerName, 15*time.Second)
	tag := strings.TrimSpace(string(marker))
	if err != nil || !pubgen.ValidTag(tag) || string(marker) != tag+"\n" {
		add("PUBLISH_FAILED", "snapshot marker missing or invalid")
		return report
	}
	report["snapshot_tag"] = tag
	casStatus := observeLockedInputsCAS(api, relSHA, rawManifest)
	report["cas_observation_status"] = casStatus
	snapshotBase := "https://github.com/" + repo + "/releases/download/" + tag + "/"

	gen, err := pubgen.ReadGeneration(repo, relSHA, tag, rawManifest, fetch, func(path string) (map[string]any, error) {
		suffix, ok := strings.CutPrefix(path, "repos/"+repo)
		if !ok {
			return nil, fmt.Errorf("unexpected generation API path")
		}
		doc, _, err := api(suffix)
		return doc, err
	})
	if err != nil {
		generationError = err.Error()
	} else {
		generationToken = gen.Token()
		pubGenerationToken = generationToken
	}
	casReseedCount := opts.CASReseedCountForGen
	if healthString(opts.State, "cas_reseed_generation") != generationToken {
		casReseedCount = 0
	} else if n := int(healthInt64(opts.State["cas_reseed_generation_count"])); n > casReseedCount {
		casReseedCount = n
	}
	report["cas_reseed_count_for_gen"] = casReseedCount
	effectiveCASReseeds = casReseedCount

	rollingManifest, err := fetch(rollingBase+pubgen.ManifestName, 15*time.Second)
	if err != nil {
		add("SOURCE_UNAVAILABLE", "rolling manifest unavailable")
	} else if !bytes.Equal(rollingManifest, rawManifest) {
		generationError = "rolling manifest differs from release manifest"
	}

	if opts.ExpectedGeneration != "" && (generationToken == "" || generationToken != opts.ExpectedGeneration) {
		generationError = "readback does not identify the requested repair generation"
	}
	if opts.RepairFailed {
		generationError = "correlated repair did not complete successfully"
	}
	if generationError != "" {
		add("DELIVERY_MISMATCH", "publication generation identity: "+generationError)
		recoveryAction = "NONE"
	}

	// Compute effective CDN repair count for this generation from persistent state.
	if activeInc, ok := opts.State["active_incident"].(map[string]any); ok {
		if generationToken == "" || healthString(activeInc, "generation") == generationToken {
			if cc := int(healthInt64(activeInc["cdn_repair_count"])); cc > effectiveCDNRetries {
				effectiveCDNRetries = cc
			}
		}
	}
	if generationToken != "" && healthString(opts.State, "cdn_repair_generation") == generationToken {
		if gc := int(healthInt64(opts.State["cdn_repair_generation_count"])); gc > effectiveCDNRetries {
			effectiveCDNRetries = gc
		}
	}

	// 4. Inspect rolling & snapshot GitHub Releases metadata and 30h staleness.
	for _, release := range []string{rollingHealthTag, tag} {
		meta, _, err := api("/releases/tags/" + release)
		if err != nil {
			add("SOURCE_UNAVAILABLE", "release metadata unavailable: "+release)
			continue
		}
		if meta["tag_name"] != release || meta["draft"] != false || meta["prerelease"] != false {
			add("PUBLISH_FAILED", "invalid release metadata: "+release)
		}
		assets, _ := meta["assets"].([]any)
		byName := map[string]map[string]any{}
		for _, raw := range assets {
			item, _ := raw.(map[string]any)
			byName[healthString(item, "name")] = item
		}
		if release == rollingHealthTag {
			rollingManifestUpdatedAt = healthString(byName[pubgen.ManifestName], "updated_at")
			when, err := time.Parse(time.RFC3339, rollingManifestUpdatedAt)
			rollingManifestFresh = err == nil && !when.After(nowUTC) && nowUTC.Sub(when) <= defaultMaxReleaseAgeHours*time.Hour
		}
		for _, name := range healthClientFiles {
			item, ok := byName[name]
			if !ok {
				add("DELIVERY_MISMATCH", "missing asset "+name+" in "+release)
				continue
			}
			if release == rollingHealthTag {
				when, err := time.Parse(time.RFC3339, healthString(item, "updated_at"))
				if err != nil || when.After(nowUTC) {
					add("RELEASE_STALE", "rolling asset stale or timestamp unavailable: "+name)
				} else if nowUTC.Sub(when) > defaultMaxReleaseAgeHours*time.Hour {
					staleRollingAssets[name] = true
				}
			}
		}
	}

	// 5. Verify SHA-256 and size across origin and CDN mirrors.
	for _, name := range healthClientFiles {
		expected[name] = manifest.Assets[name].SHA256
	}
	for _, source := range []struct {
		name, base string
		cdn        bool
	}{
		{"release_branch", releaseBase, false},
		{"github_release", rollingBase, false},
		{"snapshot_release", snapshotBase, false},
		{"cdn_branch", cdnBase, true},
		{"jsdelivr", "https://cdn.jsdelivr.net/gh/" + repo + "@cdn/", true},
	} {
		files := healthClientFiles
		if source.cdn {
			files = healthCDNFiles
		}
		for _, name := range files {
			spec := manifest.Assets[name]
			url := source.base + name
			raw, err := fetch(url, 15*time.Second)
			if source.name == "jsdelivr" && len(originMismatches) == 0 && len(originUnavailable) == 0 {
				delays := opts.CDNRetryDelays
				if delays == nil {
					if opts.CDNBaseURL != "" {
						delays = []time.Duration{0, 0}
					} else {
						delays = []time.Duration{15 * time.Second, 30 * time.Second}
					}
				}
				for _, delay := range delays {
					if err == nil && int64(len(raw)) == spec.Bytes && healthDigest(raw) == spec.SHA256 {
						break
					}
					purgeURL := opts.CDNPurgeURL
					if purgeURL == "" && opts.CDNBaseURL == "" {
						purgeURL = "https://purge.jsdelivr.net/gh/" + repo + "@cdn/" + name
					}
					if purgeURL != "" {
						_, _ = healthFetchWithClient(opts.HTTPClient, purgeURL, 5*time.Second)
					}
					if delay > 0 {
						time.Sleep(delay)
					}
					raw, err = fetch(url, 15*time.Second)
				}
			}
			if err != nil {
				msg := source.name + ":" + name + ": unavailable"
				if source.cdn {
					cdnUnavailable = append(cdnUnavailable, msg)
				} else {
					originUnavailable = append(originUnavailable, msg)
				}
				continue
			}
			if int64(len(raw)) != spec.Bytes || healthDigest(raw) != spec.SHA256 {
				msg := name + ":" + source.name + "_hash_mismatch"
				if source.cdn {
					cdnStaleFiles = append(cdnStaleFiles, msg)
				} else {
					originMismatches = append(originMismatches, msg)
				}
			} else if source.name == "github_release" && rollingManifestFresh {
				delete(staleRollingAssets, name)
			}
		}
	}
	for _, name := range healthClientFiles {
		if staleRollingAssets[name] {
			add("RELEASE_STALE", "rolling asset stale or timestamp unavailable: "+name)
		}
	}

	originHealthy = len(expected) == len(healthClientFiles) && len(originMismatches) == 0 && len(originUnavailable) == 0 && generationError == ""

	if len(originMismatches) > 0 {
		if status == "HEALTHY" {
			status = "DELIVERY_MISMATCH"
		}
		issues = append(issues, originMismatches...)
	} else if len(originUnavailable) > 0 {
		if status == "HEALTHY" {
			status = "SOURCE_UNAVAILABLE"
		}
		issues = append(issues, originUnavailable...)
	}

	if len(cdnStaleFiles) > 0 {
		issues = append(issues, cdnStaleFiles...)
		if status == "HEALTHY" && originHealthy {
			status = "CDN_STALE"
			if generationToken != "" && effectiveCDNRetries < 1 && !active && pendingSHA == "" {
				recoveryAction = "REPAIR_CDN"
			}
		}
	}
	if len(cdnUnavailable) > 0 {
		issues = append(issues, cdnUnavailable...)
		if status == "HEALTHY" || status == "CDN_STALE" {
			status = "SOURCE_UNAVAILABLE"
			recoveryAction = "NONE"
		}
	}

	// 6. Pending publication marker always blocks recovery.
	if pendingSHA != "" {
		recoveryAction = "NONE"
		issues = append(issues, "publication generation pending: "+pendingSHA)
		if !active && status != "POLICY_VIOLATION" {
			status = "PUBLISH_FAILED"
		} else if status == "HEALTHY" {
			status = "RUN_IN_PROGRESS"
		}
	}

	// 7. IPv6 policy guard authenticated by release manifest.
	policyName := "geoip_RU_v41_manifest.json"
	policySpec := manifest.Assets[policyName]
	policyRaw, err := fetch(releaseBase+policyName, 15*time.Second)
	if err == nil && int64(len(policyRaw)) == policySpec.Bytes && healthDigest(policyRaw) == policySpec.SHA256 {
		var doc map[string]any
		if json.Unmarshal(policyRaw, &doc) == nil {
			guard, _ := doc["unobserved_non_regional_ipv6_guard"].(map[string]any)
			guardState := strings.ToUpper(healthString(guard, "status"))
			statusCode := healthString(guard, "status_code")
			if statusCode == "" || strings.EqualFold(statusCode, guardState) {
				if guardState == "APPLIED" && guard["reason"] == nil && guard["reason_code"] == nil {
					report["ipv6_guard"] = map[string]any{
						"status":       "APPLIED",
						"reason_code":  nil,
						"generated_at": doc["generated_at"],
					}
				} else if guardState == "SKIPPED" && guard["reason"] != nil {
					remCIDRs := healthInt64(guard["removed_cidrs"])
					remAddrs := healthInt64(guard["removed_addresses"])
					beforeAddrs := fmt.Sprint(guard["before_ipv6_addresses"])
					afterAddrs := fmt.Sprint(guard["after_ipv6_addresses"])
					if remCIDRs == 0 && remAddrs == 0 && beforeAddrs == afterAddrs {
						rc := healthString(guard, "reason_code")
						if rc == "" {
							rc = "LEGACY_SKIPPED"
						}
						report["ipv6_guard"] = map[string]any{
							"status":       "SKIPPED",
							"reason_code":  rc,
							"generated_at": doc["generated_at"],
						}
					}
				}
			}
		}
	}
	if g := report["ipv6_guard"].(map[string]any); healthString(g, "status") != "APPLIED" {
		issues = append(issues, fmt.Sprintf("IPv6 guard: %s (%v)", g["status"], g["reason_code"]))
		if status == "HEALTHY" || status == "CDN_STALE" {
			status = "SOURCE_UNAVAILABLE"
			recoveryAction = "NONE"
		}
	}
	if status == "HEALTHY" && casStatus == "MISSING" {
		status = "CAS_UNSEEDED"
		issues = append(issues, "verified snapshot is missing from locked-inputs-cas: "+tag)
		if casReseedCount < 1 {
			recoveryAction = "RESEED_CAS"
		} else {
			recoveryAction = "NONE"
		}
	} else if casStatus == "UNAVAILABLE" && (status == "HEALTHY" || status == "CDN_STALE") {
		status = "SOURCE_UNAVAILABLE"
		recoveryAction = "NONE"
		issues = append(issues, "locked-inputs-cas observation unavailable")
		casUnavailableOnly = true
	}
	if status == "CDN_STALE" && len(cdnUnavailable) == 0 && casStatus != "UNAVAILABLE" && casStatus != "TIMEOUT" && casStatus != "ERROR" && !active && pendingSHA == "" && generationToken != "" && cdnWithinGrace(rollingManifestUpdatedAt, nowUTC, effectiveCDNRetries) {
		status = "CDN_PROPAGATING"
		recoveryAction = "NONE"
	}

	return report
}

// UpdateHealthState updates persistent v42-production-health-state.json in memory
// with incident tracking, retry/repair budgets, and last_healthy_release.
func UpdateHealthState(state, report map[string]any, now time.Time, recoveryRunID int64) map[string]any {
	if state == nil {
		state = DefaultProductionHealthState()
	} else {
		state = cloneStateMap(state)
	}
	if healthString(state, "schema") == "" {
		state["schema"] = healthStateSchemaV1
	}
	if _, ok := state["history"].([]any); !ok {
		state["history"] = []any{}
	}

	current := now.UTC().Format(time.RFC3339)
	status := healthString(report, "status")
	fInfo, _ := report["failure_classification"].(map[string]any)
	fp := healthString(report, "incident_fingerprint")
	action := healthString(report, "recovery_action")
	if action == "" {
		action = "NONE"
	}
	genToken := healthString(report, "generation")

	if action == "REPAIR_CDN" && genToken != "" {
		if healthString(state, "cdn_repair_generation") != genToken {
			state["cdn_repair_generation_count"] = 0
		}
		state["cdn_repair_generation"] = genToken
		state["cdn_repair_generation_count"] = int(healthInt64(state["cdn_repair_generation_count"])) + 1
	}
	if action == "RESEED_CAS" && genToken != "" {
		if healthString(state, "cas_reseed_generation") != genToken {
			state["cas_reseed_generation_count"] = 0
		}
		state["cas_reseed_generation"] = genToken
		state["cas_reseed_generation_count"] = int(healthInt64(state["cas_reseed_generation_count"])) + 1
	}
	if recoveryRunID > 0 {
		state["last_cdn_repair_run_id"] = recoveryRunID
	}

	if status == "HEALTHY" {
		if active, ok := state["active_incident"].(map[string]any); ok {
			resolved := cloneStateMap(active)
			resolved["final_state"] = "RESOLVED"
			resolved["resolved_at"] = current
			resolved["updated_at"] = current
			if recoveryRunID > 0 {
				resolved["recovery_run_id"] = recoveryRunID
			}
			hist, _ := state["history"].([]any)
			hist = append(hist, resolved)
			if len(hist) > 20 {
				hist = hist[len(hist)-20:]
			}
			state["history"] = hist
		}
		state["active_incident"] = nil
		expCopy := map[string]any{}
		switch m := report["expected_hashes"].(type) {
		case map[string]string:
			for k, v := range m {
				expCopy[k] = v
			}
		case map[string]any:
			for k, v := range m {
				expCopy[k] = v
			}
		}
		state["last_healthy_release"] = map[string]any{
			"snapshot_tag":    healthString(report, "snapshot_tag"),
			"generation":      genToken,
			"verified_at":     current,
			"expected_hashes": expCopy,
		}
		state["updated_at"] = current
		return state
	}

	if status == "RUN_IN_PROGRESS" || status == "CDN_PROPAGATING" {
		state["updated_at"] = current
		return state
	}

	active, hasActive := state["active_incident"].(map[string]any)
	isSameIncident := false
	if hasActive {
		if healthString(active, "fingerprint") == fp && fp != "" {
			isSameIncident = true
		} else {
			aStatus := healthString(active, "status")
			aSHA := healthString(active, "head_sha")
			rSHA := healthString(fInfo, "head_sha")
			if (aStatus == "RETRY_PENDING" || aStatus == "BUILD_FAILED") &&
				(status == "RETRY_PENDING" || status == "BUILD_FAILED") &&
				aSHA != "" && aSHA == rSHA {
				isSameIncident = true
			}
		}
	}

	if isSameIncident && hasActive {
		inc := cloneStateMap(active)
		inc["status"] = status
		inc["updated_at"] = current
		if fInfo != nil {
			inc["latest_run_id"] = fInfo["run_id"]
		}
		inc["last_state_hash"] = healthString(report, "state_hash")
		if genToken != "" {
			inc["generation"] = genToken
		}
		if action == "RETRY_BUILD" {
			inc["retry_count"] = int(healthInt64(inc["retry_count"])) + 1
			inc["last_recovery_action"] = "RETRY_BUILD"
		} else if action == "REPAIR_CDN" {
			inc["cdn_repair_count"] = int(healthInt64(inc["cdn_repair_count"])) + 1
			inc["last_recovery_action"] = "REPAIR_CDN"
		}
		if recoveryRunID > 0 {
			inc["recovery_run_id"] = recoveryRunID
		}
		state["active_incident"] = inc
	} else {
		fClass := healthString(fInfo, "failure_class")
		if fClass == "" {
			fClass = status
		}
		var runID any
		if fInfo != nil {
			runID = fInfo["run_id"]
		}
		retryCnt, cdnCnt := 0, 0
		if action == "RETRY_BUILD" {
			retryCnt = 1
		} else if action == "REPAIR_CDN" {
			cdnCnt = 1
		}
		var recRunID any
		if recoveryRunID > 0 {
			recRunID = recoveryRunID
		}
		failedJobs := []any{}
		if fInfo != nil {
			switch fj := fInfo["failed_jobs"].(type) {
			case []string:
				for _, s := range fj {
					failedJobs = append(failedJobs, s)
				}
			case []any:
				failedJobs = append(failedJobs, fj...)
			}
		}
		failedSteps := []any{}
		if fInfo != nil {
			switch fs := fInfo["failed_steps"].(type) {
			case []string:
				for _, s := range fs {
					failedSteps = append(failedSteps, s)
				}
			case []any:
				failedSteps = append(failedSteps, fs...)
			}
		}
		state["active_incident"] = map[string]any{
			"fingerprint":          fp,
			"status":               status,
			"failure_class":        fClass,
			"initial_run_id":       runID,
			"latest_run_id":        runID,
			"head_sha":             healthString(fInfo, "head_sha"),
			"failed_jobs":          failedJobs,
			"failed_steps":         failedSteps,
			"retry_count":          retryCnt,
			"cdn_repair_count":     cdnCnt,
			"generation":           genToken,
			"last_recovery_action": action,
			"recovery_run_id":      recRunID,
			"last_state_hash":      healthString(report, "state_hash"),
			"opened_at":            current,
			"updated_at":           current,
		}
	}

	state["updated_at"] = current
	return state
}

// PlanProductionIssueAction decides CREATE, COMMENT, CLOSE, or NOOP on production-health
// alert issues with fingerprint + state_hash deduplication.
func PlanProductionIssueAction(report map[string]any, openIssues []map[string]any) map[string]any {
	status := healthString(report, "status")
	fp := healthString(report, "incident_fingerprint")
	stHash := healthString(report, "state_hash")
	notifyOwner, _ := report["notify_owner"].(bool)

	if status == "HEALTHY" {
		if len(openIssues) > 0 {
			num := int(healthInt64(openIssues[0]["number"]))
			return map[string]any{
				"action":              "CLOSE",
				"issue_number":        num,
				"close_issue_numbers": healthIssueNumbers(openIssues, -1),
				"label":               defaultHealthIssueLabel,
				"reason":              "confirmed_healthy_recovery",
			}
		}
		return map[string]any{
			"action":       "NOOP",
			"issue_number": nil,
			"label":        defaultHealthIssueLabel,
			"reason":       "healthy_no_open_issues",
		}
	}

	if !notifyOwner {
		return map[string]any{
			"action":       "NOOP",
			"issue_number": nil,
			"label":        defaultHealthIssueLabel,
			"reason":       "notify_owner_false",
		}
	}

	fpMarker := fmt.Sprintf("<!-- v42-health-fingerprint:%s -->", fp)
	hashMarker := fmt.Sprintf("<!-- v42-health-state-hash:%s -->", stHash)
	for i, iss := range openIssues {
		body := healthString(iss, "body")
		if fp != "" && strings.Contains(body, fpMarker) {
			num := int(healthInt64(iss["number"]))
			if strings.Contains(body, hashMarker) {
				return map[string]any{
					"action":              "NOOP",
					"issue_number":        num,
					"close_issue_numbers": healthIssueNumbers(openIssues, i),
					"label":               defaultHealthIssueLabel,
					"reason":              "duplicate_unchanged_incident",
				}
			}
			return map[string]any{
				"action":              "COMMENT",
				"issue_number":        num,
				"close_issue_numbers": healthIssueNumbers(openIssues, i),
				"label":               defaultHealthIssueLabel,
				"reason":              "material_state_change",
			}
		}
	}

	if len(openIssues) > 0 {
		return map[string]any{
			"action":              "COMMENT",
			"issue_number":        int(healthInt64(openIssues[0]["number"])),
			"close_issue_numbers": healthIssueNumbers(openIssues, 0),
			"label":               defaultHealthIssueLabel,
			"reason":              "incident_superseded_in_place",
		}
	}
	return map[string]any{
		"action":       "CREATE",
		"issue_number": nil,
		"label":        defaultHealthIssueLabel,
		"reason":       "new_substantial_incident",
	}
}

func healthIssueNumbers(issues []map[string]any, exceptIndex int) []int {
	numbers := make([]int, 0, len(issues))
	for i, issue := range issues {
		if i == exceptIndex || healthInt64(issue["number"]) <= 0 {
			continue
		}
		numbers = append(numbers, int(healthInt64(issue["number"])))
	}
	sort.Ints(numbers)
	return numbers
}

// FormatProductionHealthMarkdown formats the health report with hidden dedup markers.
func FormatProductionHealthMarkdown(report map[string]any) string {
	snapTag := healthString(report, "snapshot_tag")
	if snapTag == "" {
		snapTag = "unknown"
	}
	pubState := healthString(report, "publication_state")
	if pubState == "" {
		pubState = "unknown"
	}
	pendingSHA := healthString(report, "pending_sha")
	if pendingSHA == "" {
		pendingSHA = "none"
	}
	lines := []string{
		fmt.Sprintf("## GeoIP v42 Production Health (`%s`)", healthString(report, "checked_at")),
		"",
		fmt.Sprintf("- **Status**: `%s`", healthString(report, "status")),
		fmt.Sprintf("- **Recovery action**: `%s`", healthString(report, "recovery_action")),
		fmt.Sprintf("- **Notify owner**: `%v`", report["notify_owner"]),
		fmt.Sprintf("- **Snapshot tag**: `%s`", snapTag),
		fmt.Sprintf("- **Publication state**: `%s`", pubState),
		fmt.Sprintf("- **Pending generation SHA**: `%s`", pendingSHA),
	}
	if guard, ok := report["ipv6_guard"].(map[string]any); ok && len(guard) > 0 {
		rc := healthString(guard, "reason_code")
		if rc == "" {
			rc = "none"
		}
		lines = append(lines, fmt.Sprintf("- **IPv6 guard**: `%s` (`%s`)", healthString(guard, "status"), rc))
	}
	if fc, ok := report["failure_classification"].(map[string]any); ok {
		if fClass := healthString(fc, "failure_class"); fClass != "" {
			lines = append(lines, fmt.Sprintf("- **Failure class**: `%s`", fClass))
		}
	}
	if fp := healthString(report, "incident_fingerprint"); fp != "" {
		lines = append(lines, fmt.Sprintf("- **Incident fingerprint**: `%s`", fp))
	}
	lines = append(lines, "")

	var issueList []string
	switch xs := report["issues"].(type) {
	case []string:
		issueList = xs
	case []any:
		for _, item := range xs {
			if s, ok := item.(string); ok {
				issueList = append(issueList, s)
			}
		}
	}
	if len(issueList) > 0 {
		lines = append(lines, "### Detected Issues")
		for _, issue := range issueList {
			lines = append(lines, "- "+issue)
		}
		lines = append(lines, "")
	}

	expMap := map[string]string{}
	switch m := report["expected_hashes"].(type) {
	case map[string]string:
		expMap = m
	case map[string]any:
		for k, v := range m {
			if s, ok := v.(string); ok {
				expMap[k] = s
			}
		}
	}
	if len(expMap) > 0 {
		keys := make([]string, 0, len(expMap))
		for k := range expMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		lines = append(lines, "### Verified Client Assets", "", "| File | SHA-256 |", "| --- | --- |")
		for _, k := range keys {
			lines = append(lines, fmt.Sprintf("| `%s` | `%s` |", k, expMap[k]))
		}
		lines = append(lines, "")
	}
	if fp := healthString(report, "incident_fingerprint"); fp != "" {
		lines = append(lines, fmt.Sprintf("<!-- v42-health-fingerprint:%s -->", fp))
	}
	if stHash := healthString(report, "state_hash"); stHash != "" {
		lines = append(lines, fmt.Sprintf("<!-- v42-health-state-hash:%s -->", stHash))
	}
	return strings.Join(lines, "\n") + "\n"
}

func fetchOpenHealthIssues(client *http.Client, apiBase, repo, token string) ([]map[string]any, error) {
	var raw []map[string]any
	_, err := healthGitHubRequest(client, apiBase, http.MethodGet, repo, "/issues?state=open&labels="+defaultHealthIssueLabel+"&per_page=100", token, nil, &raw)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if _, isPR := item["pull_request"]; isPR {
			continue
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return healthInt64(out[i]["number"]) < healthInt64(out[j]["number"])
	})
	return out, nil
}

func loadOpenHealthIssues(client *http.Client, opts HealthCheckOptions, token string) ([]map[string]any, error) {
	if opts.OpenIssuesPath != "" {
		raw, err := os.ReadFile(opts.OpenIssuesPath)
		if err != nil {
			return nil, err
		}
		var openIssues []map[string]any
		if err := json.Unmarshal(raw, &openIssues); err != nil {
			return nil, fmt.Errorf("parse open health issues: %w", err)
		}
		return openIssues, nil
	}
	openIssues, err := fetchOpenHealthIssues(client, opts.APIBaseURL, opts.Repo, token)
	if err != nil {
		return nil, fmt.Errorf("fetch open health issues: %w", err)
	}
	return openIssues, nil
}

func appendSummaryText(path, text string) error {
	if path == "" || text == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, wErr := f.WriteString(text)
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

// RunHealthCheckWithOptions evaluates live production health, plans bounded recovery,
// updates managed health state (unless DryRun), computes the alert issue plan,
// and optionally enforces readback health.
func RunHealthCheckWithOptions(opts HealthCheckOptions) error {
	if !validAdmissionRepo(opts.Repo) {
		return fmt.Errorf("invalid repository")
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	if token == "" && opts.APIBaseURL == "" {
		return fmt.Errorf("GH_TOKEN required for production health")
	}
	state, err := loadProductionHealthStateMap(opts.StatePath)
	if err != nil {
		return err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	client := opts.HTTPClient
	if client == nil {
		client = admissionGitHubClient()
	}
	fetch := makeHealthFetcher(client, opts.RawBaseURL, opts.ReleasesBaseURL, opts.CDNBaseURL)
	api := func(suffix string) (map[string]any, int, error) {
		if strings.Contains(suffix, "/assets?") {
			var assets []map[string]any
			code, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, suffix, token, nil, &assets)
			if err != nil {
				return nil, code, err
			}
			return map[string]any{"assets": assets}, code, nil
		}
		var doc map[string]any
		code, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, suffix, token, nil, &doc)
		return doc, code, err
	}

	failedLog := ""
	if opts.FailedLogPath != "" {
		if raw, rErr := os.ReadFile(opts.FailedLogPath); rErr == nil {
			failedLog = string(raw)
		}
	}
	logFetcher := opts.FailedLogFetcher
	if logFetcher == nil && opts.APIBaseURL == "" {
		logFetcher = defaultHealthFailedLogFetcher(opts.Repo)
	}

	report := inspectProductionHealthWithOptions(opts.Repo, now, fetch, api, inspectHealthOpts{
		State:              state,
		PriorRetries:       opts.PriorRetries,
		ExpectedGeneration: opts.ExpectedGeneration,
		RepairFailed:       opts.RepairFailed,
		FailedLog:          failedLog,
		FailedLogFetcher:   logFetcher,
		CDNRetryDelays:     opts.CDNRetryDelays,
		CDNBaseURL:         opts.CDNBaseURL,
		CDNPurgeURL:        opts.CDNPurgeURL,
		HTTPClient:         opts.HTTPClient,
	})
	if state != nil {
		report["previous_incident"] = state["active_incident"]
	}

	// Issue planning requires a complete open-issue view; failing the lookup must
	// not turn an existing alert into a planned duplicate CREATE.
	openIssues, err := loadOpenHealthIssues(client, opts, token)
	if err != nil {
		return err
	}

	// Update managed health state unless dry-run.
	if !opts.DryRun && opts.StatePath != "" {
		updated := UpdateHealthState(state, report, now, opts.RecoveryRunID)
		canon, err := CanonicalStateBytes(updated)
		if err != nil {
			return err
		}
		if err := atomicWriteFile(opts.StatePath, canon, 0o600); err != nil {
			return err
		}
	}

	issuePlan := PlanProductionIssueAction(report, openIssues)
	if opts.IssuePlanOutPath != "" {
		if err := writeJSON(opts.IssuePlanOutPath, issuePlan); err != nil {
			return err
		}
	}

	md := FormatProductionHealthMarkdown(report)
	if opts.MDOutPath != "" {
		if err := atomicWriteFile(opts.MDOutPath, []byte(md), 0o644); err != nil {
			return err
		}
	}
	if opts.OutPath != "" {
		if err := writeJSON(opts.OutPath, report); err != nil {
			return err
		}
	}
	if opts.SummaryPath != "" {
		if err := appendSummaryText(opts.SummaryPath, md); err != nil {
			return err
		}
	}

	if opts.Readback && healthString(report, "status") != "HEALTHY" {
		return fmt.Errorf("health readback not HEALTHY: status=%s", healthString(report, "status"))
	}
	return nil
}

func fetchAuthoritativeHealthState(client *http.Client, apiBase, repo, token string) (map[string]any, error) {
	var refDoc map[string]any
	code, err := healthGitHubRequest(client, apiBase, http.MethodGet, repo, "/git/ref/heads/v42-maintenance-state", token, nil, &refDoc)
	if code == http.StatusNotFound {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("authoritative state branch unavailable: %w", err)
	}
	sha := healthRef(refDoc)
	if sha == "" {
		return nil, fmt.Errorf("invalid authoritative state branch ref")
	}
	var contentDoc map[string]any
	code, err = healthGitHubRequest(client, apiBase, http.MethodGet, repo, "/contents/v42-production-health-state.json?ref="+sha, token, nil, &contentDoc)
	if code == http.StatusNotFound {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("authoritative health state unavailable: %w", err)
	}
	enc := strings.ReplaceAll(healthString(contentDoc, "content"), "\n", "")
	if enc == "" {
		return nil, fmt.Errorf("empty authoritative health state")
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, fmt.Errorf("invalid authoritative health state encoding: %w", err)
	}
	parsed, err := DecodeStateJSONStrict(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid authoritative health state JSON: %w", err)
	}
	return parsed, nil
}

func validateHealthReportForRecovery(repo string, report map[string]any) (string, string, string, error) {
	if healthString(report, "schema") != healthReportSchemaV1 || healthString(report, "repo") != repo {
		return "", "", "", fmt.Errorf("invalid health report schema or repository")
	}
	status := healthString(report, "status")
	action := healthString(report, "recovery_action")
	gen := healthString(report, "generation")
	tag := healthString(report, "snapshot_tag")
	if !healthValidStatuses[status] || (action != "NONE" && action != "REPAIR_CDN" && action != "RETRY_BUILD" && action != "RESEED_CAS") {
		return "", "", "", fmt.Errorf("invalid health report status or recovery action")
	}
	activeInProgress, _ := report["active_run_in_progress"].(bool)
	pendingSHA := healthString(report, "pending_sha")
	if action != "NONE" && (activeInProgress || pendingSHA != "") {
		return "", "", "", fmt.Errorf("unsafe recovery action during active or pending publication")
	}
	if action == "REPAIR_CDN" {
		if status != "CDN_STALE" || gen == "" || (tag != "" && !pubgen.ValidTag(tag)) {
			return "", "", "", fmt.Errorf("invalid CDN recovery identity")
		}
		parts := strings.Split(gen, ":")
		if len(parts) != 5 || (tag != "" && parts[4] != tag) || !pubgen.ValidTag(parts[4]) ||
			!healthSHA40.MatchString(parts[0]) || !healthSHA256.MatchString(parts[1]) {
			return "", "", "", fmt.Errorf("invalid generation identity token")
		}
	}
	if action == "RETRY_BUILD" {
		info, _ := report["failure_classification"].(map[string]any)
		isTrans, _ := info["is_confirmed_transient"].(bool)
		fClass := healthString(info, "failure_class")
		runID := healthInt64(info["run_id"])
		headSHA := healthString(info, "head_sha")
		if status != "RETRY_PENDING" || !isTrans || !healthConfirmedTransientClasses[fClass] || runID <= 0 || !healthSHA40.MatchString(headSHA) {
			return "", "", "", fmt.Errorf("invalid retry decision in health report")
		}
	}
	if action == "RESEED_CAS" {
		if status != "CAS_UNSEEDED" || gen == "" || !pubgen.ValidTag(tag) || report["cas_observation_status"] != "MISSING" || healthInt64(report["cas_reseed_count_for_gen"]) != 0 {
			return "", "", "", fmt.Errorf("invalid CAS reseed decision in health report")
		}
	}
	return status, action, gen, nil
}

func casReseedDispatchPayload(runID string, runAttempt int) (map[string]any, error) {
	parsed, err := strconv.ParseInt(runID, 10, 64)
	if err != nil || parsed <= 0 || runAttempt <= 0 {
		return nil, fmt.Errorf("invalid verified production run identity")
	}
	return map[string]any{
		"ref": "main",
		"inputs": map[string]any{
			"production_run_id":      runID,
			"production_run_attempt": strconv.Itoa(runAttempt),
		},
	}, nil
}

// RunHealthRecover revalidates live refs and authoritative retry budgets, dispatches
// bounded REPAIR_CDN (with nonce correlation & readback) or RETRY_BUILD, and updates
// health artifacts and state.
func RunHealthRecover(opts HealthRecoverOptions) (HealthRecoverResult, error) {
	if !validAdmissionRepo(opts.Repo) {
		return HealthRecoverResult{}, fmt.Errorf("invalid repository")
	}
	if opts.HealthPath == "" {
		return HealthRecoverResult{}, fmt.Errorf("--health is required")
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	if token == "" && opts.APIBaseURL == "" {
		return HealthRecoverResult{}, fmt.Errorf("GH_TOKEN required for production health recovery")
	}
	workflow := opts.Workflow
	if workflow == "" {
		workflow = defaultHealthWorkflow
	}
	ref := opts.Ref
	if ref == "" {
		ref = defaultHealthRef
	}
	report, err := readJSONMap(opts.HealthPath)
	if err != nil {
		return HealthRecoverResult{}, err
	}
	status, action, generation, err := validateHealthReportForRecovery(opts.Repo, report)
	if err != nil {
		return HealthRecoverResult{}, err
	}
	res := HealthRecoverResult{
		Action:     action,
		Status:     status,
		DryRun:     opts.DryRun,
		Nonce:      opts.Nonce,
		Generation: generation,
	}
	if action == "NONE" {
		res.Reason = "no_recovery_needed"
		_ = appendSummaryText(opts.SummaryPath, "### Bounded Recovery\n\n- Action: `NONE`\n")
		return res, nil
	}

	client := opts.HTTPClient
	if client == nil {
		client = admissionGitHubClient()
	}
	fetch := makeHealthFetcher(client, opts.RawBaseURL, opts.ReleasesBaseURL, opts.CDNBaseURL)
	pubAPI := func(path string) (map[string]any, error) {
		suffix, ok := strings.CutPrefix(path, "repos/"+opts.Repo)
		if !ok {
			return nil, fmt.Errorf("unexpected API path %s", path)
		}
		var doc map[string]any
		_, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, suffix, token, nil, &doc)
		return doc, err
	}

	// 1. Live revalidation: pending publication ref must NOT exist.
	var pendingDoc map[string]any
	pCode, pErr := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, "/git/ref/heads/v41-publication-pending", token, nil, &pendingDoc)
	if pErr == nil {
		return res, fmt.Errorf("pending publication exists: recovery refused")
	}
	if pCode != http.StatusNotFound {
		return res, fmt.Errorf("pending publication check failed: %w", pErr)
	}

	// 2. Live revalidation: no active non-PR production run.
	var runsDoc map[string]any
	if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, "/actions/workflows/"+workflow+"/runs?branch="+ref+"&per_page=50", token, nil, &runsDoc); err != nil {
		return res, fmt.Errorf("live workflow runs unavailable: %w", err)
	}
	rawRuns, _ := runsDoc["workflow_runs"].([]any)
	liveRuns := make([]map[string]any, 0, len(rawRuns))
	for _, r := range rawRuns {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if strings.HasPrefix(healthString(rm, "display_title"), pubgen.RepairPrefix) {
			continue
		}
		ev := healthString(rm, "event")
		if ev != "pull_request" && !strings.EqualFold(healthString(rm, "status"), "completed") {
			return res, fmt.Errorf("active production run in progress: recovery refused")
		}
		if ev != "pull_request" {
			liveRuns = append(liveRuns, rm)
		}
	}
	if len(liveRuns) == 0 {
		return res, fmt.Errorf("no live production runs found: recovery refused")
	}

	// 3. Live revalidation: authoritative retry budget from v42-maintenance-state branch.
	prior, err := fetchAuthoritativeHealthState(client, opts.APIBaseURL, opts.Repo, token)
	if err != nil {
		return res, err
	}
	priorInc, _ := prior["active_incident"].(map[string]any)
	var casProductionRunID, casProductionRunAttempt string

	if action == "REPAIR_CDN" {
		if !pubgen.ValidRepairNonce(opts.Nonce) {
			return res, fmt.Errorf("invalid repair nonce %q", opts.Nonce)
		}
		if _, _, err := pubgen.VerifyCurrentRepair(opts.Repo, generation, fetch, pubAPI); err != nil {
			return res, fmt.Errorf("repair generation no longer current: %w", err)
		}
		if (healthString(prior, "cdn_repair_generation") == generation && healthInt64(prior["cdn_repair_generation_count"]) >= 1) ||
			(healthString(priorInc, "generation") == generation && healthInt64(priorInc["cdn_repair_count"]) >= 1) {
			return res, fmt.Errorf("CDN repair budget exhausted for generation %s", generation)
		}
	} else if action == "RETRY_BUILD" {
		if healthInt64(priorInc["retry_count"]) >= 1 {
			return res, fmt.Errorf("build retry budget exhausted")
		}
		latest := liveRuns[0]
		info, _ := report["failure_classification"].(map[string]any)
		wantRunID := healthInt64(info["run_id"])
		wantHeadSHA := healthString(info, "head_sha")
		gotRunID := healthInt64(latest["id"])
		if gotRunID == 0 {
			gotRunID = healthInt64(latest["databaseId"])
		}
		gotHeadSHA := healthString(latest, "head_sha")
		if gotHeadSHA == "" {
			gotHeadSHA = healthString(latest, "headSha")
		}
		wantAttempt := healthInt64(info["run_attempt"])
		gotAttempt := healthInt64(latest["run_attempt"])
		if gotAttempt <= 0 {
			gotAttempt = healthInt64(latest["attempt"])
		}
		if gotRunID != wantRunID || gotHeadSHA != wantHeadSHA || wantAttempt <= 0 || gotAttempt != wantAttempt || !strings.EqualFold(healthString(latest, "conclusion"), "failure") {
			return res, fmt.Errorf("live production failure changed: retry refused")
		}
		var jobsDoc map[string]any
		if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, fmt.Sprintf("/actions/runs/%d/jobs", wantRunID), token, nil, &jobsDoc); err != nil {
			return res, fmt.Errorf("live failed workflow jobs unavailable: %w", err)
		}
		failedLog := ""
		if opts.FailedLogPath != "" {
			if raw, rErr := os.ReadFile(opts.FailedLogPath); rErr == nil {
				failedLog = string(raw)
			}
		}
		if failedLog == "" && opts.FailedLogFetcher != nil {
			failedLog = opts.FailedLogFetcher(wantRunID)
		} else if failedLog == "" && opts.APIBaseURL == "" {
			failedLog = defaultHealthFailedLogFetcher(opts.Repo)(wantRunID)
		}
		actual := ClassifyProductionFailure(&HealthWorkflowRun{
			ID:            gotRunID,
			Event:         healthString(latest, "event"),
			Status:        healthString(latest, "status"),
			Conclusion:    healthString(latest, "conclusion"),
			HeadSHA:       gotHeadSHA,
			FailureReason: healthString(latest, "failure_reason"),
		}, parseHealthWorkflowJobs(jobsDoc), failedLog)
		if !actual.IsConfirmedTransient || actual.FailureClass != healthString(info, "failure_class") {
			return res, fmt.Errorf("live failure is not the confirmed transient failure (%s != %s)", actual.FailureClass, healthString(info, "failure_class"))
		}
	} else if action == "RESEED_CAS" {
		localState, stateErr := loadProductionHealthStateMap(opts.StatePath)
		if stateErr != nil || healthString(localState, "cas_reseed_generation") != generation ||
			healthInt64(localState["cas_reseed_generation_count"]) != 1 || healthString(localState, "cas_reseed_dispatched_generation") == generation ||
			(healthString(prior, "cas_reseed_generation") == generation && healthString(prior, "cas_reseed_dispatched_generation") == generation) ||
			healthInt64(prior["cas_reseed_generation_count"]) > 1 {
			return res, fmt.Errorf("CAS reseed budget exhausted or already dispatched")
		}
		var releaseRef map[string]any
		if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, "/git/ref/heads/release", token, nil, &releaseRef); err != nil {
			return res, fmt.Errorf("current production release ref unavailable: %w", err)
		}
		releaseSHA := healthRef(releaseRef)
		if !healthSHA40.MatchString(releaseSHA) {
			return res, fmt.Errorf("invalid current production release ref")
		}
		rawManifest, err := fetch("https://raw.githubusercontent.com/"+opts.Repo+"/"+releaseSHA+"/"+pubgen.ManifestName, 15*time.Second)
		if err != nil || len(rawManifest) > replay.MaxManifestBytes {
			return res, fmt.Errorf("current release manifest unavailable for CAS reseed")
		}
		var manifest replay.ReleaseManifest
		if err := json.Unmarshal(rawManifest, &manifest); err != nil {
			return res, fmt.Errorf("invalid current release manifest for CAS reseed: %w", err)
		}
		var markerRaw []byte
		markerRaw, err = fetch("https://raw.githubusercontent.com/"+opts.Repo+"/"+releaseSHA+"/"+pubgen.MarkerName, 15*time.Second)
		if err != nil || string(markerRaw) != healthString(report, "snapshot_tag")+"\n" {
			return res, fmt.Errorf("verified production snapshot changed: CAS reseed refused")
		}
		freshGeneration, err := pubgen.ReadGeneration(opts.Repo, releaseSHA, healthString(report, "snapshot_tag"), rawManifest, fetch, pubAPI)
		if err != nil || freshGeneration.Token() != generation {
			return res, fmt.Errorf("verified production generation changed: CAS reseed refused")
		}
		wantRunID, err := parseCASProductionRunID(opts.Repo, manifest.WorkflowRun)
		if err != nil || manifest.RunAttempt <= 0 {
			return res, fmt.Errorf("release manifest lacks verified production run identity")
		}
		matched := false
		for _, run := range liveRuns {
			id := healthInt64(run["id"])
			if id == 0 {
				id = healthInt64(run["databaseId"])
			}
			attempt := healthInt64(run["run_attempt"])
			if attempt == 0 {
				attempt = healthInt64(run["attempt"])
			}
			if id == wantRunID && attempt == int64(manifest.RunAttempt) &&
				healthString(run, "head_branch") == "main" && healthString(run, "event") != "pull_request" &&
				strings.EqualFold(healthString(run, "status"), "completed") && strings.EqualFold(healthString(run, "conclusion"), "success") {
				matched = true
				break
			}
		}
		if !matched {
			candidates := append([]map[string]any(nil), liveRuns...)
			sort.Slice(candidates, func(i, j int) bool { return healthInt64(candidates[i]["id"]) > healthInt64(candidates[j]["id"]) })
			checked := 0
			for _, run := range candidates {
				id, attempt := healthInt64(run["id"]), healthInt64(run["run_attempt"])
				if id < wantRunID || attempt <= 0 || healthString(run, "head_branch") != "main" || healthString(run, "event") == "pull_request" || !strings.EqualFold(healthString(run, "status"), "completed") || !strings.EqualFold(healthString(run, "conclusion"), "success") {
					continue
				}
				if checked == 5 {
					break
				}
				checked++
				pin, pinErr := completedPublicationPin(client, opts.APIBaseURL, opts.Repo, token, id, attempt)
				if pinErr == nil && pin.SnapshotTag == freshGeneration.Tag && pin.ReleaseCommit == freshGeneration.SHA && pin.ManifestSHA256 == freshGeneration.Digest {
					wantRunID, manifest.RunAttempt, matched = id, int(attempt), true
					break
				}
			}
			if !matched {
				return res, fmt.Errorf("verified production run/attempt is no longer current")
			}
		}
		casProductionRunID = strconv.FormatInt(wantRunID, 10)
		casProductionRunAttempt = strconv.Itoa(manifest.RunAttempt)
	}

	if opts.DryRun {
		res.Reason = "dry_run_authorized"
		_ = appendSummaryText(opts.SummaryPath, fmt.Sprintf("### Bounded Recovery (Dry Run)\n\n- Action: `%s` (authorized, not dispatched)\n", action))
		return res, nil
	}

	// 4. Execute bounded dispatch.
	if action == "RESEED_CAS" {
		attempt, _ := strconv.Atoi(casProductionRunAttempt)
		dispatchPayload, err := casReseedDispatchPayload(casProductionRunID, attempt)
		if err != nil {
			return res, err
		}
		state, err := loadProductionHealthStateMap(opts.StatePath)
		if err != nil {
			return res, err
		}
		state["cas_reseed_dispatched_generation"] = generation
		canon, err := CanonicalStateBytes(state)
		if err != nil {
			return res, err
		}
		if err := atomicWriteFile(opts.StatePath, canon, 0o600); err != nil {
			return res, err
		}
		if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodPost, opts.Repo, "/actions/workflows/locked-inputs-cas.yml/dispatches", token, dispatchPayload, nil); err != nil {
			return res, fmt.Errorf("dispatch CAS reseed failed: %w", err)
		}
		res.Dispatched = true
		res.Reason = "dispatched_reseed_cas"
		_ = appendSummaryText(opts.SummaryPath, "### Bounded Recovery\n\n- Dispatched `RESEED_CAS` for the verified production run on `main`.\n")
		return res, nil
	}
	if action == "RETRY_BUILD" {
		dispatchPayload := map[string]any{"ref": ref}
		if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodPost, opts.Repo, "/actions/workflows/"+workflow+"/dispatches", token, dispatchPayload, nil); err != nil {
			return res, fmt.Errorf("dispatch build retry failed: %w", err)
		}
		res.Dispatched = true
		res.Reason = "dispatched_retry_build"
		_ = appendSummaryText(opts.SummaryPath, fmt.Sprintf("### Bounded Recovery\n\n- Dispatched `RETRY_BUILD` on `%s` (`%s`)\n", workflow, ref))
		return res, nil
	}

	// REPAIR_CDN: dispatch with repair_identity + repair_nonce, correlate run, watch, readback.
	dispatchPayload := map[string]any{
		"ref": ref,
		"inputs": map[string]any{
			"repair_identity": generation,
			"repair_nonce":    opts.Nonce,
		},
	}
	if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodPost, opts.Repo, "/actions/workflows/"+workflow+"/dispatches", token, dispatchPayload, nil); err != nil {
		// A lost dispatch response may still have created the unique nonce; continue to correlation.
		res.Reason = "dispatch_response_unconfirmed"
	} else {
		res.Dispatched = true
	}

	delays := opts.PollDelays
	if len(delays) == 0 {
		delays = []time.Duration{
			0, 5 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second,
			10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second,
		}
	}
	var repairID int64
	for _, d := range delays {
		if d > 0 {
			time.Sleep(d)
		}
		var dispDoc map[string]any
		if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, "/actions/workflows/"+workflow+"/runs?branch="+ref+"&event=workflow_dispatch&per_page=100", token, nil, &dispDoc); err != nil {
			continue
		}
		rows, _ := dispDoc["workflow_runs"].([]any)
		normalized := make([]map[string]any, 0, len(rows))
		for _, item := range rows {
			rm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			id := healthInt64(rm["id"])
			if id == 0 {
				id = healthInt64(rm["databaseId"])
			}
			title := healthString(rm, "display_title")
			if title == "" {
				title = healthString(rm, "displayTitle")
			}
			branch := healthString(rm, "head_branch")
			if branch == "" {
				branch = healthString(rm, "headBranch")
			}
			normalized = append(normalized, map[string]any{
				"databaseId":   float64(id),
				"displayTitle": title,
				"event":        healthString(rm, "event"),
				"headBranch":   branch,
			})
		}
		id, found, selErr := pubgen.SelectRepairRun(normalized, opts.Nonce)
		if selErr != nil {
			repairID = 0
			break
		}
		if found {
			repairID = id
			break
		}
	}

	repairOK := false
	if repairID > 0 {
		res.RecoveryRunID = repairID
		res.Dispatched = true
		watchInterval := opts.WatchPollInterval
		if watchInterval <= 0 {
			watchInterval = 10 * time.Second
		}
		watchTimeout := opts.WatchTimeout
		if watchTimeout <= 0 {
			watchTimeout = 10 * time.Minute
		}
		deadline := time.Now().Add(watchTimeout)
		for {
			var runDoc map[string]any
			if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodGet, opts.Repo, fmt.Sprintf("/actions/runs/%d", repairID), token, nil, &runDoc); err == nil {
				if strings.EqualFold(healthString(runDoc, "status"), "completed") {
					repairOK = strings.EqualFold(healthString(runDoc, "conclusion"), "success")
					break
				}
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(watchInterval)
		}
	}
	res.RepairSucceeded = repairOK

	outPath := opts.OutPath
	if outPath == "" {
		outPath = opts.HealthPath
	}
	rbErr := RunHealthCheckWithOptions(HealthCheckOptions{
		Repo:               opts.Repo,
		StatePath:          opts.StatePath,
		OutPath:            outPath,
		SummaryPath:        opts.SummaryPath,
		MDOutPath:          opts.MDOutPath,
		IssuePlanOutPath:   opts.IssuePlanOutPath,
		PriorRetries:       1,
		Readback:           true,
		ExpectedGeneration: generation,
		RecoveryRunID:      repairID,
		RepairFailed:       !repairOK,
		Now:                opts.Now,
		APIBaseURL:         opts.APIBaseURL,
		RawBaseURL:         opts.RawBaseURL,
		ReleasesBaseURL:    opts.ReleasesBaseURL,
		CDNBaseURL:         opts.CDNBaseURL,
		HTTPClient:         client,
		Token:              token,
		FailedLogFetcher:   opts.FailedLogFetcher,
	})
	return finishHealthRecoverReadback(res, rbErr, outPath)
}

func finishHealthRecoverReadback(res HealthRecoverResult, rbErr error, outPath string) (HealthRecoverResult, error) {
	if rbErr != nil {
		return res, fmt.Errorf("health readback failed: %w", rbErr)
	}
	if updatedReport, rErr := readJSONMap(outPath); rErr == nil {
		res.ReadbackStatus = healthString(updatedReport, "status")
		res.Status = res.ReadbackStatus
	}
	res.ReadbackHealthy = res.ReadbackStatus == "HEALTHY"
	if res.ReadbackHealthy {
		res.Reason = "repair_cdn_verified_healthy"
	} else {
		res.Reason = "repair_cdn_readback_not_healthy"
	}
	return res, nil
}

// RunHealthAlert reconciles GitHub alert issues (CREATE / COMMENT / CLOSE / NOOP)
// against live open production-health issues with fingerprint + state_hash deduplication.
func RunHealthAlert(opts HealthAlertOptions) (HealthAlertResult, error) {
	if !validAdmissionRepo(opts.Repo) {
		return HealthAlertResult{}, fmt.Errorf("invalid repository")
	}
	if opts.HealthPath == "" {
		return HealthAlertResult{}, fmt.Errorf("--health is required")
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	if token == "" && opts.APIBaseURL == "" {
		return HealthAlertResult{}, fmt.Errorf("GH_TOKEN required for production health alerting")
	}
	report, err := readJSONMap(opts.HealthPath)
	if err != nil {
		return HealthAlertResult{}, err
	}
	client := opts.HTTPClient
	if client == nil {
		client = admissionGitHubClient()
	}
	openIssues, err := fetchOpenHealthIssues(client, opts.APIBaseURL, opts.Repo, token)
	if err != nil {
		return HealthAlertResult{}, fmt.Errorf("fetch open health issues: %w", err)
	}
	plan := PlanProductionIssueAction(report, openIssues)
	if opts.IssuePlanOutPath != "" {
		if err := writeJSON(opts.IssuePlanOutPath, plan); err != nil {
			return HealthAlertResult{}, err
		}
	}

	action := healthString(plan, "action")
	issueNum := int(healthInt64(plan["issue_number"]))
	res := HealthAlertResult{
		Action:      action,
		IssueNumber: issueNum,
		Label:       healthString(plan, "label"),
		Reason:      healthString(plan, "reason"),
		DryRun:      opts.DryRun,
	}

	closeNumbers := healthIntSlice(plan["close_issue_numbers"])
	if (action == "NOOP" && len(closeNumbers) == 0) || opts.DryRun {
		_ = appendSummaryText(opts.SummaryPath, fmt.Sprintf("### Alert Issue Reconciliation\n\n- Action: `%s` (reason: `%s`, dry_run: `%v`)\n", action, res.Reason, opts.DryRun))
		return res, nil
	}

	body := ""
	if opts.MDPath != "" {
		if raw, rErr := os.ReadFile(opts.MDPath); rErr == nil {
			body = string(raw)
		}
	}
	if body == "" {
		body = FormatProductionHealthMarkdown(report)
	}

	// Ensure label exists (422 already exists is benign).
	_, _ = healthGitHubRequest(client, opts.APIBaseURL, http.MethodPost, opts.Repo, "/labels", token, map[string]any{
		"name":        defaultHealthIssueLabel,
		"color":       "B60205",
		"description": "GeoIP v42 production health alerts",
	}, nil)

	status := healthString(report, "status")
	switch action {
	case "CREATE":
		var created map[string]any
		if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodPost, opts.Repo, "/issues", token, map[string]any{
			"title":  "Production Health Alert: " + status,
			"labels": []string{defaultHealthIssueLabel},
			"body":   body,
		}, &created); err != nil {
			return res, fmt.Errorf("create alert issue: %w", err)
		}
		res.IssueNumber = int(healthInt64(created["number"]))
		res.Applied = true
	case "COMMENT":
		if issueNum <= 0 {
			return res, fmt.Errorf("comment action missing issue number")
		}
		if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodPost, opts.Repo, fmt.Sprintf("/issues/%d/comments", issueNum), token, map[string]any{
			"body": body,
		}, nil); err != nil {
			return res, fmt.Errorf("comment on alert issue #%d: %w", issueNum, err)
		}
		if res.Reason == "incident_superseded_in_place" {
			if _, err := healthGitHubRequest(client, opts.APIBaseURL, http.MethodPatch, opts.Repo, fmt.Sprintf("/issues/%d", issueNum), token, map[string]any{
				"title": "Production Health Alert: " + status,
				"body":  body,
			}, nil); err != nil {
				return res, fmt.Errorf("update superseded alert issue #%d: %w", issueNum, err)
			}
		}
		res.Applied = true
	case "CLOSE":
	}

	if action == "CLOSE" {
		if len(closeNumbers) == 0 && issueNum > 0 {
			closeNumbers = []int{issueNum}
		}
		for _, num := range closeNumbers {
			if err := closeHealthIssue(client, opts.APIBaseURL, opts.Repo, token, num, healthIssueCloseCommentText); err != nil {
				return res, err
			}
			res.ClosedIssues = append(res.ClosedIssues, num)
		}
		res.Applied = len(res.ClosedIssues) > 0
	} else if action == "COMMENT" || action == "NOOP" {
		for _, num := range closeNumbers {
			comment := fmt.Sprintf("Superseded by the active production health alert #%d.", issueNum)
			if err := closeHealthIssue(client, opts.APIBaseURL, opts.Repo, token, num, comment); err != nil {
				return res, err
			}
			res.ClosedIssues = append(res.ClosedIssues, num)
		}
		if len(res.ClosedIssues) > 0 {
			res.Applied = true
		}
	}

	_ = appendSummaryText(opts.SummaryPath, fmt.Sprintf("### Alert Issue Reconciliation\n\n- Action: `%s` (issue: `#%d`, reason: `%s`)\n", action, res.IssueNumber, res.Reason))
	return res, nil
}

func healthIntSlice(value any) []int {
	items, ok := value.([]int)
	if ok {
		return items
	}
	values, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]int, 0, len(values))
	for _, item := range values {
		if n := healthInt64(item); n > 0 {
			out = append(out, int(n))
		}
	}
	return out
}

func closeHealthIssue(client *http.Client, apiBaseURL, repo, token string, number int, comment string) error {
	if number <= 0 {
		return fmt.Errorf("close action missing issue number")
	}
	if _, err := healthGitHubRequest(client, apiBaseURL, http.MethodPost, repo, fmt.Sprintf("/issues/%d/comments", number), token, map[string]any{"body": comment}, nil); err != nil {
		return fmt.Errorf("comment before closing alert issue #%d: %w", number, err)
	}
	if _, err := healthGitHubRequest(client, apiBaseURL, http.MethodPatch, repo, fmt.Sprintf("/issues/%d", number), token, map[string]any{"state": "closed"}, nil); err != nil {
		return fmt.Errorf("close alert issue #%d: %w", number, err)
	}
	return nil
}
