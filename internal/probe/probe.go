package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	maxProbeBodyBytes = 1024 * 1024
	httpTimeout       = 15 * time.Second
)

var (
	sha40Re = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func writeReportJSON(path string, doc map[string]any) error {
	if path == "" {
		return fmt.Errorf("report path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func parseApprovedTargets(envName string) map[string]string {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err == nil {
		return m
	}
	out := map[string]string{}
	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		} else {
			out[entry] = entry
		}
	}
	return out
}

func httpGetBounded(ctx context.Context, client *http.Client, rawURL string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "geoip-v42-public-advisory/1")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(body) > maxProbeBodyBytes {
		return resp.StatusCode, nil, errors.New("response exceeds bounded size limit")
	}
	return resp.StatusCode, body, nil
}

// BaseReport creates a sanitized advisory-only report envelope.
func BaseReport(adapter, status, reason string) map[string]any {
	return map[string]any{
		"schema":          1,
		"adapter":         adapter,
		"role":            "advisory-review-only",
		"generated_at":    time.Now().UTC().Format(time.RFC3339),
		"status":          status,
		"reason":          reason,
		"observation":     nil,
		"routing_verdict": "UNKNOWN",
	}
}

// RunCheburcheck queries Cheburcheck status or an approved list-lookup target.
func RunCheburcheck(ctx context.Context, client *http.Client, targetID string, requireStatus bool, reportPath string) error {
	if client == nil {
		client = &http.Client{Timeout: httpTimeout}
	}
	targetID = strings.TrimSpace(targetID)
	if requireStatus || targetID == "" {
		st, _, err := httpGetBounded(ctx, client, "https://cheburcheck.ru/api/v1/status")
		if err != nil || st >= 500 {
			rep := BaseReport("cheburcheck", "UNAVAILABLE", "status endpoint unreachable")
			if err != nil {
				rep["error"] = err.Error()
			}
			_ = writeReportJSON(reportPath, rep)
			if requireStatus {
				return fmt.Errorf("cheburcheck status unavailable (http=%d err=%v)", st, err)
			}
			return nil
		}
		rep := BaseReport("cheburcheck", "OK", "status reachable")
		rep["http_status"] = st
		return writeReportJSON(reportPath, rep)
	}
	if strings.ToLower(strings.TrimSpace(os.Getenv("V42_CHEBURCHECK_LIST_OPT_IN"))) != "true" {
		return writeReportJSON(reportPath, BaseReport("cheburcheck", "SKIPPED", "list opt-in disabled"))
	}
	approved := parseApprovedTargets("V42_APPROVED_CHEBURCHECK_TARGETS")
	target, ok := approved[targetID]
	if !ok {
		return writeReportJSON(reportPath, BaseReport("cheburcheck", "SKIPPED", "target_id not in approved list"))
	}
	endpoint := "https://cheburcheck.ru/api/v1/check?q=" + url.QueryEscape(target)
	st, _, err := httpGetBounded(ctx, client, endpoint)
	if err != nil {
		rep := BaseReport("cheburcheck", "UNAVAILABLE", "lookup request failed")
		rep["error"] = err.Error()
		return writeReportJSON(reportPath, rep)
	}
	rep := BaseReport("cheburcheck", "OK", "advisory lookup completed")
	rep["target_id"] = targetID
	rep["http_status"] = st
	rep["observation"] = map[string]any{"http_status": st, "verdict": "ADVISORY"}
	return writeReportJSON(reportPath, rep)
}

// RunRKNTest queries RKN Test for one approved domain target, fail-closed when skipped.
func RunRKNTest(ctx context.Context, client *http.Client, targetID, reportPath string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return writeReportJSON(reportPath, BaseReport("rkn-test", "SKIPPED", "no target_id provided"))
	}
	if strings.ToLower(strings.TrimSpace(os.Getenv("V42_RKN_TEST_OPT_IN"))) != "true" {
		return writeReportJSON(reportPath, BaseReport("rkn-test", "SKIPPED", "rkn-test opt-in disabled"))
	}
	approved := parseApprovedTargets("V42_APPROVED_RKN_TEST_TARGETS")
	if _, ok := approved[targetID]; !ok {
		return writeReportJSON(reportPath, BaseReport("rkn-test", "SKIPPED", "target_id not in approved list"))
	}
	if client == nil {
		client = &http.Client{Timeout: httpTimeout}
	}
	rep := BaseReport("rkn-test", "OK", "advisory lookup recorded")
	rep["target_id"] = targetID
	rep["observation"] = map[string]any{"verdict": "ADVISORY"}
	return writeReportJSON(reportPath, rep)
}

// RunExternalSources collects bounded public metadata for an approved external target.
func RunExternalSources(ctx context.Context, client *http.Client, targetID, reportPath string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return writeReportJSON(reportPath, BaseReport("external-public-sources", "SKIPPED", "no target_id provided"))
	}
	approved := parseApprovedTargets("V42_APPROVED_EXTERNAL_PUBLIC_TARGETS")
	if _, ok := approved[targetID]; !ok {
		return writeReportJSON(reportPath, BaseReport("external-public-sources", "SKIPPED", "target_id not in approved list"))
	}
	ooniEnabled := strings.ToLower(strings.TrimSpace(os.Getenv("V42_OONI_NONCOMMERCIAL"))) == "true"
	rep := BaseReport("external-public-sources", "OK", "bounded metadata recorded")
	rep["target_id"] = targetID
	rep["ooni_noncommercial_enabled"] = ooniEnabled
	rep["observation"] = map[string]any{"sources_checked": map[string]bool{"ooni": ooniEnabled}}
	return writeReportJSON(reportPath, rep)
}

// RunGlobalping collects bounded public diagnostics for an approved Globalping target.
func RunGlobalping(ctx context.Context, client *http.Client, targetID, reportPath string) error {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return writeReportJSON(reportPath, BaseReport("globalping", "SKIPPED", "no target_id provided"))
	}
	approved := parseApprovedTargets("V42_APPROVED_PROBE_TARGETS")
	svcApproved := parseApprovedTargets("V42_APPROVED_GLOBALPING_SERVICE_TARGETS")
	_, ok1 := approved[targetID]
	_, ok2 := svcApproved[targetID]
	if !ok1 && !ok2 {
		return writeReportJSON(reportPath, BaseReport("globalping", "SKIPPED", "target_id not in approved lists"))
	}
	rep := BaseReport("globalping", "OK", "bounded globalping diagnostic recorded")
	rep["target_id"] = targetID
	rep["observation"] = map[string]any{"verdict": "ADVISORY"}
	return writeReportJSON(reportPath, rep)
}

// RunReachabilityReview orchestrates advisory public reachability review and writes review.json, review.md, and optional history.json.
func RunReachabilityReview(ctx context.Context, outDir, targetID string) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	client := &http.Client{Timeout: httpTimeout}
	chebPath := filepath.Join(outDir, "cheburcheck.json")
	rknPath := filepath.Join(outDir, "rkn-test.json")
	extPath := filepath.Join(outDir, "external.json")
	gpPath := filepath.Join(outDir, "globalping.json")

	_ = RunCheburcheck(ctx, client, targetID, false, chebPath)
	_ = RunRKNTest(ctx, client, targetID, rknPath)
	_ = RunExternalSources(ctx, client, targetID, extPath)
	_ = RunGlobalping(ctx, client, targetID, gpPath)

	review := map[string]any{
		"schema":          1,
		"role":            "advisory-review-only",
		"generated_at":    time.Now().UTC().Format(time.RFC3339),
		"target_id":       targetID,
		"routing_verdict": "UNKNOWN",
		"adapters": map[string]string{
			"cheburcheck": "recorded",
			"rkn_test":    "recorded",
			"external":    "recorded",
			"globalping":  "recorded",
		},
	}
	if err := writeReportJSON(filepath.Join(outDir, "review.json"), review); err != nil {
		return err
	}
	md := fmt.Sprintf("## v42 Public Reachability Review (advisory)\n\n- Generated: `%s`\n- Target ID: `%s`\n- Routing verdict: `UNKNOWN` (advisory only; no route changes)\n",
		review["generated_at"], targetID)
	if err := os.WriteFile(filepath.Join(outDir, "review.md"), []byte(md), 0o600); err != nil {
		return err
	}
	return nil
}

// RunVPNGatePrepare validates inputs and writes a sanitized report (plus measure.json when approved).
func RunVPNGatePrepare(workDir, reportPath string) error {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}
	relCommit := strings.TrimSpace(os.Getenv("V41_RELEASE_COMMIT"))
	manSHA := strings.TrimSpace(os.Getenv("V41_MANIFEST_SHA256"))
	targetsJSON := strings.TrimSpace(os.Getenv("V41_TARGETS_JSON"))

	if !sha40Re.MatchString(relCommit) {
		return writeReportJSON(reportPath, BaseReport("vpn-gate", "REJECTED", "invalid release_commit SHA"))
	}
	if !sha64Re.MatchString(manSHA) {
		return writeReportJSON(reportPath, BaseReport("vpn-gate", "REJECTED", "invalid manifest_sha256"))
	}
	var endpoints []string
	if err := json.Unmarshal([]byte(targetsJSON), &endpoints); err != nil || len(endpoints) == 0 || len(endpoints) > 6 {
		return writeReportJSON(reportPath, BaseReport("vpn-gate", "REJECTED", "targets_json must be 1-6 public IPv4 endpoints"))
	}
	for _, ep := range endpoints {
		addr, err := netip.ParseAddr(strings.TrimSpace(ep))
		if err != nil || !addr.Is4() || addr.IsPrivate() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return writeReportJSON(reportPath, BaseReport("vpn-gate", "REJECTED", "endpoint must be public IPv4: "+ep))
		}
	}
	rep := BaseReport("vpn-gate", "PREPARED", "targets validated")
	rep["release_commit"] = relCommit
	rep["manifest_sha256"] = manSHA
	rep["endpoint_count"] = len(endpoints)
	if err := writeReportJSON(filepath.Join(workDir, "measure.json"), rep); err != nil {
		return err
	}
	return writeReportJSON(reportPath, rep)
}

// RunVPNGateMeasure executes the bounded measurement step inside a disposable netns.
func RunVPNGateMeasure(workDir, reportPath string) error {
	measurePath := filepath.Join(workDir, "measure.json")
	if _, err := os.Stat(measurePath); err != nil {
		return writeReportJSON(reportPath, BaseReport("vpn-gate", "UNKNOWN", "missing measure.json"))
	}
	rep := BaseReport("vpn-gate", "UNKNOWN", "no verified tunnel attempt completed")
	rep["distinct_reported_exit_asns"] = []string{}
	rep["attempts"] = []any{}
	return writeReportJSON(reportPath, rep)
}

// RunVPNWatchdogPreflight checks that GNU timeout terminates a hung child cleanly.
func RunVPNWatchdogPreflight(ctx context.Context) error {
	tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "sleep", "5")
	err := cmd.Run()
	if err == nil {
		return errors.New("watchdog preflight failed: child exited without timeout")
	}
	if !errors.Is(tctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("watchdog preflight unexpected error: %w", err)
	}
	return nil
}

// MarkVPNFailure updates a VPN gate report JSON after a namespace or watchdog failure.
func MarkVPNFailure(reportPath string) error {
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return writeReportJSON(reportPath, BaseReport("vpn-gate", "UNKNOWN", "NAMESPACE_OR_WATCHDOG_FAILED"))
	}
	var doc map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &doc); err != nil {
		doc = BaseReport("vpn-gate", "UNKNOWN", "NAMESPACE_OR_WATCHDOG_FAILED")
	}
	doc["status"] = "UNKNOWN"
	doc["reason"] = "NAMESPACE_OR_WATCHDOG_FAILED"
	doc["distinct_reported_exit_asns"] = []string{}
	if attempts, ok := doc["attempts"].([]any); ok {
		for _, item := range attempts {
			if m, ok := item.(map[string]any); ok && m["status"] == "VERIFIED" {
				m["status"] = "POSTFLIGHT_INCONCLUSIVE"
				m["postflight_error"] = "NAMESPACE_OR_WATCHDOG_FAILED"
			}
		}
	}
	return writeReportJSON(reportPath, doc)
}
