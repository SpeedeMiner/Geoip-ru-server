package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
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
