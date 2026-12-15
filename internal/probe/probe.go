package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// RunVPNGatePrepare validates targets, verifies the pinned immutable release snapshot,
// discovers bounded public OpenVPN profiles, and writes workDir/measure.json when ready.
func RunVPNGatePrepare(workDir, reportPath string) error {
	return RunVPNGatePrepareWithDeps(context.Background(), workDir, reportPath, nil)
}

// RunVPNGateMeasure executes bounded isolated VPN exact-target measurements inside a disposable netns.
func RunVPNGateMeasure(workDir, reportPath string) error {
	return RunVPNGateMeasureWithDeps(context.Background(), workDir, reportPath, nil)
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
