package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/probe/vpn"
)

const (
	maxProbeBodyBytes = 1024 * 1024
	httpTimeout       = 15 * time.Second
)

var (
	sha40Re           = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha64Re           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	exactTargetIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	exactTargetHostRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	countryCodeRe     = regexp.MustCompile(`^[A-Z]{2}$`)
)

func writeReportJSON(path string, doc map[string]any) error {
	if path == "" {
		return fmt.Errorf("report path is required")
	}
	return fileutil.WriteJSONAtomic(path, doc, 0o600)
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
	return vpn.RunVPNGatePrepare(workDir, reportPath)
}

// RunVPNGateMeasure executes bounded isolated VPN exact-target measurements inside a disposable netns.
func RunVPNGateMeasure(workDir, reportPath string) error {
	return vpn.RunVPNGateMeasure(workDir, reportPath)
}

// RunVPNWatchdogPreflight checks that GNU timeout terminates a hung child cleanly.
func RunVPNWatchdogPreflight(ctx context.Context) error {
	return vpn.RunVPNWatchdogPreflight(ctx)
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

// SnapshotPin is retained as a compatibility alias for reachability correlation APIs.
type SnapshotPin = vpn.SnapshotPin

// ValidateSnapshotPin validates immutable lowercase hex pins.
func ValidateSnapshotPin(pin SnapshotPin) error { return vpn.ValidateSnapshotPin(pin) }

// IsUnavailableProbeStatus identifies statuses that cannot serve as negative evidence.
func IsUnavailableProbeStatus(status string) bool { return vpn.IsUnavailableProbeStatus(status) }

const ApprovedProbePort = vpn.ApprovedProbePort

func ParsePublicIPv4(raw string) (netip.Addr, error) { return vpn.ParsePublicIPv4(raw) }
func DecodeStrictJSON(raw []byte, dst any) error     { return vpn.DecodeStrictJSON(raw, dst) }

func writeCanonicalProbeJSON(v any, w io.Writer) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}
