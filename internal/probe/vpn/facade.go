package vpn

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
)

var (
	sha40Re = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func writeVPNReportJSON(path string, doc map[string]any) error {
	if path == "" {
		return fmt.Errorf("report path is required")
	}
	return fileutil.WriteJSONAtomic(path, doc, 0o600)
}

// RunVPNGatePrepare validates and prepares the bounded exact-target VPN measurement.
func RunVPNGatePrepare(workDir, reportPath string) error {
	return RunVPNGatePrepareWithDeps(context.Background(), workDir, reportPath, nil)
}

// RunVPNGateMeasure runs the bounded exact-target VPN measurement.
func RunVPNGateMeasure(workDir, reportPath string) error {
	return RunVPNGateMeasureWithDeps(context.Background(), workDir, reportPath, nil)
}

// RunVPNWatchdogPreflight checks that a timed child is terminated.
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
