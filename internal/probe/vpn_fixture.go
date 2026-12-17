package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	VPNGateDryRunFixtureSchema        = "v42-vpn-exact-probe-fixture-v1"
	VPNWatchdogPreflightFixtureSchema = "v42-vpn-watchdog-preflight-fixture-v1"
)

type fixtureWatchdogConfig struct {
	AttemptTimeoutMs   int64 `json:"attempt_timeout_ms"`
	KillAfterMs        int64 `json:"kill_after_ms"`
	CollectionBudgetMs int64 `json:"collection_budget_ms"`
	ProbeTimeoutMs     int64 `json:"probe_timeout_ms"`
	OuterSafetyBoundMs int64 `json:"outer_safety_bound_ms"`
}

func (f fixtureWatchdogConfig) toWatchdogConfig() WatchdogConfig {
	return WatchdogConfig{
		AttemptTimeout:   time.Duration(f.AttemptTimeoutMs) * time.Millisecond,
		KillAfter:        time.Duration(f.KillAfterMs) * time.Millisecond,
		CollectionBudget: time.Duration(f.CollectionBudgetMs) * time.Millisecond,
		ProbeTimeout:     time.Duration(f.ProbeTimeoutMs) * time.Millisecond,
		OuterSafetyBound: time.Duration(f.OuterSafetyBoundMs) * time.Millisecond,
	}
}

type fixtureAttemptSimulation struct {
	Profile             TunnelProfileSpec            `json:"profile"`
	FirewallSetupErr    string                       `json:"firewall_setup_err,omitempty"`
	FirewallRestoreErr  string                       `json:"firewall_restore_err,omitempty"`
	TunnelStartErr      string                       `json:"tunnel_start_err,omitempty"`
	TunnelStopErr       string                       `json:"tunnel_stop_err,omitempty"`
	CleanupArtifactsErr string                       `json:"cleanup_artifacts_err,omitempty"`
	PreflightSamples    []ExitMetadataSample         `json:"preflight_samples"`
	PreflightControl    int                          `json:"preflight_control_http"`
	PostflightSamples   []ExitMetadataSample         `json:"postflight_samples"`
	PostflightControl   int                          `json:"postflight_control_http"`
	RoutesBefore        map[string]bool              `json:"routes_before,omitempty"`
	RoutesAfter         map[string]bool              `json:"routes_after,omitempty"`
	Observations        map[string]TargetObservation `json:"observations,omitempty"`
}

type vpnGateFixtureSpec struct {
	Schema          string                     `json:"schema"`
	Snapshot        SnapshotPin                `json:"snapshot"`
	ApprovedTargets []ExactTarget              `json:"approved_targets"`
	Targets         []ExactTarget              `json:"targets"`
	MembershipByIP  map[string]string          `json:"membership_by_ip,omitempty"`
	HostBaseline    *HostBaselineIdentity      `json:"host_baseline"`
	ExpectedCountry string                     `json:"expected_country,omitempty"`
	MaxAttempts     int                        `json:"max_attempts"`
	Watchdog        fixtureWatchdogConfig      `json:"watchdog"`
	PreflightEnv    PreflightEnvironment       `json:"preflight_env"`
	Attempts        []fixtureAttemptSimulation `json:"attempts"`
}

type fixtureLifecycle struct {
	sim             fixtureAttemptSimulation
	expectedCountry string
}

func (f *fixtureLifecycle) SetupFirewall(relay string, port int, proto string) error {
	if f.sim.FirewallSetupErr != "" {
		return fmt.Errorf("%s", f.sim.FirewallSetupErr)
	}
	return nil
}

func (f *fixtureLifecycle) RestoreFirewall() error {
	if f.sim.FirewallRestoreErr != "" {
		return fmt.Errorf("%s", f.sim.FirewallRestoreErr)
	}
	return nil
}

func (f *fixtureLifecycle) StartTunnel(profileID string) error {
	if f.sim.TunnelStartErr != "" {
		return fmt.Errorf("%s", f.sim.TunnelStartErr)
	}
	return nil
}

func (f *fixtureLifecycle) StopTunnel() error {
	if f.sim.TunnelStopErr != "" {
		return fmt.Errorf("%s", f.sim.TunnelStopErr)
	}
	return nil
}

func (f *fixtureLifecycle) RouteViaTunnel(ip string) (bool, error) {
	if f.sim.RoutesBefore != nil {
		if v, ok := f.sim.RoutesBefore[ip]; ok {
			// Consume one check if RoutesAfter also exists; otherwise return RoutesBefore.
			if f.sim.RoutesAfter != nil {
				delete(f.sim.RoutesBefore, ip)
			}
			return v, nil
		}
	}
	if f.sim.RoutesAfter != nil {
		if v, ok := f.sim.RoutesAfter[ip]; ok {
			return v, nil
		}
	}
	return true, nil
}

func (f *fixtureLifecycle) CheckExit(ctx context.Context, phase string) (ExitIdentity, string, error) {
	if phase == "postflight" {
		return VerifyExitIdentity(f.sim.PostflightSamples, f.sim.PostflightControl, f.expectedCountry, DefaultMinExitAgreement)
	}
	return VerifyExitIdentity(f.sim.PreflightSamples, f.sim.PreflightControl, f.expectedCountry, DefaultMinExitAgreement)
}

func (f *fixtureLifecycle) MeasureTarget(ctx context.Context, target ExactTarget, timeout time.Duration) (TargetObservation, error) {
	if obs, ok := f.sim.Observations[target.ID]; ok {
		cp := obs.Clone()
		cp.ID = target.ID
		cp.IP = target.IP
		cp.Prefix = target.Prefix
		cp.Domain = target.Domain
		cp.Port = target.Port
		cp.GeoIPCategory = target.GeoIPCategory
		if cp.IPv6Transport == "" {
			cp.IPv6Transport = "NOT_TESTED"
		}
		if cp.DNS == "" {
			cp.DNS = "NOT_TESTED"
		}
		if cp.TLS == "" {
			cp.TLS = "NOT_TESTED"
		}
		if cp.HTTP == "" {
			cp.HTTP = "NOT_TESTED"
		}
		return cp, nil
	}
	obs := NewTargetObservation(target)
	obs.TCP = "PROBE_ERROR"
	obs.Errors["measure"] = "NO_FIXTURE_OBSERVATION"
	obs.Unavailable = true
	return obs, nil
}

func (f *fixtureLifecycle) CleanupArtifacts() error {
	if f.sim.CleanupArtifactsErr != "" {
		return fmt.Errorf("%s", f.sim.CleanupArtifactsErr)
	}
	return nil
}

func writeCanonicalProbeJSON(v any, w io.Writer) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// RunVPNGateDryRunFixture executes the full 4I.6A pipeline (exact-target inventory,
// watchdog/namespace preflight, isolated tunnel/exit identity & cleanup simulation)
// strictly in-memory against a local fixture JSON file and writes canonical LF JSON to stdout.
// Zero network calls, zero host modifications, zero filesystem writes.
func RunVPNGateDryRunFixture(fixturePath string, stdout io.Writer) error {
	if fixturePath == "" {
		return fmt.Errorf("fixture path is required")
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return err
	}
	var spec vpnGateFixtureSpec
	if err := DecodeStrictJSON(raw, &spec); err != nil {
		return fmt.Errorf("invalid vpn-gate fixture: %w", err)
	}
	if spec.Schema != VPNGateDryRunFixtureSchema {
		return fmt.Errorf("unexpected fixture schema %q (expected %q)", spec.Schema, VPNGateDryRunFixtureSchema)
	}

	wdCfg := spec.Watchdog.toWatchdogConfig()
	preflight := EvaluateWatchdogPreflight(wdCfg, spec.PreflightEnv)

	inv, invErr := BuildExactTargetInventory(spec.Snapshot, spec.Targets, spec.ApprovedTargets, spec.MembershipByIP)
	if invErr != nil {
		out := map[string]any{
			"schema":              "v42-vpn-exact-probe-dry-run-result-v1",
			"classification":      "PUBLIC_DIAGNOSTIC_ONLY",
			"dry_run":             true,
			"automatic_admission": false,
			"routing_verdict":     "UNKNOWN",
			"status":              "REJECTED",
			"reason":              invErr.Error(),
			"watchdog_preflight":  preflight,
		}
		return writeCanonicalProbeJSON(out, stdout)
	}

	if !preflight.Passed {
		out := map[string]any{
			"schema":              "v42-vpn-exact-probe-dry-run-result-v1",
			"classification":      "PUBLIC_DIAGNOSTIC_ONLY",
			"dry_run":             true,
			"automatic_admission": false,
			"routing_verdict":     "UNKNOWN",
			"status":              "FAILED",
			"reason":              preflight.Reason,
			"inventory":           inv,
			"watchdog_preflight":  preflight,
		}
		return writeCanonicalProbeJSON(out, stdout)
	}

	expectedCountry := spec.ExpectedCountry
	if expectedCountry == "" {
		expectedCountry = DefaultExpectedCountry
	}
	profiles := make([]TunnelProfileSpec, 0, len(spec.Attempts))
	for _, a := range spec.Attempts {
		profiles = append(profiles, a.Profile)
	}

	fixedNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	series, err := ExecuteIsolatedSeries(
		context.Background(),
		profiles,
		spec.MaxAttempts,
		inv,
		spec.ApprovedTargets,
		spec.HostBaseline,
		expectedCountry,
		wdCfg,
		func(attempt int, _ TunnelProfileSpec) TunnelLifecycle {
			sim := spec.Attempts[attempt-1]
			// Clone route maps so each run is isolated
			rb := make(map[string]bool, len(sim.RoutesBefore))
			for k, v := range sim.RoutesBefore {
				rb[k] = v
			}
			ra := make(map[string]bool, len(sim.RoutesAfter))
			for k, v := range sim.RoutesAfter {
				ra[k] = v
			}
			sim.RoutesBefore = rb
			sim.RoutesAfter = ra
			return &fixtureLifecycle{sim: sim, expectedCountry: expectedCountry}
		},
		func() time.Time { return fixedNow },
	)
	if err != nil {
		return err
	}

	out := map[string]any{
		"schema":              "v42-vpn-exact-probe-dry-run-result-v1",
		"classification":      "PUBLIC_DIAGNOSTIC_ONLY",
		"dry_run":             true,
		"automatic_admission": false,
		"routing_verdict":     "UNKNOWN",
		"status":              series.Status,
		"reason":              series.Reason,
		"inventory":           inv,
		"watchdog_preflight":  preflight,
		"series":              series,
	}
	return writeCanonicalProbeJSON(out, stdout)
}

type vpnWatchdogPreflightFixtureSpec struct {
	Schema       string                `json:"schema"`
	Watchdog     fixtureWatchdogConfig `json:"watchdog"`
	PreflightEnv PreflightEnvironment  `json:"preflight_env"`
}

// RunVPNWatchdogPreflightDryRunFixture evaluates watchdog and namespace isolation invariants
// from a local fixture JSON file and writes canonical LF JSON to stdout without spawning processes.
func RunVPNWatchdogPreflightDryRunFixture(fixturePath string, stdout io.Writer) error {
	if fixturePath == "" {
		return fmt.Errorf("fixture path is required")
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return err
	}
	var spec vpnWatchdogPreflightFixtureSpec
	if err := DecodeStrictJSON(raw, &spec); err != nil {
		return fmt.Errorf("invalid watchdog preflight fixture: %w", err)
	}
	if spec.Schema != VPNWatchdogPreflightFixtureSchema {
		return fmt.Errorf("unexpected fixture schema %q (expected %q)", spec.Schema, VPNWatchdogPreflightFixtureSchema)
	}
	report := EvaluateWatchdogPreflight(spec.Watchdog.toWatchdogConfig(), spec.PreflightEnv)
	out := map[string]any{
		"schema":              "v42-vpn-watchdog-preflight-dry-run-result-v1",
		"classification":      "PUBLIC_DIAGNOSTIC_ONLY",
		"dry_run":             true,
		"automatic_admission": false,
		"routing_verdict":     "UNKNOWN",
		"preflight":           report,
	}
	return writeCanonicalProbeJSON(out, stdout)
}
