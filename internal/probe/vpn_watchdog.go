package probe

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const (
	MaxProbeTimeout       = 5 * time.Second
	MaxCollectionBudget   = 300 * time.Second
	DefaultAttemptTimeout = 60 * time.Second
	DefaultKillAfter      = 1 * time.Second
	DefaultOuterBound     = 8 * time.Second
)

var isolatedNamespaceRe = regexp.MustCompile(`^v41-vpn-[A-Za-z0-9]{8}$`)

// WatchdogConfig defines strict timing bounds for VPN preflight and isolated attempts.
type WatchdogConfig struct {
	AttemptTimeout   time.Duration `json:"attempt_timeout"`
	KillAfter        time.Duration `json:"kill_after"`
	CollectionBudget time.Duration `json:"collection_budget"`
	ProbeTimeout     time.Duration `json:"probe_timeout"`
	OuterSafetyBound time.Duration `json:"outer_safety_bound"`
}

// DefaultWatchdogConfig returns the standard bounded v42 watchdog configuration.
func DefaultWatchdogConfig() WatchdogConfig {
	return WatchdogConfig{
		AttemptTimeout:   DefaultAttemptTimeout,
		KillAfter:        DefaultKillAfter,
		CollectionBudget: MaxCollectionBudget,
		ProbeTimeout:     MaxProbeTimeout,
		OuterSafetyBound: DefaultAttemptTimeout + 10*time.Second,
	}
}

// ValidateWatchdogConfig enforces strict positive bounds and invariants.
func ValidateWatchdogConfig(cfg WatchdogConfig) error {
	if cfg.ProbeTimeout <= 0 || cfg.ProbeTimeout > MaxProbeTimeout {
		return fmt.Errorf("probe_timeout must be in (0, %s], got %s", MaxProbeTimeout, cfg.ProbeTimeout)
	}
	if cfg.AttemptTimeout <= 0 {
		return fmt.Errorf("attempt_timeout must be positive, got %s", cfg.AttemptTimeout)
	}
	if cfg.KillAfter <= 0 {
		return fmt.Errorf("kill_after must be positive, got %s", cfg.KillAfter)
	}
	if cfg.CollectionBudget <= 0 || cfg.CollectionBudget > MaxCollectionBudget {
		return fmt.Errorf("collection_budget must be in (0, %s], got %s", MaxCollectionBudget, cfg.CollectionBudget)
	}
	if cfg.OuterSafetyBound <= cfg.AttemptTimeout {
		return fmt.Errorf("outer_safety_bound (%s) must exceed attempt_timeout (%s)", cfg.OuterSafetyBound, cfg.AttemptTimeout)
	}
	return nil
}

// WatchdogSelfTestResult models the deterministic result of a timeout/kill-after process-tree check
// (mirroring v41_vpn_watchdog_preflight.py without requiring real sudo/sleep in isolated tests).
type WatchdogSelfTestResult struct {
	ParentPID           int   `json:"parent_pid"`
	ChildPID            int   `json:"child_pid"`
	ParentPGID          int   `json:"parent_pgid"`
	ChildPGID           int   `json:"child_pgid"`
	ParentSID           int   `json:"parent_sid"`
	ChildSID            int   `json:"child_sid"`
	TermSignalSent      bool  `json:"term_signal_sent"`
	KillSignalSent      bool  `json:"kill_signal_sent"`
	ExitCode            int   `json:"exit_code"`
	RemainingActivePIDs []int `json:"remaining_active_pids,omitempty"`
	ElapsedMs           int64 `json:"elapsed_ms"`
	OuterBoundMs        int64 `json:"outer_bound_ms"`
}

// PreflightEnvironment captures the isolation and watchdog environment invariants to verify.
type PreflightEnvironment struct {
	IsolatedNamespace      string                  `json:"isolated_namespace"`
	NamespaceInode         uint64                  `json:"namespace_inode"`
	NamedNamespaceInode    uint64                  `json:"named_namespace_inode"`
	HostInitNamespaceInode uint64                  `json:"host_init_namespace_inode"`
	PrivilegedInNamespace  bool                    `json:"privileged_in_namespace"`
	HasTimeoutTool         bool                    `json:"has_timeout_tool"`
	HasKillTool            bool                    `json:"has_kill_tool"`
	WatchdogSelfTest       *WatchdogSelfTestResult `json:"watchdog_self_test"`
}

// WatchdogPreflightReport is the fail-closed result of evaluating preflight and watchdog invariants.
type WatchdogPreflightReport struct {
	Passed                 bool     `json:"passed"`
	Status                 string   `json:"status"`
	Reason                 string   `json:"reason"`
	Violations             []string `json:"violations"`
	DescendantsTerminated  bool     `json:"descendants_terminated"`
	NamespaceIsolated      bool     `json:"namespace_isolated"`
	TargetNegativeEvidence bool     `json:"target_negative_evidence"`
}

// EvaluateWatchdogPreflight verifies all watchdog and namespace isolation invariants.
// Any violation produces a strict fail-closed FAILED report.
func EvaluateWatchdogPreflight(cfg WatchdogConfig, env PreflightEnvironment) WatchdogPreflightReport {
	var violations []string
	if err := ValidateWatchdogConfig(cfg); err != nil {
		violations = append(violations, "INVALID_WATCHDOG_CONFIG: "+err.Error())
	}

	nsIsolated := true
	if !env.PrivilegedInNamespace {
		nsIsolated = false
		violations = append(violations, "NAMESPACE_NOT_PRIVILEGED")
	}
	if !isolatedNamespaceRe.MatchString(env.IsolatedNamespace) {
		nsIsolated = false
		violations = append(violations, "INVALID_ISOLATED_NAMESPACE_NAME")
	}
	if env.NamespaceInode == 0 || env.NamedNamespaceInode == 0 || env.HostInitNamespaceInode == 0 {
		nsIsolated = false
		violations = append(violations, "MISSING_NAMESPACE_INODE")
	} else {
		if env.NamespaceInode != env.NamedNamespaceInode {
			nsIsolated = false
			violations = append(violations, "NAMESPACE_MISMATCH_WITH_NAMED_NETNS")
		}
		if env.NamespaceInode == env.HostInitNamespaceInode {
			nsIsolated = false
			violations = append(violations, "REFUSING_HOST_NETWORK_NAMESPACE")
		}
	}

	if !env.HasTimeoutTool || !env.HasKillTool {
		violations = append(violations, "MISSING_WATCHDOG_TOOLS")
	}

	descTerminated := false
	st := env.WatchdogSelfTest
	if st == nil {
		violations = append(violations, "MISSING_WATCHDOG_SELF_TEST")
	} else {
		if st.ParentPID <= 1 || st.ChildPID <= 1 || st.ParentPID == st.ChildPID {
			violations = append(violations, "INVALID_SELF_TEST_PIDS")
		}
		if st.ParentPGID <= 1 || st.ParentPGID != st.ChildPGID || st.ParentSID != st.ChildSID {
			violations = append(violations, "DESCENDANT_ESCAPED_PROCESS_GROUP_OR_SESSION")
		}
		if st.OuterBoundMs <= 0 || st.ElapsedMs > st.OuterBoundMs {
			violations = append(violations, "WATCHDOG_EXCEEDED_OUTER_SAFETY_BOUND")
		}
		if len(st.RemainingActivePIDs) > 0 {
			violations = append(violations, "DESCENDANT_PROCESSES_STILL_ACTIVE")
		} else {
			descTerminated = true
		}
		validExit := st.ExitCode == 124 || st.ExitCode == -9 || st.ExitCode == 137
		if !validExit || !st.TermSignalSent || !st.KillSignalSent {
			violations = append(violations, "WATCHDOG_TERM_KILL_SEQUENCE_INCOMPLETE")
		}
	}

	if len(violations) > 0 {
		return WatchdogPreflightReport{
			Passed:                 false,
			Status:                 "FAILED",
			Reason:                 violations[0],
			Violations:             violations,
			DescendantsTerminated:  descTerminated,
			NamespaceIsolated:      nsIsolated,
			TargetNegativeEvidence: false,
		}
	}
	return WatchdogPreflightReport{
		Passed:                 true,
		Status:                 "PASS",
		Reason:                 "WATCHDOG_AND_NAMESPACE_ISOLATION_VERIFIED",
		Violations:             []string{},
		DescendantsTerminated:  true,
		NamespaceIsolated:      true,
		TargetNegativeEvidence: false,
	}
}

// WatchdogRunResult records the outcome of a watchdog-guarded execution.
type WatchdogRunResult struct {
	Completed       bool          `json:"completed"`
	TimedOut        bool          `json:"timed_out"`
	Canceled        bool          `json:"canceled"`
	CleanupExecuted bool          `json:"cleanup_executed"`
	Err             error         `json:"-"`
	CleanupErr      error         `json:"-"`
	Duration        time.Duration `json:"duration"`
}

// RunWithWatchdog executes fn under cfg.AttemptTimeout and guarantees onCleanup runs
// on timeout, context cancellation, or error.
func RunWithWatchdog(
	ctx context.Context,
	cfg WatchdogConfig,
	fn func(context.Context) error,
	onCleanup func() error,
) WatchdogRunResult {
	if err := ValidateWatchdogConfig(cfg); err != nil {
		return WatchdogRunResult{Err: err}
	}
	if fn == nil {
		return WatchdogRunResult{Err: errors.New("watchdog target function is nil")}
	}

	start := time.Now()
	tctx, cancel := context.WithTimeout(ctx, cfg.AttemptTimeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- fn(tctx)
	}()

	var res WatchdogRunResult
	select {
	case err := <-done:
		res.Duration = time.Since(start)
		if err != nil {
			res.Err = err
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(tctx.Err(), context.DeadlineExceeded) {
				res.TimedOut = true
			} else if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				res.Canceled = true
			}
		} else {
			res.Completed = true
		}
	case <-tctx.Done():
		res.Duration = time.Since(start)
		if errors.Is(tctx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
			res.Err = context.DeadlineExceeded
		} else {
			res.Canceled = true
			res.Err = ctx.Err()
		}
	}

	if (!res.Completed || res.Err != nil) && onCleanup != nil {
		res.CleanupExecuted = true
		res.CleanupErr = onCleanup()
	}
	return res
}
