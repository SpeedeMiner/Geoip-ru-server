package probe

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	TargetExitASNs = 3
	MaxAttempts    = 6
)

// TargetObservation stores one isolated exact-target measurement row.
type TargetObservation struct {
	ID               string            `json:"id"`
	IP               string            `json:"ip"`
	Prefix           string            `json:"prefix"`
	Domain           string            `json:"domain,omitempty"`
	Port             int               `json:"port"`
	GeoIPCategory    string            `json:"geoip_category,omitempty"`
	DNS              string            `json:"dns"`
	TCP              string            `json:"tcp"`
	TLS              string            `json:"tls"`
	HTTP             string            `json:"http"`
	DNSA             []string          `json:"dns_a"`
	DNSAAAA          []string          `json:"dns_aaaa"`
	DNSMatchesTarget *bool             `json:"dns_matches_target"`
	HTTPStatus       *int              `json:"http_status"`
	Errors           map[string]string `json:"errors"`
	IPv6Transport    string            `json:"ipv6_transport"`
	Unavailable      bool              `json:"unavailable"`
}

// NewTargetObservation initializes a fresh, unshared observation row for one target.
func NewTargetObservation(t ExactTarget) TargetObservation {
	return TargetObservation{
		ID:            t.ID,
		IP:            t.IP,
		Prefix:        t.Prefix,
		Domain:        t.Domain,
		Port:          t.Port,
		GeoIPCategory: t.GeoIPCategory,
		DNS:           "NOT_TESTED",
		TCP:           "NOT_TESTED",
		TLS:           "NOT_TESTED",
		HTTP:          "NOT_TESTED",
		DNSA:          []string{},
		DNSAAAA:       []string{},
		Errors:        map[string]string{},
		IPv6Transport: "NOT_TESTED",
	}
}

// Clone returns a deep copy so observations cannot leak mutable state across targets or runs.
func (o TargetObservation) Clone() TargetObservation {
	cp := o
	cp.DNSA = append([]string{}, o.DNSA...)
	cp.DNSAAAA = append([]string{}, o.DNSAAAA...)
	if o.DNSMatchesTarget != nil {
		v := *o.DNSMatchesTarget
		cp.DNSMatchesTarget = &v
	}
	if o.HTTPStatus != nil {
		v := *o.HTTPStatus
		cp.HTTPStatus = &v
	}
	cp.Errors = make(map[string]string, len(o.Errors))
	for k, v := range o.Errors {
		cp.Errors[k] = v
	}
	return cp
}

// CompleteObservation enforces that all requested protocol stages finished cleanly
// (exact Go counterpart to v41_vpn_gate.py complete_observation).
func CompleteObservation(obs TargetObservation, target ExactTarget) bool {
	if obs.ID != target.ID || obs.IP != target.IP || obs.Prefix != target.Prefix ||
		obs.Domain != target.Domain || obs.Port != target.Port {
		return false
	}
	if len(obs.Errors) != 0 || obs.IPv6Transport != "NOT_TESTED" {
		return false
	}
	if obs.TCP != "TCP_OK" && obs.TCP != "TCP_TIMEOUT" {
		return false
	}
	if target.Domain == "" {
		return obs.DNS == "NOT_TESTED" && obs.TLS == "NOT_TESTED" &&
			obs.HTTP == "NOT_TESTED" && obs.HTTPStatus == nil
	}
	if obs.DNS != "DNS_ANSWER" && obs.DNS != "DNS_NO_ANSWER" {
		return false
	}
	if obs.TCP == "TCP_TIMEOUT" {
		return obs.TLS == "NOT_TESTED" && obs.HTTP == "NOT_TESTED" && obs.HTTPStatus == nil
	}
	if obs.TLS != "TLS_OK" || obs.HTTPStatus == nil || *obs.HTTPStatus < 100 || *obs.HTTPStatus > 599 {
		return false
	}
	expectedHTTP := "HTTP_OK"
	if *obs.HTTPStatus >= 300 && *obs.HTTPStatus < 400 {
		expectedHTTP = "REDIRECT_REJECTED"
	}
	return obs.HTTP == expectedHTTP
}

// SanitizeOpenVPNMarkers preserves only fixed diagnostic categories from OpenVPN output,
// never raw log lines, credentials, or remote identifiers.
func SanitizeOpenVPNMarkers(raw []byte) []string {
	if len(raw) > 65536 {
		raw = raw[len(raw)-65536:]
	}
	text := string(raw)
	markers := map[string]string{
		"Initialization Sequence Completed": "TUN_INITIALIZED",
		"VERIFY ERROR":                      "CERTIFICATE_REJECTED",
		"AUTH_FAILED":                       "AUTH_REJECTED",
		"TLS Error":                         "TLS_ERROR",
		"Connection reset":                  "TRANSPORT_RESET",
		"SIGTERM":                           "TERMINATED",
	}
	found := make(map[string]struct{})
	for needle, label := range markers {
		if strings.Contains(text, needle) {
			found[label] = struct{}{}
		}
	}
	out := make([]string, 0, len(found))
	for label := range found {
		out = append(out, label)
	}
	sort.Strings(out)
	return out
}

// TunnelLifecycle abstracts all tunnel, firewall, route, exit-check, measurement,
// and cleanup operations so 4I.6A runs strictly isolated (mock/in-memory) in tests and dry-run.
type TunnelLifecycle interface {
	SetupFirewall(relay string, port int, proto string) error
	RestoreFirewall() error
	StartTunnel(profileID string) error
	StopTunnel() error
	RouteViaTunnel(ip string) (bool, error)
	CheckExit(ctx context.Context, phase string) (ExitIdentity, string, error)
	MeasureTarget(ctx context.Context, target ExactTarget, timeout time.Duration) (TargetObservation, error)
	CleanupArtifacts() error
}

// TunnelProfileSpec describes a bounded, sanitized tunnel attempt profile.
type TunnelProfileSpec struct {
	ID       string `json:"id"`
	Catalog  string `json:"catalog"`
	RelayIP  string `json:"relay_ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "udp" or "tcp"
}

// IsolatedAttemptRequest bundles all inputs for one isolated VPN attempt.
type IsolatedAttemptRequest struct {
	AttemptNumber   int
	Profile         TunnelProfileSpec
	Targets         []ExactTarget
	Approved        []ExactTarget
	HostBaseline    *HostBaselineIdentity
	ExpectedCountry string
	Watchdog        WatchdogConfig
	SeenExitIPs     map[string]struct{}
	SeenExitASNs    map[uint32]struct{}
}

// CleanupRecord records deterministic teardown steps and verifies zero residual state.
type CleanupRecord struct {
	StepsExecuted    []string `json:"steps_executed"`
	TunnelStopped    bool     `json:"tunnel_stopped"`
	FirewallRestored bool     `json:"firewall_restored"`
	ArtifactsCleaned bool     `json:"artifacts_cleaned"`
	ResidualState    bool     `json:"residual_state"`
	Errors           []string `json:"errors"`
}

// IsolatedAttemptResult is the complete, deterministic outcome of one isolated attempt.
type IsolatedAttemptResult struct {
	Attempt                int                   `json:"attempt"`
	ProfileID              string                `json:"profile_id"`
	Catalog                string                `json:"catalog"`
	Status                 string                `json:"status"`
	Reason                 string                `json:"reason"`
	Verified               bool                  `json:"verified"`
	AbortRun               bool                  `json:"abort_run"`
	ExitIP                 string                `json:"exit_ip,omitempty"`
	ReportedASN            uint32                `json:"reported_asn,omitempty"`
	Preflight              *ExitIdentity         `json:"preflight,omitempty"`
	Postflight             *ExitIdentity         `json:"postflight,omitempty"`
	IdentityVerdict        TunnelIdentityVerdict `json:"identity_verdict"`
	Targets                []TargetObservation   `json:"targets"`
	Cleanup                CleanupRecord         `json:"cleanup"`
	TimedOut               bool                  `json:"timed_out"`
	Canceled               bool                  `json:"canceled"`
	TargetNegativeEvidence bool                  `json:"target_negative_evidence"`
}

// ExecuteIsolatedAttempt runs a single VPN measurement attempt with guaranteed
// reverse-order teardown (StopTunnel -> RestoreFirewall -> CleanupArtifacts)
// even on error, timeout, or context cancellation, and strict per-target route isolation.
func ExecuteIsolatedAttempt(
	ctx context.Context,
	req IsolatedAttemptRequest,
	lc TunnelLifecycle,
) (res IsolatedAttemptResult) {
	res = IsolatedAttemptResult{
		Attempt:                req.AttemptNumber,
		ProfileID:              req.Profile.ID,
		Catalog:                req.Profile.Catalog,
		Status:                 "PROBE_ERROR",
		Reason:                 "UNINITIALIZED",
		Targets:                make([]TargetObservation, 0, len(req.Targets)),
		Cleanup:                CleanupRecord{StepsExecuted: []string{}, Errors: []string{}},
		TargetNegativeEvidence: false,
	}
	for _, t := range req.Targets {
		res.Targets = append(res.Targets, NewTargetObservation(t))
	}

	if lc == nil {
		res.Status = "REJECTED"
		res.Reason = "LIFECYCLE_NIL"
		return res
	}
	if err := ValidateWatchdogConfig(req.Watchdog); err != nil {
		res.Status = "REJECTED"
		res.Reason = "INVALID_WATCHDOG_CONFIG"
		return res
	}
	authorized, err := AuthorizeExactTargets(req.Targets, req.Approved)
	if err != nil {
		res.Status = "REJECTED"
		res.Reason = "TARGETS_NOT_AUTHORIZED"
		return res
	}
	if _, err := ParsePublicIPv4(req.Profile.RelayIP); err != nil {
		res.Status = "REJECTED"
		res.Reason = "INVALID_RELAY_IP"
		return res
	}
	if req.Profile.Port < 1 || req.Profile.Port > 65535 || (req.Profile.Protocol != "udp" && req.Profile.Protocol != "tcp") {
		res.Status = "REJECTED"
		res.Reason = "INVALID_RELAY_TRANSPORT"
		return res
	}

	tctx, cancel := context.WithTimeout(ctx, req.Watchdog.AttemptTimeout)
	defer cancel()

	var firewallInstalled bool
	var tunnelStarted bool

	// Deterministic reverse-order teardown guaranteed on every exit path.
	// Tunnel MUST stop before firewall is restored so direct egress stays blocked.
	defer func() {
		if tunnelStarted {
			res.Cleanup.StepsExecuted = append(res.Cleanup.StepsExecuted, "stop_tunnel")
			if err := lc.StopTunnel(); err != nil {
				res.Cleanup.Errors = append(res.Cleanup.Errors, "stop_tunnel: "+err.Error())
				res.Cleanup.ResidualState = true
				res.AbortRun = true
			} else {
				res.Cleanup.TunnelStopped = true
			}
		} else {
			res.Cleanup.TunnelStopped = true
		}

		if firewallInstalled {
			res.Cleanup.StepsExecuted = append(res.Cleanup.StepsExecuted, "restore_firewall")
			if err := lc.RestoreFirewall(); err != nil {
				res.Cleanup.Errors = append(res.Cleanup.Errors, "restore_firewall: "+err.Error())
				res.Cleanup.ResidualState = true
				res.AbortRun = true
				if res.Verified {
					res.Verified = false
					res.Status = "POSTFLIGHT_INCONCLUSIVE"
					res.Reason = "FIREWALL_RESTORE_FAILED"
				}
			} else {
				res.Cleanup.FirewallRestored = true
			}
		} else {
			res.Cleanup.FirewallRestored = true
		}

		res.Cleanup.StepsExecuted = append(res.Cleanup.StepsExecuted, "cleanup_artifacts")
		if err := lc.CleanupArtifacts(); err != nil {
			res.Cleanup.Errors = append(res.Cleanup.Errors, "cleanup_artifacts: "+err.Error())
			res.Cleanup.ResidualState = true
			if res.Verified {
				res.Verified = false
				res.Status = "POSTFLIGHT_INCONCLUSIVE"
				res.Reason = "ARTIFACT_CLEANUP_FAILED"
			}
		} else {
			res.Cleanup.ArtifactsCleaned = true
		}
	}()

	if err := lc.SetupFirewall(req.Profile.RelayIP, req.Profile.Port, req.Profile.Protocol); err != nil {
		res.Status = "PROBE_ERROR"
		res.Reason = "FIREWALL_SETUP_FAILED"
		res.AbortRun = true
		return res
	}
	firewallInstalled = true

	if err := lc.StartTunnel(req.Profile.ID); err != nil {
		res.Status = "PROBE_ERROR"
		res.Reason = "TUNNEL_START_FAILED"
		return res
	}
	tunnelStarted = true

	// Preflight exit identity check
	pre, preReason, err := lc.CheckExit(tctx, "preflight")
	if err != nil {
		if tctx.Err() == context.DeadlineExceeded {
			res.TimedOut = true
		} else if tctx.Err() == context.Canceled {
			res.Canceled = true
		}
		res.Status = "POSTFLIGHT_INCONCLUSIVE"
		if preReason != "" {
			res.Reason = preReason
		} else {
			res.Reason = "PREFLIGHT_EXIT_UNVERIFIED"
		}
		return res
	}
	preCopy := pre
	res.Preflight = &preCopy
	res.ExitIP = pre.IPv4
	res.ReportedASN = pre.ASN

	// Preliminary identity check before probing targets (detect host leak or duplicate exit early)
	earlyVerdict := EvaluateTunnelIdentity(req.HostBaseline, &preCopy, &preCopy, req.ExpectedCountry, req.SeenExitIPs, req.SeenExitASNs)
	if !earlyVerdict.Verified {
		res.IdentityVerdict = earlyVerdict
		res.Status = earlyVerdict.Status
		res.Reason = earlyVerdict.Reason
		if earlyVerdict.HostLeakDetected {
			res.AbortRun = true
		}
		return res
	}

	// Measure each exact target with strict per-target tunnel route verification (before AND after)
	allRoutesVerified := true
	for i, target := range authorized {
		if tctx.Err() != nil {
			if tctx.Err() == context.DeadlineExceeded {
				res.TimedOut = true
			} else {
				res.Canceled = true
			}
			allRoutesVerified = false
			break
		}

		viaBefore, rErr := lc.RouteViaTunnel(target.IP)
		if rErr != nil || !viaBefore {
			allRoutesVerified = false
			obs := NewTargetObservation(target)
			obs.TCP = "PROBE_ERROR"
			obs.Errors["tcp"] = "ROUTE_NOT_TUNNEL"
			obs.Unavailable = true
			res.Targets[i] = obs
			break
		}

		obs, mErr := lc.MeasureTarget(tctx, target, req.Watchdog.ProbeTimeout)
		if mErr != nil {
			obs = NewTargetObservation(target)
			obs.TCP = "PROBE_ERROR"
			obs.Errors["measure"] = mErr.Error()
			obs.Unavailable = true
			if tctx.Err() == context.DeadlineExceeded {
				res.TimedOut = true
			} else if tctx.Err() == context.Canceled {
				res.Canceled = true
			}
		} else {
			obs = obs.Clone()
			if IsUnavailableProbeStatus(obs.TCP) || IsUnavailableProbeStatus(obs.DNS) ||
				IsUnavailableProbeStatus(obs.TLS) || IsUnavailableProbeStatus(obs.HTTP) || len(obs.Errors) > 0 {
				obs.Unavailable = true
			}
		}

		viaAfter, rAfterErr := lc.RouteViaTunnel(target.IP)
		if rAfterErr != nil || !viaAfter {
			allRoutesVerified = false
			if obs.Errors == nil {
				obs.Errors = map[string]string{}
			}
			obs.Errors["route"] = "ROUTE_NOT_TUNNEL"
			obs.Unavailable = true
			res.Targets[i] = obs
			break
		}

		res.Targets[i] = obs
	}

	seriesComplete := len(res.Targets) == len(authorized)
	if seriesComplete {
		for i, target := range authorized {
			if !CompleteObservation(res.Targets[i], target) {
				seriesComplete = false
				break
			}
		}
	}

	// Postflight exit identity check (must run while tunnel is still up)
	post, postReason, postErr := lc.CheckExit(tctx, "postflight")
	if postErr != nil {
		if tctx.Err() == context.DeadlineExceeded {
			res.TimedOut = true
		} else if tctx.Err() == context.Canceled {
			res.Canceled = true
		}
		res.Status = "POSTFLIGHT_INCONCLUSIVE"
		if postReason != "" {
			res.Reason = postReason
		} else {
			res.Reason = "CONTROL_OR_EXIT_UNVERIFIED"
		}
		return res
	}
	postCopy := post
	res.Postflight = &postCopy

	verdict := EvaluateTunnelIdentity(req.HostBaseline, &preCopy, &postCopy, req.ExpectedCountry, req.SeenExitIPs, req.SeenExitASNs)
	res.IdentityVerdict = verdict
	if verdict.HostLeakDetected {
		res.AbortRun = true
	}

	if !verdict.Verified {
		res.Status = verdict.Status
		res.Reason = verdict.Reason
		return res
	}
	if !allRoutesVerified {
		res.Status = "POSTFLIGHT_INCONCLUSIVE"
		res.Reason = "ROUTE_NOT_TUNNEL"
		return res
	}
	if !seriesComplete {
		res.Status = "POSTFLIGHT_INCONCLUSIVE"
		res.Reason = "SERIES_INCOMPLETE"
		return res
	}

	res.Verified = true
	res.Status = "VERIFIED"
	res.Reason = "VERIFIED"
	return res
}

// IsolatedSeriesResult aggregates bounded multi-attempt VPN execution with strict run isolation.
type IsolatedSeriesResult struct {
	Status                   string                  `json:"status"`
	Reason                   string                  `json:"reason"`
	TargetExitASNs           int                     `json:"target_exit_asns"`
	DistinctReportedExitASNs []uint32                `json:"distinct_reported_exit_asns"`
	Attempts                 []IsolatedAttemptResult `json:"attempts"`
	Aborted                  bool                    `json:"aborted"`
	AllCleanupsPassed        bool                    `json:"all_cleanups_passed"`
	RoutingVerdict           string                  `json:"routing_verdict"`
}

// ExecuteIsolatedSeries runs up to maxAttempts isolated attempts, tracking distinct verified
// exit IPs and ASNs, respecting collection budget, and aborting immediately on fatal isolation errors.
func ExecuteIsolatedSeries(
	ctx context.Context,
	profiles []TunnelProfileSpec,
	maxAttempts int,
	inventory BoundInventory,
	approved []ExactTarget,
	hostBaseline *HostBaselineIdentity,
	expectedCountry string,
	watchdog WatchdogConfig,
	lifecycleFactory func(attempt int, profile TunnelProfileSpec) TunnelLifecycle,
	nowFn func() time.Time,
) (IsolatedSeriesResult, error) {
	if maxAttempts < 1 || maxAttempts > MaxAttempts {
		return IsolatedSeriesResult{}, fmt.Errorf("max_attempts must be 1-%d (got %d)", MaxAttempts, maxAttempts)
	}
	if len(profiles) == 0 || len(profiles) > maxAttempts {
		return IsolatedSeriesResult{}, fmt.Errorf("profiles count must be 1-%d (got %d)", maxAttempts, len(profiles))
	}
	if err := ValidateWatchdogConfig(watchdog); err != nil {
		return IsolatedSeriesResult{}, err
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	deadline := nowFn().Add(watchdog.CollectionBudget)
	seenIPs := make(map[string]struct{})
	seenASNs := make(map[uint32]struct{})

	result := IsolatedSeriesResult{
		Status:                   "UNKNOWN",
		Reason:                   "CATALOG_EXHAUSTED",
		TargetExitASNs:           TargetExitASNs,
		DistinctReportedExitASNs: []uint32{},
		Attempts:                 make([]IsolatedAttemptResult, 0, len(profiles)),
		AllCleanupsPassed:        true,
		RoutingVerdict:           "UNKNOWN",
	}

	for idx, prof := range profiles {
		if !nowFn().Before(deadline) {
			result.Reason = "TIME_BUDGET_EXHAUSTED"
			break
		}
		if ctx.Err() != nil {
			result.Reason = "CONTEXT_CANCELED"
			break
		}

		// Deep-copy target slice per attempt to guarantee zero cross-run mutation.
		targetsCopy := append([]ExactTarget{}, inventory.Targets...)
		approvedCopy := append([]ExactTarget{}, approved...)

		lc := lifecycleFactory(idx+1, prof)
		attemptRes := ExecuteIsolatedAttempt(ctx, IsolatedAttemptRequest{
			AttemptNumber:   idx + 1,
			Profile:         prof,
			Targets:         targetsCopy,
			Approved:        approvedCopy,
			HostBaseline:    hostBaseline,
			ExpectedCountry: expectedCountry,
			Watchdog:        watchdog,
			SeenExitIPs:     seenIPs,
			SeenExitASNs:    seenASNs,
		}, lc)

		if attemptRes.Cleanup.ResidualState || len(attemptRes.Cleanup.Errors) > 0 {
			result.AllCleanupsPassed = false
		}
		result.Attempts = append(result.Attempts, attemptRes)

		if attemptRes.Verified && attemptRes.Preflight != nil {
			seenIPs[attemptRes.Preflight.IPv4] = struct{}{}
			seenASNs[attemptRes.Preflight.ASN] = struct{}{}
		}

		if attemptRes.AbortRun {
			result.Aborted = true
			result.Reason = "ISOLATION_ABORT_" + attemptRes.Reason
			break
		}

		if len(seenASNs) >= TargetExitASNs {
			result.Reason = "TARGET_REACHED"
			break
		}
	}

	asns := make([]uint32, 0, len(seenASNs))
	for asn := range seenASNs {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	result.DistinctReportedExitASNs = asns

	if !result.Aborted && result.AllCleanupsPassed && len(asns) >= TargetExitASNs {
		result.Status = "COMPLETED"
	} else if result.Reason == "CATALOG_EXHAUSTED" && len(profiles) == maxAttempts && len(result.Attempts) == maxAttempts {
		result.Reason = "ATTEMPT_BUDGET_EXHAUSTED"
	}
	return result, nil
}
