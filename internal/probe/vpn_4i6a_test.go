package probe

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }
func validPin() SnapshotPin {
	return SnapshotPin{
		ReleaseSHA:     strings.Repeat("a", 40),
		ManifestSHA256: strings.Repeat("b", 64),
		DatSHA256:      strings.Repeat("c", 64),
		SourceCommit:   strings.Repeat("d", 40),
	}
}

func sampleApprovedTargets() []ExactTarget {
	return []ExactTarget{
		{ID: "svc-a", IP: "77.88.55.80", Prefix: "77.88.55.0/24", Domain: "example.ru", Port: 443},
		{ID: "svc-b", IP: "5.255.255.70", Prefix: "5.255.255.0/24", Domain: "", Port: 443},
	}
}

func TestParsePublicIPv4AndSpecialSpace(t *testing.T) {
	valid := []string{"1.1.1.1", "8.8.8.8", "77.88.55.80", "5.255.255.70"}
	for _, ip := range valid {
		if _, err := ParsePublicIPv4(ip); err != nil {
			t.Fatalf("expected valid public IPv4 %q, got err: %v", ip, err)
		}
	}

	invalid := []string{
		"",
		" 1.1.1.1",
		"1.1.1.1 ",
		"01.1.1.1",
		"::1",
		"2001:4860:4860::8888",
		"::ffff:1.1.1.1",
		"0.0.0.1",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.1.1",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.31.196.1",
		"192.52.193.1",
		"192.88.99.1",
		"192.168.1.1",
		"192.175.48.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
	}
	for _, ip := range invalid {
		if _, err := ParsePublicIPv4(ip); err == nil {
			t.Fatalf("expected rejection for IP %q", ip)
		}
	}
}

func TestExactTargetInventoryValidationAndAuthorization(t *testing.T) {
	raw := `[{"id":"svc-a","ip":"77.88.55.80","prefix":"77.88.55.0/24","domain":"example.ru","port":443}]`
	parsed, err := ParseExactTargetsJSON([]byte(raw))
	if err != nil || len(parsed) != 1 || parsed[0].Port != 443 {
		t.Fatalf("expected valid parse, got len=%d err=%v", len(parsed), err)
	}

	// Default port 443 when omitted
	rawDefaultPort := `[{"id":"svc-b","ip":"5.255.255.70","prefix":"5.255.255.0/24"}]`
	parsed2, err := ParseExactTargetsJSON([]byte(rawDefaultPort))
	if err != nil || parsed2[0].Port != 443 {
		t.Fatalf("expected default port 443, got %+v err=%v", parsed2, err)
	}

	// Negative JSON cases: duplicate key, unknown field, non-443 port, broad prefix,
	// prefix not containing IP, non-canonical prefix, special-overlap prefix, invalid domain, oversized JSON
	badJSONs := []struct {
		name string
		body string
	}{
		{"duplicate_key", `[{"id":"a","id":"b","ip":"1.1.1.1","prefix":"1.1.1.0/24"}]`},
		{"unknown_field", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.0/24","extra":1}]`},
		{"trailing_data", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.0/24"}] {}`},
		{"empty_list", `[]`},
		{"non_443_port", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.0/24","port":80}]`},
		{"broad_prefix", `[{"id":"a","ip":"1.1.1.1","prefix":"0.0.0.0/4"}]`},
		{"non_canonical_prefix", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.1/24"}]`},
		{"ip_outside_prefix", `[{"id":"a","ip":"1.1.1.1","prefix":"8.8.8.0/24"}]`},
		{"special_overlap_prefix", `[{"id":"a","ip":"192.0.1.1","prefix":"192.0.0.0/22"}]`},
		{"uppercase_domain", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.0/24","domain":"Example.RU"}]`},
		{"wildcard_domain", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.0/24","domain":"*.example.ru"}]`},
		{"duplicate_id", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.0/24"},{"id":"a","ip":"8.8.8.8","prefix":"8.8.8.0/24"}]`},
		{"duplicate_endpoint", `[{"id":"a","ip":"1.1.1.1","prefix":"1.1.1.0/24"},{"id":"b","ip":"1.1.1.1","prefix":"1.1.1.0/24"}]`},
		{"too_many_targets", `[
			{"id":"t1","ip":"1.1.1.1","prefix":"1.1.1.0/24"},
			{"id":"t2","ip":"1.1.1.2","prefix":"1.1.1.0/24"},
			{"id":"t3","ip":"1.1.1.3","prefix":"1.1.1.0/24"},
			{"id":"t4","ip":"1.1.1.4","prefix":"1.1.1.0/24"},
			{"id":"t5","ip":"1.1.1.5","prefix":"1.1.1.0/24"},
			{"id":"t6","ip":"1.1.1.6","prefix":"1.1.1.0/24"},
			{"id":"t7","ip":"1.1.1.7","prefix":"1.1.1.0/24"}
		]`},
	}
	for _, tc := range badJSONs {
		if _, err := ParseExactTargetsJSON([]byte(tc.body)); err == nil {
			t.Fatalf("case %s: expected error, got nil", tc.name)
		}
	}
	if _, err := ParseExactTargetsJSON([]byte(strings.Repeat(" ", MaxExactTargetsJSONBytes+1))); err == nil {
		t.Fatalf("expected oversized JSON error")
	}

	// Scope substitution inside same CIDR must be rejected by AuthorizeExactTargets
	approved := sampleApprovedTargets()
	spoofed := []ExactTarget{
		{ID: "svc-a", IP: "77.88.55.81", Prefix: "77.88.55.0/24", Domain: "example.ru", Port: 443},
	}
	if _, err := AuthorizeExactTargets(spoofed, approved); err == nil {
		t.Fatalf("expected rejection for unauthorized IP inside approved CIDR")
	}

	// BuildExactTargetInventory: deterministic sorting + snapshot binding + RU ∩ PRIVATE = 0
	req := []ExactTarget{approved[1], approved[0]}
	inv, err := BuildExactTargetInventory(validPin(), req, approved, map[string]string{
		"77.88.55.80":  "RU",
		"5.255.255.70": "OUTSIDE",
	})
	if err != nil {
		t.Fatalf("unexpected inventory build error: %v", err)
	}
	if len(inv.Targets) != 2 || inv.Targets[0].ID != "svc-a" || inv.Targets[0].GeoIPCategory != "RU" ||
		inv.Targets[1].ID != "svc-b" || inv.Targets[1].GeoIPCategory != "OUTSIDE" {
		t.Fatalf("unexpected bound inventory: %+v", inv)
	}

	// Reject PRIVATE mapping (RU ∩ PRIVATE = 0)
	if _, err := BuildExactTargetInventory(validPin(), req, approved, map[string]string{
		"77.88.55.80": "PRIVATE",
	}); err == nil {
		t.Fatalf("expected rejection when target maps to PRIVATE")
	}

	// Reject invalid release_sha / manifest_sha256
	badPin := validPin()
	badPin.ReleaseSHA = "not-a-sha"
	if _, err := BuildExactTargetInventory(badPin, req, approved, nil); err == nil {
		t.Fatalf("expected rejection for invalid release_sha")
	}
}

func TestExitAndTunnelIdentityVerification(t *testing.T) {
	// Unavailable/timeout/error are never negative evidence
	for _, s := range []string{"unavailable", "timeout", "error", "PROBE_ERROR", "TCP_TIMEOUT"} {
		if !IsUnavailableProbeStatus(s) {
			t.Fatalf("expected %q to be treated as unavailable", s)
		}
	}

	// 2 agreeing RU sources + 1 timeout source + control 200 -> VERIFIED
	samples := []ExitMetadataSample{
		{Source: "ipwho.is", Status: "ok", IP: "95.165.10.10", ASN: "AS12389 Rostelecom", Country: "RU"},
		{Source: "ipapi.co", Status: "timeout", Error: "context deadline exceeded"},
		{Source: "ipinfo.io", Status: "ok", IP: "95.165.10.10", ASN: "12389", Country: "RU"},
	}
	exitID, reason, err := VerifyExitIdentity(samples, 200, "RU", 2)
	if err != nil || reason != "VERIFIED" || exitID.IPv4 != "95.165.10.10" || exitID.ASN != 12389 || exitID.AgreeingSources != 2 {
		t.Fatalf("expected VERIFIED exit identity, got id=%+v reason=%s err=%v", exitID, reason, err)
	}

	// Conflict across ok sources -> fail-closed EXIT_METADATA_CONFLICT
	conflict := []ExitMetadataSample{
		{Source: "s1", Status: "ok", IP: "95.165.10.10", ASN: "12389", Country: "RU"},
		{Source: "s2", Status: "ok", IP: "95.165.10.11", ASN: "12389", Country: "RU"},
	}
	if _, reason, err := VerifyExitIdentity(conflict, 200, "RU", 2); err == nil || reason != "EXIT_METADATA_CONFLICT" {
		t.Fatalf("expected EXIT_METADATA_CONFLICT, got reason=%s err=%v", reason, err)
	}

	// All unavailable/timeout -> EXIT_IDENTITY_UNAVAILABLE
	unavail := []ExitMetadataSample{
		{Source: "s1", Status: "unavailable"},
		{Source: "s2", Status: "timeout"},
		{Source: "s3", Status: "error"},
	}
	if _, reason, err := VerifyExitIdentity(unavail, 200, "RU", 2); err == nil || reason != "EXIT_IDENTITY_UNAVAILABLE" {
		t.Fatalf("expected EXIT_IDENTITY_UNAVAILABLE, got reason=%s err=%v", reason, err)
	}

	// Non-RU country -> EXIT_COUNTRY_MISMATCH
	wrongCountry := []ExitMetadataSample{
		{Source: "s1", Status: "ok", IP: "1.1.1.1", ASN: "13335", Country: "US"},
		{Source: "s2", Status: "ok", IP: "1.1.1.1", ASN: "13335", Country: "US"},
	}
	if _, reason, err := VerifyExitIdentity(wrongCountry, 200, "RU", 2); err == nil || reason != "EXIT_COUNTRY_MISMATCH" {
		t.Fatalf("expected EXIT_COUNTRY_MISMATCH, got reason=%s err=%v", reason, err)
	}

	// Control non-200 -> CONTROL_HTTPS_UNVERIFIED
	if _, reason, err := VerifyExitIdentity(samples, 503, "RU", 2); err == nil || reason != "CONTROL_HTTPS_UNVERIFIED" {
		t.Fatalf("expected CONTROL_HTTPS_UNVERIFIED, got reason=%s err=%v", reason, err)
	}

	// Tunnel identity checks: stable, host leak, postflight drift, duplicate IP/ASN
	host := &HostBaselineIdentity{IPv4: "34.120.10.10", ASN: 15169, Country: "US"}
	pre := &ExitIdentity{IPv4: "95.165.10.10", ASN: 12389, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2}
	post := &ExitIdentity{IPv4: "95.165.10.10", ASN: 12389, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2}

	v := EvaluateTunnelIdentity(host, pre, post, "RU", nil, nil)
	if !v.Verified || v.HostLeakDetected || !v.ExitStable || v.TargetNegativeEvidence {
		t.Fatalf("expected verified tunnel identity, got %+v", v)
	}

	// Host IP leak in preflight
	leakedPre := &ExitIdentity{IPv4: "34.120.10.10", ASN: 12389, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2}
	vLeak := EvaluateTunnelIdentity(host, leakedPre, leakedPre, "RU", nil, nil)
	if vLeak.Verified || !vLeak.HostLeakDetected || vLeak.Status != "HOST_LEAK_DETECTED" || vLeak.TargetNegativeEvidence {
		t.Fatalf("expected HOST_LEAK_DETECTED, got %+v", vLeak)
	}

	// Postflight drift
	driftedPost := &ExitIdentity{IPv4: "95.165.10.99", ASN: 12389, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2}
	vDrift := EvaluateTunnelIdentity(host, pre, driftedPost, "RU", nil, nil)
	if vDrift.Verified || vDrift.Status != "POSTFLIGHT_INCONCLUSIVE" || vDrift.Reason != "EXIT_IDENTITY_CHANGED" {
		t.Fatalf("expected EXIT_IDENTITY_CHANGED, got %+v", vDrift)
	}

	// Duplicate exit ASN
	vDupASN := EvaluateTunnelIdentity(host, pre, post, "RU", nil, map[uint32]struct{}{12389: {}})
	if vDupASN.Verified || vDupASN.Status != "DUPLICATE_REPORTED_ASN" {
		t.Fatalf("expected DUPLICATE_REPORTED_ASN, got %+v", vDupASN)
	}
}

func TestWatchdogPreflightAndRunWithWatchdog(t *testing.T) {
	cfg := DefaultWatchdogConfig()
	goodEnv := PreflightEnvironment{
		IsolatedNamespace:      "v41-vpn-Ab12Cd34",
		NamespaceInode:         4026532999,
		NamedNamespaceInode:    4026532999,
		HostInitNamespaceInode: 4026531840,
		PrivilegedInNamespace:  true,
		HasTimeoutTool:         true,
		HasKillTool:            true,
		WatchdogSelfTest: &WatchdogSelfTestResult{
			ParentPID:      101,
			ChildPID:       102,
			ParentPGID:     101,
			ChildPGID:      101,
			ParentSID:      101,
			ChildSID:       101,
			TermSignalSent: true,
			KillSignalSent: true,
			ExitCode:       124,
			ElapsedMs:      3100,
			OuterBoundMs:   8000,
		},
	}
	rep := EvaluateWatchdogPreflight(cfg, goodEnv)
	if !rep.Passed || rep.Status != "PASS" || !rep.NamespaceIsolated || !rep.DescendantsTerminated {
		t.Fatalf("expected PASS preflight, got %+v", rep)
	}

	// Fail closed on host namespace collision
	hostNsEnv := goodEnv
	hostNsEnv.NamespaceInode = hostNsEnv.HostInitNamespaceInode
	hostNsEnv.NamedNamespaceInode = hostNsEnv.HostInitNamespaceInode
	repHost := EvaluateWatchdogPreflight(cfg, hostNsEnv)
	if repHost.Passed || repHost.NamespaceIsolated || repHost.Reason != "REFUSING_HOST_NETWORK_NAMESPACE" {
		t.Fatalf("expected REFUSING_HOST_NETWORK_NAMESPACE, got %+v", repHost)
	}

	// Fail closed on escaped descendant process group & active leftover PID
	escaped := goodEnv
	stCopy := *goodEnv.WatchdogSelfTest
	stCopy.ChildPGID = 999
	stCopy.RemainingActivePIDs = []int{102}
	escaped.WatchdogSelfTest = &stCopy
	repEsc := EvaluateWatchdogPreflight(cfg, escaped)
	if repEsc.Passed || repEsc.DescendantsTerminated || len(repEsc.Violations) < 2 {
		t.Fatalf("expected descendant violations, got %+v", repEsc)
	}

	// RunWithWatchdog: timeout triggers cleanup
	shortCfg := WatchdogConfig{
		AttemptTimeout:   40 * time.Millisecond,
		KillAfter:        10 * time.Millisecond,
		CollectionBudget: 5 * time.Second,
		ProbeTimeout:     1 * time.Second,
		OuterSafetyBound: 100 * time.Millisecond,
	}
	var cleaned atomic.Int32
	wdRes := RunWithWatchdog(context.Background(), shortCfg, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}, func() error {
		cleaned.Add(1)
		return nil
	})
	if wdRes.Completed || !wdRes.TimedOut || !wdRes.CleanupExecuted || cleaned.Load() != 1 {
		t.Fatalf("expected timeout + cleanup, got %+v cleaned=%d", wdRes, cleaned.Load())
	}

	// Concurrent -race safety check for RunWithWatchdog
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			if idx%2 == 0 {
				cancel()
			} else {
				defer cancel()
			}
			_ = RunWithWatchdog(ctx, shortCfg, func(c context.Context) error {
				select {
				case <-c.Done():
					return c.Err()
				case <-time.After(5 * time.Millisecond):
					return nil
				}
			}, func() error { return nil })
		}(i)
	}
	wg.Wait()
}

type mockLifecycle struct {
	mu             sync.Mutex
	steps          []string
	setupErr       error
	restoreErr     error
	startErr       error
	stopErr        error
	cleanupErr     error
	preflightExit  ExitIdentity
	postflightExit ExitIdentity
	preflightErr   error
	postflightErr  error
	routeBefore    map[string]bool
	routeAfter     map[string]bool
	routeCalls     map[string]int
	measureDelay   time.Duration
	measureFn      func(ctx context.Context, target ExactTarget) (TargetObservation, error)
}

func (m *mockLifecycle) record(step string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.steps = append(m.steps, step)
}

func (m *mockLifecycle) SetupFirewall(relay string, port int, proto string) error {
	m.record("setup_firewall")
	return m.setupErr
}
func (m *mockLifecycle) RestoreFirewall() error {
	m.record("restore_firewall")
	return m.restoreErr
}
func (m *mockLifecycle) StartTunnel(profileID string) error {
	m.record("start_tunnel")
	return m.startErr
}
func (m *mockLifecycle) StopTunnel() error {
	m.record("stop_tunnel")
	return m.stopErr
}
func (m *mockLifecycle) RouteViaTunnel(ip string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.routeCalls == nil {
		m.routeCalls = map[string]int{}
	}
	m.routeCalls[ip]++
	if m.routeCalls[ip] == 1 && m.routeBefore != nil {
		if v, ok := m.routeBefore[ip]; ok {
			return v, nil
		}
	}
	if m.routeCalls[ip] >= 2 && m.routeAfter != nil {
		if v, ok := m.routeAfter[ip]; ok {
			return v, nil
		}
	}
	return true, nil
}
func (m *mockLifecycle) CheckExit(ctx context.Context, phase string) (ExitIdentity, string, error) {
	m.record("check_exit_" + phase)
	if phase == "postflight" {
		if m.postflightErr != nil {
			return ExitIdentity{}, "CONTROL_OR_EXIT_UNVERIFIED", m.postflightErr
		}
		return m.postflightExit, "VERIFIED", nil
	}
	if m.preflightErr != nil {
		return ExitIdentity{}, "EXIT_IDENTITY_UNAVAILABLE", m.preflightErr
	}
	return m.preflightExit, "VERIFIED", nil
}
func (m *mockLifecycle) MeasureTarget(ctx context.Context, target ExactTarget, timeout time.Duration) (TargetObservation, error) {
	m.record("measure_" + target.ID)
	if m.measureDelay > 0 {
		select {
		case <-ctx.Done():
			return TargetObservation{}, ctx.Err()
		case <-time.After(m.measureDelay):
		}
	}
	if m.measureFn != nil {
		return m.measureFn(ctx, target)
	}
	obs := NewTargetObservation(target)
	obs.TCP = "TCP_OK"
	if target.Domain != "" {
		obs.DNS = "DNS_ANSWER"
		obs.DNSA = []string{target.IP}
		obs.DNSMatchesTarget = boolPtr(true)
		obs.TLS = "TLS_OK"
		obs.HTTP = "HTTP_OK"
		obs.HTTPStatus = intPtr(200)
	}
	return obs, nil
}
func (m *mockLifecycle) CleanupArtifacts() error {
	m.record("cleanup_artifacts")
	return m.cleanupErr
}

func TestIsolatedAttemptCleanupOrderAndFailureModes(t *testing.T) {
	approved := sampleApprovedTargets()
	host := &HostBaselineIdentity{IPv4: "34.120.10.10", ASN: 15169, Country: "US"}
	exit := ExitIdentity{IPv4: "95.165.10.10", ASN: 12389, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2}
	prof := TunnelProfileSpec{ID: "p1", Catalog: "vpnobratno", RelayIP: "95.165.10.1", Port: 1194, Protocol: "udp"}

	// 1. Happy path: exact teardown order stop_tunnel -> restore_firewall -> cleanup_artifacts
	lc := &mockLifecycle{preflightExit: exit, postflightExit: exit}
	res := ExecuteIsolatedAttempt(context.Background(), IsolatedAttemptRequest{
		AttemptNumber: 1, Profile: prof, Targets: approved, Approved: approved,
		HostBaseline: host, ExpectedCountry: "RU", Watchdog: DefaultWatchdogConfig(),
	}, lc)
	if !res.Verified || res.Status != "VERIFIED" || res.Cleanup.ResidualState {
		t.Fatalf("expected VERIFIED with clean teardown, got %+v", res)
	}
	wantOrder := "stop_tunnel,restore_firewall,cleanup_artifacts"
	if got := strings.Join(res.Cleanup.StepsExecuted, ","); got != wantOrder {
		t.Fatalf("unexpected cleanup order: got %s want %s", got, wantOrder)
	}

	// 2. Context cancellation mid-measurement still runs full deterministic teardown
	ctx, cancel := context.WithCancel(context.Background())
	lcCancel := &mockLifecycle{
		preflightExit:  exit,
		postflightExit: exit,
		measureFn: func(c context.Context, target ExactTarget) (TargetObservation, error) {
			cancel()
			return TargetObservation{}, context.Canceled
		},
	}
	resCancel := ExecuteIsolatedAttempt(ctx, IsolatedAttemptRequest{
		AttemptNumber: 1, Profile: prof, Targets: approved, Approved: approved,
		HostBaseline: host, ExpectedCountry: "RU", Watchdog: DefaultWatchdogConfig(),
	}, lcCancel)
	if resCancel.Verified || !resCancel.Canceled || !resCancel.Cleanup.TunnelStopped ||
		!resCancel.Cleanup.FirewallRestored || !resCancel.Cleanup.ArtifactsCleaned || resCancel.Cleanup.ResidualState {
		t.Fatalf("expected canceled attempt with complete cleanup, got %+v", resCancel)
	}

	// 3. Firewall restore failure must invalidate Verified and set AbortRun + ResidualState
	lcRestoreFail := &mockLifecycle{
		preflightExit:  exit,
		postflightExit: exit,
		restoreErr:     errors.New("iptables-restore failed"),
	}
	resRestore := ExecuteIsolatedAttempt(context.Background(), IsolatedAttemptRequest{
		AttemptNumber: 1, Profile: prof, Targets: approved, Approved: approved,
		HostBaseline: host, ExpectedCountry: "RU", Watchdog: DefaultWatchdogConfig(),
	}, lcRestoreFail)
	if resRestore.Verified || !resRestore.AbortRun || !resRestore.Cleanup.ResidualState || resRestore.Reason != "FIREWALL_RESTORE_FAILED" {
		t.Fatalf("expected FIREWALL_RESTORE_FAILED with AbortRun, got %+v", resRestore)
	}

	// 4. Route leak after measurement fails closed with ROUTE_NOT_TUNNEL
	lcRouteLeak := &mockLifecycle{
		preflightExit:  exit,
		postflightExit: exit,
		routeAfter:     map[string]bool{"77.88.55.80": false},
	}
	resRoute := ExecuteIsolatedAttempt(context.Background(), IsolatedAttemptRequest{
		AttemptNumber: 1, Profile: prof, Targets: approved, Approved: approved,
		HostBaseline: host, ExpectedCountry: "RU", Watchdog: DefaultWatchdogConfig(),
	}, lcRouteLeak)
	if resRoute.Verified || resRoute.Status != "POSTFLIGHT_INCONCLUSIVE" || resRoute.Reason != "ROUTE_NOT_TUNNEL" {
		t.Fatalf("expected ROUTE_NOT_TUNNEL, got %+v", resRoute)
	}
}

func TestIsolatedSeriesDistinctASNsAndAbortIsolation(t *testing.T) {
	approved := sampleApprovedTargets()
	inv, err := BuildExactTargetInventory(validPin(), approved, approved, map[string]string{"77.88.55.80": "RU"})
	if err != nil {
		t.Fatal(err)
	}
	host := &HostBaselineIdentity{IPv4: "34.120.10.10", ASN: 15169, Country: "US"}
	profiles := []TunnelProfileSpec{
		{ID: "p1", Catalog: "vpnobratno", RelayIP: "95.165.10.1", Port: 1194, Protocol: "udp"},
		{ID: "p2", Catalog: "vpngate", RelayIP: "95.165.20.1", Port: 1194, Protocol: "udp"},
		{ID: "p3", Catalog: "vpnobratno", RelayIP: "95.165.30.1", Port: 1194, Protocol: "udp"},
	}
	exits := []ExitIdentity{
		{IPv4: "95.165.10.10", ASN: 12389, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2},
		{IPv4: "95.165.20.20", ASN: 8359, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2},
		{IPv4: "95.165.30.30", ASN: 31133, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2},
	}

	series, err := ExecuteIsolatedSeries(
		context.Background(), profiles, 3, inv, approved, host, "RU", DefaultWatchdogConfig(),
		func(attempt int, _ TunnelProfileSpec) TunnelLifecycle {
			ex := exits[attempt-1]
			return &mockLifecycle{preflightExit: ex, postflightExit: ex}
		},
		func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) },
	)
	if err != nil {
		t.Fatal(err)
	}
	if series.Status != "COMPLETED" || series.Reason != "TARGET_REACHED" ||
		len(series.DistinctReportedExitASNs) != 3 || !series.AllCleanupsPassed || series.RoutingVerdict != "UNKNOWN" {
		t.Fatalf("unexpected completed series: %+v", series)
	}

	// Host leak on attempt 1 must abort immediately (attempt 2 must not run)
	var calledAttempts int
	aborted, err := ExecuteIsolatedSeries(
		context.Background(), profiles[:2], 2, inv, approved, host, "RU", DefaultWatchdogConfig(),
		func(attempt int, _ TunnelProfileSpec) TunnelLifecycle {
			calledAttempts++
			leaked := ExitIdentity{IPv4: host.IPv4, ASN: 12389, Country: "RU", HTTPSStatus: 200, AgreeingSources: 2}
			return &mockLifecycle{preflightExit: leaked, postflightExit: leaked}
		},
		func() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) },
	)
	if err != nil {
		t.Fatal(err)
	}
	if !aborted.Aborted || calledAttempts != 1 || aborted.Status != "UNKNOWN" {
		t.Fatalf("expected immediate abort after attempt 1, got called=%d series=%+v", calledAttempts, aborted)
	}
}

func TestSanitizeOpenVPNMarkers(t *testing.T) {
	raw := []byte("2026-12-15 remote 1.2.3.4 secret=xyz\nInitialization Sequence Completed\nSIGTERM received\n")
	markers := SanitizeOpenVPNMarkers(raw)
	if got := strings.Join(markers, ","); got != "TERMINATED,TUN_INITIALIZED" {
		t.Fatalf("unexpected sanitized markers: %q", got)
	}
}
