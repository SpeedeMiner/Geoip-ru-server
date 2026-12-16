package probe

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func testSnapshotPin4I6B() SnapshotPin {
	return SnapshotPin{
		ReleaseSHA:     strings.Repeat("a", 40),
		ManifestSHA256: strings.Repeat("b", 64),
		DatSHA256:      strings.Repeat("c", 64),
	}
}

func makeObs(source, upstream, mid, country string, asn int, netName, exitIP, result string, start, end time.Time, digest string) CorrelatedObservation {
	return CorrelatedObservation{
		Source:           source,
		UpstreamSource:   upstream,
		MeasurementID:    mid,
		ObservedAt:       start.UTC().Format(time.RFC3339),
		ObservationEnd:   end.UTC().Format(time.RFC3339),
		TargetID:         "svc-ru",
		TargetScope:      "EXACT_IP",
		TargetIP:         "77.88.55.80",
		TargetDomain:     "example.ru",
		TargetPort:       443,
		MeasurementType:  "TCP_PING",
		Country:          country,
		ReportedASN:      asn,
		NetworkIdentity:  netName,
		ExitIP:           exitIP,
		Result:           result,
		ArtifactDigest:   digest,
		AdapterValidated: true,
		Attested:         false,
	}
}

func TestFreshnessBoundariesAndClockSkew(t *testing.T) {
	asOf := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	// Inclusive 48h boundary -> FRESH
	exact48h := asOf.Add(-48 * time.Hour)
	d := EvaluateFreshness(exact48h.Format(time.RFC3339), exact48h.Add(time.Minute).Format(time.RFC3339), asOf, DefaultFreshnessTTL)
	if !d.Fresh || d.Reason != FreshnessOK {
		t.Fatalf("expected exact 48h boundary to be fresh, got %+v", d)
	}

	// 48h + 1s -> STALE_EVIDENCE
	stale := asOf.Add(-48*time.Hour - time.Second)
	d = EvaluateFreshness(stale.Format(time.RFC3339), stale.Add(time.Minute).Format(time.RFC3339), asOf, DefaultFreshnessTTL)
	if d.Fresh || d.Reason != FreshnessStale {
		t.Fatalf("expected stale rejection, got %+v", d)
	}

	// Future / clock skew -> FUTURE_TIMESTAMP
	future := asOf.Add(time.Second)
	d = EvaluateFreshness(asOf.Format(time.RFC3339), future.Format(time.RFC3339), asOf, DefaultFreshnessTTL)
	if d.Fresh || d.Reason != FreshnessFuture {
		t.Fatalf("expected future timestamp rejection, got %+v", d)
	}

	// Naive timezone-free timestamp -> UNVERIFIED_TIMESTAMP
	d = EvaluateFreshness("2026-12-15T11:00:00", "2026-12-15T11:05:00", asOf, DefaultFreshnessTTL)
	if d.Fresh || d.Reason != FreshnessUnverified {
		t.Fatalf("expected naive timestamp rejection, got %+v", d)
	}

	// Inverted interval -> INVALID_INTERVAL
	d = EvaluateFreshness(asOf.Add(-5*time.Minute).Format(time.RFC3339), asOf.Add(-10*time.Minute).Format(time.RFC3339), asOf, DefaultFreshnessTTL)
	if d.Fresh || d.Reason != FreshnessInvalidInterval {
		t.Fatalf("expected inverted interval rejection, got %+v", d)
	}

	// Zero reference clock -> INVALID_REFERENCE_CLOCK
	d = EvaluateFreshness(asOf.Add(-time.Hour).Format(time.RFC3339), asOf.Format(time.RFC3339), time.Time{}, DefaultFreshnessTTL)
	if d.Fresh || d.Reason != FreshnessInvalidReferenceNow {
		t.Fatalf("expected invalid reference clock rejection, got %+v", d)
	}
}

func TestLineageIndependenceAndAuxiliaryIsolation(t *testing.T) {
	// vpnobratno and vpngate MUST map to the same VPN_GATE_VOLUNTEER lineage
	l1, aux1, ok1 := CanonicalLineage("VPN_EXACT_PROBE", "vpnobratno")
	l2, aux2, ok2 := CanonicalLineage("VPN_EXACT_PROBE", "vpngate")
	if !ok1 || !ok2 || aux1 || aux2 || l1 != LineageVPNGateVolunteer || l2 != LineageVPNGateVolunteer {
		t.Fatalf("expected shared VPN_GATE_VOLUNTEER lineage, got (%q,%v,%v) and (%q,%v,%v)", l1, aux1, ok1, l2, aux2, ok2)
	}

	// Cheburcheck and RKN_TEST must be strictly auxiliary
	_, auxCheb, okCheb := CanonicalLineage("CHEBURCHECK", "")
	_, auxRKN, okRKN := CanonicalLineage("RKN_TEST", "")
	if !okCheb || !auxCheb || !okRKN || !auxRKN {
		t.Fatalf("expected CHEBURCHECK and RKN_TEST to be auxiliary")
	}

	// NetworkComponents collapses same /24 egress subnet even with distinct ASNs
	rows := []CorrelatedObservation{
		{ReportedASN: 12389, ExitIP: "95.165.10.10", NetworkIdentity: "Net A"},
		{ReportedASN: 8359, ExitIP: "95.165.10.25", NetworkIdentity: "Net B"},
		{ReportedASN: 31133, ExitIP: "95.166.20.10", NetworkIdentity: "Net C"},
	}
	classes, collapsed := NetworkComponents(rows)
	if classes[0] != classes[1] || classes[0] == classes[2] {
		t.Fatalf("expected same /24 subnet to collapse classes, got %v", classes)
	}
	if len(collapsed) == 0 || collapsed[0].CollapsedReason != "SAME_EGRESS_SUBNET" {
		t.Fatalf("expected SAME_EGRESS_SUBNET collapse reason, got %+v", collapsed)
	}

	// DisjointMechanisms rejects shared /24 egress subnet across mechanisms
	left := []CorrelatedObservation{{UpstreamSource: LineageGlobalping, ExitIP: "95.165.10.10", ArtifactDigest: "d1"}}
	right := []CorrelatedObservation{{UpstreamSource: LineageVPNGateVolunteer, ExitIP: "95.165.10.99", ArtifactDigest: "d2"}}
	if DisjointMechanisms(left, right) {
		t.Fatalf("expected mechanisms sharing /24 egress subnet not to be disjoint")
	}
}

func TestUnavailableNeverNegativeEvidenceAndForgedAttestationRejected(t *testing.T) {
	asOf := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	t1 := asOf.Add(-10 * time.Minute)
	t2 := asOf.Add(-9 * time.Minute)

	obs := []CorrelatedObservation{
		makeObs("GLOBALPING", "GLOBALPING", "gp-1", "RU", 12389, "Rostelecom", "", "TIMEOUT", t1, t2, "d1"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-1", "RU", 8359, "MTS", "", "UNAVAILABLE", t1, t2, "d1"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-1", "DE", 24940, "Hetzner", "", "TCP_REPLY_OBSERVED", t1, t2, "d1"),
	}
	rep, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, obs, nil)
	if err != nil {
		t.Fatalf("CorrelateReachability failed: %v", err)
	}
	if rep.Status != "UNKNOWN" || rep.RoutingVerdict != "UNKNOWN" || rep.AutomaticAdmission || rep.EligibleForSignedQuorum {
		t.Fatalf("expected fail-closed UNKNOWN advisory, got status=%s verdict=%s", rep.Status, rep.RoutingVerdict)
	}
	if len(rep.Groups) != 1 || rep.Groups[0].UnavailableRejectedCnt != 2 {
		t.Fatalf("expected 2 unavailable observations rejected, got %+v", rep.Groups)
	}

	// Forged attested=true must be rejected fail-closed
	forged := makeObs("GLOBALPING", "GLOBALPING", "gp-2", "RU", 12389, "Rostelecom", "", "NO_TCP_REPLY_OBSERVED", t1, t2, "d2")
	forged.Attested = true
	repForged, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, []CorrelatedObservation{forged}, nil)
	if err != nil {
		t.Fatalf("CorrelateReachability failed: %v", err)
	}
	if len(repForged.RejectedObservations) != 1 || repForged.RejectedObservations[0].Reason != "FORGED_ATTESTATION_REJECTED" {
		t.Fatalf("expected FORGED_ATTESTATION_REJECTED, got %+v", repForged.RejectedObservations)
	}
}

func TestQuorumLevelsL2WithoutControlL2L3AndL4(t *testing.T) {
	asOf := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	w1s := asOf.Add(-10 * time.Hour)
	w1e := w1s.Add(2 * time.Minute)
	w2s := asOf.Add(-2 * time.Hour)
	w2e := w2s.Add(2 * time.Minute)

	// 1. Two RU ASNs without foreign control -> L2, but status MUST remain UNKNOWN (no false consensus)
	noCtrl := []CorrelatedObservation{
		makeObs("GLOBALPING", "GLOBALPING", "gp-w1", "RU", 12389, "Rostelecom", "", "NO_TCP_REPLY_OBSERVED", w1s, w1e, "d1"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-w1", "RU", 8359, "MTS", "", "NO_TCP_REPLY_OBSERVED", w1s, w1e, "d1"),
	}
	repNoCtrl, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, noCtrl, nil)
	if err != nil {
		t.Fatalf("CorrelateReachability failed: %v", err)
	}
	if repNoCtrl.Groups[0].Level != "L2" || repNoCtrl.Groups[0].Status != "UNKNOWN" || repNoCtrl.Groups[0].ForeignControl != "UNCONFIRMED" {
		t.Fatalf("expected L2 UNKNOWN without foreign control, got level=%s status=%s ctrl=%s", repNoCtrl.Groups[0].Level, repNoCtrl.Groups[0].Status, repNoCtrl.Groups[0].ForeignControl)
	}

	// 2. Two RU ASNs + matched positive foreign control + auxiliary Cheburcheck (must not interfere) -> L2 CORROBORATED_PUBLIC_EVIDENCE
	withCtrl := append(append([]CorrelatedObservation{}, noCtrl...),
		makeObs("GLOBALPING", "GLOBALPING", "gp-w1", "DE", 24940, "Hetzner", "", "TCP_REPLY_OBSERVED", w1s, w1e, "d1"),
		CorrelatedObservation{
			Source: "CHEBURCHECK", TargetID: "svc-ru", TargetScope: "EXACT_IP", TargetIP: "77.88.55.80",
			MeasurementType: "AGGREGATED_LIST_LOOKUP", Result: "BLOCKED_LIST_MATCH", Auxiliary: true,
		},
	)
	repL2, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, withCtrl, nil)
	if err != nil {
		t.Fatalf("CorrelateReachability failed: %v", err)
	}
	if repL2.Status != "CORROBORATED_PUBLIC_EVIDENCE" || repL2.Groups[0].Level != "L2" || len(repL2.Auxiliary) != 1 {
		t.Fatalf("expected L2 CORROBORATED_PUBLIC_EVIDENCE with 1 auxiliary, got status=%s level=%s aux=%d", repL2.Status, repL2.Groups[0].Level, len(repL2.Auxiliary))
	}
	if repL2.RoutingVerdict != "UNKNOWN" || repL2.AutomaticAdmission || repL2.EligibleForSignedQuorum || repL2.Attested {
		t.Fatalf("advisory safety invariants violated: %+v", repL2.Advisory)
	}

	// 3. Repeat same RU ASNs >= 6h later with matched positive foreign control -> L3
	l3Obs := append(append([]CorrelatedObservation{}, withCtrl...),
		makeObs("GLOBALPING", "GLOBALPING", "gp-w2", "RU", 12389, "Rostelecom", "", "NO_TCP_REPLY_OBSERVED", w2s, w2e, "d2"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-w2", "RU", 8359, "MTS", "", "NO_TCP_REPLY_OBSERVED", w2s, w2e, "d2"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-w2", "DE", 24940, "Hetzner", "", "TCP_REPLY_OBSERVED", w2s, w2e, "d2"),
	)
	repL3, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, l3Obs, nil)
	if err != nil {
		t.Fatalf("CorrelateReachability failed: %v", err)
	}
	if repL3.Groups[0].Level != "L3" || repL3.Status != "CORROBORATED_PUBLIC_EVIDENCE" || len(repL3.Groups[0].Windows) != 2 {
		t.Fatalf("expected L3 with 2 witness windows, got level=%s status=%s windows=%d", repL3.Groups[0].Level, repL3.Status, len(repL3.Groups[0].Windows))
	}

	// 4. Add second disjoint mechanism (VPN_GATE_VOLUNTEER) independently satisfying L3 -> L4
	l4Obs := append(append([]CorrelatedObservation{}, l3Obs...),
		makeObs("VPN_EXACT_PROBE", "vpnobratno", "", "RU", 31133, "MegaFon", "95.165.10.10", "NO_TCP_REPLY_OBSERVED", w1s, w1e, "v1"),
		makeObs("VPN_EXACT_PROBE", "vpngate", "", "RU", 3216, "VimpelCom", "95.166.20.20", "NO_TCP_REPLY_OBSERVED", w1s, w1e, "v2"),
		makeObs("VPN_EXACT_PROBE", "vpngate", "", "NL", 16276, "OVH", "51.75.10.10", "TCP_REPLY_OBSERVED", w1s, w1e, "v3"),
		makeObs("VPN_EXACT_PROBE", "vpnobratno", "", "RU", 31133, "MegaFon", "95.165.10.10", "NO_TCP_REPLY_OBSERVED", w2s, w2e, "v4"),
		makeObs("VPN_EXACT_PROBE", "vpngate", "", "RU", 3216, "VimpelCom", "95.166.20.20", "NO_TCP_REPLY_OBSERVED", w2s, w2e, "v5"),
		makeObs("VPN_EXACT_PROBE", "vpngate", "", "NL", 16276, "OVH", "51.75.10.10", "TCP_REPLY_OBSERVED", w2s, w2e, "v6"),
	)
	repL4, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, l4Obs, nil)
	if err != nil {
		t.Fatalf("CorrelateReachability failed: %v", err)
	}
	if repL4.Groups[0].Level != "L4" || repL4.Groups[0].IndependentMechanisms != 2 || repL4.Status != "CORROBORATED_PUBLIC_EVIDENCE" {
		t.Fatalf("expected L4 with 2 independent mechanisms, got level=%s mechs=%d status=%s reasons=%v",
			repL4.Groups[0].Level, repL4.Groups[0].IndependentMechanisms, repL4.Status, repL4.Groups[0].Reasons)
	}
}

func TestConflictDetectionAndHTTPPriority(t *testing.T) {
	asOf := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	t1 := asOf.Add(-15 * time.Minute)
	t2 := asOf.Add(-14 * time.Minute)

	// Conflicting RU outcomes -> CONFLICTING_EVIDENCE, status UNKNOWN
	conflictObs := []CorrelatedObservation{
		makeObs("GLOBALPING", "GLOBALPING", "gp-c1", "RU", 12389, "Rostelecom", "", "NO_TCP_REPLY_OBSERVED", t1, t2, "dc1"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-c1", "RU", 8359, "MTS", "", "TCP_REPLY_OBSERVED", t1, t2, "dc1"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-c1", "DE", 24940, "Hetzner", "", "TCP_REPLY_OBSERVED", t1, t2, "dc1"),
	}
	rep, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, conflictObs, nil)
	if err != nil {
		t.Fatalf("CorrelateReachability failed: %v", err)
	}
	if rep.Status != "UNKNOWN" || rep.Advisory.AdvisoryStatus != "CONFLICTING_EVIDENCE" || !rep.Groups[0].ConflictDetected {
		t.Fatalf("expected CONFLICTING_EVIDENCE, got status=%s advisory=%s conflict=%v", rep.Status, rep.Advisory.AdvisoryStatus, rep.Groups[0].ConflictDetected)
	}

	// HTTP result normalization: certificate error overrides HTTP 200
	certFalse := false
	certTrue := true
	if got := NormalizeHTTPResult("HTTP_RESPONSE_OBSERVED", 200, &certFalse); got != "CERTIFICATE_ERROR" {
		t.Fatalf("expected CERTIFICATE_ERROR priority, got %s", got)
	}
	if got := NormalizeHTTPResult("HTTP_RESPONSE_OBSERVED", 451, &certTrue); got != "HTTP_451_OBSERVED" {
		t.Fatalf("expected HTTP_451_OBSERVED, got %s", got)
	}
	if got := NormalizeHTTPResult("HTTP_RESPONSE_OBSERVED", 200, &certTrue); got != "HTTP_RESPONSE_OBSERVED" {
		t.Fatalf("expected HTTP_RESPONSE_OBSERVED, got %s", got)
	}
}

func TestHistoryStoreDeduplicationMonotonicityAndAntiFlap(t *testing.T) {
	pin := testSnapshotPin4I6B()
	store, err := NewReachabilityHistoryStore(pin, "svc-ru", MaxHistoryRuns)
	if err != nil {
		t.Fatalf("NewReachabilityHistoryStore failed: %v", err)
	}
	asOf := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)

	r1 := HistoryRunRecord{
		RunID: "run-1", AsOf: asOf.Add(-12 * time.Hour).Format(time.RFC3339),
		Snapshot: pin, TargetID: "svc-ru", GroupStatus: "CORROBORATED_PUBLIC_EVIDENCE",
		RUResult: "NO_TCP_REPLY_OBSERVED", Level: "L2",
	}
	if res := store.Append(r1); !res.Accepted || res.Deduplicated {
		t.Fatalf("expected r1 accepted, got %+v", res)
	}
	// Idempotent duplicate append
	if res := store.Append(r1); !res.Accepted || !res.Deduplicated {
		t.Fatalf("expected idempotent duplicate, got %+v", res)
	}
	// Conflicting duplicate run_id
	r1Conflict := r1
	r1Conflict.RUResult = "TCP_REPLY_OBSERVED"
	if res := store.Append(r1Conflict); res.Accepted || res.Reason != "CONFLICTING_HISTORY_RUN" {
		t.Fatalf("expected CONFLICTING_HISTORY_RUN, got %+v", res)
	}
	// Non-monotonic timestamp
	rOlder := r1
	rOlder.RunID = "run-0"
	rOlder.AsOf = asOf.Add(-14 * time.Hour).Format(time.RFC3339)
	if res := store.Append(rOlder); res.Accepted || res.Reason != "NON_MONOTONIC_HISTORY" {
		t.Fatalf("expected NON_MONOTONIC_HISTORY, got %+v", res)
	}
	// Release pin mismatch
	rWrongPin := r1
	rWrongPin.RunID = "run-wrong-pin"
	rWrongPin.AsOf = asOf.Add(-8 * time.Hour).Format(time.RFC3339)
	rWrongPin.Snapshot.ReleaseSHA = strings.Repeat("f", 40)
	if res := store.Append(rWrongPin); res.Accepted || res.Reason != "RELEASE_PIN_MISMATCH" {
		t.Fatalf("expected RELEASE_PIN_MISMATCH, got %+v", res)
	}

	// Single run -> SINGLE_SPIKE_NO_SWITCH
	tr1 := store.EvaluateTrend(asOf, DefaultFreshnessTTL, DefaultRepeatGap, DefaultMinStableStreak)
	if tr1.Status != "SINGLE_SPIKE_NO_SWITCH" || !tr1.SingleSpikeProtected || tr1.AutomaticAdmission {
		t.Fatalf("expected SINGLE_SPIKE_NO_SWITCH, got %+v", tr1)
	}

	// Second matching run >= 6h later -> STABLE_TREND (still advisory-only)
	r2 := HistoryRunRecord{
		RunID: "run-2", AsOf: asOf.Add(-2 * time.Hour).Format(time.RFC3339),
		Snapshot: pin, TargetID: "svc-ru", GroupStatus: "CORROBORATED_PUBLIC_EVIDENCE",
		RUResult: "NO_TCP_REPLY_OBSERVED", Level: "L3",
	}
	if res := store.Append(r2); !res.Accepted {
		t.Fatalf("expected r2 accepted, got %+v", res)
	}
	tr2 := store.EvaluateTrend(asOf, DefaultFreshnessTTL, DefaultRepeatGap, DefaultMinStableStreak)
	if tr2.Status != "STABLE_TREND" || tr2.ConsecutiveMatching != 2 || tr2.RoutingVerdict != "UNKNOWN" || tr2.AutomaticAdmission {
		t.Fatalf("expected STABLE_TREND advisory, got %+v", tr2)
	}

	// Third run with contradicting outcome -> FLAPPING_EVIDENCE
	r3 := HistoryRunRecord{
		RunID: "run-3", AsOf: asOf.Add(-1 * time.Hour).Format(time.RFC3339),
		Snapshot: pin, TargetID: "svc-ru", GroupStatus: "CORROBORATED_PUBLIC_EVIDENCE",
		RUResult: "TCP_REPLY_OBSERVED", Level: "L2",
	}
	if res := store.Append(r3); !res.Accepted {
		t.Fatalf("expected r3 accepted, got %+v", res)
	}
	tr3 := store.EvaluateTrend(asOf, DefaultFreshnessTTL, DefaultRepeatGap, DefaultMinStableStreak)
	if tr3.Status != "FLAPPING_EVIDENCE" || !tr3.FlapDetected {
		t.Fatalf("expected FLAPPING_EVIDENCE, got %+v", tr3)
	}
}

func TestCorrelateReachabilityConcurrentRace(t *testing.T) {
	asOf := time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)
	t1 := asOf.Add(-30 * time.Minute)
	t2 := asOf.Add(-29 * time.Minute)
	base := []CorrelatedObservation{
		makeObs("GLOBALPING", "GLOBALPING", "gp-race", "RU", 12389, "Rostelecom", "", "NO_TCP_REPLY_OBSERVED", t1, t2, "dr1"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-race", "RU", 8359, "MTS", "", "NO_TCP_REPLY_OBSERVED", t1, t2, "dr1"),
		makeObs("GLOBALPING", "GLOBALPING", "gp-race", "DE", 24940, "Hetzner", "", "TCP_REPLY_OBSERVED", t1, t2, "dr1"),
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := CorrelateReachability(testSnapshotPin4I6B(), asOf, base, nil)
			if err != nil {
				t.Errorf("concurrent CorrelateReachability error: %v", err)
				return
			}
			if rep.Status != "CORROBORATED_PUBLIC_EVIDENCE" || rep.RoutingVerdict != "UNKNOWN" {
				t.Errorf("unexpected concurrent result: status=%s verdict=%s", rep.Status, rep.RoutingVerdict)
			}
		}()
	}
	wg.Wait()
}
