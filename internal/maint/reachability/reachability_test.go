package reachability

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func primaryObs(source, collector string, asn uint32, op, egress string, now time.Time, status ObservationStatus, layer FailureLayer) Observation {
	obs := Observation{
		Source:         source,
		Tier:           TierPrimary,
		Collector:      collector,
		RUASN:          asn,
		OperatorName:   op,
		EgressIP:       egress,
		EgressCountry:  "RU",
		EgressVerified: true,
		ControlOK:      true,
		ObservedAt:     now,
		EvidenceURL:    fmt.Sprintf("https://probe.example/%s/%d", source, asn),
		DNS:            DNSCheckResult{Performed: true, A: []string{"93.184.216.34"}, StatusA: "OK", StatusAAAA: "NO_AAAA"},
		TCP443:         TCPCheckResult{Performed: true, Port: 443, Connected: status == ObsReachable || layer == FailureTLSSNI || layer == FailureHTTPBlocked},
		TLSSNI:         TLSCheckResult{Performed: true, SNI: "target.example", HandshakeOK: status == ObsReachable || layer == FailureHTTPBlocked, CertValid: status == ObsReachable || layer == FailureHTTPBlocked},
		HTTP:           HTTPCheckResult{Performed: true, URL: "https://target.example/", StatusCode: 200, Reachable: status == ObsReachable},
		Status:         status,
		FailureLayer:   layer,
	}
	if status == ObsUnreachable {
		obs.HTTP.StatusCode = 0
		obs.HTTP.Reachable = false
	}
	obs.EvidenceSHA256 = computeObservationEvidenceSHA(obs)
	return obs
}

func TestConsensusIndependentRUASNsAndThresholds(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	target := Target{
		ID:             "disputed:example.ru",
		Domain:         "example.ru",
		IP:             "93.184.216.34",
		Prefix:         "93.184.216.0/24",
		ExpectedPolicy: "DIRECT_REQUIRED",
		Reason:         ReasonDisputedRoute,
	}

	t.Run("confirmed reachable across two independent RU ASNs", func(t *testing.T) {
		obs := []Observation{
			primaryObs(SourceGlobalping, "gp-msk-1", 12389, "Rostelecom", "95.167.10.1", now.Add(-1*time.Hour), ObsReachable, FailureNone),
			primaryObs(SourceObratno, "obratno-spb-1", 8359, "MTS", "213.87.10.2", now.Add(-30*time.Minute), ObsReachable, FailureNone),
		}
		res := EvaluateConsensus(target, obs, now)
		if res.Verdict != VerdictReachable || !res.ExactEndpointConfirmed || !res.IncludeAllowed || res.ExcludeAllowed {
			t.Fatalf("unexpected reachable consensus: %+v", res)
		}
		if !slices.Equal(res.IndependentRUASNs, []uint32{8359, 12389}) || res.IndependentRUASNCount != 2 {
			t.Fatalf("unexpected independent ASNs: %v", res.IndependentRUASNs)
		}
		if res.OperatorDivergence.Detected {
			t.Fatalf("expected no operator divergence: %+v", res.OperatorDivergence)
		}
	})

	t.Run("confirmed IP-layer unreachable across two independent RU ASNs", func(t *testing.T) {
		obs := []Observation{
			primaryObs(SourceGlobalping, "gp-msk-1", 12389, "Rostelecom", "95.167.10.1", now.Add(-10*time.Minute), ObsUnreachable, FailureIPLayerDenied),
			primaryObs(SourceVPNGate, "vpngate-ru-2", 31133, "MegaFon", "85.26.20.2", now.Add(-5*time.Minute), ObsUnreachable, FailureIPLayerDenied),
		}
		res := EvaluateConsensus(target, obs, now)
		if res.Verdict != VerdictUnreachable || !res.IndependentIPLayerBlockConfirmed || !res.ExcludeAllowed {
			t.Fatalf("expected confirmed IP-layer block: %+v", res)
		}
		if res.FailureLayer != FailureIPLayerDenied {
			t.Fatalf("expected IP_LAYER_DENIED failure layer, got %q", res.FailureLayer)
		}
	})

	t.Run("TLS SNI block across two independent RU ASNs is not IP-layer exclusion", func(t *testing.T) {
		obs := []Observation{
			primaryObs(SourceGlobalping, "gp-msk-1", 12389, "Rostelecom", "95.167.10.1", now, ObsUnreachable, FailureTLSSNI),
			primaryObs(SourceObratno, "obratno-spb-1", 8359, "MTS", "213.87.10.2", now, ObsUnreachable, FailureTLSSNI),
		}
		res := EvaluateConsensus(target, obs, now)
		if res.Verdict != VerdictUnreachable || res.IndependentIPLayerBlockConfirmed || res.ExcludeAllowed {
			t.Fatalf("TLS SNI block must not authorize IP-layer exclusion: %+v", res)
		}
		if res.SafeAction != "DOMAIN_POLICY_REVIEW_REQUIRED" {
			t.Fatalf("unexpected safe action: %q", res.SafeAction)
		}
	})

	t.Run("same RU ASN twice does not satisfy independent consensus threshold", func(t *testing.T) {
		obs := []Observation{
			primaryObs(SourceGlobalping, "gp-msk-1", 12389, "Rostelecom", "95.167.10.1", now, ObsReachable, FailureNone),
			primaryObs(SourceObratno, "obratno-msk-2", 12389, "Rostelecom", "95.167.10.2", now, ObsReachable, FailureNone),
		}
		res := EvaluateConsensus(target, obs, now)
		if res.Verdict != VerdictUnknown || res.ExactEndpointConfirmed || res.IncludeAllowed {
			t.Fatalf("duplicate RU ASN must not confirm reachability: %+v", res)
		}
	})

	t.Run("stale (>14d), non-RU, unverified, or failed-control primary observations become UNKNOWN", func(t *testing.T) {
		stale := primaryObs(SourceGlobalping, "gp-1", 12389, "Rostelecom", "95.167.10.1", now.Add(-15*24*time.Hour), ObsUnreachable, FailureIPLayerDenied)
		nonRU := primaryObs(SourceGlobalping, "gp-2", 3320, "DTAG", "80.156.1.1", now, ObsUnreachable, FailureIPLayerDenied)
		nonRU.EgressCountry = "DE"
		unverified := primaryObs(SourceObratno, "ob-3", 8359, "MTS", "213.87.10.2", now, ObsUnreachable, FailureIPLayerDenied)
		unverified.EgressVerified = false
		badControl := primaryObs(SourcePublicRUVantage, "pub-4", 31133, "MegaFon", "85.26.20.2", now, ObsUnreachable, FailureIPLayerDenied)
		badControl.ControlOK = false

		res := EvaluateConsensus(target, []Observation{stale, nonRU, unverified, badControl}, now)
		if res.Verdict != VerdictUnknown || res.ValidPrimaryObservations != 0 || res.UnknownObservations != 4 {
			t.Fatalf("expected all invalid primary obs to be UNKNOWN: %+v", res)
		}
		if res.ExcludeAllowed || res.IncludeAllowed {
			t.Fatalf("invalid primary observations must never allow exclusion/inclusion: %+v", res)
		}
	})
}

func TestAuxiliaryCheburcheckAndRKNTestCannotDecideAlone(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	target := Target{
		ID:             "aux-only:blocked.example",
		Domain:         "blocked.example",
		IP:             "198.51.100.10",
		Prefix:         "198.51.100.0/24",
		ExpectedPolicy: "DIRECT_REQUIRED",
		Reason:         ReasonDisputedRoute,
	}

	cheburSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"blocked":       true,
			"status":        "BLOCKED",
			"failure_layer": "IP_LAYER_DENIED",
			"details":       "auxiliary block signal",
		})
	}))
	defer cheburSrv.Close()

	rknSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"blocked":       true,
			"status":        "BLOCKED",
			"failure_layer": "IP_LAYER_DENIED",
			"details":       "auxiliary RKN test signal",
		})
	}))
	defer rknSrv.Close()

	runner := &Runner{
		Sources: []ProbeSource{
			&CheburcheckSource{BaseURL: cheburSrv.URL, HTTPClient: cheburSrv.Client()},
			&RKNTestSource{BaseURL: rknSrv.URL, HTTPClient: rknSrv.Client()},
		},
		Budget: 5,
		Now:    func() time.Time { return now },
	}
	report := runner.Run(context.Background(), []Target{target})
	if len(report.Assessments) != 1 {
		t.Fatalf("expected 1 assessment, got %d", len(report.Assessments))
	}
	a := report.Assessments[0]
	if a.Verdict != VerdictUnknown {
		t.Fatalf("auxiliary-only evidence must produce UNKNOWN, got %s", a.Verdict)
	}
	if a.ExcludeAllowed || a.IncludeAllowed || a.IndependentIPLayerBlockConfirmed {
		t.Fatalf("auxiliary-only evidence must NEVER decide exclusion/inclusion: %+v", a)
	}
	if !a.Auxiliary.CannotDecideAlone || !a.Auxiliary.BlockedAloneAttempt || a.Auxiliary.BlockedSignals != 2 {
		t.Fatalf("expected auxiliary corroboration metadata to record blocked-alone attempt: %+v", a.Auxiliary)
	}
	// Even if a caller forged TierPrimary on cheburcheck/rkntest observations, engine must still isolate them.
	forged := Observation{
		Source:         SourceCheburcheck,
		Tier:           TierPrimary,
		Collector:      "forged-chebur",
		RUASN:          12389,
		EgressIP:       "95.167.10.1",
		EgressCountry:  "RU",
		EgressVerified: true,
		ControlOK:      true,
		ObservedAt:     now,
		Status:         ObsUnreachable,
		FailureLayer:   FailureIPLayerDenied,
	}
	forged2 := forged
	forged2.Source = SourceRKNTest
	forged2.Collector = "forged-rkn"
	forged2.RUASN = 8359
	forged2.EgressIP = "213.87.10.2"
	res := EvaluateConsensus(target, []Observation{forged, forged2}, now)
	if res.Verdict != VerdictUnknown || res.ExcludeAllowed || res.ValidPrimaryObservations != 0 {
		t.Fatalf("forged primary tier on Cheburcheck/RKN Test must still be isolated as auxiliary: %+v", res)
	}
}

func TestOperatorDivergenceBetweenRussianASNs(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	target := Target{
		ID:             "div:service.ru",
		Domain:         "service.ru",
		IP:             "203.0.113.5",
		ExpectedPolicy: "DIRECT_REQUIRED",
		Reason:         ReasonDisputedRoute,
	}

	t.Run("reachability split across Russian operators", func(t *testing.T) {
		obs := []Observation{
			primaryObs(SourceGlobalping, "gp-rtk", 12389, "Rostelecom", "95.167.10.1", now, ObsReachable, FailureNone),
			primaryObs(SourceObratno, "ob-mts", 8359, "MTS", "213.87.10.2", now, ObsUnreachable, FailureTLSSNI),
			primaryObs(SourcePublicRUVantage, "pub-mf", 31133, "MegaFon", "85.26.20.2", now, ObsReachable, FailureNone),
		}
		res := EvaluateConsensus(target, obs, now)
		if res.Verdict != VerdictOperatorDivergence {
			t.Fatalf("expected OPERATOR_DIVERGENCE, got %s", res.Verdict)
		}
		if !res.OperatorDivergence.Detected || res.OperatorDivergence.Kind != "REACHABILITY_SPLIT" {
			t.Fatalf("expected REACHABILITY_SPLIT divergence: %+v", res.OperatorDivergence)
		}
		if !slices.Equal(res.OperatorDivergence.ReachableASNs, []uint32{12389, 31133}) || !slices.Equal(res.OperatorDivergence.UnreachableASNs, []uint32{8359}) {
			t.Fatalf("unexpected operator split ASNs: %+v", res.OperatorDivergence)
		}
		if res.ExcludeAllowed || res.IncludeAllowed || !res.ManualReview {
			t.Fatalf("operator divergence must block automatic exclusion/inclusion: %+v", res)
		}
	})

	t.Run("failure layer split across Russian operators", func(t *testing.T) {
		obs := []Observation{
			primaryObs(SourceGlobalping, "gp-rtk", 12389, "Rostelecom", "95.167.10.1", now, ObsUnreachable, FailureIPLayerDenied),
			primaryObs(SourceObratno, "ob-mts", 8359, "MTS", "213.87.10.2", now, ObsUnreachable, FailureTLSSNI),
		}
		res := EvaluateConsensus(target, obs, now)
		if !res.OperatorDivergence.Detected || res.OperatorDivergence.Kind != "FAILURE_LAYER_SPLIT" {
			t.Fatalf("expected FAILURE_LAYER_SPLIT divergence: %+v", res.OperatorDivergence)
		}
		// Only one ASN had IP_LAYER_DENIED, so IP-layer consensus must be false.
		if res.IndependentIPLayerBlockConfirmed || res.ExcludeAllowed {
			t.Fatalf("mixed IP/TLS failure across 2 ASNs must not confirm IP-layer exclusion: %+v", res)
		}
	})

	t.Run("DNS answer divergence across Russian operators", func(t *testing.T) {
		a := primaryObs(SourceGlobalping, "gp-rtk", 12389, "Rostelecom", "95.167.10.1", now, ObsReachable, FailureNone)
		a.DNS.A = []string{"203.0.113.10"}
		b := primaryObs(SourceObratno, "ob-mts", 8359, "MTS", "213.87.10.2", now, ObsReachable, FailureNone)
		b.DNS.A = []string{"198.51.100.20"}
		res := EvaluateConsensus(target, []Observation{a, b}, now)
		if !res.OperatorDivergence.Detected || res.OperatorDivergence.Kind != "DNS_DIVERGENCE" {
			t.Fatalf("expected DNS_DIVERGENCE: %+v", res.OperatorDivergence)
		}
	})

	t.Run("single RU ASN flapping yields UNKNOWN instead of OPERATOR_DIVERGENCE", func(t *testing.T) {
		obs := []Observation{
			primaryObs(SourceGlobalping, "gp-rtk-1", 12389, "Rostelecom", "95.167.10.1", now, ObsReachable, FailureNone),
			primaryObs(SourceObratno, "ob-rtk-2", 12389, "Rostelecom", "95.167.10.2", now, ObsUnreachable, FailureTLSSNI),
		}
		res := EvaluateConsensus(target, obs, now)
		if res.Verdict != VerdictUnknown || res.SafeAction != "RETAIN_AND_RECHECK" {
			t.Fatalf("single-ASN flapping must yield UNKNOWN/RETAIN_AND_RECHECK, got verdict=%s action=%s", res.Verdict, res.SafeAction)
		}
		if res.OperatorDivergence.Detected {
			t.Fatalf("single-ASN flapping must not be classified as inter-operator divergence: %+v", res.OperatorDivergence)
		}
		if res.ExcludeAllowed || res.IncludeAllowed {
			t.Fatalf("single-ASN flapping must never authorize inclusion or exclusion: %+v", res)
		}
	})
}

func TestSingleFailurePreservesHoldUnder48Hours(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	target := Target{
		ID:             "hold:198.51.100.0/24",
		IP:             "198.51.100.1",
		Prefix:         "198.51.100.0/24",
		ExpectedPolicy: "DIRECT_REQUIRED",
		Reason:         ReasonDisputedRoute,
	}

	// First single-ASN failure at T0: MUST NOT exclude; opens non-renewable 48h HOLD.
	obs1 := []Observation{
		primaryObs(SourceGlobalping, "gp-rtk", 12389, "Rostelecom", "95.167.10.1", t0, ObsUnreachable, FailureIPLayerDenied),
	}
	res1 := EvaluateConsensus(target, obs1, t0)
	if res1.Verdict != VerdictHoldPending || res1.ExcludeAllowed || !res1.HoldActive || res1.HoldExpired {
		t.Fatalf("single failure must trigger HOLD_PENDING without exclusion: %+v", res1)
	}
	if res1.HoldDiagnostics["hold_failure_state"] != "FAILURE_WINDOW_OPEN" || res1.HoldDiagnostics["hold_remaining_hours"] != 48.0 {
		t.Fatalf("unexpected initial HOLD diagnostics: %+v", res1.HoldDiagnostics)
	}
	firstFailedAt, _ := res1.HoldDiagnostics["first_failed_at"].(string)
	if firstFailedAt == "" {
		t.Fatalf("missing first_failed_at anchor: %+v", res1.HoldDiagnostics)
	}

	// Repeat single-ASN failure at T0 + 24h: MUST preserve earliest first_failed_at (non-renewable 48h HOLD).
	t24 := t0.Add(24 * time.Hour)
	target.PreviousHoldState = map[string]any{
		"prefix":             target.Prefix,
		"first_failed_at":    firstFailedAt,
		"checked_at":         t0.Format(time.RFC3339),
		"hold_failure_state": "FAILURE_WINDOW_OPEN",
	}
	obs2 := []Observation{
		primaryObs(SourceGlobalping, "gp-rtk", 12389, "Rostelecom", "95.167.10.1", t24, ObsUnreachable, FailureIPLayerDenied),
	}
	res2 := EvaluateConsensus(target, obs2, t24)
	if res2.Verdict != VerdictHoldPending || res2.ExcludeAllowed || !res2.HoldActive {
		t.Fatalf("repeat single failure at 24h must remain in HOLD without exclusion: %+v", res2)
	}
	if res2.HoldDiagnostics["first_failed_at"] != firstFailedAt || res2.HoldDiagnostics["hold_remaining_hours"] != 24.0 {
		t.Fatalf("HOLD window must not renew on repeat failure: %+v", res2.HoldDiagnostics)
	}

	// Past 48h (T0 + 49h) with still only 1 RU ASN: HOLD expires -> manual review, still NO auto-exclusion.
	t49 := t0.Add(49 * time.Hour)
	target.PreviousHoldState["checked_at"] = t24.Format(time.RFC3339)
	obs3 := []Observation{
		primaryObs(SourceGlobalping, "gp-rtk", 12389, "Rostelecom", "95.167.10.1", t49, ObsUnreachable, FailureIPLayerDenied),
	}
	res3 := EvaluateConsensus(target, obs3, t49)
	if res3.Verdict != VerdictHoldPending || res3.ExcludeAllowed || !res3.HoldExpired {
		t.Fatalf("expired HOLD with single ASN must require manual review without exclusion: %+v", res3)
	}
	if res3.HoldDiagnostics["hold_failure_state"] != "FAILURE_WINDOW_EXPIRED" || res3.HoldDiagnostics["hold_remaining_hours"] != 0.0 {
		t.Fatalf("unexpected expired HOLD diagnostics: %+v", res3.HoldDiagnostics)
	}
}

func TestUnknownVantageDoesNotDistortPrecisionOrRecall(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	tTP := Target{ID: "tp", Domain: "bank.ru", ExpectedPolicy: "DIRECT_REQUIRED", Reason: ReasonDisputedRoute}
	tFN := Target{ID: "fn", Domain: "down.ru", ExpectedPolicy: "DIRECT_REQUIRED", Reason: ReasonDisputedRoute}
	tTN := Target{ID: "tn", Domain: "blocked-foreign.example", ExpectedPolicy: "PROXY_REQUIRED", Reason: ReasonDisputedRoute}
	tUnk := Target{ID: "unk", Domain: "vantage-down.ru", ExpectedPolicy: "DIRECT_REQUIRED", Reason: ReasonDisputedRoute}
	tHold := Target{ID: "hold", Domain: "transient.ru", ExpectedPolicy: "DIRECT_REQUIRED", Reason: ReasonDisputedRoute}
	tDiv := Target{ID: "div", Domain: "split.ru", ExpectedPolicy: "DIRECT_REQUIRED", Reason: ReasonDisputedRoute}

	base := []TargetAssessment{
		EvaluateConsensus(tTP, []Observation{
			primaryObs(SourceGlobalping, "gp-1", 12389, "Rostelecom", "95.167.10.1", now, ObsReachable, FailureNone),
			primaryObs(SourceObratno, "ob-1", 8359, "MTS", "213.87.10.2", now, ObsReachable, FailureNone),
		}, now),
		EvaluateConsensus(tFN, []Observation{
			primaryObs(SourceGlobalping, "gp-1", 12389, "Rostelecom", "95.167.10.1", now, ObsUnreachable, FailureIPLayerDenied),
			primaryObs(SourceObratno, "ob-1", 8359, "MTS", "213.87.10.2", now, ObsUnreachable, FailureIPLayerDenied),
		}, now),
		EvaluateConsensus(tTN, []Observation{
			primaryObs(SourceGlobalping, "gp-1", 12389, "Rostelecom", "95.167.10.1", now, ObsUnreachable, FailureIPLayerDenied),
			primaryObs(SourceObratno, "ob-1", 8359, "MTS", "213.87.10.2", now, ObsUnreachable, FailureIPLayerDenied),
		}, now),
	}
	mBase := ComputeMetrics(base)
	if mBase.SampleSize != 3 || mBase.EvaluatedCount != 3 || mBase.UnknownCount != 0 || mBase.TP != 1 || mBase.FN != 1 || mBase.TN != 1 || mBase.FP != 0 {
		t.Fatalf("unexpected base metrics: %+v", mBase)
	}
	if mBase.Precision == nil || *mBase.Precision != 1.0 || mBase.Recall == nil || *mBase.Recall != 0.5 {
		t.Fatalf("unexpected base precision/recall: %+v", mBase)
	}

	// Add unavailable vantage, HOLD_PENDING, and OPERATOR_DIVERGENCE targets.
	// Precision and Recall MUST NOT improve, and SampleSize + UNKNOWN MUST reflect them.
	withUnknowns := append(slices.Clone(base),
		EvaluateConsensus(tUnk, []Observation{unknownObservation(SourceGlobalping, TierPrimary, "gp-down", now, "HTTP_503")}, now),
		EvaluateConsensus(tHold, []Observation{primaryObs(SourceGlobalping, "gp-1", 12389, "Rostelecom", "95.167.10.1", now, ObsUnreachable, FailureIPLayerDenied)}, now),
		EvaluateConsensus(tDiv, []Observation{
			primaryObs(SourceGlobalping, "gp-1", 12389, "Rostelecom", "95.167.10.1", now, ObsReachable, FailureNone),
			primaryObs(SourceObratno, "ob-1", 8359, "MTS", "213.87.10.2", now, ObsUnreachable, FailureTLSSNI),
		}, now),
	)
	mWith := ComputeMetrics(withUnknowns)
	if mWith.SampleSize != 6 || mWith.EvaluatedCount != 3 || mWith.UnknownCount != 3 || mWith.HoldPendingCount != 1 || mWith.OperatorDivergenceCount != 1 {
		t.Fatalf("unexpected metrics with unknowns: %+v", mWith)
	}
	if mWith.TP != mBase.TP || mWith.TN != mBase.TN || mWith.FP != mBase.FP || mWith.FN != mBase.FN {
		t.Fatalf("UNKNOWN/HOLD/DIVERGENCE distorted confusion matrix: base=%+v with=%+v", mBase, mWith)
	}
	if *mWith.Precision != *mBase.Precision || *mWith.Recall != *mBase.Recall {
		t.Fatalf("UNKNOWN observations altered precision/recall: base=(%v,%v) with=(%v,%v)", *mBase.Precision, *mBase.Recall, *mWith.Precision, *mWith.Recall)
	}

	// All-UNKNOWN batch must have nil Precision and nil Recall (never 1.0).
	allUnk := ComputeMetrics([]TargetAssessment{
		EvaluateConsensus(tUnk, []Observation{unknownObservation(SourceGlobalping, TierPrimary, "gp-down", now, "HTTP_503")}, now),
	})
	if allUnk.Precision != nil || allUnk.Recall != nil || allUnk.UnknownCount != 1 || allUnk.SampleSize != 1 {
		t.Fatalf("all-UNKNOWN batch must not fabricate precision/recall: %+v", allUnk)
	}
}

func TestPriorityQueueOrderDedupAndBudget(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	targets := []Target{
		{ID: "cand-1", Prefix: "198.51.100.0/24", Reason: ReasonNewCandidate, EnqueuedAt: now},
		{ID: "bgp-1", Prefix: "203.0.113.0/24", Reason: ReasonBGPChange, EnqueuedAt: now},
		{ID: "reg-1", Domain: "reg.ru", Reason: ReasonRegression, EnqueuedAt: now},
		{ID: "disp-1", Domain: "disp.ru", Reason: ReasonDisputedRoute, EnqueuedAt: now},
		// Duplicate of cand-1 upgraded to DISPUTED_ROUTE
		{ID: "disp-upgrade", Prefix: "198.51.100.0/24", Reason: ReasonDisputedRoute, EnqueuedAt: now.Add(time.Minute)},
	}
	selected, deferred := BuildPriorityQueue(targets, 3)
	if len(selected) != 3 || len(deferred) != 1 {
		t.Fatalf("expected 3 selected and 1 deferred, got %d / %d", len(selected), len(deferred))
	}
	wantReasons := []PriorityReason{ReasonDisputedRoute, ReasonDisputedRoute, ReasonRegression}
	for i, want := range wantReasons {
		if selected[i].Reason != want {
			t.Fatalf("selected[%d] reason=%s, want %s (full=%+v)", i, selected[i].Reason, want, selected)
		}
	}
	if deferred[0].Reason != ReasonBGPChange {
		t.Fatalf("expected deferred BGP_CHANGE, got %+v", deferred[0])
	}
}

func TestDirectCheckRunnerFourLayersOffline(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	var seenSNI string
	var mu sync.Mutex

	// Local loopback HTTPS server verifying SNI and serving both OK and block-page paths.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocked" {
			w.Header().Set("Location", "http://warning.rt.ru/?id=123")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			seenSNI = hello.ServerName
			mu.Unlock()
			if hello.ServerName == "sni-blocked.example" {
				return nil, errors.New("simulated SNI reset")
			}
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	// Map target public test IP to local loopback httptest listener without any external network call.
	loopAddr := srv.Listener.Addr().String()
	loopDialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", loopAddr)
	}
	vantage := VantageInfo{
		Source:         SourcePublicRUVantage,
		Collector:      "pub-ru-msk-1",
		RUASN:          12389,
		OperatorName:   "Rostelecom",
		EgressIP:       "95.167.10.1",
		EgressCountry:  "RU",
		EgressVerified: true,
	}

	// 1. Full 4-layer success (DNS A/AAAA + TCP/443 + TLS with explicit SNI + HTTP 200)
	runnerOK := &DirectCheckRunner{Deps: DirectCheckDeps{
		LookupIPAddr: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")}, nil
		},
		DialContext: loopDialer,
		TLSConfig:   &tls.Config{RootCAs: pool, InsecureSkipVerify: true},
	}}
	obsOK := runnerOK.Execute(context.Background(), vantage, Target{Domain: "service.ru", SNI: "service.ru", Port: 443}, now)
	mu.Lock()
	gotSNI := seenSNI
	mu.Unlock()
	if gotSNI != "service.ru" {
		t.Fatalf("expected TLS SNI=service.ru, got %q", gotSNI)
	}
	if obsOK.Status != ObsReachable || !obsOK.DNS.Performed || len(obsOK.DNS.A) != 1 || len(obsOK.DNS.AAAA) != 1 ||
		!obsOK.TCP443.Connected || !obsOK.TLSSNI.HandshakeOK || !obsOK.HTTP.Reachable || obsOK.HTTP.StatusCode != 200 {
		t.Fatalf("expected full 4-layer REACHABLE observation: %+v", obsOK)
	}
	if obsOK.TLSSNI.CertValid {
		t.Fatalf("CertValid must be false when InsecureSkipVerify is true: %+v", obsOK.TLSSNI)
	}

	// 1b. IP-only target with strict RootCAs (no SNI, InsecureSkipVerify=false) verifies IP SAN and sets CertValid=true
	runnerIPVerified := &DirectCheckRunner{Deps: DirectCheckDeps{
		DialContext: loopDialer,
		TLSConfig:   &tls.Config{RootCAs: pool},
	}}
	obsIP := runnerIPVerified.Execute(context.Background(), vantage, Target{IP: "127.0.0.1", Port: 443}, now)
	if obsIP.Status != ObsReachable || !obsIP.TLSSNI.HandshakeOK || !obsIP.TLSSNI.CertValid {
		t.Fatalf("IP-only target with valid IP SAN cert must succeed with CertValid=true: %+v", obsIP)
	}

	// 1c. IP-only target with TLSConfig == nil must NOT fail with Go's "either ServerName or InsecureSkipVerify" error
	runnerNilTLS := &DirectCheckRunner{Deps: DirectCheckDeps{
		DialContext: loopDialer,
	}}
	obsNilTLS := runnerNilTLS.Execute(context.Background(), vantage, Target{IP: "127.0.0.1", Port: 443}, now)
	if strings.Contains(obsNilTLS.TLSSNI.Error, "either ServerName or InsecureSkipVerify") {
		t.Fatalf("DirectCheckRunner with TLSConfig=nil must set ServerName for IP-only target, got error: %q", obsNilTLS.TLSSNI.Error)
	}

	// 2. TLS SNI interruption (TCP/443 succeeds, TLS handshake with SNI fails -> TLS_SNI_BLOCKED)
	obsSNI := runnerOK.Execute(context.Background(), vantage, Target{Domain: "sni-blocked.example", SNI: "sni-blocked.example", Port: 443}, now)
	if obsSNI.Status != ObsUnreachable || !obsSNI.TCP443.Connected || obsSNI.TLSSNI.HandshakeOK || obsSNI.FailureLayer != FailureTLSSNI {
		t.Fatalf("expected TLS_SNI_BLOCKED: %+v", obsSNI)
	}

	// 3. HTTP ISP block-page redirect detection
	obsHTTPBlock := runnerOK.Execute(context.Background(), vantage, Target{Domain: "service.ru", SNI: "service.ru", HTTPURL: "https://service.ru/blocked", Port: 443}, now)
	if obsHTTPBlock.Status != ObsUnreachable || !obsHTTPBlock.HTTP.BlockPageDetected || obsHTTPBlock.FailureLayer != FailureHTTPBlocked {
		t.Fatalf("expected HTTP_BLOCKED block-page detection: %+v", obsHTTPBlock)
	}

	// 4. DNS sinkhole tampering detection (127.0.0.1 returned for public domain)
	runnerTamper := &DirectCheckRunner{Deps: DirectCheckDeps{
		LookupIPAddr: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		DialContext: loopDialer,
	}}
	obsTamper := runnerTamper.Execute(context.Background(), vantage, Target{Domain: "tampered.example"}, now)
	if obsTamper.Status != ObsUnreachable || !obsTamper.DNS.Tampered || obsTamper.FailureLayer != FailureDNSTampered {
		t.Fatalf("expected DNS_TAMPERED: %+v", obsTamper)
	}

	// 5. TCP/443 timeout -> IP_LAYER_DENIED
	runnerTCPFail := &DirectCheckRunner{Deps: DirectCheckDeps{
		LookupIPAddr: runnerOK.Deps.LookupIPAddr,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, context.DeadlineExceeded
		},
	}}
	obsTCP := runnerTCPFail.Execute(context.Background(), vantage, Target{Domain: "ip-blocked.example"}, now)
	if obsTCP.Status != ObsUnreachable || obsTCP.TCP443.Connected || obsTCP.FailureLayer != FailureIPLayerDenied {
		t.Fatalf("expected IP_LAYER_DENIED on TCP/443 failure: %+v", obsTCP)
	}

	// 6. Control check failure -> UNKNOWN (not UNREACHABLE!)
	runnerBadCtrl := &DirectCheckRunner{Deps: DirectCheckDeps{
		ControlCheck: func(ctx context.Context) bool { return false },
		LookupIPAddr: runnerOK.Deps.LookupIPAddr,
		DialContext:  loopDialer,
	}}
	obsCtrl := runnerBadCtrl.Execute(context.Background(), vantage, Target{Domain: "service.ru"}, now)
	if obsCtrl.Status != ObsUnknown || obsCtrl.UnknownReason != "VANTAGE_CONTROL_FAILED" {
		t.Fatalf("failed control check must yield UNKNOWN: %+v", obsCtrl)
	}
}

func TestPublicProbeSourcesOfflineMocks(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	target := Target{
		ID:             "multi:service.ru",
		Domain:         "service.ru",
		IP:             "93.184.216.34",
		SNI:            "service.ru",
		ExpectedPolicy: "DIRECT_REQUIRED",
		Reason:         ReasonDisputedRoute,
	}

	// 1. Mock Globalping REST server (DNS A/AAAA + HTTPS + RU control probe pinned via measurementId)
	gpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/measurements":
			var req globalpingMeasurementReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			id := "m-http"
			if req.Type == "dns" {
				q := req.MeasurementOptions["query"].(map[string]any)["type"].(string)
				id = "m-dns-" + q
			} else if req.Target == defaultGlobalpingControlTarget {
				id = "m-ctrl"
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/measurements/m-dns-A":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m-dns-A", "status": "finished",
				"results": []map[string]any{
					{"probe": map[string]any{"country": "RU", "city": "Moscow", "asn": 12389, "network": "Rostelecom", "ipAddress": "95.167.10.1"},
						"result": map[string]any{"status": "finished", "answers": []map[string]any{{"type": "A", "value": "93.184.216.34"}}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/measurements/m-dns-AAAA":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m-dns-AAAA", "status": "finished",
				"results": []map[string]any{
					{"probe": map[string]any{"country": "RU", "city": "Moscow", "asn": 12389, "network": "Rostelecom", "ipAddress": "95.167.10.1"},
						"result": map[string]any{"status": "finished", "answers": []map[string]any{{"type": "AAAA", "value": "2606:2800:220:1:248:1893:25c8:1946"}}}},
				},
			})
		case r.Method == http.MethodGet && (r.URL.Path == "/v1/measurements/m-http" || r.URL.Path == "/v1/measurements/m-ctrl"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": strings.TrimPrefix(r.URL.Path, "/v1/measurements/"), "status": "finished",
				"results": []map[string]any{
					{"probe": map[string]any{"country": "RU", "city": "Moscow", "asn": 12389, "network": "Rostelecom", "ipAddress": "95.167.10.1"},
						"result": map[string]any{"status": "finished", "statusCode": 200, "tls": map[string]any{"authorized": true, "protocol": "TLSv1.3", "cipherName": "TLS_AES_128_GCM_SHA256"}}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gpSrv.Close()

	// 2. Mock VPN Gate CSV directory server (1 RU relay + 1 JP relay to verify filtering)
	vgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, "*vpn_servers")
		_, _ = fmt.Fprintln(w, "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64")
		_, _ = fmt.Fprintln(w, "vpn-jp-1,203.0.113.99,900000,10,100000,Japan,JP,10,1000,100,1000,2weeks,JP-Op,,")
		_, _ = fmt.Fprintln(w, "vpn-ru-1,85.26.20.2,850000,20,100000,Russian Federation,RU,15,2000,200,2000,2weeks,MegaFon-Relay,,")
		_, _ = fmt.Fprintln(w, "*")
	}))
	defer vgSrv.Close()

	// 3. Mock Obratno JSON probe server
	obSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(PublicProbePayload{
			VantageResults: []PublicProbeEntry{
				{
					Collector: "obratno-spb", RUASN: 8359, OperatorName: "MTS",
					EgressIP: "213.87.10.2", EgressCountry: "RU", EgressVerified: true, ControlOK: true,
					DNS:    DNSCheckResult{Performed: true, A: []string{"93.184.216.34"}, StatusA: "OK"},
					TCP443: TCPCheckResult{Performed: true, Port: 443, Connected: true, ErrorKind: "OK"},
					TLSSNI: TLSCheckResult{Performed: true, SNI: "service.ru", HandshakeOK: true, CertValid: true},
					HTTP:   HTTPCheckResult{Performed: true, StatusCode: 200, Reachable: true},
					Status: "REACHABLE",
				},
			},
		})
	}))
	defer obSrv.Close()

	// 4. Mock Public RU vantage endpoint that returns HTTP 503 (tests graceful UNKNOWN handling)
	downPubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer downPubSrv.Close()

	// 5. Mock Cheburcheck & RKN Test auxiliary servers
	auxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"reachable": true, "status": "REACHABLE", "details": "auxiliary ok"})
	}))
	defer auxSrv.Close()

	// Local loopback TLS server for VPN Gate executor
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	vgExec := &DirectCheckRunner{Deps: DirectCheckDeps{
		LookupIPAddr: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsSrv.Listener.Addr().String())
		},
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	}}

	runner := &Runner{
		Sources: []ProbeSource{
			&GlobalpingSource{BaseURL: gpSrv.URL, HTTPClient: gpSrv.Client(), PollInterval: time.Millisecond, MaxPolls: 2},
			&VPNGateSource{
				ListURL:    vgSrv.URL,
				HTTPClient: vgSrv.Client(),
				MaxRelays:  2,
				ASNResolver: func(ctx context.Context, ip string) (uint32, string, error) {
					if ip == "85.26.20.2" {
						return 31133, "MegaFon", nil
					}
					return 0, "", errors.New("unknown ip")
				},
				Executor: vgExec,
			},
			&ObratnoSource{BaseURL: obSrv.URL, HTTPClient: obSrv.Client()},
			&PublicRUVantageSource{
				Endpoints:  []PublicRUVantageEndpoint{{Name: "pub-down", EndpointURL: downPubSrv.URL}},
				HTTPClient: downPubSrv.Client(),
			},
			&CheburcheckSource{BaseURL: auxSrv.URL, HTTPClient: auxSrv.Client()},
			&RKNTestSource{BaseURL: auxSrv.URL, HTTPClient: auxSrv.Client()},
		},
		Budget: 5,
		Now:    func() time.Time { return now },
	}

	report := runner.Run(context.Background(), []Target{target})
	if report.Status != "COMPLETE" || len(report.Assessments) != 1 {
		t.Fatalf("expected COMPLETE report with 1 assessment: %+v", report)
	}
	a := report.Assessments[0]
	if a.Verdict != VerdictReachable || a.IndependentRUASNCount != 3 {
		t.Fatalf("expected REACHABLE_CONFIRMED across 3 independent RU ASNs (Globalping + VPN Gate + Obratno): %+v", a)
	}
	if !slices.Equal(a.IndependentRUASNs, []uint32{8359, 12389, 31133}) {
		t.Fatalf("unexpected RU ASNs: %v", a.IndependentRUASNs)
	}
	if a.UnknownObservations != 1 {
		t.Fatalf("expected 1 UNKNOWN observation from down public RU vantage, got %d (%v)", a.UnknownObservations, a.UnknownReasons)
	}
	if a.Auxiliary.TotalObservations != 2 || a.Auxiliary.ReachableSignals != 2 || !a.Auxiliary.CannotDecideAlone {
		t.Fatalf("expected 2 auxiliary observations from Cheburcheck + RKN Test: %+v", a.Auxiliary)
	}
	if report.Metrics.SampleSize != 1 || report.Metrics.UnknownVantageObservations != 1 || report.Metrics.TP != 1 || *report.Metrics.Precision != 1.0 || *report.Metrics.Recall != 1.0 {
		t.Fatalf("unexpected batch metrics: %+v", report.Metrics)
	}
	if !strings.Contains(report.Note, "isolated from production build") {
		t.Fatalf("unexpected report note: %q", report.Note)
	}
}

func TestGlobalpingWithoutProbeIPAddressPinnedLocationsAndControlCheck(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	target := Target{
		ID:             "gp-real:service.ru",
		Domain:         "service.ru",
		SNI:            "service.ru",
		ExpectedPolicy: "DIRECT_REQUIRED",
		Reason:         ReasonDisputedRoute,
	}

	var mu sync.Mutex
	var recordedReqs []globalpingMeasurementReq
	degradeSecondProbeControl := false

	gpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/measurements":
			var req globalpingMeasurementReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			recordedReqs = append(recordedReqs, req)
			mu.Unlock()
			id := "m-http"
			if req.Type == "dns" {
				q := req.MeasurementOptions["query"].(map[string]any)["type"].(string)
				id = "m-dns-" + q
			} else if req.Target == defaultGlobalpingControlTarget {
				id = "m-ctrl"
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/measurements/m-dns-A":
			// Real Globalping v1 responses omit probe.ipAddress and often share resolvers like 1.1.1.1 / 8.8.8.8.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m-dns-A", "status": "finished",
				"results": []map[string]any{
					{"probe": map[string]any{"country": "RU", "city": "Moscow", "asn": 12389, "network": "Rostelecom", "resolvers": []string{"1.1.1.1", "8.8.8.8"}},
						"result": map[string]any{"status": "finished", "answers": []map[string]any{{"type": "A", "value": "93.184.216.34"}}}},
					{"probe": map[string]any{"country": "RU", "city": "Saint Petersburg", "asn": 8359, "network": "MTS", "resolvers": []string{"1.1.1.1", "8.8.8.8"}},
						"result": map[string]any{"status": "finished", "answers": []map[string]any{{"type": "A", "value": "93.184.216.34"}}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/measurements/m-dns-AAAA":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m-dns-AAAA", "status": "finished",
				"results": []map[string]any{
					{"probe": map[string]any{"country": "RU", "city": "Moscow", "asn": 12389, "network": "Rostelecom", "resolvers": []string{"1.1.1.1"}},
						"result": map[string]any{"status": "finished", "answers": []map[string]any{{"type": "AAAA", "value": "2606:2800:220:1:248:1893:25c8:1946"}}}},
					{"probe": map[string]any{"country": "RU", "city": "Saint Petersburg", "asn": 8359, "network": "MTS", "resolvers": []string{"1.1.1.1"}},
						"result": map[string]any{"status": "finished", "answers": []map[string]any{{"type": "AAAA", "value": "2606:2800:220:1:248:1893:25c8:1946"}}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/measurements/m-http":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m-http", "status": "finished",
				"results": []map[string]any{
					{"probe": map[string]any{"country": "RU", "city": "Moscow", "asn": 12389, "network": "Rostelecom", "resolvers": []string{"1.1.1.1", "8.8.8.8"}},
						"result": map[string]any{"status": "finished", "statusCode": 200, "tls": map[string]any{"authorized": true, "protocol": "TLSv1.3", "cipherName": "TLS_AES_128_GCM_SHA256"}}},
					{"probe": map[string]any{"country": "RU", "city": "Saint Petersburg", "asn": 8359, "network": "MTS", "resolvers": []string{"1.1.1.1", "8.8.8.8"}},
						"result": map[string]any{"status": "finished", "statusCode": 200, "tls": map[string]any{"authorized": true, "protocol": "TLSv1.3", "cipherName": "TLS_AES_128_GCM_SHA256"}}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/measurements/m-ctrl":
			mu.Lock()
			degraded := degradeSecondProbeControl
			mu.Unlock()
			secondResult := map[string]any{"status": "finished", "statusCode": 200}
			if degraded {
				secondResult = map[string]any{"status": "failed", "error": "ETIMEDOUT"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "m-ctrl", "status": "finished",
				"results": []map[string]any{
					{"probe": map[string]any{"country": "RU", "city": "Moscow", "asn": 12389, "network": "Rostelecom", "resolvers": []string{"1.1.1.1"}},
						"result": map[string]any{"status": "finished", "statusCode": 200}},
					{"probe": map[string]any{"country": "RU", "city": "Saint Petersburg", "asn": 8359, "network": "MTS", "resolvers": []string{"1.1.1.1"}},
						"result": secondResult},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gpSrv.Close()

	src := &GlobalpingSource{
		BaseURL:      gpSrv.URL,
		HTTPClient:   gpSrv.Client(),
		Limit:        2,
		PollInterval: time.Millisecond,
		MaxPolls:     2,
	}

	// 1. Both RU ASNs healthy, no probe.ipAddress, identical Resolvers=["1.1.1.1","8.8.8.8"]
	obs := src.Probe(context.Background(), target, now)
	if len(obs) != 2 {
		t.Fatalf("expected 2 Globalping observations, got %d (%+v)", len(obs), obs)
	}
	for _, o := range obs {
		if o.EgressIP != "" {
			t.Fatalf("Globalping must NOT substitute resolver as EgressIP, got %q", o.EgressIP)
		}
		if o.EgressVerified {
			t.Fatalf("Globalping without probe.ipAddress must NOT set EgressVerified=true: %+v", o)
		}
		if !strings.HasPrefix(o.Collector, "globalping:") || !o.ControlOK || !o.DNS.Performed || len(o.DNS.A) != 1 || len(o.DNS.AAAA) != 1 {
			t.Fatalf("unexpected Globalping observation fields: %+v", o)
		}
	}
	// Verify measurement pinning: AAAA, HTTP, and control probe must pass locations="m-dns-A"
	mu.Lock()
	reqs := slices.Clone(recordedReqs)
	mu.Unlock()
	if len(reqs) != 4 {
		t.Fatalf("expected 4 Globalping measurements (A, AAAA, http, control), got %d", len(reqs))
	}
	for i := 1; i < len(reqs); i++ {
		if locStr, ok := reqs[i].Locations.(string); !ok || locStr != "m-dns-A" {
			t.Fatalf("measurement[%d] (%s %s) must pin locations to m-dns-A, got %#v", i, reqs[i].Type, reqs[i].Target, reqs[i].Locations)
		}
		if reqs[i].Limit != 0 {
			t.Fatalf("pinned measurement[%d] must omit limit, got %d", i, reqs[i].Limit)
		}
	}

	// Independent consensus across the 2 Globalping RU ASNs must succeed without EgressIP collision.
	res := EvaluateConsensus(target, obs, now)
	if res.Verdict != VerdictReachable || res.IndependentRUASNCount != 2 || !slices.Equal(res.IndependentRUASNs, []uint32{8359, 12389}) {
		t.Fatalf("expected REACHABLE_CONFIRMED across 2 Globalping RU ASNs without probe.ipAddress: %+v", res)
	}

	// 2. Degraded control probe on second RU ASN -> that probe becomes UNKNOWN, dropping consensus to 1 ASN -> VerdictUnknown.
	mu.Lock()
	degradeSecondProbeControl = true
	mu.Unlock()
	obsDegraded := src.Probe(context.Background(), target, now)
	if len(obsDegraded) != 2 {
		t.Fatalf("expected 2 observations, got %d", len(obsDegraded))
	}
	if obsDegraded[1].ControlOK || obsDegraded[1].Status != ObsUnknown || obsDegraded[1].UnknownReason != "GLOBALPING_PROBE_OFFLINE_OR_CONTROL_FAILED" {
		t.Fatalf("degraded control probe must yield UNKNOWN: %+v", obsDegraded[1])
	}
	resDegraded := EvaluateConsensus(target, obsDegraded, now)
	if resDegraded.Verdict != VerdictUnknown || resDegraded.ValidPrimaryObservations != 1 || resDegraded.UnknownObservations != 1 {
		t.Fatalf("expected UNKNOWN when second probe fails control check: %+v", resDegraded)
	}

	// 3. Non-Globalping sources with empty EgressIP must STILL be rejected strictly.
	nonGPNoIP := Observation{
		Source: SourceObratno, Tier: TierPrimary, Collector: "obratno:msk:AS12389:0",
		RUASN: 12389, EgressIP: "", EgressCountry: "RU", EgressVerified: false,
		ControlOK: true, ObservedAt: now, Status: ObsReachable,
	}
	if ok, reason := ValidatePrimaryObservation(nonGPNoIP, now); ok || reason != "UNVERIFIED_RU_EGRESS" {
		t.Fatalf("non-Globalping source without EgressIP must fail validation strictly: ok=%v reason=%q", ok, reason)
	}
}

func TestRunnerSkipsProbingAggregatedCIDRWithoutConcreteHost(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	probeCalls := 0
	spySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeCalls++
		http.Error(w, "must never be called for aggregated CIDR", http.StatusInternalServerError)
	}))
	defer spySrv.Close()

	runner := &Runner{
		Sources: []ProbeSource{
			&ObratnoSource{BaseURL: spySrv.URL, HTTPClient: spySrv.Client()},
			&VPNGateSource{AdapterURL: spySrv.URL, HTTPClient: spySrv.Client()},
		},
		Budget: 5,
		Now:    func() time.Time { return now },
	}
	report := runner.Run(context.Background(), []Target{
		{ID: "cidr-24", Prefix: "198.51.100.0/24", Reason: ReasonBGPChange},
	})
	if probeCalls != 0 {
		t.Fatalf("expected 0 probe calls for aggregated /24 without concrete host, got %d", probeCalls)
	}
	if len(report.Assessments) != 1 {
		t.Fatalf("expected 1 assessment, got %d", len(report.Assessments))
	}
	a := report.Assessments[0]
	if a.Verdict != VerdictUnknown || a.ExcludeAllowed || !slices.Contains(a.UnknownReasons, "NO_CONCRETE_HOST_FOR_PREFIX") {
		t.Fatalf("aggregated CIDR must yield UNKNOWN (NO_CONCRETE_HOST_FOR_PREFIX): %+v", a)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestGlobalpingSourceTokenHeaderAndRedaction(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	const dummyToken = "gp_dummy_test_token_12345"

	runCase := func(t *testing.T, token string) []string {
		t.Helper()
		var mu sync.Mutex
		var authHeaders []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			mu.Unlock()
			switch r.Method {
			case http.MethodPost:
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "meas-token-1"})
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":     "meas-token-1",
					"status": "finished",
					"results": []map[string]any{
						{
							"probe": map[string]any{
								"country": "RU",
								"city":    "Moscow",
								"asn":     12389,
								"network": "Rostelecom",
							},
							"result": map[string]any{
								"status":     "finished",
								"statusCode": 200,
							},
						},
					},
				})
			default:
				http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			}
		}))
		defer srv.Close()

		ctrlOK := true
		src := &GlobalpingSource{
			BaseURL:      srv.URL,
			Token:        token,
			HTTPClient:   srv.Client(),
			PollInterval: time.Millisecond,
			MaxPolls:     3,
			ControlOK:    &ctrlOK,
		}
		obs := src.Probe(context.Background(), Target{ID: "t1", IP: "93.184.216.34", Port: 443}, now)
		if len(obs) != 1 || obs[0].Status != ObsReachable {
			t.Fatalf("expected reachable observation, got %+v", obs)
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), authHeaders...)
	}

	t.Run("with token sends bearer auth on POST and GET", func(t *testing.T) {
		headers := runCase(t, "  "+dummyToken+"  ")
		if len(headers) < 2 {
			t.Fatalf("expected POST and GET calls, got %d", len(headers))
		}
		want := "Bearer " + dummyToken
		for i, h := range headers {
			if h != want {
				t.Fatalf("request %d Authorization header = %q, want %q", i, h, want)
			}
		}
	})

	t.Run("without token omits Authorization header", func(t *testing.T) {
		headers := runCase(t, "")
		if len(headers) < 2 {
			t.Fatalf("expected POST and GET calls, got %d", len(headers))
		}
		for i, h := range headers {
			if h != "" {
				t.Fatalf("request %d unexpected Authorization header = %q", i, h)
			}
		}
	})

	t.Run("token never leaks in error or observation JSON", func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("upstream failed with header Bearer %s", dummyToken)
			}),
		}
		src := &GlobalpingSource{
			BaseURL:      "https://globalping.invalid",
			Token:        dummyToken,
			HTTPClient:   client,
			PollInterval: time.Millisecond,
			MaxPolls:     1,
		}
		obs := src.Probe(context.Background(), Target{ID: "t-err", IP: "93.184.216.34", Port: 443}, now)
		if len(obs) != 1 || obs[0].Status != ObsUnknown {
			t.Fatalf("expected UNKNOWN observation, got %+v", obs)
		}
		if strings.Contains(obs[0].UnknownReason, dummyToken) {
			t.Fatalf("dummy token leaked into UnknownReason: %q", obs[0].UnknownReason)
		}
		if !strings.Contains(obs[0].UnknownReason, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] placeholder in UnknownReason: %q", obs[0].UnknownReason)
		}
		encoded, err := json.Marshal(obs)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), dummyToken) {
			t.Fatalf("dummy token leaked into serialized observation JSON: %s", string(encoded))
		}
	})
}
