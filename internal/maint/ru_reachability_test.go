package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

func TestReviewInvestigateUsesRUReachabilityConsensusAndHold(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	makeObs := func(src, col string, asn uint32, egress string, status reachability.ObservationStatus, layer reachability.FailureLayer) reachability.Observation {
		return reachability.Observation{
			Source: src, Tier: reachability.TierPrimary, Collector: col,
			RUASN: asn, EgressIP: egress, EgressCountry: "RU", EgressVerified: true, ControlOK: true,
			ObservedAt: now, Status: status, FailureLayer: layer,
			TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: status == reachability.ObsReachable},
		}
	}

	// 1. v41-reviewed-reachable-cdn.tsv: 2 independent RU ASNs -> RETAIN_AND_RENEW
	aReach := reachability.EvaluateConsensus(
		reachability.Target{ID: "cdn", IP: "198.51.100.1", ExpectedPolicy: "DIRECT_REQUIRED", Reason: reachability.ReasonDisputedRoute},
		[]reachability.Observation{
			makeObs(reachability.SourceGlobalping, "gp-1", 12389, "95.167.10.1", reachability.ObsReachable, reachability.FailureNone),
			makeObs(reachability.SourceObratno, "ob-1", 8359, "213.87.10.2", reachability.ObsReachable, reachability.FailureNone),
		},
		now,
	)
	res, err := InvestigateReviewEntry(ReviewInvestigationRequest{
		File: "v41-reviewed-reachable-cdn.tsv", Entry: "198.51.100.1", DateField: "review_after", Date: "2027-01-01",
		Probe: ReviewProbeEvidence{SourceStatus: "AVAILABLE", BGPState: "ANNOUNCED", Reachability: &aReach},
	}, now)
	if err != nil || res.Decision != "RETAIN_AND_RENEW" || res.SafeAction != "RENEW_REVIEW_DATE" {
		t.Fatalf("expected RETAIN_AND_RENEW on 2-ASN reachable consensus: %+v err=%v", res, err)
	}

	// 2. v41-reviewed-reachable-cdn.tsv: single-ASN failure -> HOLD_ACTIVE (not excluded!)
	aHold := reachability.EvaluateConsensus(
		reachability.Target{ID: "cdn-hold", IP: "198.51.100.1", Prefix: "198.51.100.0/24", ExpectedPolicy: "DIRECT_REQUIRED", Reason: reachability.ReasonDisputedRoute},
		[]reachability.Observation{
			makeObs(reachability.SourceGlobalping, "gp-1", 12389, "95.167.10.1", reachability.ObsUnreachable, reachability.FailureIPLayerDenied),
		},
		now,
	)
	resHold, err := InvestigateReviewEntry(ReviewInvestigationRequest{
		File: "v41-reviewed-reachable-cdn.tsv", Entry: "198.51.100.1", DateField: "review_after", Date: "2027-01-01",
		Probe: ReviewProbeEvidence{SourceStatus: "AVAILABLE", BGPState: "ANNOUNCED", Reachability: &aHold},
	}, now)
	if err != nil || resHold.Decision != "HOLD_ACTIVE" || resHold.AutoDelete || resHold.SafeAction != "RETAIN_WITHIN_HOLD_WINDOW" {
		t.Fatalf("single failure must retain within 48h HOLD without deletion: %+v err=%v", resHold, err)
	}

	// 3. v41-reviewed-unreachable.tsv: auxiliary-only Cheburcheck/RKN Test must NOT confirm IP-layer block
	aAuxOnly := reachability.EvaluateConsensus(
		reachability.Target{ID: "unreach-aux", Prefix: "203.0.113.0/24", ExpectedPolicy: "PROXY_REQUIRED", Reason: reachability.ReasonDisputedRoute},
		[]reachability.Observation{
			{Source: reachability.SourceCheburcheck, Tier: reachability.TierAuxiliary, AuxiliaryOnly: true, Status: reachability.ObsUnreachable, FailureLayer: reachability.FailureIPLayerDenied, ObservedAt: now},
			{Source: reachability.SourceRKNTest, Tier: reachability.TierAuxiliary, AuxiliaryOnly: true, Status: reachability.ObsUnreachable, FailureLayer: reachability.FailureIPLayerDenied, ObservedAt: now},
		},
		now,
	)
	resAux, err := InvestigateReviewEntry(ReviewInvestigationRequest{
		File: "v41-reviewed-unreachable.tsv", Entry: "203.0.113.0/24", DateField: "review_after", Date: "2027-01-01",
		Probe: ReviewProbeEvidence{SourceStatus: "AVAILABLE", BGPState: "ANNOUNCED", Reachability: &aAuxOnly},
	}, now)
	if err != nil || resAux.Decision != "INCONCLUSIVE" || resAux.Status != "SOURCE_UNAVAILABLE" {
		t.Fatalf("auxiliary-only evidence must not confirm reviewed-unreachable: %+v err=%v", resAux, err)
	}

	// 4. v41-reviewed-unreachable.tsv: operator divergence -> OPERATOR_DIVERGENCE manual review
	aDiv := reachability.EvaluateConsensus(
		reachability.Target{ID: "unreach-div", Prefix: "203.0.113.0/24", ExpectedPolicy: "PROXY_REQUIRED", Reason: reachability.ReasonDisputedRoute},
		[]reachability.Observation{
			makeObs(reachability.SourceGlobalping, "gp-1", 12389, "95.167.10.1", reachability.ObsReachable, reachability.FailureNone),
			makeObs(reachability.SourceObratno, "ob-1", 8359, "213.87.10.2", reachability.ObsUnreachable, reachability.FailureIPLayerDenied),
		},
		now,
	)
	resDiv, err := InvestigateReviewEntry(ReviewInvestigationRequest{
		File: "v41-reviewed-unreachable.tsv", Entry: "203.0.113.0/24", DateField: "review_after", Date: "2027-01-01",
		Probe: ReviewProbeEvidence{SourceStatus: "AVAILABLE", BGPState: "ANNOUNCED", Reachability: &aDiv},
	}, now)
	if err != nil || resDiv.Status != "OPERATOR_DIVERGENCE" || resDiv.SafeAction != "MANUAL_REVIEW_OPERATOR_DIVERGENCE" {
		t.Fatalf("operator divergence must require manual review: %+v err=%v", resDiv, err)
	}
}

func TestQueueRUReachabilityFromMaintenanceStatePriorities(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	findingsState := map[string]any{
		"findings": map[string]any{
			"AS64512:MOAS_OR_ORIGIN_CHANGE": map[string]any{
				"asn":      64512,
				"type":     "MOAS_OR_ORIGIN_CHANGE",
				"status":   "CONFIRMED",
				"prefixes": []any{"198.51.100.0/24"},
			},
			"AS64513:BGP_ANNOUNCEMENTS_DISAPPEARED": map[string]any{
				"asn":      64513,
				"type":     "BGP_ANNOUNCEMENTS_DISAPPEARED",
				"status":   "RESOLVED", // resolved must not be queued
				"prefixes": []any{"203.0.113.0/24"},
			},
		},
	}
	researchState := map[string]any{
		"candidates": map[string]any{
			"64520": map[string]any{
				"lifecycle_status":     "RESEARCH_PENDING",
				"active_ipv4_prefixes": []any{"192.0.2.0/24"},
			},
		},
	}
	targets := QueueRUReachabilityFromMaintenanceState(findingsState, researchState, now)
	selected, deferred := reachability.BuildPriorityQueue(targets, 10)
	if len(selected) != 2 || len(deferred) != 0 {
		t.Fatalf("expected 2 prioritized targets, got %d / %d (%+v)", len(selected), len(deferred), selected)
	}
	if selected[0].Reason != reachability.ReasonBGPChange || selected[1].Reason != reachability.ReasonNewCandidate {
		t.Fatalf("unexpected priority ordering: %+v", selected)
	}
	// Aggregated /24 prefixes must NEVER synthesize .0 as Target.IP.
	for _, tgt := range selected {
		if tgt.IP != "" {
			t.Fatalf("aggregated /24 target %+v must not populate .0 IP, got %q", tgt.ID, tgt.IP)
		}
	}
}

func TestBuildReviewReachabilityTargetDoesNotProbeNetworkAddressDotZero(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// 1. /24 CIDR in v41-reviewed-unreachable.tsv -> Prefix set, IP MUST be empty (not .0)
	tgt24, ok := buildReviewReachabilityTarget(reviewItem{
		File:  "v41-reviewed-unreachable.tsv",
		Entry: "198.51.100.0/24",
		Row:   map[string]string{"cidr": "198.51.100.0/24"},
	}, nil, now)
	if !ok || tgt24.Prefix != "198.51.100.0/24" || tgt24.IP != "" {
		t.Fatalf("expected /24 target without .0 IP, got ok=%v tgt=%+v", ok, tgt24)
	}

	// 2. /64 IPv6 CIDR -> Prefix set, IP MUST be empty (not ::)
	tgt64, ok := buildReviewReachabilityTarget(reviewItem{
		File:  "v41-reviewed-reachable-cdn.tsv",
		Entry: "2001:db8:abcd::/64",
		Row:   map[string]string{"address": "2001:db8:abcd::/64"},
	}, nil, now)
	if !ok || tgt64.Prefix != "2001:db8:abcd::/64" || tgt64.IP != "" {
		t.Fatalf("expected /64 target without network IP, got ok=%v tgt=%+v", ok, tgt64)
	}

	// 3. /32 host prefix and /128 IPv6 host prefix -> concrete IP populated
	tgt32, ok := buildReviewReachabilityTarget(reviewItem{
		File:  "v41-reviewed-unreachable.tsv",
		Entry: "198.51.100.7/32",
		Row:   map[string]string{"cidr": "198.51.100.7/32"},
	}, nil, now)
	if !ok || tgt32.IP != "198.51.100.7" || tgt32.Prefix != "198.51.100.7/32" {
		t.Fatalf("expected /32 host target with concrete IP, got ok=%v tgt=%+v", ok, tgt32)
	}
	tgt128, ok := buildReviewReachabilityTarget(reviewItem{
		File:  "v41-reviewed-reachable-cdn.tsv",
		Entry: "2001:db8::5/128",
		Row:   map[string]string{"address": "2001:db8::5/128"},
	}, nil, now)
	if !ok || tgt128.IP != "2001:db8::5" || tgt128.Prefix != "2001:db8::5/128" {
		t.Fatalf("expected /128 host target with concrete IP, got ok=%v tgt=%+v", ok, tgt128)
	}

	// 4. Domain target -> Domain + SNI populated
	tgtDom, ok := buildReviewReachabilityTarget(reviewItem{
		File:  "v41-reviewed-reachable-cdn.tsv",
		Entry: "cdn.example.ru",
		Row:   map[string]string{"address": "cdn.example.ru"},
	}, nil, now)
	if !ok || tgtDom.Domain != "cdn.example.ru" || tgtDom.SNI != "cdn.example.ru" || tgtDom.IP != "" {
		t.Fatalf("expected domain target, got ok=%v tgt=%+v", ok, tgtDom)
	}

	// 5. Running EvaluateDisputedRoutesReachability on /24 must skip probing and emit UNKNOWN (NO_CONCRETE_HOST_FOR_PREFIX).
	probed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probed = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	rep := EvaluateDisputedRoutesReachability(context.Background(), &reachability.Runner{
		Sources: []reachability.ProbeSource{&reachability.ObratnoSource{BaseURL: srv.URL, HTTPClient: srv.Client()}},
		Budget:  5,
		Now:     func() time.Time { return now },
	}, []reachability.Target{tgt24})
	if probed {
		t.Fatalf("aggregated /24 target must never trigger live probe against .0")
	}
	if len(rep.Assessments) != 1 || rep.Assessments[0].Verdict != reachability.VerdictUnknown || !slices.Contains(rep.Assessments[0].UnknownReasons, "NO_CONCRETE_HOST_FOR_PREFIX") {
		t.Fatalf("unexpected /24 assessment: %+v", rep.Assessments)
	}
}

func TestHoldAnchorPreservedAcrossHoldActiveUnknownHoldActive(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	t12 := t0.Add(12 * time.Hour)
	t24 := t0.Add(24 * time.Hour)

	dataDir := t.TempDir()
	// Minimal dated registries with one due host entry in v41-reviewed-reachable-cdn.tsv.
	writeFile := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("v41-reviewed-reachable-cdn.tsv",
		"address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n"+
			"198.51.100.7/32\tcdn\thttps://example.test/ev\t12389\tm1\t2026-10-01\t2026-12-31\n")

	statePath := filepath.Join(t.TempDir(), "v42-review-state.json")
	outPath := filepath.Join(t.TempDir(), "review_out.json")

	// Offline BGP client reporting ANNOUNCED for 198.51.100.7/32.
	bgpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"status": "ok",
				"data":   map[string]any{"asns": []map[string]any{{"asn": 64512}}},
			})
			return rec.Result(), nil
		}),
	}

	var mu sync.Mutex
	phase := "single_fail"
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		p := phase
		mu.Unlock()
		switch p {
		case "single_fail":
			_ = json.NewEncoder(w).Encode(reachability.PublicProbePayload{
				VantageResults: []reachability.PublicProbeEntry{
					{
						Collector: "ob-rtk", RUASN: 12389, OperatorName: "Rostelecom",
						EgressIP: "95.167.10.1", EgressCountry: "RU", EgressVerified: true, ControlOK: true,
						TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: false},
						Status: "UNREACHABLE", FailureLayer: string(reachability.FailureIPLayerDenied),
					},
				},
			})
		case "unknown":
			http.Error(w, "vantage unavailable", http.StatusServiceUnavailable)
		case "divergence":
			_ = json.NewEncoder(w).Encode(reachability.PublicProbePayload{
				VantageResults: []reachability.PublicProbeEntry{
					{
						Collector: "ob-rtk", RUASN: 12389, OperatorName: "Rostelecom",
						EgressIP: "95.167.10.1", EgressCountry: "RU", EgressVerified: true, ControlOK: true,
						TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: true},
						TLSSNI: reachability.TLSCheckResult{Performed: true, HandshakeOK: true, CertValid: true},
						HTTP:   reachability.HTTPCheckResult{Performed: true, StatusCode: 200, Reachable: true},
						Status: "REACHABLE",
					},
					{
						Collector: "ob-mts", RUASN: 8359, OperatorName: "MTS",
						EgressIP: "213.87.10.2", EgressCountry: "RU", EgressVerified: true, ControlOK: true,
						TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: false},
						Status: "UNREACHABLE", FailureLayer: string(reachability.FailureIPLayerDenied),
					},
				},
			})
		}
	}))
	defer probeSrv.Close()

	runAt := func(ts time.Time, p string) map[string]any {
		mu.Lock()
		phase = p
		mu.Unlock()
		runner := &reachability.Runner{
			Sources: []reachability.ProbeSource{&reachability.ObratnoSource{BaseURL: probeSrv.URL, HTTPClient: probeSrv.Client()}},
			Budget:  5,
			Now:     func() time.Time { return ts },
		}
		err := RunReviewScheduleWithOptions(ReviewScheduleOptions{
			DataDir:              dataDir,
			StatePath:            statePath,
			OutPath:              outPath,
			AsOf:                 ts.Format(time.RFC3339),
			Investigate:          true,
			EnableRUReachability: true,
			ReachabilityRunner:   runner,
			HTTPClient:           bgpClient,
			Now:                  func() time.Time { return ts },
		})
		if err != nil {
			t.Fatalf("RunReviewScheduleWithOptions(%s, %s) failed: %v", ts.Format(time.RFC3339), p, err)
		}
		st, err := readJSONMap(statePath)
		if err != nil {
			t.Fatal(err)
		}
		entries := st["entries"].(map[string]any)
		entry, ok := entries["v41-reviewed-reachable-cdn.tsv:198.51.100.7/32 | cdn"].(map[string]any)
		if !ok {
			t.Fatalf("missing expected review state entry; got keys: %v", entries)
		}
		return entry
	}

	// Step 1 (t0): single-ASN failure -> HOLD_ACTIVE, opens 48h HOLD window.
	e1 := runAt(t0, "single_fail")
	if e1["decision"] != "HOLD_ACTIVE" || e1["hold_failure_state"] != "FAILURE_WINDOW_OPEN" {
		t.Fatalf("step 1 expected HOLD_ACTIVE / FAILURE_WINDOW_OPEN: %+v", e1)
	}
	anchor, _ := e1["first_failed_at"].(string)
	if anchor == "" {
		t.Fatalf("step 1 missing first_failed_at anchor: %+v", e1)
	}

	// Step 2 (t0+12h): UNKNOWN -> MUST preserve first_failed_at without resetting window.
	e2 := runAt(t12, "unknown")
	if e2["status"] != "SOURCE_UNAVAILABLE" || e2["first_failed_at"] != anchor || e2["hold_failure_state"] != "FAILURE_WINDOW_OPEN" {
		t.Fatalf("step 2 (UNKNOWN) must preserve first_failed_at=%q and hold_failure_state: %+v", anchor, e2)
	}

	// Step 2b (t0+18h): OPERATOR_DIVERGENCE -> MUST also preserve first_failed_at.
	e2b := runAt(t0.Add(18*time.Hour), "divergence")
	if e2b["status"] != "OPERATOR_DIVERGENCE" || e2b["first_failed_at"] != anchor || e2b["hold_failure_state"] != "FAILURE_WINDOW_OPEN" {
		t.Fatalf("step 2b (OPERATOR_DIVERGENCE) must preserve first_failed_at=%q: %+v", anchor, e2b)
	}

	// Step 3 (t0+24h): single-ASN failure again -> MUST stay HOLD_ACTIVE with original anchor & 24h remaining (NOT INVALID_HOLD_STATE!).
	e3 := runAt(t24, "single_fail")
	if e3["decision"] != "HOLD_ACTIVE" || e3["hold_failure_state"] != "FAILURE_WINDOW_OPEN" {
		t.Fatalf("step 3 expected HOLD_ACTIVE / FAILURE_WINDOW_OPEN (not INVALID_HOLD_STATE): %+v", e3)
	}
	if e3["first_failed_at"] != anchor {
		t.Fatalf("step 3 lost or renewed first_failed_at: got %v want %q", e3["first_failed_at"], anchor)
	}
	diag3, _ := e3["hold_diagnostics"].(map[string]any)
	remNum, ok := diag3["hold_remaining_hours"].(json.Number)
	if !ok {
		if f, fok := diag3["hold_remaining_hours"].(float64); !fok || f != 24.0 {
			t.Fatalf("step 3 expected 24h remaining in non-renewable HOLD window, got %+v", diag3)
		}
	} else if f, err := remNum.Float64(); err != nil || f != 24.0 {
		t.Fatalf("step 3 expected 24h remaining in non-renewable HOLD window, got %+v", diag3)
	}
}

func TestRunReviewScheduleQueuesBGPChangeAndNewCandidateWithBudget(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-reviewed-reachable-cdn.tsv"),
		[]byte("address\tprovider\tprovider_evidence\tru_asn\tru_measurement\tverified_on\treview_after\n"+
			"cdn.disputed.ru\tcdn\thttps://example.test/ev\t12389\tm1\t2026-10-01\t2026-12-31\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findingsPath := filepath.Join(dir, "v42-findings-state.json")
	if err := writeJSON(findingsPath, map[string]any{
		"schema":        "v42-findings-state-v1",
		"rules_version": "v42-findings-v2",
		"state_version": 1,
		"findings": map[string]any{
			"AS64512:MOAS_OR_ORIGIN_CHANGE": map[string]any{
				"key":             "AS64512:MOAS_OR_ORIGIN_CHANGE",
				"subject":         "AS64512",
				"asn":             64512,
				"type":            "MOAS_OR_ORIGIN_CHANGE",
				"status":          "CONFIRMED",
				"prefixes":        []any{"198.51.100.10/32"},
				"first_seen":      now.Add(-24 * time.Hour).Format(time.RFC3339),
				"last_seen":       now.Format(time.RFC3339),
				"last_researched": "",
				"next_recheck":    "",
				"attempts":        1,
				"fingerprint":     "0123456789abcdef",
			},
		},
		"corrective_actions": map[string]any{},
		"incidents":          []any{},
	}); err != nil {
		t.Fatal(err)
	}

	researchPath := filepath.Join(dir, "v42-asn-research-state.json")
	if err := writeJSON(researchPath, map[string]any{
		"schema":        "v42-asn-research-state-v1",
		"rules_version": "v42-research-v1",
		"state_version": 1,
		"candidates": map[string]any{
			"64520": map[string]any{
				"asn":                  64520,
				"lifecycle_status":     "RESEARCH_PENDING",
				"active_ipv4_prefixes": []any{"192.0.2.0/24"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var probedQueries []string
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		probedQueries = append(probedQueries, r.URL.RawQuery)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(reachability.PublicProbePayload{
			VantageResults: []reachability.PublicProbeEntry{
				{Collector: "ob-rtk", RUASN: 12389, OperatorName: "Rostelecom", EgressIP: "95.167.10.1", EgressCountry: "RU", EgressVerified: true, ControlOK: true, Status: "REACHABLE",
					TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: true},
					TLSSNI: reachability.TLSCheckResult{Performed: true, HandshakeOK: true, CertValid: true},
					HTTP:   reachability.HTTPCheckResult{Performed: true, StatusCode: 200, Reachable: true}},
				{Collector: "ob-mts", RUASN: 8359, OperatorName: "MTS", EgressIP: "213.87.10.2", EgressCountry: "RU", EgressVerified: true, ControlOK: true, Status: "REACHABLE",
					TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: true},
					TLSSNI: reachability.TLSCheckResult{Performed: true, HandshakeOK: true, CertValid: true},
					HTTP:   reachability.HTTPCheckResult{Performed: true, StatusCode: 200, Reachable: true}},
			},
		})
	}))
	defer probeSrv.Close()

	bgpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			_ = json.NewEncoder(rec).Encode(map[string]any{
				"status": "ok",
				"data":   map[string]any{"asns": []map[string]any{{"asn": 64512}}},
			})
			return rec.Result(), nil
		}),
	}

	outPath := filepath.Join(dir, "review_schedule.json")
	runner := &reachability.Runner{
		Sources: []reachability.ProbeSource{&reachability.ObratnoSource{BaseURL: probeSrv.URL, HTTPClient: probeSrv.Client()}},
		Now:     func() time.Time { return now },
	}
	err := RunReviewScheduleWithOptions(ReviewScheduleOptions{
		DataDir:              dataDir,
		StatePath:            filepath.Join(dir, "review_state.json"),
		FindingsStatePath:    findingsPath,
		ResearchStatePath:    researchPath,
		OutPath:              outPath,
		AsOf:                 now.Format(time.RFC3339),
		Investigate:          true,
		EnableRUReachability: true,
		RUProbeMaxTargets:    10,
		ReachabilityRunner:   runner,
		HTTPClient:           bgpClient,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunReviewScheduleWithOptions failed: %v", err)
	}

	doc, err := readJSONMap(outPath)
	if err != nil {
		t.Fatal(err)
	}
	reachDoc, ok := doc["ru_reachability"].(map[string]any)
	if !ok {
		t.Fatalf("expected ru_reachability report in review_schedule output: %v", doc)
	}
	assessments, _ := reachDoc["assessments"].([]any)
	if len(assessments) != 3 {
		t.Fatalf("expected 3 prioritized targets (DISPUTED_ROUTE, BGP_CHANGE, NEW_CANDIDATE), got %d: %v", len(assessments), assessments)
	}
	wantOrder := []string{
		string(reachability.ReasonDisputedRoute),
		string(reachability.ReasonBGPChange),
		string(reachability.ReasonNewCandidate),
	}
	for i, wantReason := range wantOrder {
		a := assessments[i].(map[string]any)
		tgt := a["target"].(map[string]any)
		if tgt["reason"] != wantReason {
			t.Fatalf("assessment[%d] reason=%v, want %s (full=%v)", i, tgt["reason"], wantReason, assessments)
		}
	}
	// Candidate 192.0.2.0/24 has no concrete host -> UNKNOWN (NO_CONCRETE_HOST_FOR_PREFIX), never probed as 192.0.2.0!
	candAssessment := assessments[2].(map[string]any)
	if candAssessment["verdict"] != string(reachability.VerdictUnknown) {
		t.Fatalf("aggregated /24 candidate must yield UNKNOWN, got %v", candAssessment)
	}
	mu.Lock()
	queries := slices.Clone(probedQueries)
	mu.Unlock()
	if len(queries) != 2 {
		t.Fatalf("expected only 2 live probes (disputed domain + /32 BGP finding), got %d (%v)", len(queries), queries)
	}
	for _, q := range queries {
		if strings.Contains(q, "192.0.2.0") {
			t.Fatalf("must never probe .0 network address of /24 candidate: %v", queries)
		}
	}
}

func TestDefaultRUReachabilityRunnerWiresVPNGateAdapterEnv(t *testing.T) {
	t.Setenv("V42_RU_PROBE_VPNGATE_URL", "https://vpngate-adapter.example.test")
	t.Setenv("V42_RU_PROBE_OBRATNO_URL", "")
	t.Setenv("V42_RU_PROBE_PUBLIC_URL", "")
	t.Setenv("V42_RU_AUX_CHEBURCHECK_URL", "")
	t.Setenv("V42_RU_AUX_RKNTEST_URL", "")

	runner := DefaultRUReachabilityRunner(nil, 5)
	names := make([]string, 0, len(runner.Sources))
	for _, s := range runner.Sources {
		names = append(names, s.Name())
	}
	if !slices.Equal(names, []string{reachability.SourceGlobalping, reachability.SourceVPNGate}) {
		t.Fatalf("expected [globalping vpngate], got %v", names)
	}
}

func TestDNSBGPAuditIntegratesRUReachabilityOffline(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	dataDir, releaseDir := setupQualityAuditFixtures(t)

	domainsPath := filepath.Join(dir, "domains.tsv")
	domainsContent := "domain\tcategory\texpected_policy\tnotes\n" +
		"ok.ru\tbank\tDIRECT_REQUIRED\tok\n" +
		"disputed.ru\tbank\tDIRECT_REQUIRED\tdisputed FN\n" +
		"foreign.example\tforeign_control\tPROXY_REQUIRED\tforeign\n"
	if err := os.WriteFile(domainsPath, []byte(domainsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Offline mock HTTP transport for dns.google and stat.ripe.net.
	auditClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			switch req.URL.Host {
			case "dns.google":
				name := req.URL.Query().Get("name")
				qtype := req.URL.Query().Get("type")
				var ans []map[string]any
				if qtype == "A" {
					switch name {
					case "ok.ru":
						ans = []map[string]any{{"type": 1, "data": "192.0.2.10"}}
					case "disputed.ru":
						ans = []map[string]any{{"type": 1, "data": "198.51.100.25"}}
					case "foreign.example":
						ans = []map[string]any{{"type": 1, "data": "203.0.113.50"}}
					}
				}
				_ = json.NewEncoder(rec).Encode(map[string]any{"Status": 0, "Answer": ans})
			case "stat.ripe.net":
				res := req.URL.Query().Get("resource")
				prefix := "192.0.2.0/24"
				if res == "198.51.100.25" {
					prefix = "198.51.100.0/24"
				} else if res == "203.0.113.50" {
					prefix = "203.0.113.0/24"
				}
				_ = json.NewEncoder(rec).Encode(map[string]any{
					"status": "ok",
					"data":   map[string]any{"asns": []string{"64512"}, "prefix": prefix},
				})
			default:
				return nil, fmt.Errorf("unexpected host %q", req.URL.Host)
			}
			return rec.Result(), nil
		}),
	}

	// Offline mock Obratno + Cheburcheck servers for RU reachability probe on disputed.ru
	obSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(reachability.PublicProbePayload{
			VantageResults: []reachability.PublicProbeEntry{
				{Collector: "ob-rtk", RUASN: 12389, OperatorName: "Rostelecom", EgressIP: "95.167.10.1", EgressCountry: "RU", EgressVerified: true, ControlOK: true, Status: "REACHABLE",
					TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: true},
					TLSSNI: reachability.TLSCheckResult{Performed: true, SNI: "disputed.ru", HandshakeOK: true, CertValid: true},
					HTTP:   reachability.HTTPCheckResult{Performed: true, StatusCode: 200, Reachable: true}},
				{Collector: "ob-mts", RUASN: 8359, OperatorName: "MTS", EgressIP: "213.87.10.2", EgressCountry: "RU", EgressVerified: true, ControlOK: true, Status: "UNREACHABLE", FailureLayer: "TLS_SNI_BLOCKED",
					TCP443: reachability.TCPCheckResult{Performed: true, Port: 443, Connected: true},
					TLSSNI: reachability.TLSCheckResult{Performed: true, SNI: "disputed.ru", HandshakeOK: false, SNIInterrupted: true}},
			},
		})
	}))
	defer obSrv.Close()

	outPath := filepath.Join(dir, "dns_bgp_audit.json")
	runner := &reachability.Runner{
		Sources: []reachability.ProbeSource{
			&reachability.ObratnoSource{BaseURL: obSrv.URL, HTTPClient: obSrv.Client()},
		},
		Budget: 5,
		Now:    func() time.Time { return now },
	}
	err := RunDNSBGPAuditWithOptions(DNSBGPAuditOptions{
		DataDir:            dataDir,
		ReleaseDir:         releaseDir,
		DomainsPath:        domainsPath,
		OutPath:            outPath,
		HTTPClient:         auditClient,
		ReachabilityRunner: runner,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunDNSBGPAuditWithOptions failed: %v", err)
	}
	doc, err := readJSONMap(outPath)
	if err != nil {
		t.Fatal(err)
	}
	reachDoc, ok := doc["ru_reachability"].(map[string]any)
	if !ok {
		t.Fatalf("expected ru_reachability section in audit output: %v", doc)
	}
	if reachDoc["schema"] != reachability.SchemaVersion || reachDoc["advisory_only"] != true {
		t.Fatalf("unexpected ru_reachability header: %v", reachDoc)
	}
	findings, _ := doc["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("expected 1 disputed finding, got %d", len(findings))
	}
	f0 := findings[0].(map[string]any)
	if f0["ru_reachability_verdict"] != string(reachability.VerdictOperatorDivergence) || f0["ru_operator_divergence"] != true {
		t.Fatalf("expected finding enriched with operator divergence: %v", f0)
	}
}

func TestDefaultRUReachabilityRunnerReadsGlobalpingToken(t *testing.T) {
	t.Setenv("GLOBALPING_TOKEN", "  dummy-env-token  ")
	runner := DefaultRUReachabilityRunner(nil, 5)
	if len(runner.Sources) == 0 {
		t.Fatalf("expected at least GlobalpingSource")
	}
	gp, ok := runner.Sources[0].(*reachability.GlobalpingSource)
	if !ok {
		t.Fatalf("expected GlobalpingSource first, got %T", runner.Sources[0])
	}
	if gp.Token != "dummy-env-token" {
		t.Fatalf("expected trimmed token, got %q", gp.Token)
	}

	t.Setenv("GLOBALPING_TOKEN", "")
	anonRunner := DefaultRUReachabilityRunner(nil, 5)
	gpAnon, ok := anonRunner.Sources[0].(*reachability.GlobalpingSource)
	if !ok || gpAnon.Token != "" {
		t.Fatalf("expected empty token in anonymous mode, got %T token=%q", anonRunner.Sources[0], gpAnon.Token)
	}
}

func TestNativeRUVPNOptInAndReleaseHints(t *testing.T) {
	t.Setenv("V42_RU_VPN_TUNNEL", "")
	t.Setenv("V42_RU_PROBE_VPNGATE_URL", "")
	t.Setenv("V42_RU_PROBE_OBRATNO_URL", "")
	for _, source := range newRUReachabilityRunner(nil, 5, "release", false).Sources {
		if source.Name() == reachability.SourceVPNGate || source.Name() == reachability.SourceObratno {
			t.Fatalf("native source %s enabled by default", source.Name())
		}
	}

	for _, byFlag := range []bool{true, false} {
		if !byFlag {
			t.Setenv("V42_RU_VPN_TUNNEL", "1")
		}
		runner := newRUReachabilityRunner(nil, 5, "release", byFlag)
		found := 0
		for _, source := range runner.Sources {
			var native *reachability.NativeTunnel
			switch source := source.(type) {
			case *reachability.VPNGateSource:
				native = source.Native
			case *reachability.ObratnoSource:
				native = source.Native
			default:
				continue
			}
			found++
			if native == nil || native.HintsPath != filepath.Join("release", corporateOriginIndex) {
				t.Fatalf("source %s missing release hints: %+v", source.Name(), native)
			}
		}
		if found != 2 {
			t.Fatalf("expected both native sources, got %d", found)
		}
	}
}

func TestQueueRUReachabilityDeltaRegressions(t *testing.T) {
	cases := []struct {
		name              string
		previous, current [2]string
		queued            bool
	}{
		{"ipv4 TP missing AAAA", [2]string{"TP", "UNKNOWN"}, [2]string{"TP", "NO_AAAA"}, false},
		{"ipv4 TN missing AAAA", [2]string{"TN", "UNKNOWN"}, [2]string{"TN", "NO_AAAA"}, false},
		{"recovery", [2]string{"FN", "NO_AAAA"}, [2]string{"TP", "NO_AAAA"}, false},
		{"ipv4 regression", [2]string{"TP", "TP"}, [2]string{"FN", "TP"}, true},
		{"ipv6 regression", [2]string{"TP", "TP"}, [2]string{"TP", "UNKNOWN"}, true},
		{"no AAAA to unknown", [2]string{"TP", "NO_AAAA"}, [2]string{"TP", "UNKNOWN"}, false},
		{"policy", [2]string{"TP", "TN"}, [2]string{"DOMAIN_POLICY", "TN"}, false},
		{"unchanged FN", [2]string{"FN", "UNKNOWN"}, [2]string{"FN", "NO_AAAA"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := map[string]any{"deltas_vs_previous": []map[string]any{{"domain": "example.ru", "previous": tc.previous, "current": tc.current}}}
			targets := QueueRUReachabilityFromDNSBGP(report, time.Time{})
			if (len(targets) != 0) != tc.queued {
				t.Fatalf("targets = %+v, queued = %v", targets, tc.queued)
			}
			if tc.queued && targets[0].Reason != reachability.ReasonRegression {
				t.Fatalf("reason = %v", targets[0].Reason)
			}
		})
	}
}
