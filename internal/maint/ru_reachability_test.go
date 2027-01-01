package maint

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
