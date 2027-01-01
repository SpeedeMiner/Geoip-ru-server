package reachability

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
)

// BuildPriorityQueue deduplicates targets, orders them deterministically by
// priority (DISPUTED_ROUTE -> REGRESSION -> BGP_CHANGE -> NEW_CANDIDATE),
// and enforces a bounded run budget.
func BuildPriorityQueue(targets []Target, budget int) (selected []Target, deferred []Target) {
	if budget <= 0 {
		budget = DefaultProbeBudget
	}
	byKey := map[string]Target{}
	for _, t := range targets {
		key := canonicalTargetKey(t)
		if key == "" {
			continue
		}
		if existing, ok := byKey[key]; ok {
			if PriorityRank(t.Reason) < PriorityRank(existing.Reason) {
				if t.PreviousHoldState == nil {
					t.PreviousHoldState = existing.PreviousHoldState
				}
				if t.ExpectedPolicy == "" {
					t.ExpectedPolicy = existing.ExpectedPolicy
				}
				byKey[key] = t
			}
			continue
		}
		if t.ID == "" {
			t.ID = key
		}
		byKey[key] = t
	}
	ordered := make([]Target, 0, len(byKey))
	for _, t := range byKey {
		ordered = append(ordered, t)
	}
	sort.Slice(ordered, func(i, j int) bool {
		ri, rj := PriorityRank(ordered[i].Reason), PriorityRank(ordered[j].Reason)
		if ri != rj {
			return ri < rj
		}
		if !ordered[i].EnqueuedAt.Equal(ordered[j].EnqueuedAt) {
			if ordered[i].EnqueuedAt.IsZero() {
				return false
			}
			if ordered[j].EnqueuedAt.IsZero() {
				return true
			}
			return ordered[i].EnqueuedAt.Before(ordered[j].EnqueuedAt)
		}
		return canonicalTargetKey(ordered[i]) < canonicalTargetKey(ordered[j])
	})
	if len(ordered) <= budget {
		return ordered, nil
	}
	return ordered[:budget], ordered[budget:]
}

func canonicalTargetKey(t Target) string {
	d := strings.ToLower(strings.TrimSpace(t.Domain))
	ip := strings.TrimSpace(t.IP)
	p := strings.TrimSpace(t.Prefix)
	if d == "" && ip == "" && p == "" {
		return strings.TrimSpace(t.ID)
	}
	return strings.Join([]string{d, ip, p}, "|")
}

// isGlobalpingProbeWithoutEgressIP identifies real Globalping v1 API probes,
// which omit probe.ipAddress for probe privacy while certifying probe.country,
// probe.asn, and a deterministic collector identity (globalping:<city>:AS<asn>:<idx>).
func isGlobalpingProbeWithoutEgressIP(obs Observation) bool {
	return obs.Source == SourceGlobalping &&
		strings.TrimSpace(obs.EgressIP) == "" &&
		strings.HasPrefix(strings.TrimSpace(obs.Collector), "globalping:")
}

// ValidatePrimaryObservation verifies whether an observation satisfies the
// strict primary Russian vantage point evidence contract (matching
// internal/policy/policy_review.go). Invalid or unavailable observations are
// classified as UNKNOWN and never treated as negative evidence.
func ValidatePrimaryObservation(obs Observation, now time.Time) (bool, string) {
	if obs.Tier != TierPrimary || obs.AuxiliaryOnly {
		return false, "AUXILIARY_SOURCE_NOT_PRIMARY"
	}
	if obs.Source == SourceCheburcheck || obs.Source == SourceRKNTest {
		return false, "AUXILIARY_SOURCE_NOT_PRIMARY"
	}
	if obs.Status == ObsUnknown || obs.Status == "" {
		if obs.UnknownReason != "" {
			return false, obs.UnknownReason
		}
		return false, "VANTAGE_UNAVAILABLE"
	}
	if !obs.ControlOK {
		return false, "VANTAGE_CONTROL_FAILED"
	}
	if !strings.EqualFold(strings.TrimSpace(obs.EgressCountry), "RU") {
		return false, "NON_RU_EGRESS"
	}
	if strings.TrimSpace(obs.Collector) == "" {
		return false, "MISSING_COLLECTOR"
	}
	if !isGlobalpingProbeWithoutEgressIP(obs) {
		if !obs.EgressVerified {
			return false, "UNVERIFIED_RU_EGRESS"
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(obs.EgressIP))
		if err != nil || !isPublicGlobalAddr(addr.Unmap()) {
			return false, "INVALID_OR_NON_GLOBAL_EGRESS_IP"
		}
	}
	if obs.RUASN == 0 {
		return false, "MISSING_RU_ASN"
	}
	if obs.ObservedAt.IsZero() {
		return false, "MISSING_OBSERVED_AT"
	}
	age := now.UTC().Sub(obs.ObservedAt.UTC())
	if age < 0 {
		return false, "FUTURE_OBSERVATION_TIMESTAMP"
	}
	if age > MaxEvidenceAge {
		return false, "STALE_OBSERVATION"
	}
	return true, ""
}

// independentPrimaryPair checks whether two valid primary RU observations are
// genuinely independent (distinct RU ASN, distinct collector, distinct egress IP
// when exposed, and distinct evidence digest). For Globalping probes where the
// v1 API omits probe.ipAddress, independence relies on distinct RU ASN, distinct
// globalping:<city>:AS<asn>:<idx> collector, and distinct evidence digest without
// weakening egress IP validation for any other source.
func independentPrimaryPair(a, b Observation) bool {
	if a.RUASN == 0 || b.RUASN == 0 || a.RUASN == b.RUASN {
		return false
	}
	ca, cb := strings.TrimSpace(a.Collector), strings.TrimSpace(b.Collector)
	if ca == "" || cb == "" || strings.EqualFold(ca, cb) {
		return false
	}
	ea, eb := strings.TrimSpace(a.EgressIP), strings.TrimSpace(b.EgressIP)
	if !isGlobalpingProbeWithoutEgressIP(a) && ea == "" {
		return false
	}
	if !isGlobalpingProbeWithoutEgressIP(b) && eb == "" {
		return false
	}
	if ea != "" && eb != "" && ea == eb {
		return false
	}
	if a.EvidenceSHA256 != "" && b.EvidenceSHA256 != "" && a.EvidenceSHA256 == b.EvidenceSHA256 {
		return false
	}
	return true
}

// countIndependentRUASNs returns the sorted list of RU ASNs participating in
// verified independent observations. When >= 2 ASNs exist, it verifies at least
// one strictly independent pair (distinct ASN, egress IP, collector, provenance).
func independentRUASNs(obs []Observation) ([]uint32, bool) {
	if len(obs) == 0 {
		return nil, false
	}
	asnSet := map[uint32]bool{}
	for _, o := range obs {
		if o.RUASN > 0 {
			asnSet[o.RUASN] = true
		}
	}
	asns := make([]uint32, 0, len(asnSet))
	for a := range asnSet {
		asns = append(asns, a)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	if len(asns) < MinIndependentRUASNs {
		return asns, false
	}
	for i := 0; i < len(obs); i++ {
		for j := i + 1; j < len(obs); j++ {
			if independentPrimaryPair(obs[i], obs[j]) {
				return asns, true
			}
		}
	}
	return asns, false
}

// preservePreviousHoldDiagnostics carries over an existing HOLD anchor
// (first_failed_at / hold_failure_state / hold_diagnostics) without renewing
// or clearing the 48-hour HOLD window when a run yields UNKNOWN or
// OPERATOR_DIVERGENCE.
func preservePreviousHoldDiagnostics(prev map[string]any) (map[string]any, bool, bool) {
	if len(prev) == 0 {
		return nil, false, false
	}
	var srcDiag map[string]any
	if raw, ok := prev["hold_diagnostics"].(map[string]any); ok && len(raw) > 0 {
		srcDiag = raw
	}
	firstFailed, _ := prev["first_failed_at"].(string)
	if strings.TrimSpace(firstFailed) == "" && srcDiag != nil {
		firstFailed, _ = srcDiag["first_failed_at"].(string)
	}
	if strings.TrimSpace(firstFailed) == "" {
		return nil, false, false
	}
	diag := map[string]any{}
	for k, v := range srcDiag {
		diag[k] = v
	}
	diag["first_failed_at"] = firstFailed
	for _, k := range []string{"hold_failure_state", "hold_deadline", "hold_recovery", "effective_as_of", "hold_age_hours", "hold_remaining_hours"} {
		if _, exists := diag[k]; !exists {
			if v, ok := prev[k]; ok && v != nil {
				diag[k] = v
			}
		}
	}
	holdState, _ := diag["hold_failure_state"].(string)
	return diag, holdState == "FAILURE_WINDOW_OPEN", holdState == "FAILURE_WINDOW_EXPIRED"
}

func attachPreservedHoldDiagnostics(assessment *TargetAssessment, prev map[string]any) {
	if assessment == nil || len(assessment.HoldDiagnostics) > 0 {
		return
	}
	if diag, active, expired := preservePreviousHoldDiagnostics(prev); len(diag) > 0 {
		assessment.HoldDiagnostics = diag
		assessment.HoldActive = active
		assessment.HoldExpired = expired
	}
}

// EvaluateConsensus evaluates all primary and auxiliary observations for a
// target, enforcing:
//   - auxiliary-only isolation (Cheburcheck & RKN Test cannot decide alone);
//   - independent Russian ASN consensus (>= 2 independent RU ASNs);
//   - Russian operator (ASN) divergence detection;
//   - single-failure protection with non-renewable HOLD <= 48h;
//   - UNKNOWN accounting when vantage points are unavailable.
func EvaluateConsensus(target Target, observations []Observation, now time.Time) TargetAssessment {
	nowUTC := now.UTC()
	assessment := TargetAssessment{
		Target:       target,
		Verdict:      VerdictUnknown,
		SafeAction:   "RETAIN_AND_RECHECK",
		ManualReview: true,
		Observations: slices.Clone(observations),
		EvaluatedAt:  nowUTC.Format(time.RFC3339),
		RulesVersion: RulesVersion,
		AdvisoryOnly: true,
		Auxiliary: AuxiliarySummary{
			CannotDecideAlone: true,
		},
	}

	var validPrimary []Observation
	unknownReasonSet := map[string]bool{}
	for _, obs := range observations {
		// Enforce strict auxiliary-only classification for Cheburcheck & RKN Test.
		if obs.Tier == TierAuxiliary || obs.AuxiliaryOnly || obs.Source == SourceCheburcheck || obs.Source == SourceRKNTest {
			obs.Tier = TierAuxiliary
			obs.AuxiliaryOnly = true
			assessment.Auxiliary.TotalObservations++
			assessment.Auxiliary.Observations = append(assessment.Auxiliary.Observations, obs)
			switch obs.Status {
			case ObsUnreachable:
				assessment.Auxiliary.BlockedSignals++
			case ObsReachable:
				assessment.Auxiliary.ReachableSignals++
			default:
				assessment.Auxiliary.UnknownSignals++
			}
			continue
		}

		if ok, reason := ValidatePrimaryObservation(obs, nowUTC); ok {
			validPrimary = append(validPrimary, obs)
		} else {
			assessment.UnknownObservations++
			if reason != "" {
				unknownReasonSet[reason] = true
			}
		}
	}
	assessment.ValidPrimaryObservations = len(validPrimary)
	assessment.UnknownReasons = sortedMapKeys(unknownReasonSet)

	// No usable primary RU observations: NEVER allow auxiliary evidence to decide.
	if len(validPrimary) == 0 {
		assessment.Verdict = VerdictUnknown
		assessment.ExcludeAllowed = false
		assessment.IncludeAllowed = false
		if strings.TrimSpace(target.Domain) == "" && strings.TrimSpace(target.IP) == "" && strings.TrimSpace(target.Prefix) != "" {
			if !unknownReasonSet["NO_CONCRETE_HOST_FOR_PREFIX"] {
				unknownReasonSet["NO_CONCRETE_HOST_FOR_PREFIX"] = true
				assessment.UnknownReasons = sortedMapKeys(unknownReasonSet)
			}
			assessment.Note = fmt.Sprintf("Aggregated prefix %s has no concrete host IP or domain; skipping live probe and recording UNKNOWN (NO_CONCRETE_HOST_FOR_PREFIX)", target.Prefix)
		} else if assessment.Auxiliary.TotalObservations > 0 {
			assessment.Auxiliary.BlockedAloneAttempt = assessment.Auxiliary.BlockedSignals > 0
			assessment.Note = "Only auxiliary evidence (Cheburcheck/RKN Test) available without primary RU probes; recording UNKNOWN without exclusion or inclusion"
		} else {
			assessment.Note = "Primary RU vantage points unavailable; recording UNKNOWN without negative inference"
		}
		attachPreservedHoldDiagnostics(&assessment, target.PreviousHoldState)
		return assessment
	}

	// Build per-operator (RU ASN) summary and detect divergence across Russian ASNs.
	divergence, reachableObs, unreachableObs := analyzeOperatorDivergence(validPrimary)
	assessment.OperatorDivergence = divergence

	// Case 1: Mixed REACHABLE and UNREACHABLE primary observations.
	// Only classify as OPERATOR_DIVERGENCE when distinct Russian ASNs disagree;
	// conflicting/flapping observations within a single RU ASN yield UNKNOWN.
	if len(reachableObs) > 0 && len(unreachableObs) > 0 {
		allASNs, _ := independentRUASNs(validPrimary)
		assessment.IndependentRUASNs = allASNs
		assessment.IndependentRUASNCount = len(allASNs)
		assessment.ExcludeAllowed = false
		assessment.IncludeAllowed = false
		assessment.ManualReview = true
		if divergence.Detected && divergence.Kind == "REACHABILITY_SPLIT" {
			assessment.Verdict = VerdictOperatorDivergence
			assessment.SafeAction = "MANUAL_REVIEW_OPERATOR_DIVERGENCE"
			assessment.Note = divergence.DiagnosticStatement
		} else {
			assessment.Verdict = VerdictUnknown
			assessment.SafeAction = "RETAIN_AND_RECHECK"
			assessment.Note = fmt.Sprintf("Conflicting observations within a single Russian ASN (%v); recording UNKNOWN for recheck without inter-operator divergence", allASNs)
		}
		attachPreservedHoldDiagnostics(&assessment, target.PreviousHoldState)
		return assessment
	}

	// Case 2: All valid primary RU observations report REACHABLE.
	if len(reachableObs) > 0 && len(unreachableObs) == 0 {
		asns, hasIndependentConsensus := independentRUASNs(reachableObs)
		assessment.IndependentRUASNs = asns
		assessment.IndependentRUASNCount = len(asns)
		if hasIndependentConsensus {
			assessment.Verdict = VerdictReachable
			assessment.SafeAction = "RETAIN_AND_RENEW"
			assessment.IncludeAllowed = true
			assessment.ExcludeAllowed = false
			assessment.ExactEndpointConfirmed = true
			assessment.ManualReview = false
			assessment.Note = fmt.Sprintf("Reachability confirmed across %d independent Russian ASNs (%v)", len(asns), asns)
		} else {
			assessment.Verdict = VerdictUnknown
			assessment.SafeAction = "RETAIN_AND_RECHECK"
			assessment.IncludeAllowed = false
			assessment.ExcludeAllowed = false
			assessment.ExactEndpointConfirmed = false
			assessment.Note = fmt.Sprintf("Insufficient independent Russian ASNs (%d < %d) to confirm reachability; retaining without change", len(asns), MinIndependentRUASNs)
			attachPreservedHoldDiagnostics(&assessment, target.PreviousHoldState)
		}
		return assessment
	}

	// Case 3: All valid primary RU observations report UNREACHABLE.
	asns, hasIndependentConsensus := independentRUASNs(unreachableObs)
	assessment.IndependentRUASNs = asns
	assessment.IndependentRUASNCount = len(asns)

	// Single network failure or insufficient independent RU ASNs MUST NEVER exclude.
	// Retain under the existing non-renewable HOLD <= 48h clock.
	if !hasIndependentConsensus {
		assessment.Verdict = VerdictHoldPending
		assessment.ExcludeAllowed = false
		assessment.IncludeAllowed = false
		assessment.IndependentIPLayerBlockConfirmed = false
		assessment.FailureLayer = dominantFailureLayer(unreachableObs)
		diag, err := maintstate.RetentionFailureDiagnostics(target.PreviousHoldState, nowUTC, true, nil, target.HoldScope())
		if err == nil {
			assessment.HoldDiagnostics = diag
			holdState, _ := diag["hold_failure_state"].(string)
			switch holdState {
			case "FAILURE_WINDOW_OPEN":
				assessment.HoldActive = true
				assessment.SafeAction = "RETAIN_WITHIN_HOLD_WINDOW"
				assessment.Note = fmt.Sprintf("Single/non-independent RU failure (%d ASN < %d required); address retained within non-renewable 48h HOLD window", len(asns), MinIndependentRUASNs)
			case "FAILURE_WINDOW_EXPIRED":
				assessment.HoldExpired = true
				assessment.SafeAction = "MANUAL_REVIEW_HOLD_EXPIRED"
				assessment.Note = fmt.Sprintf("HOLD >48h expired but independent RU ASN consensus (%d < %d) not met; manual review required without auto-exclusion", len(asns), MinIndependentRUASNs)
			default:
				assessment.HoldActive = true
				assessment.SafeAction = "RETAIN_AND_RECHECK"
				assessment.Note = "HOLD state invalid or skewed; failing closed without excluding address"
			}
		} else {
			assessment.HoldActive = true
			assessment.SafeAction = "RETAIN_WITHIN_HOLD_WINDOW"
			assessment.Note = "Single RU failure retained under HOLD <= 48h without exclusion"
		}
		return assessment
	}

	// Confirmed unreachable across >= 2 independent Russian ASNs.
	// Check whether failure is true IP-layer denial across >= 2 independent RU ASNs
	// vs TLS SNI / HTTP / DNS domain-level blocking.
	ipDeniedObs := make([]Observation, 0, len(unreachableObs))
	for _, o := range unreachableObs {
		if o.FailureLayer == FailureIPLayerDenied || (o.TCP443.Performed && !o.TCP443.Connected) {
			ipDeniedObs = append(ipDeniedObs, o)
		}
	}
	_, ipLayerConsensus := independentRUASNs(ipDeniedObs)

	assessment.Verdict = VerdictUnreachable
	assessment.FailureLayer = dominantFailureLayer(unreachableObs)
	if ipLayerConsensus {
		assessment.IndependentIPLayerBlockConfirmed = true
		assessment.ExcludeAllowed = true
		assessment.SafeAction = "MANUAL_REVIEW_IP_LAYER_EXCLUSION"
		assessment.Note = fmt.Sprintf("Independent IP-layer denial confirmed across %d Russian ASNs (%v)", len(asns), asns)
	} else {
		// TLS SNI / HTTP / DNS block across RU ASNs is domain-level, not IP-layer denial.
		assessment.IndependentIPLayerBlockConfirmed = false
		assessment.ExcludeAllowed = false
		assessment.SafeAction = "DOMAIN_POLICY_REVIEW_REQUIRED"
		assessment.Note = fmt.Sprintf("Unreachable at %s across %d independent Russian ASNs (%v); not an IP-layer block (keep domain policy separate)", assessment.FailureLayer, len(asns), asns)
	}

	// Preserve any active HOLD clock diagnostics for operator visibility.
	if len(target.PreviousHoldState) > 0 {
		if diag, err := maintstate.RetentionFailureDiagnostics(target.PreviousHoldState, nowUTC, true, nil, target.HoldScope()); err == nil {
			assessment.HoldDiagnostics = diag
			if st, _ := diag["hold_failure_state"].(string); st == "FAILURE_WINDOW_OPEN" {
				assessment.HoldActive = true
			} else if st == "FAILURE_WINDOW_EXPIRED" {
				assessment.HoldExpired = true
			}
		}
	}
	return assessment
}

func analyzeOperatorDivergence(validPrimary []Observation) (OperatorDivergence, []Observation, []Observation) {
	byASN := map[uint32][]Observation{}
	var reachableObs, unreachableObs []Observation
	for _, obs := range validPrimary {
		byASN[obs.RUASN] = append(byASN[obs.RUASN], obs)
		if obs.Status == ObsReachable {
			reachableObs = append(reachableObs, obs)
		} else if obs.Status == ObsUnreachable {
			unreachableObs = append(unreachableObs, obs)
		}
	}

	asnKeys := make([]uint32, 0, len(byASN))
	for a := range byASN {
		asnKeys = append(asnKeys, a)
	}
	sort.Slice(asnKeys, func(i, j int) bool { return asnKeys[i] < asnKeys[j] })

	div := OperatorDivergence{
		FailureLayersByASN: map[uint32]string{},
		DNSAnswersByASN:    map[uint32][]string{},
	}
	layerSet := map[string]bool{}
	dnsSignatureSet := map[string]bool{}
	var reachableASNs, unreachableASNs []uint32

	for _, asn := range asnKeys {
		list := byASN[asn]
		srcSet, colSet, aSet, aaaaSet := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
		opName := ""
		hasReach, hasUnreach := false, false
		tcpOK, tlsOK, httpOK := false, false, false
		httpCode := 0
		var layers []FailureLayer
		for _, o := range list {
			srcSet[o.Source] = true
			colSet[o.Collector] = true
			if opName == "" && o.OperatorName != "" {
				opName = o.OperatorName
			}
			for _, ip := range o.DNS.A {
				aSet[ip] = true
			}
			for _, ip := range o.DNS.AAAA {
				aaaaSet[ip] = true
			}
			if o.TCP443.Connected {
				tcpOK = true
			}
			if o.TLSSNI.HandshakeOK {
				tlsOK = true
			}
			if o.HTTP.Reachable {
				httpOK = true
			}
			if httpCode == 0 && o.HTTP.StatusCode > 0 {
				httpCode = o.HTTP.StatusCode
			}
			if o.Status == ObsReachable {
				hasReach = true
			} else if o.Status == ObsUnreachable {
				hasUnreach = true
				if o.FailureLayer != FailureNone {
					layers = append(layers, o.FailureLayer)
				}
			}
		}
		status := ObsReachable
		var layer FailureLayer
		if hasUnreach && !hasReach {
			status = ObsUnreachable
			layer = mostFrequentLayer(layers)
			unreachableASNs = append(unreachableASNs, asn)
			if layer != FailureNone {
				div.FailureLayersByASN[asn] = string(layer)
				layerSet[string(layer)] = true
			}
		} else if hasReach && !hasUnreach {
			reachableASNs = append(reachableASNs, asn)
		} else {
			status = ObsUnknown
			layer = mostFrequentLayer(layers)
			reachableASNs = append(reachableASNs, asn)
			unreachableASNs = append(unreachableASNs, asn)
			if layer != FailureNone {
				div.FailureLayersByASN[asn] = string(layer)
				layerSet[string(layer)] = true
			}
		}
		dnsA := sortedMapKeys(aSet)
		dnsAAAA := sortedMapKeys(aaaaSet)
		combinedDNS := append(slices.Clone(dnsA), dnsAAAA...)
		if len(combinedDNS) > 0 {
			div.DNSAnswersByASN[asn] = combinedDNS
			dnsSignatureSet[strings.Join(combinedDNS, ",")] = true
		}
		div.PerOperatorSummary = append(div.PerOperatorSummary, ASNOperatorSummary{
			RUASN:           asn,
			OperatorName:    opName,
			Sources:         sortedMapKeys(srcSet),
			Collectors:      sortedMapKeys(colSet),
			Status:          status,
			FailureLayer:    layer,
			DNSA:            dnsA,
			DNSAAAA:         dnsAAAA,
			TCP443Connected: tcpOK,
			TLSSNIOK:        tlsOK,
			HTTPStatusCode:  httpCode,
			HTTPReachable:   httpOK,
		})
	}

	div.ReachableASNs = uniqueSortedUint32(reachableASNs)
	div.UnreachableASNs = uniqueSortedUint32(unreachableASNs)

	crossASNSplit := hasCrossASNReachabilitySplit(reachableObs, unreachableObs)
	switch {
	case len(asnKeys) >= 2 && crossASNSplit:
		div.Detected = true
		div.Kind = "REACHABILITY_SPLIT"
		div.DisagreeingASNs = asnKeys
		div.DiagnosticStatement = fmt.Sprintf("Russian operator divergence detected: REACHABLE on %v vs UNREACHABLE on %v", div.ReachableASNs, div.UnreachableASNs)
	case len(asnKeys) >= 2 && len(div.FailureLayersByASN) > 1 && len(layerSet) > 1:
		div.Detected = true
		div.Kind = "FAILURE_LAYER_SPLIT"
		div.DisagreeingASNs = asnKeys
		div.DiagnosticStatement = fmt.Sprintf("Russian operator failure-layer divergence across ASNs: %v", div.FailureLayersByASN)
	case len(asnKeys) >= 2 && len(div.DNSAnswersByASN) > 1 && len(dnsSignatureSet) > 1 && hasDisjointDNS(div.DNSAnswersByASN):
		div.Detected = true
		div.Kind = "DNS_DIVERGENCE"
		div.DisagreeingASNs = asnKeys
		div.DiagnosticStatement = fmt.Sprintf("Russian operator DNS divergence across ASNs: %v", div.DNSAnswersByASN)
	}
	if len(div.FailureLayersByASN) == 0 {
		div.FailureLayersByASN = nil
	}
	if len(div.DNSAnswersByASN) == 0 {
		div.DNSAnswersByASN = nil
	}
	return div, reachableObs, unreachableObs
}

func hasCrossASNReachabilitySplit(reachableObs, unreachableObs []Observation) bool {
	for _, r := range reachableObs {
		for _, u := range unreachableObs {
			if r.RUASN != 0 && u.RUASN != 0 && r.RUASN != u.RUASN {
				return true
			}
		}
	}
	return false
}

func hasDisjointDNS(byASN map[uint32][]string) bool {
	var sets []map[string]bool
	for _, ips := range byASN {
		s := map[string]bool{}
		for _, ip := range ips {
			s[ip] = true
		}
		sets = append(sets, s)
	}
	for i := 0; i < len(sets); i++ {
		for j := i + 1; j < len(sets); j++ {
			overlap := false
			for ip := range sets[i] {
				if sets[j][ip] {
					overlap = true
					break
				}
			}
			if !overlap {
				return true
			}
		}
	}
	return false
}

func dominantFailureLayer(obs []Observation) FailureLayer {
	var layers []FailureLayer
	for _, o := range obs {
		if o.FailureLayer != FailureNone {
			layers = append(layers, o.FailureLayer)
		}
	}
	return mostFrequentLayer(layers)
}

func mostFrequentLayer(layers []FailureLayer) FailureLayer {
	if len(layers) == 0 {
		return FailureNetworkError
	}
	counts := map[FailureLayer]int{}
	for _, l := range layers {
		counts[l]++
	}
	best := layers[0]
	bestCount := 0
	for l, c := range counts {
		if c > bestCount || (c == bestCount && string(l) < string(best)) {
			best = l
			bestCount = c
		}
	}
	return best
}

func uniqueSortedUint32(in []uint32) []uint32 {
	if len(in) == 0 {
		return nil
	}
	seen := map[uint32]bool{}
	out := make([]uint32, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ComputeMetrics calculates Precision and Recall alongside SampleSize and UNKNOWN counts.
// Unavailable observations (UNKNOWN), HOLD_PENDING, and OPERATOR_DIVERGENCE never
// count as TP or TN and therefore NEVER improve Precision or Recall.
func ComputeMetrics(assessments []TargetAssessment) ReachabilityMetrics {
	m := ReachabilityMetrics{
		SampleSize: len(assessments),
	}
	for _, a := range assessments {
		m.UnknownVantageObservations += a.UnknownObservations
		policy := strings.ToUpper(strings.TrimSpace(a.Target.ExpectedPolicy))
		if policy == "DOMAIN_POLICY" {
			m.DomainPolicyCount++
			continue
		}
		switch a.Verdict {
		case VerdictUnknown:
			m.UnknownCount++
			continue
		case VerdictHoldPending:
			m.HoldPendingCount++
			m.UnknownCount++
			continue
		case VerdictOperatorDivergence:
			m.OperatorDivergenceCount++
			m.UnknownCount++
			continue
		}
		switch policy {
		case "DIRECT_REQUIRED":
			m.EvaluatedCount++
			if a.Verdict == VerdictReachable {
				m.TP++
			} else if a.Verdict == VerdictUnreachable {
				m.FN++
			}
		case "PROXY_REQUIRED":
			m.EvaluatedCount++
			if a.Verdict == VerdictUnreachable {
				m.TN++
			} else if a.Verdict == VerdictReachable {
				m.FP++
			}
		default:
			m.UnknownCount++
		}
	}
	if denom := m.TP + m.FP; denom > 0 {
		v := math.RoundToEven(float64(m.TP)*10000/float64(denom)) / 10000
		m.Precision = &v
	}
	if denom := m.TP + m.FN; denom > 0 {
		v := math.RoundToEven(float64(m.TP)*10000/float64(denom)) / 10000
		m.Recall = &v
	}
	return m
}

// Runner orchestrates bounded prioritized RU reachability probing across public sources.
type Runner struct {
	Sources []ProbeSource
	Budget  int
	Now     func() time.Time
}

// Run prioritizes targets, queries all configured primary and auxiliary sources,
// evaluates consensus with HOLD <= 48h and operator divergence detection, and
// produces an advisory BatchReport with SampleSize, UNKNOWN, Precision, and Recall.
func (r *Runner) Run(ctx context.Context, targets []Target) BatchReport {
	now := time.Now().UTC()
	if r != nil && r.Now != nil {
		now = r.Now().UTC()
	}
	budget := DefaultProbeBudget
	if r != nil && r.Budget > 0 {
		budget = r.Budget
	}
	selected, deferred := BuildPriorityQueue(targets, budget)
	report := BatchReport{
		Schema:       SchemaVersion,
		RulesVersion: RulesVersion,
		GeneratedAt:  now.Format(time.RFC3339),
		Status:       "NO_TARGETS",
		AdvisoryOnly: true,
		Budget:       budget,
		QueuedCount:  len(selected) + len(deferred),
		ProbedCount:  len(selected),
		Deferred:     deferred,
		Assessments:  make([]TargetAssessment, 0, len(selected)),
		Note:         "Public RU reachability probe report (advisory only; isolated from production build). UNKNOWN observations never improve Precision or Recall.",
	}
	if len(selected) == 0 {
		report.Metrics = ComputeMetrics(nil)
		return report
	}

	var ordinary []ProbeSource
	var nativeSources []ProbeSource
	if r != nil {
		for _, source := range r.Sources {
			if source == nil {
				continue
			}
			if batch, ok := source.(nativeBatchSource); ok && batch.nativeTunnel() != nil {
				nativeSources = append(nativeSources, source)
			} else {
				ordinary = append(ordinary, source)
			}
		}
	}

	var observations [][]Observation
	var sampled []Target
	var nativeTargets []Target
	var nativeIndices []int
	for _, target := range selected {
		if ctx.Err() != nil {
			report.Deferred = append(report.Deferred, target)
			report.ProbedCount--
			continue
		}
		var obs []Observation
		// Never probe an aggregated CIDR prefix that has no concrete host IP or domain
		// (avoids probing the .0 network address and fabricating IP_LAYER_DENIED).
		if strings.TrimSpace(target.Domain) != "" || strings.TrimSpace(target.IP) != "" {
			for _, src := range ordinary {
				obs = append(obs, src.Probe(ctx, target, now)...)
			}
			if len(nativeSources) > 0 {
				nativeTargets = append(nativeTargets, target)
				nativeIndices = append(nativeIndices, len(sampled))
			}
		}
		sampled = append(sampled, target)
		observations = append(observations, obs)
	}
	for _, source := range nativeSources {
		native := source.(nativeBatchSource).nativeTunnel()
		rows := native.probeBatch(ctx, source.Name(), nativeTargets, now)
		for i, index := range nativeIndices {
			observations[index] = append(observations[index], rows[i]...)
		}
	}

	unknownTargets := 0
	for i, target := range sampled {
		assessment := EvaluateConsensus(target, observations[i], now)
		if assessment.Verdict == VerdictUnknown {
			unknownTargets++
		}
		report.Assessments = append(report.Assessments, assessment)
	}

	report.Metrics = ComputeMetrics(report.Assessments)
	switch {
	case len(report.Assessments) == 0:
		report.Status = "NO_TARGETS"
	case unknownTargets == len(report.Assessments):
		report.Status = "SOURCE_UNAVAILABLE"
	case unknownTargets > 0:
		report.Status = "PARTIAL_UNKNOWN"
	default:
		report.Status = "COMPLETE"
	}
	return report
}
