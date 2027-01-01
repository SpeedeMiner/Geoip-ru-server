package maint

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	mainthealth "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/health"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/reachability"
)

const reviewInvestigationRulesVersion = "v42-review-investigate-v1"

// IsUnavailableSource returns true when a probe/source status represents an
// outage, timeout, or transport/parse error. By v42 invariant, an unavailable
// source is NEVER negative evidence and must never trigger removal, narrowing,
// or UNREACHABLE/DEGRADED_NEG classification.
func IsUnavailableSource(status string) bool {
	return mainthealth.IsUnavailableSource(status)
}

func isRegionalCountryCode(cc string) bool {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "RU", "BY", "KZ":
		return true
	default:
		return false
	}
}

// ReviewProbeEvidence carries mock/fixture-supplied observations for a dated
// registry entry. No live network I/O is performed.
type ReviewProbeEvidence struct {
	SourceStatus                     string                         `json:"source_status"` // AVAILABLE, UNAVAILABLE, TIMEOUT, ERROR
	BGPState                         string                         `json:"bgp_state,omitempty"`
	ObservedOrigins                  []uint32                       `json:"observed_origins,omitempty"`
	RegistrationCountry              string                         `json:"registration_country,omitempty"`
	Holder                           string                         `json:"holder,omitempty"`
	InCompanyRegistry                bool                           `json:"in_company_registry,omitempty"`
	FixedInputWithoutOverrideCovered *bool                          `json:"fixed_input_without_override_covered,omitempty"`
	BGPLossResilient                 *bool                          `json:"bgp_loss_resilient,omitempty"`
	GlobalGuardOverlap               bool                           `json:"global_guard_overlap,omitempty"`
	DATCoveredIPs                    uint64                         `json:"dat_covered_ips,omitempty"`
	TotalIPs                         uint64                         `json:"total_ips,omitempty"`
	ConfirmedRetentionFailure        bool                           `json:"confirmed_retention_failure,omitempty"`
	PreviousHoldState                map[string]any                 `json:"previous_hold_state,omitempty"`
	RecoveryEvidence                 map[string]any                 `json:"recovery_evidence,omitempty"`
	ExactEndpointConfirmed           bool                           `json:"exact_endpoint_confirmed,omitempty"`
	IndependentIPLayerBlockConfirmed bool                           `json:"independent_ip_layer_block_confirmed,omitempty"`
	Reachability                     *reachability.TargetAssessment `json:"reachability,omitempty"`
	RoutingFixtureMatchesDAT         *bool                          `json:"routing_fixture_matches_dat,omitempty"`
	MixedHosting                     *MixedHostingInput             `json:"mixed_hosting,omitempty"`
}

// ReviewInvestigationRequest describes a single dated-registry item to evaluate.
type ReviewInvestigationRequest struct {
	File         string              `json:"file"`
	Entry        string              `json:"entry"`
	DateField    string              `json:"date_field"`
	Date         string              `json:"date"`
	AdvisoryOnly bool                `json:"advisory_only"`
	ExpectedASN  uint32              `json:"expected_asn,omitempty"`
	Prefix       string              `json:"prefix,omitempty"`
	Expected     string              `json:"expected,omitempty"`
	Probe        ReviewProbeEvidence `json:"probe"`
}

// ReviewInvestigationResult is the deterministic advisory outcome for one entry.
type ReviewInvestigationResult struct {
	File                  string         `json:"file"`
	Entry                 string         `json:"entry"`
	DateStatus            string         `json:"date_status"`
	AdvisoryOnly          bool           `json:"advisory_only"`
	DaysDelta             int            `json:"days_delta"`
	Decision              string         `json:"decision"`
	Status                string         `json:"status"`
	SafeAction            string         `json:"safe_action"`
	AutoDelete            bool           `json:"auto_delete"`
	ManualReview          bool           `json:"manual_review"`
	RecommendedNextReview string         `json:"recommended_next_review,omitempty"`
	NewOriginASNs         []uint32       `json:"new_origin_asns,omitempty"`
	HoldDiagnostics       map[string]any `json:"hold_diagnostics,omitempty"`
	Note                  string         `json:"note"`
	CheckedAt             string         `json:"checked_at"`
	RulesVersion          string         `json:"rules_version"`
	EvidenceFingerprint   string         `json:"evidence_fingerprint"`
}

// ReviewCorrelationReport aggregates deterministic dated-registry classification,
// priority ordering, budget enforcement, and deep investigation results.
type ReviewCorrelationReport struct {
	Schema         string                      `json:"schema"`
	AsOf           string                      `json:"as_of"`
	Status         string                      `json:"status"`
	Budget         int                         `json:"budget"`
	Investigated   int                         `json:"investigated"`
	DeferredBudget int                         `json:"deferred_budget"`
	Counts         map[string]int              `json:"counts"`
	Results        []ReviewInvestigationResult `json:"results"`
	Fingerprint    string                      `json:"fingerprint"`
}

func reviewDateClassification(dateField, rawDate string, today time.Time) (string, int, error) {
	parsed, err := time.Parse(time.DateOnly, strings.TrimSpace(rawDate))
	if err != nil {
		return "", 0, fmt.Errorf("invalid review date %q: %w", rawDate, err)
	}
	checked := dateField == "checked_on" || dateField == "reviewed_at"
	status := reviewDateStatus(parsed, today, checked)
	delta := int(parsed.Sub(today).Hours() / 24)
	return status, delta, nil
}

func normalizeSortedOrigins(origins []uint32) []uint32 {
	seen := make(map[uint32]bool, len(origins))
	out := make([]uint32, 0, len(origins))
	for _, asn := range origins {
		if asn == 0 || seen[asn] {
			continue
		}
		seen[asn] = true
		out = append(out, asn)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func foreignOrigins(origins []uint32, expected uint32) []uint32 {
	out := make([]uint32, 0)
	for _, asn := range normalizeSortedOrigins(origins) {
		if asn != expected {
			out = append(out, asn)
		}
	}
	return out
}

func preserveReviewHoldDiagnostics(prev map[string]any) map[string]any {
	if len(prev) == 0 {
		return nil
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
		return nil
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
	return diag
}

// InvestigateReviewEntry performs a pure, deterministic investigation for one
// dated registry entry. Unavailable/timeout/error sources never produce
// negative removal or UNREACHABLE verdicts.
func InvestigateReviewEntry(req ReviewInvestigationRequest, now time.Time) (ReviewInvestigationResult, error) {
	nowUTC := now.UTC()
	today := nowUTC.Truncate(24 * time.Hour)
	dateStatus, delta, err := reviewDateClassification(req.DateField, req.Date, today)
	if err != nil {
		return ReviewInvestigationResult{}, err
	}
	res := ReviewInvestigationResult{
		File:         req.File,
		Entry:        req.Entry,
		DateStatus:   dateStatus,
		AdvisoryOnly: req.AdvisoryOnly,
		DaysDelta:    delta,
		AutoDelete:   false,
		ManualReview: true,
		CheckedAt:    nowUTC.Format(time.RFC3339),
		RulesVersion: reviewInvestigationRulesVersion,
	}

	probe := req.Probe
	// Strict invariant: unavailable/timeout/error source is never negative evidence.
	if IsUnavailableSource(probe.SourceStatus) && req.File != "v41-temporary-release-retention.tsv" {
		if req.File == "v41-reviewed-reachable-cdn.tsv" || req.File == "v41-reviewed-unreachable.tsv" {
			if preserved := preserveReviewHoldDiagnostics(probe.PreviousHoldState); len(preserved) > 0 {
				res.HoldDiagnostics = preserved
			}
		}
		res.Decision = "INCONCLUSIVE"
		res.Status = "SOURCE_UNAVAILABLE"
		res.SafeAction = "RETAIN_AND_RECHECK"
		res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
		res.Note = fmt.Sprintf("Source status %q is unavailable; preserving existing entry without negative inference", probe.SourceStatus)
		res.EvidenceFingerprint = computeReviewResultFingerprint(res)
		return res, nil
	}

	origins := normalizeSortedOrigins(probe.ObservedOrigins)
	switch req.File {
	case "v41-temporary-release-retention.tsv":
		scope := req.Prefix
		if scope == "" {
			scope = req.Entry
		}
		prefix, parseErr := netip.ParsePrefix(scope)
		validScope := parseErr == nil && prefix == prefix.Masked() && prefix.Addr().Is4() && prefix.Bits() == 24
		var recovery map[string]any
		if validScope && !req.AdvisoryOnly && !probe.GlobalGuardOverlap && probe.SourceStatus == "AVAILABLE" {
			recovery = RecoveryClaim(scope, probe.RecoveryEvidence, nowUTC)
		}
		confirmed := probe.ConfirmedRetentionFailure && probe.SourceStatus == "SOURCE_UNAVAILABLE" && !req.AdvisoryOnly && validScope
		diag, err := RetentionFailureDiagnostics(probe.PreviousHoldState, nowUTC, confirmed, recovery, scope)
		if err != nil {
			return ReviewInvestigationResult{}, err
		}
		res.HoldDiagnostics = diag
		if probe.SourceStatus == "INVALID_EVIDENCE" || !validScope {
			res.Decision = "EVIDENCE_INSUFFICIENT"
			res.Status = "EVIDENCE_INSUFFICIENT"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.Note = "Invalid scope-bound source evidence; HOLD fails closed"
			res.EvidenceFingerprint = computeReviewResultFingerprint(res)
			return res, nil
		}
		holdState, _ := diag["hold_failure_state"].(string)
		switch holdState {
		case "FAILURE_WINDOW_EXPIRED":
			res.Decision = "HOLD_EXPIRED_REVIEW_REQUIRED"
			res.Status = "CONFIRMED"
			res.SafeAction = "MANUAL_REVIEW_RETENTION_EXPIRY"
			res.Note = "Temporary retention HOLD >48h expired without recovery; manual review required (no auto-delete)"
		case "FAILURE_WINDOW_OPEN":
			res.Decision = "NEEDS_RECHECK"
			res.Status = "NEEDS_RECHECK"
			if confirmed {
				res.Decision = "SOURCE_UNAVAILABLE"
				res.Status = "SOURCE_UNAVAILABLE"
			}
			res.SafeAction = "RETAIN_WITHIN_HOLD_WINDOW"
			res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
			res.Note = "Temporary retention within non-renewable 48h HOLD window"
		case "CLOCK_SKEW_FUTURE_TIMESTAMP", "INVALID_HOLD_STATE":
			res.Decision = "INCONCLUSIVE"
			res.Status = "EVIDENCE_INSUFFICIENT"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.Note = "Invalid or future-skewed HOLD anchor; failing closed without deletion"
		default:
			accepted, _ := diag["hold_recovery"].(map[string]any)
			if recovery != nil && accepted["verified_at"] == recovery["verified_at"] && accepted["confirmed_at"] == recovery["confirmed_at"] {
				res.Decision = "RECOVERY_CONFIRMED"
				res.Status = "CONFIRMED"
				res.SafeAction = "MANUAL_REVIEW_RETENTION_RELEASE"
				res.Note = "Fresh fixed-input recovery evidence confirmed; eligible for manual retention release"
			} else {
				res.Decision = "RETAIN_AND_RENEW"
				res.Status = "CONFIRMED"
				res.SafeAction = "RETAIN_AND_RECHECK"
				res.RecommendedNextReview = today.AddDate(0, 0, 30).Format(time.DateOnly)
				res.Note = "Temporary retention remains active with no failure"
			}
		}

	case "v41-static-overrides.tsv":
		if probe.GlobalGuardOverlap {
			res.Decision = "POLICY_VIOLATION"
			res.Status = "POLICY_VIOLATION"
			res.SafeAction = "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP"
			res.Note = "Static override overlaps Global Guard infrastructure"
			break
		}
		if req.ExpectedASN > 0 && len(origins) > 0 {
			other := foreignOrigins(origins, req.ExpectedASN)
			expectedPresent := false
			for _, o := range origins {
				if o == req.ExpectedASN {
					expectedPresent = true
					break
				}
			}
			if !expectedPresent && len(other) > 0 {
				res.Decision = "ORIGIN_MIGRATION_DETECTED"
				res.Status = "CONFIRMED"
				res.SafeAction = "ENQUEUE_MIGRATED_ORIGIN_FOR_RESEARCH"
				res.NewOriginASNs = other
				res.Note = fmt.Sprintf("Static override prefix originated by %v instead of AS%d", other, req.ExpectedASN)
				break
			}
		}
		if probe.RegistrationCountry != "" && !isRegionalCountryCode(probe.RegistrationCountry) {
			res.Decision = "RETAIN_AND_RENEW"
			res.Status = "CONFIRMED"
			res.SafeAction = "RETAIN_BGP_INDEPENDENT_OVERRIDE"
			res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
			res.Note = fmt.Sprintf("Non-regional registration_country=%s requires BGP-independent static override", probe.RegistrationCountry)
			break
		}
		fixedCovered := probe.FixedInputWithoutOverrideCovered != nil && *probe.FixedInputWithoutOverrideCovered
		bgpResilient := probe.BGPLossResilient != nil && *probe.BGPLossResilient
		if probe.InCompanyRegistry && fixedCovered && bgpResilient {
			res.Decision = "REDUNDANT_OVERRIDE"
			res.Status = "REDUNDANT"
			res.SafeAction = "MANUAL_REVIEW_REDUNDANT_OVERRIDE"
			res.Note = "Fixed-input comparison and BGP-loss resilience confirm coverage without static override"
		} else {
			res.Decision = "RETAIN_AND_RENEW"
			res.Status = "CONFIRMED"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
			res.Note = "Retaining static override pending both fixed-input coverage and BGP-loss resilience proof"
		}

	case "v41-reviewed-corporate-byoip.tsv":
		if probe.GlobalGuardOverlap {
			res.Decision = "POLICY_VIOLATION"
			res.Status = "POLICY_VIOLATION"
			res.SafeAction = "OPEN_CORRECTIVE_PR_REVIEW_BYOIP_GUARD"
			res.Note = "Corporate BYOIP prefix overlaps Global Guard ASN"
			break
		}
		if req.ExpectedASN > 0 && len(origins) > 0 {
			other := foreignOrigins(origins, req.ExpectedASN)
			if len(other) > 0 {
				res.Decision = "ORIGIN_MIGRATION_DETECTED"
				res.Status = "CONFIRMED"
				res.SafeAction = "ENQUEUE_MIGRATED_ORIGIN_FOR_RESEARCH"
				res.NewOriginASNs = other
				res.Note = fmt.Sprintf("Corporate BYOIP origin shifted from AS%d to %v; retaining pending review", req.ExpectedASN, other)
				break
			}
		}
		res.Decision = "RETAIN_AND_RENEW"
		res.Status = "CONFIRMED"
		res.SafeAction = "RETAIN_AND_RECHECK"
		res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
		res.Note = "Corporate BYOIP ownership and origin remain stable"

	case "v41-reviewed-reachable-cdn.tsv":
		bgp := strings.ToUpper(strings.TrimSpace(probe.BGPState))
		if IsUnavailableSource(bgp) || bgp != "ANNOUNCED" {
			if preserved := preserveReviewHoldDiagnostics(probe.PreviousHoldState); len(preserved) > 0 {
				res.HoldDiagnostics = preserved
			}
			res.Decision = "INCONCLUSIVE"
			res.Status = "DEFERRED"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.RecommendedNextReview = today.AddDate(0, 0, 7).Format(time.DateOnly)
			res.Note = "BGP observation is not confirmed ANNOUNCED; recheck required without inferring retirement"
			break
		}
		if probe.Reachability != nil {
			ra := probe.Reachability
			if len(ra.HoldDiagnostics) > 0 {
				res.HoldDiagnostics = ra.HoldDiagnostics
			} else if ra.Verdict == reachability.VerdictUnknown || ra.Verdict == reachability.VerdictOperatorDivergence {
				if preserved := preserveReviewHoldDiagnostics(probe.PreviousHoldState); len(preserved) > 0 {
					res.HoldDiagnostics = preserved
				}
			}
			switch ra.Verdict {
			case reachability.VerdictReachable:
				if ra.ExactEndpointConfirmed && ra.IndependentRUASNCount >= reachability.MinIndependentRUASNs {
					res.Decision = "RETAIN_AND_RENEW"
					res.Status = "CONFIRMED"
					res.SafeAction = "RENEW_REVIEW_DATE"
					res.RecommendedNextReview = today.AddDate(0, 0, 60).Format(time.DateOnly)
					res.Note = ra.Note
				} else {
					res.Decision = "INCONCLUSIVE"
					res.Status = "REGIONAL_PROBE_REQUIRED"
					res.SafeAction = "RETAIN_AND_RECHECK"
					res.RecommendedNextReview = today.AddDate(0, 0, 7).Format(time.DateOnly)
					res.Note = "Independent RU ASN consensus threshold not yet met; retaining entry"
				}
			case reachability.VerdictOperatorDivergence:
				res.Decision = "INCONCLUSIVE"
				res.Status = "OPERATOR_DIVERGENCE"
				res.SafeAction = "MANUAL_REVIEW_OPERATOR_DIVERGENCE"
				res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
				res.Note = ra.Note
			case reachability.VerdictHoldPending:
				res.Decision = "HOLD_ACTIVE"
				res.Status = "NEEDS_RECHECK"
				res.SafeAction = ra.SafeAction
				res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
				res.Note = ra.Note
			case reachability.VerdictUnreachable:
				if ra.IndependentIPLayerBlockConfirmed && ra.IndependentRUASNCount >= reachability.MinIndependentRUASNs {
					res.Decision = "INCONCLUSIVE"
					res.Status = "IP_BLOCK_CONFIRMED"
					res.SafeAction = "MANUAL_REVIEW_REACHABLE_CDN_LOSS"
					res.Note = ra.Note
				} else {
					res.Decision = "INCONCLUSIVE"
					res.Status = "REGIONAL_PROBE_REQUIRED"
					res.SafeAction = "RETAIN_AND_RECHECK"
					res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
					res.Note = ra.Note
				}
			default:
				res.Decision = "INCONCLUSIVE"
				res.Status = "SOURCE_UNAVAILABLE"
				res.SafeAction = "RETAIN_AND_RECHECK"
				res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
				res.Note = ra.Note
			}
			break
		}
		if !probe.ExactEndpointConfirmed {
			res.Decision = "INCONCLUSIVE"
			res.Status = "REGIONAL_PROBE_REQUIRED"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.RecommendedNextReview = today.AddDate(0, 0, 7).Format(time.DateOnly)
			res.Note = "Exact RF endpoint and provider evidence not yet confirmed; retaining entry"
			break
		}
		res.Decision = "RETAIN_AND_RENEW"
		res.Status = "CONFIRMED"
		res.SafeAction = "RENEW_REVIEW_DATE"
		res.RecommendedNextReview = today.AddDate(0, 0, 60).Format(time.DateOnly)
		res.Note = "Exact RF endpoint and provider evidence confirmed against trusted release"

	case "v41-reviewed-unreachable.tsv":
		bgp := strings.ToUpper(strings.TrimSpace(probe.BGPState))
		if IsUnavailableSource(bgp) || bgp != "ANNOUNCED" {
			if preserved := preserveReviewHoldDiagnostics(probe.PreviousHoldState); len(preserved) > 0 {
				res.HoldDiagnostics = preserved
			}
			res.Decision = "INCONCLUSIVE"
			res.Status = "DEFERRED"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.RecommendedNextReview = today.AddDate(0, 0, 7).Format(time.DateOnly)
			res.Note = "BGP observation is not confirmed ANNOUNCED; withdrawal is independent of IP-layer denial"
			break
		}
		if probe.Reachability != nil {
			ra := probe.Reachability
			if len(ra.HoldDiagnostics) > 0 {
				res.HoldDiagnostics = ra.HoldDiagnostics
			} else if ra.Verdict == reachability.VerdictUnknown || ra.Verdict == reachability.VerdictOperatorDivergence {
				if preserved := preserveReviewHoldDiagnostics(probe.PreviousHoldState); len(preserved) > 0 {
					res.HoldDiagnostics = preserved
				}
			}
			switch ra.Verdict {
			case reachability.VerdictUnreachable:
				if ra.IndependentIPLayerBlockConfirmed && ra.IndependentRUASNCount >= reachability.MinIndependentRUASNs {
					res.Decision = "RETAIN_AND_RENEW"
					res.Status = "IP_BLOCK_CONFIRMED"
					res.SafeAction = "RENEW_REVIEW_DATE"
					res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
					res.Note = ra.Note
				} else {
					res.Decision = "INCONCLUSIVE"
					res.Status = "REGIONAL_PROBE_REQUIRED"
					res.SafeAction = "RETAIN_AND_RECHECK"
					res.RecommendedNextReview = today.AddDate(0, 0, 7).Format(time.DateOnly)
					res.Note = ra.Note
				}
			case reachability.VerdictOperatorDivergence:
				res.Decision = "INCONCLUSIVE"
				res.Status = "OPERATOR_DIVERGENCE"
				res.SafeAction = "MANUAL_REVIEW_OPERATOR_DIVERGENCE"
				res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
				res.Note = ra.Note
			case reachability.VerdictHoldPending:
				res.Decision = "HOLD_ACTIVE"
				res.Status = "NEEDS_RECHECK"
				res.SafeAction = ra.SafeAction
				res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
				res.Note = ra.Note
			case reachability.VerdictReachable:
				res.Decision = "INCONCLUSIVE"
				res.Status = "CONFIRMED"
				res.SafeAction = "MANUAL_REVIEW_UNBLOCKED_ROUTE"
				res.Note = ra.Note
			default:
				res.Decision = "INCONCLUSIVE"
				res.Status = "SOURCE_UNAVAILABLE"
				res.SafeAction = "RETAIN_AND_RECHECK"
				res.RecommendedNextReview = today.AddDate(0, 0, 1).Format(time.DateOnly)
				res.Note = ra.Note
			}
			break
		}
		if !probe.IndependentIPLayerBlockConfirmed {
			res.Decision = "INCONCLUSIVE"
			res.Status = "REGIONAL_PROBE_REQUIRED"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.RecommendedNextReview = today.AddDate(0, 0, 7).Format(time.DateOnly)
			res.Note = "Independent IP-layer denial evidence incomplete; never renewing or removing without proof"
			break
		}
		res.Decision = "RETAIN_AND_RENEW"
		res.Status = "IP_BLOCK_CONFIRMED"
		res.SafeAction = "RENEW_REVIEW_DATE"
		res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
		res.Note = "Exact scope and independent IP-layer denial confirmed"

	case "v41-routing-fixtures.tsv":
		if probe.RoutingFixtureMatchesDAT == nil {
			res.Decision = "INCONCLUSIVE"
			res.Status = "SOURCE_UNAVAILABLE"
			res.SafeAction = "RETAIN_AND_RECHECK"
			res.Note = "DAT coverage unavailable for routing fixture verification"
		} else if !*probe.RoutingFixtureMatchesDAT {
			res.Decision = "FIXTURE_MISMATCH"
			res.Status = "CONFIRMED"
			res.SafeAction = "MANUAL_REVIEW_ROUTING_FIXTURE"
			res.Note = "Routing fixture expectation differs from current DAT coverage"
		} else {
			res.Decision = "RETAIN_AND_RENEW"
			res.Status = "CONFIRMED"
			res.SafeAction = "RENEW_REVIEW_DATE"
			res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
			res.Note = "Routing fixture expectation matches current DAT"
		}

	case "v41-regional-admission-exclusions.tsv", "v41-reviewed-ipv6-admission-exclusions.tsv":
		if req.ExpectedASN > 0 && len(origins) > 0 {
			other := foreignOrigins(origins, req.ExpectedASN)
			if len(other) > 0 {
				res.Decision = "ORIGIN_MIGRATION_DETECTED"
				res.Status = "CONFIRMED"
				res.SafeAction = "MANUAL_REVIEW_EXCLUSION_ORIGIN_SHIFT"
				res.NewOriginASNs = other
				res.Note = fmt.Sprintf("Excluded prefix origin shifted from AS%d to %v; retaining exclusion safely", req.ExpectedASN, other)
				break
			}
		}
		res.Decision = "RETAIN_AND_RENEW"
		res.Status = "CONFIRMED"
		res.SafeAction = "RETAIN_EXCLUSION"
		res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
		res.Note = "Admission exclusion remains valid and safely retained"

	case "v42-verified-service-overlay.tsv":
		if probe.MixedHosting != nil {
			mh := InvestigateMixedHosting(*probe.MixedHosting, nowUTC)
			res.Decision = mh.SubStatus
			res.Status = mh.Lifecycle
			res.SafeAction = mh.RecommendedAction
			res.Note = mh.Resolution
			if mh.Lifecycle == "EXPECTED" {
				res.RecommendedNextReview = today.AddDate(0, 0, 90).Format(time.DateOnly)
			}
			break
		}
		res.Decision = "EVIDENCE_INSUFFICIENT"
		res.Status = "EVIDENCE_INSUFFICIENT"
		res.SafeAction = "MANUAL_REVIEW_FINDING"
		res.Note = "Service overlay retained pending multi-source verification"

	default:
		res.Decision = "INCONCLUSIVE"
		res.Status = "EVIDENCE_INSUFFICIENT"
		res.SafeAction = "MANUAL_REVIEW_FINDING"
		res.Note = fmt.Sprintf("Unsupported review registry %q; retaining safely", req.File)
	}

	res.EvidenceFingerprint = computeReviewResultFingerprint(res)
	return res, nil
}

func computeReviewResultFingerprint(res ReviewInvestigationResult) string {
	return findingFingerprint(map[string]any{
		"file":          res.File,
		"entry":         res.Entry,
		"date_status":   res.DateStatus,
		"decision":      res.Decision,
		"status":        res.Status,
		"safe_action":   res.SafeAction,
		"new_origins":   res.NewOriginASNs,
		"rules_version": res.RulesVersion,
	})
}

func reviewRequestPriority(advisory bool, dateStatus string) int {
	switch {
	case !advisory && dateStatus == "OVERDUE":
		return 0
	case !advisory && dateStatus == "DUE_SOON":
		return 1
	case dateStatus == "OVERDUE":
		return 2
	case dateStatus == "AGED":
		return 3
	default:
		return 4
	}
}

// CorrelateReviewSchedule classifies, prioritizes, enforces investigation
// budget, and correlates dated-registry items deterministically.
func CorrelateReviewSchedule(items []ReviewInvestigationRequest, now time.Time, budget int) (ReviewCorrelationReport, error) {
	nowUTC := now.UTC()
	today := nowUTC.Truncate(24 * time.Hour)
	if budget <= 0 {
		budget = 25
	}

	type scored struct {
		req        ReviewInvestigationRequest
		dateStatus string
		delta      int
		priority   int
	}
	due := make([]scored, 0, len(items))
	counts := map[string]int{
		"OK": 0, "OVERDUE": 0, "DUE_SOON": 0, "AGED": 0,
		"SOURCE_UNAVAILABLE": 0, "INCONCLUSIVE": 0, "CONFIRMED": 0,
		"POLICY_VIOLATION": 0, "DEFERRED_BUDGET": 0,
	}
	mandatoryOverdue := false
	mandatoryDue := false

	for _, req := range items {
		ds, delta, err := reviewDateClassification(req.DateField, req.Date, today)
		if err != nil {
			return ReviewCorrelationReport{}, err
		}
		counts[ds]++
		if ds == "OK" {
			continue
		}
		if !req.AdvisoryOnly {
			mandatoryDue = true
			if ds == "OVERDUE" {
				mandatoryOverdue = true
			}
		}
		due = append(due, scored{
			req:        req,
			dateStatus: ds,
			delta:      delta,
			priority:   reviewRequestPriority(req.AdvisoryOnly, ds),
		})
	}

	sort.Slice(due, func(i, j int) bool {
		if due[i].priority != due[j].priority {
			return due[i].priority < due[j].priority
		}
		if due[i].delta != due[j].delta {
			return due[i].delta < due[j].delta
		}
		if due[i].req.File != due[j].req.File {
			return due[i].req.File < due[j].req.File
		}
		return due[i].req.Entry < due[j].req.Entry
	})

	results := make([]ReviewInvestigationResult, 0, len(due))
	investigated := 0
	deferred := 0
	for _, s := range due {
		if investigated >= budget {
			deferred++
			counts["DEFERRED_BUDGET"]++
			res := ReviewInvestigationResult{
				File:         s.req.File,
				Entry:        s.req.Entry,
				DateStatus:   s.dateStatus,
				AdvisoryOnly: s.req.AdvisoryOnly,
				DaysDelta:    s.delta,
				Decision:     "DEFERRED",
				Status:       "DEFERRED_BUDGET",
				SafeAction:   "RETAIN_AND_RECHECK",
				AutoDelete:   false,
				ManualReview: true,
				Note:         "Investigation deferred due to deterministic run budget",
				CheckedAt:    nowUTC.Format(time.RFC3339),
				RulesVersion: reviewInvestigationRulesVersion,
			}
			res.EvidenceFingerprint = computeReviewResultFingerprint(res)
			results = append(results, res)
			continue
		}
		res, err := InvestigateReviewEntry(s.req, nowUTC)
		if err != nil {
			return ReviewCorrelationReport{}, err
		}
		investigated++
		switch res.Status {
		case "SOURCE_UNAVAILABLE":
			counts["SOURCE_UNAVAILABLE"]++
		case "POLICY_VIOLATION":
			counts["POLICY_VIOLATION"]++
		case "CONFIRMED", "IP_BLOCK_CONFIRMED", "REDUNDANT":
			counts["CONFIRMED"]++
		default:
			if res.Decision == "INCONCLUSIVE" {
				counts["INCONCLUSIVE"]++
			}
		}
		results = append(results, res)
	}

	overall := "PASS"
	switch {
	case counts["POLICY_VIOLATION"] > 0:
		overall = "POLICY_VIOLATION"
	case mandatoryOverdue:
		overall = "REVIEW_DUE"
	case mandatoryDue || deferred > 0:
		overall = "INCOMPLETE"
	case len(due) > 0:
		overall = "ADVISORY"
	}

	fps := make([]string, 0, len(results))
	for _, r := range results {
		fps = append(fps, r.EvidenceFingerprint)
	}
	report := ReviewCorrelationReport{
		Schema:         "v42-review-correlation-v1",
		AsOf:           today.Format(time.DateOnly),
		Status:         overall,
		Budget:         budget,
		Investigated:   investigated,
		DeferredBudget: deferred,
		Counts:         counts,
		Results:        results,
		Fingerprint:    findingFingerprint(map[string]any{"status": overall, "results": fps, "counts": counts}),
	}
	return report, nil
}
