package probe

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	ReachabilityObservationSchema = "v42-public-observation-v1"
	ReachabilityCorrelationSchema = "v42-public-evidence-correlation-v1"

	MaxCorrelationArtifacts = 128
	MaxCorrelationRows      = 4096
	MaxCorrelationGroupRows = 256
)

const (
	AdvisoryRoutingVerdictUnknown = "UNKNOWN"
	AdvisoryRecommendationManual  = "Manual review only; no change to DIRECT/PROXY, HOLD, or production registries."
)

var positiveControlResults = map[string]bool{
	"TCP_REPLY_OBSERVED":     true,
	"TCP_CONNECTED":          true,
	"TLS_HANDSHAKE_VERIFIED": true,
	"HTTP_RESPONSE_OBSERVED": true,
	"DNS_ANSWER":             true,
	"NO_ANOMALY_REPORTED":    true,
}

// IsUnavailableObservationResult enforces the strict P6/4I.6 invariant:
// unavailable, timeout, error, unknown, or probe/network-side failure statuses
// are NEVER negative evidence about a target.
func IsUnavailableObservationResult(result string) bool {
	if IsUnavailableProbeStatus(result) {
		return true
	}
	norm := strings.ToUpper(strings.TrimSpace(result))
	switch norm {
	case "", "UNKNOWN", "UNAVAILABLE", "TIMEOUT", "ERROR", "PROBE_ERROR",
		"API_PROBE_ERROR", "TIMEOUT_SUSPECTED", "TLS_FAILURE_OR_TIMEOUT",
		"DNS_FAILURE", "NOT_TESTED", "SKIPPED", "INCOMPLETE":
		return true
	default:
		return false
	}
}

// NormalizeHTTPResult applies P6 HTTPS classification rules:
// certificate errors always take priority over HTTP status codes;
// 403/451 remain explicit signals; only 2xx is a positive HTTPS response.
func NormalizeHTTPResult(outcome string, httpStatus int, certVerified *bool) string {
	norm := strings.ToUpper(strings.TrimSpace(outcome))
	if norm == "CERTIFICATE_ERROR" || (certVerified != nil && !*certVerified) {
		return "CERTIFICATE_ERROR"
	}
	if certVerified == nil || !*certVerified || httpStatus < 100 || httpStatus > 599 {
		return "UNKNOWN"
	}
	switch {
	case httpStatus == 403:
		return "HTTP_403_OBSERVED"
	case httpStatus == 451:
		return "HTTP_451_OBSERVED"
	case httpStatus >= 300 && httpStatus < 400:
		return "HTTP_REDIRECT_OBSERVED"
	case httpStatus >= 400 && httpStatus < 500:
		return "HTTP_CLIENT_ERROR_OBSERVED"
	case httpStatus >= 500 && httpStatus <= 599:
		return "HTTP_SERVER_ERROR_OBSERVED"
	case httpStatus >= 200 && httpStatus < 300:
		return "HTTP_RESPONSE_OBSERVED"
	default:
		return "HTTP_INFORMATIONAL_OBSERVED"
	}
}

// CorrelatedObservation is the normalized P6 observation record across all public
// and volunteer-VPN reachability adapters.
type CorrelatedObservation struct {
	SchemaVersion         string `json:"schema_version,omitempty"`
	Source                string `json:"source"`
	UpstreamSource        string `json:"upstream_source"`
	MeasurementID         string `json:"measurement_id,omitempty"`
	ObservedAt            string `json:"observed_at,omitempty"`
	ObservationEnd        string `json:"observation_end,omitempty"`
	TargetID              string `json:"target_id"`
	TargetScope           string `json:"target_scope"`
	TargetIP              string `json:"target_ip,omitempty"`
	TargetDomain          string `json:"target_domain,omitempty"`
	TargetPort            int    `json:"target_port,omitempty"`
	MeasurementType       string `json:"measurement_type"`
	Country               string `json:"country,omitempty"`
	ReportedASN           int    `json:"reported_asn,omitempty"`
	AccessASN             *int   `json:"access_asn"`
	NetworkIdentity       string `json:"network_identity,omitempty"`
	NetworkClassification string `json:"network_classification,omitempty"`
	ExitIP                string `json:"exit_ip,omitempty"`
	Result                string `json:"result"`
	HTTPStatus            *int   `json:"http_status,omitempty"`
	DNSApprovedIPv4OK     *bool  `json:"dns_approved_ipv4_present,omitempty"`
	ArtifactDigest        string `json:"artifact_digest,omitempty"`
	Auxiliary             bool   `json:"auxiliary"`
	AdapterValidated      bool   `json:"adapter_validated"`
	Attested              bool   `json:"attested"`
	Classification        string `json:"classification,omitempty"`
	IPv6Transport         string `json:"ipv6_transport,omitempty"`
}

// ObservationGroupKey uniquely binds observations to an exact target tuple and measurement type.
type ObservationGroupKey struct {
	TargetID        string `json:"target_id"`
	TargetScope     string `json:"target_scope"`
	TargetIP        string `json:"target_ip,omitempty"`
	TargetDomain    string `json:"target_domain,omitempty"`
	TargetPort      int    `json:"target_port,omitempty"`
	MeasurementType string `json:"measurement_type"`
}

func (k ObservationGroupKey) canonicalString() string {
	return fmt.Sprintf("%s|%s|%s|%s|%d|%s", k.TargetID, k.TargetScope, k.TargetIP, k.TargetDomain, k.TargetPort, k.MeasurementType)
}

// ObservationRef is a redacted reference to a rejected, deduplicated, or control observation.
type ObservationRef struct {
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	Source         string `json:"source"`
	UpstreamSource string `json:"upstream_source,omitempty"`
	MeasurementID  string `json:"measurement_id,omitempty"`
	ObservedAt     string `json:"observed_at,omitempty"`
	ReportedASN    int    `json:"reported_asn,omitempty"`
	Country        string `json:"country,omitempty"`
	Result         string `json:"result"`
	Reason         string `json:"reason"`
}

// QuorumWindow records a matched 30-minute RU agreement window and its optional foreign control.
type QuorumWindow struct {
	Start          string          `json:"start"`
	End            string          `json:"end"`
	RUReportedASNs []int           `json:"ru_reported_asns"`
	ForeignControl *ObservationRef `json:"foreign_control"`
}

// GroupCorrelationResult is the deterministic P6 verdict for a single exact target tuple.
type GroupCorrelationResult struct {
	TargetID               string                 `json:"target_id"`
	TargetScope            string                 `json:"target_scope"`
	TargetIP               string                 `json:"target_ip,omitempty"`
	TargetDomain           string                 `json:"target_domain,omitempty"`
	TargetPort             int                    `json:"target_port,omitempty"`
	MeasurementType        string                 `json:"measurement_type"`
	Level                  string                 `json:"level"`
	Status                 string                 `json:"status"`
	RoutingVerdict         string                 `json:"routing_verdict"`
	Attested               bool                   `json:"attested"`
	EligibleForSignedQuor  bool                   `json:"eligible_for_signed_quorum"`
	AutomaticAdmission     bool                   `json:"automatic_admission"`
	ProductionMutation     bool                   `json:"production_mutation"`
	RUResult               string                 `json:"ru_result"`
	ForeignControl         string                 `json:"foreign_control"`
	UniqueReportedASNs     int                    `json:"unique_reported_asns"`
	ReportedRUASNs         []int                  `json:"reported_ru_asns"`
	IndependentMechanisms  int                    `json:"independent_mechanisms"`
	Mechanisms             []string               `json:"mechanisms"`
	RawObservationCount    int                    `json:"raw_observation_count"`
	EligibleObservations   int                    `json:"eligible_observations"`
	EffectiveRUComponents  int                    `json:"effective_ru_components"`
	CollapsedObservations  []CollapsedObservation `json:"collapsed_observations"`
	Windows                []QuorumWindow         `json:"windows"`
	Reasons                []string               `json:"reasons"`
	Rejected               []ObservationRef       `json:"rejected"`
	Deduplicated           []ObservationRef       `json:"deduplicated"`
	ConflictDetected       bool                   `json:"conflict_detected"`
	StaleRejectedCount     int                    `json:"stale_rejected_count"`
	FutureRejectedCount    int                    `json:"future_rejected_count"`
	UnavailableRejectedCnt int                    `json:"unavailable_rejected_count"`
}

// AdvisoryOutcome captures the deterministic, non-mutating advisory verdict.
type AdvisoryOutcome struct {
	AdvisoryStatus          string   `json:"advisory_status"`
	RoutingVerdict          string   `json:"routing_verdict"`
	AutomaticAdmission      bool     `json:"automatic_admission"`
	ProductionMutation      bool     `json:"production_mutation"`
	Attested                bool     `json:"attested"`
	EligibleForSignedQuorum bool     `json:"eligible_for_signed_quorum"`
	Recommendation          string   `json:"recommendation"`
	Reasons                 []string `json:"reasons"`
}

// CorrelationParameters documents the bounded P6 evaluation parameters.
type CorrelationParameters struct {
	MaxAgeHours     int `json:"max_age_hours"`
	RepeatHours     int `json:"repeat_hours"`
	ControlMinutes  int `json:"control_minutes"`
	RUWindowMinutes int `json:"ru_window_minutes"`
}

// ReachabilityCorrelationReport is the complete deterministic P6 correlation output.
type ReachabilityCorrelationReport struct {
	SchemaVersion           string                   `json:"schema_version"`
	Mode                    string                   `json:"mode"`
	AsOf                    string                   `json:"as_of"`
	Snapshot                SnapshotPin              `json:"snapshot"`
	Status                  string                   `json:"status"`
	RoutingVerdict          string                   `json:"routing_verdict"`
	Attested                bool                     `json:"attested"`
	EligibleForSignedQuorum bool                     `json:"eligible_for_signed_quorum"`
	AutomaticAdmission      bool                     `json:"automatic_admission"`
	ProductionMutation      bool                     `json:"production_mutation"`
	Advisory                AdvisoryOutcome          `json:"advisory"`
	Groups                  []GroupCorrelationResult `json:"groups"`
	Auxiliary               []CorrelatedObservation  `json:"auxiliary"`
	RejectedObservations    []ObservationRef         `json:"rejected_observations"`
	Parameters              CorrelationParameters    `json:"parameters"`
}

// CorrelationOptions configures bounded P6 correlation parameters.
type CorrelationOptions struct {
	FreshnessTTL  time.Duration
	RUWindow      time.Duration
	ControlWindow time.Duration
	RepeatGap     time.Duration
	MaxGroupRows  int
	MaxTotalRows  int
}

func defaultCorrelationOptions(opts *CorrelationOptions) CorrelationOptions {
	cfg := CorrelationOptions{
		FreshnessTTL:  DefaultFreshnessTTL,
		RUWindow:      DefaultRUWindow,
		ControlWindow: DefaultRUWindow,
		RepeatGap:     DefaultRepeatGap,
		MaxGroupRows:  MaxCorrelationGroupRows,
		MaxTotalRows:  MaxCorrelationRows,
	}
	if opts == nil {
		return cfg
	}
	if opts.FreshnessTTL > 0 && opts.FreshnessTTL <= MaxFreshnessTTL {
		cfg.FreshnessTTL = opts.FreshnessTTL
	}
	if opts.RUWindow > 0 && opts.RUWindow <= DefaultRUWindow {
		cfg.RUWindow = opts.RUWindow
	}
	if opts.ControlWindow > 0 && opts.ControlWindow <= DefaultRUWindow {
		cfg.ControlWindow = opts.ControlWindow
	}
	if opts.RepeatGap > 0 && opts.RepeatGap >= DefaultRepeatGap {
		cfg.RepeatGap = opts.RepeatGap
	}
	if opts.MaxGroupRows > 0 && opts.MaxGroupRows <= MaxCorrelationGroupRows {
		cfg.MaxGroupRows = opts.MaxGroupRows
	}
	if opts.MaxTotalRows > 0 && opts.MaxTotalRows <= MaxCorrelationRows {
		cfg.MaxTotalRows = opts.MaxTotalRows
	}
	return cfg
}

// CorrelateReachability executes deterministic P6 correlation over normalized observations
// bound to an exact snapshot pin and explicit reference clock. Zero network or disk I/O.
func CorrelateReachability(snapshot SnapshotPin, asOf time.Time, input []CorrelatedObservation, opts *CorrelationOptions) (ReachabilityCorrelationReport, error) {
	if err := ValidateSnapshotPin(snapshot); err != nil {
		return ReachabilityCorrelationReport{}, fmt.Errorf("invalid snapshot pin: %w", err)
	}
	if asOf.IsZero() {
		return ReachabilityCorrelationReport{}, fmt.Errorf("explicit reference clock as_of is required")
	}
	ref := asOf.UTC()
	cfg := defaultCorrelationOptions(opts)
	if len(input) > cfg.MaxTotalRows {
		return ReachabilityCorrelationReport{}, fmt.Errorf("observation count %d exceeds limit %d", len(input), cfg.MaxTotalRows)
	}

	report := ReachabilityCorrelationReport{
		SchemaVersion:           ReachabilityCorrelationSchema,
		Mode:                    "PUBLIC_DIAGNOSTIC_ONLY",
		AsOf:                    ref.Format(time.RFC3339Nano),
		Snapshot:                snapshot,
		Status:                  "UNKNOWN",
		RoutingVerdict:          AdvisoryRoutingVerdictUnknown,
		Attested:                false,
		EligibleForSignedQuorum: false,
		AutomaticAdmission:      false,
		ProductionMutation:      false,
		Groups:                  []GroupCorrelationResult{},
		Auxiliary:               []CorrelatedObservation{},
		RejectedObservations:    []ObservationRef{},
		Parameters: CorrelationParameters{
			MaxAgeHours:     int(cfg.FreshnessTTL / time.Hour),
			RepeatHours:     int(cfg.RepeatGap / time.Hour),
			ControlMinutes:  int(cfg.ControlWindow / time.Minute),
			RUWindowMinutes: int(cfg.RUWindow / time.Minute),
		},
	}

	if len(input) == 0 {
		report.Status = "SKIPPED"
		report.Advisory = AdvisoryOutcome{
			AdvisoryStatus:          "SKIPPED",
			RoutingVerdict:          AdvisoryRoutingVerdictUnknown,
			AutomaticAdmission:      false,
			ProductionMutation:      false,
			Attested:                false,
			EligibleForSignedQuorum: false,
			Recommendation:          AdvisoryRecommendationManual,
			Reasons:                 []string{"NO_OBSERVATIONS"},
		}
		return report, nil
	}

	normalized := make([]CorrelatedObservation, 0, len(input))
	for _, raw := range input {
		obs, aux, rejectReason := sanitizeObservation(raw)
		if aux {
			report.Auxiliary = append(report.Auxiliary, obs)
			continue
		}
		if rejectReason != "" {
			report.RejectedObservations = append(report.RejectedObservations, makeObservationRef(obs, rejectReason))
			continue
		}
		normalized = append(normalized, obs)
	}

	invalidMIDs := findInconsistentMeasurementIDs(normalized)

	groupMap := make(map[ObservationGroupKey][]CorrelatedObservation)
	for _, obs := range normalized {
		key := ObservationGroupKey{
			TargetID:        obs.TargetID,
			TargetScope:     obs.TargetScope,
			TargetIP:        obs.TargetIP,
			TargetDomain:    obs.TargetDomain,
			TargetPort:      obs.TargetPort,
			MeasurementType: obs.MeasurementType,
		}
		groupMap[key] = append(groupMap[key], obs)
	}

	keys := make([]ObservationGroupKey, 0, len(groupMap))
	for k := range groupMap {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].canonicalString() < keys[j].canonicalString()
	})

	allCorroborated := len(keys) > 0 && len(report.RejectedObservations) == 0
	anyConflict := false
	anyStaleOnly := true
	reportReasons := make([]string, 0)

	for _, key := range keys {
		res := evaluateGroup(key, groupMap[key], ref, cfg, invalidMIDs)
		report.Groups = append(report.Groups, res)
		if res.Status != "CORROBORATED_PUBLIC_EVIDENCE" {
			allCorroborated = false
		}
		if res.ConflictDetected {
			anyConflict = true
		}
		if res.EligibleObservations > 0 || (res.StaleRejectedCount == 0 && res.FutureRejectedCount == 0) {
			anyStaleOnly = false
		}
		reportReasons = append(reportReasons, res.Reasons...)
	}

	if len(report.RejectedObservations) > 0 {
		reportReasons = append(reportReasons, "REJECTED_OBSERVATIONS_PRESENT")
	}

	advisoryStatus := "UNKNOWN"
	switch {
	case len(keys) == 0 && len(report.RejectedObservations) == 0:
		report.Status = "UNKNOWN"
		advisoryStatus = "INSUFFICIENT_EVIDENCE"
		reportReasons = append(reportReasons, "AUXILIARY_ONLY")
	case allCorroborated:
		report.Status = "CORROBORATED_PUBLIC_EVIDENCE"
		advisoryStatus = "CORROBORATED_PUBLIC_EVIDENCE"
	case anyConflict:
		report.Status = "UNKNOWN"
		advisoryStatus = "CONFLICTING_EVIDENCE"
		reportReasons = append(reportReasons, "CONFLICTING_EVIDENCE")
	case len(keys) > 0 && anyStaleOnly:
		report.Status = "UNKNOWN"
		advisoryStatus = "STALE_EVIDENCE"
		reportReasons = append(reportReasons, "STALE_EVIDENCE")
	default:
		report.Status = "UNKNOWN"
		advisoryStatus = "INSUFFICIENT_EVIDENCE"
	}

	report.Advisory = AdvisoryOutcome{
		AdvisoryStatus:          advisoryStatus,
		RoutingVerdict:          AdvisoryRoutingVerdictUnknown,
		AutomaticAdmission:      false,
		ProductionMutation:      false,
		Attested:                false,
		EligibleForSignedQuorum: false,
		Recommendation:          AdvisoryRecommendationManual,
		Reasons:                 uniqueSortedStrings(reportReasons),
	}
	return report, nil
}

func sanitizeObservation(raw CorrelatedObservation) (CorrelatedObservation, bool, string) {
	obs := raw
	obs.SchemaVersion = ReachabilityObservationSchema
	obs.Source = strings.ToUpper(strings.TrimSpace(raw.Source))
	obs.TargetID = strings.TrimSpace(raw.TargetID)
	obs.TargetScope = strings.ToUpper(strings.TrimSpace(raw.TargetScope))
	obs.TargetIP = strings.TrimSpace(raw.TargetIP)
	obs.TargetDomain = strings.ToLower(strings.TrimSpace(raw.TargetDomain))
	obs.MeasurementType = strings.ToUpper(strings.TrimSpace(raw.MeasurementType))
	obs.Country = strings.ToUpper(strings.TrimSpace(raw.Country))
	obs.MeasurementID = strings.TrimSpace(raw.MeasurementID)
	obs.NetworkIdentity = CanonicalNetworkIdentity(raw.NetworkIdentity)
	obs.ExitIP = strings.TrimSpace(raw.ExitIP)
	obs.Result = strings.ToUpper(strings.TrimSpace(raw.Result))
	obs.AccessASN = nil // Public diagnostic adapters never attest subscriber access ASN.
	obs.Attested = false
	if obs.IPv6Transport == "" {
		obs.IPv6Transport = "NOT_TESTED"
	}
	if obs.Classification == "" {
		obs.Classification = "PUBLIC_DIAGNOSTIC_ONLY"
	}

	// Enforce non-attested public diagnostic invariant: forged attested=true is rejected fail-closed.
	if raw.Attested {
		return obs, false, "FORGED_ATTESTATION_REJECTED"
	}

	lineage, isAux, supported := CanonicalLineage(obs.Source, raw.UpstreamSource)
	if !supported {
		return obs, false, "UNVERIFIED_UPSTREAM"
	}
	obs.UpstreamSource = lineage
	if isAux || raw.Auxiliary {
		obs.Auxiliary = true
		obs.AdapterValidated = false
		return obs, true, ""
	}
	obs.Auxiliary = false

	if !exactTargetIDRe.MatchString(obs.TargetID) {
		return obs, false, "INVALID_TARGET_ID"
	}
	switch obs.TargetScope {
	case "EXACT_IP":
		if _, err := ParsePublicIPv4(obs.TargetIP); err != nil {
			return obs, false, "INVALID_TARGET_IP"
		}
		if obs.TargetPort != ApprovedProbePort {
			return obs, false, "INVALID_TARGET_PORT"
		}
	case "DOMAIN_LEVEL":
		if obs.TargetDomain == "" || !exactTargetHostRe.MatchString(obs.TargetDomain) {
			return obs, false, "INVALID_TARGET_DOMAIN"
		}
		obs.TargetIP = ""
		obs.TargetPort = 0
	default:
		return obs, false, "INVALID_TARGET_SCOPE"
	}

	if obs.MeasurementType == "" {
		return obs, false, "INVALID_MEASUREMENT_TYPE"
	}
	if obs.MeasurementID != "" && !measurementIDRe.MatchString(obs.MeasurementID) {
		return obs, false, "INVALID_MEASUREMENT_ID"
	}
	if obs.ExitIP != "" && EgressSubnet(obs.ExitIP) == "" {
		return obs, false, "INVALID_EXIT_IP"
	}
	if obs.ArtifactDigest == "" {
		obs.ArtifactDigest = canonicalDigest(obs)
	}
	return obs, false, ""
}

func makeObservationRef(obs CorrelatedObservation, reason string) ObservationRef {
	return ObservationRef{
		ArtifactDigest: obs.ArtifactDigest,
		Source:         obs.Source,
		UpstreamSource: obs.UpstreamSource,
		MeasurementID:  obs.MeasurementID,
		ObservedAt:     obs.ObservedAt,
		ReportedASN:    obs.ReportedASN,
		Country:        obs.Country,
		Result:         obs.Result,
		Reason:         reason,
	}
}

func findInconsistentMeasurementIDs(rows []CorrelatedObservation) map[string]bool {
	type midSig struct {
		groupKey         string
		source           string
		upstream         string
		country          string
		reportedASN      int
		networkIdentity  string
		observedAt       string
		observationEnd   string
		result           string
		httpStatus       int
		hasHTTPStatus    bool
		adapterValidated bool
	}
	type identityKey struct {
		groupKey string
		source   string
		upstream string
	}

	byID := make(map[string]map[string]map[midSig]struct{})
	for _, r := range rows {
		if r.MeasurementID == "" || r.Auxiliary {
			continue
		}
		gk := ObservationGroupKey{
			TargetID:        r.TargetID,
			TargetScope:     r.TargetScope,
			TargetIP:        r.TargetIP,
			TargetDomain:    r.TargetDomain,
			TargetPort:      r.TargetPort,
			MeasurementType: r.MeasurementType,
		}.canonicalString()
		sig := midSig{
			groupKey:         gk,
			source:           r.Source,
			upstream:         r.UpstreamSource,
			country:          r.Country,
			reportedASN:      r.ReportedASN,
			networkIdentity:  r.NetworkIdentity,
			observedAt:       r.ObservedAt,
			observationEnd:   r.ObservationEnd,
			result:           r.Result,
			adapterValidated: r.AdapterValidated,
		}
		if r.HTTPStatus != nil {
			sig.hasHTTPStatus = true
			sig.httpStatus = *r.HTTPStatus
		}
		if _, ok := byID[r.MeasurementID]; !ok {
			byID[r.MeasurementID] = make(map[string]map[midSig]struct{})
		}
		if _, ok := byID[r.MeasurementID][r.ArtifactDigest]; !ok {
			byID[r.MeasurementID][r.ArtifactDigest] = make(map[midSig]struct{})
		}
		byID[r.MeasurementID][r.ArtifactDigest][sig] = struct{}{}
	}

	invalid := make(map[string]bool)
	for mid, byArtifact := range byID {
		identities := make(map[identityKey]struct{})
		combined := make(map[midSig]struct{})
		isOONI := false
		var firstSet map[midSig]struct{}
		artifactMismatch := false

		for _, sigSet := range byArtifact {
			if firstSet == nil {
				firstSet = sigSet
			} else if !sigSetsEqual(firstSet, sigSet) {
				artifactMismatch = true
			}
			for s := range sigSet {
				combined[s] = struct{}{}
				identities[identityKey{groupKey: s.groupKey, source: s.source, upstream: s.upstream}] = struct{}{}
				if s.upstream == LineageOONIProbe {
					isOONI = true
				}
			}
		}

		if len(identities) != 1 || artifactMismatch || (isOONI && len(combined) != 1) {
			invalid[mid] = true
		}
	}
	return invalid
}

func sigSetsEqual[T comparable](a, b map[T]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

type eventKey struct {
	upstream    string
	midOrExit   string
	country     string
	reportedASN int
	observedAt  string
}

func makeEventKey(r CorrelatedObservation) eventKey {
	if r.MeasurementID != "" {
		return eventKey{
			upstream:    r.UpstreamSource,
			midOrExit:   "MID:" + r.MeasurementID,
			country:     r.Country,
			reportedASN: r.ReportedASN,
		}
	}
	return eventKey{
		upstream:    r.UpstreamSource,
		midOrExit:   "EXIT:" + r.ExitIP,
		reportedASN: r.ReportedASN,
		observedAt:  r.ObservedAt,
	}
}

type eventSignature struct {
	result          string
	hasHTTPStatus   bool
	httpStatus      int
	observedAt      string
	observationEnd  string
	networkIdentity string
	exitIP          string
}

func makeEventSignature(r CorrelatedObservation) eventSignature {
	s := eventSignature{
		result:          r.Result,
		observedAt:      r.ObservedAt,
		observationEnd:  r.ObservationEnd,
		networkIdentity: r.NetworkIdentity,
		exitIP:          r.ExitIP,
	}
	if r.HTTPStatus != nil {
		s.hasHTTPStatus = true
		s.httpStatus = *r.HTTPStatus
	}
	return s
}

func isPositiveControl(r CorrelatedObservation) bool {
	if !positiveControlResults[r.Result] {
		return false
	}
	if r.MeasurementType == "HTTPS_HEAD" {
		return r.HTTPStatus != nil && *r.HTTPStatus >= 200 && *r.HTTPStatus < 300
	}
	return true
}

type timedObs struct {
	obs   CorrelatedObservation
	start time.Time
	end   time.Time
}

func intervalSpan(a, b timedObs) time.Duration {
	minStart := a.start
	if b.start.Before(minStart) {
		minStart = b.start
	}
	maxEnd := a.end
	if b.end.After(maxEnd) {
		maxEnd = b.end
	}
	return maxEnd.Sub(minStart)
}

type candidateWindow struct {
	start   time.Time
	end     time.Time
	asnPair [2]int
	control *CorrelatedObservation
}

func evaluateGroup(key ObservationGroupKey, rows []CorrelatedObservation, asOf time.Time, cfg CorrelationOptions, invalidMIDs map[string]bool) GroupCorrelationResult {
	res := GroupCorrelationResult{
		TargetID:              key.TargetID,
		TargetScope:           key.TargetScope,
		TargetIP:              key.TargetIP,
		TargetDomain:          key.TargetDomain,
		TargetPort:            key.TargetPort,
		MeasurementType:       key.MeasurementType,
		Level:                 "L0",
		Status:                "UNKNOWN",
		RoutingVerdict:        AdvisoryRoutingVerdictUnknown,
		Attested:              false,
		EligibleForSignedQuor: false,
		AutomaticAdmission:    false,
		ProductionMutation:    false,
		RUResult:              "UNKNOWN",
		ForeignControl:        "UNCONFIRMED",
		ReportedRUASNs:        []int{},
		Mechanisms:            []string{},
		RawObservationCount:   len(rows),
		CollapsedObservations: []CollapsedObservation{},
		Windows:               []QuorumWindow{},
		Reasons:               []string{},
		Rejected:              []ObservationRef{},
		Deduplicated:          []ObservationRef{},
	}

	reasonSet := make(map[string]struct{})
	addReason := func(r string) {
		if r != "" {
			reasonSet[r] = struct{}{}
		}
	}

	overLimit := len(rows) > cfg.MaxGroupRows
	if overLimit {
		addReason("GROUP_OBSERVATION_LIMIT")
	}

	active := make([]timedObs, 0, len(rows))
	for _, row := range rows {
		// 1. Freshness & strict timezone check
		fresh := EvaluateFreshness(row.ObservedAt, row.ObservationEnd, asOf, cfg.FreshnessTTL)
		if !fresh.Fresh {
			res.Rejected = append(res.Rejected, makeObservationRef(row, fresh.Reason))
			if fresh.Reason == FreshnessStale {
				res.StaleRejectedCount++
			} else if fresh.Reason == FreshnessFuture {
				res.FutureRejectedCount++
				addReason(FreshnessFuture)
			} else {
				addReason(fresh.Reason)
			}
			continue
		}
		// 2. Upstream lineage check
		if !allowedLineagesP6[row.UpstreamSource] {
			res.Rejected = append(res.Rejected, makeObservationRef(row, "UNVERIFIED_UPSTREAM"))
			addReason("UNVERIFIED_UPSTREAM")
			continue
		}
		// 3. Reported identity check
		if !IsValidPublicASN(row.ReportedASN) || !IsValidCountryCode(row.Country) {
			res.Rejected = append(res.Rejected, makeObservationRef(row, "UNVERIFIED_REPORTED_IDENTITY"))
			addReason("UNVERIFIED_REPORTED_IDENTITY")
			continue
		}
		// 4. Strict invariant: unavailable/timeout/error is NEVER negative evidence
		if !row.AdapterValidated || IsUnavailableObservationResult(row.Result) {
			res.Rejected = append(res.Rejected, makeObservationRef(row, "UNAVAILABLE_OR_INCOMPLETE_NOT_NEGATIVE_EVIDENCE"))
			res.UnavailableRejectedCnt++
			addReason("UNAVAILABLE_OR_INCOMPLETE_NOT_NEGATIVE_EVIDENCE")
			continue
		}
		start, _ := ParseStrictTimestamp(row.ObservedAt)
		end, _ := ParseStrictTimestamp(row.ObservationEnd)
		active = append(active, timedObs{obs: row, start: start, end: end})
	}

	// Check conflicts before deduplication so replay cannot hide contradictions.
	eventRows := make(map[eventKey]eventSignature)
	crossIDs := make(map[string]map[string]struct{})
	exitASNs := make(map[string]map[int]struct{})
	eligible := make([]timedObs, 0, len(active))

	for _, item := range active {
		row := item.obs
		if row.MeasurementID != "" && invalidMIDs[row.MeasurementID] {
			addReason("CONFLICTING_MEASUREMENT_IDENTITY")
			res.Rejected = append(res.Rejected, makeObservationRef(row, "CONFLICTING_MEASUREMENT_IDENTITY"))
			continue
		}
		if overLimit {
			res.Rejected = append(res.Rejected, makeObservationRef(row, "GROUP_OBSERVATION_LIMIT"))
			continue
		}
		if row.MeasurementID != "" {
			if _, ok := crossIDs[row.MeasurementID]; !ok {
				crossIDs[row.MeasurementID] = make(map[string]struct{})
			}
			crossIDs[row.MeasurementID][row.UpstreamSource] = struct{}{}
		}
		if row.ExitIP != "" {
			if _, ok := exitASNs[row.ExitIP]; !ok {
				exitASNs[row.ExitIP] = make(map[int]struct{})
			}
			exitASNs[row.ExitIP][row.ReportedASN] = struct{}{}
		}
		ek := makeEventKey(row)
		sig := makeEventSignature(row)
		if prev, exists := eventRows[ek]; exists {
			if prev != sig {
				addReason("CONFLICTING_MEASUREMENT_IDENTITY")
			}
			res.Deduplicated = append(res.Deduplicated, makeObservationRef(row, "DUPLICATE_MEASUREMENT_OR_EXIT"))
			continue
		}
		eventRows[ek] = sig
		eligible = append(eligible, item)
	}

	for _, upstreams := range crossIDs {
		if len(upstreams) > 1 {
			addReason("SHARED_MEASUREMENT_ID_ACROSS_UPSTREAMS")
		}
	}
	for _, asns := range exitASNs {
		if len(asns) > 1 {
			addReason("CONFLICTING_EXIT_ASN")
		}
	}

	ru := make([]timedObs, 0, len(eligible))
	foreign := make([]timedObs, 0, len(eligible))
	ruASNSet := make(map[int]struct{})
	for _, item := range eligible {
		if item.obs.Country == "RU" {
			ru = append(ru, item)
			ruASNSet[item.obs.ReportedASN] = struct{}{}
		} else {
			foreign = append(foreign, item)
		}
	}

	// Detect same-ASN repeats within 30m window
	for i := 0; i < len(ru); i++ {
		for j := i + 1; j < len(ru); j++ {
			if ru[i].obs.ReportedASN == ru[j].obs.ReportedASN && intervalSpan(ru[i], ru[j]) <= cfg.RUWindow {
				res.Deduplicated = append(res.Deduplicated, makeObservationRef(ru[j].obs, "SAME_REPORTED_ASN_IN_WINDOW"))
			}
		}
	}

	ruOutcomes := make(map[string]struct{})
	for _, item := range active {
		if item.obs.Country == "RU" {
			ruOutcomes[item.obs.Result] = struct{}{}
			if item.obs.Result == "CERTIFICATE_ERROR" {
				addReason("CERTIFICATE_ERROR_NOT_HTTP_SUCCESS")
			}
		}
		if item.obs.MeasurementType == "DNS_A" && item.obs.DNSApprovedIPv4OK != nil && !*item.obs.DNSApprovedIPv4OK {
			addReason("DNS_APPROVED_IP_DIVERGENCE_DOMAIN_ONLY")
		}
	}
	if len(ruOutcomes) > 1 {
		addReason("CONFLICTING_RU_OUTCOMES")
		addReason("CONFLICTING_EVIDENCE")
	}

	foreignOutcomes := make(map[string]struct{})
	for _, item := range foreign {
		foreignOutcomes[item.obs.Result] = struct{}{}
		if _, shared := ruASNSet[item.obs.ReportedASN]; shared {
			addReason("SHARED_RU_CONTROL_ASN")
		}
	}
	if len(foreignOutcomes) > 1 {
		addReason("CONFLICTING_FOREIGN_OUTCOMES")
		addReason("CONFLICTING_EVIDENCE")
	}

	// Independent mechanism evaluation
	byMechanism := make(map[string][]CorrelatedObservation)
	byMechanismTimed := make(map[string][]timedObs)
	for _, item := range eligible {
		u := item.obs.UpstreamSource
		byMechanism[u] = append(byMechanism[u], item.obs)
		byMechanismTimed[u] = append(byMechanismTimed[u], item)
	}
	mechNames := make([]string, 0, len(byMechanism))
	for name := range byMechanism {
		mechNames = append(mechNames, name)
	}
	sort.Strings(mechNames)

	independent := make([]string, 0, len(mechNames))
	for _, lineage := range mechNames {
		members := byMechanism[lineage]
		hasRU := false
		for _, m := range members {
			if m.Country == "RU" {
				hasRU = true
				break
			}
		}
		if !hasRU {
			continue
		}
		dependent := false
		for _, other := range independent {
			if !DisjointMechanisms(members, byMechanism[other]) {
				dependent = true
				break
			}
		}
		if dependent {
			addReason("DEPENDENT_MECHANISMS")
		} else {
			independent = append(independent, lineage)
		}
	}

	conflict := len(reasonSet) > 0
	res.ConflictDetected = conflict

	// Compute RU network equivalence components
	ruObsOnly := make([]CorrelatedObservation, len(ru))
	for i, item := range ru {
		ruObsOnly[i] = item.obs
	}
	ruClasses, ruCollapsed := NetworkComponents(ruObsOnly)
	distinctRUClasses := make(map[int]struct{}, len(ruClasses))
	for _, c := range ruClasses {
		distinctRUClasses[c] = struct{}{}
	}
	res.EffectiveRUComponents = len(distinctRUClasses)
	res.CollapsedObservations = ruCollapsed

	hasVerifiedExit := false
	for _, item := range ru {
		if item.obs.ExitIP != "" {
			hasVerifiedExit = true
			break
		}
	}
	level := "L0"
	if hasVerifiedExit {
		level = "L1"
	}

	candidates := buildCandidateWindows(ru, foreign, cfg)
	controlled := false
	for _, w := range candidates {
		if w.control != nil {
			controlled = true
			break
		}
	}
	repeated := selectRepeatWindows(candidates, cfg.RepeatGap)

	if len(candidates) > 0 {
		level = "L2"
	}
	if len(repeated) >= 2 && !conflict {
		level = "L3"
		l3Mechanisms := 0
		for _, lineage := range independent {
			mRU := make([]timedObs, 0)
			mForeign := make([]timedObs, 0)
			for _, item := range byMechanismTimed[lineage] {
				if item.obs.Country == "RU" {
					mRU = append(mRU, item)
				} else {
					mForeign = append(mForeign, item)
				}
			}
			if len(selectRepeatWindows(buildCandidateWindows(mRU, mForeign, cfg), cfg.RepeatGap)) >= 2 {
				l3Mechanisms++
			}
		}
		if l3Mechanisms >= 2 {
			level = "L4"
		}
	}

	if len(candidates) == 0 {
		addReason("NO_TWO_COMPATIBLE_RU_NETWORKS_IN_WINDOW")
	}
	if !controlled {
		addReason("NO_MATCHED_POSITIVE_FOREIGN_CONTROL")
	}
	if len(repeated) < 2 {
		addReason("NO_REPEAT_WINDOW_AT_LEAST_6H")
	}
	if level != "L4" {
		addReason("NO_TWO_INDEPENDENT_L3_MECHANISMS")
	}
	if len(eligible) == 0 {
		addReason("NO_ELIGIBLE_OBSERVATIONS")
	}

	status := "UNKNOWN"
	if !conflict && controlled && (level == "L2" || level == "L3" || level == "L4") {
		status = "CORROBORATED_PUBLIC_EVIDENCE"
	}
	if conflict && (level == "L2" || level == "L3" || level == "L4") {
		if hasVerifiedExit {
			level = "L1"
		} else {
			level = "L0"
		}
	}

	if level == "L1" {
		addReason("L1_VERIFIED_PUBLIC_EXIT_METADATA")
	}
	if level == "L2" || level == "L3" || level == "L4" {
		addReason("L2_DISTINCT_REPORTED_RU_ASNS_AGREE")
	}
	if controlled && !conflict {
		addReason("MATCHED_POSITIVE_FOREIGN_CONTROL")
	}
	if level == "L3" || level == "L4" {
		addReason("L3_REPEAT_SAME_RU_ASNS_AT_LEAST_6H")
	}
	if level == "L4" {
		addReason("L4_DISJOINT_INDEPENDENT_L3_MECHANISMS")
	}

	witnesses := make([]QuorumWindow, 0)
	if !conflict {
		selected := repeated
		if len(selected) == 0 && len(candidates) > 0 {
			picked := candidates[0]
			for _, w := range candidates {
				if w.control != nil {
					picked = w
					break
				}
			}
			selected = []candidateWindow{picked}
		}
		for _, w := range selected {
			var ctrlRef *ObservationRef
			if w.control != nil {
				r := makeObservationRef(*w.control, "MATCHED_CONTROL")
				ctrlRef = &r
			}
			witnesses = append(witnesses, QuorumWindow{
				Start:          w.start.Format(time.RFC3339Nano),
				End:            w.end.Format(time.RFC3339Nano),
				RUReportedASNs: []int{w.asnPair[0], w.asnPair[1]},
				ForeignControl: ctrlRef,
			})
		}
	}

	ruASNs := make([]int, 0, len(ruASNSet))
	for a := range ruASNSet {
		ruASNs = append(ruASNs, a)
	}
	sort.Ints(ruASNs)

	if len(ruOutcomes) == 1 {
		for outcome := range ruOutcomes {
			res.RUResult = outcome
		}
	}
	if controlled && !conflict {
		res.ForeignControl = "MATCHED"
	}

	res.Level = level
	res.Status = status
	res.UniqueReportedASNs = len(ruASNs)
	res.ReportedRUASNs = ruASNs
	res.IndependentMechanisms = len(independent)
	res.Mechanisms = independent
	res.EligibleObservations = len(eligible)
	res.Windows = witnesses

	reasons := make([]string, 0, len(reasonSet))
	for r := range reasonSet {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	res.Reasons = reasons

	return res
}

func buildCandidateWindows(ru, foreign []timedObs, cfg CorrelationOptions) []candidateWindow {
	if len(ru) < 2 {
		return nil
	}
	combined := make([]CorrelatedObservation, 0, len(ru)+len(foreign))
	for _, item := range ru {
		combined = append(combined, item.obs)
	}
	for _, item := range foreign {
		combined = append(combined, item.obs)
	}
	classes, _ := NetworkComponents(combined)

	out := make([]candidateWindow, 0)
	for i := 0; i < len(ru); i++ {
		for j := i + 1; j < len(ru); j++ {
			if classes[i] == classes[j] {
				continue
			}
			if ru[i].obs.Result != ru[j].obs.Result {
				continue
			}
			if intervalSpan(ru[i], ru[j]) > cfg.RUWindow {
				continue
			}
			start := ru[i].start
			if ru[j].start.Before(start) {
				start = ru[j].start
			}
			end := ru[i].end
			if ru[j].end.After(end) {
				end = ru[j].end
			}
			pair := [2]int{ru[i].obs.ReportedASN, ru[j].obs.ReportedASN}
			if pair[0] > pair[1] {
				pair[0], pair[1] = pair[1], pair[0]
			}
			var matchedCtrl *CorrelatedObservation
			for k := 0; k < len(foreign); k++ {
				ctrlClass := classes[len(ru)+k]
				if ctrlClass == classes[i] || ctrlClass == classes[j] {
					continue
				}
				if !isPositiveControl(foreign[k].obs) {
					continue
				}
				if intervalSpan(ru[i], foreign[k]) <= cfg.ControlWindow && intervalSpan(ru[j], foreign[k]) <= cfg.ControlWindow {
					cp := foreign[k].obs
					matchedCtrl = &cp
					break
				}
			}
			out = append(out, candidateWindow{
				start:   start,
				end:     end,
				asnPair: pair,
				control: matchedCtrl,
			})
		}
	}
	return out
}

func selectRepeatWindows(candidates []candidateWindow, repeatGap time.Duration) []candidateWindow {
	if len(candidates) < 2 {
		return nil
	}
	sorted := make([]candidateWindow, len(candidates))
	copy(sorted, candidates)
	sort.Slice(sorted, func(i, j int) bool {
		if !sorted[i].start.Equal(sorted[j].start) {
			return sorted[i].start.Before(sorted[j].start)
		}
		if !sorted[i].end.Equal(sorted[j].end) {
			return sorted[i].end.Before(sorted[j].end)
		}
		if sorted[i].asnPair[0] != sorted[j].asnPair[0] {
			return sorted[i].asnPair[0] < sorted[j].asnPair[0]
		}
		return sorted[i].asnPair[1] < sorted[j].asnPair[1]
	})

	earliest := make(map[[2]int]candidateWindow)
	for _, w := range sorted {
		if w.control == nil {
			continue
		}
		if prev, ok := earliest[w.asnPair]; ok {
			if w.start.Sub(prev.end) >= repeatGap {
				return []candidateWindow{prev, w}
			}
			if w.end.Before(prev.end) {
				earliest[w.asnPair] = w
			}
		} else {
			earliest[w.asnPair] = w
		}
	}
	return nil
}

func canonicalDigest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum)
}
