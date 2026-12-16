package probe

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const ReachabilityReviewFixtureSchema = "v42-reachability-review-fixture-v1"

// ReachabilityReviewFixtureSpec defines the strict schema for isolated stdout-only
// --dry-run-fixture execution of `geoip-ctl probe reachability-review`.
type ReachabilityReviewFixtureSpec struct {
	Schema          string                  `json:"schema"`
	AsOf            string                  `json:"as_of"`
	Snapshot        SnapshotPin             `json:"snapshot"`
	TargetID        string                  `json:"target_id,omitempty"`
	FreshnessTTLHrs int                     `json:"freshness_ttl_hours,omitempty"`
	MinStableStreak int                     `json:"min_stable_streak,omitempty"`
	Observations    []CorrelatedObservation `json:"observations"`
	History         []HistoryRunRecord      `json:"history,omitempty"`
}

// ReachabilityReviewDryRunOutput is the canonical stdout-only JSON report emitted
// by `geoip-ctl probe reachability-review --dry-run-fixture <file>`.
type ReachabilityReviewDryRunOutput struct {
	Schema                  string                        `json:"schema"`
	Mode                    string                        `json:"mode"`
	DryRunFixture           bool                          `json:"dry_run_fixture"`
	AsOf                    string                        `json:"as_of"`
	Snapshot                SnapshotPin                   `json:"snapshot"`
	RoutingVerdict          string                        `json:"routing_verdict"`
	AutomaticAdmission      bool                          `json:"automatic_admission"`
	ProductionMutation      bool                          `json:"production_mutation"`
	Attested                bool                          `json:"attested"`
	EligibleForSignedQuorum bool                          `json:"eligible_for_signed_quorum"`
	Advisory                AdvisoryOutcome               `json:"advisory"`
	Correlation             ReachabilityCorrelationReport `json:"correlation"`
	HistoryTrend            *HistoryTrendReport           `json:"history_trend,omitempty"`
}

// RunReachabilityReviewDryRunFixture runs the full 4I.6B P6 correlation, independence,
// freshness, quorum, history, and advisory pipeline strictly in-memory against a
// local fixture JSON file and writes canonical LF JSON to stdout.
// Zero network calls, zero disk writes, zero mutations to source files.
func RunReachabilityReviewDryRunFixture(fixturePath string, stdout io.Writer) error {
	if strings.TrimSpace(fixturePath) == "" {
		return fmt.Errorf("fixture path is required")
	}
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > 2*1024*1024 {
		return fmt.Errorf("fixture size %d out of bounds (1..2097152)", len(raw))
	}
	var spec ReachabilityReviewFixtureSpec
	if err := DecodeStrictJSON(raw, &spec); err != nil {
		return fmt.Errorf("invalid reachability review fixture: %w", err)
	}
	if spec.Schema != ReachabilityReviewFixtureSchema {
		return fmt.Errorf("unsupported fixture schema %q (want %q)", spec.Schema, ReachabilityReviewFixtureSchema)
	}
	asOf, err := ParseStrictTimestamp(spec.AsOf)
	if err != nil {
		return fmt.Errorf("invalid as_of reference clock: %w", err)
	}

	var opts *CorrelationOptions
	if spec.FreshnessTTLHrs > 0 {
		ttl := time.Duration(spec.FreshnessTTLHrs) * time.Hour
		if ttl > MaxFreshnessTTL {
			return fmt.Errorf("freshness_ttl_hours %d exceeds maximum %d", spec.FreshnessTTLHrs, int(MaxFreshnessTTL/time.Hour))
		}
		opts = &CorrelationOptions{FreshnessTTL: ttl}
	}

	corr, err := CorrelateReachability(spec.Snapshot, asOf, spec.Observations, opts)
	if err != nil {
		return err
	}

	var trend *HistoryTrendReport
	if len(spec.History) > 0 || strings.TrimSpace(spec.TargetID) != "" {
		targetID := strings.TrimSpace(spec.TargetID)
		if targetID == "" && len(corr.Groups) > 0 {
			targetID = corr.Groups[0].TargetID
		}
		if targetID == "" && len(spec.History) > 0 {
			targetID = spec.History[0].TargetID
		}
		if targetID != "" {
			store, err := NewReachabilityHistoryStore(spec.Snapshot, targetID, MaxHistoryRuns)
			if err != nil {
				return err
			}
			for _, rec := range spec.History {
				store.Append(rec)
			}
			ttl := DefaultFreshnessTTL
			if opts != nil && opts.FreshnessTTL > 0 {
				ttl = opts.FreshnessTTL
			}
			tr := store.EvaluateTrend(asOf, ttl, DefaultRepeatGap, spec.MinStableStreak)
			trend = &tr
		}
	}

	advisory := corr.Advisory
	if trend != nil && (trend.Status == "FLAPPING_EVIDENCE" || trend.Status == "SINGLE_SPIKE_NO_SWITCH") {
		advisory.Reasons = uniqueSortedStrings(append(advisory.Reasons, trend.Reasons...))
	}

	out := ReachabilityReviewDryRunOutput{
		Schema:                  ReachabilityReviewFixtureSchema,
		Mode:                    "PUBLIC_DIAGNOSTIC_ONLY",
		DryRunFixture:           true,
		AsOf:                    asOf.Format(time.RFC3339Nano),
		Snapshot:                spec.Snapshot,
		RoutingVerdict:          AdvisoryRoutingVerdictUnknown,
		AutomaticAdmission:      false,
		ProductionMutation:      false,
		Attested:                false,
		EligibleForSignedQuorum: false,
		Advisory:                advisory,
		Correlation:             corr,
		HistoryTrend:            trend,
	}
	return writeCanonicalProbeJSON(out, stdout)
}
