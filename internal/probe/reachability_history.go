package probe

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	MaxHistoryRuns         = 8
	DefaultMinStableStreak = 2
)

// HistoryRunRecord captures a single immutable reachability review run in memory.
// No production files or remote artifacts are mutated.
type HistoryRunRecord struct {
	RunID         string      `json:"run_id"`
	AsOf          string      `json:"as_of"`
	Snapshot      SnapshotPin `json:"snapshot"`
	TargetID      string      `json:"target_id"`
	GroupStatus   string      `json:"group_status"`
	RUResult      string      `json:"ru_result"`
	Level         string      `json:"level"`
	PayloadDigest string      `json:"payload_digest,omitempty"`
}

// HistoryAppendResult reports the deterministic outcome of appending a run to the store.
type HistoryAppendResult struct {
	Accepted     bool   `json:"accepted"`
	Deduplicated bool   `json:"deduplicated"`
	Reason       string `json:"reason"`
	TotalRuns    int    `json:"total_runs"`
}

// HistoryTrendReport summarizes multi-run persistence, anti-flap protection, and stability.
type HistoryTrendReport struct {
	Status               string   `json:"status"`
	RoutingVerdict       string   `json:"routing_verdict"`
	AutomaticAdmission   bool     `json:"automatic_admission"`
	TotalRuns            int      `json:"total_runs"`
	ActiveRuns           int      `json:"active_runs"`
	DeduplicatedRuns     int      `json:"deduplicated_runs"`
	RejectedRuns         int      `json:"rejected_runs"`
	StaleRunsExcluded    int      `json:"stale_runs_excluded"`
	ConsecutiveMatching  int      `json:"consecutive_matching"`
	ConsistentRUResult   string   `json:"consistent_ru_result"`
	FlapDetected         bool     `json:"flap_detected"`
	SingleSpikeProtected bool     `json:"single_spike_protected"`
	Reasons              []string `json:"reasons"`
}

// ReachabilityHistoryStore is a pure in-memory, bounded, monotonic, idempotent store
// for same-release reachability review runs.
type ReachabilityHistoryStore struct {
	snapshot         SnapshotPin
	targetID         string
	maxRuns          int
	runs             []HistoryRunRecord
	byID             map[string]HistoryRunRecord
	deduplicatedRuns int
	rejectedRuns     int
}

// NewReachabilityHistoryStore initializes a bounded in-memory history store pinned
// to a specific release snapshot and target ID.
func NewReachabilityHistoryStore(snapshot SnapshotPin, targetID string, maxRuns int) (*ReachabilityHistoryStore, error) {
	if err := ValidateSnapshotPin(snapshot); err != nil {
		return nil, fmt.Errorf("invalid history snapshot pin: %w", err)
	}
	if !exactTargetIDRe.MatchString(strings.TrimSpace(targetID)) {
		return nil, fmt.Errorf("invalid history target_id %q", targetID)
	}
	if maxRuns <= 0 || maxRuns > MaxHistoryRuns {
		maxRuns = MaxHistoryRuns
	}
	return &ReachabilityHistoryStore{
		snapshot: snapshot,
		targetID: strings.TrimSpace(targetID),
		maxRuns:  maxRuns,
		runs:     make([]HistoryRunRecord, 0, maxRuns),
		byID:     make(map[string]HistoryRunRecord, maxRuns),
	}, nil
}

// Append validates, deduplicates, and monotonically appends a history run in memory.
// Re-appending an identical run is idempotent (Accepted=true, Deduplicated=true).
// Conflicting run_id payloads, mismatched release pins, or non-monotonic timestamps fail closed.
func (s *ReachabilityHistoryStore) Append(rec HistoryRunRecord) HistoryAppendResult {
	rec.RunID = strings.TrimSpace(rec.RunID)
	rec.TargetID = strings.TrimSpace(rec.TargetID)
	rec.GroupStatus = strings.ToUpper(strings.TrimSpace(rec.GroupStatus))
	rec.RUResult = strings.ToUpper(strings.TrimSpace(rec.RUResult))
	rec.Level = strings.ToUpper(strings.TrimSpace(rec.Level))

	if rec.RunID == "" || !measurementIDRe.MatchString(rec.RunID) {
		s.rejectedRuns++
		return HistoryAppendResult{Accepted: false, Reason: "INVALID_RUN_ID", TotalRuns: len(s.runs)}
	}
	if rec.TargetID != s.targetID {
		s.rejectedRuns++
		return HistoryAppendResult{Accepted: false, Reason: "TARGET_MISMATCH", TotalRuns: len(s.runs)}
	}
	if rec.Snapshot.ReleaseSHA != s.snapshot.ReleaseSHA || rec.Snapshot.ManifestSHA256 != s.snapshot.ManifestSHA256 {
		s.rejectedRuns++
		return HistoryAppendResult{Accepted: false, Reason: "RELEASE_PIN_MISMATCH", TotalRuns: len(s.runs)}
	}
	ts, err := ParseStrictTimestamp(rec.AsOf)
	if err != nil {
		s.rejectedRuns++
		return HistoryAppendResult{Accepted: false, Reason: "UNVERIFIED_TIMESTAMP", TotalRuns: len(s.runs)}
	}
	rec.AsOf = ts.Format(time.RFC3339Nano)
	if rec.PayloadDigest == "" {
		rec.PayloadDigest = canonicalDigest(struct {
			RunID       string      `json:"run_id"`
			AsOf        string      `json:"as_of"`
			Snapshot    SnapshotPin `json:"snapshot"`
			TargetID    string      `json:"target_id"`
			GroupStatus string      `json:"group_status"`
			RUResult    string      `json:"ru_result"`
			Level       string      `json:"level"`
		}{
			RunID:       rec.RunID,
			AsOf:        rec.AsOf,
			Snapshot:    rec.Snapshot,
			TargetID:    rec.TargetID,
			GroupStatus: rec.GroupStatus,
			RUResult:    rec.RUResult,
			Level:       rec.Level,
		})
	}

	if existing, exists := s.byID[rec.RunID]; exists {
		if existing.PayloadDigest == rec.PayloadDigest {
			s.deduplicatedRuns++
			return HistoryAppendResult{
				Accepted:     true,
				Deduplicated: true,
				Reason:       "DUPLICATE_RUN_IDEMPOTENT",
				TotalRuns:    len(s.runs),
			}
		}
		s.rejectedRuns++
		return HistoryAppendResult{
			Accepted:  false,
			Reason:    "CONFLICTING_HISTORY_RUN",
			TotalRuns: len(s.runs),
		}
	}

	if len(s.runs) > 0 {
		lastTS, _ := ParseStrictTimestamp(s.runs[len(s.runs)-1].AsOf)
		if ts.Before(lastTS) {
			s.rejectedRuns++
			return HistoryAppendResult{
				Accepted:  false,
				Reason:    "NON_MONOTONIC_HISTORY",
				TotalRuns: len(s.runs),
			}
		}
	}

	s.runs = append(s.runs, rec)
	s.byID[rec.RunID] = rec
	if len(s.runs) > s.maxRuns {
		evicted := s.runs[0]
		s.runs = s.runs[1:]
		delete(s.byID, evicted.RunID)
	}
	return HistoryAppendResult{
		Accepted:  true,
		Reason:    "APPENDED",
		TotalRuns: len(s.runs),
	}
}

// Records returns a defensive copy of the retained in-memory runs.
func (s *ReachabilityHistoryStore) Records() []HistoryRunRecord {
	out := make([]HistoryRunRecord, len(s.runs))
	copy(out, s.runs)
	return out
}

// EvaluateTrend evaluates multi-run persistence against asOf, TTL, minimum consecutive
// corroborated streak, and minimum repeat gap to guard against single-spike flapping.
func (s *ReachabilityHistoryStore) EvaluateTrend(asOf time.Time, ttl, minGap time.Duration, minStreak int) HistoryTrendReport {
	rep := HistoryTrendReport{
		Status:             "INSUFFICIENT_HISTORY",
		RoutingVerdict:     AdvisoryRoutingVerdictUnknown,
		AutomaticAdmission: false,
		TotalRuns:          len(s.runs),
		DeduplicatedRuns:   s.deduplicatedRuns,
		RejectedRuns:       s.rejectedRuns,
		ConsistentRUResult: "UNKNOWN",
		Reasons:            []string{},
	}
	if asOf.IsZero() {
		rep.Status = "UNKNOWN"
		rep.Reasons = []string{FreshnessInvalidReferenceNow}
		return rep
	}
	if ttl <= 0 || ttl > MaxFreshnessTTL {
		ttl = DefaultFreshnessTTL
	}
	if minGap <= 0 {
		minGap = DefaultRepeatGap
	}
	if minStreak < DefaultMinStableStreak {
		minStreak = DefaultMinStableStreak
	}

	ref := asOf.UTC()
	type timedRun struct {
		rec HistoryRunRecord
		ts  time.Time
	}
	active := make([]timedRun, 0, len(s.runs))
	for _, rec := range s.runs {
		ts, err := ParseStrictTimestamp(rec.AsOf)
		if err != nil || ts.After(ref) {
			rep.RejectedRuns++
			continue
		}
		if ref.Sub(ts) > ttl {
			rep.StaleRunsExcluded++
			continue
		}
		active = append(active, timedRun{rec: rec, ts: ts})
	}
	sort.Slice(active, func(i, j int) bool {
		if !active[i].ts.Equal(active[j].ts) {
			return active[i].ts.Before(active[j].ts)
		}
		return active[i].rec.RunID < active[j].rec.RunID
	})

	rep.ActiveRuns = len(active)
	if len(active) == 0 {
		if rep.StaleRunsExcluded > 0 {
			rep.Status = "STALE_HISTORY"
			rep.Reasons = []string{"STALE_EVIDENCE"}
		} else {
			rep.Reasons = []string{"NO_ACTIVE_HISTORY_RUNS"}
		}
		return rep
	}

	reasons := make([]string, 0)
	// Check for flapping / contradictory corroborated outcomes across active runs.
	corroboratedOutcomes := make(map[string]struct{})
	corroboratedRuns := make([]timedRun, 0, len(active))
	for _, item := range active {
		if item.rec.GroupStatus == "CORROBORATED_PUBLIC_EVIDENCE" && !IsUnavailableObservationResult(item.rec.RUResult) {
			corroboratedOutcomes[item.rec.RUResult] = struct{}{}
			corroboratedRuns = append(corroboratedRuns, item)
		}
	}

	if len(corroboratedOutcomes) > 1 {
		rep.FlapDetected = true
		rep.Status = "FLAPPING_EVIDENCE"
		reasons = append(reasons, "CONFLICTING_HISTORY_OUTCOMES")
		rep.Reasons = uniqueSortedStrings(reasons)
		return rep
	}

	if len(corroboratedRuns) == 0 {
		rep.Status = "INSUFFICIENT_HISTORY"
		reasons = append(reasons, "NO_CORROBORATED_HISTORY_RUNS")
		rep.Reasons = uniqueSortedStrings(reasons)
		return rep
	}

	// Count trailing consecutive corroborated runs with identical RU result and detect single-spike.
	latest := active[len(active)-1]
	if latest.rec.GroupStatus != "CORROBORATED_PUBLIC_EVIDENCE" || IsUnavailableObservationResult(latest.rec.RUResult) {
		rep.Status = "INSUFFICIENT_HISTORY"
		reasons = append(reasons, "LATEST_RUN_NOT_CORROBORATED")
		rep.Reasons = uniqueSortedStrings(reasons)
		return rep
	}

	targetOutcome := latest.rec.RUResult
	streak := 0
	var streakFirstTS, streakLastTS time.Time
	for i := len(active) - 1; i >= 0; i-- {
		r := active[i]
		if r.rec.GroupStatus == "CORROBORATED_PUBLIC_EVIDENCE" && r.rec.RUResult == targetOutcome {
			streak++
			if streak == 1 {
				streakLastTS = r.ts
			}
			streakFirstTS = r.ts
		} else {
			break
		}
	}

	rep.ConsecutiveMatching = streak
	rep.ConsistentRUResult = targetOutcome

	if streak < minStreak {
		rep.SingleSpikeProtected = true
		rep.Status = "SINGLE_SPIKE_NO_SWITCH"
		reasons = append(reasons, "SINGLE_SPIKE_PROTECTION", "INSUFFICIENT_CONSECUTIVE_RUNS")
		rep.Reasons = uniqueSortedStrings(reasons)
		return rep
	}

	if streakLastTS.Sub(streakFirstTS) < minGap {
		rep.SingleSpikeProtected = true
		rep.Status = "INSUFFICIENT_TIME_SPAN"
		reasons = append(reasons, "HISTORY_REPEAT_GAP_NOT_MET")
		rep.Reasons = uniqueSortedStrings(reasons)
		return rep
	}

	rep.Status = "STABLE_TREND"
	reasons = append(reasons, "STABLE_MULTI_RUN_CORROBORATION")
	rep.Reasons = uniqueSortedStrings(reasons)
	return rep
}
