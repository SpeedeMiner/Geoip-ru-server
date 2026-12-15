package probe

import (
	"fmt"
	"strings"
	"time"
)

const (
	// DefaultFreshnessTTL is the inclusive P6 freshness window (48 hours).
	DefaultFreshnessTTL = 48 * time.Hour
	// MaxFreshnessTTL bounds any caller-supplied TTL so freshness cannot be weakened.
	MaxFreshnessTTL = 48 * time.Hour
	// DefaultRUWindow is the maximum span for two RU networks and matched foreign control.
	DefaultRUWindow = 30 * time.Minute
	// DefaultRepeatGap is the minimum separation between two non-overlapping L3 windows.
	DefaultRepeatGap = 6 * time.Hour
)

const (
	FreshnessOK                  = "FRESH"
	FreshnessStale               = "STALE_EVIDENCE"
	FreshnessFuture              = "FUTURE_TIMESTAMP"
	FreshnessUnverified          = "UNVERIFIED_TIMESTAMP"
	FreshnessInvalidInterval     = "INVALID_INTERVAL"
	FreshnessInvalidReferenceNow = "INVALID_REFERENCE_CLOCK"
)

// FreshnessDecision records the deterministic freshness check result for an observation interval.
type FreshnessDecision struct {
	Fresh  bool   `json:"fresh"`
	Reason string `json:"reason"`
	Start  string `json:"observed_at,omitempty"`
	End    string `json:"observation_end,omitempty"`
}

// ParseStrictTimestamp parses an RFC3339 / RFC3339Nano timestamp and requires an
// explicit timezone designator (Z or +/-HH:MM). Naive timestamps are rejected fail-closed.
func ParseStrictTimestamp(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 64 {
		return time.Time{}, fmt.Errorf("empty or oversized timestamp")
	}
	if !hasExplicitTimezone(trimmed) {
		return time.Time{}, fmt.Errorf("timestamp missing explicit timezone: %q", raw)
	}
	parsed, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("malformed timestamp %q: %w", raw, err)
	}
	return parsed.UTC(), nil
}

func hasExplicitTimezone(s string) bool {
	if strings.HasSuffix(s, "Z") || strings.HasSuffix(s, "z") {
		return true
	}
	tIdx := strings.IndexAny(s, "Tt")
	if tIdx < 0 {
		return false
	}
	timePart := s[tIdx+1:]
	if len(timePart) < 6 {
		return false
	}
	signIdx := strings.LastIndexAny(timePart, "+-")
	if signIdx < 0 {
		return false
	}
	offset := timePart[signIdx+1:]
	return len(offset) == 5 && offset[2] == ':'
}

// EvaluateFreshness validates an observation interval [observedAt, observationEnd]
// against an explicit reference clock asOf and inclusive TTL.
// Fail-closed: missing, malformed, naive, inverted, future (clock skew), or stale
// timestamps are rejected and never treated as valid evidence.
func EvaluateFreshness(observedAt, observationEnd string, asOf time.Time, ttl time.Duration) FreshnessDecision {
	if asOf.IsZero() {
		return FreshnessDecision{Fresh: false, Reason: FreshnessInvalidReferenceNow}
	}
	if ttl <= 0 || ttl > MaxFreshnessTTL {
		ttl = DefaultFreshnessTTL
	}
	ref := asOf.UTC()
	start, err := ParseStrictTimestamp(observedAt)
	if err != nil {
		return FreshnessDecision{Fresh: false, Reason: FreshnessUnverified}
	}
	end, err := ParseStrictTimestamp(observationEnd)
	if err != nil {
		return FreshnessDecision{Fresh: false, Reason: FreshnessUnverified}
	}
	if start.After(end) {
		return FreshnessDecision{
			Fresh:  false,
			Reason: FreshnessInvalidInterval,
			Start:  start.Format(time.RFC3339Nano),
			End:    end.Format(time.RFC3339Nano),
		}
	}
	if start.After(ref) || end.After(ref) {
		return FreshnessDecision{
			Fresh:  false,
			Reason: FreshnessFuture,
			Start:  start.Format(time.RFC3339Nano),
			End:    end.Format(time.RFC3339Nano),
		}
	}
	if ref.Sub(start) > ttl {
		return FreshnessDecision{
			Fresh:  false,
			Reason: FreshnessStale,
			Start:  start.Format(time.RFC3339Nano),
			End:    end.Format(time.RFC3339Nano),
		}
	}
	return FreshnessDecision{
		Fresh:  true,
		Reason: FreshnessOK,
		Start:  start.Format(time.RFC3339Nano),
		End:    end.Format(time.RFC3339Nano),
	}
}
