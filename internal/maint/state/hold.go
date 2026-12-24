package state

import (
	"fmt"
	"regexp"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/fileutil"
)

const (
	// HoldWindow is the strict maximum 48-hour HOLD duration without renewal.
	HoldWindow = 48 * time.Hour
	// HoldRecoveryTTL is the maximum age of fixed-input recovery evidence.
	HoldRecoveryTTL = 48 * time.Hour
)

var holdUTCInstantRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$`)

var retentionRetryableDecisions = map[string]bool{
	"EVIDENCE_INSUFFICIENT": true,
	"SOURCE_UNAVAILABLE":    true,
}

var retentionNeutralStatuses = map[string]bool{
	"UNKNOWN":        true,
	"NEEDS_RECHECK":  true,
	"STALE_EVIDENCE": true,
}

func parseHoldUTC(raw any) (time.Time, bool) {
	s, ok := raw.(string)
	if !ok || !holdUTCInstantRe.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	_, offset := t.Zone()
	if offset != 0 {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// ParseHoldUTC parses the canonical UTC timestamps accepted by HOLD state.
func ParseHoldUTC(raw any) (time.Time, bool) { return parseHoldUTC(raw) }

// formatHoldUTC formats a UTC instant in canonical Python isoformat (+00:00).
func formatHoldUTC(t time.Time) string {
	return fileutil.FormatUTC(t, false)
}

// FormatHoldUTC formats a UTC instant in the persisted HOLD timestamp format.
func FormatHoldUTC(t time.Time) string { return formatHoldUTC(t) }

func isExplicitUTC(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	_, offset := t.Zone()
	return offset == 0 && t.Location() == time.UTC
}

// RecoveryClaim creates an exact PREFIX recovery marker from fresh independent
// fixed-input coverage evidence. Returns nil if any requirement is not met.
func RecoveryClaim(scope string, evidence map[string]any, now time.Time) map[string]any {
	if evidence == nil || scope == "" || !isExplicitUTC(now) {
		return nil
	}
	if evidence["scope_kind"] != "PREFIX" || evidence["scope"] != scope {
		return nil
	}
	covered, ok := evidence["fixed_input_without_retention_covered"].(bool)
	if !ok || !covered {
		return nil
	}
	observed, ok := parseHoldUTC(evidence["verified_at"])
	if !ok {
		return nil
	}
	age := now.Sub(observed)
	if age < 0 || age > HoldRecoveryTTL {
		return nil
	}
	return map[string]any{
		"scope_kind":   "PREFIX",
		"scope":        scope,
		"verified_at":  formatHoldUTC(observed),
		"confirmed_at": formatHoldUTC(now),
		"basis":        "FIXED_INPUT_WITHOUT_RETENTION",
	}
}

// RecoveryWatermark validates a durable hold_recovery marker against its own
// observation clock and returns the evidence instant (verified_at).
func RecoveryWatermark(entry map[string]any) (time.Time, error) {
	if entry == nil {
		return time.Time{}, fmt.Errorf("missing entry")
	}
	marker, ok := entry["hold_recovery"].(map[string]any)
	if !ok || marker == nil || len(marker) != 5 {
		return time.Time{}, fmt.Errorf("invalid HOLD recovery marker")
	}
	for _, k := range []string{"scope_kind", "scope", "verified_at", "confirmed_at", "basis"} {
		if _, exists := marker[k]; !exists {
			return time.Time{}, fmt.Errorf("invalid HOLD recovery marker")
		}
	}
	prefix, prefixOK := entry["prefix"].(string)
	if marker["scope_kind"] != "PREFIX" || !prefixOK || marker["scope"] != prefix ||
		marker["basis"] != "FIXED_INPUT_WITHOUT_RETENTION" {
		return time.Time{}, fmt.Errorf("invalid HOLD recovery scope or basis")
	}
	observed, ok1 := parseHoldUTC(marker["verified_at"])
	confirmed, ok2 := parseHoldUTC(marker["confirmed_at"])
	checked, ok3 := parseHoldUTC(entry["checked_at"])
	if !ok1 || !ok2 || !ok3 {
		return time.Time{}, fmt.Errorf("invalid HOLD recovery timestamps")
	}
	if confirmed.Before(observed) || checked.Before(confirmed) || confirmed.Sub(observed) > HoldRecoveryTTL {
		return time.Time{}, fmt.Errorf("invalid HOLD recovery chronology")
	}
	return observed, nil
}

// RetentionFailureAnchor returns (failureObserved, canonicalUTCAnchor, hasAnchor).
// A missing or invalid anchor on an already failed entry is sticky unknown
// (observed=true, hasAnchor=false) and must never be converted into a new 48h HOLD.
func RetentionFailureAnchor(entry map[string]any) (bool, string, bool) {
	if entry == nil {
		return false, "", false
	}
	var recovered time.Time
	hasRecovered := false
	if _, exists := entry["hold_recovery"]; exists {
		wm, err := RecoveryWatermark(entry)
		if err != nil {
			return true, "", false
		}
		recovered = wm
		hasRecovered = true
	}
	if rawFirst, exists := entry["first_failed_at"]; exists {
		parsed, ok1 := parseHoldUTC(rawFirst)
		checked, ok2 := parseHoldUTC(entry["checked_at"])
		if !ok1 || !ok2 || parsed.After(checked) {
			return true, "", false
		}
		if hasRecovered && !parsed.After(recovered) {
			// A known old epoch cannot be reopened by a stale writer.
			return false, "", false
		}
		return true, formatHoldUTC(parsed), true
	}
	if entry["hold_failure_state"] == "NO_FAILURE" {
		if hasRecovered {
			return false, "", false
		}
		if status, _ := entry["status"].(string); retentionNeutralStatuses[status] {
			eff, ok1 := parseHoldUTC(entry["effective_as_of"])
			chk, ok2 := parseHoldUTC(entry["checked_at"])
			if !ok1 || !ok2 {
				return true, "", false
			}
			if eff.Equal(chk) {
				return false, "", false
			}
		}
	}
	if dec, _ := entry["decision"].(string); retentionRetryableDecisions[dec] {
		return true, "", false
	}
	if entry["status"] == "SOURCE_UNAVAILABLE" {
		return true, "", false
	}
	if hist, ok := entry["history"].([]any); ok {
		for _, item := range hist {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if dec, _ := m["decision"].(string); retentionRetryableDecisions[dec] {
				return true, "", false
			}
			if m["status"] == "SOURCE_UNAVAILABLE" {
				return true, "", false
			}
		}
	}
	if entry["retention_state"] == "HOLD" {
		return true, "", false
	}
	if hfs, exists := entry["hold_failure_state"]; exists && hfs != nil && hfs != "NO_FAILURE" {
		return true, "", false
	}
	return false, "", false
}

// MergeRetentionFailureAnchor merges exact-scope failure epochs and durable
// recovery watermarks. A valid recovery eclipses only failures at or before its
// evidence instant; unknown/malformed failures newer than that remain fail-closed.
// When multiple valid failure anchors remain open, the earliest anchor wins so
// repeat failures never renew or extend the 48-hour HOLD window.
func MergeRetentionFailureAnchor(remote, local map[string]any) map[string]any {
	entries := []map[string]any{remote, local}
	type markerCand struct {
		verified  time.Time
		confirmed time.Time
		canon     string
		marker    map[string]any
	}
	var bestMarker *markerCand
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		if _, exists := entry["hold_recovery"]; exists {
			wm, err := RecoveryWatermark(entry)
			if err != nil {
				return map[string]any{"first_failed_at": nil}
			}
			m := entry["hold_recovery"].(map[string]any)
			conf, _ := parseHoldUTC(m["confirmed_at"])
			canon := planningJSON(m, true)
			cand := markerCand{verified: wm, confirmed: conf, canon: canon, marker: cloneStateMap(m)}
			if bestMarker == nil ||
				cand.verified.After(bestMarker.verified) ||
				(cand.verified.Equal(bestMarker.verified) && cand.confirmed.After(bestMarker.confirmed)) ||
				(cand.verified.Equal(bestMarker.verified) && cand.confirmed.Equal(bestMarker.confirmed) && cand.canon > bestMarker.canon) {
				c := cand
				bestMarker = &c
			}
		}
	}

	result := map[string]any{}
	var recovered time.Time
	hasRecovered := false
	if bestMarker != nil {
		result["hold_recovery"] = bestMarker.marker
		recovered = bestMarker.verified
		hasRecovered = true
	}

	var earliest time.Time
	hasEarliest := false
	for _, entry := range entries {
		observed, anchor, hasAnchor := RetentionFailureAnchor(entry)
		if !observed {
			continue
		}
		if !hasAnchor {
			if hasRecovered {
				if chk, ok := parseHoldUTC(entry["checked_at"]); ok && !chk.After(recovered) {
					continue
				}
			}
			result["first_failed_at"] = nil
			return result
		}
		anchorTime, ok := parseHoldUTC(anchor)
		if !ok {
			result["first_failed_at"] = nil
			return result
		}
		if !hasRecovered || anchorTime.After(recovered) {
			if !hasEarliest || anchorTime.Before(earliest) {
				earliest = anchorTime
				hasEarliest = true
			}
		}
	}
	if hasEarliest {
		result["first_failed_at"] = formatHoldUTC(earliest)
	}
	return result
}

// RetentionFailureDiagnostics evaluates the 48-hour HOLD failure clock and
// recovery epoch transition deterministically using an explicit UTC clock.
func RetentionFailureDiagnostics(previous map[string]any, now time.Time, confirmedFailure bool, recovery map[string]any, scope string) (map[string]any, error) {
	if !isExplicitUTC(now) {
		return nil, fmt.Errorf("HOLD failure clock requires explicit UTC")
	}
	if previous == nil {
		previous = map[string]any{}
	}
	nowISO := formatHoldUTC(now)
	result := map[string]any{
		"effective_as_of":      nowISO,
		"hold_failure_state":   "NO_FAILURE",
		"hold_age_hours":       nil,
		"hold_remaining_hours": nil,
	}
	observed, anchor, hasAnchor := RetentionFailureAnchor(previous)
	if scope != "" {
		if prevPrefix, exists := previous["prefix"]; exists && prevPrefix != scope {
			result["first_failed_at"] = nil
			result["hold_failure_state"] = "INVALID_HOLD_STATE"
			return result, nil
		}
	}
	if rawChecked, exists := previous["checked_at"]; exists {
		checked, ok := parseHoldUTC(rawChecked)
		if !ok || checked.After(now) {
			result["first_failed_at"] = previous["first_failed_at"]
			if ok {
				result["hold_failure_state"] = "CLOCK_SKEW_FUTURE_TIMESTAMP"
			} else {
				result["hold_failure_state"] = "INVALID_HOLD_STATE"
			}
			if hr, exists := previous["hold_recovery"]; exists {
				result["hold_recovery"] = cloneStateValue(hr)
			}
			return result, nil
		}
	}
	var prevRecovered time.Time
	hasPrevRecovery := false
	if hr, exists := previous["hold_recovery"]; exists {
		result["hold_recovery"] = cloneStateValue(hr)
		wm, err := RecoveryWatermark(previous)
		if err != nil {
			result["first_failed_at"] = previous["first_failed_at"]
			result["hold_failure_state"] = "INVALID_HOLD_STATE"
			return result, nil
		}
		m := hr.(map[string]any)
		conf, ok := parseHoldUTC(m["confirmed_at"])
		if !ok || wm.After(now) || conf.After(now) {
			result["first_failed_at"] = previous["first_failed_at"]
			result["hold_failure_state"] = "INVALID_HOLD_STATE"
			return result, nil
		}
		prevRecovered = wm
		hasPrevRecovery = true
	}
	if recovery != nil && !confirmedFailure {
		candidate := map[string]any{
			"prefix":        scope,
			"checked_at":    nowISO,
			"hold_recovery": recovery,
		}
		if recovered, err := RecoveryWatermark(candidate); err == nil {
			confISO, _ := recovery["confirmed_at"].(string)
			anchorOK := !observed
			if observed && hasAnchor {
				if anchorTime, ok := parseHoldUTC(anchor); ok && recovered.After(anchorTime) {
					anchorOK = true
				}
			}
			prevOK := !hasPrevRecovery || recovered.After(prevRecovered)
			if confISO == nowISO && anchorOK && prevOK {
				result["hold_recovery"] = cloneStateMap(recovery)
				return result, nil
			}
		}
	}
	if !observed && !hasPrevRecovery {
		hfs, exists := previous["hold_failure_state"]
		if previous["retention_state"] == "HOLD" || (exists && hfs != nil && hfs != "NO_FAILURE") {
			observed = true
		}
	}
	if !observed && !confirmedFailure {
		return result, nil
	}
	var rawFirst any
	if observed {
		rawFirst = previous["first_failed_at"]
	} else {
		rawFirst = nowISO
	}
	result["first_failed_at"] = rawFirst
	first, ok := parseHoldUTC(rawFirst)
	if ok && first.After(now) {
		result["hold_failure_state"] = "CLOCK_SKEW_FUTURE_TIMESTAMP"
		return result, nil
	}
	if !ok || (observed && !hasAnchor) {
		result["hold_failure_state"] = "INVALID_HOLD_STATE"
		return result, nil
	}
	age := now.Sub(first)
	state := "FAILURE_WINDOW_EXPIRED"
	if age <= HoldWindow {
		state = "FAILURE_WINDOW_OPEN"
	}
	remaining := (HoldWindow - age).Hours()
	if remaining < 0 {
		remaining = 0
	}
	result["hold_failure_state"] = state
	result["hold_age_hours"] = age.Hours()
	result["hold_remaining_hours"] = remaining
	return result, nil
}
