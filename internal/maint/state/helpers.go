package state

import (
	"sort"
	"time"
)

const researchStateSchema = "v42-asn-research-state-v1"
const findingsSchema = "v42-findings-state-v1"

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func researchText(value any) string {
	s, _ := value.(string)
	return s
}

func researchTime(value any) time.Time {
	s := researchText(value)
	if stamp, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return stamp
	}
	stamp, _ := time.Parse("2006-01-02T15:04:05", s)
	return stamp
}

func pruneFindings(state map[string]any, now time.Time) {
	findings, _ := state["findings"].(map[string]any)
	actions, _ := state["corrective_actions"].(map[string]any)
	cutoff := now.UTC().AddDate(0, 0, -30)
	if now.IsZero() {
		return
	}
	for key, raw := range findings {
		entry, ok := raw.(map[string]any)
		if !ok || (entry["status"] != "RESOLVED" && entry["status"] != "EXPECTED") {
			continue
		}
		if rawAction, exists := actions[key]; exists {
			action, ok := rawAction.(map[string]any)
			if !ok || (action["status"] != "MERGED" && action["status"] != "CANCELLED_RESOLVED") {
				continue
			}
		} else if status := researchText(entry["corrective_action_status"]); status != "" && status != "NONE" && status != "MONITORING_ONLY" && status != "MERGED" && status != "CANCELLED_RESOLVED" {
			continue
		}
		var latest time.Time
		valid := true
		for _, field := range []string{"updated_at", "resolved_at", "last_researched"} {
			value := entry[field]
			if value == nil || value == "" {
				continue
			}
			stamp := researchTime(value)
			if stamp.IsZero() {
				valid = false
				break
			}
			if stamp.After(latest) {
				latest = stamp
			}
		}
		if valid && !latest.IsZero() && latest.Before(cutoff) {
			delete(findings, key)
		}
	}
}

// PruneFindings removes only closed findings whose last recorded activity is
// older than the managed-state retention window.
func PruneFindings(state map[string]any, now time.Time) { pruneFindings(state, now) }

func researchStrings(values ...any) []string {
	set := map[string]bool{}
	for _, value := range values {
		switch items := value.(type) {
		case []string:
			for _, s := range items {
				if s != "" {
					set[s] = true
				}
			}
		case []any:
			for _, item := range items {
				if s := researchText(item); s != "" {
					set[s] = true
				}
			}
		}
	}
	return sortedKeys(set)
}

func planningJSON(value any, ascii bool) string { return PlanningJSON(value, ascii) }

func isImportedCandidateStub(entry map[string]any) bool {
	if entry["lifecycle_status"] != "NEW" || len(researchStrings(entry["external_candidate_imports"])) == 0 {
		return false
	}
	for key := range entry {
		switch key {
		case "asn", "lifecycle_status", "first_seen_at", "recheck_attempts", "automatic_admission", "external_candidate_imports", "evidence_sources", "discovery_reasons":
		default:
			return false
		}
	}
	return len(researchStrings(entry["evidence_sources"], entry["discovery_reasons"])) == 0
}
