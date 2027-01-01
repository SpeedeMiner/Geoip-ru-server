package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ErrCASConflict is returned when an optimistic CAS state commit observes a
// concurrent head change (expected commit SHA or state_version mismatch).
var ErrCASConflict = errors.New("optimistic CAS conflict: remote state head changed")

var confirmedInclusionStatuses = map[string]bool{
	"PUBLISHED": true, "PUBLICATION_PENDING": true, "ADMITTED": true,
}

var handleStatusRank = map[string]int{
	"permanently_skipped": 4, "completed": 3, "deferred": 2, "retry": 1, "pending": 0,
}

var candidateTiebreakRank = map[string]int{
	"PUBLISHED": 6, "PUBLICATION_PENDING": 5, "ADMITTED": 4, "PR_CREATED": 3,
	"AUTO_APPROVED": 2, "CI_FAILED": 2, "RECHECK_PENDING": 2,
	"CORRECTIVE_RESEARCH": 2, "RESEARCH_PENDING": 1, "NEW": 0,
}

func cloneStateMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneStateValue(v)
	}
	return out
}

// CloneStateMap deep-copies JSON-like state maps.
func CloneStateMap(m map[string]any) map[string]any { return cloneStateMap(m) }

func cloneStateValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneStateMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cloneStateValue(item)
		}
		return out
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	default:
		return x
	}
}

func stateInt(v any) int {
	switch x := v.(type) {
	case nil:
		return 0
	case int:
		return x
	case int64:
		return int(x)
	case uint32:
		return int(x)
	case uint64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
		if f, err := x.Float64(); err == nil {
			return int(f)
		}
		return 0
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil {
			return 0
		}
		return n
	default:
		n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(v)))
		if err != nil {
			return 0
		}
		return n
	}
}

// StateInt converts the JSON integer forms used in managed state to int.
func StateInt(v any) int { return stateInt(v) }

func stateString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func stateFirstNonEmpty(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := stateString(m, k); s != "" {
			return s
		}
	}
	return ""
}

func compareTimestampText(a, b string) int {
	if a == b {
		return 0
	}
	ta, oka := parseHoldUTC(a)
	tb, okb := parseHoldUTC(b)
	if oka && okb {
		if ta.Before(tb) {
			return -1
		}
		if ta.After(tb) {
			return 1
		}
		return 0
	}
	if a < b {
		return -1
	}
	return 1
}

func maxTimestampText(values ...string) string {
	best := ""
	for _, v := range values {
		if v == "" {
			continue
		}
		if best == "" || compareTimestampText(v, best) > 0 {
			best = v
		}
	}
	return best
}

func minTimestampText(values ...string) string {
	best := ""
	for _, v := range values {
		if v == "" {
			continue
		}
		if best == "" || compareTimestampText(v, best) < 0 {
			best = v
		}
	}
	return best
}

func assignMergedStateVersion(merged, remote map[string]any, rVer, lVer int) {
	maxVer := max(rVer, lVer)
	merged["state_version"] = maxVer
	if remote == nil {
		return
	}
	mergedFP, err1 := SemanticStateFingerprint(merged)
	remoteFP, err2 := SemanticStateFingerprint(remote)
	if err1 == nil && err2 == nil && mergedFP == remoteFP {
		// Strictly idempotent: no semantic delta relative to authoritative remote.
		merged["state_version"] = maxVer
		return
	}
	merged["state_version"] = maxVer + 1
}

// mergeHandleStates reconciles versioned handle_states with tombstones so
// completed or permanently_skipped handles are never resurrected by stale writers.
func mergeHandleStates(remoteState, localState map[string]any) (map[string]any, []any, []any) {
	extract := func(state map[string]any) map[string]map[string]any {
		out := map[string]map[string]any{}
		if rawHS, ok := state["handle_states"].(map[string]any); ok {
			for hKey, val := range rawHS {
				if m, ok := val.(map[string]any); ok {
					entry := cloneStateMap(m)
					if stateString(entry, "handle") == "" {
						entry["handle"] = hKey
					}
					if _, exists := entry["version"]; !exists {
						entry["version"] = 0
					}
					if stateString(entry, "status") == "" {
						entry["status"] = "pending"
					}
					out[hKey] = entry
				}
			}
		}
		if items, ok := state["retry_handles"].([]any); ok {
			for _, raw := range items {
				item, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				hKey := stateString(item, "handle")
				if hKey == "" {
					continue
				}
				if _, exists := out[hKey]; !exists {
					entry := cloneStateMap(item)
					if stateString(entry, "status") == "" {
						entry["status"] = "retry"
					}
					entry["version"] = stateInt(entry["version"])
					entry["updated_at"] = stateFirstNonEmpty(entry, "updated_at", "failed_at")
					out[hKey] = entry
				}
			}
		}
		if items, ok := state["skipped_handles"].([]any); ok {
			for _, raw := range items {
				item, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				hKey := stateString(item, "handle")
				if hKey == "" {
					continue
				}
				if _, exists := out[hKey]; !exists {
					entry := cloneStateMap(item)
					entry["status"] = "permanently_skipped"
					entry["version"] = stateInt(entry["version"])
					entry["updated_at"] = stateFirstNonEmpty(entry, "updated_at", "skipped_at")
					out[hKey] = entry
				}
			}
		}
		return out
	}

	rMap := extract(remoteState)
	lMap := extract(localState)
	keySet := map[string]bool{}
	for k := range rMap {
		keySet[k] = true
	}
	for k := range lMap {
		keySet[k] = true
	}
	keys := sortedKeys(keySet)

	mergedHS := make(map[string]any, len(keys))
	retryHandles := []any{}
	skippedHandles := []any{}
	for _, hKey := range keys {
		re, rok := rMap[hKey]
		le, lok := lMap[hKey]
		var chosen map[string]any
		switch {
		case !rok:
			chosen = cloneStateMap(le)
		case !lok:
			chosen = cloneStateMap(re)
		default:
			rVer, lVer := stateInt(re["version"]), stateInt(le["version"])
			rUpd, lUpd := stateString(re, "updated_at"), stateString(le, "updated_at")
			rRank := handleStatusRank[stateString(re, "status")]
			lRank := handleStatusRank[stateString(le, "status")]
			localWins := false
			if lVer != rVer {
				localWins = lVer > rVer
			} else if cmp := compareTimestampText(lUpd, rUpd); cmp != 0 {
				localWins = cmp > 0
			} else {
				localWins = lRank >= rRank
			}
			if localWins {
				chosen = cloneStateMap(le)
			} else {
				chosen = cloneStateMap(re)
			}
		}
		mergedHS[hKey] = chosen
		st := stateString(chosen, "status")
		if st == "retry" || st == "deferred" {
			retryHandles = append(retryHandles, cloneStateMap(chosen))
		} else if st == "permanently_skipped" {
			skippedHandles = append(skippedHandles, cloneStateMap(chosen))
		}
	}
	return mergedHS, retryHandles, skippedHandles
}

// mergeCyclicCursor merges a cyclic cursor monotonically using
// (cycle_generation, processed_count, state_version, updated_at) and never
// compares raw cursor integers.
func mergeCyclicCursor(rVal, rMeta, lVal, lMeta any, rStateVer, lStateVer int, rUpd, lUpd string) (int, map[string]any) {
	rm, _ := rMeta.(map[string]any)
	lm, _ := lMeta.(map[string]any)
	if len(rm) > 0 || len(lm) > 0 {
		rGen, lGen := stateInt(rm["cycle_generation"]), stateInt(lm["cycle_generation"])
		rProc, lProc := stateInt(rm["processed_count"]), stateInt(lm["processed_count"])
		rSV := stateInt(rm["state_version"])
		if _, ok := rm["state_version"]; !ok {
			rSV = rStateVer
		}
		lSV := stateInt(lm["state_version"])
		if _, ok := lm["state_version"]; !ok {
			lSV = lStateVer
		}
		rTS := stateString(rm, "updated_at")
		if rTS == "" {
			rTS = rUpd
		}
		lTS := stateString(lm, "updated_at")
		if lTS == "" {
			lTS = lUpd
		}
		localWins := false
		switch {
		case lGen != rGen:
			localWins = lGen > rGen
		case lProc != rProc:
			localWins = lProc > rProc
		case lSV != rSV:
			localWins = lSV > rSV
		default:
			localWins = compareTimestampText(lTS, rTS) >= 0
		}
		if localWins {
			idx := stateInt(lVal)
			if _, ok := lm["index"]; ok {
				idx = stateInt(lm["index"])
			}
			return idx, cloneStateMap(lm)
		}
		idx := stateInt(rVal)
		if _, ok := rm["index"]; ok {
			idx = stateInt(rm["index"])
		}
		return idx, cloneStateMap(rm)
	}
	if lStateVer > rStateVer || (lStateVer == rStateVer && compareTimestampText(lUpd, rUpd) >= 0) {
		return stateInt(lVal), nil
	}
	return stateInt(rVal), nil
}

// MergeResearchStates deterministically reconciles two v42-asn-research-state.json
// objects without losing progress, rolling back cursors, or resurrecting handles.
func MergeResearchStates(remoteState, localState map[string]any, admittedRegistryASNs map[uint32]bool) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	rVer, lVer := stateInt(remoteState["state_version"]), stateInt(localState["state_version"])
	rUpd, lUpd := stateString(remoteState, "updated_at"), stateString(localState, "updated_at")

	var merged map[string]any
	if lVer > rVer || (lVer == rVer && compareTimestampText(lUpd, rUpd) >= 0) {
		merged = cloneStateMap(localState)
	} else {
		merged = cloneStateMap(remoteState)
	}
	schema := stateString(localState, "schema")
	if schema == "" {
		schema = stateString(remoteState, "schema")
	}
	if schema == "" {
		schema = researchStateSchema
	}
	merged["schema"] = schema
	if rv := stateString(localState, "rules_version"); rv != "" {
		merged["rules_version"] = rv
	} else if rv := stateString(remoteState, "rules_version"); rv != "" {
		merged["rules_version"] = rv
	}
	merged["updated_at"] = maxTimestampText(rUpd, lUpd)

	// Preserve the weekly IXP checkpoint across concurrent state writers.
	if last := maxTimestampText(stateString(remoteState, "peeringdb_ixp_last_run_at"), stateString(localState, "peeringdb_ixp_last_run_at")); last != "" {
		merged["peeringdb_ixp_last_run_at"] = last
	}
	rIXP, lIXP := stateString(remoteState, "peeringdb_ixp_checkpoint_at"), stateString(localState, "peeringdb_ixp_checkpoint_at")
	if rIXP != "" || lIXP != "" {
		checkpoint := remoteState
		if lIXP != "" && (rIXP == "" || compareTimestampText(lIXP, rIXP) >= 0) {
			checkpoint = localState
		}
		merged["peeringdb_ixp_checkpoint_at"] = checkpoint["peeringdb_ixp_checkpoint_at"]
		merged["peeringdb_ixp_cursor_asn"] = checkpoint["peeringdb_ixp_cursor_asn"]
	}

	discIdx, discMeta := mergeCyclicCursor(
		remoteState["discovery_cursor"], remoteState["discovery_cursor_meta"],
		localState["discovery_cursor"], localState["discovery_cursor_meta"],
		rVer, lVer, rUpd, lUpd,
	)
	merged["discovery_cursor"] = discIdx
	if len(discMeta) > 0 {
		rDiscMeta, _ := remoteState["discovery_cursor_meta"].(map[string]any)
		lDiscMeta, _ := localState["discovery_cursor_meta"].(map[string]any)
		if last := maxTimestampText(stateString(rDiscMeta, "last_discovery_at"), stateString(lDiscMeta, "last_discovery_at")); last != "" {
			discMeta["last_discovery_at"] = last
		}
		merged["discovery_cursor_meta"] = discMeta
	}

	resIdx, resMeta := mergeCyclicCursor(
		remoteState["research_cursor"], remoteState["research_cursor_meta"],
		localState["research_cursor"], localState["research_cursor_meta"],
		rVer, lVer, rUpd, lUpd,
	)
	merged["research_cursor"] = resIdx
	if len(resMeta) > 0 {
		merged["research_cursor_meta"] = resMeta
	}

	knownUnits := researchStrings(remoteState["known_discovery_units"], localState["known_discovery_units"])
	merged["known_discovery_units"] = knownUnits

	handleStates, retryHandles, skippedHandles := mergeHandleStates(remoteState, localState)
	merged["handle_states"] = handleStates
	merged["retry_handles"] = retryHandles
	merged["skipped_handles"] = skippedHandles

	// Merge candidates
	rCands, _ := remoteState["candidates"].(map[string]any)
	lCands, _ := localState["candidates"].(map[string]any)
	candKeySet := map[string]bool{}
	for k := range rCands {
		candKeySet[k] = true
	}
	for k := range lCands {
		candKeySet[k] = true
	}
	candKeys := sortedKeys(candKeySet)
	outCands := make(map[string]any, len(candKeys))
	for _, key := range candKeys {
		re, rok := rCands[key].(map[string]any)
		le, lok := lCands[key].(map[string]any)
		var winner map[string]any
		switch {
		case !rok || re == nil:
			winner = cloneStateMap(le)
			winner["evidence_sources"] = researchStrings(le["evidence_sources"])
			winner["discovery_reasons"] = researchStrings(le["discovery_reasons"])
		case !lok || le == nil:
			winner = cloneStateMap(re)
			winner["evidence_sources"] = researchStrings(re["evidence_sources"])
			winner["discovery_reasons"] = researchStrings(re["discovery_reasons"])
		default:
			rTS := maxTimestampText(stateString(re, "state_changed_at"), stateString(re, "last_researched_at"), stateString(re, "first_seen_at"))
			lTS := maxTimestampText(stateString(le, "state_changed_at"), stateString(le, "last_researched_at"), stateString(le, "first_seen_at"))
			rCVer, lCVer := stateInt(re["state_version"]), stateInt(le["state_version"])
			var newer, older map[string]any
			if lCVer > rCVer || (lCVer == rCVer && compareTimestampText(lTS, rTS) > 0) {
				newer, older = le, re
			} else if rCVer > lCVer || (rCVer == lCVer && compareTimestampText(rTS, lTS) > 0) {
				newer, older = re, le
			} else {
				rRank := candidateTiebreakRank[stateString(re, "lifecycle_status")]
				lRank := candidateTiebreakRank[stateString(le, "lifecycle_status")]
				if lRank >= rRank {
					newer, older = le, re
				} else {
					newer, older = re, le
				}
			}
			newerSt := stateString(newer, "lifecycle_status")
			olderSt := stateString(older, "lifecycle_status")
			allowRegression := truthyStateField(newer["corrective_reason"]) ||
				truthyStateField(newer["infrastructure_changed"]) ||
				truthyStateField(newer["registry_verified"]) ||
				confirmedInclusionStatuses[newerSt] ||
				newerSt == "CORRECTIVE_RESEARCH"
			if confirmedInclusionStatuses[olderSt] && !allowRegression {
				winner = cloneStateMap(older)
			} else {
				winner = cloneStateMap(newer)
			}
			if isImportedCandidateStub(re) && !isImportedCandidateStub(le) {
				winner = cloneStateMap(le)
			} else if isImportedCandidateStub(le) && !isImportedCandidateStub(re) {
				winner = cloneStateMap(re)
			}
			winner["evidence_sources"] = researchStrings(re["evidence_sources"], le["evidence_sources"])
			winner["discovery_reasons"] = researchStrings(re["discovery_reasons"], le["discovery_reasons"])
			observations := map[string]any{}
			for _, entry := range []map[string]any{re, le} {
				if records, ok := entry["dns_routing_observations"].(map[string]any); ok {
					for key, value := range records {
						previous, exists := observations[key].(map[string]any)
						current, valid := value.(map[string]any)
						if exists && valid && compareTimestampText(stateString(previous, "observed_at"), stateString(current, "observed_at")) <= 0 {
							continue
						}
						observations[key] = cloneStateValue(value)
					}
				}
			}
			if len(observations) > 0 {
				winner["dns_routing_observations"] = observations
			}
			for _, field := range []string{"dns_research_requested_at", "dns_research_completed_at", "dns_research_retry_at"} {
				if stamp := maxTimestampText(stateString(re, field), stateString(le, field)); stamp != "" {
					winner[field] = stamp
				}
			}
			if stamp := stateString(winner, "dns_research_requested_at"); stamp != "" {
				var bound string
				conflict := false
				for _, source := range []map[string]any{re, le} {
					if stateString(source, "dns_research_requested_at") == stamp {
						candidate := stateString(source, "dns_research_requested_dat_sha256")
						if candidate != "" && bound != "" && candidate != bound {
							conflict = true
						}
						if candidate != "" {
							bound = candidate
						}
					}
				}
				if bound != "" && !conflict {
					winner["dns_research_requested_dat_sha256"] = bound
				} else {
					delete(winner, "dns_research_requested_dat_sha256")
				}
			}
			results := map[string]any{}
			for _, entry := range []map[string]any{re, le} {
				if history, ok := entry["dns_research_results"].(map[string]any); ok {
					for stamp, result := range history {
						previous, exists := results[stamp]
						if exists {
							previousJSON, previousErr := json.Marshal(previous)
							resultJSON, resultErr := json.Marshal(result)
							if previousErr == nil && resultErr == nil {
								comparison := bytes.Compare(previousJSON, resultJSON)
								if comparison == 0 {
									continue
								}
								if comparison > 0 {
									digest := sha256.Sum256(resultJSON)
									results[stamp+"#"+hex.EncodeToString(digest[:])] = cloneStateValue(result)
									continue
								}
								digest := sha256.Sum256(previousJSON)
								results[stamp+"#"+hex.EncodeToString(digest[:])] = cloneStateValue(previous)
							}
						}
						results[stamp] = cloneStateValue(result)
					}
				}
			}
			if len(results) > 0 {
				winner["dns_research_results"] = results
			}
			if imports := researchStrings(re["external_candidate_imports"], le["external_candidate_imports"]); len(imports) > 0 {
				winner["external_candidate_imports"] = imports
			}
		}
		if len(admittedRegistryASNs) > 0 {
			if n, err := strconv.ParseUint(key, 10, 32); err == nil && admittedRegistryASNs[uint32(n)] {
				st := stateString(winner, "lifecycle_status")
				if !confirmedInclusionStatuses[st] && st != "CORRECTIVE_RESEARCH" {
					winner["lifecycle_status"] = "ADMITTED"
				}
			}
		}
		outCands[key] = winner
	}
	merged["candidates"] = outCands

	// Merge admission_batches
	rBatches, _ := remoteState["admission_batches"].(map[string]any)
	lBatches, _ := localState["admission_batches"].(map[string]any)
	batchKeySet := map[string]bool{}
	for k := range rBatches {
		batchKeySet[k] = true
	}
	for k := range lBatches {
		batchKeySet[k] = true
	}
	outBatches := make(map[string]any, len(batchKeySet))
	for _, bid := range sortedKeys(batchKeySet) {
		rb, rok := rBatches[bid].(map[string]any)
		lb, lok := lBatches[bid].(map[string]any)
		switch {
		case !rok || rb == nil:
			outBatches[bid] = cloneStateMap(lb)
		case !lok || lb == nil:
			outBatches[bid] = cloneStateMap(rb)
		default:
			rBT := stateFirstNonEmpty(rb, "updated_at", "created_at")
			lBT := stateFirstNonEmpty(lb, "updated_at", "created_at")
			rPub := stateString(rb, "status") == "PUBLISHED"
			lPub := stateString(lb, "status") == "PUBLISHED"
			if rPub && !lPub && compareTimestampText(rBT, lBT) >= 0 {
				outBatches[bid] = cloneStateMap(rb)
			} else if lPub && !rPub && compareTimestampText(lBT, rBT) >= 0 {
				outBatches[bid] = cloneStateMap(lb)
			} else if compareTimestampText(lBT, rBT) >= 0 {
				outBatches[bid] = cloneStateMap(lb)
			} else {
				outBatches[bid] = cloneStateMap(rb)
			}
		}
	}
	merged["admission_batches"] = outBatches

	assignMergedStateVersion(merged, remoteState, rVer, lVer)
	return merged
}

func truthyStateField(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case float64:
		return x != 0
	case json.Number:
		f, err := x.Float64()
		return err == nil && f != 0
	default:
		return true
	}
}

// MergeProductionHealthStates deterministically merges v42-production-health-state.json
// without resetting retry budgets.
func MergeProductionHealthStates(remoteState, localState map[string]any) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	rVer, lVer := stateInt(remoteState["state_version"]), stateInt(localState["state_version"])
	rUpd, lUpd := stateString(remoteState, "updated_at"), stateString(localState, "updated_at")
	var merged map[string]any
	if compareTimestampText(lUpd, rUpd) >= 0 {
		merged = cloneStateMap(localState)
	} else {
		merged = cloneStateMap(remoteState)
	}

	rRel, _ := remoteState["last_healthy_release"].(map[string]any)
	lRel, _ := localState["last_healthy_release"].(map[string]any)
	if len(rRel) > 0 || len(lRel) > 0 {
		if compareTimestampText(stateString(lRel, "verified_at"), stateString(rRel, "verified_at")) >= 0 {
			merged["last_healthy_release"] = cloneStateMap(lRel)
		} else {
			merged["last_healthy_release"] = cloneStateMap(rRel)
		}
	}

	rInc, rIncOK := remoteState["active_incident"].(map[string]any)
	lInc, lIncOK := localState["active_incident"].(map[string]any)
	if rIncOK && lIncOK && rInc["fingerprint"] == lInc["fingerprint"] {
		var inc map[string]any
		if compareTimestampText(lUpd, rUpd) >= 0 {
			inc = cloneStateMap(lInc)
		} else {
			inc = cloneStateMap(rInc)
		}
		inc["retry_count"] = max(stateInt(rInc["retry_count"]), stateInt(lInc["retry_count"]))
		inc["cdn_repair_count"] = max(stateInt(rInc["cdn_repair_count"]), stateInt(lInc["cdn_repair_count"]))
		merged["active_incident"] = inc
	}

	type histKey struct{ fp, ts string }
	histMap := map[histKey]map[string]any{}
	for _, list := range []any{remoteState["history"], localState["history"]} {
		items, _ := list.([]any)
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			k := histKey{
				fp: stateString(item, "fingerprint"),
				ts: stateFirstNonEmpty(item, "resolved_at", "updated_at"),
			}
			histMap[k] = cloneStateMap(item)
		}
	}
	histKeys := make([]histKey, 0, len(histMap))
	for k := range histMap {
		histKeys = append(histKeys, k)
	}
	sort.Slice(histKeys, func(i, j int) bool {
		if cmp := compareTimestampText(histKeys[i].ts, histKeys[j].ts); cmp != 0 {
			return cmp < 0
		}
		return histKeys[i].fp < histKeys[j].fp
	})
	if len(histKeys) > 20 {
		histKeys = histKeys[len(histKeys)-20:]
	}
	history := make([]any, 0, len(histKeys))
	for _, k := range histKeys {
		history = append(history, histMap[k])
	}
	merged["history"] = history

	assignMergedStateVersion(merged, remoteState, rVer, lVer)
	return merged
}

// MergeFindingsStates deterministically merges v42-findings-state.json
// (findings, corrective_actions, and deduplicated incidents).
func MergeFindingsStates(remoteState, localState map[string]any) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	rVer, lVer := stateInt(remoteState["state_version"]), stateInt(localState["state_version"])
	merged := cloneStateMap(remoteState)
	schema := stateString(localState, "schema")
	if schema == "" {
		schema = stateString(remoteState, "schema")
	}
	if schema == "" {
		schema = findingsSchema
	}
	merged["schema"] = schema
	if rv := stateString(localState, "rules_version"); rv != "" {
		merged["rules_version"] = rv
	} else if rv := stateString(remoteState, "rules_version"); rv != "" {
		merged["rules_version"] = rv
	}
	merged["updated_at"] = maxTimestampText(stateString(remoteState, "updated_at"), stateString(localState, "updated_at"))

	rItems, _ := remoteState["findings"].(map[string]any)
	lItems, _ := localState["findings"].(map[string]any)
	fKeySet := map[string]bool{}
	for k := range rItems {
		fKeySet[k] = true
	}
	for k := range lItems {
		fKeySet[k] = true
	}
	outFindings := make(map[string]any, len(fKeySet))
	for _, fid := range sortedKeys(fKeySet) {
		rf, rok := rItems[fid].(map[string]any)
		lf, lok := lItems[fid].(map[string]any)
		switch {
		case !rok || rf == nil:
			outFindings[fid] = cloneStateMap(lf)
		case !lok || lf == nil:
			outFindings[fid] = cloneStateMap(rf)
		default:
			protected := func(f map[string]any) bool {
				status, action := stateString(f, "status"), stateString(f, "corrective_action_status")
				return status == "CONFIRMED" || status == "PR_CREATED" || action == "PR_CREATED" || action == "PENDING_PR" || action == "PR_OPEN"
			}
			rProtected, lProtected := protected(rf), protected(lf)
			rTS := stateFirstNonEmpty(rf, "last_researched", "last_seen")
			lTS := stateFirstNonEmpty(lf, "last_researched", "last_seen")
			rAtt, lAtt := stateInt(rf["attempts"]), stateInt(lf["attempts"])
			rFin := 1
			if stateString(rf, "status") == "INVESTIGATING" {
				rFin = 0
			}
			lFin := 1
			if stateString(lf, "status") == "INVESTIGATING" {
				lFin = 0
			}
			localWins := false
			if rProtected != lProtected {
				localWins = lProtected
			} else if cmp := compareTimestampText(lTS, rTS); cmp != 0 {
				localWins = cmp > 0
			} else if lAtt != rAtt {
				localWins = lAtt > rAtt
			} else {
				localWins = lFin >= rFin
			}
			var chosen map[string]any
			if localWins {
				chosen = cloneStateMap(lf)
			} else {
				chosen = cloneStateMap(rf)
			}
			if fs := minTimestampText(stateString(rf, "first_seen"), stateString(lf, "first_seen")); fs != "" {
				chosen["first_seen"] = fs
			}
			if !truthyStateField(chosen["pr_number"]) {
				if truthyStateField(lf["pr_number"]) {
					chosen["pr_number"] = lf["pr_number"]
				} else if truthyStateField(rf["pr_number"]) {
					chosen["pr_number"] = rf["pr_number"]
				}
			}
			outFindings[fid] = chosen
		}
	}
	merged["findings"] = outFindings

	rActs, _ := remoteState["corrective_actions"].(map[string]any)
	lActs, _ := localState["corrective_actions"].(map[string]any)
	aKeySet := map[string]bool{}
	for k := range rActs {
		aKeySet[k] = true
	}
	for k := range lActs {
		aKeySet[k] = true
	}
	outActs := make(map[string]any, len(aKeySet))
	for _, aid := range sortedKeys(aKeySet) {
		ra, rok := rActs[aid].(map[string]any)
		la, lok := lActs[aid].(map[string]any)
		switch {
		case !rok || ra == nil:
			outActs[aid] = cloneStateMap(la)
		case !lok || la == nil:
			outActs[aid] = cloneStateMap(ra)
		default:
			if compareTimestampText(stateString(la, "updated_at"), stateString(ra, "updated_at")) >= 0 {
				outActs[aid] = cloneStateMap(la)
			} else {
				outActs[aid] = cloneStateMap(ra)
			}
		}
	}
	merged["corrective_actions"] = outActs
	// The union can restore a finding removed by the local writer. Reapply
	// retention after merging actions so concurrent open work is preserved.
	pruneFindings(merged, researchTime(merged["updated_at"]))

	type incKey struct{ subjectType, detectedAt string }
	incMap := map[incKey]map[string]any{}
	for _, list := range []any{remoteState["incidents"], localState["incidents"]} {
		items, _ := list.([]any)
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			k := incKey{
				subjectType: stateString(item, "subject") + ":" + stateString(item, "type"),
				detectedAt:  stateString(item, "detected_at"),
			}
			incMap[k] = cloneStateMap(item)
		}
	}
	incKeys := make([]incKey, 0, len(incMap))
	for k := range incMap {
		incKeys = append(incKeys, k)
	}
	sort.Slice(incKeys, func(i, j int) bool {
		if cmp := compareTimestampText(incKeys[i].detectedAt, incKeys[j].detectedAt); cmp != 0 {
			return cmp < 0
		}
		return incKeys[i].subjectType < incKeys[j].subjectType
	})
	if len(incKeys) > 100 {
		incKeys = incKeys[len(incKeys)-100:]
	}
	incidents := make([]any, 0, len(incKeys))
	for _, k := range incKeys {
		incidents = append(incidents, incMap[k])
	}
	merged["incidents"] = incidents

	assignMergedStateVersion(merged, remoteState, rVer, lVer)
	return merged
}

// MergeReviewStates deterministically merges v42-review-state.json entries by
// checked_at, preserving sticky legacy completion and enforcing exact-scope
// HOLD ≤48h and recovery epoch invariants without wall-clock calls.
func MergeReviewStates(remoteState, localState map[string]any) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	rVer, lVer := stateInt(remoteState["state_version"]), stateInt(localState["state_version"])
	merged := cloneStateMap(remoteState)
	schema := stateString(localState, "schema")
	if schema == "" {
		schema = stateString(remoteState, "schema")
	}
	if schema == "" {
		schema = "v42-review-state-v1"
	}
	merged["schema"] = schema
	merged["updated_at"] = maxTimestampText(stateString(remoteState, "updated_at"), stateString(localState, "updated_at"))

	rEnt, _ := remoteState["entries"].(map[string]any)
	lEnt, _ := localState["entries"].(map[string]any)
	eKeySet := map[string]bool{}
	for k := range rEnt {
		eKeySet[k] = true
	}
	for k := range lEnt {
		eKeySet[k] = true
	}
	outEntries := make(map[string]any, len(eKeySet))
	for _, key := range sortedKeys(eKeySet) {
		rv, rok := rEnt[key].(map[string]any)
		lv, lok := lEnt[key].(map[string]any)
		if !rok || rv == nil {
			outEntries[key] = cloneStateMap(lv)
			continue
		}
		if !lok || lv == nil {
			outEntries[key] = cloneStateMap(rv)
			continue
		}

		var chosen map[string]any
		rTS, lTS := stateString(rv, "checked_at"), stateString(lv, "checked_at")
		if strings.HasPrefix(key, "v41-temporary-release-retention.tsv:") {
			lt, okL := parseHoldUTC(lTS)
			rt, okR := parseHoldUTC(rTS)
			if okL && okR {
				if !lt.Before(rt) {
					chosen = cloneStateMap(lv)
				} else {
					chosen = cloneStateMap(rv)
				}
			} else if lTS >= rTS {
				chosen = cloneStateMap(lv)
			} else {
				chosen = cloneStateMap(rv)
			}
		} else if compareTimestampText(lTS, rTS) >= 0 {
			chosen = cloneStateMap(lv)
		} else {
			chosen = cloneStateMap(rv)
		}

		if strings.HasPrefix(key, "v41-temporary-release-retention.tsv:") {
			_, scope, _ := strings.Cut(key, ":")
			invalidScope := false
			for _, entry := range []map[string]any{rv, lv} {
				_, hasPrefix := entry["prefix"]
				_, hasRec := entry["hold_recovery"]
				if (hasPrefix || hasRec) && entry["prefix"] != scope {
					invalidScope = true
					break
				}
			}
			var epoch map[string]any
			if invalidScope {
				epoch = map[string]any{"first_failed_at": nil}
			} else {
				epoch = MergeRetentionFailureAnchor(rv, lv)
			}
			delete(chosen, "first_failed_at")
			delete(chosen, "hold_recovery")
			for ek, ev := range epoch {
				chosen[ek] = ev
			}
			_, hasRecovery := epoch["hold_recovery"]
			_, hasFirst := epoch["first_failed_at"]
			if hasRecovery && !hasFirst {
				chosen["hold_failure_state"] = "NO_FAILURE"
				chosen["hold_age_hours"] = nil
				chosen["hold_remaining_hours"] = nil
				chosen["hold_window_open"] = false
				chosen["hold_authorized"] = false
				if chosen["status"] == "GLOBAL_GUARD_CONFLICT" {
					chosen["retention_state"] = "REVOKED"
				} else if chosen["decision"] != "REMOVE_STALE" {
					chosen["retention_state"] = "INDEPENDENT_DIRECT"
				}
			} else if hasFirst {
				checkedTime, ok1 := parseHoldUTC(chosen["checked_at"])
				firstTime, ok2 := parseHoldUTC(epoch["first_failed_at"])
				if ok1 && ok2 && !checkedTime.Before(firstTime) {
					age := checkedTime.Sub(firstTime)
					if age <= HoldWindow {
						chosen["hold_failure_state"] = "FAILURE_WINDOW_OPEN"
					} else {
						chosen["hold_failure_state"] = "FAILURE_WINDOW_EXPIRED"
					}
					chosen["hold_age_hours"] = age.Hours()
					rem := (HoldWindow - age).Hours()
					if rem < 0 {
						rem = 0
					}
					chosen["hold_remaining_hours"] = rem
				} else {
					chosen["hold_failure_state"] = "INVALID_HOLD_STATE"
					chosen["hold_age_hours"] = nil
					chosen["hold_remaining_hours"] = nil
					chosen["hold_authorized"] = false
					chosen["hold_window_open"] = false
				}
			}
		}

		type rHistKey struct{ checkedAt, decision string }
		histMap := map[rHistKey]map[string]any{}
		for _, list := range []any{rv["history"], lv["history"]} {
			items, _ := list.([]any)
			for _, raw := range items {
				item, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				hk := rHistKey{
					checkedAt: stateString(item, "checked_at"),
					decision:  stateString(item, "decision"),
				}
				histMap[hk] = cloneStateMap(item)
			}
		}
		if len(histMap) > 0 {
			hKeys := make([]rHistKey, 0, len(histMap))
			for k := range histMap {
				hKeys = append(hKeys, k)
			}
			sort.Slice(hKeys, func(i, j int) bool {
				if cmp := compareTimestampText(hKeys[i].checkedAt, hKeys[j].checkedAt); cmp != 0 {
					return cmp < 0
				}
				return hKeys[i].decision < hKeys[j].decision
			})
			if len(hKeys) > 20 {
				hKeys = hKeys[len(hKeys)-20:]
			}
			histOut := make([]any, 0, len(hKeys))
			for _, k := range hKeys {
				histOut = append(histOut, histMap[k])
			}
			chosen["history"] = histOut
		}
		outEntries[key] = chosen
	}
	merged["entries"] = outEntries

	assignMergedStateVersion(merged, remoteState, rVer, lVer)
	return merged
}

// MergeMaintenanceActionsStates deterministically merges v42-maintenance-actions-state.json.
func MergeMaintenanceActionsStates(remoteState, localState map[string]any) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	rVer, lVer := stateInt(remoteState["state_version"]), stateInt(localState["state_version"])
	merged := cloneStateMap(remoteState)
	schema := stateString(localState, "schema")
	if schema == "" {
		schema = stateString(remoteState, "schema")
	}
	if schema == "" {
		schema = "v42-maintenance-actions-v1"
	}
	merged["schema"] = schema
	merged["updated_at"] = maxTimestampText(stateString(remoteState, "updated_at"), stateString(localState, "updated_at"))

	for _, section := range []string{"batches", "actions"} {
		rSec, _ := remoteState[section].(map[string]any)
		lSec, _ := localState[section].(map[string]any)
		keySet := map[string]bool{}
		for k := range rSec {
			keySet[k] = true
		}
		for k := range lSec {
			keySet[k] = true
		}
		outSec := make(map[string]any, len(keySet))
		for _, k := range sortedKeys(keySet) {
			rv, rok := rSec[k].(map[string]any)
			lv, lok := lSec[k].(map[string]any)
			switch {
			case !rok || rv == nil:
				outSec[k] = cloneStateMap(lv)
			case !lok || lv == nil:
				outSec[k] = cloneStateMap(rv)
			default:
				if compareTimestampText(stateString(lv, "updated_at"), stateString(rv, "updated_at")) >= 0 {
					outSec[k] = cloneStateMap(lv)
				} else {
					outSec[k] = cloneStateMap(rv)
				}
			}
		}
		merged[section] = outSec
	}

	rQueue, rHasQ := remoteState["owner_review_queue"].(map[string]any)
	lQueue, lHasQ := localState["owner_review_queue"].(map[string]any)
	rSync := stateString(remoteState, "owner_review_queue_synced_at")
	lSync := stateString(localState, "owner_review_queue_synced_at")
	if rHasQ || lHasQ {
		switch {
		case lHasQ && lSync != "" && compareTimestampText(lSync, rSync) > 0:
			merged["owner_review_queue"] = cloneStateMap(lQueue)
			merged["owner_review_queue_synced_at"] = lSync
		case rHasQ && rSync != "" && compareTimestampText(rSync, lSync) > 0:
			merged["owner_review_queue"] = cloneStateMap(rQueue)
			merged["owner_review_queue_synced_at"] = rSync
		default:
			keySet := map[string]bool{}
			for k := range rQueue {
				keySet[k] = true
			}
			for k := range lQueue {
				keySet[k] = true
			}
			outQueue := make(map[string]any, len(keySet))
			for _, k := range sortedKeys(keySet) {
				rv, rok := rQueue[k].(map[string]any)
				lv, lok := lQueue[k].(map[string]any)
				switch {
				case !rok || rv == nil:
					outQueue[k] = cloneStateMap(lv)
				case !lok || lv == nil:
					outQueue[k] = cloneStateMap(rv)
				default:
					rTS := stateFirstNonEmpty(rv, "collected_at", "updated_at")
					lTS := stateFirstNonEmpty(lv, "collected_at", "updated_at")
					if compareTimestampText(lTS, rTS) >= 0 {
						outQueue[k] = cloneStateMap(lv)
					} else {
						outQueue[k] = cloneStateMap(rv)
					}
				}
			}
			merged["owner_review_queue"] = outQueue
			if maxSync := maxTimestampText(rSync, lSync); maxSync != "" {
				merged["owner_review_queue_synced_at"] = maxSync
			}
		}
	}

	assignMergedStateVersion(merged, remoteState, rVer, lVer)
	return merged
}

// MergeASNAuditPrev deterministically merges asn_audit_prev.json without
// letting older runs clobber newer snapshots, while preserving valid snapshots
// from older runs when missing in newer runs.
func MergeASNAuditPrev(remoteState, localState map[string]any) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	rTS, lTS := stateString(remoteState, "generated_at"), stateString(localState, "generated_at")
	newer, older := remoteState, localState
	if compareTimestampText(lTS, rTS) >= 0 {
		newer, older = localState, remoteState
	}
	merged := cloneStateMap(newer)

	type monKey struct{ asn, layer string }
	olderSnaps := map[monKey]map[string]any{}
	olderOrder := []monKey{}
	if olderMon, ok := older["monitoring"].(map[string]any); ok {
		if rows, ok := olderMon["monitored_asns"].([]any); ok {
			for _, raw := range rows {
				item, ok := raw.(map[string]any)
				if !ok || !truthyStateField(item["snapshot"]) {
					continue
				}
				k := monKey{asn: stateString(item, "asn"), layer: stateString(item, "layer")}
				if _, exists := olderSnaps[k]; !exists {
					olderOrder = append(olderOrder, k)
				}
				olderSnaps[k] = cloneStateMap(item)
			}
		}
	}
	if newerMon, ok := newer["monitoring"].(map[string]any); ok {
		if rows, ok := newerMon["monitored_asns"].([]any); ok && len(rows) > 0 {
			reconciled := make([]any, 0, len(rows)+len(olderSnaps))
			seen := map[monKey]bool{}
			for _, raw := range rows {
				item, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				k := monKey{asn: stateString(item, "asn"), layer: stateString(item, "layer")}
				seen[k] = true
				if truthyStateField(item["snapshot"]) {
					reconciled = append(reconciled, cloneStateMap(item))
				} else if snap, exists := olderSnaps[k]; exists {
					reconciled = append(reconciled, cloneStateMap(snap))
				} else {
					reconciled = append(reconciled, cloneStateMap(item))
				}
			}
			for _, k := range olderOrder {
				if !seen[k] {
					reconciled = append(reconciled, cloneStateMap(olderSnaps[k]))
				}
			}
			monCopy := cloneStateMap(newerMon)
			monCopy["monitored_asns"] = reconciled
			merged["monitoring"] = monCopy
		}
	}

	rDisc, _ := remoteState["discovery"].(map[string]any)
	lDisc, _ := localState["discovery"].(map[string]any)
	if len(rDisc) > 0 || len(lDisc) > 0 {
		newerDisc, _ := newer["discovery"].(map[string]any)
		olderDisc, _ := older["discovery"].(map[string]any)
		nDisc := cloneStateMap(newerDisc)
		if nDisc == nil {
			nDisc = map[string]any{}
		}
		candMap := map[string]map[string]any{}
		for _, disc := range []map[string]any{olderDisc, newerDisc} {
			if disc == nil {
				continue
			}
			if cands, ok := disc["candidates"].([]any); ok {
				for _, raw := range cands {
					item, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					if _, exists := item["asn"]; !exists {
						continue
					}
					candMap[stateString(item, "asn")] = cloneStateMap(item)
				}
			}
		}
		if len(candMap) > 0 {
			keys := make([]string, 0, len(candMap))
			for k := range candMap {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				ai, erri := strconv.ParseUint(keys[i], 10, 64)
				aj, errj := strconv.ParseUint(keys[j], 10, 64)
				if erri == nil && errj == nil {
					return ai < aj
				}
				return keys[i] < keys[j]
			})
			out := make([]any, 0, len(keys))
			for _, k := range keys {
				out = append(out, candMap[k])
			}
			nDisc["candidates"] = out
		}
		merged["discovery"] = nDisc
	}
	return merged
}

// MergeDNSBGPAuditPrev keeps the newer report while retaining independent
// routing verifications written by concurrent quality-audit runs.
func MergeDNSBGPAuditPrev(remoteState, localState map[string]any) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	newer, older := localState, remoteState
	if compareTimestampText(stateString(localState, "generated_at"), stateString(remoteState, "generated_at")) < 0 {
		newer, older = remoteState, localState
	}
	merged := cloneStateMap(newer)
	read := func(doc map[string]any) ([]map[string]any, bool) {
		raw, exists := doc["routing_verification"]
		if !exists {
			return nil, true
		}
		data, err := json.Marshal(raw)
		if err != nil {
			return nil, false
		}
		var rows []map[string]any
		if json.Unmarshal(data, &rows) != nil || rows == nil {
			return nil, false
		}
		return rows, true
	}
	oldRows, oldOK := read(older)
	newRows, newOK := read(newer)
	if !oldOK || !newOK || (oldRows == nil && newRows == nil) {
		return merged
	}
	items := map[string]map[string]any{}
	runID := func(v any) uint64 {
		run, _ := v.(string)
		idx := strings.LastIndexByte(run, '/')
		if idx < 0 {
			return 0
		}
		n, _ := strconv.ParseUint(run[idx+1:], 10, 64)
		return n
	}
	for _, group := range [][]map[string]any{oldRows, newRows} {
		for _, row := range group {
			key := strings.Join([]string{stateString(row, "domain"), stateString(row, "family"), stateString(row, "ip"), stateString(row, "outcome")}, "\x00")
			prior := items[key]
			if prior != nil {
				oldRun, newRun := runID(prior["observed_run"]), runID(row["observed_run"])
				oldAttempt, newAttempt := stateInt(prior["observed_attempt"]), stateInt(row["observed_attempt"])
				if oldRun > newRun || (oldRun == newRun && oldAttempt > newAttempt) {
					continue
				}
				if oldRun == newRun && oldAttempt == newAttempt && prior["status"] == "RESOLVED" && row["status"] != "RESOLVED" {
					continue
				}
			}
			items[key] = cloneStateMap(row)
		}
	}
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	rows := make([]any, 0, len(keys))
	for _, key := range keys {
		rows = append(rows, items[key])
	}
	merged["routing_verification"] = rows
	return merged
}

// MergeBGPBaselinePrev deterministically selects the newer BGP baseline snapshot
// by generated_at timestamp.
func MergeBGPBaselinePrev(remoteState, localState map[string]any) map[string]any {
	if len(remoteState) == 0 {
		return cloneStateMap(localState)
	}
	if len(localState) == 0 {
		return cloneStateMap(remoteState)
	}
	if compareTimestampText(stateString(localState, "generated_at"), stateString(remoteState, "generated_at")) >= 0 {
		return cloneStateMap(localState)
	}
	return cloneStateMap(remoteState)
}

// MergeStateFile dispatches deterministic merge for any canonical managed state file.
func MergeStateFile(name string, remoteState, localState map[string]any) (map[string]any, error) {
	switch name {
	case "v42-asn-research-state.json":
		return MergeResearchStates(remoteState, localState, nil), nil
	case "v42-findings-state.json":
		return MergeFindingsStates(remoteState, localState), nil
	case "v42-review-state.json":
		return MergeReviewStates(remoteState, localState), nil
	case "v42-maintenance-actions-state.json":
		return MergeMaintenanceActionsStates(remoteState, localState), nil
	case "v42-production-health-state.json":
		return MergeProductionHealthStates(remoteState, localState), nil
	case "asn_audit_prev.json":
		return MergeASNAuditPrev(remoteState, localState), nil
	case "dns_bgp_audit_prev.json":
		return MergeDNSBGPAuditPrev(remoteState, localState), nil
	case "bgp_baseline_prev.json":
		return MergeBGPBaselinePrev(remoteState, localState), nil
	default:
		return nil, fmt.Errorf("unexpected managed state file %q", name)
	}
}

// =========================================================================
// Isolated In-Memory Optimistic CAS Store (for concurrency & retry testing)
// =========================================================================

// MergePushResult summarizes an isolated optimistic CAS merge-push attempt.
type MergePushResult struct {
	Pushed              bool     `json:"pushed"`
	Reason              string   `json:"reason"`
	CommitSHA           string   `json:"commit_sha"`
	Attempts            int      `json:"attempts"`
	Conflicts           int      `json:"conflicts"`
	WrittenFiles        []string `json:"written_files"`
	SkippedCorruptLocal []string `json:"skipped_corrupted_local"`
}

// InMemoryStateStore provides a thread-safe, isolated in-memory optimistic CAS
// state branch simulator for testing concurrent writers, conflict retries,
// monotonic state_version, cursor safety, and corruption isolation without
// touching real git remotes or production state.
type InMemoryStateStore struct {
	mu      sync.Mutex
	headSHA string
	files   map[string][]byte
	history []map[string][]byte
}

// NewInMemoryStateStore creates an isolated empty in-memory state store.
func NewInMemoryStateStore() *InMemoryStateStore {
	return &InMemoryStateStore{
		files: map[string][]byte{},
	}
}

func computeStoreCommitSHA(parentSHA string, files map[string][]byte) string {
	h := sha256.New()
	h.Write([]byte("parent:" + parentSHA + "\n"))
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h.Write([]byte("file:" + k + "\n"))
		sum := sha256.Sum256(files[k])
		h.Write(sum[:])
	}
	return hex.EncodeToString(h.Sum(nil))[:40]
}

// Head returns the current commit SHA and a deep copy of all stored files.
func (s *InMemoryStateStore) Head() (string, map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := make(map[string][]byte, len(s.files))
	for k, v := range s.files {
		cp := make([]byte, len(v))
		copy(cp, v)
		snap[k] = cp
	}
	return s.headSHA, snap
}

// CompareAndSwap atomically replaces the store contents only if headSHA equals
// expectedSHA; otherwise returns ErrCASConflict without mutating store state.
func (s *InMemoryStateStore) CompareAndSwap(expectedSHA string, nextFiles map[string][]byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.headSHA != expectedSHA {
		return "", ErrCASConflict
	}
	copied := make(map[string][]byte, len(nextFiles))
	for k, v := range nextFiles {
		cp := make([]byte, len(v))
		copy(cp, v)
		copied[k] = cp
	}
	newSHA := computeStoreCommitSHA(s.headSHA, copied)
	s.history = append(s.history, copied)
	s.files = copied
	s.headSHA = newSHA
	return newSHA, nil
}

// OptimisticMergePush validates localFiles strictly, merges against the latest
// authoritative head in-memory, and commits via CompareAndSwap with bounded
// retries on concurrent CAS conflicts. Optional onBeforeCAS hook allows
// deterministic conflict injection in unit tests.
func (s *InMemoryStateStore) OptimisticMergePush(localFiles map[string][]byte, maxRetries int, onBeforeCAS func(attempt int)) (MergePushResult, error) {
	if maxRetries <= 0 {
		maxRetries = 1
	}
	validLocal := map[string]map[string]any{}
	corruptLocal := map[string]string{}
	names := make([]string, 0, len(localFiles))
	for name := range localFiles {
		if !IsManagedStateFile(name) {
			return MergePushResult{}, fmt.Errorf("unexpected managed state file %q", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return MergePushResult{Pushed: false, Reason: "no_state_files"}, nil
	}
	for _, name := range names {
		parsed, err := DecodeStateJSONStrict(localFiles[name])
		if err != nil {
			corruptLocal[name] = err.Error()
		} else {
			validLocal[name] = parsed
		}
	}
	skippedCorrupt := sortedKeys(mapFromStringKeys(corruptLocal))
	if len(corruptLocal) > 0 && len(validLocal) == 0 {
		return MergePushResult{}, fmt.Errorf("%w: all local state files are corrupted", ErrStateCorruption)
	}

	conflicts := 0
	for attempt := 1; attempt <= maxRetries; attempt++ {
		headSHA, remoteSnap := s.Head()
		if len(corruptLocal) > 0 && headSHA == "" {
			return MergePushResult{}, fmt.Errorf("%w: corrupted local state with no remote fallback", ErrStateCorruption)
		}
		for cName := range corruptLocal {
			rRaw, exists := remoteSnap[cName]
			if !exists {
				return MergePushResult{}, fmt.Errorf("%w: corrupted local %s with missing remote", ErrStateCorruption, cName)
			}
			if _, err := DecodeStateJSONStrict(rRaw); err != nil {
				return MergePushResult{}, fmt.Errorf("%w: both local and remote corrupted for %s", ErrStateCorruption, cName)
			}
		}

		nextSnap := make(map[string][]byte, len(remoteSnap)+len(validLocal))
		for k, v := range remoteSnap {
			nextSnap[k] = v
		}
		written := []string{}
		changed := false
		for _, name := range names {
			localData, ok := validLocal[name]
			if !ok {
				continue
			}
			var merged map[string]any
			if rRaw, exists := remoteSnap[name]; exists {
				remoteData, err := DecodeStateJSONStrict(rRaw)
				if err != nil {
					return MergePushResult{}, fmt.Errorf("%w: corrupted remote %s", ErrStateCorruption, name)
				}
				rFP, err1 := StateFingerprint(remoteData)
				lFP, err2 := StateFingerprint(localData)
				if err1 == nil && err2 == nil && rFP == lFP {
					merged = remoteData
				} else {
					merged, err = MergeStateFile(name, remoteData, localData)
					if err != nil {
						return MergePushResult{}, err
					}
				}
			} else {
				merged = cloneStateMap(localData)
			}
			canon, err := CanonicalStateBytes(merged)
			if err != nil {
				return MergePushResult{}, err
			}
			if !bytes.Equal(remoteSnap[name], canon) {
				changed = true
			}
			nextSnap[name] = canon
			written = append(written, name)
		}
		if !changed {
			return MergePushResult{
				Pushed:              false,
				Reason:              "no_changes",
				CommitSHA:           headSHA,
				Attempts:            attempt,
				Conflicts:           conflicts,
				WrittenFiles:        written,
				SkippedCorruptLocal: skippedCorrupt,
			}, nil
		}
		if onBeforeCAS != nil {
			onBeforeCAS(attempt)
		}
		newSHA, err := s.CompareAndSwap(headSHA, nextSnap)
		if errors.Is(err, ErrCASConflict) {
			conflicts++
			continue
		}
		if err != nil {
			return MergePushResult{}, err
		}
		return MergePushResult{
			Pushed:              true,
			Reason:              "committed",
			CommitSHA:           newSHA,
			Attempts:            attempt,
			Conflicts:           conflicts,
			WrittenFiles:        written,
			SkippedCorruptLocal: skippedCorrupt,
		}, nil
	}
	return MergePushResult{
		Pushed:              false,
		Reason:              "cas_conflict_exhausted",
		Attempts:            maxRetries,
		Conflicts:           conflicts,
		SkippedCorruptLocal: skippedCorrupt,
	}, fmt.Errorf("%w: exhausted %d retries", ErrCASConflict, maxRetries)
}

func mapFromStringKeys(m map[string]string) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// MapFromStringKeys converts map keys to a set.
func MapFromStringKeys(m map[string]string) map[string]bool { return mapFromStringKeys(m) }
