package asn

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"
)

func discoveryPending(status any) bool {
	return status == "retry" || status == "deferred" || status == "pending"
}

func discoveryIdleThrottle(progress, findings map[string]any, now time.Time, interval time.Duration) (bool, string) {
	if interval <= 0 {
		return false, ""
	}
	if progress != nil {
		candidates, _ := progress["candidates"].(map[string]any)
		for _, raw := range candidates {
			entry, _ := raw.(map[string]any)
			status := researchText(entry["lifecycle_status"])
			if status == "NEW" {
				return false, ""
			}
			if status == "RECHECK_PENDING" || status == "EVIDENCE_INSUFFICIENT" || status == "EVIDENCE_CONFLICTING" {
				next := researchTime(entry["next_recheck_at"])
				if next.IsZero() || !next.After(now) {
					return false, ""
				}
			}
		}
	}
	if findings != nil {
		store, _ := findings["findings"].(map[string]any)
		for _, raw := range store {
			entry, _ := raw.(map[string]any)
			status := researchText(entry["status"])
			if status == "NEW" || status == "RESEARCH_PENDING" || status == "INVESTIGATING" {
				return false, ""
			}
			if status != "RESOLVED" && !researchTime(entry["next_recheck"]).After(now) {
				return false, ""
			}
		}
	}
	meta, _ := progress["discovery_cursor_meta"].(map[string]any)
	last := researchTime(meta["last_discovery_at"])
	if last.IsZero() || now.Sub(last) >= interval {
		return false, ""
	}
	return true, fmt.Sprintf("idle discovery completed %s ago; interval is %s", now.Sub(last).Round(time.Second), interval)
}

// Discovery uses the same isolated research checkpoint as the candidate queue.
// Decode legacy retry/skip lists without allowing them to replace newer markers.
func loadDiscoveryHistory(state map[string]any) (map[string]any, error) {
	if state["handle_states"] == nil {
		state["handle_states"] = map[string]any{}
	}
	history, ok := state["handle_states"].(map[string]any)
	if !ok || history == nil {
		return nil, fmt.Errorf("invalid discovery handle_states")
	}
	for _, key := range []string{"retry_handles", "skipped_handles"} {
		if state[key] == nil {
			continue
		}
		items, ok := state[key].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid discovery %s", key)
		}
		for _, raw := range items {
			entry, ok := raw.(map[string]any)
			if !ok || researchText(entry["handle"]) == "" {
				return nil, fmt.Errorf("invalid discovery %s entry", key)
			}
			handle := researchText(entry["handle"])
			if _, exists := history[handle]; !exists {
				entry["status"] = "retry"
				if key == "skipped_handles" {
					entry["status"] = "permanently_skipped"
				}
				history[handle] = entry
			}
		}
	}
	for handle, raw := range history {
		entry, ok := raw.(map[string]any)
		if !ok || !discoveryHandle.MatchString(handle) || entry["handle"] != handle {
			return nil, fmt.Errorf("invalid discovery handle %q", handle)
		}
		switch entry["status"] {
		case "pending", "retry", "deferred", "completed", "permanently_skipped", "superseded":
		default:
			return nil, fmt.Errorf("invalid discovery handle status %q", handle)
		}
		for _, key := range []string{"version", "attempts"} {
			if _, err := researchCounter(entry[key]); err != nil {
				return nil, err
			}
		}
		if entry["groups"] != nil {
			switch groups := entry["groups"].(type) {
			case []any:
				for _, group := range groups {
					if researchText(group) == "" {
						return nil, fmt.Errorf("invalid discovery group for %s", handle)
					}
				}
			case []string:
				for _, group := range groups {
					if group == "" {
						return nil, fmt.Errorf("invalid discovery group for %s", handle)
					}
				}
			default:
				return nil, fmt.Errorf("invalid discovery groups for %s", handle)
			}
		}
		for _, key := range []string{"whois_seeds", "whois_unchecked"} {
			if entry[key] == nil {
				continue
			}
			bindings, ok := entry[key].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid discovery %s for %s", key, handle)
			}
			for seed, group := range bindings {
				n, err := strconv.ParseUint(seed, 10, 32)
				if err != nil || n == 0 || strconv.FormatUint(n, 10) != seed || researchText(group) == "" {
					return nil, fmt.Errorf("invalid discovery seed binding for %s", handle)
				}
			}
		}
	}
	if state["discovery_cursor_meta"] == nil {
		state["discovery_cursor_meta"] = map[string]any{}
	}
	meta, ok := state["discovery_cursor_meta"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid discovery cursor metadata")
	}
	for _, v := range []any{state["discovery_cursor"], meta["index"], meta["cycle_generation"], meta["processed_count"], meta["total_units"]} {
		if _, err := researchCounter(v); err != nil {
			return nil, err
		}
	}
	if raw := researchText(meta["last_discovery_at"]); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil || t.Location() != time.UTC || t.Format(time.RFC3339) != raw {
			return nil, fmt.Errorf("invalid last_discovery_at")
		}
	}
	return history, nil
}

func discoveryCursor(state map[string]any, units []string, whois bool) (int, string) {
	// Units contain only ASCII handle/ASN identifiers; match json.dumps(list).
	quoted := make([]string, len(units))
	for i, unit := range units {
		quoted[i] = strconv.Quote(unit)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("["+strings.Join(quoted, ", ")+"]")))[:16]
	if whois {
		hash = "whois:" + hash
	}
	if len(units) == 0 {
		return 0, hash
	}
	meta := state["discovery_cursor_meta"].(map[string]any)
	cursor, _ := researchCounter(state["discovery_cursor"])
	if meta["unit_list_hash"] != hash {
		anchor := researchText(meta["anchor_id"])
		if anchor != "" {
			for i, unit := range units {
				if unit == anchor {
					return i, hash
				}
			}
			if !whois {
				return sort.SearchStrings(units, anchor) % len(units), hash
			}
		}
		if meta["unit_list_hash"] != nil || whois {
			cursor = 0
		}
	}
	return cursor % len(units), hash
}

func advanceDiscoveryCursor(state map[string]any, units []string, hash string, start, traversed, count int, now time.Time) {
	if len(units) == 0 || count == 0 {
		return
	}
	meta := state["discovery_cursor_meta"].(map[string]any)
	generation, _ := researchCounter(meta["cycle_generation"])
	processed, _ := researchCounter(meta["processed_count"])
	next := (start + traversed) % len(units)
	state["discovery_cursor"] = next
	meta["cycle_generation"], meta["index"], meta["anchor_id"] = generation+(start+traversed)/len(units), next, units[next]
	meta["processed_count"], meta["total_units"], meta["unit_list_hash"] = processed+count, len(units), hash
	meta["updated_at"], meta["state_version"] = now.UTC().Format(time.RFC3339Nano), state["state_version"]
	state["discovery_cursor_meta"] = meta
}

// Only positive WHOIS observations replace seed bindings. A failed/empty
// response cannot invalidate a retry; removed or regrouped seeds cannot bind it.
func reconcileDiscoveryHandles(history map[string]any, active map[string]string, observations map[string][]string, now time.Time, whois bool) (map[string]map[string]bool, map[string]bool) {
	stamp := now.UTC().Format(time.RFC3339Nano)
	sources := map[string]map[string]any{}
	bind := func(handle, seed, group string) {
		if sources[handle] == nil {
			sources[handle] = map[string]any{}
		}
		sources[handle][seed] = group
	}
	for seed, ids := range observations {
		for _, handle := range ids {
			bind(handle, seed, active[seed])
		}
	}
	for handle, raw := range history {
		entry := raw.(map[string]any)
		if !discoveryPending(entry["status"]) {
			continue
		}
		isSubsidiary := entry["source_kind"] == "subsidiary_org"
		bindings, hasBindings := entry["whois_seeds"].(map[string]any)
		for seed, group := range bindings {
			if (len(observations[seed]) == 0 || isSubsidiary) && active[seed] == group {
				bind(handle, seed, active[seed])
			}
		}
		if isSubsidiary && len(sources[handle]) == 0 {
			for _, g := range researchStrings(entry["groups"]) {
				for seed, group := range active {
					if group == g {
						bind(handle, seed, group)
					}
				}
			}
		}
		if len(sources[handle]) > 0 {
			continue
		}
		if !hasBindings {
			// Legacy retries only named groups. Wait for positive seed evidence.
			unchecked, hadUnchecked := entry["whois_unchecked"].(map[string]any)
			groups := researchStrings(entry["groups"])
			waiting := map[string]any{}
			for seed, group := range active {
				if len(observations[seed]) == 0 && (!hadUnchecked || unchecked[seed] == group) {
					for _, g := range groups {
						if g == group {
							waiting[seed] = group
						}
					}
				}
			}
			if len(waiting) != 0 {
				if !maps.Equal(unchecked, waiting) {
					version, _ := researchCounter(entry["version"])
					entry["whois_unchecked"], entry["version"] = waiting, version+1
				}
				continue
			}
		}
		version, _ := researchCounter(entry["version"])
		history[handle] = map[string]any{"handle": handle, "status": "superseded", "updated_at": stamp, "version": version + 1}
	}
	handles := map[string]map[string]bool{}
	fresh := map[string]bool{}
	for handle, bindings := range sources {
		entry, exists := history[handle].(map[string]any)
		if entry["status"] == "permanently_skipped" {
			if entry["reason"] != "exceeded_100_objects_generic_mnt" {
				continue
			}
			// Revisit the legacy size-only exclusion once with country filtering.
			entry["status"] = "deferred"
			delete(entry, "skipped_at")
			delete(entry, "reason")
			entry["updated_at"] = stamp
			version, _ := researchCounter(entry["version"])
			entry["version"] = version + 1
		}
		fresh[handle] = !exists
		if entry == nil {
			entry = map[string]any{"handle": handle}
		}
		oldBindings, _ := entry["whois_seeds"].(map[string]any)
		requeue := !discoveryPending(entry["status"]) && (whois || entry["status"] != "completed")
		changed := requeue || !maps.Equal(oldBindings, bindings)
		if requeue {
			entry["status"] = "deferred"
			entry["queued_at"] = stamp
			entry["updated_at"] = stamp
		}
		if discoveryPending(entry["status"]) && researchText(entry["queued_at"]) == "" {
			changed = true
			entry["queued_at"] = researchText(entry["updated_at"])
			if entry["queued_at"] == "" {
				entry["queued_at"] = stamp
			}
		}
		groups := map[string]bool{}
		for _, group := range bindings {
			groups[researchText(group)] = true
		}
		handles[handle] = groups
		entry["groups"] = sortedKeys(groups)
		entry["whois_seeds"] = bindings
		delete(entry, "whois_unchecked")
		if changed {
			version, _ := researchCounter(entry["version"])
			entry["version"] = version + 1
		}
		history[handle] = entry
	}
	return handles, fresh
}

func discoveryHandleQueue(history map[string]any, handles map[string]map[string]bool, fresh map[string]bool, units []string, start, limit int, whois bool) []string {
	var old, unseen, normal []string
	for handle := range handles {
		if fresh[handle] {
			unseen = append(unseen, handle)
		} else {
			old = append(old, handle)
		}
	}
	sort.Strings(unseen)
	sort.Slice(old, func(i, j int) bool {
		a, b := history[old[i]].(map[string]any), history[old[j]].(map[string]any)
		if !researchTime(a["updated_at"]).Equal(researchTime(b["updated_at"])) {
			return researchTime(a["updated_at"]).Before(researchTime(b["updated_at"]))
		}
		if (a["status"] == "retry") != (b["status"] == "retry") {
			return a["status"] != "retry"
		}
		return old[i] < old[j]
	})
	if whois {
		n := min(len(unseen), limit/2)
		return append(append(append([]string{}, unseen[:n]...), old...), unseen[n:]...)
	}
	var retries []string
	for _, handle := range old {
		if history[handle].(map[string]any)["status"] == "retry" {
			retries = append(retries, handle)
		}
	}
	inUnits := map[string]bool{}
	for i := range units {
		handle := units[(start+i)%len(units)]
		inUnits[handle] = true
		if handles[handle] != nil && history[handle].(map[string]any)["status"] != "retry" {
			normal = append(normal, handle)
		}
	}
	var extra []string
	for handle := range handles {
		if !inUnits[handle] && history[handle].(map[string]any)["status"] != "retry" {
			extra = append(extra, handle)
		}
	}
	sort.Strings(extra)
	normal = append(normal, extra...)
	// Retry work must not monopolize the inline sweep, even with a budget of one.
	n := min(len(retries), limit/2)
	if len(normal) == 0 {
		n = len(retries)
	} else if limit == 1 && len(retries) > 0 && researchTime(history[retries[0]].(map[string]any)["updated_at"]).Before(researchTime(history[normal[0]].(map[string]any)["updated_at"])) {
		n = 1
	}
	return append(append(append([]string{}, retries[:n]...), normal...), retries[n:]...)
}

func markDiscoveryHandle(history map[string]any, handle, status, failure string, now time.Time) {
	entry := history[handle].(map[string]any)
	stamp := now.UTC().Format(time.RFC3339Nano)
	version, _ := researchCounter(entry["version"])
	entry["status"], entry["updated_at"], entry["version"] = status, stamp, version+1
	if status == "retry" {
		attempts, _ := researchCounter(entry["attempts"])
		entry["attempts"], entry["failed_at"], entry["last_error"] = attempts+1, stamp, failure
	} else {
		delete(entry, "last_error")
		delete(entry, "queued_at")
	}
	if status == "permanently_skipped" {
		entry["reason"], entry["skipped_at"] = "exceeded_100_objects_generic_mnt", stamp
	}
}

func syncDiscoveryHistory(state, history map[string]any) {
	retry, skipped := []any{}, []any{}
	keys := make([]string, 0, len(history))
	for handle := range history {
		keys = append(keys, handle)
	}
	sort.Strings(keys)
	for _, handle := range keys {
		entry := history[handle].(map[string]any)
		if discoveryPending(entry["status"]) {
			retry = append(retry, entry)
		} else if entry["status"] == "permanently_skipped" {
			skipped = append(skipped, entry)
		}
	}
	state["handle_states"], state["retry_handles"], state["skipped_handles"] = history, retry, skipped
}
