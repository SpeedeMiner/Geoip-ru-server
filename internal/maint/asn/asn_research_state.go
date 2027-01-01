package asn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Research progress is an explicit local checkpoint, never a managed-state writer.
// Keep the pinned state fields and preserve unrelated legacy data in isolated copies.
// MaxTransientResearchRetries bounds consecutive transient network/API retries per candidate.
const MaxTransientResearchRetries = 3

const researchStateSchema = "v42-asn-research-state-v1"

func researchProgressPath(path string, others ...string) error {
	for _, name := range StateFiles {
		if filepath.Base(path) == name {
			return fmt.Errorf("research progress must not use a managed-state filename")
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for _, other := range others {
		if other == "" {
			continue
		}
		p, err := filepath.Abs(other)
		if err != nil {
			return err
		}
		if p == abs {
			return fmt.Errorf("research progress must have a separate path")
		}
	}
	return nil
}

func researchCounter(v any) (int, error) {
	if v == nil {
		return 0, nil
	}
	n, err := strconv.Atoi(fmt.Sprint(v))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid research counter %v", v)
	}
	return n, nil
}

func researchText(v any) string {
	s, _ := v.(string)
	return s
}

func researchTime(v any) time.Time {
	s := researchText(v)
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	// The pinned Python reader treats a legacy naive timestamp as UTC.
	t, _ := time.Parse("2006-01-02T15:04:05", s)
	return t
}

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

func loadResearchProgress(path string, importedOnly ...bool) (map[string]any, error) {
	state, err := readJSONMap(path)
	if os.IsNotExist(err) {
		state = map[string]any{"schema": researchStateSchema, "rules_version": "v42-auto-research-v3-lineage-go-advisory", "state_version": 0, "research_cursor": 0, "candidates": map[string]any{}}
	} else if err != nil {
		return nil, err
	}
	if state["schema"] != researchStateSchema {
		return nil, fmt.Errorf("invalid research state schema")
	}
	candidates, ok := state["candidates"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid research candidates")
	}
	for _, key := range []string{"research_cursor_meta", "admission_batches"} {
		if state[key] == nil {
			state[key] = map[string]any{}
		}
		if _, ok := state[key].(map[string]any); !ok {
			return nil, fmt.Errorf("invalid research state %s", key)
		}
	}
	meta := state["research_cursor_meta"].(map[string]any)
	for _, v := range []any{state["research_cursor"], state["state_version"], meta["cycle_generation"], meta["processed_count"]} {
		if _, err := researchCounter(v); err != nil {
			return nil, err
		}
	}
	for key, raw := range candidates {
		asn, err := strconv.ParseUint(key, 10, 32)
		entry, ok := raw.(map[string]any)
		if err != nil || asn == 0 || strconv.FormatUint(asn, 10) != key || !ok || entry == nil || (entry["asn"] != nil && fmt.Sprint(entry["asn"]) != key) {
			return nil, fmt.Errorf("invalid research candidate %q", key)
		}
		if _, err := researchCounter(entry["recheck_attempts"]); err != nil {
			return nil, err
		}
		if _, err := researchCounter(entry["transient_retry_count"]); err != nil {
			return nil, err
		}
		// Scoped research must not normalize unrelated candidate fields.
		if len(importedOnly) > 0 && importedOnly[0] && len(researchStrings(entry["external_candidate_imports"])) == 0 {
			continue
		}
		candidates[key] = compactResearchCandidate(entry)
		entry = candidates[key].(map[string]any)
		// A legacy approval is not an advisory decision and must be researched again.
		if entry["lifecycle_status"] == "AUTO_APPROVED" {
			entry["lifecycle_status"] = "RESEARCH_PENDING"
			entry["next_recheck_at"] = ""
		}
		entry["automatic_admission"] = false
	}
	for _, key := range []string{"state_version", "research_cursor"} {
		if state[key] == nil {
			state[key] = 0
		}
	}
	state["rules_version"] = "v42-auto-research-v3-lineage-go-advisory"
	state["automatic_admission"] = false
	return state, nil
}

func saveResearchProgress(path string, state map[string]any, now time.Time) error {
	state["updated_at"] = now.UTC().Format(time.RFC3339Nano)
	if path == "" { // Evaluation without persistence (dry run).
		return nil
	}
	return writeResearchState(path, state)
}

// researchPrefixList accepts both freshly collected and JSON-decoded lists.
func researchPrefixList(value any) ([]string, bool) {
	switch list := value.(type) {
	case []string:
		return list, true
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

// compactResearchCandidate keeps complete evidence for candidates that can
// enter admission planning. The fingerprint was computed from full evidence
// during research and must never be recomputed from a pruned record.
func compactResearchCandidate(entry map[string]any) map[string]any {
	out := make(map[string]any, len(entry))
	for key, value := range entry {
		out[key] = value
	}
	reconcileZeroDeltaCovered(out)
	prune := false
	switch researchText(out["lifecycle_status"]) {
	case "ADMITTED", "PUBLISHED", "REJECTED_POLICY", "ALREADY_COVERED", "INACTIVE_MONITORING", "EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING":
		prune = true
	}
	if out["preserve_triage_evidence"] == true {
		prune = false
	}
	evidence, _ := entry["research_evidence"].(map[string]any)
	if evidence != nil {
		copyEvidence := make(map[string]any, len(evidence))
		for key, value := range evidence {
			copyEvidence[key] = value
		}
		out["research_evidence"] = copyEvidence
		evidence = copyEvidence
	}
	if prune {
		compactTerminalCoverage(out)
		compactTerminalDecision(out)
		compactTerminalEvidence(evidence)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		activeKey, evidenceKey := "active_"+family+"_prefixes", family+"_prefixes"
		active, activeOK := researchPrefixList(entry[activeKey])
		raw, rawOK := researchPrefixList(evidence[evidenceKey])
		if out["preserve_triage_evidence"] != true && rawOK && ((activeOK && slices.Equal(active, raw)) || (!activeOK && prune)) {
			delete(evidence, evidenceKey)
		}
		if prune {
			if activeOK {
				out["active_"+family+"_prefix_count"] = len(active)
			} else if rawOK {
				out["active_"+family+"_prefix_count"] = len(raw)
			}
			delete(out, activeKey)
		}
	}
	return out
}

// reconcileZeroDeltaCovered retires research states when a persisted exact
// coverage result proves shared infrastructure or another ungrouped
// non-corporate candidate adds no uncovered IPs. Protected corporate work
// remains available for its normal review path.
func reconcileZeroDeltaCovered(entry map[string]any) bool {
	recommendedClass := strings.TrimSpace(researchText(entry["recommended_class"]))
	presumedGroup := strings.TrimSpace(researchText(entry["presumed_group"]))
	if recommendedClass == "UNKNOWN" {
		return false
	}
	if recommendedClass != "SHARED_INFRA" && (presumedGroup != "" || recommendedClass == "CORE_CORPORATE") {
		return false
	}
	switch researchText(entry["lifecycle_status"]) {
	case "AUTO_APPROVED", "EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING", "MANUAL_REVIEW":
	default:
		return false
	}
	coverage, _ := entry["coverage"].(map[string]any)
	if coverage["zero_gain_protected_shift"] != true {
		return false
	}
	entry["lifecycle_status"] = "ALREADY_COVERED"
	if asn, err := researchCounter(entry["asn"]); err == nil && asn > 0 {
		v4, _ := researchPrefixList(entry["active_ipv4_prefixes"])
		v6, _ := researchPrefixList(entry["active_ipv6_prefixes"])
		entry["fingerprint"] = researchFingerprint(uint32(asn), researchText(entry["organization"]), researchText(entry["registration_country"]), researchText(entry["regional_affiliation"]), researchText(entry["recommended_class"]), "ALREADY_COVERED", v4, v6)
	}
	return true
}

// Coverage CIDR lists can be much larger than the state fields that consume
// them. Keep scalar counters and hashes, and summarize coverage by address
// family so audit and scheduling decisions remain stable.
func compactTerminalCoverage(entry map[string]any) {
	coverage, ok := entry["coverage"].(map[string]any)
	if !ok || coverage == nil {
		return
	}
	compact := map[string]any{}
	for key, value := range coverage {
		switch value.(type) {
		case nil, bool, string, int, int64, uint64, float64, json.Number:
			compact[key] = value
		}
	}
	prefixCount, _ := researchCounter(coverage["prefix_count"])
	hasFamilyCounts := coverage["announced_v4_cidrs"] != nil || coverage["announced_v6_cidrs"] != nil
	if hasFamilyCounts {
		prefixCount = 0
	}
	for _, key := range []string{"announced_v4_cidrs", "announced_v6_cidrs"} {
		if !hasFamilyCounts {
			continue
		}
		if prefixes, ok := researchPrefixList(coverage[key]); ok {
			prefixCount += len(prefixes)
		} else if n, err := researchCounter(coverage[key]); err == nil {
			prefixCount += n
		}
	}
	compact["prefix_count"] = prefixCount
	entry["coverage"] = compact
}

func compactTerminalDecision(entry map[string]any) {
	decision, ok := entry["decision_record"].(map[string]any)
	if !ok || decision == nil {
		return
	}
	strip := map[string]bool{"source_independence": true, "country_signals": true, "ownership_signals": true}
	compact := map[string]any{}
	for key, value := range decision {
		if !strip[key] {
			compact[key] = value
		}
	}
	entry["decision_record"] = compact
}

func compactTerminalEvidence(evidence map[string]any) {
	if evidence == nil {
		return
	}
	// Prefix announcements are handled below. These raw claims duplicate the
	// compact decision summary and can be fetched again at the scheduled recheck.
	for _, key := range []string{"country_signals", "ownership_signals", "source_independence"} {
		delete(evidence, key)
	}
}

// compactResearchStateBytes leaves the live state untouched, including during
// scoped research and dry runs. It also migrates legacy records on the next save.
func compactResearchStateBytes(state map[string]any) ([]byte, error) {
	if state == nil {
		return nil, fmt.Errorf("nil research state")
	}
	out := make(map[string]any, len(state))
	for key, value := range state {
		out[key] = value
	}
	if candidates, ok := state["candidates"].(map[string]any); ok {
		compact := make(map[string]any, len(candidates))
		for key, value := range candidates {
			if entry, ok := value.(map[string]any); ok {
				compact[key] = compactResearchCandidate(entry)
			} else {
				compact[key] = value
			}
		}
		out["candidates"] = compact
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeResearchState(path string, state map[string]any) error {
	if path == "" {
		return fmt.Errorf("output path is required")
	}
	data, err := compactResearchStateBytes(state)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, data, 0o644)
}

func enqueueResearchCandidates(state map[string]any, rows []map[string]any, now time.Time) {
	candidates := state["candidates"].(map[string]any)
	for _, row := range rows {
		asn := row["asn"].(uint32)
		key := strconv.FormatUint(uint64(asn), 10)
		entry, ok := candidates[key].(map[string]any)
		if !ok {
			entry = map[string]any{"asn": asn, "lifecycle_status": "NEW", "first_seen_at": now.UTC().Format(time.RFC3339Nano), "organization": row["organization"], "presumed_group": row["presumed_group"], "recheck_attempts": 0}
			candidates[key] = entry
		}
		if researchText(entry["organization"]) == "" && researchText(row["organization"]) != "" {
			entry["organization"] = row["organization"]
		}
		if researchText(entry["presumed_group"]) == "" && researchText(row["presumed_group"]) != "" {
			entry["presumed_group"] = row["presumed_group"]
		}
		if researchText(entry["registration_country"]) == "" && researchText(row["registration_country"]) != "" {
			entry["registration_country"] = row["registration_country"]
		}
		if mergedCats := researchStrings(entry["priority_categories"], row["priority_categories"]); len(mergedCats) > 0 {
			entry["priority_categories"] = mergedCats
		}
		if incomingRank, err := researchCounter(row["priority_rank"]); err == nil && incomingRank > 0 {
			if existingRank, err := researchCounter(entry["priority_rank"]); err != nil || existingRank == 0 || incomingRank < existingRank {
				entry["priority_rank"] = incomingRank
			}
		}
		entry["evidence_sources"] = researchStrings(entry["evidence_sources"], row["discovery_sources"])
		entry["discovery_reasons"] = researchStrings(entry["discovery_reasons"], row["discovery_reasons"])
		if entry["discovery_source"] == nil && row["discovery_source"] != nil {
			entry["discovery_source"], entry["discovery_reason"] = row["discovery_source"], row["discovery_reason"]
		}
		if row["noisy_pr_suppressed"] == true && row["lifecycle_status"] == "ALREADY_COVERED" && (!ok || entry["lifecycle_status"] == "NEW") {
			entry["lifecycle_status"] = "ALREADY_COVERED"
			entry["monitoring_mode"] = "MONITORING_ONLY"
			entry["pr_eligible"] = false
			entry["noisy_pr_suppressed"] = true
			entry["next_recheck_at"] = researchBackoff(0, now)
			if row["coverage"] != nil {
				entry["coverage"] = row["coverage"]
			}
			if row["discovery_evaluation"] != nil {
				entry["discovery_evaluation"] = row["discovery_evaluation"]
			}
		}
		if row["lifecycle_status"] == "INACTIVE_MONITORING" && (!ok || entry["lifecycle_status"] == "NEW") {
			entry["lifecycle_status"] = "INACTIVE_MONITORING"
			entry["pr_eligible"] = false
			entry["next_recheck_at"] = researchBackoff(0, now)
		}
		if row["admission_mode"] == "classification-only" && entry["admission_mode"] == nil {
			if row["recommended_class"] != nil {
				entry["recommended_class"] = row["recommended_class"]
			}
			entry["admission_mode"] = "classification-only"
			if row["pr_eligible"] != nil {
				entry["pr_eligible"] = row["pr_eligible"]
			}
		}
		entry["automatic_admission"] = false
	}
}

func researchEvidenceFresh(entry map[string]any, now time.Time) bool {
	decision, _ := entry["decision_record"].(map[string]any)
	stamp := decision["fetched_at"]
	if researchText(stamp) == "" {
		stamp = entry["last_researched_at"]
	}
	observed := researchTime(stamp)
	return !observed.IsZero() && !observed.After(now) && !observed.Before(now.AddDate(0, 0, -14))
}

func researchBackoff(attempts int, now time.Time) string {
	days := [...]int{1, 3, 7, 14, 30}
	return now.UTC().AddDate(0, 0, days[min(max(attempts, 0), len(days)-1)]).Format(time.RFC3339Nano)
}

func researchQueue(state map[string]any, now time.Time) ([]uint32, int) {
	type item struct {
		asn      uint32
		priority int
		stamp    time.Time
	}
	items := []item{}
	batches := state["admission_batches"].(map[string]any)
	for key, raw := range state["candidates"].(map[string]any) {
		entry := raw.(map[string]any)
		status := researchText(entry["lifecycle_status"])
		priority, stamp := 2, researchTime(entry["last_researched_at"])
		next := researchTime(entry["next_recheck_at"])
		requested := researchTime(entry["dns_research_requested_at"])
		completed := researchTime(entry["dns_research_completed_at"])
		if !requested.IsZero() && requested.After(completed) {
			if researchTime(entry["dns_research_retry_at"]).After(now) {
				continue
			}
			asn, _ := strconv.ParseUint(key, 10, 32)
			items = append(items, item{uint32(asn), 1, requested})
			continue
		}
		switch status {
		case "ADMITTED", "PUBLICATION_PENDING", "PUBLISHED", "REJECTED_POLICY":
			continue
		case "", "NEW", "RESEARCH_PENDING", "RECHECK_PENDING":
			priority, stamp = 1, researchTime(entry["first_seen_at"])
			country := strings.ToUpper(strings.TrimSpace(researchText(entry["registration_country"])))
			if len(ixpDiscoverySources(entry)) > 0 || (country != "" && !ixpRegionalCountry(country)) {
				priority = 0
			}
		case "PR_PENDING", "PR_CREATED", "CI_PENDING", "CI_FAILED", "MERGE_PENDING", "ADMISSION_PLANNED", "VALIDATION_PENDING", "VALIDATION_FAILED", "BLOCKED_AUTHORIZATION":
			batchID := researchText(entry["admission_batch_id"])
			batch, _ := batches[batchID].(map[string]any)
			if batchID != "" && batch != nil && next.After(now) && researchEvidenceFresh(entry, now) {
				continue
			}
		case "MANUAL_REVIEW":
			if researchEvidenceFresh(entry, now) {
				continue
			}
		default:
			if next.After(now) {
				continue
			}
		}
		asn, _ := strconv.ParseUint(key, 10, 32)
		items = append(items, item{uint32(asn), priority, stamp})
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if !a.stamp.Equal(b.stamp) {
			return a.stamp.Before(b.stamp)
		}
		return a.asn < b.asn
	})
	queue := make([]uint32, len(items))
	for i, item := range items {
		queue[i] = item.asn
	}
	if len(queue) == 0 {
		return queue, 0
	}
	cursor, _ := researchCounter(state["research_cursor"])
	anchor := researchText(state["research_cursor_meta"].(map[string]any)["anchor_id"])
	for i, asn := range queue {
		if anchor == fmt.Sprintf("AS%d", asn) {
			return queue, i
		}
	}
	return queue, cursor % len(queue)
}

// Recalculate coverage for saved observations when release masks become
// available. This does not consume a research slot or change evidence dates.
func refreshImportedCoverage(state map[string]any, masks researchCoverageMasks) (bool, error) {
	if len(masks.Errors) != 0 || masks.RU == nil || masks.Private == nil || masks.Effective == nil || masks.Mandatory == nil || masks.Admission == nil {
		return false, nil
	}
	changed := false
	for _, raw := range state["candidates"].(map[string]any) {
		entry := raw.(map[string]any)
		if len(researchStrings(entry["external_candidate_imports"])) == 0 {
			continue
		}
		old, _ := entry["coverage"].(map[string]any)
		if old["coverage_status"] == "EXACT" && old["dat_sha256"] == masks.DatSHA && old["masks_sha256"] == masks.MaskSHA {
			continue
		}
		evidence, _ := entry["research_evidence"].(map[string]any)
		for _, source := range researchStrings(evidence["sources"]) {
			if source != "ripestat:announced-prefixes" {
				continue
			}
			// Compact states retain complete announcements in active lists only
			// for reviewable candidates. Pruned records need a fresh research
			// observation before coverage can be recomputed for new masks.
			v4raw, v4ok := evidence["ipv4_prefixes"]
			v6raw, v6ok := evidence["ipv6_prefixes"]
			if !v4ok {
				v4raw, v4ok = entry["active_ipv4_prefixes"]
			}
			if !v6ok {
				v6raw, v6ok = entry["active_ipv6_prefixes"]
			}
			if !v4ok || !v6ok {
				break
			}
			v4, err4 := planningDecode[[]string](v4raw)
			v6, err6 := planningDecode[[]string](v6raw)
			if err4 != nil || err6 != nil || v4 == nil || v6 == nil {
				entry["coverage"] = map[string]any{"coverage_status": "INVALID_ANNOUNCEMENTS", "error": "invalid persisted announcement lists"}
				changed = true
				break
			}
			exact, err := computeExactResearchCoverage(v4, v6, masks)
			if err != nil {
				return false, err
			}
			entry["coverage"] = exact
			changed = true
			break
		}
	}
	return changed, nil
}

const asnResearchMaxWorkers = 4

type researchJobResult struct {
	seq      int
	evidence map[string]any
	aborted  bool
}

// Preserve prior findings during incomplete fetches so an outage cannot close
// a quality issue. A complete refresh replaces the previous findings.
func mergeResearchGeofeed(previous, evidence map[string]any) {
	if evidence["geofeed_complete"] == true || previous == nil {
		return
	}
	old, err := planningDecode[[]geofeedForeignPrefix](previous["geofeed_foreign_prefixes"])
	if err != nil || len(old) == 0 {
		return
	}
	current, _ := evidence["geofeed_foreign_prefixes"].([]geofeedForeignPrefix)
	rows := map[geofeedForeignPrefix]bool{}
	for _, row := range append(old, current...) {
		rows[row] = true
	}
	evidence["geofeed_foreign_prefixes"] = sortedGeofeedForeign(rows)
}

func persistResearchGeofeed(entry, evidence map[string]any) {
	foreign, _ := evidence["geofeed_foreign_prefixes"].([]geofeedForeignPrefix)
	stored, _ := entry["research_evidence"].(map[string]any)
	if len(foreign) == 0 {
		if stored != nil {
			delete(stored, "geofeed_foreign_prefixes")
		}
		return
	}
	if stored == nil {
		stored = map[string]any{}
	}
	stored["geofeed_foreign_prefixes"] = foreign
	if evidence["geofeed_complete"] == true || !geofeedRegional(researchText(stored["registration_country"])) {
		stored["registration_country"] = evidence["registration_country"]
	}
	entry["research_evidence"] = stored
}

func runPersistentASNResearch(ctx context.Context, path string, state map[string]any, fetch auditJSONFetcher, limit int, known, guards map[uint32]bool, masks researchCoverageMasks, now time.Time, importedOnly ...bool) (map[string]any, error) {
	return runPersistentASNResearchWithWorkers(ctx, path, state, fetch, limit, 1, known, guards, masks, now, importedOnly...)
}

func runPersistentASNResearchWithWorkers(ctx context.Context, path string, state map[string]any, fetch auditJSONFetcher, limit, maxWorkers int, known, guards map[uint32]bool, masks researchCoverageMasks, now time.Time, importedOnly ...bool) (map[string]any, error) {
	queue, start := researchQueue(state, now)
	entries := state["candidates"].(map[string]any)
	var importedZero []uint32
	{
		// Rotate from the existing cursor before selecting the requested queue.
		onlyImported := len(importedOnly) > 0 && importedOnly[0]
		ordered := append(append([]uint32{}, queue[start:]...), queue[:start]...)
		queue = nil
		for _, asn := range ordered {
			entry := entries[fmt.Sprint(asn)].(map[string]any)
			if (len(researchStrings(entry["external_candidate_imports"])) > 0) == onlyImported {
				queue = append(queue, asn)
			}
		}
		if !onlyImported && len(queue) == 0 {
			for _, asn := range ordered {
				entry := entries[fmt.Sprint(asn)].(map[string]any)
				if len(researchStrings(entry["external_candidate_imports"])) > 0 {
					queue = append(queue, asn)
				}
			}
			queue, importedZero = prioritizeImportedNetNew(queue, entries, masks, now)
		} else if onlyImported {
			queue, importedZero = prioritizeImportedNetNew(queue, entries, masks, now)
			// This is a scheduling disposition only. Preserve the research lifecycle
			// and evidence until the existing manual finalization criteria are met.
		}
		start = 0
	}
	meta := state["research_cursor_meta"].(map[string]any)
	generation, _ := researchCounter(meta["cycle_generation"])
	processed, _ := researchCounter(meta["processed_count"])
	rows := []map[string]any{}
	unavailable := 0

	commit := func(index int, evidence map[string]any) error {
		asn := queue[index]
		entry := entries[strconv.FormatUint(uint64(asn), 10)].(map[string]any)
		requested := researchTime(entry["dns_research_requested_at"])
		dnsPending := !requested.IsZero() && requested.After(researchTime(entry["dns_research_completed_at"]))
		previousEvidence, _ := entry["research_evidence"].(map[string]any)
		mergeResearchGeofeed(previousEvidence, evidence)
		row := map[string]any{"asn": asn, "organization": entry["organization"], "presumed_group": entry["presumed_group"], "discovery_sources": researchStrings(entry["evidence_sources"]), "discovery_reasons": researchStrings(entry["discovery_reasons"]), "automatic_admission": false}
		unavailableEvidence := applyResearchEvidence(row, evidence, known, guards, masks)
		if unavailableEvidence {
			unavailable++
		}
		if dnsPending {
			confirmations := confirmRoutingObservations(asn, entry, row, masks, requested)
			row["routing_confirmations"] = confirmations
			results, _ := entry["dns_research_results"].(map[string]any)
			if results == nil {
				results = map[string]any{}
			}
			row["dns_research_requested_at"] = requested.UTC().Format(time.RFC3339Nano)
			results[now.UTC().Format(time.RFC3339Nano)] = row
			entry["dns_research_results"] = results
			pending := pendingRoutingObservations(asn, entry, masks, requested)
			if unavailableEvidence || pending < 0 || len(confirmations) < pending {
				entry["dns_research_retry_at"] = now.UTC().Add(time.Hour).Format(time.RFC3339Nano)
			} else {
				entry["dns_research_completed_at"] = requested.UTC().Format(time.RFC3339Nano)
				entry["dns_research_retry_at"] = ""
			}
		}
		previous := researchText(entry["fingerprint"])
		attempts, _ := researchCounter(entry["recheck_attempts"])
		transientRetries, _ := researchCounter(entry["transient_retry_count"])
		// A DNS-triggered investigation is advisory. Existing lifecycle and
		// batch state must not be replaced by its ASN-level verdict.
		protected := dnsPending && entry["lifecycle_status"] != nil && entry["lifecycle_status"] != "" && entry["lifecycle_status"] != "NEW"
		if !protected {
			entry["next_recheck_at"] = ""
		}
		isTransient := unavailableEvidence || row["lifecycle_status"] == "SOURCE_UNAVAILABLE"
		if isTransient {
			transientRetries++
			entry["transient_retry_count"] = transientRetries
			if transientRetries >= MaxTransientResearchRetries {
				entry["retry_exhausted"] = true
				if !protected {
					entry["next_recheck_at"] = now.UTC().AddDate(0, 0, 7).Format(time.RFC3339Nano)
				}
			} else {
				entry["retry_exhausted"] = false
				if !protected {
					entry["next_recheck_at"] = researchBackoff(transientRetries-1, now)
				}
			}
		} else {
			entry["transient_retry_count"] = 0
			delete(entry, "retry_exhausted")
		}
		switch row["lifecycle_status"] {
		case "EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING", "SOURCE_UNAVAILABLE", "INACTIVE_MONITORING", "VALIDATION_FAILED":
			if !protected && !isTransient {
				entry["next_recheck_at"] = researchBackoff(attempts, now)
			}
			attempts++
		}
		if !protected {
			delete(entry, "confirmed_ipv6_subprefixes")
			delete(entry, "foreign_ipv6_more_specifics")
			for k, v := range row {
				if k != "research_evidence" || len(researchStrings(entry["external_candidate_imports"])) > 0 {
					entry[k] = v
				}
			}
			if len(researchStrings(entry["external_candidate_imports"])) == 0 {
				persistResearchGeofeed(entry, evidence)
			}
		}
		if !protected {
			entry["last_researched_at"] = now.UTC().Format(time.RFC3339Nano)
			entry["recheck_attempts"] = attempts
		}
		row["dedup_status"] = "NEW"
		if previous != "" {
			row["dedup_status"] = "CHANGED"
			if previous == row["fingerprint"] {
				row["dedup_status"] = "UNCHANGED"
			}
		}
		row["manual_review_required"] = true
		rows = append(rows, row)
		next := (index + 1) % len(queue)
		if next == 0 {
			generation++
		}
		processed++
		state["research_cursor"] = next
		state["research_cursor_meta"] = map[string]any{"cycle_generation": generation, "index": next, "anchor_id": fmt.Sprintf("AS%d", queue[next]), "processed_count": processed, "total_units": len(queue), "updated_at": now.UTC().Format(time.RFC3339Nano), "state_version": state["state_version"]}
		return saveResearchProgress(path, state, now)
	}

	batchLen := min(limit, len(queue))
	workers := min(max(maxWorkers, 1), asnResearchMaxWorkers)
	if batchLen > 0 && ctx.Err() == nil {
		if workers == 1 || batchLen == 1 {
			for i := 0; i < batchLen; i++ {
				if ctx.Err() != nil {
					break
				}
				index := (start + i) % len(queue)
				evidence := researchASN(ctx, queue[index], fetch, guards)
				if ctx.Err() != nil {
					break // An interrupted collection does not consume its queue position.
				}
				if err := commit(index, evidence); err != nil {
					return nil, err
				}
			}
		} else {
			workers = min(workers, batchLen)
			workerCtx, cancelWorkers := context.WithCancel(ctx)
			jobs := make(chan int)
			results := make(chan researchJobResult, workers)
			go func() {
				defer close(jobs)
				for seq := 0; seq < batchLen; seq++ {
					select {
					case jobs <- seq:
					case <-workerCtx.Done():
						return
					}
				}
			}()
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for seq := range jobs {
						if workerCtx.Err() != nil {
							return
						}
						index := (start + seq) % len(queue)
						evidence := researchASN(workerCtx, queue[index], fetch, guards)
						aborted := workerCtx.Err() != nil
						results <- researchJobResult{seq: seq, evidence: evidence, aborted: aborted}
						if aborted {
							return
						}
					}
				}()
			}
			go func() {
				wg.Wait()
				close(results)
			}()
			defer func() {
				cancelWorkers()
				for range results {
				}
			}()

			pending := make(map[int]researchJobResult)
			nextSeq := 0
			stop := false
			for !stop && nextSeq < batchLen {
				res, ok := <-results
				if !ok {
					break
				}
				pending[res.seq] = res
				for nextSeq < batchLen {
					ready, ok := pending[nextSeq]
					if !ok {
						break
					}
					delete(pending, nextSeq)
					if ready.aborted || ctx.Err() != nil {
						stop = true
						cancelWorkers()
						break // Discard speculative results beyond the committed ordered prefix.
					}
					index := (start + nextSeq) % len(queue)
					if err := commit(index, ready.evidence); err != nil {
						return nil, err
					}
					nextSeq++
				}
			}
		}
	}
	status := "COLLECTED"
	switch {
	case limit == 0:
		status = "SKIPPED"
	case ctx.Err() != nil:
		status = "PARTIAL_BUDGET"
	case len(rows) < len(queue):
		status = "PARTIAL_LIMIT"
	case unavailable > 0:
		status = "PARTIAL_SOURCE_UNAVAILABLE"
	}
	return map[string]any{"status": status, "total_candidates": len(queue), "queued_total": len(entries), "collected": len(rows), "mandatory_source_unavailable": unavailable, "limit": limit, "coverage_input_errors": masks.Errors, "dat_sha256": masks.DatSHA, "automatic_admission": false, "candidates": rows, "imported_zero_gain": importedZero, "research_cursor": state["research_cursor"], "research_cursor_meta": state["research_cursor_meta"]}, nil
}
