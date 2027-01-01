package asn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	maintstate "github.com/SpeedeMiner/Geoip-ru-server/internal/maint/state"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const findingsRules = "v42-findings-v2"
const findingsSchema = "v42-findings-state-v1"

var findingStatuses = map[string]bool{
	"NEW": true, "RESEARCH_PENDING": true, "INVESTIGATING": true,
	"CONFIRMED": true, "EXPECTED": true, "RESOLVED": true,
	"RECHECK_PENDING": true, "SOURCE_UNAVAILABLE": true,
	"EVIDENCE_INSUFFICIENT": true, "POLICY_VIOLATION": true,
}

func findingKey(subject, kind string) string { return subject + ":" + kind }

// Match Python json.dumps(sort_keys=True), including ASCII escaping and spaces.
func findingFingerprint(value any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// All callers pass JSON-compatible values.
	if err := enc.Encode(value); err != nil {
		panic(err)
	}
	var out strings.Builder
	inString, escaped := false, false
	for _, c := range strings.TrimSuffix(buf.String(), "\n") {
		switch {
		case escaped:
			out.WriteRune(c)
			escaped = false
		case inString && c == '\\':
			out.WriteRune(c)
			escaped = true
		case c == '"':
			out.WriteRune(c)
			inString = !inString
		case c >= 0x7f && c <= 0xffff:
			fmt.Fprintf(&out, "\\u%04x", c)
		case c > 0xffff:
			hi, lo := utf16.EncodeRune(c)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
		default:
			out.WriteRune(c)
			if !inString && (c == ':' || c == ',') {
				out.WriteByte(' ')
			}
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(out.String())))[:16]
}

func computeFindingFingerprint(subject, kind, class, note, evidence, holder string, prefixes []string, hard, policy, dat string, origins []uint32) string {
	prefixes = append([]string{}, prefixes...)
	sort.Strings(prefixes)
	unique := map[uint32]bool{}
	for _, asn := range origins {
		unique[asn] = true
	}
	origins = []uint32{}
	for asn := range unique {
		origins = append(origins, asn)
	}
	sort.Slice(origins, func(i, j int) bool { return origins[i] < origins[j] })
	return findingFingerprint(map[string]any{
		"subject": subject, "type": kind, "policy_class": class, "policy_note": note,
		"evidence": evidence, "prefixes": prefixes, "holder": holder,
		"hard_exclusions_fingerprint": hard, "production_policy_fingerprint": policy,
		"dat_coverage_fingerprint": dat, "origin_asns": origins, "rules_version": findingsRules,
	})
}

func findingPolicyFingerprint(asn uint32, class, note string, byoip, guard bool, overrides []string) string {
	overrides = append([]string{}, overrides...)
	sort.Strings(overrides)
	return findingFingerprint(map[string]any{
		"asn": asn, "policy_class": class, "policy_note": note, "is_byoip": byoip,
		"is_global_guard_asn": guard, "static_overrides": overrides,
	})
}

func findingHardFingerprint(prefixes []string, layers map[string][]netip.Prefix) string {
	if len(prefixes) == 0 {
		return ""
	}
	hits := map[string]bool{}
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		for cat, nets := range layers {
			for _, n := range nets {
				if p.Overlaps(n) {
					hits[cat+":"+n.String()] = true
				}
			}
		}
	}
	return findingFingerprint(append([]string{}, sortedKeys(hits)...))
}

func findingDATFingerprint(snap *asnSnapshot, masks researchCoverageMasks) string {
	if snap == nil || masks.RU == nil {
		return ""
	}
	ann, err := asnSnapshotSpace(snap)
	if err != nil {
		return ""
	}
	cov := ann.Intersect(*masks.RU)
	// Pinned Python reads the absent hard_excluded_v4_ips field (default 0).
	// Hard overlap provenance is independently part of the outer fingerprint.
	return findingFingerprint(map[string]any{"v4_cov": json.Number(cov.V4.Count()), "v6_cov": cov.V6.Count(), "hard_v4": 0})
}

func loadFindingsProgress(path string) (map[string]any, error) {
	state, err := readJSONMap(path)
	if os.IsNotExist(err) {
		return map[string]any{"schema": findingsSchema, "rules_version": findingsRules, "state_version": 0,
			"findings": map[string]any{}, "corrective_actions": map[string]any{}, "incidents": []any{}}, nil
	}
	if err != nil {
		return nil, err
	}
	store, ok := state["findings"].(map[string]any)
	actions, actionsOK := state["corrective_actions"].(map[string]any)
	incidents, incidentsOK := state["incidents"].([]any)
	if state["schema"] != findingsSchema || !ok || !actionsOK || !incidentsOK {
		return nil, fmt.Errorf("invalid findings state")
	}
	if state["state_version"] == nil {
		return nil, fmt.Errorf("missing findings state_version")
	}
	if _, err := researchCounter(state["state_version"]); err != nil {
		return nil, err
	}
	for key, raw := range store {
		entry, ok := raw.(map[string]any)
		if !ok || entry == nil {
			return nil, fmt.Errorf("invalid finding %q", key)
		}
		asn, err := strconv.ParseUint(fmt.Sprint(entry["asn"]), 10, 32)
		subject, kind := researchText(entry["subject"]), researchText(entry["type"])
		if err != nil || asn == 0 || subject != fmt.Sprintf("AS%d", asn) || kind == "" ||
			entry["key"] != key || key != findingKey(subject, kind) || !findingStatuses[researchText(entry["status"])] {
			return nil, fmt.Errorf("invalid finding identity or status %q", key)
		}
		for _, field := range []string{"first_seen", "last_seen", "last_researched", "next_recheck"} {
			v, ok := entry[field].(string)
			if !ok || (v == "" && (field == "first_seen" || field == "last_seen")) || (v != "" && researchTime(v).IsZero()) {
				return nil, fmt.Errorf("invalid finding timestamp %s: %q", field, key)
			}
		}
		if researchTime(entry["last_seen"]).Before(researchTime(entry["first_seen"])) {
			return nil, fmt.Errorf("invalid finding observation order %q", key)
		}
		if entry["attempts"] == nil {
			return nil, fmt.Errorf("missing findings attempts %q", key)
		}
		if _, err := researchCounter(entry["attempts"]); err != nil {
			return nil, err
		}
		if fp := researchText(entry["fingerprint"]); len(fp) != 16 {
			return nil, fmt.Errorf("invalid finding fingerprint %q", key)
		} else if _, err := strconv.ParseUint(fp, 16, 64); err != nil {
			return nil, fmt.Errorf("invalid finding fingerprint %q", key)
		}
		if raw, exists := entry["history"]; exists {
			history, ok := raw.([]any)
			if !ok {
				return nil, fmt.Errorf("invalid finding history %q", key)
			}
			for _, item := range history {
				if _, ok := item.(map[string]any); !ok {
					return nil, fmt.Errorf("invalid finding history entry %q", key)
				}
			}
		}
	}
	for key, raw := range actions {
		entry, ok := raw.(map[string]any)
		if !ok || entry == nil || entry["key"] != key || researchText(entry["status"]) == "" {
			return nil, fmt.Errorf("invalid finding action %q", key)
		}
	}
	for _, raw := range incidents {
		if _, ok := raw.(map[string]any); !ok {
			return nil, fmt.Errorf("invalid finding incident")
		}
	}
	return state, nil
}

func findingISO(now time.Time) string { return now.UTC().Format("2006-01-02T15:04:05.999999999+00:00") }

// pruneFindings removes only old closed findings. Older state files record the
// closure or evaluation time in last_researched instead of updated_at/resolved_at.
func pruneFindings(state map[string]any, now time.Time) {
	maintstate.PruneFindings(state, now)
}

func findingHistory(entry map[string]any, now time.Time) {
	history, _ := entry["history"].([]any)
	record := map[string]any{"changed_at": findingISO(now)}
	for _, key := range []string{"status", "fingerprint", "policy_fingerprint", "evidence", "resolution", "last_seen", "last_researched", "sub_status", "next_recheck", "attempts", "evidence_fingerprint", "evidence_snapshot"} {
		if v, ok := entry[key]; ok {
			record[key] = v
		}
	}
	entry["history"] = append(history, record)
}

type findingResult struct {
	status, sub, severity, action, resolution string
	days                                      int
	evidence                                  map[string]any
}

func applyFindingResult(state, entry map[string]any, result findingResult, now time.Time) {
	findingHistory(entry, now)
	if result.status == "INVESTIGATING" {
		result.status = "RECHECK_PENDING"
	}
	entry["status"], entry["sub_status"], entry["severity"] = result.status, result.sub, result.severity
	entry["resolution"], entry["recommended_action"] = result.resolution, result.action
	entry["last_researched"], entry["rules_version"] = findingISO(now), findingsRules
	n, _ := researchCounter(entry["attempts"])
	entry["attempts"] = n + 1
	entry["next_recheck"] = ""
	if result.status != "RESOLVED" {
		if result.days <= 0 {
			result.days = 30
		}
		entry["next_recheck"] = findingISO(now.AddDate(0, 0, result.days))
	}
	if result.evidence != nil {
		entry["evidence_snapshot"] = result.evidence
		entry["evidence_fingerprint"] = findingFingerprint(result.evidence)
	}
	entry["automatic_admission"], entry["decision"] = false, "MANUAL_REVIEW"
	actions := state["corrective_actions"].(map[string]any)
	key := researchText(entry["key"])
	if result.status == "POLICY_VIOLATION" || (result.status == "CONFIRMED" && result.action != "" && result.action != "NONE" && result.action != "PERIODIC_RECHECK") {
		prev, _ := actions[key].(map[string]any)
		actionStatus := "PENDING_PR"
		pr := entry["pr_number"]
		if prev["pr_number"] != nil {
			if pr == nil {
				pr = prev["pr_number"]
			}
			actionStatus = researchText(prev["status"])
		}
		gate := "NONE"
		if result.status == "POLICY_VIOLATION" {
			gate = "BLOCK_NEW_PUBLICATION"
		}
		// These are advisory planning records only. No gate or PR writer consumes them here.
		actions[key] = map[string]any{"key": key, "asn": entry["asn"], "subject": entry["subject"], "type": entry["type"],
			"status": actionStatus, "recommended_action": result.action, "publish_gate": gate,
			"preserve_published_release": true, "auto_delete_release": false, "pr_number": pr, "updated_at": findingISO(now), "decision": "MANUAL_REVIEW"}
		entry["corrective_action_status"] = actionStatus
		if result.status == "POLICY_VIOLATION" {
			incidents := state["incidents"].([]any)
			incident := map[string]any{"key": key, "asn": entry["asn"], "subject": entry["subject"], "type": entry["type"], "fingerprint": entry["fingerprint"], "detected_at": findingISO(now), "publish_gate": gate, "preserve_published_release": true, "auto_delete_release": false, "decision": "MANUAL_REVIEW"}
			duplicate := false
			for _, raw := range incidents {
				old := raw.(map[string]any)
				duplicate = duplicate || (old["key"] == key && old["fingerprint"] == entry["fingerprint"] && old["detected_at"] == findingISO(now))
			}
			if !duplicate {
				state["incidents"] = append(incidents, incident)
			}
		}
	} else if result.status == "EXPECTED" || result.status == "RESOLVED" {
		cancelFindingAction(state, entry, now)
		if result.status == "EXPECTED" {
			entry["corrective_action_status"] = "MONITORING_ONLY"
		}
	} else if result.action == "PERIODIC_RECHECK" || result.action == "NONE" {
		actions := state["corrective_actions"].(map[string]any)
		action, _ := actions[researchText(entry["key"])].(map[string]any)
		hasOpenPR := action != nil && action["pr_number"] != nil
		if !cancelPendingFindingAction(state, entry, now) && !hasOpenPR {
			if result.action == "PERIODIC_RECHECK" {
				entry["corrective_action_status"] = "MONITORING_ONLY"
			} else if entry["corrective_action_status"] == nil {
				entry["corrective_action_status"] = "NONE"
			}
		}
	} else if entry["corrective_action_status"] == nil {
		entry["corrective_action_status"] = "NONE"
	}
}

func cancelPendingFindingAction(state, entry map[string]any, now time.Time) bool {
	actions := state["corrective_actions"].(map[string]any)
	action, ok := actions[researchText(entry["key"])].(map[string]any)
	if !ok || action["status"] != "PENDING_PR" || action["pr_number"] != nil {
		return false
	}
	action["status"], action["updated_at"] = "CANCELLED_RESOLVED", findingISO(now)
	entry["corrective_action_status"] = "CANCELLED_RESOLVED"
	return true
}

func cancelFindingAction(state, entry map[string]any, now time.Time) {
	actions := state["corrective_actions"].(map[string]any)
	if action, ok := actions[researchText(entry["key"])].(map[string]any); ok && action["status"] != "MERGED" && action["status"] != "CANCELLED_RESOLVED" {
		action["status"], action["updated_at"] = "CANCELLED_RESOLVED", findingISO(now)
	}
	entry["corrective_action_status"] = "NONE"
}

func dueFinding(entry map[string]any, now time.Time) bool {
	return entry["status"] != "RESOLVED" && (entry["status"] == "INVESTIGATING" || researchText(entry["next_recheck"]) == "" || !researchTime(entry["next_recheck"]).After(now))
}

type findingObservation struct {
	row                asnMonitorRow
	evidence           string
	risk               string
	note               string
	guard              bool
	prevHolder         string
	now                time.Time
	independentRouting *IndependentRoutingStatus
	moasPrefix         string
	moasPrefixes       []string
	moasIncomplete     bool
	moasOrigins        []uint32
	groups             map[uint32]string
	guards             map[uint32]bool
}

func snapshotIndependentFamilies(snap *asnSnapshot) []string {
	if snap == nil {
		return nil
	}
	fams := map[string]bool{}
	for _, src := range snap.Sources {
		if _, _, fam, _, _ := researchSourceSpec(src); fam != "" {
			fams[fam] = true
		}
	}
	if len(fams) == 0 {
		if strings.TrimSpace(snap.Holder) != "" {
			fams["RIR_REGISTRATION"] = true
		}
		if snap.Announced || len(snap.IPv4)+len(snap.IPv6) > 0 {
			fams["BGP_ROUTING"] = true
		}
	}
	return sortedKeys(fams)
}

func findingUnannouncedDays(entry map[string]any, now time.Time) int {
	if entry == nil {
		return 0
	}
	firstSeen := researchTime(entry["first_seen"])
	if firstSeen.IsZero() {
		return 0
	}
	ref := now
	if ref.IsZero() {
		ref = researchTime(entry["last_seen"])
	}
	if ref.IsZero() || ref.Before(firstSeen) {
		return 0
	}
	return int(ref.Sub(firstSeen).Hours() / 24)
}

// Reconciliation uses verified monitor evidence only. Deep investigations and
// distributed state/PR writers are separate stages.
func investigateObservedFinding(kind string, obs findingObservation, entry map[string]any, masks researchCoverageMasks, layers findingLayers) findingResult {
	row := obs.row
	result := findingResult{status: "RECHECK_PENDING", sub: "UNCLASSIFIED_FINDING", severity: obs.risk, action: "MANUAL_REVIEW_FINDING", resolution: obs.evidence, days: 7,
		evidence: map[string]any{"asn": row.ASN, "policy_class": row.PolicyClass, "type": kind}}
	if kind != "GLOBAL_GUARD_OVERLAP" && (row.Status == "SOURCE_UNAVAILABLE" || row.Status == "UNKNOWN" || row.Snapshot == nil) {
		result.status, result.sub, result.severity, result.action, result.days = "SOURCE_UNAVAILABLE", "SOURCE_UNAVAILABLE", "UNKNOWN", "RETRY_WHEN_SOURCE_AVAILABLE", 1
		return result
	}
	switch kind {
	case "GLOBAL_GUARD_OVERLAP":
		result.status, result.sub, result.severity, result.action, result.days = "POLICY_VIOLATION", "GLOBAL_GUARD_VIOLATION", "HIGH", "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP", 1
	case "HARD_EXCLUSION_OVERLAP":
		return investigateFindingOverlap(obs, masks, layers)
	case "BGP_ANNOUNCEMENTS_DISAPPEARED":
		if row.Snapshot.Announced {
			result.status, result.sub, result.action, result.days = "EVIDENCE_INSUFFICIENT", "EVIDENCE_INSUFFICIENT", "MANUAL_REVIEW_FINDING", 1
			return result
		}
		n, _ := researchCounter(entry["attempts"])
		result.days = []int{1, 7, 30, 90}[min(n, 3)]
		result.sub, result.action, result.severity = "INACTIVE_MONITORING", "RETAIN_REGISTRY_AND_RECHECK", "MEDIUM"
		if n == 0 {
			result.sub = "TEMPORARILY_UNOBSERVED"
		}
		result.evidence["holder"] = row.Snapshot.Holder
		result.evidence["unannounced_days"] = findingUnannouncedDays(entry, obs.now)
		if obs.independentRouting != nil {
			result.evidence["independent_routing"] = map[string]any{
				"source_status":    obs.independentRouting.SourceStatus,
				"active":           obs.independentRouting.Active,
				"v4_prefixes":      obs.independentRouting.V4Prefixes,
				"v6_prefixes":      obs.independentRouting.V6Prefixes,
				"ris_peers_seeing": obs.independentRouting.RISPeersSeeing,
			}
		}
	case "NEW_PREFIXES_DETECTED":
		result.status, result.sub, result.action, result.days = "CONFIRMED", "PREFIXES_RECORDED", "REVIEW_NEW_PREFIX_COVERAGE", 14
		if coverage, err := computeExactResearchCoverage(row.Snapshot.IPv4, row.Snapshot.IPv6, masks); err == nil {
			result.evidence["coverage"] = coverage
			if coverage["coverage_status"] == "EXACT" && fmt.Sprint(coverage["uncovered_v4_ips"]) == "0" && fmt.Sprint(coverage["uncovered_v6_ips"]) == "0" {
				result.status, result.sub, result.action, result.days = "EXPECTED", "COVERED_IN_DAT", "PERIODIC_RECHECK", 14
			}
		}
	case "OWNER_CHANGED":
		result.status, result.sub, result.severity, result.action = "CONFIRMED", "OWNERSHIP_CHANGE_OBSERVED", "HIGH", "CREATE_CORRECTIVE_PLAN_OWNERSHIP_CHANGE"
		prevHolder := strings.TrimSpace(obs.prevHolder)
		curHolder := strings.TrimSpace(row.Snapshot.Holder)
		if prevHolder == "" || curHolder == "" {
			if before, after, ok := strings.Cut(obs.evidence, " -> "); ok {
				if prevHolder == "" {
					prevHolder = strings.TrimSpace(before)
				}
				if curHolder == "" {
					curHolder = strings.TrimSpace(after)
				}
			}
		}
		if prevHolder != "" {
			result.evidence["prev_holder"] = prevHolder
		}
		if curHolder != "" {
			result.evidence["cur_holder"] = curHolder
		}
		if fams := snapshotIndependentFamilies(row.Snapshot); len(fams) > 0 {
			result.evidence["independent_families"] = fams
		}
	case "MOAS_OR_ORIGIN_CHANGE", "ANOMALOUS_ROUTE_SPIKE":
		result.status, result.sub, result.action = "CONFIRMED", "ROUTING_ANOMALY_CONFIRMED", "REVIEW_ROUTING_ANOMALY"
		if kind == "MOAS_OR_ORIGIN_CHANGE" {
			result.severity = "HIGH"
			result.action = "PERIODIC_RECHECK"
			result.evidence["prefix"] = obs.moasPrefix
			result.evidence["prefixes"] = obs.moasPrefixes
			result.evidence["observed_origins"] = obs.moasOrigins
			if sameCorporateOrigins(row.ASN, obs.moasOrigins, obs.groups, obs.guards) {
				result.status, result.sub, result.severity, result.days = "EXPECTED", "SAME_CORPORATE_GROUP_MOAS", "INFO", 30
			}
			if obs.moasIncomplete {
				result.status, result.sub, result.severity, result.action, result.days = "RECHECK_PENDING", "MULTIPLE_PREFIXES_REQUIRE_RECHECK", "HIGH", "RETRY_WHEN_SOURCE_AVAILABLE", 1
			}
		}
	case "COUNTRY_CHANGED_SIGNAL":
		result.sub, result.action, result.days = "COUNTRY_SIGNAL_RECHECK", "VERIFY_REGIONAL_AFFILIATION", 14
	case "POSSIBLE_MIXED_HOSTING":
		n, _ := researchCounter(entry["attempts"])
		result.status, result.sub, result.action, result.days = "EVIDENCE_INSUFFICIENT", "EVIDENCE_INSUFFICIENT", "MANUAL_REVIEW_FINDING", []int{1, 7, 30, 90}[min(n, 3)]
		if strings.TrimSpace(row.Snapshot.Holder) != "" {
			result.evidence["holder"] = strings.TrimSpace(row.Snapshot.Holder)
		}
		if strings.TrimSpace(row.Group) != "" {
			result.evidence["group_name"] = strings.TrimSpace(row.Group)
		}
		if fams := snapshotIndependentFamilies(row.Snapshot); len(fams) > 0 {
			result.evidence["independent_families"] = fams
		}
	}
	return result
}

func verifiedFindingAbsence(kind string, row asnMonitorRow, prev *asnSnapshot, masks researchCoverageMasks, layers findingLayers, guard bool, entry map[string]any) bool {
	if row.Snapshot == nil || (row.Status != "PASS" && row.Status != "REVIEW_REQUIRED") {
		return false
	}
	for _, f := range row.Findings {
		if f["type"] == kind || f["signal_kind"] == "SOURCE_UNAVAILABLE" {
			return false
		}
	}
	switch kind {
	case "HARD_EXCLUSION_OVERLAP":
		ann, err := asnSnapshotSpace(row.Snapshot)
		return err == nil && layers.ready && masks.RU != nil && ann.Intersect(layers.all).IsEmpty()
	case "BGP_ANNOUNCEMENTS_DISAPPEARED":
		return row.Snapshot.Announced && len(row.Snapshot.IPv4)+len(row.Snapshot.IPv6) > 0
	case "GLOBAL_GUARD_OVERLAP":
		return !guard
	case "OWNER_CHANGED":
		return row.Delta != nil && prev != nil && prev.Holder != "" && row.Snapshot.Holder != ""
	case "COUNTRY_CHANGED_SIGNAL":
		return row.Delta != nil && prev != nil && prev.Country != "" && row.Snapshot.Country != ""
	case "NEW_PREFIXES_DETECTED", "ANOMALOUS_ROUTE_SPIKE":
		return row.Delta != nil && prev != nil
	case "MOAS_OR_ORIGIN_CHANGE":
		if snapshot, ok := entry["evidence_snapshot"].(map[string]any); ok {
			switch prefixes := snapshot["prefixes"].(type) {
			case []string:
				if len(prefixes) > 1 {
					return false
				}
			case []any:
				if len(prefixes) > 1 {
					return false
				}
			}
		}
		prefix := moasFindingPrefix(entry)
		return prefix != "" && row.MOASChecked[prefix]
	default:
		// A missing heuristic or unqueried MOAS sample is not negative evidence.
		return false
	}
}

func reconcileFindings(ctx context.Context, path string, state, monitoring map[string]any, targets []asnMonitorTarget, guards map[uint32]bool, previous map[uint32]*asnSnapshot, masks researchCoverageMasks, layers findingLayers, maxInvestigate int, now time.Time) (map[string]any, error) {
	store := state["findings"].(map[string]any)
	before, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	persist := func() error {
		after, err := json.Marshal(state)
		if err != nil || bytes.Equal(before, after) {
			return err
		}
		version, _ := researchCounter(state["state_version"])
		state["state_version"], state["updated_at"] = version+1, findingISO(now)
		if path != "" { // Evaluation without persistence (dry run).
			if err := writeJSON(path, state); err != nil {
				return err
			}
		}
		before, err = json.Marshal(state)
		return err
	}
	state["rules_version"], state["automatic_admission"], state["decision"] = findingsRules, false, "MANUAL_REVIEW"
	rows, ok := monitoring["monitored_asns"].([]asnMonitorRow)
	if !ok {
		return nil, fmt.Errorf("invalid findings monitoring rows")
	}
	pruneFindings(state, now)
	notes := map[uint32]string{}
	for _, t := range targets {
		if t.layer == "CORPORATE" {
			notes[t.asn] = t.note
		}
	}
	bySubject := map[string][]asnMonitorRow{}
	observed := map[string]findingObservation{}
	full := (monitoring["status"] == "PASS" || monitoring["status"] == "REVIEW_REQUIRED") && len(rows) == len(targets)
	for _, row := range rows {
		subject := fmt.Sprintf("AS%d", row.ASN)
		bySubject[subject] = append(bySubject[subject], row)
		if row.Snapshot == nil || (row.Status != "PASS" && row.Status != "REVIEW_REQUIRED") {
			full = false
		}
		findings := row.Findings
		// A previously observed hard overlap can outlive the effective-mask
		// signal (for example, an external exclusion became protected).
		// Re-evaluate it from the bound layer inputs rather than treating it
		// as absent or leaving its policy/coverage fingerprint stale.
		hardKey := findingKey(subject, "HARD_EXCLUSION_OVERLAP")
		if layers.ready && row.Snapshot != nil && masks.RU != nil && masks.Mandatory != nil && masks.Private != nil {
			ann, err := asnSnapshotSpace(row.Snapshot)
			if err == nil {
				_, tracked := store[hardKey]
				leak := ann.Intersect(*masks.RU).Intersect(masks.Mandatory.Union(*masks.Private))
				if (tracked && !ann.Intersect(layers.all).IsEmpty()) || !leak.IsEmpty() {
					seenHard := false
					for _, f := range findings {
						seenHard = seenHard || f["type"] == "HARD_EXCLUSION_OVERLAP"
					}
					if !seenHard {
						evidence := "Observed announcements intersect categorized exclusions"
						if tracked {
							evidence = researchText(store[hardKey].(map[string]any)["evidence"])
						}
						findings = append(append([]map[string]string{}, findings...), map[string]string{"type": "HARD_EXCLUSION_OVERLAP", "risk": "MEDIUM", "evidence": evidence})
					}
				}
			}
		}
		for _, f := range findings {
			if f["signal_kind"] == "SOURCE_UNAVAILABLE" {
				full = false
			}
			kind := f["type"]
			if kind == "" || kind == "SOURCE_UNAVAILABLE" || kind == "BASELINE_UNAVAILABLE" {
				continue
			}
			key := findingKey(subject, kind)
			prevHolder := ""
			if prevSnap := previous[row.ASN]; prevSnap != nil {
				prevHolder = prevSnap.Holder
			}
			obs := findingObservation{row: row, evidence: f["evidence"], risk: f["risk"], note: notes[row.ASN], guard: guards[row.ASN], prevHolder: prevHolder, now: now, moasPrefix: f["prefix"], groups: corporateGroups(targets), guards: guards}
			if kind == "MOAS_OR_ORIGIN_CHANGE" {
				_ = json.Unmarshal([]byte(f["observed_origins"]), &obs.moasOrigins)
				obs.moasPrefixes = []string{obs.moasPrefix}
			}
			if obs.risk == "" {
				obs.risk = "MEDIUM"
			}
			old, exists := observed[key]
			if exists && kind == "MOAS_OR_ORIGIN_CHANGE" {
				obs.moasPrefixes = append(append([]string{}, old.moasPrefixes...), obs.moasPrefix)
				old.moasPrefixes = obs.moasPrefixes
				observed[key] = old
			}
			// Multiple policy layers or repeated signals must not consume attempts.
			if !exists || (kind == "MOAS_OR_ORIGIN_CHANGE" && old.risk != "HIGH" && obs.risk == "HIGH") ||
				((kind != "MOAS_OR_ORIGIN_CHANGE" || old.risk == obs.risk) && ((old.row.Snapshot == nil && row.Snapshot != nil) ||
					((old.row.Snapshot == nil) == (row.Snapshot == nil) && obs.row.Layer+":"+obs.evidence < old.row.Layer+":"+old.evidence))) {
				observed[key] = obs
			}
		}
	}
	for _, raw := range store {
		entry := raw.(map[string]any)
		if entry["status"] == "INVESTIGATING" {
			findingHistory(entry, now)
			entry["status"], entry["next_recheck"], entry["recommended_action"] = "RECHECK_PENDING", findingISO(now), "RETRY_AFTER_INTERRUPTED_RUN"
		}
	}
	keys := make([]string, 0, len(observed))
	for key := range observed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	newCount, changed, investigated := 0, 0, 0
	for _, key := range keys {
		obs := observed[key]
		row := obs.row
		subject := fmt.Sprintf("AS%d", row.ASN)
		kind := strings.TrimPrefix(key, subject+":")
		entry, exists := store[key].(map[string]any)
		prefixes, holder := []string{}, ""
		if row.Snapshot != nil {
			prefixes = append(prefixes, row.Snapshot.IPv4...)
			prefixes = append(prefixes, row.Snapshot.IPv6...)
			holder = row.Snapshot.Holder
		}
		pol := findingPolicyFingerprint(row.ASN, row.PolicyClass, obs.note, false, obs.guard, nil)
		hard := findingHardFingerprint(prefixes, layers.prefixes)
		dat := findingDATFingerprint(row.Snapshot, masks)
		fp := computeFindingFingerprint(subject, kind, row.PolicyClass, obs.note, obs.evidence, holder, prefixes, hard, pol, dat, nil)
		if !exists {
			newCount++
			entry = map[string]any{"key": key, "asn": row.ASN, "subject": subject, "type": kind, "first_seen": findingISO(now),
				"last_seen": findingISO(now), "last_researched": "", "severity": obs.risk, "evidence": obs.evidence,
				"fingerprint": fp, "policy_fingerprint": pol, "rules_version": findingsRules, "resolution": "", "recommended_action": "INVESTIGATE_FINDING",
				"status": "RESEARCH_PENDING", "next_recheck": findingISO(now), "attempts": 0, "pr_number": nil, "corrective_action_status": "NONE"}
			store[key] = entry
		} else {
			if kind == "MOAS_OR_ORIGIN_CHANGE" {
				// A later sample must not discard a previously tracked conflict.
				// Recheck the union before classifying an incomplete sample.
				tracked := moasFindingPrefixes(entry)
				seen := map[string]bool{}
				for _, prefix := range obs.moasPrefixes {
					seen[prefix] = true
				}
				for _, prefix := range tracked {
					if !seen[prefix] {
						obs.moasPrefixes = append(obs.moasPrefixes, prefix)
						obs.moasIncomplete = true
					}
				}
				observed[key] = obs
				if obs.moasIncomplete {
					snapshot, ok := entry["evidence_snapshot"].(map[string]any)
					if !ok {
						snapshot = map[string]any{}
					}
					snapshot["prefixes"] = obs.moasPrefixes
					entry["evidence_snapshot"] = snapshot
					entry["evidence_fingerprint"] = findingFingerprint(snapshot)
					entry["status"], entry["next_recheck"] = "RECHECK_PENDING", findingISO(now)
				}
			}
			// Missing input evidence is not a new authoritative fingerprint.
			reappeared := entry["status"] == "RESOLVED" && entry["sub_status"] != "NO_OVERLAP" && now.After(researchTime(entry["last_researched"]))
			if row.Snapshot != nil && layers.ready && dat != "" && (entry["fingerprint"] != fp || entry["rules_version"] != findingsRules || reappeared) {
				findingHistory(entry, now)
				changed++
				entry["fingerprint"], entry["policy_fingerprint"], entry["rules_version"] = fp, pol, findingsRules
				entry["status"], entry["next_recheck"] = "RECHECK_PENDING", findingISO(now)
				entry["evidence"] = obs.evidence
			} else if reappeared {
				findingHistory(entry, now)
				entry["status"], entry["next_recheck"] = "RECHECK_PENDING", findingISO(now)
			}
			if !now.Before(researchTime(entry["last_seen"])) {
				entry["last_seen"] = findingISO(now)
			}
		}
		entry["automatic_admission"], entry["decision"] = false, "MANUAL_REVIEW"
	}
	// Process due observations in deadline/key order, independently of input ordering.
	sort.Slice(keys, func(i, j int) bool {
		a, b := store[keys[i]].(map[string]any), store[keys[j]].(map[string]any)
		ta, tb := researchTime(a["next_recheck"]), researchTime(b["next_recheck"])
		if !ta.Equal(tb) {
			return ta.Before(tb)
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		entry := store[key].(map[string]any)
		if ctx.Err() != nil || investigated >= maxInvestigate {
			break
		}
		if !dueFinding(entry, now) {
			continue
		}
		// Persist an interrupted attempt marker before evaluation.
		findingHistory(entry, now)
		entry["status"] = "INVESTIGATING"
		if err := persist(); err != nil {
			return nil, err
		}
		result := investigateObservedFinding(researchText(entry["type"]), observed[key], entry, masks, layers)
		if ctx.Err() != nil {
			entry["status"], entry["next_recheck"], entry["recommended_action"] = "RECHECK_PENDING", findingISO(now), "RETRY_AFTER_BUDGET_TIMEOUT"
			break
		}
		if (result.status == "RESOLVED" || result.status == "EXPECTED") && !full {
			result.status, result.sub, result.action, result.days = "RECHECK_PENDING", "RECHECK_PENDING", "MANUAL_REVIEW_FINDING", 1
		}
		applyFindingResult(state, entry, result, now)
		investigated++
		if err := persist(); err != nil {
			return nil, err
		}
	}
	// A due finding without a verified snapshot is not a negative observation.
	// Record the outage without advancing last_seen or changing the fingerprint.
	allKeys := make([]string, 0, len(store))
	for key := range store {
		allKeys = append(allKeys, key)
	}
	sort.Strings(allKeys)
	for _, key := range allKeys {
		if ctx.Err() != nil || investigated >= maxInvestigate {
			break
		}
		if _, seen := observed[key]; seen {
			continue
		}
		entry := store[key].(map[string]any)
		if !dueFinding(entry, now) {
			continue
		}
		for _, row := range bySubject[researchText(entry["subject"])] {
			if row.Status == "SOURCE_UNAVAILABLE" || row.Status == "UNKNOWN" || row.Snapshot == nil {
				applyFindingResult(state, entry, findingResult{status: "SOURCE_UNAVAILABLE", sub: "SOURCE_UNAVAILABLE", severity: "UNKNOWN", action: "RETRY_WHEN_SOURCE_AVAILABLE", days: 1, resolution: "Monitoring source unavailable"}, now)
				investigated++
				if err := persist(); err != nil {
					return nil, err
				}
				break
			}
		}
	}
	if full && ctx.Err() == nil {
		for key, raw := range store {
			entry := raw.(map[string]any)
			kind := researchText(entry["type"])
			if _, seen := observed[key]; seen || entry["status"] == "RESOLVED" || (entry["status"] == "EXPECTED" && kind != "HARD_EXCLUSION_OVERLAP") {
				continue
			}
			subjectRows := bySubject[researchText(entry["subject"])]
			verified := len(subjectRows) > 0
			for _, row := range subjectRows {
				verified = verified && verifiedFindingAbsence(kind, row, previous[row.ASN], masks, layers, guards[row.ASN], entry)
			}
			if !verified {
				continue
			}
			findingHistory(entry, now)
			entry["status"], entry["next_recheck"], entry["recommended_action"] = "RESOLVED", "", "NONE"
			entry["resolution"], entry["last_researched"] = "Condition no longer observed in verified monitoring pass", findingISO(now)
			if kind == "BGP_ANNOUNCEMENTS_DISAPPEARED" {
				entry["sub_status"] = "ACTIVE_CONFIRMED"
			}
			cancelFindingAction(state, entry, now)
		}
	}
	if err := persist(); err != nil {
		return nil, err
	}
	counts := map[string]any{"findings_total": len(store), "new_findings": newCount, "changed_findings": changed, "investigated_count": investigated,
		"automatic_admission": false, "decision": "MANUAL_REVIEW", "complete_monitoring": full && ctx.Err() == nil}
	statusCounts := map[string]int{}
	subjects, affected := map[string]bool{}, map[string]bool{}
	expectedOverlaps, pendingPR := 0, 0
	for _, raw := range store {
		entry := raw.(map[string]any)
		status, subject := researchText(entry["status"]), researchText(entry["subject"])
		statusCounts[status]++
		subjects[subject] = true
		if status != "RESOLVED" && status != "EXPECTED" {
			affected[subject] = true
		}
		if status == "EXPECTED" && entry["type"] == "HARD_EXCLUSION_OVERLAP" {
			expectedOverlaps++
		}
	}
	for _, raw := range state["corrective_actions"].(map[string]any) {
		status := raw.(map[string]any)["status"]
		if status == "PENDING_PR" || status == "PR_OPEN" {
			pendingPR++
		}
	}
	for label, status := range map[string]string{"confirmed_findings": "CONFIRMED", "expected_findings": "EXPECTED", "source_unavailable_findings": "SOURCE_UNAVAILABLE", "evidence_insufficient_findings": "EVIDENCE_INSUFFICIENT", "recheck_pending_findings": "RECHECK_PENDING", "resolved_findings": "RESOLVED", "policy_violations": "POLICY_VIOLATION"} {
		counts[label] = statusCounts[status]
	}
	counts["unique_asns_total"], counts["unique_affected_asns"] = len(subjects), len(affected)
	counts["expected_overlaps"], counts["pending_corrective_pr"] = expectedOverlaps, pendingPR
	counts["statuses"] = statusCounts
	counts["active_findings"] = len(store) - statusCounts["RESOLVED"] - statusCounts["EXPECTED"]
	return counts, nil
}
