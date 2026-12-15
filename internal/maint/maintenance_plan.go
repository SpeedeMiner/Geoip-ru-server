package maint

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func planningBlockers(research, maintenance, locks, preflight map[string]any) ([]string, error) {
	out := []string{}
	if preflight["token_ok"] != true || preflight["reason"] != "ok" {
		out = append(out, "authorization_blocked")
	}
	prs, err := planningDecode[[]int](locks["active_prs"])
	locked, ok := locks["active_pr_locked"].(bool)
	for _, pr := range prs {
		if pr <= 0 {
			ok = false
		}
	}
	if err != nil || prs == nil || !ok || locked != (len(prs) > 0) {
		out = append(out, "managed_pr_lock_unknown")
	} else if locked {
		out = append(out, "active_managed_pr")
	}
	for _, input := range []struct {
		state map[string]any
		key   string
	}{{research, "admission_batches"}, {maintenance, "batches"}} {
		batches, ok := input.state[input.key].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid %s state", input.key)
		}
		for id, raw := range batches {
			batch, ok := raw.(map[string]any)
			if !ok || researchText(batch["status"]) == "" {
				return nil, fmt.Errorf("invalid batch %q", id)
			}
			switch batch["status"] {
			case "ADMISSION_PLANNED", "PLANNED", "VALIDATION_PENDING", "PR_CREATED", "PR_PENDING", "CI_PENDING", "MERGE_PENDING":
				out = append(out, "active_"+input.key+":"+id)
			case "PUBLISHED", "PUBLICATION_PENDING", "SUPERSEDED_REQUEUED", "REQUEUED_NO_PR", "REQUEUED_PR_MISSING", "CI_FAILED", "CLOSED_WITHOUT_MERGE", "RECHECK_PENDING", "BLOCKED_AUTHORIZATION", "PUSH_OR_PR_FAILED", "VALIDATION_FAILED", "ADMITTED":
			default:
				out = append(out, "unknown_batch_status:"+id)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

const companyPlanFile = "geoip_RU_company_asns.tsv"
const policyPlanFile = "geoip_RU_company_asn_policy.tsv"
const overlayPlanFile = "v42-verified-service-overlay.tsv"
const sharedPlanNote = "Shared hosting, CDN, cloud, access or transit infrastructure; retain exact and subnet blocks"

var planningRowKeys = map[string]string{
	companyPlanFile: "asn", policyPlanFile: "asn", overlayPlanFile: "asn",
	"v41-static-overrides.tsv": "cidr asn", "v41-temporary-release-retention.tsv": "prefix",
	"v41-reviewed-corporate-byoip.tsv": "prefix company", "v41-reviewed-reachable-cdn.tsv": "address provider",
	"v41-reviewed-unreachable.tsv": "cidr kind", "v41-routing-fixtures.tsv": "service address",
	"v41-regional-admission-exclusions.tsv": "prefix origin_asn", "v41-reviewed-ipv6-admission-exclusions.tsv": "prefix origin_asn",
}

func planningASN(v any) (uint32, bool) {
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(fmt.Sprint(v)), "AS"), 10, 32)
	return uint32(n), err == nil && n > 0
}

func planningRowID(target string, row map[string]any) string {
	parts := []string{}
	for _, key := range strings.Fields(planningRowKeys[target]) {
		s := strings.TrimSpace(researchText(row[key]))
		if key == "asn" {
			if n, ok := planningASN(row[key]); ok {
				s = fmt.Sprintf("AS%d", n)
			}
		}
		if s == "" {
			return ""
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "|")
}

// The fixture registry reader preserves literal tabs and maps the existing policy headers.
func planningRows(dataDir, target string) (map[string]map[string]any, error) {
	if planningRowKeys[target] == "" {
		return nil, fmt.Errorf("invalid target")
	}
	b, err := os.ReadFile(filepath.Join(dataDir, target))
	if err != nil {
		return nil, err
	}
	return planningRowsFromText(target, string(b))
}

func planningRowsFromText(target, content string) (map[string]map[string]any, error) {
	if planningRowKeys[target] == "" {
		return nil, fmt.Errorf("invalid target")
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	headers := []string{"asn", "group", "entity", "evidence"}
	if target != companyPlanFile {
		headers, lines = strings.Split(lines[0], "\t"), lines[1:]
	}
	if target == policyPlanFile {
		if strings.Join(headers, "\t") != "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE" {
			return nil, fmt.Errorf("invalid policy header")
		}
		headers = []string{"asn", "policy_class", "group", "note"}
	}
	out := map[string]map[string]any{}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" || (target == companyPlanFile && strings.HasPrefix(strings.TrimSpace(line), "#")) {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != len(headers) {
			return nil, fmt.Errorf("invalid registry row in %s", target)
		}
		row := map[string]any{}
		for i, h := range headers {
			row[h] = fields[i]
		}
		id := planningRowID(target, row)
		if id == "" || out[id] != nil {
			return nil, fmt.Errorf("invalid or duplicate row in %s", target)
		}
		out[id] = row
	}
	return out, nil
}

func findingsPlanningActions(state map[string]any, registries map[string]map[string]map[string]any) []map[string]any {
	findings, _ := state["findings"].(map[string]any)
	out := []map[string]any{}
	for key, raw := range findings {
		f, _ := raw.(map[string]any)
		if f["status"] != "CONFIRMED" && f["status"] != "POLICY_VIOLATION" {
			continue
		}
		asn, ok := planningASN(f["asn"])
		if !ok || f["rules_version"] != findingsRules {
			continue
		}
		id := fmt.Sprintf("AS%d", asn)
		add := func(kind, target string, original, proposed map[string]any) {
			out = append(out, map[string]any{"action_type": kind, "target_file": target, "source": "findings", "source_key": key, "subject_asn": asn, "original_record": original, "proposed_record": proposed, "reason": f["resolution"], "rules_version": planningRules, "evidence_fingerprint": f["evidence_fingerprint"], "evidence_fetched_at": f["last_researched"]})
		}
		switch f["recommended_action"] {
		case "RECLASSIFY_SHARED_INFRA":
			row := registries[policyPlanFile][id]
			if row != nil && row["policy_class"] != "SHARED_INFRA" {
				add("RECLASSIFY_POLICY_CLASS", policyPlanFile, row, map[string]any{"asn": id, "policy_class": "SHARED_INFRA", "group": row["group"], "note": sharedPlanNote})
			}
		case "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP":
			for _, target := range []string{companyPlanFile, policyPlanFile, overlayPlanFile} {
				if row := registries[target][id]; row != nil {
					add("REMOVE_STALE_RULE", target, row, map[string]any{})
				}
			}
		case "OPEN_CORRECTIVE_PR_AND_BLOCK_PUBLICATION":
			// A partial hard overlap is not authority to remove an entire protected ASN.
			add("INTERVAL_CORRECTION_REQUIRES_REVIEW", "", nil, nil)
		}
	}
	return out
}

func maintenanceTargetAllowed(kind, target string) bool {
	if planningRowKeys[target] == "" {
		return false
	}
	switch kind {
	case "ADD_ASN":
		return target == companyPlanFile || target == policyPlanFile || target == overlayPlanFile
	case "UPDATE_CORPORATE_GROUP":
		return target == companyPlanFile || target == policyPlanFile
	case "RECLASSIFY_POLICY_CLASS", "ADD_LOCAL_CLOUD", "REMOVE_LOCAL_CLOUD":
		return target == policyPlanFile
	case "UPDATE_OVERLAY_EXCLUSIONS":
		return target == overlayPlanFile
	case "RENEW_REVIEW_DATE":
		return target != companyPlanFile && target != policyPlanFile
	case "ADJUST_STATIC_OVERRIDE":
		return target == "v41-static-overrides.tsv"
	case "UPDATE_VERIFIED_PREFIXES":
		return target != companyPlanFile && target != policyPlanFile && target != overlayPlanFile && target != "v41-static-overrides.tsv"
	case "REMOVE_STALE_RULE":
		return true
	}
	return false
}

func validateMaintenanceReview(a map[string]any, rows map[string]map[string]any, guards map[uint32]bool, now time.Time) string {
	kind, target := researchText(a["action_type"]), researchText(a["target_file"])
	if kind == "INTERVAL_CORRECTION_REQUIRES_REVIEW" {
		return "interval_correction_requires_review"
	}
	if !maintenanceTargetAllowed(kind, target) {
		return "disallowed_target_or_action"
	}
	for _, keyword := range []string{"weaken_global_guard", "disable_global_guard", "allow_as714", "remove_as714", "weaken_telegram", "weaken_private", "disable_hard_policy_gate", "disable_unobserved_ipv6_guard"} {
		if strings.Contains(strings.ToLower(researchText(a["reason"])), keyword) {
			return "forbidden_protection_weakening"
		}
	}
	if a["rules_version"] != planningRules && a["rules_version"] != pinnedPlanningRules {
		return "rules_version_mismatch"
	}
	if strings.TrimSpace(researchText(a["evidence_fingerprint"])) == "" {
		return "missing_evidence_fingerprint"
	}
	if reason := planningFresh(a["evidence_fetched_at"], now); reason != "" {
		return reason
	}
	orig, _ := a["original_record"].(map[string]any)
	prop, _ := a["proposed_record"].(map[string]any)
	for _, record := range []map[string]any{a, orig, prop} {
		for _, field := range []string{"subject_asn", "asn"} {
			if record[field] == nil || record[field] == "" {
				continue
			}
			asn, ok := planningASN(record[field])
			if !ok {
				return "invalid_subject_asn"
			}
			if guards[asn] && kind != "REMOVE_STALE_RULE" {
				return "global_guard_forbidden"
			}
			if subject, ok := planningASN(a["subject_asn"]); ok && subject != asn {
				return "subject_asn_mismatch"
			}
		}
	}
	if kind == "ADD_ASN" {
		// No maintenance report can substitute for the independent admission review.
		return "requires_admission_review"
	}
	id := planningRowID(target, orig)
	row := rows[id]
	if id == "" || row == nil {
		return "target_row_not_found"
	}
	for key, value := range orig {
		if current, ok := row[key]; !ok || fmt.Sprint(current) != fmt.Sprint(value) {
			return "stale_original_record"
		}
	}
	switch kind {
	case "RECLASSIFY_POLICY_CLASS", "ADD_LOCAL_CLOUD", "REMOVE_LOCAL_CLOUD":
		class := researchText(prop["policy_class"])
		note := researchText(prop["note"])
		if class != "CORE_CORPORATE" && class != "SHARED_INFRA" {
			return "invalid_policy_class"
		}
		if kind == "ADD_LOCAL_CLOUD" && (class != "SHARED_INFRA" || !strings.Contains(note, "LOCAL_CLOUD")) {
			return "missing_local_cloud_marker"
		}
		if kind == "REMOVE_LOCAL_CLOUD" && strings.Contains(note, "LOCAL_CLOUD") {
			return "local_cloud_marker_still_present"
		}
	case "REMOVE_STALE_RULE":
		if target == "v41-static-overrides.tsv" || target == "v41-temporary-release-retention.tsv" {
			checks, _ := a["mandatory_check_results"].(map[string]any)
			if a["requires_fixed_input_comparison"] != true || checks["fixed_input_comparison"] != "PASS" {
				return "fixed_input_comparison_not_passed"
			}
			if target == "v41-static-overrides.tsv" && checks["bgp_loss_resilient"] != "PASS" {
				return "bgp_loss_resilience_not_confirmed"
			}
		}
	default:
		if len(prop) == 0 {
			return "missing_proposed_record"
		}
	}
	return ""
}

func maintenanceActionFingerprint(a map[string]any) string {
	record := func(key string) map[string]any {
		r, _ := a[key].(map[string]any)
		if r == nil {
			return map[string]any{}
		}
		return r
	}
	return planningHash(map[string]any{
		"action_type": researchText(a["action_type"]), "target_file": researchText(a["target_file"]),
		"subject_asn": a["subject_asn"], "original_record": record("original_record"),
		"proposed_record": record("proposed_record"), "reason": researchText(a["reason"]),
		"rules_version": researchText(a["rules_version"]),
	})
}

func maintenanceActionID(a map[string]any) string {
	return "act-" + planningASCIIHash(map[string]any{
		"action_type": researchText(a["action_type"]), "target_file": researchText(a["target_file"]),
		"source_key": researchText(a["source_key"]), "subject_asn": a["subject_asn"],
		"evidence_fingerprint": researchText(a["evidence_fingerprint"]),
	})[:12]
}

func maintenanceBatchFingerprint(actions []map[string]any) string {
	payload := []map[string]any{}
	for _, a := range actions {
		payload = append(payload, map[string]any{"action_id": a["action_id"], "fp": a["evidence_fingerprint"]})
	}
	return planningASCIIHash(payload)
}

func maintenanceConflict(group []map[string]any) bool {
	for i, a := range group {
		for _, b := range group[i+1:] {
			ak, bk := a["action_type"], b["action_type"]
			ap, _ := a["proposed_record"].(map[string]any)
			bp, _ := b["proposed_record"].(map[string]any)
			if a["subject_asn"] == nil || (a["target_file"] == b["target_file"] && (ak == "REMOVE_STALE_RULE" || bk == "REMOVE_STALE_RULE")) {
				return true
			}
			if (ak == "ADD_LOCAL_CLOUD" && (bk == "REMOVE_LOCAL_CLOUD" || (bk == "RECLASSIFY_POLICY_CLASS" && bp["policy_class"] == "CORE_CORPORATE"))) || (bk == "ADD_LOCAL_CLOUD" && (ak == "REMOVE_LOCAL_CLOUD" || (ak == "RECLASSIFY_POLICY_CLASS" && ap["policy_class"] == "CORE_CORPORATE"))) {
				return true
			}
			if (ak == "RECLASSIFY_POLICY_CLASS" && bk == ak && ap["policy_class"] != bp["policy_class"]) || (ak == "UPDATE_CORPORATE_GROUP" && bk == ak && ap["group"] != bp["group"]) {
				return true
			}
		}
	}
	return false
}

func planMaintenanceReview(actions []map[string]any, registries map[string]map[string]map[string]any, guards map[uint32]bool, blockers []string, now time.Time) map[string]any {
	groups := map[string][]map[string]any{}
	seen := map[string]string{}
	collisions := map[string]bool{}
	for _, raw := range actions {
		a := map[string]any{}
		for k, v := range raw {
			a[k] = v
		}
		if n, ok := planningASN(a["subject_asn"]); ok {
			a["subject_asn"] = n
		}
		id, fp := maintenanceActionID(a), maintenanceActionFingerprint(a)
		if prev, ok := seen[id]; ok && prev != fp {
			collisions[id] = true
		}
		seen[id] = fp
	}
	seen = map[string]string{}
	selected, blocked, deferred := []map[string]any{}, []map[string]any{}, []map[string]any{}
	ordered := append([]map[string]any{}, actions...)
	sort.Slice(ordered, func(i, j int) bool { return planningHash(ordered[i]) < planningHash(ordered[j]) })
	for _, raw := range ordered {
		a := map[string]any{}
		for k, v := range raw {
			a[k] = v
		}
		if n, ok := planningASN(a["subject_asn"]); ok {
			a["subject_asn"] = n
		}
		id := maintenanceActionID(a)
		fp := maintenanceActionFingerprint(a)
		if seen[id+":"+fp] != "" {
			continue
		}
		seen[id+":"+fp] = fp
		a["action_id"], a["automatic_admission"], a["decision"] = id, false, "MANUAL_REVIEW"
		a["canonical_action_fingerprint"] = maintenanceActionFingerprint(a)
		target := researchText(a["target_file"])
		rows := registries[target]
		reason := validateMaintenanceReview(a, rows, guards, now)
		if collisions[id] {
			reason = "conflicting_action_identity"
		}
		if rows == nil && reason == "" {
			reason = "missing_target_file"
		}
		if reason != "" {
			a["execution_status"], a["rejection_reason"] = "REJECTED_POLICY", reason
			blocked = append(blocked, a)
			continue
		}
		group := ""
		if n, ok := planningASN(a["subject_asn"]); ok {
			group = fmt.Sprintf("0:%010d", n)
		} else {
			orig, _ := a["original_record"].(map[string]any)
			if len(orig) == 0 {
				orig, _ = a["proposed_record"].(map[string]any)
			}
			group = "1:" + target + ":" + planningRowID(target, orig)
		}
		groups[group] = append(groups[group], a)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	conflicts := []string{}
	for _, key := range keys {
		group := groups[key]
		sort.Slice(group, func(i, j int) bool {
			a, b := group[i], group[j]
			return fmt.Sprint(a["target_file"], ":", a["action_type"], ":", a["action_id"]) < fmt.Sprint(b["target_file"], ":", b["action_type"], ":", b["action_id"])
		})
		conflict := maintenanceConflict(group)
		if conflict {
			conflicts = append(conflicts, key)
		}
		for _, a := range group {
			switch {
			case conflict:
				a["execution_status"] = "CONFLICT_BLOCKED"
				blocked = append(blocked, a)
			case len(blockers) > 0 || len(selected) >= 25:
				a["execution_status"] = "DEFERRED"
				deferred = append(deferred, a)
			default:
				a["execution_status"] = "MANUAL_REVIEW"
				selected = append(selected, a)
			}
		}
	}
	sort.Slice(blocked, func(i, j int) bool {
		return researchText(blocked[i]["action_id"]) < researchText(blocked[j]["action_id"])
	})
	fp := ""
	if len(selected) > 0 {
		fp = maintenanceBatchFingerprint(selected)
	}
	return map[string]any{"has_changes": false, "automatic_admission": false, "decision": "MANUAL_REVIEW", "mode": "isolated-dry-run", "selected_actions": selected, "blocked_actions": blocked, "deferred": deferred, "conflicts": conflicts, "blockers": blockers, "review_fingerprint": fp}
}

func selectDueReviewItems(items []reviewItem, now time.Time) ([]reviewItem, []map[string]any) {
	selected, deferred := []reviewItem{}, []map[string]any{}
	for _, item := range items { // buildReviewSchedule already orders by pinned priority.
		prev, _ := item.Investigation.(map[string]any)
		reason := ""
		if item.Status != "OVERDUE" && researchTime(prev["next_recheck_at"]).After(now) {
			reason = "recheck_backoff"
		} else if len(selected) >= 25 {
			reason = "investigation_budget_reached"
		}
		if reason != "" {
			deferred = append(deferred, map[string]any{"file": item.File, "entry": item.Entry, "reason": reason})
		} else {
			selected = append(selected, item)
		}
	}
	return selected, deferred
}
