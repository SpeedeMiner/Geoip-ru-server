package planning

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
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
			case "PUBLISHED", "PUBLICATION_PENDING", "SUPERSEDED_REQUEUED", "REQUEUED_NO_PR", "REQUEUED_PR_MISSING", "TIMED_OUT_REQUEUED", "CI_FAILED", "CLOSED_WITHOUT_MERGE", "RECHECK_PENDING", "BLOCKED_AUTHORIZATION", "PUSH_OR_PR_FAILED", "VALIDATION_FAILED", "ADMITTED":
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
	"v41-static-overrides.tsv": "cidr asn", "v41-reviewed-operator-prefixes.tsv": "prefix origin_asn",
	"v41-temporary-release-retention.tsv": "prefix",
	"v41-reviewed-corporate-byoip.tsv":    "prefix company", "v41-reviewed-reachable-cdn.tsv": "address provider",
	"v41-reviewed-unreachable.tsv": "cidr kind", "v41-routing-fixtures.tsv": "service address",
	"v41-regional-admission-exclusions.tsv": "prefix origin_asn", "v41-reviewed-ipv6-admission-exclusions.tsv": "prefix origin_asn",
}

func planningASN(v any) (uint32, bool) {
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(fmt.Sprint(v)), "AS"), 10, 32)
	return uint32(n), err == nil && n > 0
}

// Mirrors the pinned _row_identity: case-insensitive columns, stripped values
// and canonical ASN spelling. A missing key part means no identity.
func planningRowID(target string, row map[string]any) string {
	parts := []string{}
	for _, key := range strings.Fields(planningRowKeys[target]) {
		value, _ := planningLookup(row, key)
		s, err := planningScalar(value)
		if err != nil {
			return ""
		}
		s = planningPyStrip(s)
		if key == "asn" {
			if n := planningNormalizeASNText(s); n != "" {
				s = n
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
	lines := planningSplitLines(content, false)
	headers := []string{"asn", "group", "entity", "evidence"}
	if target != companyPlanFile {
		if len(lines) == 0 {
			return nil, fmt.Errorf("empty registry %s", target)
		}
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
		if planningPyStrip(line) == "" || (target == companyPlanFile && strings.HasPrefix(planningPyLstrip(line), "#")) {
			continue
		}
		fields := strings.Split(line, "\t")
		// Short legacy rows are padded like Python; surplus cells would be dropped
		// silently by Python, so they are refused here instead.
		if len(fields) > len(headers) {
			return nil, fmt.Errorf("invalid registry row in %s", target)
		}
		for len(fields) < len(headers) {
			fields = append(fields, "")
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
		add := func(kind, target, reason string, original, proposed map[string]any) {
			out = append(out, map[string]any{"action_type": kind, "target_file": target, "source": "findings", "source_key": key, "subject_asn": asn, "original_record": original, "proposed_record": proposed, "reason": reason, "rules_version": planningRules, "evidence_fingerprint": researchText(f["evidence_fingerprint"]), "evidence_fetched_at": f["last_researched"]})
		}
		switch f["recommended_action"] {
		case "RECLASSIFY_SHARED_INFRA":
			row := registries[policyPlanFile][id]
			if row != nil && row["policy_class"] != "SHARED_INFRA" {
				reason := researchText(f["resolution"])
				if reason == "" {
					reason = "Confirmed mixed/shared hosting evidence"
				}
				add("RECLASSIFY_POLICY_CLASS", policyPlanFile, reason, row, map[string]any{"asn": id, "policy_class": "SHARED_INFRA", "group": row["group"], "note": sharedPlanNote})
			}
		case "OPEN_CORRECTIVE_PR_REMOVE_GLOBAL_GUARD_OVERLAP":
			// The pinned Python edits only company and overlay rows; the policy row
			// is removed too so that company/policy membership stays equal.
			for _, target := range []string{companyPlanFile, policyPlanFile, overlayPlanFile} {
				if row := registries[target][id]; row != nil {
					label := map[string]string{companyPlanFile: "", policyPlanFile: "policy ", overlayPlanFile: "overlay "}[target]
					add("REMOVE_STALE_RULE", target, fmt.Sprintf("Remove %sAS%d due to %s", label, asn, f["recommended_action"]), row, map[string]any{})
				}
			}
		case "OPEN_CORRECTIVE_PR_AND_BLOCK_PUBLICATION":
			// A partial hard overlap is not authority to remove an entire protected ASN.
			add("INTERVAL_CORRECTION_REQUIRES_REVIEW", "", researchText(f["resolution"]), nil, nil)
		}
	}
	return out
}

func maintenanceTargetAllowed(kind, target string) bool {
	if kind == "SYNC_TELEGRAM_OFFICIAL_CIDRS" {
		return target == telegramPlanFile
	}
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
		return target == planningStaticFile
	case "UPDATE_VERIFIED_PREFIXES":
		return target != companyPlanFile && target != policyPlanFile && target != overlayPlanFile && target != planningStaticFile
	case "REMOVE_STALE_RULE":
		return true
	}
	return false
}

func telegramEvidenceFingerprint(cidrs []string) string {
	return planningHash(map[string]any{"url": telegramOfficialURL, "cidrs": cidrs})
}

func telegramSyncAction(report telegramCIDRReport, local []string, now time.Time) (map[string]any, error) {
	if report.Status != "DRIFT" {
		return nil, nil
	}
	if report.Schema != "v42-telegram-cidr-audit-v1" || report.OfficialURL != telegramOfficialURL || report.UpstreamCount != len(report.UpstreamCIDRs) {
		return nil, fmt.Errorf("invalid Telegram audit provenance or count")
	}
	if err := validateTelegramCIDRs(report.UpstreamCIDRs); err != nil {
		return nil, err
	}
	if err := validateTelegramCIDRs(local); err != nil {
		return nil, fmt.Errorf("invalid local Telegram CIDRs: %w", err)
	}
	if slices.Equal(local, report.UpstreamCIDRs) {
		return nil, nil
	}
	a := map[string]any{
		"action_type": "SYNC_TELEGRAM_OFFICIAL_CIDRS", "target_file": telegramPlanFile,
		"source": "telegram_cidr_audit", "source_key": telegramOfficialURL,
		"original_record": map[string]any{"cidrs": local},
		"proposed_record": map[string]any{"cidrs": report.UpstreamCIDRs},
		"reason":          "Synchronize validated official Telegram CIDRs",
		"rules_version":   planningRules, "evidence_fetched_at": report.GeneratedAt,
		"evidence_fingerprint": telegramEvidenceFingerprint(report.UpstreamCIDRs),
	}
	if err := validateTelegramSyncAction(a, now); err != nil {
		return nil, err
	}
	return a, nil
}

// The same checks are used when planning and when deciding whether to request
// auto-merge. The publisher also checks the actual staged file against its base.
func validateTelegramSyncAction(a map[string]any, now time.Time) error {
	if a["action_type"] != "SYNC_TELEGRAM_OFFICIAL_CIDRS" || a["target_file"] != telegramPlanFile ||
		a["source"] != "telegram_cidr_audit" || a["source_key"] != telegramOfficialURL || a["subject_asn"] != nil {
		return fmt.Errorf("invalid Telegram sync source or target")
	}
	stamp := researchTime(a["evidence_fetched_at"])
	if stamp.IsZero() || stamp.After(now.Add(5*time.Minute)) || now.Sub(stamp) > 24*time.Hour {
		return fmt.Errorf("stale or invalid Telegram audit timestamp")
	}
	readCIDRs := func(key string) ([]string, error) {
		record, ok := a[key].(map[string]any)
		if !ok || len(record) != 1 {
			return nil, fmt.Errorf("invalid Telegram %s", key)
		}
		cidrs, err := planningDecode[[]string](record["cidrs"])
		if err != nil {
			return nil, err
		}
		return cidrs, validateTelegramCIDRs(cidrs)
	}
	old, err := readCIDRs("original_record")
	if err != nil {
		return err
	}
	newCIDRs, err := readCIDRs("proposed_record")
	if err != nil {
		return err
	}
	if slices.Equal(old, newCIDRs) || a["evidence_fingerprint"] != telegramEvidenceFingerprint(newCIDRs) {
		return fmt.Errorf("unchanged Telegram CIDRs or invalid evidence fingerprint")
	}
	return nil
}

func telegramLocalCIDRs(content string) ([]string, error) {
	rows, err := parseTelegramCIDRs(strings.NewReader(content))
	if err != nil {
		return nil, err
	}
	cidrs := make([]string, 0, len(rows))
	for cidr := range rows {
		cidrs = append(cidrs, cidr)
	}
	sort.Strings(cidrs)
	return cidrs, validateTelegramCIDRs(cidrs)
}

func telegramSyncContents(original string, actions []map[string]any, now time.Time) (string, error) {
	if len(actions) != 1 {
		return "", fmt.Errorf("expected one Telegram sync action")
	}
	a := actions[0]
	if err := validateTelegramSyncAction(a, now); err != nil {
		return "", err
	}
	local, err := telegramLocalCIDRs(original)
	if err != nil {
		return "", err
	}
	orig := a["original_record"].(map[string]any)
	want, _ := planningDecode[[]string](orig["cidrs"])
	if !slices.Equal(local, want) {
		return "", fmt.Errorf("stale original Telegram CIDRs")
	}
	prop := a["proposed_record"].(map[string]any)
	cidrs, _ := planningDecode[[]string](prop["cidrs"])
	lines := strings.Split(strings.ReplaceAll(original, "\r\n", "\n"), "\n")
	header := []string{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			break
		}
		header = append(header, line)
	}
	return strings.Join(append(header, cidrs...), "\n") + "\n", nil
}

// The pinned freshness rule: 14 days of age, 300 seconds of clock skew.
func maintenanceFresh(stamp any, now time.Time) string {
	t := researchTime(stamp)
	switch {
	case t.IsZero():
		return "missing_evidence_timestamp"
	case t.After(now.Add(5 * time.Minute)):
		return "future_evidence_timestamp"
	case now.Sub(t) > 14*24*time.Hour:
		return "stale_evidence_timestamp"
	}
	return ""
}

func planningTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	case int:
		return x != 0
	case []any:
		return len(x) != 0
	case map[string]any:
		return len(x) != 0
	}
	return true
}

// maintenanceNormalizeAction applies the build_maintenance_action defaults that
// the pinned Python applies to every review-report item. No evidence timestamp
// is ever invented: a missing timestamp stays missing and is rejected.
func maintenanceNormalizeAction(raw map[string]any) map[string]any {
	a := map[string]any{}
	for k, v := range raw {
		a[k] = v
	}
	if n, ok := planningASN(a["subject_asn"]); ok {
		a["subject_asn"] = n
	}
	for _, key := range []string{"original_record", "proposed_record"} {
		switch record := a[key].(type) {
		case nil:
			a[key] = map[string]any{}
		case map[string]any:
			if record == nil {
				a[key] = map[string]any{}
			}
		default:
			a["invalid_record_shape"] = true
		}
	}
	if researchText(a["rules_version"]) == "" {
		a["rules_version"] = planningRules
	}
	if researchText(a["source"]) == "" {
		a["source"] = "review_schedule"
	}
	if _, ok := a["constraints"]; !ok {
		a["constraints"] = []string{}
	}
	a["requires_fixed_input_comparison"] = planningTruthy(a["requires_fixed_input_comparison"])
	if !planningTruthy(a["mandatory_checks"]) {
		a["mandatory_checks"] = []string{"build", "publish-preflight"}
	}
	if _, ok := a["mandatory_check_results"].(map[string]any); !ok {
		a["mandatory_check_results"] = map[string]any{}
	}
	if researchText(a["evidence_fingerprint"]) == "" {
		a["evidence_fingerprint"] = maintenanceActionFingerprint(a)
	}
	return a
}

func validateMaintenanceReview(a map[string]any, rows map[string]map[string]any, guards map[uint32]bool, now time.Time) string {
	kind, target := researchText(a["action_type"]), researchText(a["target_file"])
	if kind == "INTERVAL_CORRECTION_REQUIRES_REVIEW" {
		return "interval_correction_requires_review"
	}
	if !planningActionTypes[kind] {
		return "unsupported_action_type:" + kind
	}
	if planningImmutableFiles[target] {
		return "protected_immutable_file:" + target
	}
	if !maintenanceTargetAllowed(kind, target) {
		return "disallowed_target_for_" + kind + ":" + target
	}
	if a["invalid_record_shape"] == true {
		return "invalid_record_shape"
	}
	for _, keyword := range []string{"weaken_global_guard", "disable_global_guard", "allow_as714", "remove_as714", "weaken_telegram", "weaken_private", "disable_hard_policy_gate", "disable_unobserved_ipv6_guard"} {
		if strings.Contains(strings.ToLower(researchText(a["reason"])), keyword) {
			return "forbidden_protection_weakening"
		}
	}
	if version := researchText(a["rules_version"]); version != planningRules && version != pinnedPlanningRules {
		return "rules_version_mismatch:" + version
	}
	if strings.TrimSpace(researchText(a["evidence_fingerprint"])) == "" {
		return "missing_evidence_fingerprint"
	}
	if reason := maintenanceFresh(a["evidence_fetched_at"], now); reason != "" {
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
				return fmt.Sprintf("global_guard_forbidden:AS%d", asn)
			}
			if subject, ok := planningASN(a["subject_asn"]); ok && subject != asn {
				return "subject_asn_mismatch"
			}
		}
	}
	if rows == nil {
		return "missing_target_file:" + target
	}
	if kind == "SYNC_TELEGRAM_OFFICIAL_CIDRS" {
		if err := validateTelegramSyncAction(a, now); err != nil {
			return err.Error()
		}
		current, err := planningDecode[[]string](rows["official"]["cidrs"])
		original, _ := a["original_record"].(map[string]any)
		want, wantErr := planningDecode[[]string](original["cidrs"])
		if err != nil || wantErr != nil || !slices.Equal(current, want) {
			return "stale_original_telegram_cidrs"
		}
		return ""
	}
	if kind == "ADD_ASN" {
		// No maintenance report can substitute for the independent admission review.
		return "requires_admission_review"
	}
	origCanon, err1 := planningCanonicalRecord(orig)
	propCanon, err2 := planningCanonicalRecord(prop)
	if err1 != nil || err2 != nil {
		return "non_scalar_record_value"
	}
	switch kind {
	case "RECLASSIFY_POLICY_CLASS", "ADD_LOCAL_CLOUD", "REMOVE_LOCAL_CLOUD":
		class, note := researchText(prop["policy_class"]), researchText(prop["note"])
		if class != "CORE_CORPORATE" && class != "SHARED_INFRA" {
			return "invalid_policy_class:" + class
		}
		if kind == "ADD_LOCAL_CLOUD" && !strings.Contains(note, "LOCAL_CLOUD") {
			return "missing_local_cloud_marker"
		}
		if kind == "REMOVE_LOCAL_CLOUD" && strings.Contains(note, "LOCAL_CLOUD") {
			return "local_cloud_marker_still_present"
		}
	case "REMOVE_STALE_RULE":
		if len(orig) == 0 {
			return "missing_original_record_for_removal"
		}
		if target == planningStaticFile || target == planningRetentionFile {
			// Supplied flags are necessary only; the fixed-input comparison
			// recomputes the verdict and never trusts them.
			checks, _ := a["mandatory_check_results"].(map[string]any)
			if a["requires_fixed_input_comparison"] != true {
				return "missing_fixed_input_comparison_flag"
			}
			if checks["fixed_input_comparison"] != "PASS" {
				return "fixed_input_comparison_not_passed"
			}
			if target == planningStaticFile && checks["bgp_loss_resilient"] != "PASS" {
				return "bgp_loss_resilience_not_confirmed"
			}
		}
	case "RENEW_REVIEW_DATE":
		if len(prop) == 0 {
			return "missing_proposed_record_for_renewal"
		}
	}
	id := planningRowID(target, orig)
	row := rows[id]
	if id == "" || row == nil {
		return "target_row_not_found"
	}
	current, err := planningCanonicalRecord(row)
	if err != nil {
		return "stale_original_record"
	}
	for key, value := range origCanon {
		have, ok := planningLookup(planningAnyRecord(current), key)
		if !ok || (strings.EqualFold(key, "asn") && planningNormalizeASNText(value) != planningNormalizeASNText(fmt.Sprint(have))) ||
			(!strings.EqualFold(key, "asn") && fmt.Sprint(have) != value) {
			return "stale_original_record"
		}
	}
	if kind == "RENEW_REVIEW_DATE" {
		identity := strings.Fields(planningRowKeys[target])
		if spec, ok := planningRegistrySpecs[target]; ok && spec.coverage != "" {
			identity = append(identity, spec.coverage)
		}
		if target == planningStaticFile {
			identity = append(identity, "cidr")
		}
		for _, col := range identity {
			if want, ok := planningLookup(planningAnyRecord(propCanon), col); ok && fmt.Sprint(want) != "" {
				have, _ := planningLookup(planningAnyRecord(current), col)
				if fmt.Sprint(have) != fmt.Sprint(want) && !(strings.EqualFold(col, "asn") && planningNormalizeASNText(fmt.Sprint(have)) == planningNormalizeASNText(fmt.Sprint(want))) {
					return "renewal_changes_row_identity_or_coverage"
				}
			}
		}
	}
	if kind != "REMOVE_STALE_RULE" && kind != "RECLASSIFY_POLICY_CLASS" && kind != "ADD_LOCAL_CLOUD" && kind != "REMOVE_LOCAL_CLOUD" && len(prop) == 0 {
		return "missing_proposed_record"
	}
	if rawRepl, hasRepl := a["replacement_records"]; hasRepl && rawRepl != nil {
		if reason := validateReplacementRecords(kind, target, origCanon, rawRepl, guards); reason != "" {
			return reason
		}
	}
	return ""
}

func validateReplacementRecords(kind, target string, origCanon map[string]string, raw any, guards map[uint32]bool) string {
	if kind != "UPDATE_VERIFIED_PREFIXES" && kind != "ADJUST_STATIC_OVERRIDE" {
		return "replacement_records_disallowed_for_" + kind
	}
	repls, err := planningDecode[[]map[string]any](raw)
	if err != nil || len(repls) == 0 {
		return "invalid_replacement_records"
	}
	col := "prefix"
	if target == planningStaticFile || target == planningUnreachFile {
		col = "cidr"
	} else if spec, ok := planningRegistrySpecs[target]; ok && spec.coverage != "" {
		col = spec.coverage
	}
	origPrefixVal, ok := planningLookup(planningAnyRecord(origCanon), col)
	if !ok {
		return "missing_original_prefix_for_split"
	}
	origPrefix, ok := planningCanonicalPrefix(fmt.Sprint(origPrefixVal))
	if !ok {
		return "invalid_original_prefix_for_split"
	}
	origSpace, err := ipset.FromPrefixes([]netip.Prefix{origPrefix})
	if err != nil {
		return "invalid_original_prefix_for_split"
	}
	var replSpace ipset.Space
	parsed := make([]netip.Prefix, 0, len(repls))
	for _, rec := range repls {
		canon, cerr := planningCanonicalRecord(rec)
		if cerr != nil {
			return "non_scalar_replacement_record_value"
		}
		for _, field := range []string{"asn", "origin_asn"} {
			if rawASN, has := planningLookup(planningAnyRecord(canon), field); has && fmt.Sprint(rawASN) != "" {
				if asn, aok := planningASN(rawASN); aok && guards[asn] {
					return fmt.Sprintf("global_guard_forbidden:AS%d", asn)
				}
			}
		}
		val, has := planningLookup(planningAnyRecord(canon), col)
		if !has {
			return "missing_replacement_prefix"
		}
		p, pok := planningCanonicalPrefix(fmt.Sprint(val))
		if !pok || p.Addr().Is4() != origPrefix.Addr().Is4() {
			return "invalid_replacement_prefix"
		}
		for _, prev := range parsed {
			if prev.Overlaps(p) {
				return "overlapping_replacement_prefixes"
			}
		}
		parsed = append(parsed, p)
		one, err := ipset.FromPrefixes([]netip.Prefix{p})
		if err != nil {
			return "invalid_replacement_prefix"
		}
		replSpace = replSpace.Union(one)
	}
	// CIDR splitting may only preserve a subset of the original prefix and must never expand coverage.
	if !replSpace.Subtract(origSpace).IsEmpty() {
		return "replacement_prefixes_exceed_original_scope"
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
	payload := map[string]any{
		"action_type": researchText(a["action_type"]), "target_file": researchText(a["target_file"]),
		"subject_asn": a["subject_asn"], "original_record": record("original_record"),
		"proposed_record": record("proposed_record"), "reason": researchText(a["reason"]),
		"rules_version": researchText(a["rules_version"]),
	}
	if repls, ok := a["replacement_records"]; ok && repls != nil {
		payload["replacement_records"] = repls
	}
	return planningHash(payload)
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

// Python repr() of a sorted list of strings, as embedded in conflict reasons.
func planningPyList(values map[string]bool) string {
	keys := make([]string, 0, len(values))
	for v := range values {
		keys = append(keys, v)
	}
	sort.Strings(keys)
	for i, v := range keys {
		keys[i] = "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(v) + "'"
	}
	return "[" + strings.Join(keys, ", ") + "]"
}

// maintenanceConflictReasons mirrors resolve_asn_action_conflicts for one group
// (same subject ASN, or the same non-ASN target row).
func maintenanceConflictReasons(group []map[string]any) []string {
	if len(group) < 2 {
		return nil
	}
	if _, ok := planningASN(group[0]["subject_asn"]); !ok {
		target := researchText(group[0]["target_file"])
		orig, _ := group[0]["original_record"].(map[string]any)
		if len(orig) == 0 {
			orig, _ = group[0]["proposed_record"].(map[string]any)
		}
		return []string{fmt.Sprintf("conflicting_non_asn_actions_on_%s:%s", target, planningRowID(target, orig))}
	}
	reasons := []string{}
	types := map[string]bool{}
	reclasses, groups := map[string]bool{}, map[string]bool{}
	byTarget := map[string][]string{}
	coreReclass := false
	for _, a := range group {
		kind := researchText(a["action_type"])
		types[kind] = true
		prop, _ := a["proposed_record"].(map[string]any)
		switch kind {
		case "RECLASSIFY_POLICY_CLASS":
			class, _ := planningScalar(prop["policy_class"])
			reclasses[class] = true
			coreReclass = coreReclass || prop["policy_class"] == "CORE_CORPORATE"
		case "UPDATE_CORPORATE_GROUP":
			value, _ := planningScalar(prop["group"])
			groups[value] = true
		}
		target := researchText(a["target_file"])
		byTarget[target] = append(byTarget[target], kind)
	}
	if types["ADD_LOCAL_CLOUD"] && types["REMOVE_LOCAL_CLOUD"] {
		reasons = append(reasons, "contradictory_local_cloud_add_and_remove")
	}
	if types["ADD_LOCAL_CLOUD"] && coreReclass {
		reasons = append(reasons, "local_cloud_conflicts_with_core_corporate")
	}
	if len(reclasses) > 1 {
		reasons = append(reasons, "conflicting_reclassifications:"+planningPyList(reclasses))
	}
	if len(groups) > 1 {
		reasons = append(reasons, "conflicting_corporate_groups:"+planningPyList(groups))
	}
	targets := make([]string, 0, len(byTarget))
	for target := range byTarget {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	for _, target := range targets {
		kinds := byTarget[target]
		removes := false
		for _, kind := range kinds {
			removes = removes || kind == "REMOVE_STALE_RULE"
		}
		if removes && len(kinds) > 1 {
			reasons = append(reasons, "remove_conflicts_with_other_edits_on_"+target)
		}
	}
	return reasons
}

func planMaintenanceReview(actions []map[string]any, registries map[string]map[string]map[string]any, guards map[uint32]bool, blockers []string, now time.Time) map[string]any {
	groups := map[string][]map[string]any{}
	seen := map[string]string{}
	collisions := map[string]bool{}
	for _, raw := range actions {
		a := maintenanceNormalizeAction(raw)
		id, fp := maintenanceActionID(a), maintenanceActionFingerprint(a)
		if prev, ok := seen[id]; ok && prev != fp {
			collisions[id] = true
		}
		seen[id] = fp
	}
	seen = map[string]string{}
	selected, blocked, deferred := []map[string]any{}, []map[string]any{}, []map[string]any{}
	ordered := make([]map[string]any, 0, len(actions))
	for _, raw := range actions {
		ordered = append(ordered, maintenanceNormalizeAction(raw))
	}
	sort.Slice(ordered, func(i, j int) bool { return planningHash(ordered[i]) < planningHash(ordered[j]) })
	for _, a := range ordered {
		id := maintenanceActionID(a)
		fp := maintenanceActionFingerprint(a)
		if seen[id+":"+fp] != "" {
			continue
		}
		seen[id+":"+fp] = fp
		a["action_id"], a["automatic_admission"], a["decision"] = id, false, "MANUAL_REVIEW"
		a["canonical_action_fingerprint"] = maintenanceActionFingerprint(a)
		target := researchText(a["target_file"])
		reason := validateMaintenanceReview(a, registries[target], guards, now)
		if collisions[id] {
			reason = "conflicting_action_identity"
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
	conflicts, details := []string{}, []map[string]any{}
	for _, key := range keys {
		group := groups[key]
		sort.Slice(group, func(i, j int) bool {
			a, b := group[i], group[j]
			return fmt.Sprint(a["target_file"], ":", a["action_type"], ":", a["action_id"]) < fmt.Sprint(b["target_file"], ":", b["action_type"], ":", b["action_id"])
		})
		reasons := maintenanceConflictReasons(group)
		if len(reasons) > 0 {
			conflicts = append(conflicts, key)
			ids := []string{}
			for _, a := range group {
				ids = append(ids, researchText(a["action_id"]))
			}
			details = append(details, map[string]any{"group": key, "reason": strings.Join(reasons, "; "), "action_ids": ids})
		}
		for _, a := range group {
			switch {
			case len(reasons) > 0:
				a["execution_status"] = "CONFLICT_BLOCKED"
				constraints, _ := a["constraints"].([]string)
				a["constraints"] = append(append([]string{}, constraints...), "conflict:"+strings.Join(reasons, "; "))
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
	return map[string]any{"has_changes": false, "automatic_admission": false, "decision": "MANUAL_REVIEW", "mode": "isolated-dry-run", "selected_actions": selected, "blocked_actions": blocked, "deferred": deferred, "conflicts": conflicts, "conflict_details": details, "blockers": blockers, "review_fingerprint": fp}
}

func selectDueReviewItems(items []ReviewItem, now time.Time) ([]ReviewItem, []map[string]any) {
	selected, deferred := []ReviewItem{}, []map[string]any{}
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
