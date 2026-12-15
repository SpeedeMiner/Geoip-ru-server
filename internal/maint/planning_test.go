package maint

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func planningCandidate(asn uint32, stamp time.Time, org string, v4, v6 []string) map[string]any {
	subject := fmt.Sprintf("AS%d", asn)
	claim := func(source, issuer, dataset, family, kind, value string) map[string]string {
		return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": subject, "object_id": subject, "observed_at": stamp.Format(time.RFC3339Nano), "claim_type": kind, "value": value}
	}
	owner := []map[string]string{claim("rdap:ripe-autnum", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "ORGANIZATION_IDENTITY", strings.ToLower(org)), claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", "ORGANIZATION_IDENTITY", strings.ToLower(org))}
	geo := []map[string]string{claim("ripestat:rir-stats-country", "RIR", "DELEGATED", "RIR_REGISTRATION", "REGIONAL_AFFILIATION", "RU"), claim("peeringdb:website", "PEERINGDB", "NET", "PEERINGDB", "REGIONAL_AFFILIATION", "RU")}
	return evaluateResearchCandidate(map[string]any{"asn": asn, "org_name": org, "holder": org, "sources": []string{"rdap:ripe-autnum", "ripestat:rir-stats-country", "ripestat:announced-prefixes", "peeringdb:net"}, "fetched_at": stamp.Format(time.RFC3339Nano), "ownership_signals": owner, "country_signals": geo, "ipv4_prefixes": v4, "ipv6_prefixes": v6}, nil, nil)
}

func TestAdmissionPlanningReview(t *testing.T) {
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	masks, err := planningFixtureMasks(map[string][]string{
		"ru": {"192.0.2.0/26", "2001:db8::/122"}, "private": {"192.0.2.64/27", "2001:db8::40/123"},
		"effective": {"192.0.2.96/27", "2001:db8::60/123"}, "mandatory": {"192.0.2.128/26", "2001:db8::80/122"},
		"admission": {"192.0.2.192/27", "2001:db8::c0/123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]any{}
	for _, asn := range []uint32{64513, 64512} {
		entries[fmt.Sprint(asn)] = planningCandidate(asn, now.AddDate(0, 0, -14), "Example Bank", []string{"192.0.2.0/24"}, []string{"2001:db8::/120"})
	}
	state := map[string]any{"candidates": entries}
	before, _ := json.Marshal(state)
	p, err := planAdmissionReview(state, nil, nil, masks, nil, now)
	if err != nil || !reflect.DeepEqual(p["selected_asns"], []uint32{64512, 64513}) || p["potential_direct_v4_ips"] != json.Number("32") || p["potential_direct_v6_ips"] != "32" || p["batch_protected_v4_ips"] != uint64(512) || p["has_changes"] != false {
		t.Fatalf("unexpected plan: %+v %v", p, err)
	}
	again, _ := planAdmissionReview(state, nil, nil, masks, nil, now)
	after, _ := json.Marshal(state)
	if !reflect.DeepEqual(p, again) || string(before) != string(after) {
		t.Fatal("non-idempotent dry-run")
	}
	for _, tc := range []struct {
		name, reason string
		stamp        time.Time
		prefix       string
		guard        bool
	}{
		{"stale", "stale_or_missing_evidence_timestamp", now.AddDate(0, 0, -14).Add(-time.Second), "2001:db8::/48", false},
		{"future", "future_evidence_timestamp", now.Add(5*time.Minute + time.Second), "2001:db8::/48", false},
		{"wide", "ipv6_prefix_too_broad_/28", now, "2001:db0::/28", false},
		{"volume", "exceeds_single_asn_ipv6_volume", now, "2001:db8::/31", false},
		{"guard", "global_guard_forbidden", now, "2001:db8::/48", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := planningCandidate(64512, tc.stamp, "Example Bank", []string{"192.0.2.0/24"}, []string{tc.prefix})
			r, err := planAdmissionReview(map[string]any{"candidates": map[string]any{"64512": e}}, nil, map[uint32]bool{64512: tc.guard}, masks, nil, now)
			if err != nil || len(r["selected_asns"].([]uint32)) != 0 || r["deferred"].([]map[string]any)[0]["reason"] != tc.reason {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
	e := entries["64512"].(map[string]any)
	dec := e["decision_record"].(map[string]any)
	dec["country_signals"].([]map[string]string)[1]["upstream_lineage"] = "FORGED"
	_, _, reason := admissionReviewEvidence(e, 64512, nil, nil, masks, now)
	if reason != "insufficient_independent_regional_evidence" {
		t.Fatal(reason)
	}
	if _, err := planningFixtureMasks(map[string][]string{"ru": {}}); err == nil {
		t.Fatal("accepted missing masks")
	}
}

func TestMaintenancePlanningReview(t *testing.T) {
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	old := map[string]any{"asn": "AS64512", "policy_class": "CORE_CORPORATE", "group": "Example", "note": "Dedicated"}
	registries := map[string]map[string]map[string]any{policyPlanFile: {"AS64512": old}}
	findings := map[string]any{"findings": map[string]any{"AS64512:POSSIBLE_MIXED_HOSTING": map[string]any{"asn": 64512, "status": "CONFIRMED", "recommended_action": "RECLASSIFY_SHARED_INFRA", "rules_version": findingsRules, "resolution": "Confirmed", "evidence_fingerprint": "abcdef", "last_researched": now.Format(time.RFC3339)}}}
	actions := findingsPlanningActions(findings, registries)
	p := planMaintenanceReview(append(actions, actions...), registries, nil, nil, now)
	if p["has_changes"] != false || len(p["selected_actions"].([]map[string]any)) != 1 || !reflect.DeepEqual(p, planMaintenanceReview(actions, registries, nil, nil, now)) {
		t.Fatalf("unexpected plan: %+v", p)
	}
	p = planMaintenanceReview(actions, registries, map[uint32]bool{64512: true}, nil, now)
	if len(p["selected_actions"].([]map[string]any)) != 0 || p["blocked_actions"].([]map[string]any)[0]["rejection_reason"] != "global_guard_forbidden" {
		t.Fatal(p)
	}
	p = planMaintenanceReview(actions, registries, nil, []string{"active_managed_pr"}, now)
	if len(p["selected_actions"].([]map[string]any)) != 0 || len(p["deferred"].([]map[string]any)) != 1 {
		t.Fatal(p)
	}
	add := map[string]any{}
	for k, v := range actions[0] {
		add[k] = v
	}
	add["action_type"], add["proposed_record"] = "ADD_LOCAL_CLOUD", map[string]any{"policy_class": "SHARED_INFRA", "note": "LOCAL_CLOUD"}
	remove := map[string]any{}
	for k, v := range actions[0] {
		remove[k] = v
	}
	remove["action_type"], remove["proposed_record"] = "REMOVE_LOCAL_CLOUD", map[string]any{"policy_class": "SHARED_INFRA", "note": "Shared"}
	p = planMaintenanceReview([]map[string]any{add, remove}, registries, nil, nil, now)
	if len(p["selected_actions"].([]map[string]any)) != 0 || len(p["conflicts"].([]string)) != 1 {
		t.Fatal(p)
	}
	items := []reviewItem{{Entry: "overdue", Status: "OVERDUE", Investigation: map[string]any{"next_recheck_at": now.Add(time.Hour).Format(time.RFC3339)}}, {Entry: "backoff", Status: "DUE_SOON", Investigation: map[string]any{"next_recheck_at": now.Add(time.Hour).Format(time.RFC3339)}}}
	for i := 0; i < 25; i++ {
		items = append(items, reviewItem{Entry: fmt.Sprint(i), Status: "AGED"})
	}
	due, deferred := selectDueReviewItems(items, now)
	if len(due) != 25 || due[0].Entry != "overdue" || len(deferred) != 2 || deferred[0]["reason"] != "recheck_backoff" {
		t.Fatalf("%+v %+v", due, deferred)
	}
}

func TestPlanningLocksAndAuthorization(t *testing.T) {
	research := map[string]any{"admission_batches": map[string]any{"b": map[string]any{"status": "CI_PENDING"}}}
	maintenance := map[string]any{"batches": map[string]any{"m": map[string]any{"status": "VALIDATION_PENDING"}}}
	locks := map[string]any{"active_pr_locked": true, "active_prs": []int{193}}
	preflight := map[string]any{"token_ok": false, "reason": "missing_auto_admission_token"}
	got, err := planningBlockers(research, maintenance, locks, preflight)
	if err != nil || len(got) != 4 {
		t.Fatalf("%+v %v", got, err)
	}
	research["admission_batches"], maintenance["batches"] = map[string]any{}, map[string]any{}
	got, err = planningBlockers(research, maintenance, map[string]any{"active_pr_locked": false, "active_prs": []int{}}, map[string]any{"token_ok": true, "reason": "ok"})
	if err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestPinnedPlanningFingerprints(t *testing.T) {
	a := map[string]any{
		"action_type": "UPDATE_CORPORATE_GROUP", "target_file": companyPlanFile,
		"subject_asn": uint32(64512), "source_key": "ключ",
		"original_record": map[string]any{"asn": "AS64512", "group": "Старый"},
		"proposed_record": map[string]any{"group": "Новый"},
		"reason":          "Проверка", "rules_version": "v42-maintenance-v1",
	}
	fp := maintenanceActionFingerprint(a)
	if fp != "188964f217a6770c1526b991081abd1245708da669a9adb3b4516ebd455c85f9" {
		t.Fatal(fp)
	}
	a["evidence_fingerprint"] = fp
	id := maintenanceActionID(a)
	if id != "act-1806b63b902f" {
		t.Fatal(id)
	}
	a["action_id"] = id
	if got := maintenanceBatchFingerprint([]map[string]any{a}); got != "b3e79eda9da80c444365a22325afce339de6537524fa747c4089bc23b2477c11" {
		t.Fatal(got)
	}
	entry := map[string]any{
		"asn": uint32(64512), "recommended_class": "CORE_CORPORATE",
		"organization": "Банк", "proposed_group": "Банк",
		"active_ipv4_prefixes": []string{"192.0.2.0/24"},
		"decision_record": map[string]any{
			"rules_version": planningRules, "fetched_at": "2026-12-15T08:00:00Z",
			"sources": []string{"b", "a"}, "country_signals": []map[string]string{{"value": "RU"}},
			"ownership_signals": []map[string]string{{"value": "Банк"}},
		},
	}
	if got := admissionEvidenceFingerprint([]map[string]any{entry}); got != "7e2ecd6fd50e1c37243513629931bfc74adbec1d2bd005893c48d24031b2f949" {
		t.Fatal(got)
	}
}

func TestPlanningRegistryTransforms(t *testing.T) {
	before := map[string]string{
		companyPlanFile:    "# companies\nAS64512\tExample\tExample Bank\thttps://example.org\n",
		companyTXTPlanFile: "# companies\nAS64512\tExample\tExample Bank\thttps://example.org\n",
		policyPlanFile:     "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tExample\tDedicated\n",
		overlayPlanFile:    "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tExample CDN\tUS\tverified\t2026-12-15\thttps://example.org/evidence\t-\n",
	}
	entry := map[string]any{"asn": uint32(64513), "proposed_group": " New\tGroup ", "organization": " New\nOrg ", "recommended_class": "LOCAL_CLOUD", "decision_record": map[string]any{"sources": []string{"rdap:ripe-autnum"}}}
	after := planningAdmissionContents(before, []map[string]any{entry})
	after[overlayPlanFile] = before[overlayPlanFile]
	if !strings.HasSuffix(after[companyPlanFile], "AS64513\tNew Group\tNew Org\thttps://rdap.db.ripe.net/autnum/64513\n") || after[companyPlanFile] != after[companyTXTPlanFile] || !strings.Contains(after[policyPlanFile], "SHARED_INFRA\tNew Group\t"+sharedPlanNote+"; LOCAL_CLOUD") {
		t.Fatal(after)
	}
	if err := validatePlanningRegistryContents(after, nil, time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := validatePlanningRegistryContents(after, map[uint32]bool{64513: true}, time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("accepted forbidden ASN")
	}
	action := map[string]any{"action_type": "UPDATE_CORPORATE_GROUP", "original_record": map[string]any{"asn": "AS64512"}, "proposed_record": map[string]any{"group": "Changed"}}
	got, err := applyPlanningActions(companyPlanFile, before[companyPlanFile], []map[string]any{action})
	if err != nil || got != "# companies\nAS64512\tChanged\tExample Bank\thttps://example.org\n" {
		t.Fatalf("%q %v", got, err)
	}
	after[companyPlanFile], after[companyTXTPlanFile] = got, got
	if err := validatePlanningRegistryContents(after, nil, time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("accepted inconsistent company/policy")
	}
	if diff := planningUnifiedDiff(companyPlanFile, before[companyPlanFile], got); !strings.Contains(diff, "-AS64512\tExample\t") || !strings.Contains(diff, "+AS64512\tChanged\t") {
		t.Fatal(diff)
	}
	action["action_type"] = "ADD_ASN"
	if _, err := applyPlanningActions(companyPlanFile, before[companyPlanFile], []map[string]any{action}); err == nil {
		t.Fatal("maintenance bypassed admission")
	}
}

func TestFixedPlanningCoverage(t *testing.T) {
	before := map[string]string{
		companyPlanFile: "AS64512\tBank\tBank\thttps://example.org\n",
		policyPlanFile:  "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tBank\tDedicated\n",
		overlayPlanFile: "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tCDN\tUS\tverified\t2026-12-15\thttps://example.org/evidence\t-\n",
	}
	after := map[string]string{}
	for k, v := range before {
		after[k] = v
	}
	fixed := &planningFixedCoverage{
		Origins:     map[string][]string{"AS64512": {"192.0.2.0/24", "2001:db8::/120"}, "AS64514": {"198.51.100.0/24"}},
		OtherDirect: []string{}, OtherProtected: []string{}, BGPLossDirect: []string{},
	}
	masks := map[string][]string{
		"ru":      {"192.0.2.128/25", "2001:db8::80/121", "198.51.100.0/24"},
		"private": {}, "effective": {}, "mandatory": {"192.0.2.0/25", "2001:db8::/121"}, "admission": {},
	}
	after[policyPlanFile] = strings.ReplaceAll(before[policyPlanFile], "Bank", "Bank Group")
	if got, err := comparePlanningCoverage(before, after, nil, nil, masks, fixed); err != nil || got["protected_lost_v4_ips"] != "0" || got["protected_lost_v6_ips"] != "0" {
		t.Fatalf("%+v %v", got, err)
	}
	after[policyPlanFile] = strings.Split(before[policyPlanFile], "\n")[0] + "\n"
	actions := []map[string]any{{"action_type": "REMOVE_STALE_RULE", "target_file": policyPlanFile, "original_record": map[string]any{"asn": "AS64512"}}}
	if _, err := comparePlanningCoverage(before, after, actions, nil, masks, fixed); err == nil || !strings.Contains(err.Error(), "partial hard overlap") {
		t.Fatalf("whole-ASN removal was not rejected: %v", err)
	}
	after["v41-reviewed-unreachable.tsv"] = "synthetic changed row"
	if _, err := comparePlanningCoverage(before, after, actions, nil, masks, fixed); err == nil || !strings.Contains(err.Error(), "partial hard overlap") {
		t.Fatalf("unmodeled registry bypassed protected removal check: %v", err)
	}
	delete(after, "v41-reviewed-unreachable.tsv")
	if _, err := comparePlanningCoverage(before, after, nil, nil, masks, fixed); err == nil || !strings.Contains(err.Error(), "loss of protected") {
		t.Fatalf("protected loss was not rejected: %v", err)
	}
	masks["ru"] = []string{}
	if _, err := comparePlanningCoverage(before, after, nil, nil, masks, fixed); err == nil || !strings.Contains(err.Error(), "baseline") {
		t.Fatalf("unbound baseline accepted: %v", err)
	}
}
