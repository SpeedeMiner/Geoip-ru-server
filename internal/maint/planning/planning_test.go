package planning

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestAdmissionReviewOrganizationNormalization(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	masks, err := planningFixtureMasks(map[string][]string{"ru": {}, "private": {}, "effective": {}, "mandatory": {}, "admission": {}})
	if err != nil {
		t.Fatal(err)
	}
	entry := planningCandidate(64512, now, "JSC Example LLC", []string{"198.51.100.0/26"}, nil)
	entry["lifecycle_status"], entry["recommended_class"], entry["false_direct_risk"] = "MANUAL_REVIEW", "CORE_CORPORATE", "LOW"
	owner := entry["decision_record"].(map[string]any)["ownership_signals"].([]map[string]string)
	owner[1]["value"] = "example"
	if _, _, reason := admissionReviewEvidence(entry, 64512, nil, nil, masks, now); reason != "" {
		t.Fatalf("normalized identity rejected: %s", reason)
	}
	owner[1]["value"] = "different organization"
	if _, _, reason := admissionReviewEvidence(entry, 64512, nil, nil, masks, now); reason != "conflicting_evidence_lineages" {
		t.Fatalf("different identity accepted: %s", reason)
	}
}

func TestAdmissionPlanCorePrioritizesUncovered(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dataDir, "v41-reviewed-rkn-ip-records.tsv"), "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n198.51.100.128/25\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.org/\n")
	write(filepath.Join(dataDir, "v41-telegram-official-cidrs.txt"), "91.108.4.0/22\n2001:b28:f23d::/48\n")
	write(filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv"), "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n")
	write(filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv"), "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n")
	for _, name := range []string{"geoip_RU_v41_blocked_ip_exclusions.txt", "geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum", "geoip_RU_blocked_ip_exact_and_legacy_hard.txt", "v41-block-inputs.tar.gz"} {
		if err := os.Remove(filepath.Join(releaseDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	manifestPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	manifest, err := readJSONMap(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest["core_blocks"] = true
	manifest["regional_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	manifest["reviewed_ipv6_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	manifest["telegram_official"].(map[string]any)["input_sha256"] = sha256HexFile(t, filepath.Join(dataDir, "v41-telegram-official-cidrs.txt"))
	hashes := manifest["input_sha256"].(map[string]any)
	hashes["regional_admission_exclusions"] = sha256HexFile(t, filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv"))
	hashes["reviewed_ipv6_admission_exclusions"] = sha256HexFile(t, filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv"))
	if err := writeJSON(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	releasePath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	release, err := readJSONMap(releasePath)
	if err != nil {
		t.Fatal(err)
	}
	asset, err := replay.DescribeAsset(manifestPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	release["assets"].(map[string]any)["geoip_RU_v41_manifest.json"] = asset
	if err := writeJSON(releasePath, release); err != nil {
		t.Fatal(err)
	}
	hard, err := discoveryinput.ReadDiscoveryBlockFeed(releaseDir, dataDir, filepath.Join(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
	if err != nil {
		t.Fatal(err)
	}
	masks := loadResearchCoverageFrom(releaseDir, dataDir, &hard)
	if len(masks.errors) != 0 {
		t.Fatal(masks.errors)
	}
	company, err := os.ReadFile(filepath.Join(dataDir, companyPlanFile))
	if err != nil {
		t.Fatal(err)
	}
	companyTXT := filepath.Join(t.TempDir(), companyTXTPlanFile)
	write(companyTXT, string(company))
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		v4, v6 []string
	}{
		{"ipv4", []string{"198.51.100.0/26"}, nil},
		{"ipv6", nil, []string{"2001:db8:2::/48"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := func(asn uint32, v4, v6 []string) map[string]any {
				c := planningCandidate(asn, now, "Example", v4, v6)
				c["lifecycle_status"], c["recommended_class"], c["false_direct_risk"] = "MANUAL_REVIEW", "CORE_CORPORATE", "LOW"
				coverage, err := computeExactResearchCoverage(v4, v6, masks)
				if err != nil {
					t.Fatal(err)
				}
				c["coverage"] = coverage
				return c
			}
			statePath, planPath := filepath.Join(t.TempDir(), "state.json"), filepath.Join(t.TempDir(), "plan.json")
			state := map[string]any{"schema": "v42-asn-research-state-v1", "state_version": 1, "candidates": map[string]any{
				"64520": candidate(64520, []string{"192.0.2.0/24"}, nil),
				"64521": candidate(64521, tc.v4, tc.v6),
			}}
			if tc.name == "ipv6" {
				// Cached coverage can be stale after a release change.
				entries := state["candidates"].(map[string]any)
				entries["64520"].(map[string]any)["coverage"] = map[string]any{"uncovered_v4_ips": "256", "uncovered_v6_ips": "0"}
				entries["64521"].(map[string]any)["coverage"] = map[string]any{"uncovered_v4_ips": "0", "uncovered_v6_ips": "0"}
			}
			if err := writeJSON(statePath, state); err != nil {
				t.Fatal(err)
			}
			err := RunASNAdmissionPlanWithOptions(ASNAdmissionPlanOptions{StatePath: statePath, DataDir: dataDir, ReleaseDir: releaseDir, CompanyTXTPath: companyTXT, MaxBatchASNs: 1, SetMaxBatchASNs: true, DryRun: true, OutPath: planPath, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			plan, err := readJSONMap(planPath)
			if err != nil || plan["has_changes"] != true || !reflect.DeepEqual(toIntSlice(plan["selected_asns"]), []int{64521}) {
				t.Fatalf("unexpected plan: %+v, %v", plan, err)
			}
		})
	}
}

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
	if len(p["selected_actions"].([]map[string]any)) != 0 || p["blocked_actions"].([]map[string]any)[0]["rejection_reason"] != "global_guard_forbidden:AS64512" {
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
	items := []ReviewItem{{Entry: "overdue", Status: "OVERDUE", Investigation: map[string]any{"next_recheck_at": now.Add(time.Hour).Format(time.RFC3339)}}, {Entry: "backoff", Status: "DUE_SOON", Investigation: map[string]any{"next_recheck_at": now.Add(time.Hour).Format(time.RFC3339)}}}
	for i := 0; i < 25; i++ {
		items = append(items, ReviewItem{Entry: fmt.Sprint(i), Status: "AGED"})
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
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	after[policyPlanFile] = strings.ReplaceAll(before[policyPlanFile], "Bank", "Bank Group")
	if got, err := comparePlanningCoverage(before, after, nil, nil, masks, fixed, now); err != nil || got["protected_lost_v4_ips"] != "0" || got["protected_lost_v6_ips"] != "0" {
		t.Fatalf("%+v %v", got, err)
	}
	after[policyPlanFile] = strings.Split(before[policyPlanFile], "\n")[0] + "\n"
	actions := []map[string]any{{"action_type": "REMOVE_STALE_RULE", "target_file": policyPlanFile, "original_record": map[string]any{"asn": "AS64512"}}}
	if _, err := comparePlanningCoverage(before, after, actions, nil, masks, fixed, now); err == nil || !strings.Contains(err.Error(), "partial hard overlap") {
		t.Fatalf("whole-ASN removal was not rejected: %v", err)
	}
	after["v41-unmodeled-synthetic.tsv"] = "synthetic changed row"
	if _, err := comparePlanningCoverage(before, after, actions, nil, masks, fixed, now); err == nil || !strings.Contains(err.Error(), "partial hard overlap") {
		t.Fatalf("unmodeled registry bypassed protected removal check: %v", err)
	}
	delete(after, "v41-unmodeled-synthetic.tsv")
	if _, err := comparePlanningCoverage(before, after, nil, nil, masks, fixed, now); err == nil || !strings.Contains(err.Error(), "loss of protected") {
		t.Fatalf("protected loss was not rejected: %v", err)
	}
	masks["ru"] = []string{}
	if _, err := comparePlanningCoverage(before, after, nil, nil, masks, fixed, now); err == nil || !strings.Contains(err.Error(), "baseline") {
		t.Fatalf("unbound baseline accepted: %v", err)
	}
}

func TestPlanningPythonParityAndAliases(t *testing.T) {
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	// Python whitespace & splitlines parity.
	if got := sanitizePlanningField("  foo\vbar\x1cbaz\fqux  "); got != "foo bar baz qux" {
		t.Fatalf("sanitizePlanningField: %q", got)
	}
	if lines := planningSplitLines("a\r\nb\vc\u2028d", false); !reflect.DeepEqual(lines, []string{"a", "b", "c", "d"}) {
		t.Fatalf("planningSplitLines: %#v", lines)
	}
	if got := planningNormalizeASNText(" as0064512 "); got != "AS64512" || planningNormalizeASNText("ASabc") != "" {
		t.Fatalf("planningNormalizeASNText: %q", got)
	}
	// Short legacy rows are padded; surplus cells are refused.
	if rows, err := planningRowsFromText(companyPlanFile, "AS64512\tBank\n"); err != nil || rows["AS64512"]["evidence"] != "" {
		t.Fatalf("short row: %+v %v", rows, err)
	}
	if _, err := planningRowsFromText(companyPlanFile, "AS64512\tBank\tOrg\thttps://example.org\textra\n"); err == nil {
		t.Fatal("surplus cells accepted")
	}
	// Policy header aliases, case-insensitive lookup, null preservation, non-scalar rejection.
	policy := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tBank\tDedicated\n"
	act := map[string]any{
		"action_type":     "RECLASSIFY_POLICY_CLASS",
		"original_record": map[string]any{"ASN": "as0064512"},
		"proposed_record": map[string]any{"EXCEPTION_CLASS": "SHARED_INFRA", "COMPANY_GROUP": nil, "POLICY_NOTE": "Shared\vNote"},
	}
	got, err := applyPlanningActions(policyPlanFile, policy, []map[string]any{act})
	if err != nil || !strings.Contains(got, "AS64512\tSHARED_INFRA\tBank\tShared Note\n") {
		t.Fatalf("alias apply failed: %q %v", got, err)
	}
	badAct := map[string]any{
		"action_type":     "RECLASSIFY_POLICY_CLASS",
		"original_record": map[string]any{"asn": "AS64512"},
		"proposed_record": map[string]any{"note": []string{"non-scalar"}},
	}
	if _, err := applyPlanningActions(policyPlanFile, policy, []map[string]any{badAct}); err == nil {
		t.Fatal("non-scalar proposed_record accepted")
	}
	// Policy validation: immutable file, renewal identity mutation, static removal flags, partial-overlap finding.
	regs := map[string]map[string]map[string]any{
		policyPlanFile:     {"AS64512": {"asn": "AS64512", "policy_class": "CORE_CORPORATE", "group": "Bank", "note": "Dedicated"}},
		planningBYOIPFile:  {"198.51.100.0/24|Bank": {"prefix": "198.51.100.0/24", "company": "Bank", "evidence_url": "https://example.org/byoip", "checked_on": "2026-12-01", "review_after": "2027-03-01"}},
		planningStaticFile: {"203.0.113.0/24|AS64512": {"cidr": "203.0.113.0/24", "asn": "AS64512", "reason": "backup", "added_date": "2026-12-01", "review_after": "2027-03-01"}},
	}
	stamp := now.Format(time.RFC3339)
	cases := []struct {
		name, want string
		action     map[string]any
	}{
		{"immutable", "protected_immutable_file:v41-global-infrastructure-asns.tsv", map[string]any{
			"action_type": "REMOVE_STALE_RULE", "target_file": "v41-global-infrastructure-asns.tsv", "evidence_fetched_at": stamp, "original_record": map[string]any{"asn": "AS714"},
		}},
		{"renew_changes_prefix", "renewal_changes_row_identity_or_coverage", map[string]any{
			"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile, "evidence_fetched_at": stamp,
			"original_record": map[string]any{"prefix": "198.51.100.0/24", "company": "Bank"},
			"proposed_record": map[string]any{"prefix": "198.51.101.0/24", "review_after": "2027-06-01"},
		}},
		{"static_remove_no_flag", "missing_fixed_input_comparison_flag", map[string]any{
			"action_type": "REMOVE_STALE_RULE", "target_file": planningStaticFile, "evidence_fetched_at": stamp,
			"original_record": map[string]any{"cidr": "203.0.113.0/24", "asn": "AS64512"},
		}},
		{"static_remove_no_bgp", "bgp_loss_resilience_not_confirmed", map[string]any{
			"action_type": "REMOVE_STALE_RULE", "target_file": planningStaticFile, "evidence_fetched_at": stamp,
			"requires_fixed_input_comparison": true, "mandatory_check_results": map[string]any{"fixed_input_comparison": "PASS"},
			"original_record": map[string]any{"cidr": "203.0.113.0/24", "asn": "AS64512"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := planMaintenanceReview([]map[string]any{tc.action}, regs, nil, nil, now)
			blocked := p["blocked_actions"].([]map[string]any)
			if len(p["selected_actions"].([]map[string]any)) != 0 || len(blocked) != 1 || blocked[0]["rejection_reason"] != tc.want {
				t.Fatalf("got %+v, want %s", blocked, tc.want)
			}
		})
	}
	// Partial hard overlap finding emits INTERVAL_CORRECTION_REQUIRES_REVIEW, never REMOVE_STALE_RULE.
	findings := map[string]any{"findings": map[string]any{"AS64512:PARTIAL_HARD": map[string]any{
		"asn": 64512, "status": "CONFIRMED", "recommended_action": "OPEN_CORRECTIVE_PR_AND_BLOCK_PUBLICATION",
		"rules_version": findingsRules, "resolution": "Partial hard overlap", "evidence_fingerprint": "fp1", "last_researched": stamp,
	}}}
	fActs := findingsPlanningActions(findings, regs)
	if len(fActs) != 1 || fActs[0]["action_type"] != "INTERVAL_CORRECTION_REQUIRES_REVIEW" {
		t.Fatalf("unexpected finding actions: %+v", fActs)
	}
	fp := planMaintenanceReview(fActs, regs, nil, nil, now)
	if len(fp["selected_actions"].([]map[string]any)) != 0 || fp["blocked_actions"].([]map[string]any)[0]["rejection_reason"] != "interval_correction_requires_review" {
		t.Fatalf("partial overlap finding not blocked: %+v", fp)
	}
	// Non-ASN row conflicts are detected and reported in conflict_details.
	nonASN1 := map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile, "source_key": "k1", "evidence_fetched_at": stamp, "original_record": map[string]any{"prefix": "198.51.100.0/24", "company": "Bank"}, "proposed_record": map[string]any{"review_after": "2027-04-01"}}
	nonASN2 := map[string]any{"action_type": "RENEW_REVIEW_DATE", "target_file": planningBYOIPFile, "source_key": "k2", "evidence_fetched_at": stamp, "original_record": map[string]any{"prefix": "198.51.100.0/24", "company": "Bank"}, "proposed_record": map[string]any{"review_after": "2027-05-01"}}
	cp := planMaintenanceReview([]map[string]any{nonASN1, nonASN2}, regs, nil, nil, now)
	if len(cp["selected_actions"].([]map[string]any)) != 0 || len(cp["conflict_details"].([]map[string]any)) != 1 {
		t.Fatalf("expected non-ASN conflict: %+v", cp)
	}
}

func TestPlanningClassAwareCoverageAndRegistries(t *testing.T) {
	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	base := map[string]string{
		companyPlanFile:       "AS64512\tBank\tBank\thttps://example.org/bank\nAS64515\tCloud\tCloud\thttps://example.org/cloud\n",
		policyPlanFile:        "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tBank\tDedicated\nAS64515\tSHARED_INFRA\tCloud\tShared\n",
		overlayPlanFile:       "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tCDN\tUS\tverified\t2026-12-15\thttps://example.org/cdn\t-\n",
		planningStaticFile:    "cidr\tasn\treason\tadded_date\treview_after\n203.0.113.0/25\tAS64512\tbackup\t2026-12-01\t2027-03-01\n",
		planningBYOIPFile:     "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n198.51.100.128/25\tBank\thttps://example.org/byoip\t2026-12-01\t2027-03-01\n",
		planningRetentionFile: "prefix\tprevious_release\treview_on\n192.0.2.0/24\t" + strings.Repeat("b", 40) + "\t2026-12-20\n",
		planningRegionalFile:  "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n203.0.113.128/25\tRU\tDE\tAS64515\t2026-12-01\n",
		planningRoutingFile:   "service\taddress\texpected\tevidence_type\tevidence_url\tverified_date\treview_after\nbank\t192.0.2.10\tDIRECT\trdap\thttps://example.org/r\t2026-12-01\t2027-03-01\n",
	}
	clone := func() map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		return out
	}
	fixed := &planningFixedCoverage{
		Origins:        map[string][]string{"AS64512": {"192.0.2.0/24"}, "AS64514": {"198.51.100.0/25"}, "AS64515": {"203.0.113.128/25"}},
		OtherDirect:    []string{"203.0.113.0/25", "203.0.113.128/25"},
		OtherProtected: []string{},
		BGPLossDirect:  []string{"203.0.113.0/25"},
		Antifilter:     []string{"192.0.2.0/25"},
		HoldActive:     []string{"192.0.2.0/24"},
	}
	// Before: AS64512 (CORE_CORPORATE) is exempt from antifilter; 198.51.100.128/25 is BYOIP (partially overlapping mandatory 198.51.100.192/26);
	// 203.0.113.128/25 is in regional admission exclusion; 203.0.113.0/25 is in static + OtherDirect.
	masks := map[string][]string{
		"ru":        {"192.0.2.0/24", "198.51.100.0/25", "198.51.100.128/26", "203.0.113.0/25"},
		"private":   {},
		"effective": {},
		"mandatory": {"198.51.100.192/26"},
		"admission": {"203.0.113.128/25"},
	}
	// 1) Static override removal with BGP-loss resilience PASSES.
	after := clone()
	after[planningStaticFile] = "cidr\tasn\treason\tadded_date\treview_after\n"
	staticAct := []map[string]any{{"action_id": "act-static", "action_type": "REMOVE_STALE_RULE", "target_file": planningStaticFile, "original_record": map[string]any{"cidr": "203.0.113.0/25", "asn": "AS64512"}}}
	if got, err := comparePlanningCoverage(base, after, staticAct, nil, masks, fixed, now); err != nil || got["status"] != "FIXTURE_INTERVAL_CHECK" || got["class_aware"] != true {
		t.Fatalf("static removal with BGP resilience failed: %+v %v", got, err)
	}
	// 2) Static override removal without BGP-loss resilience FAILS.
	noBGP := *fixed
	noBGP.BGPLossDirect = []string{}
	if _, err := comparePlanningCoverage(base, after, staticAct, nil, masks, &noBGP, now); err == nil || !strings.Contains(err.Error(), "BGP-loss resilience") {
		t.Fatalf("expected BGP-loss failure, got: %v", err)
	}
	// 3) BYOIP removal with partial mandatory hard overlap FAILS.
	after = clone()
	after[planningBYOIPFile] = "prefix\tcompany\tevidence_url\tchecked_on\treview_after\n"
	byoipAct := []map[string]any{{"action_type": "REMOVE_STALE_RULE", "target_file": planningBYOIPFile, "original_record": map[string]any{"prefix": "198.51.100.128/25", "company": "Bank"}}}
	if _, err := comparePlanningCoverage(base, after, byoipAct, nil, masks, fixed, now); err == nil || !strings.Contains(err.Error(), "partial hard overlap") {
		t.Fatalf("expected BYOIP partial hard overlap rejection, got: %v", err)
	}
	// 4) Removing regional exclusion that expands DIRECT FAILS (unsupported DIRECT expansion).
	after = clone()
	after[planningRegionalFile] = "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n"
	if _, err := comparePlanningCoverage(base, after, nil, nil, masks, fixed, now); err == nil || !strings.Contains(err.Error(), "unsupported DIRECT expansion") {
		t.Fatalf("expected DIRECT expansion rejection, got: %v", err)
	}
	// 5) Retention edit without HoldActive stays UNVALIDATED (never PASS).
	after = clone()
	after[planningRetentionFile] = "prefix\tprevious_release\treview_on\n192.0.2.0/24\t" + strings.Repeat("b", 40) + "\t2026-12-21\n"
	noHold := *fixed
	noHold.HoldActive = nil
	retAct := []map[string]any{{"action_id": "act-ret", "action_type": "RENEW_REVIEW_DATE", "target_file": planningRetentionFile}}
	if got, err := comparePlanningCoverage(base, after, retAct, nil, masks, &noHold, now); err != nil || got["status"] != "UNVALIDATED" || got["action_checks"].([]map[string]any)[0]["status"] != "UNVALIDATED" {
		t.Fatalf("expected UNVALIDATED for unmodeled hold activity: %+v %v", got, err)
	}
	// 6) Routing fixture assertion change stays UNVALIDATED (never PASS).
	after = clone()
	after[planningRoutingFile] = strings.ReplaceAll(base[planningRoutingFile], "\tDIRECT\t", "\tPROXY\t")
	rtAct := []map[string]any{{"action_id": "act-rt", "action_type": "UPDATE_VERIFIED_PREFIXES", "target_file": planningRoutingFile}}
	if got, err := comparePlanningCoverage(base, after, rtAct, nil, masks, fixed, now); err != nil || got["status"] != "UNVALIDATED" || got["action_checks"].([]map[string]any)[0]["status"] != "UNVALIDATED" {
		t.Fatalf("expected UNVALIDATED for routing fixture assertion edit: %+v %v", got, err)
	}
	// 7) compareAdmissionCoverage with fixed == nil returns UNVALIDATED.
	if got, err := compareAdmissionCoverage(base, base, nil, nil, masks, nil, now); err != nil || got["status"] != "UNVALIDATED" {
		t.Fatalf("expected UNVALIDATED without fixed coverage: %+v %v", got, err)
	}
}
