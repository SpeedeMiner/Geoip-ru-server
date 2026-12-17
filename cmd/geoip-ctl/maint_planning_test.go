package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPlanningFixtureCLI(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON := func(name string, value any) {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		write(name, string(b))
	}
	const stamp = "2026-12-15T08:00:00Z"
	const company = "AS64512\tBank\tExample Bank\thttps://example.org/bank\n"
	write("data/geoip_RU_company_asns.tsv", company)
	write("geoip_RU_company_asns.txt", company)
	write("data/geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tBank\tDedicated\n")
	write("data/v42-verified-service-overlay.tsv", "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tCDN\tUS\tverified\t2026-12-15\thttps://example.org/cdn\t-\n")
	write("data/v41-global-infrastructure-asns.tsv", "ASN\tPOLICY\nAS714\tDENY_GEOIP_ONLY\n")
	claim := func(source, issuer, dataset, family, kind, value string) map[string]string {
		return map[string]string{"source": source, "issuer": issuer, "dataset": dataset, "upstream_lineage": family, "source_family": family, "target": "AS64513", "object_id": "AS64513", "observed_at": stamp, "claim_type": kind, "value": value}
	}
	entry := map[string]any{
		"asn": 64513, "organization": "New Bank", "proposed_group": "New Bank", "recommended_class": "CORE_CORPORATE",
		"regional_affiliation": "RU", "evidence_status": "SUFFICIENT", "ownership_confidence": "HIGH", "regional_confidence": "HIGH",
		"announcement_status": "ACTIVE", "false_direct_risk": "LOW", "lifecycle_status": "MANUAL_REVIEW", "automatic_admission": false,
		"active_ipv4_prefixes": []string{"203.0.113.0/24"}, "active_ipv6_prefixes": []string{"2001:db8:1::/120"},
		"decision_record": map[string]any{
			"rules_version": "v42-auto-research-v3-lineage-go-advisory", "fetched_at": stamp,
			"conflicts": []string{}, "mandatory_source_errors": []string{},
			"sources":           []string{"rdap:ripe-autnum", "ripestat:rir-stats-country", "ripestat:announced-prefixes", "peeringdb:net"},
			"ownership_signals": []map[string]string{claim("rdap:ripe-autnum", "RIPE_NCC", "RDAP", "RIR_REGISTRATION", "ORGANIZATION_IDENTITY", "new bank"), claim("peeringdb:net", "PEERINGDB", "NET", "PEERINGDB", "ORGANIZATION_IDENTITY", "new bank")},
			"country_signals":   []map[string]string{claim("ripestat:rir-stats-country", "RIR", "DELEGATED", "RIR_REGISTRATION", "REGIONAL_AFFILIATION", "RU"), claim("peeringdb:website", "PEERINGDB", "NET", "PEERINGDB", "REGIONAL_AFFILIATION", "RU")},
		},
	}
	writeJSON("research.json", map[string]any{"schema": "v42-asn-research-state-v1", "candidates": map[string]any{"64513": entry}})
	writeJSON("maintenance.json", map[string]any{"schema": "v42-maintenance-actions-v1", "batches": map[string]any{}})
	writeJSON("findings.json", map[string]any{"schema": "v42-findings-state-v1", "state_version": 0, "findings": map[string]any{}, "corrective_actions": map[string]any{}, "incidents": []any{}})
	writeJSON("review-state.json", map[string]any{"entries": map[string]any{}})
	actions := []map[string]any{}
	for _, target := range []string{"geoip_RU_company_asns.tsv", "geoip_RU_company_asn_policy.tsv"} {
		actions = append(actions, map[string]any{
			"action_type": "UPDATE_CORPORATE_GROUP", "target_file": target, "source_key": target, "subject_asn": 64512,
			"original_record": map[string]any{"asn": "AS64512", "group": "Bank"}, "proposed_record": map[string]any{"group": "Bank Group"},
			"reason": "fixture", "rules_version": "v42-auto-research-v3-lineage", "evidence_fingerprint": "fixture-evidence", "evidence_fetched_at": stamp,
		})
	}
	writeJSON("report.json", map[string]any{"schema": "v42-review-schedule-v3", "proposed_maintenance_actions": actions})
	fixture := map[string]any{
		"as_of": stamp, "base_sha": strings.Repeat("a", 40), "data_dir": "data",
		"research_state": "research.json", "maintenance_state": "maintenance.json",
		"findings_state": "findings.json", "review_state": "review-state.json", "review_report": "report.json",
		"locks":     map[string]any{"active_pr_locked": false, "active_prs": []int{}},
		"preflight": map[string]any{"token_ok": true, "reason": "ok"},
		"coverage_masks": map[string][]string{
			"ru": {"192.0.2.0/24", "198.51.100.0/24"}, "private": {}, "effective": {}, "mandatory": {"203.0.113.0/25"}, "admission": {},
		},
		"fixed_coverage": map[string]any{
			"asn_prefixes": map[string][]string{"AS64512": {"192.0.2.0/24"}, "AS64514": {"198.51.100.0/24"}},
			"other_direct": []string{}, "other_protected": []string{}, "bgp_loss_direct": []string{},
		},
	}
	writeJSON("fixture.json", fixture)
	snapshot := func() map[string]string {
		t.Helper()
		result := map[string]string{}
		if err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			if err == nil {
				result[path] = string(b)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return result
	}
	run := func(args []string, wantOK bool) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := runMaint(args, &stdout, &stderr)
		if (code == exitOK) != wantOK {
			t.Fatalf("%v: code=%d stderr=%s", args, code, stderr.String())
		}
		return stdout.String()
	}
	for _, op := range [][]string{{"asn-admission", "plan"}, {"actions", "from-reports"}} {
		args := append(append([]string{}, op...), "--dry-run-fixture", filepath.Join(root, "fixture.json"))
		before := snapshot()
		output := run(args, true)
		var plan map[string]any
		if err := json.Unmarshal([]byte(output), &plan); err != nil {
			t.Fatal(err)
		}
		preview, ok := plan["preview"].(map[string]any)
		if !ok || plan["has_changes"] != false || plan["automatic_admission"] != false || plan["decision"] != "MANUAL_REVIEW" || preview["has_preview_changes"] != true {
			t.Fatalf("unexpected %s preview: %s", op[0], output)
		}
		if op[0] == "asn-admission" && fmt.Sprint(plan["potential_direct_v4_ips"]) != "128" {
			t.Fatalf("mandatory interval subtraction failed: %s", output)
		}
		if op[0] == "actions" && !strings.Contains(output, "Bank Group") {
			t.Fatal("missing maintenance preview")
		}
		if run(args, true) != output || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("non-deterministic output or modified fixture")
		}
		run(append(args, "--output", filepath.Join(root, "forbidden.json")), false)
		if !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("writer flag modified fixture")
		}
	}
	// Missing TXT and nonlocal paths fail before a preview can be produced.
	fixture["company_txt"] = "../outside.txt"
	writeJSON("fixture.json", fixture)
	run([]string{"asn-admission", "plan", "--dry-run-fixture", filepath.Join(root, "fixture.json")}, false)
}

func TestPlanningFixtureCLINegativeAndBoundary(t *testing.T) {
	const stamp = "2026-12-15T08:00:00Z"
	setup := func(t *testing.T) (string, func(string, string), func(string, any), func([]string, bool) (string, string), func() map[string]string) {
		t.Helper()
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		write := func(name, value string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		writeJSON := func(name string, value any) {
			t.Helper()
			b, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			write(name, string(b))
		}
		const company = "AS64512\tBank\tExample Bank\thttps://example.org/bank\nAS64515\tCloud\tExample Cloud\thttps://example.org/cloud\n"
		write("data/geoip_RU_company_asns.tsv", company)
		write("geoip_RU_company_asns.txt", company)
		write("data/geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tBank\tDedicated\nAS64515\tSHARED_INFRA\tCloud\tShared\n")
		write("data/v42-verified-service-overlay.tsv", "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tCDN\tUS\tverified\t2026-12-15\thttps://example.org/cdn\t-\n")
		write("data/v41-global-infrastructure-asns.tsv", "ASN\tPOLICY\nAS714\tDENY_GEOIP_ONLY\n")
		write("data/v41-static-overrides.tsv", "cidr\tasn\treason\tadded_date\treview_after\n203.0.113.0/25\tAS64512\tbackup\t2026-12-01\t2027-03-01\n")
		write("data/v41-routing-fixtures.tsv", "service\taddress\texpected\tevidence_type\tevidence_url\tverified_date\treview_after\nbank\t192.0.2.10\tDIRECT\trdap\thttps://example.org/r\t2026-12-01\t2027-03-01\n")
		writeJSON("research.json", map[string]any{"schema": "v42-asn-research-state-v1", "candidates": map[string]any{}})
		writeJSON("maintenance.json", map[string]any{"schema": "v42-maintenance-actions-v1", "batches": map[string]any{}})
		writeJSON("findings.json", map[string]any{"schema": "v42-findings-state-v1", "state_version": 0, "findings": map[string]any{}, "corrective_actions": map[string]any{}, "incidents": []any{}})
		writeJSON("review-state.json", map[string]any{"entries": map[string]any{}})
		writeJSON("report.json", map[string]any{"schema": "v42-review-schedule-v3", "proposed_maintenance_actions": []any{}})
		writeJSON("fixture.json", map[string]any{
			"as_of": stamp, "base_sha": strings.Repeat("a", 40), "data_dir": "data",
			"research_state": "research.json", "maintenance_state": "maintenance.json",
			"findings_state": "findings.json", "review_state": "review-state.json", "review_report": "report.json",
			"locks":     map[string]any{"active_pr_locked": false, "active_prs": []int{}},
			"preflight": map[string]any{"token_ok": true, "reason": "ok"},
			"coverage_masks": map[string][]string{
				"ru": {"192.0.2.128/25", "198.51.100.0/24", "203.0.113.0/25"}, "private": {}, "effective": {}, "mandatory": {"192.0.2.0/25"}, "admission": {},
			},
			"fixed_coverage": map[string]any{
				"asn_prefixes": map[string][]string{"AS64512": {"192.0.2.0/24"}, "AS64514": {"198.51.100.0/24"}},
				"other_direct": []string{"203.0.113.0/25"}, "other_protected": []string{}, "bgp_loss_direct": []string{},
			},
		})
		run := func(args []string, wantOK bool) (string, string) {
			t.Helper()
			var stdout, stderr bytes.Buffer
			code := runMaint(args, &stdout, &stderr)
			if (code == exitOK) != wantOK {
				t.Fatalf("%v: code=%d stdout=%s stderr=%s", args, code, stdout.String(), stderr.String())
			}
			return stdout.String(), stderr.String()
		}
		snap := func() map[string]string {
			t.Helper()
			res := map[string]string{}
			if err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				b, err := os.ReadFile(p)
				if err == nil {
					res[p] = string(b)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return res
		}
		return root, write, writeJSON, run, snap
	}

	t.Run("blocked_add_asn_and_immutable_target", func(t *testing.T) {
		root, _, writeJSON, run, snap := setup(t)
		writeJSON("report.json", map[string]any{"schema": "v42-review-schedule-v3", "proposed_maintenance_actions": []map[string]any{
			{"action_type": "ADD_ASN", "target_file": "geoip_RU_company_asns.tsv", "source_key": "add", "subject_asn": 64519, "proposed_record": map[string]any{"asn": "AS64519"}, "evidence_fetched_at": stamp},
			{"action_type": "REMOVE_STALE_RULE", "target_file": "v41-global-infrastructure-asns.tsv", "source_key": "imm", "subject_asn": 714, "original_record": map[string]any{"asn": "AS714"}, "evidence_fetched_at": stamp},
		}})
		before := snap()
		out, _ := run([]string{"actions", "from-reports", "--dry-run-fixture", filepath.Join(root, "fixture.json")}, true)
		var plan map[string]any
		if err := json.Unmarshal([]byte(out), &plan); err != nil {
			t.Fatal(err)
		}
		preview := plan["preview"].(map[string]any)
		if plan["has_changes"] != false || plan["automatic_admission"] != false || plan["decision"] != "MANUAL_REVIEW" || preview["has_preview_changes"] != false {
			t.Fatalf("unexpected plan: %s", out)
		}
		if len(plan["selected_actions"].([]any)) != 0 || len(plan["blocked_actions"].([]any)) != 2 || !reflect.DeepEqual(before, snap()) {
			t.Fatalf("expected 2 blocked actions and untouched files: %s", out)
		}
	})

	t.Run("reject_forged_pass_without_bgp_resilience", func(t *testing.T) {
		root, _, writeJSON, run, snap := setup(t)
		writeJSON("report.json", map[string]any{"schema": "v42-review-schedule-v3", "proposed_maintenance_actions": []map[string]any{{
			"action_type": "REMOVE_STALE_RULE", "target_file": "v41-static-overrides.tsv", "source_key": "st", "subject_asn": 64512,
			"original_record": map[string]any{"cidr": "203.0.113.0/25", "asn": "AS64512"}, "evidence_fetched_at": stamp,
			"requires_fixed_input_comparison": true,
			"mandatory_check_results":         map[string]any{"fixed_input_comparison": "PASS", "bgp_loss_resilient": "PASS"},
		}}})
		before := snap()
		_, stderr := run([]string{"actions", "from-reports", "--dry-run-fixture", filepath.Join(root, "fixture.json")}, false)
		if !strings.Contains(stderr, "BGP-loss resilience") || !reflect.DeepEqual(before, snap()) {
			t.Fatalf("expected BGP-loss rejection without file mutation, stderr=%s", stderr)
		}
	})

	t.Run("reject_whole_protected_asn_removal_on_partial_hard_overlap", func(t *testing.T) {
		root, _, writeJSON, run, snap := setup(t)
		writeJSON("report.json", map[string]any{"schema": "v42-review-schedule-v3", "proposed_maintenance_actions": []map[string]any{
			{"action_type": "REMOVE_STALE_RULE", "target_file": "geoip_RU_company_asns.tsv", "source_key": "rm1", "subject_asn": 64512, "original_record": map[string]any{"asn": "AS64512"}, "evidence_fetched_at": stamp},
			{"action_type": "REMOVE_STALE_RULE", "target_file": "geoip_RU_company_asn_policy.tsv", "source_key": "rm2", "subject_asn": 64512, "original_record": map[string]any{"asn": "AS64512"}, "evidence_fetched_at": stamp},
		}})
		before := snap()
		_, stderr := run([]string{"actions", "from-reports", "--dry-run-fixture", filepath.Join(root, "fixture.json")}, false)
		if !strings.Contains(stderr, "partial hard overlap") || !reflect.DeepEqual(before, snap()) {
			t.Fatalf("expected partial hard overlap rejection, stderr=%s", stderr)
		}
	})

	t.Run("routing_fixture_edit_stays_unvalidated", func(t *testing.T) {
		root, _, writeJSON, run, snap := setup(t)
		writeJSON("report.json", map[string]any{"schema": "v42-review-schedule-v3", "proposed_maintenance_actions": []map[string]any{{
			"action_type": "UPDATE_VERIFIED_PREFIXES", "target_file": "v41-routing-fixtures.tsv", "source_key": "rt",
			"original_record": map[string]any{"service": "bank", "address": "192.0.2.10"},
			"proposed_record": map[string]any{"expected": "PROXY"}, "evidence_fetched_at": stamp,
		}}})
		before := snap()
		out, _ := run([]string{"actions", "from-reports", "--dry-run-fixture", filepath.Join(root, "fixture.json")}, true)
		var plan map[string]any
		if err := json.Unmarshal([]byte(out), &plan); err != nil {
			t.Fatal(err)
		}
		cmp := plan["preview"].(map[string]any)["fixed_input_comparison"].(map[string]any)
		if cmp["status"] != "UNVALIDATED" || plan["has_changes"] != false || !reflect.DeepEqual(before, snap()) {
			t.Fatalf("expected UNVALIDATED without mutation: %s", out)
		}
	})

	t.Run("reject_company_tsv_txt_mismatch_and_malformed_fixture", func(t *testing.T) {
		root, write, _, run, _ := setup(t)
		write("geoip_RU_company_asns.txt", "AS64512\tOther\tExample Bank\thttps://example.org/bank\n")
		_, stderr := run([]string{"actions", "from-reports", "--dry-run-fixture", filepath.Join(root, "fixture.json")}, false)
		if !strings.Contains(stderr, "mismatch") {
			t.Fatalf("expected TSV/TXT mismatch error, stderr=%s", stderr)
		}
		write("fixture.json", `{"as_of":"`+stamp+`","base_sha":"bad","unknown":true}`)
		run([]string{"actions", "from-reports", "--dry-run-fixture", filepath.Join(root, "fixture.json")}, false)
	})
}
