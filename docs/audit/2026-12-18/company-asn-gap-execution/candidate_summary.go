package main

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

func coverageDisposition(announced, covered, missing string) string {
	switch {
	case announced == "0":
		return "NO_ROUTES_OBSERVED"
	case missing == "0":
		return "FULL"
	case covered == "0":
		return "NONE"
	default:
		return "PARTIAL"
	}
}

func writeCandidateSummary(out string, raw []byte, inventoryPath string, inventory [][]string, rows []map[string]any) {
	if len(raw) == 0 {
		return
	}
	var state struct {
		StateVersion int                       `json:"state_version"`
		Candidates   map[string]map[string]any `json:"candidates"`
	}
	require(json.Unmarshal(raw, &state) == nil, "candidate state JSON")
	candidates := map[uint32][]string{}
	for _, r := range inventory[1:] {
		candidates[must(bgpindex.ParseASNToken(r[0]))] = r
	}
	supplied := map[uint32][]string{}
	expanded := must(os.ReadFile(filepath.Join(filepath.Dir(inventoryPath), "sources", "geoip_RU_company_asns_v42_expanded.tsv")))
	scanner := bufio.NewScanner(bytes.NewReader(expanded))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		require(len(fields) == 4, "expanded inventory row")
		supplied[must(bgpindex.ParseASNToken(fields[0]))] = fields
	}
	if scanner.Err() != nil {
		panic(scanner.Err())
	}
	stateEntries := map[string]map[string]any{}
	stateCounts := map[string]int{}
	coverageCounts := map[string]int{}
	recommendationCounts := map[string]int{}
	proposedCountryCounts := map[string]int{}
	proposedClassCounts := map[string]int{}
	observedCountryCounts := map[string]int{}
	byCountryLifecycle := map[string]map[string]int{}
	completed := 0
	mandatorySourceErrors := 0
	groups := map[string][]string{
		"already_covered": {}, "partial_coverage": {}, "no_coverage": {}, "no_routes_observed": {},
		"unconfirmed": {}, "mandatory_source_error": {}, "shared_manual_review": {}, "confirmed_shared_already_covered": {}, "potential_gap_after_masks": {},
		"protected_only_confirmed": {}, "production_eligible": {},
	}
	rechecks := map[string]string{}
	file := must(os.Create(filepath.Join(out, "candidate-results.tsv")))
	writer := csv.NewWriter(file)
	writer.Comma = '\t'
	columns := []string{
		"asn",
		"proposed_country",
		"proposed_class",
		"proposed_local_cloud",
		"supplied_group",
		"supplied_organization",
		"observed_holder",
		"rir_organization_name",
		"observed_organization",
		"peeringdb_type",
		"registration_country",
		"regional_affiliation",
		"infrastructure_type",
		"ownership_confidence",
		"regional_confidence",
		"infrastructure_confidence",
		"workflow_lifecycle",
		"source_status",
		"observed_recommended_class",
		"coverage_disposition",
		"ipv4_coverage",
		"ipv6_coverage",
		"observed_at",
		"next_recheck_at",
		"announced_ipv4_addresses",
		"announced_ipv6_addresses",
		"covered_ipv4_addresses",
		"covered_ipv6_addresses",
		"uncovered_ipv4_addresses",
		"uncovered_ipv6_addresses",
		"potential_after_masks_ipv4",
		"potential_after_masks_ipv6",
		"ripestat_potential_ipv4",
		"ripestat_potential_ipv6",
		"ris_strong_potential_ipv4",
		"ris_strong_potential_ipv6",
		"unique_potential_ipv4",
		"unique_potential_ipv6",
		"ris_routes",
		"ripestat_routes",
		"ripestat_available",
		"ris_multiple_origin_routes",
		"existing_priority_monitor",
		"rov_export_counts_json",
		"potential_registered_countries_json",
		"independent_sources_json",
		"missing_evidence_json",
		"conflicts_json",
		"mandatory_source_errors_json",
		"admission_decision",
	}
	require(writer.Write(columns) == nil, "summary header")
	val := func(entry map[string]any, key string) string {
		if v, ok := entry[key].(string); ok {
			return v
		}
		return ""
	}
	nested := func(entry map[string]any, key string) map[string]any { v, _ := entry[key].(map[string]any); return v }
	encoded := func(v any) string { return string(must(json.Marshal(v))) }
	for _, row := range rows {
		asn := row["asn"].(uint32)
		key := fmt.Sprint(asn)
		entry := state.Candidates[key]
		require(entry != nil, "missing imported candidate "+key)
		stateEntries[key] = entry
		lifecycle := val(entry, "lifecycle_status")
		stateCounts[lifecycle]++
		evidence := nested(entry, "research_evidence")
		decision := nested(entry, "decision_record")
		sourceStatus := "COLLECTED"
		if evidence == nil {
			sourceStatus = "NOT_RESEARCHED"
		}
		if mandatory, _ := decision["mandatory_source_errors"].([]any); len(mandatory) > 0 {
			sourceStatus = "MANDATORY_SOURCE_ERROR"
			mandatorySourceErrors++
		}
		if evidence != nil {
			completed++
		}
		recommendation := val(entry, "recommended_class")
		if recommendation == "" {
			recommendation = "UNKNOWN"
		}
		recommendationCounts[recommendation]++
		announced := row["announced"].(map[string]string)
		covered := row["direct_covered"].(map[string]string)
		missing := row["uncovered"].(map[string]string)
		potential := row["potential_after_masks"].(map[string]string)
		unique := row["potential_unique_to_asn"].(map[string]string)
		livePotential := row["ripestat_uncovered_after_masks"].(map[string]string)
		strongPotential := row["ris_strong_uncovered_after_masks"].(map[string]string)
		disposition := "PARTIAL"
		switch {
		case announced["ipv4"] == "0" && announced["ipv6"] == "0":
			disposition = "NO_ROUTES_OBSERVED"
		case missing["ipv4"] == "0" && missing["ipv6"] == "0":
			disposition = "ALREADY_COVERED"
		case covered["ipv4"] == "0" && covered["ipv6"] == "0":
			disposition = "NONE"
		}
		coverageCounts[disposition]++
		subject := "AS" + key
		switch disposition {
		case "ALREADY_COVERED":
			groups["already_covered"] = append(groups["already_covered"], subject)
		case "PARTIAL":
			groups["partial_coverage"] = append(groups["partial_coverage"], subject)
		case "NONE":
			groups["no_coverage"] = append(groups["no_coverage"], subject)
		case "NO_ROUTES_OBSERVED":
			groups["no_routes_observed"] = append(groups["no_routes_observed"], subject)
		}
		if lifecycle == "ALREADY_COVERED" && recommendation == "SHARED_INFRA" && val(nested(entry, "external_inventory_disposition"), "reason") == "verified_zero_gain_shared_infrastructure" {
			groups["confirmed_shared_already_covered"] = append(groups["confirmed_shared_already_covered"], subject)
		} else if lifecycle != "MANUAL_REVIEW" || val(entry, "evidence_status") != "SUFFICIENT" {
			groups["unconfirmed"] = append(groups["unconfirmed"], subject)
		} else if recommendation == "SHARED_INFRA" {
			groups["shared_manual_review"] = append(groups["shared_manual_review"], subject)
		}
		if sourceStatus == "MANDATORY_SOURCE_ERROR" {
			groups["mandatory_source_error"] = append(groups["mandatory_source_error"], subject)
		}
		if potential["ipv4"] != "0" || potential["ipv6"] != "0" {
			groups["potential_gap_after_masks"] = append(groups["potential_gap_after_masks"], subject)
		}
		if next := val(entry, "next_recheck_at"); next != "" {
			rechecks[subject] = next
		}
		admissionDecision := "HOLD_FOR_REVIEW"
		switch {
		case disposition == "ALREADY_COVERED":
			admissionDecision = "NO_NEW_DIRECT_SPACE"
		case disposition == "NO_ROUTES_OBSERVED":
			admissionDecision = "HOLD_NO_ROUTES_OBSERVED"
		case potential["ipv4"] == "0" && potential["ipv6"] == "0":
			admissionDecision = "HOLD_EXCLUSION_MASKS"
		case lifecycle == "EVIDENCE_CONFLICTING":
			admissionDecision = "HOLD_EVIDENCE_CONFLICT"
		case lifecycle == "SOURCE_UNAVAILABLE" || sourceStatus == "MANDATORY_SOURCE_ERROR":
			admissionDecision = "HOLD_SOURCE_UNAVAILABLE"
		case lifecycle == "MANUAL_REVIEW" && recommendation == "SHARED_INFRA":
			admissionDecision = "SHARED_INFRA_NO_INDEPENDENT_DIRECT"
		}
		proposed := candidates[asn]
		proposedCountryCounts[proposed[1]]++
		proposedClassCounts[proposed[2]]++
		observedCountry := val(entry, "registration_country")
		if observedCountry == "" {
			observedCountry = "UNKNOWN"
		}
		observedCountryCounts[observedCountry]++
		if byCountryLifecycle[proposed[1]] == nil {
			byCountryLifecycle[proposed[1]] = map[string]int{}
		}
		byCountryLifecycle[proposed[1]][lifecycle]++
		org := supplied[asn]
		require(len(org) == 4, "missing supplied organization")
		result := []string{
			"AS" + key,
			proposed[1],
			proposed[2],
			proposed[3],
			org[1],
			org[2],
			val(evidence, "holder"),
			val(evidence, "org_name"),
			val(entry, "organization"),
			val(evidence, "peeringdb_type"),
			val(entry, "registration_country"),
			val(entry, "regional_affiliation"),
			val(entry, "infrastructure_type"),
			val(entry, "ownership_confidence"),
			val(entry, "regional_confidence"),
			val(entry, "infrastructure_confidence"),
			lifecycle,
			sourceStatus,
			recommendation,
			disposition,
			coverageDisposition(announced["ipv4"], covered["ipv4"], missing["ipv4"]),
			coverageDisposition(announced["ipv6"], covered["ipv6"], missing["ipv6"]),
			val(evidence, "fetched_at"),
			val(entry, "next_recheck_at"),
			announced["ipv4"],
			announced["ipv6"],
			covered["ipv4"],
			covered["ipv6"],
			missing["ipv4"],
			missing["ipv6"],
			potential["ipv4"],
			potential["ipv6"],
			livePotential["ipv4"],
			livePotential["ipv6"],
			strongPotential["ipv4"],
			strongPotential["ipv6"],
			unique["ipv4"],
			unique["ipv6"],
			fmt.Sprint(row["ris_routes"]),
			fmt.Sprint(row["ripestat_routes"]),
			fmt.Sprint(row["ripestat_available"]),
			fmt.Sprint(row["ris_exact_multiple_origin_routes"]),
			fmt.Sprint(row["existing_priority_monitor"]),
			encoded(row["rov_export_counts"]),
			encoded(row["potential_registered_countries"]),
			encoded(decision["independent_families"]),
			encoded(decision["missing_evidence"]),
			encoded(decision["conflicts"]),
			encoded(decision["mandatory_source_errors"]),
			admissionDecision,
		}
		require(writer.Write(result) == nil, "candidate output")
	}
	writer.Flush()
	if writer.Error() != nil {
		panic(writer.Error())
	}
	if file.Close() != nil {
		panic("close candidate output")
	}
	outputs := map[string]any{
		"dispositions.json":       map[string]any{"groups": groups, "next_recheck_at": rechecks},
		"candidate-evidence.json": map[string]any{"schema": "company-asn-gap-candidate-evidence-v1", "state_version": state.StateVersion, "source_state_sha256": digest(raw), "candidates": stateEntries},
		"summary.json":            map[string]any{"state_version": state.StateVersion, "source_state_sha256": digest(raw), "collected": completed, "mandatory_source_error_count": mandatorySourceErrors, "cohort_size": len(rows), "lifecycle_counts": stateCounts, "coverage_counts": coverageCounts, "recommendation_counts": recommendationCounts, "proposed_country_counts": proposedCountryCounts, "proposed_class_counts": proposedClassCounts, "observed_registration_country_counts": observedCountryCounts, "lifecycle_by_proposed_country": byCountryLifecycle, "production_admissions": 0, "verified_new_direct_ipv4": "0", "verified_new_direct_ipv6": "0"},
	}
	for name, output := range outputs {
		b := must(json.MarshalIndent(output, "", "  "))
		require(os.WriteFile(filepath.Join(out, name), append(b, '\n'), 0644) == nil, "write candidate summary")
	}
}
