package maint

import (
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const candidateImportHeader = "ASN\tCOUNTRY\tPROPOSED_CLASS\tLOCAL_CLOUD_CANDIDATE\tREVIEW_STATUS"

// An import-only stub cannot supersede independently researched or discovered state.
func isImportedCandidateStub(entry map[string]any) bool {
	if entry["lifecycle_status"] != "NEW" || len(researchStrings(entry["external_candidate_imports"])) == 0 {
		return false
	}
	for key := range entry {
		switch key {
		case "asn", "lifecycle_status", "first_seen_at", "recheck_attempts", "automatic_admission", "external_candidate_imports", "evidence_sources", "discovery_reasons":
		default:
			return false
		}
	}
	return len(researchStrings(entry["evidence_sources"], entry["discovery_reasons"])) == 0
}

// ImportCandidateTSV attaches untrusted inventory provenance to an existing
// state checkpoint. State sync remains responsible for publishing the checkpoint.
func ImportCandidateTSV(statePath, tsvPath string, now time.Time) (int, int, error) {
	raw, err := os.ReadFile(tsvPath)
	if err != nil {
		return 0, 0, err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if len(lines) < 2 || lines[0] != candidateImportHeader {
		return 0, 0, fmt.Errorf("invalid candidate TSV header")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	rows := map[string]string{}
	for i, line := range lines[1:] {
		if line == "" && i == len(lines)-2 {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 5 {
			return 0, 0, fmt.Errorf("invalid candidate TSV row %d", i+2)
		}
		key := strings.TrimPrefix(fields[0], "AS")
		asn, err := strconv.ParseUint(key, 10, 32)
		if err != nil || asn == 0 || fields[0] != "AS"+strconv.FormatUint(asn, 10) ||
			(fields[1] != "RU" && fields[1] != "BY" && fields[1] != "KZ") ||
			(fields[2] != "CORE_CORPORATE" && fields[2] != "SHARED_INFRA") ||
			(fields[3] != "no" && (fields[3] != "yes" || fields[2] != "SHARED_INFRA")) || fields[4] != "RESEARCH_REQUIRED" {
			return 0, 0, fmt.Errorf("invalid candidate TSV row %d", i+2)
		}
		if previous, ok := rows[key]; ok && previous != line {
			return 0, 0, fmt.Errorf("conflicting ASN %s", fields[0])
		}
		rows[key] = line
	}
	if len(rows) == 0 {
		return 0, 0, fmt.Errorf("empty candidate TSV")
	}
	b, err := os.ReadFile(statePath)
	if err != nil {
		return 0, 0, err
	}
	state, err := DecodeStateJSONStrict(b)
	if err != nil {
		return 0, 0, err
	}
	candidates, ok := state["candidates"].(map[string]any)
	if state["schema"] != researchStateSchema || !ok {
		return 0, 0, fmt.Errorf("invalid research state")
	}
	added, changed := 0, false
	for key, line := range rows {
		entry, ok := candidates[key].(map[string]any)
		if !ok {
			if _, exists := candidates[key]; exists {
				return 0, 0, fmt.Errorf("invalid existing candidate AS%s", key)
			}
			asn, _ := strconv.ParseUint(key, 10, 32)
			entry = map[string]any{"asn": asn, "lifecycle_status": "NEW", "first_seen_at": now.UTC().Format(time.RFC3339Nano), "recheck_attempts": 0, "automatic_admission": false}
			candidates[key] = entry
			added++
		}
		if entry["asn"] != nil && fmt.Sprint(entry["asn"]) != key {
			return 0, 0, fmt.Errorf("invalid existing candidate identity AS%s", key)
		}
		if raw, exists := entry["external_candidate_imports"]; exists {
			values, ok := raw.([]any)
			if !ok || len(researchStrings(values)) != len(values) {
				return 0, 0, fmt.Errorf("invalid existing candidate provenance AS%s", key)
			}
		}
		provenance := "sha256:" + digest + "\t" + line
		existing := researchStrings(entry["external_candidate_imports"])
		merged := researchStrings(existing, []string{provenance})
		if len(merged) != len(existing) {
			entry["external_candidate_imports"] = merged
			changed = true
		}
	}
	if changed {
		if err := saveResearchProgress(statePath, state, now); err != nil {
			return 0, 0, err
		}
	}
	return len(rows), added, nil
}

// FinalizeCoveredImportedCandidates records a manual, release-bound zero-gain
// disposition for sufficiently researched shared infrastructure. The original
// research evidence remains intact and the candidate becomes due after 14 days.
func FinalizeCoveredImportedCandidates(state map[string]any, masks researchCoverageMasks, now time.Time) ([]string, error) {
	if masks.maskSHA == "" || masks.datSHA == "" || len(masks.errors) != 0 || masks.ru == nil || masks.private == nil || masks.effective == nil || masks.mandatory == nil || masks.admission == nil {
		return nil, fmt.Errorf("complete release-bound coverage required for finalization")
	}
	entries := state["candidates"].(map[string]any)
	finalized := []string{}
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entry := entries[key].(map[string]any)
		if len(researchStrings(entry["external_candidate_imports"])) == 0 ||
			entry["lifecycle_status"] != "MANUAL_REVIEW" || entry["evidence_status"] != "SUFFICIENT" || entry["recommended_class"] != "SHARED_INFRA" || entry["automatic_admission"] != false || !researchEvidenceFresh(entry, now) {
			continue
		}
		coverage, _ := entry["coverage"].(map[string]any)
		if coverage["coverage_status"] != "EXACT" || coverage["dat_sha256"] != masks.datSHA || coverage["masks_sha256"] != masks.maskSHA || coverage["zero_gain_protected_shift"] != true {
			continue
		}
		if fmt.Sprint(coverage["uncovered_v4_ips"]) != "0" || fmt.Sprint(coverage["uncovered_v6_ips"]) != "0" {
			continue
		}
		entry["external_inventory_disposition"] = map[string]any{
			"status": "ALREADY_COVERED", "reason": "verified_zero_gain_shared_infrastructure", "previous_lifecycle_status": entry["lifecycle_status"],
			"previous_next_recheck_at": entry["next_recheck_at"], "reviewed_at": now.UTC().Format(time.RFC3339Nano), "dat_sha256": masks.datSHA, "masks_sha256": masks.maskSHA,
		}
		entry["lifecycle_status"] = "ALREADY_COVERED"
		entry["state_changed_at"] = now.UTC().Format(time.RFC3339Nano)
		entry["next_recheck_at"] = now.UTC().AddDate(0, 0, 14).Format(time.RFC3339Nano)
		finalized = append(finalized, "AS"+key)
	}
	return finalized, nil
}
