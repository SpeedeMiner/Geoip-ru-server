package maint

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const candidateImportHeader = "ASN\tCOUNTRY\tPROPOSED_CLASS\tLOCAL_CLOUD_CANDIDATE\tREVIEW_STATUS"

// ImportCandidateTSV attaches untrusted inventory provenance to an existing
// state checkpoint. State sync remains responsible for publishing the checkpoint.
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
