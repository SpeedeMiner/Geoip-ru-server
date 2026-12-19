package maint

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestImportCandidateTSV(t *testing.T) {
	dir := t.TempDir()
	statePath, input := filepath.Join(dir, "state.json"), filepath.Join(dir, "candidate.tsv")
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	old := map[string]any{"asn": 34533, "lifecycle_status": "EVIDENCE_INSUFFICIENT", "recheck_attempts": 3, "next_recheck_at": "2026-12-21T00:00:00Z", "evidence_sources": []string{"independent-existing"}, "decision_record": map[string]any{"fingerprint": "preserve"}}
	state := map[string]any{"schema": researchStateSchema, "state_version": 17, "research_cursor": 22, "candidates": map[string]any{"34533": old}}
	if err := writeJSON(statePath, state); err != nil {
		t.Fatal(err)
	}
	before, _ := readJSONMap(statePath)
	body := candidateImportHeader + "\nAS34533\tRU\tSHARED_INFRA\tyes\tRESEARCH_REQUIRED\nAS51604\tBY\tCORE_CORPORATE\tno\tRESEARCH_REQUIRED\nAS51604\tBY\tCORE_CORPORATE\tno\tRESEARCH_REQUIRED\n"
	if err := os.WriteFile(input, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if total, added, err := ImportCandidateTSV(statePath, input, now); err != nil || total != 2 || added != 1 {
		t.Fatalf("import %d %d %v", total, added, err)
	}
	after, _ := readJSONMap(statePath)
	entries := after["candidates"].(map[string]any)
	newEntry := entries["51604"].(map[string]any)
	if newEntry["lifecycle_status"] != "NEW" || newEntry["automatic_admission"] != false || newEntry["evidence_sources"] != nil || newEntry["recommended_class"] != nil {
		t.Fatalf("untrusted evidence: %v", newEntry)
	}
	existing := entries["34533"].(map[string]any)
	for k, v := range before["candidates"].(map[string]any)["34533"].(map[string]any) {
		if !reflect.DeepEqual(existing[k], v) {
			t.Fatalf("existing field changed: %s", k)
		}
	}
	raw, _ := os.ReadFile(statePath)
	if total, added, err := ImportCandidateTSV(statePath, input, now.Add(time.Hour)); err != nil || total != 2 || added != 0 {
		t.Fatalf("repeat %d %d %v", total, added, err)
	}
	again, _ := os.ReadFile(statePath)
	if string(raw) != string(again) {
		t.Fatal("repeated import rewrote state")
	}
	for _, bad := range []string{"wrong header\n", candidateImportHeader + "\nAS0\tRU\tSHARED_INFRA\tno\tRESEARCH_REQUIRED\n", candidateImportHeader + "\nAS51604\tBY\tCORE_CORPORATE\tyes\tRESEARCH_REQUIRED\n", body + "AS51604\tRU\tCORE_CORPORATE\tno\tRESEARCH_REQUIRED\n", body + "AS7\tRU\n"} {
		if err := os.WriteFile(input, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ImportCandidateTSV(statePath, input, now); err == nil {
			t.Fatal("accepted malformed or conflicting input")
		}
		again, _ := os.ReadFile(statePath)
		if string(raw) != string(again) {
			t.Fatal("malformed import rewrote state")
		}
	}
	// Concurrent discovery has the candidate's independent history, even if the import timestamp is newer.
	before["candidates"].(map[string]any)["51604"] = map[string]any{"asn": 51604, "lifecycle_status": "EVIDENCE_INSUFFICIENT", "first_seen_at": "2026-12-17T00:00:00Z", "evidence_sources": []string{"independent"}, "recheck_attempts": 7}
	merged := MergeResearchStates(before, after, nil)["candidates"].(map[string]any)["51604"].(map[string]any)
	if merged["lifecycle_status"] != "EVIDENCE_INSUFFICIENT" || merged["recheck_attempts"] != 7 || len(researchStrings(merged["external_candidate_imports"])) != 1 {
		t.Fatalf("merge lost history or provenance: %v", merged)
	}
}

func TestImportedResearchResume(t *testing.T) {
	dir := t.TempDir()
	path, input := filepath.Join(dir, "state.json"), filepath.Join(dir, "candidate.tsv")
	now := time.Now().UTC()
	state, _ := loadResearchProgress(path)
	enqueueResearchCandidates(state, []map[string]any{{"asn": uint32(64510)}}, now)
	delete(state["candidates"].(map[string]any)["64510"].(map[string]any), "automatic_admission")
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, []byte(candidateImportHeader+"\nAS64512\tRU\tSHARED_INFRA\tno\tRESEARCH_REQUIRED\nAS64513\tBY\tCORE_CORPORATE\tno\tRESEARCH_REQUIRED\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ImportCandidateTSV(path, input, now); err != nil {
		t.Fatal(err)
	}
	state, _ = loadResearchProgress(path, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	fetch := func(string) (map[string]any, error) {
		calls++
		if calls == 7 {
			cancel()
		}
		return nil, fmt.Errorf("offline fixture")
	}
	first, err := runPersistentASNResearch(ctx, path, state, fetch, 2, nil, nil, researchCoverageMasks{}, now, true)
	if err != nil || first["collected"] != 1 {
		t.Fatalf("interrupted %v %v", first, err)
	}
	state, _ = loadResearchProgress(path, true)
	second, err := runPersistentASNResearch(context.Background(), path, state, func(string) (map[string]any, error) { return nil, fmt.Errorf("offline fixture") }, 2, nil, nil, researchCoverageMasks{}, now, true)
	if err != nil || second["collected"] != 1 {
		t.Fatalf("resume %v %v", second, err)
	}
	rows := state["candidates"].(map[string]any)
	if rows["64510"].(map[string]any)["lifecycle_status"] != "NEW" || rows["64510"].(map[string]any)["automatic_admission"] != nil {
		t.Fatal("unrelated candidate researched")
	}
	for _, key := range []string{"64512", "64513"} {
		if rows[key].(map[string]any)["research_evidence"] == nil {
			t.Fatal("raw evidence not checkpointed")
		}
	}
}

func TestRefreshImportedCoverageBindsMasks(t *testing.T) {
	empty := ipset.Space{}
	direct, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")})
	if err != nil {
		t.Fatal(err)
	}
	entry := map[string]any{
		"external_candidate_imports": []string{"fixture"},
		"lifecycle_status":           "EVIDENCE_INSUFFICIENT",
		"last_researched_at":         "2026-12-18T01:00:00Z",
		"next_recheck_at":            "2026-12-19T01:00:00Z",
		"coverage":                   map[string]any{"coverage_status": "EXACT", "dat_sha256": "fixed", "masks_sha256": "old"},
		"research_evidence":          map[string]any{"sources": []string{"ripestat:announced-prefixes"}, "ipv4_prefixes": []string{"192.0.2.0/24"}, "ipv6_prefixes": []string{}},
	}
	state := map[string]any{"candidates": map[string]any{"64512": entry}}
	masks := researchCoverageMasks{ru: &direct, private: &empty, effective: &empty, mandatory: &empty, admission: &empty, datSHA: "fixed", maskSHA: "new"}
	changed, err := refreshImportedCoverage(state, masks)
	if err != nil || !changed {
		t.Fatalf("refresh %v %v", changed, err)
	}
	coverage := entry["coverage"].(map[string]any)
	if coverage["masks_sha256"] != "new" || fmt.Sprint(coverage["uncovered_v4_ips"]) != "128" || entry["last_researched_at"] != "2026-12-18T01:00:00Z" || entry["next_recheck_at"] != "2026-12-19T01:00:00Z" {
		t.Fatalf("changed evidence or wrong coverage: %v", entry)
	}
	if changed, err = refreshImportedCoverage(state, masks); err != nil || changed {
		t.Fatalf("same mask refresh not idempotent: %v %v", changed, err)
	}
}

func TestFinalizeCoveredImportedCandidatesAndAdmissionHold(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	coverage := map[string]any{"coverage_status": "EXACT", "dat_sha256": "dat", "masks_sha256": "masks", "zero_gain_protected_shift": true, "uncovered_v4_ips": 0, "uncovered_v6_ips": "0"}
	imported := map[string]any{"external_candidate_imports": []string{"fixture"}, "lifecycle_status": "MANUAL_REVIEW", "recommended_class": "SHARED_INFRA", "evidence_status": "SUFFICIENT", "automatic_admission": false, "decision_record": map[string]any{"verified": "unchanged", "fetched_at": now.Format(time.RFC3339Nano)}, "coverage": coverage}
	unrelated := map[string]any{"lifecycle_status": "MANUAL_REVIEW", "recommended_class": "SHARED_INFRA", "evidence_status": "SUFFICIENT", "coverage": coverage}
	if _, _, _, _, reason := validateAdmissionCandidate(imported, 64512, nil, nil, nil, now); reason != "external_inventory_requires_separate_manual_admission" {
		t.Fatalf("unsafe selection %s", reason)
	}
	state := map[string]any{"candidates": map[string]any{"64512": imported, "64513": unrelated}}
	empty := ipset.Space{}
	masks := researchCoverageMasks{datSHA: "dat", maskSHA: "masks", ru: &empty, private: &empty, effective: &empty, mandatory: &empty, admission: &empty}
	finalized, err := FinalizeCoveredImportedCandidates(state, masks, now)
	if err != nil || len(finalized) != 1 || finalized[0] != "AS64512" || imported["lifecycle_status"] != "ALREADY_COVERED" || unrelated["lifecycle_status"] != "MANUAL_REVIEW" {
		t.Fatalf("incorrect disposition: %v %v %v", finalized, err, state)
	}
	if imported["decision_record"].(map[string]any)["verified"] != "unchanged" || imported["next_recheck_at"] != now.AddDate(0, 0, 14).Format(time.RFC3339Nano) {
		t.Fatalf("evidence/recheck changed: %v", imported)
	}
	if again, err := FinalizeCoveredImportedCandidates(state, masks, now); err != nil || len(again) != 0 {
		t.Fatalf("finalization not idempotent: %v %v", again, err)
	}
}

func TestResearchQueuesSeparateImported(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	for _, imported := range []bool{false, true} {
		t.Run(fmt.Sprint(imported), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			state, err := loadResearchProgress(path)
			if err != nil {
				t.Fatal(err)
			}
			enqueueResearchCandidates(state, []map[string]any{{"asn": uint32(64510)}, {"asn": uint32(64512)}}, now)
			entries := state["candidates"].(map[string]any)
			entries["64512"].(map[string]any)["external_candidate_imports"] = []string{"fixture"}
			report, err := runPersistentASNResearch(context.Background(), path, state, func(string) (map[string]any, error) { return nil, fmt.Errorf("offline fixture") }, 50, nil, nil, researchCoverageMasks{}, now, imported)
			if err != nil || report["collected"] != 1 {
				t.Fatalf("report %v error %v", report, err)
			}
			for _, id := range []string{"64510", "64512"} {
				got := entries[id].(map[string]any)["last_researched_at"] != nil
				if got != ((id == "64512") == imported) {
					t.Fatalf("mode %v processed %s: %v", imported, id, got)
				}
			}
		})
	}
}

func TestImportedResearchRejectsNegativeLimit(t *testing.T) {
	err := RunASNAuditWithOptions(ASNAuditOptions{ResearchImported: true, StatePath: "state.json", MaxResearch: -1})
	if err == nil || err.Error() != "imported research requires managed state, a bounded limit of 0-50, and no other mode" {
		t.Fatalf("negative limit: %v", err)
	}
}

func TestResearchFallsBackToImportedNetNew(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "state.json")
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	enqueueResearchCandidates(state, []map[string]any{{"asn": uint32(64510)}, {"asn": uint32(64512)}, {"asn": uint32(64513)}}, now)
	entries := state["candidates"].(map[string]any)
	entries["64510"].(map[string]any)["lifecycle_status"] = "ADMITTED"
	for _, id := range []string{"64512", "64513"} {
		e := entries[id].(map[string]any)
		e["external_candidate_imports"] = []string{"fixture"}
		e["last_researched_at"] = now.Format(time.RFC3339)
		e["coverage"] = map[string]any{"coverage_status": "EXACT", "dat_sha256": "dat", "masks_sha256": "masks", "uncovered_v4_ips": "0", "uncovered_v6_ips": "0"}
	}
	entries["64513"].(map[string]any)["coverage"].(map[string]any)["uncovered_v6_ips"] = "18446744073709551616"
	report, err := runPersistentASNResearch(context.Background(), path, state, func(string) (map[string]any, error) { return nil, fmt.Errorf("offline fixture") }, 1, nil, nil, researchCoverageMasks{datSHA: "dat", maskSHA: "masks"}, now, false)
	if err != nil || report["collected"] != 1 {
		t.Fatalf("fallback report %v: %v", report, err)
	}
	if entries["64513"].(map[string]any)["research_evidence"] == nil || entries["64512"].(map[string]any)["research_evidence"] != nil || entries["64510"].(map[string]any)["lifecycle_status"] != "ADMITTED" {
		t.Fatalf("incorrect fallback selection: %v", entries)
	}
}

func TestImportedAdmissionRequiresNetNewCoverage(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	entry := planningCandidate(64512, now, "mastertel", nil, []string{"2001:db8::/48"})
	entry["organization"] = "JSC Mastertel"
	entry["external_candidate_imports"] = []string{"fixture"}
	entry["lifecycle_status"], entry["recommended_class"], entry["false_direct_risk"] = "MANUAL_REVIEW", "CORE_CORPORATE", "LOW"
	entry["coverage"] = map[string]any{"coverage_status": "EXACT", "uncovered_v4_ips": "0", "uncovered_v6_ips": "0"}
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, nil, now); reason != "external_inventory_requires_separate_manual_admission" {
		t.Fatalf("zero gain: %s", reason)
	}
	masks, err := planningFixtureMasks(map[string][]string{"ru": {}, "private": {}, "effective": {}, "mandatory": {}, "admission": {}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, &masks, now); reason != "" {
		t.Fatalf("recomputed IPv6 gain rejected: %s", reason)
	}
	covered, err := planningFixtureMasks(map[string][]string{"ru": {"2001:db8::/48"}, "private": {}, "effective": {}, "mandatory": {}, "admission": {}})
	if err != nil {
		t.Fatal(err)
	}
	entry["coverage"].(map[string]any)["uncovered_v6_ips"] = "1"
	if _, _, _, _, reason := validateAdmissionCandidate(entry, 64512, nil, nil, &covered, now); reason != "external_inventory_requires_separate_manual_admission" {
		t.Fatalf("recomputed zero gain: %s", reason)
	}
}
