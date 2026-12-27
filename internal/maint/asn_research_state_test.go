package maint

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestCompactResearchStateMigratesWithoutChangingAdmission(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	prefixes := make([]string, 1200)
	for i := range prefixes {
		prefixes[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	terminal := map[string]any{
		"asn": uint32(64512), "lifecycle_status": "EVIDENCE_CONFLICTING", "automatic_admission": false,
		"next_recheck_at": "2026-12-29T10:00:00Z", "fingerprint": "original-fingerprint",
		"active_ipv4_prefixes": prefixes, "active_ipv6_prefixes": []string{},
		"coverage":          map[string]any{"announced_v4_cidrs": len(prefixes), "coverage_status": "EXACT", "dat_sha256": "dat", "masks_sha256": "masks", "uncovered_v4_ips": "307200", "covered_v4_ips": "0", "uncovered_cidrs": prefixes, "potentially_admissible_cidrs": prefixes},
		"decision_record":   map[string]any{"rules_version": "rules", "fetched_at": "2026-12-22T10:00:00Z", "reasons": []string{"reason"}, "conflicts": []string{"conflict"}, "missing_evidence": []string{"missing"}, "verified_facts": map[string]any{"org_name": "Example"}, "independent_families": []string{"BGP_ROUTING"}, "source_independence": map[string]any{"valid_claims": make([]string, 200)}},
		"research_evidence": map[string]any{"ipv4_prefixes": prefixes, "ipv6_prefixes": []string{}, "sources": []string{"ripestat:announced-prefixes"}, "country_signals": make([]string, 200), "ownership_signals": make([]string, 200), "source_independence": map[string]any{"valid_claims": make([]string, 200)}, "geofeed_foreign_prefixes": []string{"198.51.100.0/24"}},
	}
	before, err := json.Marshal(terminal)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(compactResearchCandidate(terminal))
	if err != nil || len(after)*5 > len(before) {
		t.Fatalf("compaction: before=%d after=%d err=%v", len(before), len(after), err)
	}
	t.Logf("terminal multi-prefix candidate: %d -> %d JSON bytes (%d%% smaller)", len(before), len(after), 100-(len(after)*100/len(before)))
	for _, status := range []string{"ADMITTED", "PUBLISHED", "REJECTED_POLICY", "ALREADY_COVERED", "INACTIVE_MONITORING", "EVIDENCE_INSUFFICIENT", "EVIDENCE_CONFLICTING"} {
		terminal["lifecycle_status"] = status
		compact := compactResearchCandidate(terminal)
		if compact["active_ipv4_prefixes"] != nil || compact["active_ipv4_prefix_count"] != len(prefixes) || compact["research_evidence"].(map[string]any)["ipv4_prefixes"] != nil ||
			compact["lifecycle_status"] != status || compact["next_recheck_at"] != terminal["next_recheck_at"] || compact["fingerprint"] != terminal["fingerprint"] ||
			compact["decision_record"].(map[string]any)["rules_version"] != "rules" || compact["decision_record"].(map[string]any)["fetched_at"] != "2026-12-22T10:00:00Z" ||
			compact["coverage"].(map[string]any)["dat_sha256"] != "dat" || compact["coverage"].(map[string]any)["masks_sha256"] != "masks" || compact["coverage"].(map[string]any)["uncovered_v4_ips"] != "307200" ||
			compact["coverage"].(map[string]any)["prefix_count"] != len(prefixes) || compact["coverage"].(map[string]any)["uncovered_cidrs"] != nil || compact["coverage"].(map[string]any)["covered_ips"] != nil || compact["coverage"].(map[string]any)["uncovered_ips"] != nil ||
			compact["research_evidence"].(map[string]any)["country_signals"] != nil || compact["research_evidence"].(map[string]any)["source_independence"] != nil ||
			compact["research_evidence"].(map[string]any)["geofeed_foreign_prefixes"] == nil {
			t.Fatalf("incorrect compaction for %s: %v", status, compact)
		}
	}
	for _, status := range []string{"NEW", "MANUAL_REVIEW", "AUTO_APPROVED", "PR_PENDING"} {
		active := map[string]any{
			"lifecycle_status": status, "active_ipv4_prefixes": prefixes,
			"research_evidence": map[string]any{"ipv4_prefixes": prefixes, "country_signals": []map[string]string{{"country": "RU"}}, "source_independence": map[string]any{"independent_families": []string{"BGP_ROUTING"}}},
			"decision_record":   map[string]any{"rules_version": "rules", "source_independence": map[string]any{"effective_independent_count": 2}, "country_signals": []map[string]string{{"country": "RU"}}},
			"coverage":          map[string]any{"coverage_status": "EXACT", "uncovered_cidrs": prefixes},
		}
		compact := compactResearchCandidate(active)
		if !reflect.DeepEqual(compact["active_ipv4_prefixes"], prefixes) ||
			compact["research_evidence"].(map[string]any)["ipv4_prefixes"] != nil ||
			compact["research_evidence"].(map[string]any)["country_signals"] == nil ||
			compact["decision_record"].(map[string]any)["source_independence"] == nil ||
			compact["coverage"].(map[string]any)["uncovered_cidrs"] == nil {
			t.Fatalf("active evidence was compacted for %s", status)
		}
	}
	if terminal["active_ipv4_prefixes"] == nil || terminal["research_evidence"].(map[string]any)["ipv4_prefixes"] == nil {
		t.Fatal("compaction mutated live evidence")
	}

	entry := planningCandidate(64513, now, "Example Bank", []string{"192.0.2.0/24"}, []string{"2001:db8::/48"})
	entry["research_evidence"] = map[string]any{"ipv4_prefixes": entry["active_ipv4_prefixes"], "ipv6_prefixes": entry["active_ipv6_prefixes"], "sources": []string{"ripestat:announced-prefixes"}}
	state := map[string]any{"schema": researchStateSchema, "rules_version": "v42-auto-research-v3-lineage-go-advisory", "automatic_admission": false, "state_version": 7, "research_cursor": 0, "research_cursor_meta": map[string]any{}, "candidates": map[string]any{"64512": terminal, "64513": entry}, "admission_batches": map[string]any{"batch": map[string]any{"status": "CI_PENDING"}}}
	path := filepath.Join(t.TempDir(), "v42-asn-research-state.json")
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Count(raw, []byte{'\n'}) != 1 {
		t.Fatalf("expected compact JSON: %v", err)
	}
	loaded, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	loadedEntry := loaded["candidates"].(map[string]any)["64513"].(map[string]any)
	loadedActive, decodeErr := planningDecode[[]string](loadedEntry["active_ipv4_prefixes"])
	wantActive, wantDecodeErr := planningDecode[[]string](entry["active_ipv4_prefixes"])
	if admissionEvidenceFingerprint([]map[string]any{entry}) != admissionEvidenceFingerprint([]map[string]any{loadedEntry}) ||
		loadedEntry["fingerprint"] != entry["fingerprint"] ||
		decodeErr != nil || wantDecodeErr != nil || !slices.Equal(loadedActive, wantActive) ||
		loadedEntry["research_evidence"].(map[string]any)["ipv4_prefixes"] != nil ||
		!reflect.DeepEqual(loaded["admission_batches"], state["admission_batches"]) {
		t.Fatal("admission fingerprint, evidence, or batches changed")
	}
	masks, err := planningFixtureMasks(map[string][]string{"ru": {}, "private": {}, "effective": {}, "mandatory": {}, "admission": {}})
	if err != nil {
		t.Fatal(err)
	}
	_, pBefore, _, _, reasonBefore := validateAdmissionCandidate(entry, 64513, nil, nil, &masks, now)
	_, pAfter, _, _, reasonAfter := validateAdmissionCandidate(loadedEntry, 64513, nil, nil, &masks, now)
	if reasonBefore != "" || reasonAfter != "" || !reflect.DeepEqual(pBefore, pAfter) {
		t.Fatalf("admission changed: before=%s after=%s", reasonBefore, reasonAfter)
	}
	second, err := compactResearchStateBytes(loaded)
	if err != nil || !bytes.Equal(raw, second) {
		t.Fatalf("migration is not idempotent: %v", err)
	}
	if err := saveResearchProgress(path, loaded, now); err != nil {
		t.Fatal(err)
	}
	resaved, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, resaved) {
		t.Fatalf("second save changed normalized state: %v", err)
	}
	legacyPath := filepath.Join(t.TempDir(), "legacy-research-state.json")
	legacyBytes, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyPath, legacyBytes, 0600); err != nil {
		t.Fatal(err)
	}
	legacy, err := loadResearchProgress(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyTerminal := legacy["candidates"].(map[string]any)["64512"].(map[string]any)
	if legacyTerminal["coverage"].(map[string]any)["uncovered_cidrs"] != nil ||
		legacyTerminal["decision_record"].(map[string]any)["source_independence"] != nil ||
		legacyTerminal["research_evidence"].(map[string]any)["ipv4_prefixes"] != nil {
		t.Fatal("load did not normalize a legacy terminal candidate")
	}
	merged := MergeResearchStates(loaded, loaded, nil)
	mergedEntry := merged["candidates"].(map[string]any)["64512"].(map[string]any)
	if mergedEntry["fingerprint"] != "original-fingerprint" || mergedEntry["next_recheck_at"] != terminal["next_recheck_at"] {
		t.Fatal("reconcile lost lifecycle metadata")
	}
}

func TestCompactResearchCoverageRefreshRequiresFullAnnouncements(t *testing.T) {
	empty := ipset.Space{}
	masks := researchCoverageMasks{ru: &empty, private: &empty, effective: &empty, mandatory: &empty, admission: &empty, datSHA: "new-dat", maskSHA: "new-masks"}
	entry := func(status string) map[string]any {
		return map[string]any{
			"lifecycle_status": status, "external_candidate_imports": []string{"fixture"},
			"next_recheck_at": "2026-12-29T00:00:00Z", "fingerprint": "saved",
			"active_ipv4_prefixes": []string{"192.0.2.0/24"}, "active_ipv6_prefixes": []string{},
			"research_evidence": map[string]any{"sources": []string{"ripestat:announced-prefixes"}, "ipv4_prefixes": []string{"192.0.2.0/24"}, "ipv6_prefixes": []string{}},
			"coverage":          map[string]any{"coverage_status": "EXACT", "dat_sha256": "old-dat", "masks_sha256": "old-masks"},
		}
	}
	review := compactResearchCandidate(entry("MANUAL_REVIEW"))
	terminal := compactResearchCandidate(entry("EVIDENCE_CONFLICTING"))
	different := entry("MANUAL_REVIEW")
	different["research_evidence"].(map[string]any)["ipv4_prefixes"] = []string{"198.51.100.0/24"}
	different = compactResearchCandidate(different)
	state := map[string]any{"candidates": map[string]any{"1": review, "2": terminal, "3": different}}
	changed, err := refreshImportedCoverage(state, masks)
	if err != nil || !changed || review["coverage"].(map[string]any)["dat_sha256"] != "new-dat" ||
		terminal["coverage"].(map[string]any)["dat_sha256"] != "old-dat" || terminal["next_recheck_at"] != "2026-12-29T00:00:00Z" || terminal["fingerprint"] != "saved" {
		t.Fatalf("incorrect refresh: review=%v terminal=%v err=%v", review, terminal, err)
	}
	if got, err := planningDecode[[]string](different["coverage"].(map[string]any)["uncovered_cidrs"]); err != nil || !slices.Equal(got, []string{"198.51.100.0/24"}) {
		t.Fatalf("distinct legacy evidence lost during refresh: %v", got)
	}
	if changed, err := refreshImportedCoverage(state, masks); err != nil || changed {
		t.Fatalf("refresh not idempotent: %v %v", changed, err)
	}
}

func TestResearchProgressPersistentQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "progress.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	rows := []map[string]any{}
	for i := uint32(0); i < 75; i++ {
		rows = append(rows, map[string]any{"asn": 200000 + i*100, "discovery_sources": []string{"seed"}, "discovery_reasons": []string{"reason"}})
	}
	enqueueResearchCandidates(state, rows, now)
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	fetch := func(string) (map[string]any, error) { return nil, fmt.Errorf("offline") }
	first, err := runPersistentASNResearch(context.Background(), path, state, fetch, 50, nil, nil, researchCoverageMasks{}, now)
	if err != nil || first["collected"] != 50 || first["status"] != "PARTIAL_LIMIT" || first["automatic_admission"] != false {
		t.Fatalf("first page: %v %v", first, err)
	}
	state, err = loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	entries := state["candidates"].(map[string]any)
	entry := entries["200000"].(map[string]any)
	if len(entries) != 75 || entry["lifecycle_status"] != "SOURCE_UNAVAILABLE" || entry["next_recheck_at"] != researchBackoff(0, now) || entry["automatic_admission"] != false {
		t.Fatalf("invalid saved queue: %v", entry)
	}
	enqueueResearchCandidates(state, []map[string]any{{"asn": uint32(200000), "discovery_sources": []string{"seed", "second"}}}, now.Add(time.Hour))
	if !slices.Equal(researchStrings(entry["evidence_sources"]), []string{"second", "seed"}) || entry["first_seen_at"] != now.Format(time.RFC3339Nano) {
		t.Fatalf("rediscovery reset lifecycle: %v", entry)
	}
	second, err := runPersistentASNResearch(context.Background(), path, state, fetch, 50, nil, nil, researchCoverageMasks{}, now)
	if err != nil || second["collected"] != 25 {
		t.Fatalf("second page: %v %v", second, err)
	}
	for _, row := range second["candidates"].([]map[string]any) {
		if row["asn"].(uint32) < 205000 || row["manual_review_required"] != true || row["automatic_admission"] != false {
			t.Fatalf("repeated or unsafe candidate: %v", row)
		}
	}
	state, err = loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	if q, _ := researchQueue(state, now.Add(24*time.Hour-time.Nanosecond)); len(q) != 0 {
		t.Fatal("backoff expired early")
	}
	if q, _ := researchQueue(state, now.Add(24*time.Hour)); len(q) != 75 {
		t.Fatalf("backoff boundary: %d", len(q))
	}
	third, err := runPersistentASNResearch(context.Background(), path, state, fetch, 1, nil, nil, researchCoverageMasks{}, now.Add(24*time.Hour))
	if err != nil || third["collected"] != 1 || third["candidates"].([]map[string]any)[0]["dedup_status"] != "UNCHANGED" {
		t.Fatalf("recheck: %v %v", third, err)
	}
	if meta := state["research_cursor_meta"].(map[string]any); meta["processed_count"] != 76 || meta["cycle_generation"] != 1 {
		t.Fatalf("cursor metadata: %v", meta)
	}
}

func TestResearchProgressInterruptedCollection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "progress.json")
	now := time.Now().UTC()
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	enqueueResearchCandidates(state, []map[string]any{{"asn": uint32(64512)}, {"asn": uint32(64513)}}, now)
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	fetch := func(string) (map[string]any, error) {
		calls++
		if calls == 7 { // The first unavailable candidate uses six requests.
			cancel()
		}
		return nil, fmt.Errorf("offline")
	}
	report, err := runPersistentASNResearch(ctx, path, state, fetch, 2, nil, nil, researchCoverageMasks{}, now)
	if err != nil || report["status"] != "PARTIAL_BUDGET" || report["collected"] != 1 {
		t.Fatalf("interrupted report: %v %v", report, err)
	}
	state, err = loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	q, start := researchQueue(state, now)
	if len(q) != 1 || q[start] != 64513 {
		t.Fatalf("interrupted candidate lost: %v %d", q, start)
	}
	entry := state["candidates"].(map[string]any)["64513"].(map[string]any)
	if entry["lifecycle_status"] != "NEW" || entry["decision_record"] != nil {
		t.Fatalf("partial evidence persisted: %v", entry)
	}
}

func TestResearchProgressFreshnessAndLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "progress.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	fresh := now.AddDate(0, 0, -14).Format(time.RFC3339Nano)
	stale := now.AddDate(0, 0, -14).Add(-time.Nanosecond).Format(time.RFC3339Nano)
	future := now.AddDate(0, 0, 1).Format(time.RFC3339Nano)
	entry := func(status, stamp string) map[string]any {
		return map[string]any{"lifecycle_status": status, "decision_record": map[string]any{"fetched_at": stamp}, "next_recheck_at": future, "admission_batch_id": "batch"}
	}
	state := map[string]any{"schema": researchStateSchema, "admission_batches": map[string]any{"batch": map[string]any{}}, "discovery_cursor": 9, "candidates": map[string]any{
		"1": entry("PR_PENDING", fresh), "2": entry("PR_PENDING", stale), "3": entry("MANUAL_REVIEW", fresh), "4": entry("MANUAL_REVIEW", future), "5": entry("REJECTED_POLICY", stale), "6": entry("MANUAL_REVIEW", "invalid"), "7": entry("AUTO_APPROVED", fresh), "8": entry("ADMITTED", stale), "9": entry("PR_PENDING", fresh),
	}}
	state["candidates"].(map[string]any)["9"].(map[string]any)["admission_batch_id"] = "missing"
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := researchQueue(state, now)
	if !slices.Equal(q, []uint32{7, 2, 4, 6, 9}) || fmt.Sprint(state["discovery_cursor"]) != "9" {
		t.Fatalf("freshness/legacy queue: %v", q)
	}
	legacy := state["candidates"].(map[string]any)["7"].(map[string]any)
	if legacy["lifecycle_status"] != "RESEARCH_PENDING" || legacy["automatic_admission"] != false {
		t.Fatalf("legacy approval reused: %v", legacy)
	}
	for i, days := range []int{1, 3, 7, 14, 30, 30} {
		if got := researchTime(researchBackoff(i, now)); !got.Equal(now.AddDate(0, 0, days)) {
			t.Fatalf("backoff %d: %v", i, got)
		}
	}
}

func TestResearchProgressFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "progress.json")
	for _, body := range []string{"{broken", "{\"schema\":\"wrong\",\"candidates\":{}}", "{\"schema\":\"v42-asn-research-state-v1\",\"candidates\":{\"bad\":{}}}", "{\"schema\":\"v42-asn-research-state-v1\",\"candidates\":{},\"research_cursor\":-1}"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadResearchProgress(path); err == nil {
			t.Fatalf("invalid progress accepted: %s", body)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != body {
			t.Fatal("invalid progress overwritten")
		}
	}
	if researchProgressPath(filepath.Join(t.TempDir(), "v42-asn-research-state.json")) == nil || researchProgressPath(path, path) == nil || researchProgressPath(path, filepath.Join(t.TempDir(), "output.json")) != nil {
		t.Fatal("managed or colliding path permitted")
	}
}
