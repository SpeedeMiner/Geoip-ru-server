package maint

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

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
