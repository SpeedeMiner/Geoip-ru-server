package asn

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryIdleThrottle(t *testing.T) {
	now := time.Date(2027, 1, 8, 12, 0, 0, 0, time.UTC)
	progress := map[string]any{"candidates": map[string]any{}, "discovery_cursor_meta": map[string]any{"last_discovery_at": "2027-01-08T00:00:00Z"}}
	findings := map[string]any{"findings": map[string]any{}}
	if ok, _ := discoveryIdleThrottle(progress, findings, now, 168*time.Hour); !ok {
		t.Fatal("expected idle discovery throttle")
	}
	if ok, _ := discoveryIdleThrottle(progress, findings, now.Add(168*time.Hour), 168*time.Hour); ok {
		t.Fatal("throttle survived its interval")
	}
	if ok, _ := discoveryIdleThrottle(progress, findings, now, 0); ok {
		t.Fatal("zero interval did not disable throttle")
	}
	progress["candidates"].(map[string]any)["64501"] = map[string]any{"lifecycle_status": "NEW"}
	if ok, _ := discoveryIdleThrottle(progress, findings, now, 168*time.Hour); ok {
		t.Fatal("NEW candidate was throttled")
	}
	delete(progress["candidates"].(map[string]any), "64501")
	findings["findings"].(map[string]any)["AS64501:NEW_PREFIXES_DETECTED"] = map[string]any{"status": "RECHECK_PENDING", "next_recheck": "2027-01-08T11:00:00Z"}
	if ok, _ := discoveryIdleThrottle(progress, findings, now, 168*time.Hour); ok {
		t.Fatal("due recheck was throttled")
	}
	findings["findings"].(map[string]any)["AS64501:NEW_PREFIXES_DETECTED"].(map[string]any)["next_recheck"] = "2027-01-09T11:00:00Z"
	if ok, _ := discoveryIdleThrottle(progress, findings, now, 168*time.Hour); !ok {
		t.Fatal("future recheck prevented idle throttle")
	}
}

func TestAdvanceDiscoveryCursorPreservesLastDiscovery(t *testing.T) {
	state := map[string]any{"state_version": 4, "discovery_cursor_meta": map[string]any{"last_discovery_at": "2027-01-08T00:00:00Z"}}
	advanceDiscoveryCursor(state, []string{"A", "B"}, "hash", 0, 1, 1, time.Now())
	if got := state["discovery_cursor_meta"].(map[string]any)["last_discovery_at"]; got != "2027-01-08T00:00:00Z" {
		t.Fatalf("last discovery timestamp was lost: %v", got)
	}
}

func discoveryFixtureSeed(handles ...string) map[string]any {
	attrs := []any{}
	for _, handle := range handles {
		key := "mnt-by"
		if strings.HasPrefix(handle, "ORG-") {
			key = "org"
		}
		attrs = append(attrs, map[string]any{"key": key, "value": handle})
	}
	return map[string]any{"status": "ok", "data": map[string]any{"records": []any{attrs}}}
}

func discoveryFixtureInverse(asn uint32, handle, attr string) map[string]any {
	obj := map[string]any{"type": "aut-num", "primary-key": map[string]any{"attribute": []any{map[string]any{"name": "aut-num", "value": fmt.Sprintf("AS%d", asn)}}}, "attributes": map[string]any{"attribute": []any{map[string]any{"name": attr, "value": handle}}}}
	return map[string]any{"objects": map[string]any{"object": []any{obj, obj}}}
}

func discoveryTestState(t *testing.T, path string) map[string]any {
	t.Helper()
	state, err := loadResearchProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestPersistentDiscoverySweep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "discovery.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	var targets []asnMonitorTarget
	for n := uint32(1); n <= 25; n++ {
		targets = append(targets, asnMonitorTarget{asn: 64500 + n, group: fmt.Sprintf("group-%02d", n), layer: "CORPORATE"})
	}
	seenSeeds, seenHandles := map[string]bool{}, map[string]bool{}
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		if u.Host == "stat.ripe.net" {
			seed := strings.TrimPrefix(u.Query().Get("resource"), "AS")
			seenSeeds[seed] = true
			return discoveryFixtureSeed("ORG-"+seed+"-RIPE", seed+"-MNT"), nil
		}
		handle := u.Query().Get("query-string")
		seenHandles[handle] = true
		seed := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(handle, "-RIPE"), "-MNT"), "ORG-")
		asn, err := strconv.ParseUint(seed, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return discoveryFixtureInverse(uint32(asn)+1000, handle, u.Query().Get("inverse-attribute")), nil
	}
	for run := 0; run < 15; run++ {
		state := discoveryTestState(t, path)
		report, err := discoverASNSeedsPage(context.Background(), targets, nil, fetch, 4, path, state, now.AddDate(0, 0, run))
		if err != nil || report["status"] != "PASS" || report["whois_seed_queries"] != 2 || report["automatic_admission"] != false || report["production_registry_mutation"] != false {
			t.Fatalf("run %d: %v %v", run, report, err)
		}
	}
	state := discoveryTestState(t, path)
	if len(seenSeeds) != 25 || len(seenHandles) != 50 || len(state["candidates"].(map[string]any)) != 25 {
		t.Fatalf("sweep did not converge: seeds=%d handles=%d state=%v", len(seenSeeds), len(seenHandles), state)
	}
	meta := state["discovery_cursor_meta"].(map[string]any)
	if fmt.Sprint(meta["processed_count"]) != "30" || fmt.Sprint(meta["cycle_generation"]) != "1" || meta["anchor_id"] != "AS64506" || fmt.Sprint(state["discovery_cursor"]) != "5" {
		t.Fatalf("bad cursor: %v", meta)
	}
	for _, raw := range state["candidates"].(map[string]any) {
		entry := raw.(map[string]any)
		if len(researchStrings(entry["evidence_sources"])) != 2 || entry["automatic_admission"] != false || entry["lifecycle_status"] != "NEW" {
			t.Fatalf("candidate was lost, duplicated or admitted: %v", entry)
		}
	}
}

func TestPersistentDiscoveryInterrupted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "discovery.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	targets := []asnMonitorTarget{{asn: 64501, layer: "CORPORATE", group: "A"}, {asn: 64502, layer: "CORPORATE", group: "B"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		if u.Host == "stat.ripe.net" {
			if u.Query().Get("resource") == "AS64502" {
				cancel()
				return nil, context.Canceled
			}
			return discoveryFixtureSeed("ORG-FIRST-RIPE", "FIRST-MNT"), nil
		}
		t.Fatal("inverse should not run after interruption")
		return nil, nil
	}
	state := discoveryTestState(t, path)
	report, err := discoverASNSeedsPage(ctx, targets, nil, fetch, 4, path, state, now)
	if err != nil || report["status"] != "PARTIAL_BUDGET" || report["whois_seed_queries"] != 1 || report["deferred_handles"] != 2 || report["next_cursor"] != 1 {
		t.Fatalf("bad interrupted seed checkpoint: %v %v", report, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	inverse := 0
	fetch = func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		if u.Host == "stat.ripe.net" {
			if u.Query().Get("resource") != "AS64502" {
				t.Fatal("interrupted seed was skipped")
			}
			return discoveryFixtureSeed("ORG-SECOND-RIPE", "SECOND-MNT"), nil
		}
		inverse++
		if inverse == 2 {
			cancel()
			return nil, context.Canceled
		}
		return discoveryFixtureInverse(65001, u.Query().Get("query-string"), u.Query().Get("inverse-attribute")), nil
	}
	state = discoveryTestState(t, path)
	report, err = discoverASNSeedsPage(ctx, targets, nil, fetch, 2, path, state, now.Add(time.Hour))
	if err != nil || report["status"] != "PARTIAL_BUDGET" || report["inverse_queries"] != 1 || report["deferred_handles"] != 3 || report["retry_handles_total"] != 0 {
		t.Fatalf("bad interrupted inverse checkpoint: %v %v", report, err)
	}
	state = discoveryTestState(t, path)
	if len(state["candidates"].(map[string]any)) != 1 {
		t.Fatal("completed handle lost its candidate")
	}
	fetch = func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		if u.Host == "stat.ripe.net" {
			return nil, fmt.Errorf("source unavailable")
		}
		return discoveryFixtureInverse(65001, u.Query().Get("query-string"), u.Query().Get("inverse-attribute")), nil
	}
	report, err = discoverASNSeedsPage(context.Background(), targets, nil, fetch, 4, path, state, now.Add(2*time.Hour))
	if err != nil || report["inverse_queries"] != 3 || report["deferred_handles"] != 0 || report["status"] != "PARTIAL_SOURCE_UNAVAILABLE" {
		t.Fatalf("deferred work lost after outage: %v %v", report, err)
	}
	entry := discoveryTestState(t, path)["candidates"].(map[string]any)["65001"].(map[string]any)
	if len(researchStrings(entry["evidence_sources"])) != 4 || entry["automatic_admission"] != false {
		t.Fatalf("lost evidence on resume: %v", entry)
	}
}

func TestPersistentDiscoveryInlineRetryAndSkip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "discovery.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	targets := []asnMonitorTarget{{asn: 64501, layer: "CORPORATE", group: "A", evidence: "A-MNT B-MNT C-MNT"}}
	calls := map[string]int{}
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		handle := u.Query().Get("query-string")
		calls[handle]++
		switch handle {
		case "A-MNT":
			if calls[handle] == 1 {
				return nil, fmt.Errorf("outage")
			}
		case "B-MNT":
			return map[string]any{"objects": map[string]any{"object": make([]any, 101)}}, nil
		}
		return discoveryFixtureInverse(65001, handle, "mnt-by"), nil
	}
	for run := 0; run < 4; run++ {
		state := discoveryTestState(t, path)
		if _, err := discoverASNSeedsPage(context.Background(), targets, nil, fetch, 1, path, state, now.Add(time.Duration(run)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	state := discoveryTestState(t, path)
	history := state["handle_states"].(map[string]any)
	if calls["A-MNT"] != 2 || calls["B-MNT"] != 1 || calls["C-MNT"] != 1 || history["A-MNT"].(map[string]any)["status"] != "completed" || history["B-MNT"].(map[string]any)["status"] != "completed" || history["C-MNT"].(map[string]any)["status"] != "completed" {
		t.Fatalf("retry monopolized sweep or skip was lost: %v %v", calls, history)
	}
	meta := state["discovery_cursor_meta"].(map[string]any)
	if fmt.Sprint(meta["processed_count"]) != "3" || fmt.Sprint(meta["cycle_generation"]) != "1" || meta["anchor_id"] != "A-MNT" {
		t.Fatalf("bad inline sweep: %v", meta)
	}
	// Roster edit resumes at the surviving anchor without repeating the sweep.
	targets[0].evidence = "A-MNT B-MNT C-MNT D-MNT"
	if _, err := discoverASNSeedsPage(context.Background(), targets, nil, fetch, 4, path, state, now.Add(5*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if calls["D-MNT"] != 1 || calls["B-MNT"] != 2 {
		t.Fatalf("new unit or completed handle lost: %v", calls)
	}
}

func TestDiscoveryLegacyBindingAndCorruption(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	state := map[string]any{"retry_handles": []any{map[string]any{"handle": "OLD-MNT", "groups": []any{"A"}, "updated_at": now.Format(time.RFC3339)}}}
	history, err := loadDiscoveryHistory(state)
	if err != nil {
		t.Fatal(err)
	}
	active := map[string]string{"64501": "A", "64502": "A"}
	handles, _ := reconcileDiscoveryHandles(history, active, nil, now, true)
	if len(handles) != 0 || history["OLD-MNT"].(map[string]any)["whois_unchecked"] == nil {
		t.Fatal("legacy group fabricated a binding")
	}
	handles, _ = reconcileDiscoveryHandles(history, active, map[string][]string{"64501": {"OLD-MNT"}}, now, true)
	if len(handles) != 1 || !handles["OLD-MNT"]["A"] {
		t.Fatal("positive seed binding not recovered")
	}
	handles, _ = reconcileDiscoveryHandles(history, active, nil, now, true)
	if len(handles) != 1 {
		t.Fatal("outage retired a verified binding")
	}
	handles, _ = reconcileDiscoveryHandles(history, active, map[string][]string{"64501": {"NEW-MNT"}}, now, true)
	if handles["OLD-MNT"] != nil || history["OLD-MNT"].(map[string]any)["status"] != "superseded" {
		t.Fatal("positive replacement retained stale binding")
	}
	path := filepath.Join(t.TempDir(), "discovery.json")
	state = discoveryTestState(t, path)
	state["discovery_cursor_meta"] = map[string]any{"processed_count": -1}
	if err := saveResearchProgress(path, state, now); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	fetch := func(string) (map[string]any, error) { t.Fatal("corrupt state reached a source"); return nil, nil }
	if _, err := discoverASNSeedsPage(context.Background(), nil, nil, fetch, 1, path, discoveryTestState(t, path), now); err == nil {
		t.Fatal("corrupt state was accepted")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) {
		t.Fatal("corrupt state was overwritten")
	}
}

func TestLargeMaintainerFiltersCountry(t *testing.T) {
	targets := []asnMonitorTarget{{asn: 64501, layer: "CORPORATE", group: "A", evidence: "BIG-MNT"}}
	fetch := func(endpoint string) (map[string]any, error) {
		u, _ := url.Parse(endpoint)
		if u.Host == "stat.ripe.net" {
			return nil, fmt.Errorf("unexpected seed")
		}
		rows := []any{}
		for i := 0; i < 101; i++ {
			country := "US"
			if i == 0 {
				country = "RU"
			} else if i == 1 {
				country = "BY"
			} else if i == 2 {
				country = "KZ"
			}
			doc := discoveryFixtureInverse(uint32(65000+i), "BIG-MNT", "mnt-by")
			obj := doc["objects"].(map[string]any)["object"].([]any)[0].(map[string]any)
			attrs := obj["attributes"].(map[string]any)
			attrs["attribute"] = append(attrs["attribute"].([]any), map[string]any{"name": "country", "value": country})
			rows = append(rows, obj)
		}
		return map[string]any{"objects": map[string]any{"object": rows}}, nil
	}
	report := discoverASNSeeds(context.Background(), targets, nil, fetch, 1)
	if got := len(report["candidates"].([]map[string]any)); got != 3 {
		t.Fatalf("expected three regional candidates, got %d: %v", got, report)
	}
}
