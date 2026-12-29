package maint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"
)

func TestDecodeStateJSONStrictAndCanonicalBytes(t *testing.T) {
	valid := []byte(`{"b":2,"a":{"y":1,"x":0}}`)
	m, err := DecodeStateJSONStrict(valid)
	if err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	b1, err := CanonicalStateBytes(m)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b1, []byte("\r\n")) || !bytes.HasSuffix(b1, []byte("\n")) {
		t.Fatalf("expected LF-only output with trailing newline, got %q", string(b1))
	}
	// Different insertion order produces byte-identical canonical output & fingerprint.
	m2 := map[string]any{
		"a": map[string]any{"x": 0, "y": 1},
		"b": 2,
	}
	b2, err := CanonicalStateBytes(m2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("canonical bytes differ:\n%s\nvs\n%s", b1, b2)
	}
	fp1, err := StateFingerprint(m)
	if err != nil {
		t.Fatal(err)
	}
	fp2, err := StateFingerprint(m2)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 != fp2 || len(fp1) != 64 {
		t.Fatalf("fingerprints mismatch or invalid: %q vs %q", fp1, fp2)
	}

	for _, bad := range []string{
		"",
		"   ",
		"null",
		"[]",
		`"str"`,
		`{"a":1,"a":2}`,
		`{"outer":{"k":1,"k":2}}`,
		`{"a":1} {"b":2}`,
		`{"a":`,
	} {
		if _, err := DecodeStateJSONStrict([]byte(bad)); !errors.Is(err, ErrStateCorruption) {
			t.Fatalf("expected ErrStateCorruption for %q, got %v", bad, err)
		}
	}
}

func TestMergeResearchStatesMonotonicCursorsTombstonesAndIdempotency(t *testing.T) {
	remote := map[string]any{
		"schema":           researchStateSchema,
		"rules_version":    "v42-auto-research-v3-lineage-go-advisory",
		"state_version":    5,
		"updated_at":       "2026-12-10T10:00:00+00:00",
		"discovery_cursor": 0,
		"discovery_cursor_meta": map[string]any{
			"cycle_generation":  2,
			"processed_count":   100,
			"index":             0,
			"state_version":     5,
			"updated_at":        "2026-12-10T10:00:00+00:00",
			"last_discovery_at": "2026-12-09T10:00:00Z",
		},
		"research_cursor": 10,
		"research_cursor_meta": map[string]any{
			"cycle_generation": 1,
			"processed_count":  10,
			"index":            10,
			"state_version":    5,
			"updated_at":       "2026-12-10T10:00:00+00:00",
		},
		"known_discovery_units": []any{"MNT-B", "MNT-A"},
		"handle_states": map[string]any{
			"MNT-DONE": map[string]any{
				"handle":     "MNT-DONE",
				"status":     "completed",
				"version":    3,
				"updated_at": "2026-12-10T10:00:00+00:00",
			},
			"MNT-SKIP": map[string]any{
				"handle":     "MNT-SKIP",
				"status":     "permanently_skipped",
				"version":    2,
				"updated_at": "2026-12-10T09:00:00+00:00",
			},
		},
		"candidates": map[string]any{
			"65001": map[string]any{
				"asn":               65001,
				"lifecycle_status":  "PUBLISHED",
				"state_version":     2,
				"state_changed_at":  "2026-12-10T08:00:00+00:00",
				"evidence_sources":  []any{"ripestat:whois"},
				"discovery_reasons": []any{"reason-a"},
			},
		},
		"admission_batches": map[string]any{
			"batch-1": map[string]any{
				"status":     "PUBLISHED",
				"updated_at": "2026-12-10T10:00:00+00:00",
			},
		},
	}

	// Stale local tries to roll back discovery_cursor (gen 1, idx 95 > 0), resurrect MNT-DONE
	// via legacy retry_handles, and regress PUBLISHED candidate 65001 without corrective flag,
	// while advancing research_cursor (gen 1, processed 15) and adding candidate 65002.
	local := map[string]any{
		"schema":           researchStateSchema,
		"rules_version":    "v42-auto-research-v3-lineage-go-advisory",
		"state_version":    4,
		"updated_at":       "2026-12-10T09:30:00+00:00",
		"discovery_cursor": 95,
		"discovery_cursor_meta": map[string]any{
			"cycle_generation":  1,
			"processed_count":   95,
			"index":             95,
			"state_version":     4,
			"updated_at":        "2026-12-10T09:30:00+00:00",
			"last_discovery_at": "2026-12-10T09:00:00Z",
		},
		"research_cursor": 15,
		"research_cursor_meta": map[string]any{
			"cycle_generation": 1,
			"processed_count":  15,
			"index":            15,
			"state_version":    4,
			"updated_at":       "2026-12-10T10:05:00+00:00",
		},
		"known_discovery_units": []any{"MNT-C", "MNT-A"},
		"retry_handles": []any{
			map[string]any{
				"handle":     "MNT-DONE",
				"status":     "retry",
				"version":    1,
				"updated_at": "2026-12-10T08:00:00+00:00",
			},
			map[string]any{
				"handle":     "MNT-RETRY",
				"status":     "retry",
				"version":    1,
				"updated_at": "2026-12-10T09:00:00+00:00",
			},
		},
		"candidates": map[string]any{
			"65001": map[string]any{
				"asn":               65001,
				"lifecycle_status":  "RECHECK_PENDING",
				"state_version":     3,
				"state_changed_at":  "2026-12-10T10:05:00+00:00",
				"evidence_sources":  []any{"ripestat:announced-prefixes"},
				"discovery_reasons": []any{"reason-b"},
			},
			"65002": map[string]any{
				"asn":              65002,
				"lifecycle_status": "NEW",
				"first_seen_at":    "2026-12-10T10:05:00+00:00",
			},
		},
		"admission_batches": map[string]any{
			"batch-1": map[string]any{
				"status":     "CI_PENDING",
				"updated_at": "2026-12-10T09:00:00+00:00",
			},
		},
	}

	remoteBefore, _ := CanonicalStateBytes(remote)
	localBefore, _ := CanonicalStateBytes(local)

	merged := MergeResearchStates(remote, local, map[uint32]bool{65002: true})

	// Inputs must never be mutated.
	remoteAfter, _ := CanonicalStateBytes(remote)
	localAfter, _ := CanonicalStateBytes(local)
	if !bytes.Equal(remoteBefore, remoteAfter) || !bytes.Equal(localBefore, localAfter) {
		t.Fatal("MergeResearchStates mutated caller inputs")
	}

	// state_version bumped monotonically from max(5, 4) to 6.
	if got := stateInt(merged["state_version"]); got != 6 {
		t.Fatalf("state_version = %d, want 6", got)
	}
	// Discovery cursor kept gen 2 / index 0 (no rollback to gen 1 / index 95).
	if got := stateInt(merged["discovery_cursor"]); got != 0 {
		t.Fatalf("discovery_cursor = %d, want 0 (gen 2)", got)
	}
	if got := merged["discovery_cursor_meta"].(map[string]any)["last_discovery_at"]; got != "2026-12-10T09:00:00Z" {
		t.Fatalf("last discovery timestamp regressed: %v", got)
	}
	if gen := stateInt(merged["discovery_cursor_meta"].(map[string]any)["cycle_generation"]); gen != 2 {
		t.Fatalf("discovery cycle_generation = %d, want 2", gen)
	}
	// Research cursor advanced to processed_count 15 / index 15.
	if got := stateInt(merged["research_cursor"]); got != 15 {
		t.Fatalf("research_cursor = %d, want 15", got)
	}
	// Tombstone MNT-DONE was NOT resurrected by stale retry_handles.
	hs := merged["handle_states"].(map[string]any)
	if hs["MNT-DONE"].(map[string]any)["status"] != "completed" {
		t.Fatalf("MNT-DONE resurrected: %v", hs["MNT-DONE"])
	}
	if hs["MNT-SKIP"].(map[string]any)["status"] != "permanently_skipped" {
		t.Fatalf("MNT-SKIP lost: %v", hs["MNT-SKIP"])
	}
	if retry := merged["retry_handles"].([]any); len(retry) != 1 || retry[0].(map[string]any)["handle"] != "MNT-RETRY" {
		t.Fatalf("unexpected retry_handles: %v", retry)
	}
	if skipped := merged["skipped_handles"].([]any); len(skipped) != 1 || skipped[0].(map[string]any)["handle"] != "MNT-SKIP" {
		t.Fatalf("unexpected skipped_handles: %v", skipped)
	}
	// Candidate 65001 protected from unverified regression from PUBLISHED, while sources/reasons unioned.
	cands := merged["candidates"].(map[string]any)
	c1 := cands["65001"].(map[string]any)
	if c1["lifecycle_status"] != "PUBLISHED" {
		t.Fatalf("PUBLISHED candidate regressed to %v", c1["lifecycle_status"])
	}
	if srcs := c1["evidence_sources"].([]string); len(srcs) != 2 || srcs[0] != "ripestat:announced-prefixes" || srcs[1] != "ripestat:whois" {
		t.Fatalf("evidence_sources not sorted union: %v", srcs)
	}
	// Candidate 65002 upgraded to ADMITTED by admittedRegistryASNs.
	if cands["65002"].(map[string]any)["lifecycle_status"] != "ADMITTED" {
		t.Fatalf("expected 65002 ADMITTED, got %v", cands["65002"])
	}
	// PUBLISHED batch protected.
	if merged["admission_batches"].(map[string]any)["batch-1"].(map[string]any)["status"] != "PUBLISHED" {
		t.Fatalf("PUBLISHED batch regressed")
	}

	// Strict idempotency: Merge(merged, merged) must yield identical bytes and state_version.
	reMerged := MergeResearchStates(merged, merged, nil)
	bMerged, _ := CanonicalStateBytes(merged)
	bReMerged, _ := CanonicalStateBytes(reMerged)
	if !bytes.Equal(bMerged, bReMerged) {
		t.Fatalf("MergeResearchStates is not idempotent:\n%s\nvs\n%s", bMerged, bReMerged)
	}
}

func TestMergeFindingsStatesPreservesConfirmedAgainstEnqueue(t *testing.T) {
	base := map[string]any{"schema": findingsSchema, "state_version": 3, "updated_at": "2027-01-08T12:00:00Z", "findings": map[string]any{
		"AS64501:NEW_PREFIXES_DETECTED": map[string]any{"key": "AS64501:NEW_PREFIXES_DETECTED", "status": "CONFIRMED", "last_seen": "2027-01-08T11:00:00Z", "last_researched": "2027-01-08T11:00:00Z", "attempts": 2, "first_seen": "2027-01-01T00:00:00Z", "pr_number": 9},
	}, "corrective_actions": map[string]any{}, "incidents": []any{}}
	enqueued := map[string]any{"schema": findingsSchema, "state_version": 4, "updated_at": "2027-01-08T13:00:00Z", "findings": map[string]any{
		"AS64501:NEW_PREFIXES_DETECTED": map[string]any{"key": "AS64501:NEW_PREFIXES_DETECTED", "status": "RECHECK_PENDING", "last_seen": "2027-01-08T13:00:00Z", "last_researched": "", "attempts": 0, "first_seen": "2027-01-08T13:00:00Z"},
	}, "corrective_actions": map[string]any{}, "incidents": []any{}}
	merged := MergeFindingsStates(base, enqueued)
	entry := merged["findings"].(map[string]any)["AS64501:NEW_PREFIXES_DETECTED"].(map[string]any)
	if entry["status"] != "CONFIRMED" || stateInt(entry["pr_number"]) != 9 {
		t.Fatalf("active confirmed finding regressed during state sync: %v", entry)
	}
}

func TestMergeOtherManagedStateSchemas(t *testing.T) {
	// 1. Findings state
	fRemote := map[string]any{
		"schema":        findingsSchema,
		"rules_version": findingsRules,
		"state_version": 2,
		"updated_at":    "2026-12-10T01:00:00+00:00",
		"findings": map[string]any{
			"AS100:OWNER_CHANGED": map[string]any{
				"first_seen":      "2026-12-01T00:00:00+00:00",
				"last_researched": "2026-12-10T01:00:00+00:00",
				"attempts":        1,
				"status":          "INVESTIGATING",
				"pr_number":       42,
			},
		},
		"corrective_actions": map[string]any{
			"AS100:OWNER_CHANGED": map[string]any{"status": "PENDING_PR", "updated_at": "2026-12-10T01:00:00+00:00"},
		},
		"incidents": []any{
			map[string]any{"subject": "AS100", "type": "GLOBAL_GUARD_OVERLAP", "detected_at": "2026-12-10T01:00:00+00:00"},
		},
	}
	fLocal := map[string]any{
		"schema":        findingsSchema,
		"rules_version": findingsRules,
		"state_version": 2,
		"updated_at":    "2026-12-10T02:00:00+00:00",
		"findings": map[string]any{
			"AS100:OWNER_CHANGED": map[string]any{
				"first_seen":      "2026-12-05T00:00:00+00:00",
				"last_researched": "2026-12-10T02:00:00+00:00",
				"attempts":        2,
				"status":          "CONFIRMED",
			},
		},
		"corrective_actions": map[string]any{
			"AS100:OWNER_CHANGED": map[string]any{"status": "PR_OPEN", "updated_at": "2026-12-10T02:00:00+00:00"},
		},
		"incidents": []any{
			map[string]any{"subject": "AS100", "type": "GLOBAL_GUARD_OVERLAP", "detected_at": "2026-12-10T01:00:00+00:00"},
			map[string]any{"subject": "AS200", "type": "GLOBAL_GUARD_OVERLAP", "detected_at": "2026-12-10T02:00:00+00:00"},
		},
	}
	fMerged, err := MergeStateFile("v42-findings-state.json", fRemote, fLocal)
	if err != nil {
		t.Fatal(err)
	}
	fEntry := fMerged["findings"].(map[string]any)["AS100:OWNER_CHANGED"].(map[string]any)
	if fEntry["status"] != "CONFIRMED" || fEntry["first_seen"] != "2026-12-01T00:00:00+00:00" || stateInt(fEntry["pr_number"]) != 42 {
		t.Fatalf("unexpected merged finding: %v", fEntry)
	}
	if len(fMerged["incidents"].([]any)) != 2 {
		t.Fatalf("expected 2 deduped incidents, got %d", len(fMerged["incidents"].([]any)))
	}

	// 2. Production health state: retry_count and cdn_repair_count never reset
	hMerged, err := MergeStateFile("v42-production-health-state.json",
		map[string]any{
			"state_version":   3,
			"updated_at":      "2026-12-10T02:00:00+00:00",
			"active_incident": map[string]any{"fingerprint": "fp-1", "retry_count": 3, "cdn_repair_count": 2},
		},
		map[string]any{
			"state_version":   3,
			"updated_at":      "2026-12-10T03:00:00+00:00",
			"active_incident": map[string]any{"fingerprint": "fp-1", "retry_count": 1, "cdn_repair_count": 4},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	inc := hMerged["active_incident"].(map[string]any)
	if stateInt(inc["retry_count"]) != 3 || stateInt(inc["cdn_repair_count"]) != 4 {
		t.Fatalf("retry budgets not preserved: %v", inc)
	}

	// 3. Maintenance actions state
	mMerged, err := MergeStateFile("v42-maintenance-actions-state.json",
		map[string]any{
			"state_version": 1,
			"batches":       map[string]any{"b1": map[string]any{"status": "PR_CREATED", "updated_at": "2026-12-10T03:00:00+00:00"}},
			"actions":       map[string]any{"a1": map[string]any{"status": "DONE", "updated_at": "2026-12-10T01:00:00+00:00"}},
		},
		map[string]any{
			"state_version": 1,
			"batches":       map[string]any{"b1": map[string]any{"status": "PLANNED", "updated_at": "2026-12-10T01:00:00+00:00"}},
			"actions":       map[string]any{"a2": map[string]any{"status": "PLANNED", "updated_at": "2026-12-10T02:00:00+00:00"}},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if mMerged["batches"].(map[string]any)["b1"].(map[string]any)["status"] != "PR_CREATED" {
		t.Fatalf("stale local overwrote newer batch: %v", mMerged["batches"])
	}
	if len(mMerged["actions"].(map[string]any)) != 2 {
		t.Fatalf("expected 2 actions, got %v", mMerged["actions"])
	}

	// 4. asn_audit_prev preserves valid older snapshot when newer lacks one
	aMerged, err := MergeStateFile("asn_audit_prev.json",
		map[string]any{
			"generated_at": "2026-12-10T01:00:00+00:00",
			"monitoring": map[string]any{
				"monitored_asns": []any{
					map[string]any{"asn": 65001, "layer": "company", "snapshot": map[string]any{"holder": "OK"}},
				},
			},
			"discovery": map[string]any{"candidates": []any{map[string]any{"asn": 65002}}},
		},
		map[string]any{
			"generated_at": "2026-12-10T02:00:00+00:00",
			"monitoring": map[string]any{
				"monitored_asns": []any{
					map[string]any{"asn": 65001, "layer": "company", "snapshot": nil},
				},
			},
			"discovery": map[string]any{"candidates": []any{map[string]any{"asn": 65001}}},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	row0 := aMerged["monitoring"].(map[string]any)["monitored_asns"].([]any)[0].(map[string]any)
	if row0["snapshot"].(map[string]any)["holder"] != "OK" {
		t.Fatalf("valid older snapshot lost: %v", row0)
	}

	// 5. dns_bgp_audit_prev strictly newer wins
	dMerged, err := MergeStateFile("dns_bgp_audit_prev.json",
		map[string]any{"generated_at": "2026-12-10T05:00:00+00:00", "status": "PASS"},
		map[string]any{"generated_at": "2026-12-10T04:00:00+00:00", "status": "OLD"},
	)
	if err != nil || dMerged["status"] != "PASS" {
		t.Fatalf("unexpected dns_bgp_audit_prev merge: %v %v", dMerged, err)
	}

	// 6. Unknown file rejected
	if _, err := MergeStateFile("unknown.json", map[string]any{}, map[string]any{}); err == nil {
		t.Fatal("expected error for unknown state file")
	}
}

func TestHoldFailureClock48hBoundaryAndNoRepeatRenewal(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	first, err := RetentionFailureDiagnostics(map[string]any{}, now, true, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if first["first_failed_at"] != formatHoldUTC(now) || first["hold_age_hours"] != 0.0 || first["hold_remaining_hours"] != 48.0 {
		t.Fatalf("unexpected initial failure diagnostics: %v", first)
	}
	prev := cloneStateMap(first)
	prev["checked_at"] = formatHoldUTC(now)

	for _, secs := range []int{43200, 86400, 129600, 172799, 172800, 172801} {
		for _, failed := range []bool{true, false} {
			ref := now.Add(time.Duration(secs) * time.Second)
			res, err := RetentionFailureDiagnostics(prev, ref, failed, nil, "")
			if err != nil {
				t.Fatalf("secs=%d failed=%v err=%v", secs, failed, err)
			}
			if res["first_failed_at"] != formatHoldUTC(now) {
				t.Fatalf("secs=%d failed=%v: repeat failure renewed anchor to %v", secs, failed, res["first_failed_at"])
			}
			wantState := "FAILURE_WINDOW_OPEN"
			if secs > 172800 {
				wantState = "FAILURE_WINDOW_EXPIRED"
			}
			if res["hold_failure_state"] != wantState {
				t.Fatalf("secs=%d failed=%v: got %v, want %s", secs, failed, res["hold_failure_state"], wantState)
			}
			wantAge := float64(secs) / 3600.0
			wantRem := math.Max(0, float64(172800-secs)/3600.0)
			if math.Abs(res["hold_age_hours"].(float64)-wantAge) > 1e-9 || math.Abs(res["hold_remaining_hours"].(float64)-wantRem) > 1e-9 {
				t.Fatalf("secs=%d: age/rem mismatch: %v", secs, res)
			}
		}
	}

	// Malformed, future, and missing anchors fail closed without restarting HOLD.
	future := formatHoldUTC(now.Add(time.Second))
	for _, tc := range []struct {
		raw  any
		want string
	}{
		{nil, "INVALID_HOLD_STATE"},
		{"bad", "INVALID_HOLD_STATE"},
		{"2026-12-12T12:00:00", "INVALID_HOLD_STATE"},
		{future, "CLOCK_SKEW_FUTURE_TIMESTAMP"},
	} {
		res, err := RetentionFailureDiagnostics(map[string]any{
			"first_failed_at": tc.raw,
			"checked_at":      formatHoldUTC(now),
		}, now, true, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if res["hold_failure_state"] != tc.want || res["hold_age_hours"] != nil {
			t.Fatalf("raw=%v: got %v, want %s", tc.raw, res, tc.want)
		}
	}

	// Legacy HOLD row without first_failed_at fails closed.
	legacy, err := RetentionFailureDiagnostics(map[string]any{"retention_state": "HOLD"}, now, true, nil, "")
	if err != nil || legacy["hold_failure_state"] != "INVALID_HOLD_STATE" || legacy["first_failed_at"] != nil {
		t.Fatalf("legacy HOLD without anchor not fail-closed: %v %v", legacy, err)
	}

	// Non-UTC clock rejected.
	loc := time.FixedZone("UTC+3", 3*3600)
	if _, err := RetentionFailureDiagnostics(map[string]any{}, now.In(loc), true, nil, ""); err == nil {
		t.Fatal("expected error for non-UTC clock")
	}
}

func TestHoldRecoveryEpochCycleAndNoStaleResurrection(t *testing.T) {
	const scope = "156.224.80.0/24"
	const key = "v41-temporary-release-retention.tsv:" + scope
	t0 := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(1 * time.Hour)
	t2 := t0.Add(2 * time.Hour)
	t3 := t0.Add(3 * time.Hour)

	mergeEntry := func(left, right map[string]any) map[string]any {
		m := MergeReviewStates(
			map[string]any{"schema": "v42-review-state-v1", "entries": map[string]any{key: left}},
			map[string]any{"schema": "v42-review-state-v1", "entries": map[string]any{key: right}},
		)
		return m["entries"].(map[string]any)[key].(map[string]any)
	}
	step := func(prev map[string]any, now time.Time, status string, failed bool, recovery map[string]any) map[string]any {
		diag, err := RetentionFailureDiagnostics(prev, now, failed, recovery, scope)
		if err != nil {
			t.Fatal(err)
		}
		dec := "EVIDENCE_INSUFFICIENT"
		if status == "REDUNDANT" {
			dec = "REDUNDANT_RETENTION"
		}
		out := map[string]any{
			"prefix":     scope,
			"checked_at": formatHoldUTC(now),
			"decision":   dec,
			"status":     status,
		}
		for k, v := range diag {
			out[k] = v
		}
		return out
	}
	proof := func(observed, now time.Time, scopeKind, sc string) map[string]any {
		return RecoveryClaim(scope, map[string]any{
			"scope_kind":                            scopeKind,
			"scope":                                 sc,
			"verified_at":                           formatHoldUTC(observed),
			"fixed_input_without_retention_covered": true,
		}, now)
	}

	active := map[string]any{"prefix": scope, "checked_at": formatHoldUTC(t0.Add(-time.Second))}
	failed := step(active, t0, "SOURCE_UNAVAILABLE", true, nil)
	if failed["first_failed_at"] != formatHoldUTC(t0) {
		t.Fatalf("expected t0 anchor, got %v", failed)
	}
	var repeated map[string]any
	for _, st := range []string{"SOURCE_UNAVAILABLE", "UNKNOWN", "NEEDS_RECHECK", "STALE_EVIDENCE"} {
		repeated = step(failed, t1, st, st == "SOURCE_UNAVAILABLE", nil)
		if repeated["first_failed_at"] != formatHoldUTC(t0) {
			t.Fatalf("status=%s altered first_failed_at: %v", st, repeated)
		}
		if merged := mergeEntry(failed, repeated); merged["first_failed_at"] != formatHoldUTC(t0) {
			t.Fatalf("merge altered first_failed_at: %v", merged)
		}
	}

	// Valid recovery eclipses old epoch.
	recovered := step(repeated, t2, "REDUNDANT", false, proof(t2, t2, "PREFIX", scope))
	if _, hasFirst := recovered["first_failed_at"]; hasFirst {
		t.Fatalf("recovered entry retained first_failed_at: %v", recovered)
	}
	if recovered["hold_failure_state"] != "NO_FAILURE" {
		t.Fatalf("expected NO_FAILURE after recovery, got %v", recovered["hold_failure_state"])
	}

	// Merging recovered with stale failed/repeated in either order must NOT resurrect old failure epoch.
	for _, pair := range [][2]map[string]any{{recovered, failed}, {failed, recovered}, {recovered, repeated}} {
		merged := mergeEntry(pair[0], pair[1])
		if _, hasFirst := merged["first_failed_at"]; hasFirst {
			t.Fatalf("stale snapshot resurrected old failure epoch: %v", merged)
		}
		if merged["hold_failure_state"] != "NO_FAILURE" || merged["hold_authorized"] != false || merged["hold_window_open"] != false {
			t.Fatalf("unexpected merged recovery state: %v", merged)
		}
		// New failure after recovery starts a fresh epoch at t3.
		nextFailure := step(merged, t3, "SOURCE_UNAVAILABLE", true, nil)
		if nextFailure["first_failed_at"] != formatHoldUTC(t3) {
			t.Fatalf("expected new epoch t3, got %v", nextFailure["first_failed_at"])
		}
		// Concurrent stale worker from old epoch checking at t3+1s cannot overwrite t3 with t0.
		stale := step(failed, t3.Add(time.Second), "SOURCE_UNAVAILABLE", true, nil)
		for _, ab := range [][2]map[string]any{{stale, nextFailure}, {nextFailure, stale}} {
			if m := mergeEntry(ab[0], ab[1]); m["first_failed_at"] != formatHoldUTC(t3) {
				t.Fatalf("stale worker overwrote new epoch t3: %v", m["first_failed_at"])
			}
		}
	}

	// Stale (>48h), wrong-kind (HOST), wrong-scope (/25), or future proofs are rejected.
	later := t0.Add(49 * time.Hour)
	for _, bad := range []map[string]any{
		proof(t0, later, "PREFIX", scope),
		proof(later, later, "HOST", scope),
		proof(later, later, "PREFIX", "156.224.80.0/25"),
		proof(later.Add(time.Second), later, "PREFIX", scope),
	} {
		if bad != nil {
			t.Fatalf("expected nil claim for invalid proof, got %v", bad)
		}
	}

	// Scope mismatch in review merge fails closed.
	mismatch := mergeEntry(
		map[string]any{"prefix": "156.224.81.0/24", "checked_at": formatHoldUTC(t1), "first_failed_at": formatHoldUTC(t0)},
		failed,
	)
	if mismatch["hold_failure_state"] != "INVALID_HOLD_STATE" || mismatch["hold_authorized"] != false {
		t.Fatalf("scope mismatch did not fail closed: %v", mismatch)
	}

	// Sticky HISTORICAL_REVIEW_COMPLETED on legacy retention.
	legKey := "v41-legacy-retention.tsv:198.51.100.0/24"
	legMerged := MergeReviewStates(
		map[string]any{"entries": map[string]any{legKey: map[string]any{"status": "HISTORICAL_REVIEW_COMPLETED", "checked_at": "2026-12-01T00:00:00+00:00"}}},
		map[string]any{"entries": map[string]any{legKey: map[string]any{"status": "OVERDUE", "checked_at": "2026-12-10T00:00:00+00:00"}}},
	)
	if legMerged["entries"].(map[string]any)[legKey].(map[string]any)["status"] != "HISTORICAL_REVIEW_COMPLETED" {
		t.Fatalf("sticky legacy completion lost: %v", legMerged)
	}
}

func TestInMemoryStateStoreOptimisticCASConcurrencyAndCorruption(t *testing.T) {
	store := NewInMemoryStateStore()

	// Seed initial state.
	initResearch, _ := CanonicalStateBytes(map[string]any{
		"schema":        researchStateSchema,
		"state_version": 1,
		"updated_at":    "2026-12-10T00:00:00+00:00",
		"candidates":    map[string]any{"65001": map[string]any{"asn": 65001, "lifecycle_status": "NEW", "first_seen_at": "2026-12-10T00:00:00+00:00"}},
	})
	res, err := store.OptimisticMergePush(map[string][]byte{
		"v42-asn-research-state.json": initResearch,
	}, 3, nil)
	if err != nil || !res.Pushed || res.Attempts != 1 || res.Conflicts != 0 {
		t.Fatalf("initial push failed: %+v %v", res, err)
	}

	// No-op push with identical content produces no_changes and does not bump commit SHA.
	noop, err := store.OptimisticMergePush(map[string][]byte{
		"v42-asn-research-state.json": initResearch,
	}, 3, nil)
	if err != nil || noop.Pushed || noop.Reason != "no_changes" || noop.CommitSHA != res.CommitSHA {
		t.Fatalf("expected no_changes on identical push, got %+v %v", noop, err)
	}

	// Deterministic CAS conflict injection: another writer commits right before attempt 1 CAS,
	// forcing retry on attempt 2 which merges both updates cleanly.
	injected := false
	localUpdate, _ := CanonicalStateBytes(map[string]any{
		"schema":        researchStateSchema,
		"state_version": 1,
		"updated_at":    "2026-12-10T01:00:00+00:00",
		"candidates":    map[string]any{"65002": map[string]any{"asn": 65002, "lifecycle_status": "NEW", "first_seen_at": "2026-12-10T01:00:00+00:00"}},
	})
	res2, err := store.OptimisticMergePush(map[string][]byte{
		"v42-asn-research-state.json": localUpdate,
	}, 4, func(attempt int) {
		if attempt == 1 && !injected {
			injected = true
			otherUpdate, _ := CanonicalStateBytes(map[string]any{
				"schema":        researchStateSchema,
				"state_version": 1,
				"updated_at":    "2026-12-10T00:30:00+00:00",
				"candidates":    map[string]any{"65003": map[string]any{"asn": 65003, "lifecycle_status": "NEW", "first_seen_at": "2026-12-10T00:30:00+00:00"}},
			})
			if _, err := store.OptimisticMergePush(map[string][]byte{"v42-asn-research-state.json": otherUpdate}, 2, nil); err != nil {
				t.Errorf("concurrent injection failed: %v", err)
			}
		}
	})
	if err != nil || !res2.Pushed || res2.Conflicts != 1 || res2.Attempts != 2 {
		t.Fatalf("expected 1 CAS conflict and success on attempt 2, got %+v %v", res2, err)
	}
	_, snap := store.Head()
	mergedState, err := DecodeStateJSONStrict(snap["v42-asn-research-state.json"])
	if err != nil {
		t.Fatal(err)
	}
	cands := mergedState["candidates"].(map[string]any)
	for _, k := range []string{"65001", "65002", "65003"} {
		if cands[k] == nil {
			t.Fatalf("missing candidate %s after CAS retry merge", k)
		}
	}

	// Exhausted CAS retries fails with ErrCASConflict.
	failUpdate, _ := CanonicalStateBytes(map[string]any{
		"schema":        researchStateSchema,
		"state_version": 1,
		"updated_at":    "2026-12-10T02:00:00+00:00",
		"candidates":    map[string]any{"65004": map[string]any{"asn": 65004, "lifecycle_status": "NEW", "first_seen_at": "2026-12-10T02:00:00+00:00"}},
	})
	_, err = store.OptimisticMergePush(map[string][]byte{
		"v42-asn-research-state.json": failUpdate,
	}, 2, func(attempt int) {
		head, cur := store.Head()
		cur["dns_bgp_audit_prev.json"] = []byte(fmt.Sprintf(`{"generated_at":"2026-12-10T02:0%d:00+00:00","status":"PASS"}`, attempt))
		_, _ = store.CompareAndSwap(head, cur)
	})
	if !errors.Is(err, ErrCASConflict) {
		t.Fatalf("expected ErrCASConflict on exhausted retries, got %v", err)
	}

	// Corrupted local file with valid remote fallback is skipped without wiping remote.
	reviewBytes, _ := CanonicalStateBytes(map[string]any{
		"schema":        "v42-review-state-v1",
		"state_version": 1,
		"entries":       map[string]any{"e1": map[string]any{"status": "OK", "checked_at": "2026-12-10T03:00:00+00:00"}},
	})
	resCorrupt, err := store.OptimisticMergePush(map[string][]byte{
		"v42-asn-research-state.json": []byte("{corrupted"),
		"v42-review-state.json":       reviewBytes,
	}, 3, nil)
	if err != nil || !resCorrupt.Pushed || len(resCorrupt.SkippedCorruptLocal) != 1 || resCorrupt.SkippedCorruptLocal[0] != "v42-asn-research-state.json" {
		t.Fatalf("expected corrupted local to be skipped safely: %+v %v", resCorrupt, err)
	}

	// Race-detector parallel writers stress test: 8 goroutines concurrently adding distinct ASNs.
	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			asn := 65100 + id
			raw, _ := CanonicalStateBytes(map[string]any{
				"schema":        researchStateSchema,
				"state_version": 1,
				"updated_at":    fmt.Sprintf("2026-12-10T04:%02d:00+00:00", id),
				"candidates": map[string]any{
					fmt.Sprintf("%d", asn): map[string]any{
						"asn":              asn,
						"lifecycle_status": "NEW",
						"first_seen_at":    fmt.Sprintf("2026-12-10T04:%02d:00+00:00", id),
					},
				},
			})
			if _, err := store.OptimisticMergePush(map[string][]byte{
				"v42-asn-research-state.json": raw,
			}, 32, nil); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("parallel worker failed: %v", err)
	}
	_, finalSnap := store.Head()
	finalResearch, err := DecodeStateJSONStrict(finalSnap["v42-asn-research-state.json"])
	if err != nil {
		t.Fatal(err)
	}
	finalCands := finalResearch["candidates"].(map[string]any)
	for i := 0; i < workers; i++ {
		key := fmt.Sprintf("%d", 65100+i)
		if finalCands[key] == nil {
			t.Fatalf("lost concurrent candidate %s under parallel CAS", key)
		}
	}
	// Verify JSON validity of final state.
	if !json.Valid(finalSnap["v42-asn-research-state.json"]) {
		t.Fatal("final research state is not valid JSON")
	}
}
