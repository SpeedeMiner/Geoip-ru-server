package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestMergeResearchStatesPreservesRoutingRequests(t *testing.T) {
	remote := map[string]any{"candidates": map[string]any{"64512": map[string]any{"asn": 64512, "lifecycle_status": "PUBLISHED", "dns_research_requested_at": "2026-12-01T00:00:00Z", "dns_research_results": map[string]any{"2026-12-01T00:01:00Z": map[string]any{"status": "old"}}}}}
	local := map[string]any{"candidates": map[string]any{"64512": map[string]any{"asn": 64512, "lifecycle_status": "PUBLISHED", "dns_research_requested_at": "2026-12-02T00:00:00Z", "dns_research_completed_at": "2026-12-01T00:00:00Z", "dns_research_results": map[string]any{"2026-12-02T00:01:00Z": map[string]any{"status": "new"}}}}}
	entry := MergeResearchStates(remote, local, nil)["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["dns_research_requested_at"] != "2026-12-02T00:00:00Z" || entry["dns_research_completed_at"] != "2026-12-01T00:00:00Z" || len(entry["dns_research_results"].(map[string]any)) != 2 {
		t.Fatalf("request or history lost: %#v", entry)
	}
}

func TestMergeResearchRoutingObservations(t *testing.T) {
	makeState := func(id, family string) map[string]any {
		return map[string]any{"candidates": map[string]any{"64512": map[string]any{"asn": 64512, "lifecycle_status": "PUBLISHED", "dns_routing_observations": map[string]any{id: map[string]any{"family": family, "observed_at": "2026-12-01T00:00:00Z"}}}}}
	}
	merged := MergeResearchStates(makeState("v4", "ipv4"), makeState("v6", "ipv6"), nil)
	observations := merged["candidates"].(map[string]any)["64512"].(map[string]any)["dns_routing_observations"].(map[string]any)
	if len(observations) != 2 {
		t.Fatalf("concurrent routing evidence lost: %#v", observations)
	}
}

func TestMergeResearchRoutingReleaseFollowsLatestRequest(t *testing.T) {
	makeState := func(stamp, dat string) map[string]any {
		return map[string]any{"candidates": map[string]any{"64512": map[string]any{"asn": 64512, "lifecycle_status": "PUBLISHED", "dns_research_requested_at": stamp, "dns_research_requested_dat_sha256": dat}}}
	}
	older := makeState("2026-12-01T00:00:00Z", "old")
	newer := makeState("2026-12-02T00:00:00Z", "new")
	for _, args := range [][2]map[string]any{{older, newer}, {newer, older}} {
		entry := MergeResearchStates(args[0], args[1], nil)["candidates"].(map[string]any)["64512"].(map[string]any)
		if entry["dns_research_requested_at"] != "2026-12-02T00:00:00Z" || entry["dns_research_requested_dat_sha256"] != "new" {
			t.Fatalf("research request bound to wrong release: %#v", entry)
		}
	}
	conflicting := makeState("2026-12-02T00:00:00Z", "different")
	entry := MergeResearchStates(newer, conflicting, nil)["candidates"].(map[string]any)["64512"].(map[string]any)
	if entry["dns_research_requested_dat_sha256"] != nil {
		t.Fatalf("conflicting release binding was trusted: %#v", entry)
	}
}

func TestMergeResearchRoutingHistoryTieIsDeterministic(t *testing.T) {
	makeState := func(result string) map[string]any {
		return map[string]any{"candidates": map[string]any{"64512": map[string]any{"asn": 64512, "lifecycle_status": "PUBLISHED", "dns_research_results": map[string]any{"2026-12-01T00:01:00Z": map[string]any{"status": result}}}}}
	}
	a, b := makeState("first"), makeState("second")
	ab := MergeResearchStates(a, b, nil)["candidates"].(map[string]any)["64512"].(map[string]any)["dns_research_results"]
	ba := MergeResearchStates(b, a, nil)["candidates"].(map[string]any)["64512"].(map[string]any)["dns_research_results"]
	if !reflect.DeepEqual(ab, ba) {
		t.Fatalf("history depends on merge order: %v / %v", ab, ba)
	}
	if len(ab.(map[string]any)) != 2 {
		t.Fatalf("concurrent evidence lost: %v", ab)
	}
}

func TestDecodeStateJSONStrict(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
		want map[string]any
		bad  bool
	}{
		{"object and number preservation", `{"n":123,"nested":{"ok":true}}`, map[string]any{"n": json.Number("123"), "nested": map[string]any{"ok": true}}, false},
		{"empty", `  `, nil, true},
		{"array", `[]`, nil, true},
		{"duplicate root", `{"a":1,"a":2}`, nil, true},
		{"duplicate nested", `{"a":{"x":1,"x":2}}`, nil, true},
		{"trailing token", `{"a":1} {}`, nil, true},
		{"malformed", `{"a":`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeStateJSONStrict([]byte(tc.data))
			if tc.bad {
				if !errors.Is(err, ErrStateCorruption) {
					t.Fatalf("expected corruption, got %v", err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, %v", got, err)
			}
		})
	}
}

func TestCanonicalAndFingerprints(t *testing.T) {
	state := map[string]any{"z": "<tag>", "a": 1}
	got, err := CanonicalStateBytes(state)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("{\n  \"a\": 1,\n  \"z\": \"<tag>\"\n}\n")
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical bytes:\n%s", got)
	}
	fp, err := StateFingerprint(state)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(`{"a":1,"z":"<tag>"}`))
	if fp != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint %s", fp)
	}
	sem, err := SemanticStateFingerprint(map[string]any{"state_version": 4, "a": 1})
	semOther, _ := SemanticStateFingerprint(map[string]any{"state_version": 99, "a": 1})
	if err != nil || sem != semOther {
		t.Fatalf("semantic fingerprints differ: %q %q (%v)", sem, semOther, err)
	}
	if _, err := CanonicalStateBytes(nil); err == nil {
		t.Fatal("nil canonical state accepted")
	}
	if _, err := StateFingerprint(nil); err == nil {
		t.Fatal("nil fingerprint state accepted")
	}
	if _, err := SemanticStateFingerprint(nil); err == nil {
		t.Fatal("nil semantic state accepted")
	}
}

func TestIsManagedStateFile(t *testing.T) {
	for _, name := range StateFiles {
		if !IsManagedStateFile(name) {
			t.Errorf("canonical file rejected: %s", name)
		}
	}
	for _, name := range []string{"", "v42-review-state.json.bak", "../v42-review-state.json", "unknown.json"} {
		if IsManagedStateFile(name) {
			t.Errorf("unexpected managed file: %s", name)
		}
	}
}

func TestMergeResearchStatesMonotonicAndRegistryReconciliation(t *testing.T) {
	remote := map[string]any{
		"state_version": 8, "updated_at": "2026-01-02T00:00:00Z", "research_cursor": 9,
		"candidates": map[string]any{"25355": map[string]any{"asn": 25355, "lifecycle_status": "AUTO_APPROVED", "state_version": 3, "state_changed_at": "2026-01-01T00:00:00Z"}},
	}
	local := map[string]any{
		"state_version": 7, "updated_at": "2026-01-01T00:00:00Z", "research_cursor": 3,
		"candidates": map[string]any{"25355": map[string]any{"asn": 25355, "lifecycle_status": "MANUAL_REVIEW", "state_version": 2, "state_changed_at": "2025-12-31T00:00:00Z"}, "28890": map[string]any{"asn": 28890, "lifecycle_status": "NEW"}},
	}
	got := MergeResearchStates(remote, local, map[uint32]bool{25355: true})
	if got["research_cursor"] != 9 {
		t.Fatalf("cursor regressed: %#v", got["research_cursor"])
	}
	cands := got["candidates"].(map[string]any)
	if cands["25355"].(map[string]any)["lifecycle_status"] != "ADMITTED" {
		t.Fatalf("admitted ASN not reconciled: %#v", cands["25355"])
	}
	if _, ok := cands["28890"]; !ok {
		t.Fatal("concurrent candidate lost")
	}
	if got["updated_at"] != "2026-01-02T00:00:00Z" {
		t.Fatalf("updated_at regressed: %v", got["updated_at"])
	}
}

func TestOtherManagedStateMergesAndDispatch(t *testing.T) {
	cases := []struct {
		name  string
		merge func(map[string]any, map[string]any) map[string]any
	}{
		{"findings", MergeFindingsStates}, {"production health", MergeProductionHealthStates}, {"review", MergeReviewStates},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			remote := map[string]any{"state_version": 3, "updated_at": "2026-01-02T00:00:00Z", "remote": true}
			local := map[string]any{"state_version": 2, "updated_at": "2026-01-01T00:00:00Z", "local": true}
			got := tc.merge(remote, local)
			if got == nil {
				t.Fatal("nil merge")
			}
			if dispatched, err := MergeStateFile(map[string]string{"findings": "v42-findings-state.json", "production health": "v42-production-health-state.json", "review": "v42-review-state.json"}[tc.name], remote, local); err != nil || !reflect.DeepEqual(got, dispatched) {
				t.Fatalf("dispatch mismatch: %v", err)
			}
		})
	}
	if _, err := MergeStateFile("unknown.json", nil, nil); err == nil {
		t.Fatal("unknown state file accepted")
	}
}

func TestMergeStateFileResearchRegistryPreservation(t *testing.T) {
	got, err := MergeStateFile("v42-asn-research-state.json", map[string]any{"candidates": map[string]any{"8749": map[string]any{"asn": 8749, "lifecycle_status": "NEW"}}}, nil)
	if err != nil || got["candidates"] == nil {
		t.Fatalf("research dispatch failed: %#v %v", got, err)
	}
}

func TestPersistStateIfChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	value := map[string]any{"state_version": 4, "x": "same"}
	before, err := jsonBytes(value)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	writer := func(_ string, _ map[string]any) error { called = true; return nil }
	changed, err := PersistStateIfChanged(path, value, before, time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600)), writer)
	if err != nil || changed || called || value["state_version"] != 4 {
		t.Fatalf("no-op write changed state: %v %v %#v", changed, err, value)
	}
	changed, err = PersistStateIfChanged(path, value, []byte(`{}`), time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600)), writer)
	if err != nil || !changed || !called || value["state_version"] != 5 || value["updated_at"] != "2026-01-02T02:04:05+00:00" {
		t.Fatalf("write metadata: %v %v %#v", changed, err, value)
	}
	writer = func(_ string, _ map[string]any) error { return os.ErrPermission }
	if changed, err = PersistStateIfChanged(path, map[string]any{"x": 1}, nil, time.Now().UTC(), writer); changed || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("writer error: %v %v", changed, err)
	}
	if changed, err = PersistStateIfChanged("", value, nil, time.Now().UTC()); changed || err != nil {
		t.Fatalf("empty path: %v %v", changed, err)
	}
}

func jsonBytes(v any) ([]byte, error) { return json.Marshal(v) }

func TestParseHoldUTCAndRecoveryClaims(t *testing.T) {
	valid := []string{"2026-01-02T03:04:05Z", "2026-01-02T03:04:05.123456+00:00"}
	for _, raw := range valid {
		if _, ok := ParseHoldUTC(raw); !ok {
			t.Errorf("rejected %s", raw)
		}
	}
	for _, raw := range []any{"2026-01-02T03:04:05+01:00", "2026-01-02", "2026-01-02T03:04:05.1234567Z", 12} {
		if _, ok := ParseHoldUTC(raw); ok {
			t.Errorf("accepted %#v", raw)
		}
	}
	now := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	evidence := map[string]any{"scope_kind": "PREFIX", "scope": "192.0.2.0/24", "fixed_input_without_retention_covered": true, "verified_at": "2026-01-02T00:00:00Z"}
	claim := RecoveryClaim("192.0.2.0/24", evidence, now)
	if claim == nil || claim["basis"] != "FIXED_INPUT_WITHOUT_RETENTION" {
		t.Fatalf("claim missing: %#v", claim)
	}
	for _, mutate := range []func(map[string]any){func(m map[string]any) { m["scope"] = "192.0.2.1/32" }, func(m map[string]any) { m["fixed_input_without_retention_covered"] = false }, func(m map[string]any) { m["verified_at"] = "2025-12-01T00:00:00Z" }} {
		bad := map[string]any{}
		for k, v := range evidence {
			bad[k] = v
		}
		mutate(bad)
		if RecoveryClaim("192.0.2.0/24", bad, now) != nil {
			t.Fatalf("invalid evidence accepted: %#v", bad)
		}
	}
	if RecoveryClaim("", evidence, now) != nil || RecoveryClaim("192.0.2.0/24", evidence, now.In(time.FixedZone("local", 3600))) != nil {
		t.Fatal("invalid scope or non-UTC now accepted")
	}
	entry := map[string]any{"prefix": "192.0.2.0/24", "checked_at": "2026-01-03T00:00:00Z", "hold_recovery": claim}
	wm, err := RecoveryWatermark(entry)
	if err != nil || wm.Format(time.RFC3339) != "2026-01-02T00:00:00Z" {
		t.Fatalf("watermark: %v %v", wm, err)
	}
	entry["prefix"] = "192.0.2.1/32"
	if _, err := RecoveryWatermark(entry); err == nil {
		t.Fatal("scope mismatch accepted")
	}
}

func TestRetentionFailureAnchorMergeAndDiagnostics(t *testing.T) {
	old := map[string]any{"first_failed_at": "2026-01-01T00:00:00Z", "checked_at": "2026-01-01T01:00:00Z"}
	newer := map[string]any{"first_failed_at": "2026-01-02T00:00:00Z", "checked_at": "2026-01-02T01:00:00Z"}
	observed, anchor, has := RetentionFailureAnchor(old)
	if !observed || !has || anchor != "2026-01-01T00:00:00+00:00" {
		t.Fatalf("anchor: %v %q %v", observed, anchor, has)
	}
	merged := MergeRetentionFailureAnchor(newer, old)
	if merged["first_failed_at"] != anchor {
		t.Fatalf("later failure renewed anchor: %#v", merged)
	}
	unknown := map[string]any{"decision": "SOURCE_UNAVAILABLE"}
	if observed, _, has := RetentionFailureAnchor(unknown); !observed || has {
		t.Fatalf("unknown failure should be sticky: %v %v", observed, has)
	}
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	diag, err := RetentionFailureDiagnostics(old, now, false, nil, "")
	if err != nil || diag["hold_failure_state"] != "FAILURE_WINDOW_OPEN" || diag["first_failed_at"] != old["first_failed_at"] {
		t.Fatalf("diagnostics: %#v %v", diag, err)
	}
	fresh, err := RetentionFailureDiagnostics(nil, now, true, nil, "")
	if err != nil || fresh["hold_failure_state"] != "FAILURE_WINDOW_OPEN" || fresh["first_failed_at"] != "2026-01-02T12:00:00+00:00" {
		t.Fatalf("new failure: %#v %v", fresh, err)
	}
	badClock, err := RetentionFailureDiagnostics(nil, now.In(time.FixedZone("not-utc", 3600)), false, nil, "")
	if err == nil || badClock != nil {
		t.Fatal("non-UTC diagnostics accepted")
	}
	mismatch, err := RetentionFailureDiagnostics(map[string]any{"prefix": "10.0.0.0/8"}, now, false, nil, "192.0.2.0/24")
	if err != nil || mismatch["hold_failure_state"] != "INVALID_HOLD_STATE" {
		t.Fatalf("scope mismatch: %#v %v", mismatch, err)
	}
	if _, ok := merged["first_failed_at"]; !ok {
		t.Fatal("merge result malformed")
	}
}

func TestDNSVerificationConcurrentMergeRetainsObservations(t *testing.T) {
	row := func(ip, status, run string) map[string]any {
		return map[string]any{"domain": "example.test", "family": "ipv4", "ip": ip, "outcome": "FN", "status": status, "observed_run": "https://example.test/runs/" + run, "observed_attempt": 1}
	}
	older := map[string]any{"generated_at": "2026-12-01T00:00:00Z", "routing_verification": []any{row("192.0.2.1", "RESOLVED", "1"), row("192.0.2.2", "WAITING_FIX", "1")}}
	newer := map[string]any{"generated_at": "2026-12-02T00:00:00Z", "routing_verification": []any{row("192.0.2.1", "WAITING_FIX", "1"), row("192.0.2.3", "WAITING_NEWER_RELEASE", "2")}}
	got := MergeDNSBGPAuditPrev(older, newer)["routing_verification"].([]any)
	if len(got) != 3 || got[0].(map[string]any)["status"] != "RESOLVED" {
		t.Fatalf("concurrent verification lost: %#v", got)
	}
	reopened := row("192.0.2.1", "WAITING_NEWER_RELEASE", "3")
	newer["routing_verification"] = []any{reopened}
	got = MergeDNSBGPAuditPrev(older, newer)["routing_verification"].([]any)
	if got[0].(map[string]any)["status"] != "WAITING_NEWER_RELEASE" {
		t.Fatalf("new incident was not reopened: %#v", got)
	}
}

func TestMergeBGPBaselinePrev(t *testing.T) {
	if !IsManagedStateFile("bgp_baseline_prev.json") {
		t.Fatal("bgp_baseline_prev.json must be a managed state file")
	}
	older := map[string]any{
		"schema":       "v42-bgp-baseline-v1",
		"generated_at": "2026-12-01T00:00:00Z",
		"entries":      []any{map[string]any{"prefix": "198.51.100.0/24", "origin_asn": 64512, "source": "ripe-ris"}},
	}
	newer := map[string]any{
		"schema":       "v42-bgp-baseline-v1",
		"generated_at": "2026-12-02T00:00:00Z",
		"entries":      []any{map[string]any{"prefix": "203.0.113.0/24", "origin_asn": 64513, "source": "ripe-ris"}},
	}
	got, err := MergeStateFile("bgp_baseline_prev.json", older, newer)
	if err != nil {
		t.Fatalf("MergeStateFile: %v", err)
	}
	if got["generated_at"] != "2026-12-02T00:00:00Z" {
		t.Fatalf("expected newer snapshot, got %#v", got)
	}
	gotRev, err := MergeStateFile("bgp_baseline_prev.json", newer, older)
	if err != nil {
		t.Fatalf("MergeStateFile reverse: %v", err)
	}
	if gotRev["generated_at"] != "2026-12-02T00:00:00Z" {
		t.Fatalf("expected remote newer snapshot, got %#v", gotRev)
	}
	raw, err := CanonicalStateBytes(newer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStateJSONStrict(raw); err != nil {
		t.Fatalf("DecodeStateJSONStrict rejected bgp_baseline_prev.json: %v", err)
	}
}
