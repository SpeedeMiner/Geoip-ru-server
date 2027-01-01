package asn

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestPruneFindings(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	old := findingISO(now.AddDate(0, 0, -31))
	boundary := findingISO(now.AddDate(0, 0, -30))
	fresh := findingISO(now.AddDate(0, 0, -1))
	state := map[string]any{
		"findings": map[string]any{
			"resolved":  map[string]any{"status": "RESOLVED", "resolved_at": old},
			"expected":  map[string]any{"status": "EXPECTED", "updated_at": old},
			"legacy":    map[string]any{"status": "RESOLVED", "last_researched": old},
			"boundary":  map[string]any{"status": "EXPECTED", "updated_at": boundary},
			"fresh":     map[string]any{"status": "RESOLVED", "resolved_at": fresh},
			"confirmed": map[string]any{"status": "CONFIRMED", "updated_at": old},
			"recheck":   map[string]any{"status": "RECHECK_PENDING", "updated_at": old},
			"pending":   map[string]any{"status": "RESOLVED", "updated_at": old},
			"open":      map[string]any{"status": "EXPECTED", "updated_at": old},
			"invalid":   map[string]any{"status": "RESOLVED", "updated_at": "invalid"},
			"unknown":   map[string]any{"status": "EXPECTED"},
			"recent":    map[string]any{"status": "RESOLVED", "resolved_at": old, "updated_at": fresh},
		},
		"corrective_actions": map[string]any{
			"pending": map[string]any{"status": "PENDING_PR"},
			"open":    map[string]any{"status": "PR_OPEN"},
		},
	}
	pruneFindings(state, now)
	findings := state["findings"].(map[string]any)
	for _, key := range []string{"resolved", "expected", "legacy"} {
		if _, ok := findings[key]; ok {
			t.Errorf("old closed finding %q retained", key)
		}
	}
	for _, key := range []string{"boundary", "fresh", "confirmed", "recheck", "pending", "open", "invalid", "unknown", "recent"} {
		if _, ok := findings[key]; !ok {
			t.Errorf("finding %q removed", key)
		}
	}
	pruneFindings(state, now)
	if len(findings) != 9 || len(state["corrective_actions"].(map[string]any)) != 2 {
		t.Fatal("pruning is not idempotent or changed corrective actions")
	}
}

func TestPrunedFindingsPersistAndMerge(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	old := findingISO(now.AddDate(0, 0, -31))
	state := map[string]any{
		"schema": findingsSchema, "rules_version": findingsRules, "state_version": 1,
		"updated_at": old,
		"findings": map[string]any{
			"closed":   map[string]any{"status": "RESOLVED", "last_researched": old},
			"reopened": map[string]any{"status": "EXPECTED", "last_researched": old},
			"action":   map[string]any{"status": "EXPECTED", "last_researched": old},
		},
		"corrective_actions": map[string]any{},
		"incidents":          []any{},
	}
	remote := cloneStateMap(state)
	path := filepath.Join(t.TempDir(), "findings.json")
	_, err := reconcileFindings(context.Background(), path, state,
		map[string]any{"status": "PARTIAL_BUDGET", "monitored_asns": []asnMonitorRow{}},
		nil, nil, nil, researchCoverageMasks{}, findingLayers{}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := readJSONMap(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved["findings"].(map[string]any)) != 0 {
		t.Fatal("old findings persisted")
	}
	// A concurrent writer reopened one finding and opened an action for another.
	remote["findings"].(map[string]any)["reopened"] = map[string]any{
		"status": "CONFIRMED", "last_researched": findingISO(now),
	}
	remote["corrective_actions"].(map[string]any)["action"] = map[string]any{
		"status": "PR_OPEN", "updated_at": findingISO(now),
	}
	merged := MergeFindingsStates(remote, saved)
	findings := merged["findings"].(map[string]any)
	if _, ok := findings["closed"]; ok {
		t.Fatal("merge restored a pruned finding")
	}
	if _, ok := findings["reopened"]; !ok {
		t.Fatal("merge removed a reopened finding")
	}
	if _, ok := findings["action"]; !ok {
		t.Fatal("merge removed a finding with an open action")
	}
}

func findingTestSpace(t *testing.T, raw ...string) ipset.Space {
	t.Helper()
	var prefixes []netip.Prefix
	for _, p := range raw {
		prefixes = append(prefixes, netip.MustParsePrefix(p))
	}
	sp, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestPossibleMixedHostingBackoff(t *testing.T) {
	for attempts, wantDays := range []int{1, 7, 30, 90, 90} {
		entry := map[string]any{"attempts": attempts}
		got := investigateObservedFinding("POSSIBLE_MIXED_HOSTING", findingObservation{row: asnMonitorRow{
			Status: "PASS", Snapshot: &asnSnapshot{ASN: 64512},
		}}, entry, researchCoverageMasks{}, findingLayers{})
		if got.days != wantDays {
			t.Errorf("attempts %d: got %d days, want %d", attempts, got.days, wantDays)
		}
	}
}

func TestMOASFindingMonitoringAndVerifiedResolution(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	result := investigateObservedFinding("MOAS_OR_ORIGIN_CHANGE", findingObservation{row: asnMonitorRow{
		Status: "PASS", Snapshot: &asnSnapshot{ASN: 64512},
	}}, map[string]any{"attempts": 0}, researchCoverageMasks{}, findingLayers{})
	state := map[string]any{"corrective_actions": map[string]any{}, "incidents": []any{}}
	entry := map[string]any{"key": "AS64512:MOAS_OR_ORIGIN_CHANGE", "type": "MOAS_OR_ORIGIN_CHANGE", "asn": uint32(64512), "subject": "AS64512", "attempts": 0}
	applyFindingResult(state, entry, result, now)
	if result.action != "PERIODIC_RECHECK" || entry["corrective_action_status"] != "MONITORING_ONLY" || len(state["corrective_actions"].(map[string]any)) != 0 {
		t.Fatalf("MOAS created a corrective PR action: result=%+v entry=%+v actions=%v", result, entry, state["corrective_actions"])
	}

	path := filepath.Join(t.TempDir(), "findings.json")
	progress, err := loadFindingsProgress(path)
	if err != nil {
		t.Fatal(err)
	}
	key := "AS64512:MOAS_OR_ORIGIN_CHANGE"
	progress["findings"].(map[string]any)[key] = map[string]any{
		"key": key, "type": "MOAS_OR_ORIGIN_CHANGE", "asn": uint32(64512), "subject": "AS64512",
		"status": "CONFIRMED", "attempts": 1, "corrective_action_status": "MONITORING_ONLY",
		"recommended_action": "PERIODIC_RECHECK", "last_researched": findingISO(now), "evidence": "RIPEstat reports a conflicting origin for 192.0.2.0/24",
	}
	row := asnMonitorRow{ASN: 64512, Status: "REVIEW_REQUIRED", Findings: []map[string]string{{"type": "NEW_PREFIXES_DETECTED"}}, MOASChecked: map[string]bool{"192.0.2.0/24": true}, Snapshot: &asnSnapshot{ASN: 64512, Announced: true, IPv4: []string{"192.0.2.0/24"}}}
	_, err = reconcileFindings(context.Background(), path, progress,
		map[string]any{"status": "REVIEW_REQUIRED", "monitored_asns": []asnMonitorRow{row}},
		[]asnMonitorTarget{{asn: 64512}}, nil, nil, researchCoverageMasks{}, findingLayers{}, 20, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	resolved := progress["findings"].(map[string]any)[key].(map[string]any)
	if resolved["status"] != "RESOLVED" || resolved["recommended_action"] != "NONE" || resolved["corrective_action_status"] != "NONE" {
		t.Fatalf("verified MOAS absence did not resolve cleanly: %+v", resolved)
	}
}

func TestPeriodicRecheckCancelsOnlyUnopenedPendingAction(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name            string
		status          string
		action          string
		prNumber        any
		wantState       string
		wantEntryStatus string
	}{
		{name: "periodic recheck", status: "CONFIRMED", action: "PERIODIC_RECHECK", wantState: "CANCELLED_RESOLVED", wantEntryStatus: "CANCELLED_RESOLVED"},
		{name: "no action", status: "CONFIRMED", action: "NONE", wantState: "CANCELLED_RESOLVED", wantEntryStatus: "CANCELLED_RESOLVED"},
		{name: "open pull request", status: "CONFIRMED", action: "PERIODIC_RECHECK", prNumber: 417, wantState: "PENDING_PR", wantEntryStatus: "PENDING_PR"},
		{name: "expected periodic recheck", status: "EXPECTED", action: "PERIODIC_RECHECK", wantState: "CANCELLED_RESOLVED", wantEntryStatus: "MONITORING_ONLY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := "AS64512:MOAS_OR_ORIGIN_CHANGE"
			oldUpdated := "2026-12-20T00:00:00+00:00"
			action := map[string]any{"key": key, "status": "PENDING_PR", "pr_number": tc.prNumber, "updated_at": oldUpdated}
			state := map[string]any{"corrective_actions": map[string]any{key: action}, "incidents": []any{}}
			entry := map[string]any{"key": key, "type": "MOAS_OR_ORIGIN_CHANGE", "asn": uint32(64512), "subject": "AS64512", "corrective_action_status": "PENDING_PR"}
			applyFindingResult(state, entry, findingResult{
				status: tc.status, sub: "ROUTING_ANOMALY_CONFIRMED", severity: "MEDIUM", action: tc.action,
			}, now)
			if action["status"] != tc.wantState {
				t.Fatalf("action status = %v, want %s", action["status"], tc.wantState)
			}
			if tc.prNumber == nil {
				if action["updated_at"] != findingISO(now) || entry["corrective_action_status"] != tc.wantEntryStatus {
					t.Fatalf("unopened action not synchronized: action=%+v entry=%+v", action, entry)
				}
			} else if action["updated_at"] != oldUpdated || entry["corrective_action_status"] != tc.wantEntryStatus {
				t.Fatalf("open PR action was changed: action=%+v entry=%+v", action, entry)
			}
		})
	}
}

func TestNewPrefixesFindingCoverage(t *testing.T) {
	ru := findingTestSpace(t, "192.0.2.0/24", "2001:db8::/48")
	empty := findingTestSpace(t)
	masks := researchCoverageMasks{RU: &ru, Private: &empty, Effective: &empty, Mandatory: &empty, Admission: &empty}
	for _, tc := range []struct {
		name, v4, v6, status, sub, action string
		partial                           bool
	}{
		{"covered", "192.0.2.0/24", "2001:db8::/48", "EXPECTED", "COVERED_IN_DAT", "PERIODIC_RECHECK", false},
		{"uncovered-v4", "192.0.3.0/24", "2001:db8::/48", "CONFIRMED", "PREFIXES_RECORDED", "REVIEW_NEW_PREFIX_COVERAGE", false},
		{"uncovered-v6", "192.0.2.0/24", "2001:db8:1::/48", "CONFIRMED", "PREFIXES_RECORDED", "REVIEW_NEW_PREFIX_COVERAGE", false},
		{"partial-inputs", "192.0.2.0/24", "2001:db8::/48", "CONFIRMED", "PREFIXES_RECORDED", "REVIEW_NEW_PREFIX_COVERAGE", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := masks
			if tc.partial {
				m.Private = nil
			}
			obs := findingObservation{row: asnMonitorRow{Snapshot: &asnSnapshot{IPv4: []string{tc.v4}, IPv6: []string{tc.v6}}}}
			got := investigateObservedFinding("NEW_PREFIXES_DETECTED", obs, nil, m, findingLayers{})
			if got.status != tc.status || got.sub != tc.sub || got.action != tc.action || got.days != 14 {
				t.Fatalf("unexpected result: %+v", got)
			}
		})
	}
}

func TestFindingsPinnedFingerprint(t *testing.T) {
	ru := findingTestSpace(t, "192.0.2.0/25", "2001:db8::/48")
	snap := &asnSnapshot{ASN: 64512, Holder: "Пример", IPv4: []string{"192.0.2.0/24"}, IPv6: []string{"2001:db8::/48"}}
	prefixes := []string{"2001:db8::/48", "192.0.2.0/24"}
	pol := findingPolicyFingerprint(64512, "CORE_CORPORATE", "LOCAL_CLOUD", false, false, nil)
	hard := findingHardFingerprint(prefixes, map[string][]netip.Prefix{"mandatory_hard": {netip.MustParsePrefix("192.0.2.128/25")}})
	dat := findingDATFingerprint(snap, researchCoverageMasks{RU: &ru})
	fp := computeFindingFingerprint("AS64512", "HARD_EXCLUSION_OVERLAP", "CORE_CORPORATE", "LOCAL_CLOUD", "Тест 😀 <>&", snap.Holder, prefixes, hard, pol, dat, nil)
	// Pinned Python json.dumps(sort_keys=True), exact v4 integer and v6 string.
	if pol != "435ff2e1e3190a45" || hard != "caa44ed9096ba675" || dat != "dfd8a44f680a3121" || fp != "be796ae313152e5b" {
		t.Fatalf("fingerprint mismatch: %s %s %s %s", pol, hard, dat, fp)
	}
	if findingPolicyFingerprint(64512, "CORE_CORPORATE", "changed", false, false, nil) == pol ||
		findingHardFingerprint(prefixes, map[string][]netip.Prefix{"external_subnet": {netip.MustParsePrefix("192.0.2.128/25")}}) == hard {
		t.Fatal("policy or hard provenance change did not invalidate fingerprint")
	}
	ru = findingTestSpace(t, "192.0.2.0/24", "2001:db8::/48")
	if findingDATFingerprint(snap, researchCoverageMasks{RU: &ru}) == dat {
		t.Fatal("DAT coverage change did not invalidate fingerprint")
	}
}

func TestFindingsLifecycleIsolated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings-progress.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	empty := findingTestSpace(t)
	masks := researchCoverageMasks{RU: &empty, Private: &empty, Effective: &empty, Mandatory: &empty, Admission: &empty}
	layers, err := buildFindingLayers(nil)
	if err != nil {
		t.Fatal(err)
	}
	targets := []asnMonitorTarget{{asn: 64512, layer: "CORPORATE", class: "CORE_CORPORATE"}}
	row := asnMonitorRow{ASN: 64512, Layer: "CORPORATE", PolicyClass: "CORE_CORPORATE", Status: "REVIEW_REQUIRED",
		Snapshot: &asnSnapshot{ASN: 64512, Holder: "Example", IPv4: []string{}, IPv6: []string{}},
		Findings: []map[string]string{{"type": "BGP_ANNOUNCEMENTS_DISAPPEARED", "evidence": "none", "risk": "HIGH"}, {"type": "BGP_ANNOUNCEMENTS_DISAPPEARED", "evidence": "none", "risk": "HIGH"}}}
	key := "AS64512:BGP_ANNOUNCEMENTS_DISAPPEARED"
	run := func(ctx context.Context, at time.Time, status string, rows []asnMonitorRow, maxItems int) map[string]any {
		t.Helper()
		state, err := loadFindingsProgress(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = reconcileFindings(ctx, path, state, map[string]any{"status": status, "monitored_asns": rows}, targets, nil, nil, masks, layers, maxItems, at)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	entryOf := func(state map[string]any) map[string]any {
		t.Helper()
		return state["findings"].(map[string]any)[key].(map[string]any)
	}
	state := run(context.Background(), now, "REVIEW_REQUIRED", []asnMonitorRow{row}, 20)
	entry := entryOf(state)
	fp, first := entry["fingerprint"], entry["first_seen"]
	if entry["status"] != "RECHECK_PENDING" || entry["attempts"] != 1 || entry["next_recheck"] != findingISO(now.AddDate(0, 0, 1)) {
		t.Fatalf("unexpected first finding: %+v", entry)
	}
	again := run(context.Background(), now, "REVIEW_REQUIRED", []asnMonitorRow{row}, 20)
	version, _ := researchCounter(state["state_version"])
	againVersion, _ := researchCounter(again["state_version"])
	if againVersion != version || entryOf(again)["fingerprint"] != fp || entryOf(again)["first_seen"] != first {
		t.Fatalf("duplicate finding: %+v", again)
	}
	if n, _ := researchCounter(entryOf(again)["attempts"]); n != 1 {
		t.Fatal("duplicate attempt")
	}
	recovered := row
	recovered.Findings = nil
	recovered.Status = "PASS"
	recovered.Snapshot = &asnSnapshot{ASN: 64512, Holder: "Example", Announced: true, IPv4: []string{"192.0.2.0/24"}, IPv6: []string{}}
	for _, status := range []string{"PARTIAL_BUDGET", "PARTIAL_SOURCE_UNAVAILABLE", "UNKNOWN"} {
		entry = entryOf(run(context.Background(), now.AddDate(0, 0, 1), status, []asnMonitorRow{recovered}, 20))
		if entry["status"] == "RESOLVED" {
			t.Fatalf("false closure: %s", status)
		}
	}
	unavailable := row
	unavailable.Status, unavailable.Snapshot, unavailable.Findings = "SOURCE_UNAVAILABLE", nil, nil
	entry = entryOf(run(context.Background(), now.AddDate(0, 0, 1), "SOURCE_UNAVAILABLE", []asnMonitorRow{unavailable}, 20))
	if entry["status"] != "SOURCE_UNAVAILABLE" || entry["fingerprint"] != fp || entry["last_seen"] != first {
		t.Fatalf("outage corrupted verified observation: %+v", entry)
	}
	entry = entryOf(run(context.Background(), now.AddDate(0, 0, 2), "PASS", []asnMonitorRow{recovered}, 20))
	if entry["status"] != "RESOLVED" || entry["sub_status"] != "ACTIVE_CONFIRMED" || entry["next_recheck"] != "" {
		t.Fatalf("verified recovery not resolved: %+v", entry)
	}
	state = run(context.Background(), now.AddDate(0, 0, 3), "REVIEW_REQUIRED", []asnMonitorRow{row}, 0)
	entry = entryOf(state)
	if entry["status"] != "RECHECK_PENDING" || entry["first_seen"] != first || entry["fingerprint"] != fp {
		t.Fatalf("same fingerprint recurrence lost: %+v", entry)
	}
	entry["status"] = "INVESTIGATING"
	if err := writeJSON(path, state); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	entry = entryOf(run(ctx, now.AddDate(0, 0, 4), "PARTIAL_BUDGET", nil, 20))
	if entry["status"] != "RECHECK_PENDING" || entry["recommended_action"] != "RETRY_AFTER_INTERRUPTED_RUN" {
		t.Fatalf("interrupted finding not recovered: %+v", entry)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFindingsProgress(path); err == nil {
		t.Fatal("corrupt findings state accepted")
	}
}

func TestFindingsHardPriorityAndIncompleteInputs(t *testing.T) {
	ru := findingTestSpace(t, "192.0.2.0/24", "2001:db8::/48")
	mandatory := findingTestSpace(t, "192.0.2.128/25", "2001:db8::/49")
	empty := findingTestSpace(t)
	layers, err := buildFindingLayers(map[string][]netip.Prefix{"mandatory_hard": mandatory.ToCIDRs(), "external_subnet": ru.ToCIDRs()})
	if err != nil {
		t.Fatal(err)
	}
	obs := findingObservation{row: asnMonitorRow{ASN: 64512, PolicyClass: "CORE_CORPORATE", Status: "REVIEW_REQUIRED",
		Snapshot: &asnSnapshot{ASN: 64512, IPv4: []string{"192.0.2.0/24"}, IPv6: []string{"2001:db8::/48"}}}}
	masks := researchCoverageMasks{RU: &ru, Mandatory: &mandatory, Effective: &empty}
	result := investigateFindingOverlap(obs, masks, layers)
	if result.status != "POLICY_VIOLATION" || result.evidence["leaked_violation_ips_v4"] != "128" || result.evidence["leaked_violation_ips_v6"] != "604462909807314587353088" {
		t.Fatalf("mandatory precedence or overlap wrong: %+v", result)
	}
	ru = ru.Subtract(mandatory)
	if result := investigateFindingOverlap(obs, masks, layers); result.status != "EXPECTED" || result.sub != "EXPECTED_PROTECTED_OVERLAP" {
		t.Fatalf("permitted remainder was lost: %+v", result)
	}
	masks.Mandatory = nil
	if result := investigateFindingOverlap(obs, masks, layers); result.status != "SOURCE_UNAVAILABLE" {
		t.Fatalf("missing hard inputs treated as absence: %+v", result)
	}
}

func TestFindingsFingerprintChangeAndDueRecheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings-progress.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	empty := findingTestSpace(t)
	announced := findingTestSpace(t, "192.0.2.0/24")
	external := findingTestSpace(t, "192.0.2.128/25")
	layers, err := buildFindingLayers(map[string][]netip.Prefix{"external_subnet": external.ToCIDRs()})
	if err != nil {
		t.Fatal(err)
	}
	row := asnMonitorRow{ASN: 64512, Layer: "CORPORATE", PolicyClass: "SHARED_INFRA", Status: "REVIEW_REQUIRED",
		Snapshot: &asnSnapshot{ASN: 64512, Announced: true, IPv4: []string{"192.0.2.0/24"}, IPv6: []string{}},
		Findings: []map[string]string{{"type": "HARD_EXCLUSION_OVERLAP", "risk": "MEDIUM", "evidence": "overlap"}}}
	target := asnMonitorTarget{asn: 64512, layer: "CORPORATE", class: "SHARED_INFRA", note: "LOCAL_CLOUD"}
	masks := researchCoverageMasks{RU: &announced, Private: &empty, Effective: &external, Mandatory: &empty, Admission: &empty}
	key := "AS64512:HARD_EXCLUSION_OVERLAP"
	run := func(at time.Time) (map[string]any, map[string]any) {
		t.Helper()
		state, err := loadFindingsProgress(path)
		if err != nil {
			t.Fatal(err)
		}
		report, err := reconcileFindings(context.Background(), path, state, map[string]any{"status": row.Status, "monitored_asns": []asnMonitorRow{row}}, []asnMonitorTarget{target}, nil, nil, masks, layers, 20, at)
		if err != nil {
			t.Fatal(err)
		}
		return state["findings"].(map[string]any)[key].(map[string]any), report
	}
	entry, report := run(now)
	first := entry["first_seen"]
	fp := entry["fingerprint"]
	if entry["status"] != "EXPECTED" || report["expected_overlaps"] != 1 {
		t.Fatalf("protected LOCAL_CLOUD overlap not expected: %+v", entry)
	}
	entry, report = run(now.AddDate(0, 0, 29))
	if report["investigated_count"] != 0 {
		t.Fatal("rechecked before deadline")
	}
	entry, report = run(now.AddDate(0, 0, 30))
	if report["investigated_count"] != 1 {
		t.Fatal("did not recheck exactly at deadline")
	}
	// Policy changes before the next deadline, so the same observed prefix
	// now violates the applicable policy.
	target.note = ""
	entry, report = run(now.AddDate(0, 0, 31))
	if entry["status"] != "POLICY_VIOLATION" || entry["fingerprint"] == fp || entry["first_seen"] != first || report["changed_findings"] != 1 || report["pending_corrective_pr"] != 1 {
		t.Fatalf("policy change did not reopen and escalate: %+v / %+v", entry, report)
	}
	// DAT coverage changes while monitor evidence is unchanged.
	announced = announced.Subtract(external)
	entry, report = run(now.AddDate(0, 0, 32))
	if entry["status"] != "EXPECTED" || report["changed_findings"] != 1 || report["pending_corrective_pr"] != 0 {
		t.Fatalf("DAT change did not reconcile: %+v / %+v", entry, report)
	}
	// Disappearance is confirmed from current bound layers and monitored ASN.
	layers, err = buildFindingLayers(nil)
	if err != nil {
		t.Fatal(err)
	}
	masks.Effective = &empty
	row.Status, row.Findings = "PASS", nil
	entry, report = run(now.AddDate(0, 0, 33))
	if entry["status"] != "RESOLVED" || report["resolved_findings"] != 1 || entry["first_seen"] != first {
		t.Fatalf("verified disappearance lost history: %+v", entry)
	}
}

func TestFindingsEvidenceSnapshotSyncsCleanupFields(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	snap := &asnSnapshot{
		ASN:       64512,
		Holder:    "NEW-CORP-HOSTING",
		Announced: false,
		IPv4:      []string{},
		IPv6:      []string{},
		Sources:   []string{"ripestat:as-overview", "ripestat:announced-prefixes"},
	}

	ownerRes := investigateObservedFinding("OWNER_CHANGED", findingObservation{
		row:        asnMonitorRow{ASN: 64512, PolicyClass: "CORE_CORPORATE", Status: "REVIEW_REQUIRED", Snapshot: snap},
		evidence:   "OLD-CORP -> NEW-CORP-HOSTING",
		prevHolder: "OLD-CORP",
		now:        now,
	}, map[string]any{"attempts": 0}, researchCoverageMasks{}, findingLayers{})
	if ownerRes.evidence["prev_holder"] != "OLD-CORP" || ownerRes.evidence["cur_holder"] != "NEW-CORP-HOSTING" {
		t.Fatalf("OWNER_CHANGED evidence missing holders: %+v", ownerRes.evidence)
	}
	if fams, ok := ownerRes.evidence["independent_families"].([]string); !ok || len(fams) != 2 {
		t.Fatalf("OWNER_CHANGED evidence missing independent_families: %+v", ownerRes.evidence)
	}

	bgpRes := investigateObservedFinding("BGP_ANNOUNCEMENTS_DISAPPEARED", findingObservation{
		row:                asnMonitorRow{ASN: 64512, PolicyClass: "CORE_CORPORATE", Status: "REVIEW_REQUIRED", Snapshot: snap},
		now:                now,
		independentRouting: &IndependentRoutingStatus{SourceStatus: "AVAILABLE", Active: false},
	}, map[string]any{"attempts": 3, "first_seen": findingISO(now.AddDate(0, 0, -95))}, researchCoverageMasks{}, findingLayers{})
	if bgpRes.evidence["unannounced_days"] != 95 {
		t.Fatalf("BGP_ANNOUNCEMENTS_DISAPPEARED unannounced_days = %v, want 95", bgpRes.evidence["unannounced_days"])
	}
	if _, ok := bgpRes.evidence["independent_routing"].(map[string]any); !ok {
		t.Fatalf("BGP_ANNOUNCEMENTS_DISAPPEARED missing independent_routing: %+v", bgpRes.evidence)
	}

	mhRes := investigateObservedFinding("POSSIBLE_MIXED_HOSTING", findingObservation{
		row: asnMonitorRow{ASN: 64512, Group: "TestCorp", PolicyClass: "CORE_CORPORATE", Status: "REVIEW_REQUIRED", Snapshot: snap},
		now: now,
	}, map[string]any{"attempts": 0}, researchCoverageMasks{}, findingLayers{})
	if mhRes.evidence["holder"] != "NEW-CORP-HOSTING" || mhRes.evidence["group_name"] != "TestCorp" {
		t.Fatalf("POSSIBLE_MIXED_HOSTING evidence missing holder/group_name: %+v", mhRes.evidence)
	}
}
