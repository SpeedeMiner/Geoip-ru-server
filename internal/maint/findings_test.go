package maint

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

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

func TestNewPrefixesFindingCoverage(t *testing.T) {
	ru := findingTestSpace(t, "192.0.2.0/24", "2001:db8::/48")
	empty := findingTestSpace(t)
	masks := researchCoverageMasks{ru: &ru, private: &empty, effective: &empty, mandatory: &empty, admission: &empty}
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
				m.private = nil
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
	dat := findingDATFingerprint(snap, researchCoverageMasks{ru: &ru})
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
	if findingDATFingerprint(snap, researchCoverageMasks{ru: &ru}) == dat {
		t.Fatal("DAT coverage change did not invalidate fingerprint")
	}
}

func TestFindingsLifecycleIsolated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings-progress.json")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	empty := findingTestSpace(t)
	masks := researchCoverageMasks{ru: &empty, private: &empty, effective: &empty, mandatory: &empty, admission: &empty}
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
	masks := researchCoverageMasks{ru: &ru, mandatory: &mandatory, effective: &empty}
	result := investigateFindingOverlap(obs, masks, layers)
	if result.status != "POLICY_VIOLATION" || result.evidence["leaked_violation_ips_v4"] != "128" || result.evidence["leaked_violation_ips_v6"] != "604462909807314587353088" {
		t.Fatalf("mandatory precedence or overlap wrong: %+v", result)
	}
	ru = ru.Subtract(mandatory)
	if result := investigateFindingOverlap(obs, masks, layers); result.status != "EXPECTED" || result.sub != "EXPECTED_PROTECTED_OVERLAP" {
		t.Fatalf("permitted remainder was lost: %+v", result)
	}
	masks.mandatory = nil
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
	masks := researchCoverageMasks{ru: &announced, private: &empty, effective: &external, mandatory: &empty, admission: &empty}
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
	masks.effective = &empty
	row.Status, row.Findings = "PASS", nil
	entry, report = run(now.AddDate(0, 0, 33))
	if entry["status"] != "RESOLVED" || report["resolved_findings"] != 1 || entry["first_seen"] != first {
		t.Fatalf("verified disappearance lost history: %+v", entry)
	}
}
