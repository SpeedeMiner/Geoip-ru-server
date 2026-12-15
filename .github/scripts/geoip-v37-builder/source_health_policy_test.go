package main

import (
	"net/netip"
	"slices"
	"testing"
)

func TestSourceHealthThresholds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
		raw    bool
		delta  healthDelta
		want   []string
	}{
		{"at both limits", "antifilter-ip.lst", true, healthDelta{"100", "140", "50", "10", "", 4, 2, false}, nil},
		{"one address over loss limit", "antifilter-ip.lst", true, healthDelta{"100", "89", "0", "11", "", 4, 2, false}, []string{"EXCESSIVE_LOSS"}},
		{"prefix aggregation preserves coverage", "RIR:RU", false, healthDelta{"8", "8", "0", "0", "", 4, 1, false}, nil},
		{"family loss", "RIR:RU", false, healthDelta{"100", "0", "0", "100", "", 4, 0, false}, []string{"RECORD_COUNT_COLLAPSE", "ADDRESS_FAMILY_CHANGED", "EXCESSIVE_LOSS"}},
		{"protected IPv6 loss", "iana-ipv6-special-registry.csv:True", true, healthDelta{"184467440737095516160", "166020696663385964544", "0", "18446744073709551616", "", 1, 1, false}, []string{"PROTECTED_SEGMENT_LOST"}},
		{"pinned broad expansion", "geoip_RU_v38_approved_blocked_baseline.txt", true, healthDelta{"100", "151", "51", "0", "", 1, 2, true}, []string{"EXCESSIVE_EXPANSION", "NEW_OVERBROAD_PREFIX", "PINNED_SEGMENT_CHANGED"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := assessHealthCIDR(healthSourceDelta{Source: tc.source, Family: 6, healthDelta: tc.delta}, tc.raw)
			if !slices.Equal(row.Reasons, tc.want) || row.NeedsReview != (len(tc.want) != 0) {
				t.Fatalf("got reasons %v and needs_review=%t, want %v", row.Reasons, row.NeedsReview, tc.want)
			}
		})
	}
	records := assessHealthRecords(map[string]healthRecordDelta{
		"boundary": {Previous: 10, Current: 14, Added: 5, Removed: 1},
		"empty":    {Previous: 0, Current: 0},
		"loss":     {Previous: 10, Current: 8, Removed: 2},
		"growth":   {Previous: 10, Current: 16, Added: 6},
	})
	for _, row := range records {
		if row.NeedsReview != (row.Source != "boundary") {
			t.Fatalf("wrong record drift decision for %s: %+v", row.Source, row)
		}
	}
}

func TestSourceHealthBroadIPv6RIS(t *testing.T) {
	prefix := netip.MustParsePrefix("2000::/3")
	key := risKey{prefix, 64496}
	weak := risPeerCount{small: 4}
	for _, tc := range []struct {
		name        string
		prior       map[risKey]risPeerCount
		fresh       map[risKey]risPeerCount
		priorCount  int
		freshCount  int
		assignments map[risKey]bool
		guards      map[uint32]bool
		status      string
		blocking    []string
	}{
		{"weak disjoint", nil, map[risKey]risPeerCount{key: weak}, 0, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "WARNING", nil},
		{"guard origin", nil, map[risKey]risPeerCount{key: weak}, 0, 1, map[risKey]bool{}, map[uint32]bool{64496: true}, "FAIL", []string{"NEW_OVERBROAD_RIS_PREFIX"}},
		{"ipverse match", map[risKey]risPeerCount{key: weak}, nil, 1, 0, map[risKey]bool{key: true}, map[uint32]bool{64500: true}, "FAIL", []string{"REMOVED_OVERBROAD_RIS_PREFIX"}},
		{"unbound ipverse", nil, map[risKey]risPeerCount{key: weak}, 0, 1, nil, map[uint32]bool{64500: true}, "FAIL", []string{"NEW_OVERBROAD_RIS_PREFIX"}},
		{"strong observation", nil, map[risKey]risPeerCount{key: {small: 5}}, 0, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "FAIL", []string{"NEW_OVERBROAD_RIS_PREFIX"}},
		{"changed peer count", map[risKey]risPeerCount{key: weak}, map[risKey]risPeerCount{key: {small: 3}}, 1, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "FAIL", []string{"RIS_BROAD_ORIGIN_EVIDENCE_CHANGED"}},
		{"incomplete evidence", nil, nil, 0, 1, map[risKey]bool{}, map[uint32]bool{64500: true}, "FAIL", []string{"RIS_BROAD_EVIDENCE_INCOMPLETE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := assessBroadIPv6RIS(healthRISRow{
				SemanticStatus: "CHECKED", Reasons: []string{},
				PreviousRecords: tc.priorCount, CurrentRecords: tc.freshCount,
			}, [2]map[risKey]risPeerCount{tc.prior, tc.fresh}, tc.assignments, tc.guards)
			if row.SemanticStatus != tc.status || row.NeedsReview != (tc.status == "FAIL") ||
				!slices.Equal(row.BlockingReasons, tc.blocking) {
				t.Fatalf("unexpected broad RIS verdict %+v", row)
			}
			if tc.status == "WARNING" && (len(row.Warnings) != 1 || row.Warnings[0] != (healthRISWarning{"NEW_OVERBROAD_RIS_PREFIX", 1})) {
				t.Fatalf("missing policy-inert warning: %+v", row)
			}
		})
	}
}

func TestSourceHealthIntervalDigest(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	delta, _, _, err := compareHealthPrefixes(nil, healthPrefixSet{prefix: {}}, true, 8)
	if err != nil {
		t.Fatal(err)
	}
	if delta.AffectedIntervalsDigest != "6ecd841600bd83c8954e1652b1ddc9374ad89a5212a0d9a5ea8f1a108e606d2c" {
		t.Fatalf("unexpected canonical interval digest %s", delta.AffectedIntervalsDigest)
	}
	if got := intervalDeltaDigest(nil, nil); got != "60b5dfee0e3d6a32c4d58af3826bfee7c18868c22d630cdb4127a7998c049738" {
		t.Fatalf("unexpected empty interval digest %s", got)
	}
}

func TestSourceHealthRegionalASNRanges(t *testing.T) {
	records := map[string]map[healthASNRange]struct{}{
		"rir": {
			{"RU", "allocated", 100, 3}: {},
			{"BY", "assigned", 103, 2}:  {},
			{"KZ", "legacy", 200, 1}:    {},
			{"RU", "reserved", 105, 2}:  {},
			{"US", "allocated", 300, 1}: {},
		},
	}
	if got := extractRegionalASNRanges(records); !slices.Equal(got, [][2]uint64{{100, 104}, {200, 200}}) {
		t.Fatalf("unexpected regional ASN ranges %v", got)
	}
}

func TestSourceHealthRISAggregationPreservesCoverage(t *testing.T) {
	group := healthDelta{PreviousAddresses: "8", CurrentAddresses: "8", Added: "0", Removed: "0", PreviousRecords: 4, CurrentRecords: 1}
	rows := assessHealthRIS(4, healthRISDelta{PreviousAvailable: true, CurrentAvailable: true, Groups: []healthDelta{group}}, [2]map[risKey]risPeerCount{}, nil, nil)
	if len(rows) != 1 || rows[0].(healthRISRow).NeedsReview {
		t.Fatalf("equivalent coverage incorrectly blocked: %+v", rows)
	}
}
