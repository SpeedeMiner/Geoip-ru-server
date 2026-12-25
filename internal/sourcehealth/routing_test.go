package sourcehealth

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestCompareRoutingOutcome(t *testing.T) {
	space := func(texts ...string) ipset.Space {
		t.Helper()
		var prefixes []netip.Prefix
		for _, text := range texts {
			prefixes = append(prefixes, netip.MustParsePrefix(text))
		}
		result, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	ru := space("192.0.2.0/24", "2001:db8::/48")
	private := space("10.0.0.0/8", "172.16.0.0/12", "fc00::/7")
	old := map[string]ipset.Space{"RU": ru, "PRIVATE": private}
	sentinels := map[string][]netip.Addr{
		"DIRECT":  {netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
		"PROXY":   {netip.MustParseAddr("149.154.160.1")},
		"PRIVATE": {netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fc00::1")},
	}
	check := func(rows []any, index int, fields map[string]any, reasons ...string) {
		t.Helper()
		row := rows[index].(map[string]any)
		for key, want := range fields {
			if row[key] != want {
				t.Errorf("%s: got %v, want %v", key, row[key], want)
			}
		}
		if !slices.Equal(row["reasons"].([]string), reasons) || row["needs_review"] != (len(reasons) != 0) {
			t.Errorf("unexpected review: %+v", row)
		}
	}
	t.Run("reaggregation", func(t *testing.T) {
		now := map[string]ipset.Space{"RU": space("192.0.2.0/25", "192.0.2.128/25", "2001:db8::/49", "2001:db8:0:8000::/49"), "PRIVATE": private}
		rows := compareRoutingOutcome(old, now, ipset.Space{}, ipset.Space{}, sentinels)
		for i := range rows {
			check(rows, i, map[string]any{"added": "0", "removed": "0", "net": "0", "affected_intervals_digest": "60b5dfee0e3d6a32c4d58af3826bfee7c18868c22d630cdb4127a7998c049738"})
		}
	})
	t.Run("justified", func(t *testing.T) {
		extra := space("198.51.100.0/24", "2001:db8:1::/48")
		now := map[string]ipset.Space{"RU": ru.Union(extra), "PRIVATE": private}
		rows := compareRoutingOutcome(old, now, extra, ipset.Space{}, sentinels)
		check(rows, 0, map[string]any{"added": "256", "removed": "0", "net": "256", "unconfirmed_added": "0"})
		check(rows, 2, map[string]any{"added": "1208925819614629174706176", "net": "1208925819614629174706176", "unconfirmed_added": "0"})
	})
	t.Run("partial admission and equal count", func(t *testing.T) {
		extra := space("198.51.100.0/24", "2001:db8:1::/48")
		now := map[string]ipset.Space{"RU": ru.Subtract(space("192.0.2.128/25")).Union(extra), "PRIVATE": private}
		rows := compareRoutingOutcome(old, now, space("198.51.100.0/25", "2001:db8:1::/49"), ipset.Space{}, sentinels)
		check(rows, 0, map[string]any{"added": "256", "removed": "128", "net": "128", "unconfirmed_added": "128"}, "UNCONFIRMED_DIRECT_EXPANSION")
		check(rows, 2, map[string]any{"unconfirmed_added": "604462909807314587353088"}, "UNCONFIRMED_DIRECT_EXPANSION")
	})
	t.Run("protected loss", func(t *testing.T) {
		now := map[string]ipset.Space{"RU": ru.Subtract(space("192.0.2.0/25", "2001:db8::/49")), "PRIVATE": private.Subtract(space("172.16.0.0/12", "fc00::/8"))}
		rows := compareRoutingOutcome(old, now, ipset.Space{}, ipset.Space{}, sentinels)
		check(rows, 0, map[string]any{"lost_direct_sentinels": 1, "net": "-128"}, "PROTECTED_COVERAGE_LOST")
		check(rows, 1, map[string]any{"removed": "1048576", "net": "-1048576"}, "PROTECTED_COVERAGE_LOST")
		check(rows, 2, map[string]any{"lost_direct_sentinels": 1}, "PROTECTED_COVERAGE_LOST")
		check(rows, 3, map[string]any{"lost_private_sentinels": 1}, "PROTECTED_COVERAGE_LOST")
	})
	t.Run("hard overlap even with confirmed admission", func(t *testing.T) {
		extra := space("149.154.160.0/24", "10.0.0.0/24", "fc00::/120")
		now := map[string]ipset.Space{"RU": ru.Union(extra), "PRIVATE": private}
		rows := compareRoutingOutcome(old, now, extra, space("149.154.160.0/20", "10.0.0.0/25"), sentinels)
		check(rows, 0, map[string]any{"hard_exclusion_overlap": "512", "leaked_proxy_sentinels": 1, "unconfirmed_added": "0"}, "MANDATORY_HARD_EXCLUSION_VIOLATED")
		check(rows, 2, map[string]any{"hard_exclusion_overlap": "256"}, "MANDATORY_HARD_EXCLUSION_VIOLATED")
	})
	t.Run("address family change", func(t *testing.T) {
		now := map[string]ipset.Space{"RU": space("192.0.2.0/24"), "PRIVATE": private}
		rows := compareRoutingOutcome(old, now, ipset.Space{}, ipset.Space{}, nil)
		check(rows, 2, map[string]any{"removed": "1208925819614629174706176"}, "ADDRESS_FAMILY_CHANGED")
	})
}

func TestCompareRoutingOutcomeUnconfirmedCIDRs(t *testing.T) {
	space := func(prefixes ...netip.Prefix) ipset.Space {
		t.Helper()
		result, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	old := map[string]ipset.Space{"RU": space(netip.MustParsePrefix("10.0.0.0/8"))}
	private := map[string]ipset.Space{"PRIVATE": {}}
	rows := compareRoutingOutcome(old, map[string]ipset.Space{"RU": space(netip.MustParsePrefix("192.0.2.0/24"))}, ipset.Space{}, ipset.Space{}, nil)
	ru := rows[0].(map[string]any)
	want := []string{"192.0.2.0/24"}
	if !slices.Equal(ru["unconfirmed_prefixes"].([]string), want) || ru["unconfirmed_prefixes_truncated"] != nil {
		t.Fatalf("unexpected CIDR diagnostic: %#v", ru)
	}
	rows = compareRoutingOutcome(private, private, ipset.Space{}, ipset.Space{}, nil)
	if _, ok := rows[0].(map[string]any)["unconfirmed_prefixes"]; ok {
		t.Fatal("healthy row contains unconfirmed_prefixes")
	}
	prefixes := make([]netip.Prefix, 65)
	for i := range prefixes {
		prefixes[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, byte(i), 1}), 32)
	}
	rows = compareRoutingOutcome(map[string]ipset.Space{"RU": {}}, map[string]ipset.Space{"RU": space(prefixes...)}, ipset.Space{}, ipset.Space{}, nil)
	ru = rows[0].(map[string]any)
	if len(ru["unconfirmed_prefixes"].([]string)) != 64 || ru["unconfirmed_prefixes_truncated"] != true {
		t.Fatalf("diagnostic cap not applied: %#v", ru)
	}
}

func TestWeakRISLossWithUnchangedRouting(t *testing.T) {
	space := func(prefixes ...string) ipset.Space {
		t.Helper()
		var parsed []netip.Prefix
		for _, prefix := range prefixes {
			parsed = append(parsed, netip.MustParsePrefix(prefix))
		}
		result, err := ipset.FromPrefixes(parsed)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	ru := space("192.0.2.0/24", "2001:db8::/48")
	private := space("10.0.0.0/8", "fc00::/7")
	old := map[string]ipset.Space{"RU": ru, "PRIVATE": private}
	unchanged := func() []any {
		return compareRoutingOutcome(old, old, ipset.Space{}, ipset.Space{}, nil)
	}
	for _, tc := range []struct {
		name               string
		change             func(map[string]any)
		outcome            func() []any
		integrity, warning bool
	}{
		{name: "large aggregate loss, identical coverage", integrity: true, warning: true},
		{name: "failed integrity"},
		{name: "IPv4 weak", integrity: true, change: func(row map[string]any) { row["family"] = float64(4) }},
		{name: "strong", integrity: true, change: func(row map[string]any) { row["source"] = "RIS:strong" }},
		{name: "broad", integrity: true, change: func(row map[string]any) { row["source"] = "RIS:broad" }},
		{name: "expansion", integrity: true, change: func(row map[string]any) { row["reasons"] = []any{"EXCESSIVE_EXPANSION"} }},
		{name: "record collapse", integrity: true, change: func(row map[string]any) { row["reasons"] = []any{"EXCESSIVE_LOSS", "RECORD_COUNT_COLLAPSE"} }},
		{name: "incomplete outcome", integrity: true, outcome: func() []any { return unchanged()[:3] }},
		{name: "duplicate outcome", integrity: true, outcome: func() []any { rows := unchanged(); rows[3] = rows[2]; return rows }},
		{name: "equal net but changed IPv6 intervals", integrity: true, outcome: func() []any {
			extra := space("2001:db8:1::/48")
			now := map[string]ipset.Space{"RU": space("192.0.2.0/24").Union(extra), "PRIVATE": private}
			return compareRoutingOutcome(old, now, extra, ipset.Space{}, nil)
		}},
		{name: "justified IPv4 expansion", integrity: true, outcome: func() []any {
			extra := space("198.51.100.0/24")
			now := map[string]ipset.Space{"RU": ru.Union(extra), "PRIVATE": private}
			return compareRoutingOutcome(old, now, extra, ipset.Space{}, nil)
		}},
		{name: "private loss", integrity: true, outcome: func() []any {
			now := map[string]ipset.Space{"RU": ru, "PRIVATE": private.Subtract(space("fc00::/8"))}
			return compareRoutingOutcome(old, now, ipset.Space{}, ipset.Space{}, nil)
		}},
		{name: "unchanged coverage with hard overlap", integrity: true, outcome: func() []any {
			return compareRoutingOutcome(old, old, ipset.Space{}, space("2001:db8::/48"), nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Shape and exact counts from the failed PR runs 49783856545 and 49781861405.
			var row map[string]any
			if err := json.Unmarshal([]byte(`{"source":"RIS:weak","family":6,"semantic_status":"FAIL","previous_records":37211,"current_records":37217,"added":"2403065268414995535514579238912","removed":"5193170417452062377689729502019584","reasons":["EXCESSIVE_LOSS"],"needs_review":true}`), &row); err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(row)
			}
			before, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			outcome := unchanged()
			if tc.outcome != nil {
				outcome = tc.outcome()
			}
			rows := []any{row}
			warnUnchangedWeakRISLoss(tc.integrity, rows, outcome)
			if !tc.warning {
				after, err := json.Marshal(row)
				if err != nil || string(before) != string(after) {
					t.Fatalf("blocking evidence changed: %s, %v", after, err)
				}
				return
			}
			if row["needs_review"] != false || row["semantic_status"] != "WARNING" ||
				row["removed"] != "5193170417452062377689729502019584" ||
				semanticStatus(rows, true, false) != "CHECKED_WITH_WARNINGS" {
				t.Fatalf("unexpected warning: %+v", row)
			}
			warnings := row["warnings"].([]any)
			if len(warnings) != 1 {
				t.Fatalf("lost warning evidence: %+v", warnings)
			}
			warning := warnings[0].(map[string]any)
			if warning["reason_code"] != "EXCESSIVE_LOSS" || warning["basis"] != "UNCHANGED_ROUTING_OUTCOME" {
				t.Fatalf("lost warning evidence: %+v", warnings)
			}
		})
	}
}
