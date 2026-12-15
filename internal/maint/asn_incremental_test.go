package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestIncrementalShadowExactValue(t *testing.T) {
	space := func(raw string) *ipset.Space {
		s, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix(raw)})
		if err != nil {
			t.Fatal(err)
		}
		return &s
	}
	ru, private, hard := space("192.0.2.0/26"), space("192.0.2.64/26"), space("192.0.2.128/26")
	rows := []incrementalObservation{
		{64512, "rir-delegated:ripe:RU", []string{}},
		{64512, "ripestat:announced-prefixes", []string{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.0/24"}},
		{64512, "independent", []string{"192.0.2.0/24"}},
		{714, "ripestat:announced-prefixes", []string{"2001:db8::/48"}},
	}
	report, err := discoverIncrementalPrefixes(rows, map[uint32]bool{64512: true}, map[uint32]bool{714: true}, ru, private, hard)
	if err != nil {
		t.Fatal(err)
	}
	candidates := report["candidates"].([]map[string]any)
	queue := report["expansion_review_queue"].([]map[string]any)
	if len(candidates) != 3 || len(queue) != 1 || candidates[0]["expansion_gate_reason"] != "global_guard" || report["automatic_admission"] != false {
		t.Fatalf("incorrect shadow queue: %+v", report)
	}
	if row := queue[0]; row["known_asn"] != true || row["candidate_v4_ips"] != json.Number("256") || row["covered_v4_ips"] != json.Number("64") || row["useful_net_new_v4_ips"] != json.Number("64") || len(row["sources"].([]string)) != 2 {
		t.Fatalf("incorrect interval result: %+v", row)
	}
	unknown := measureShadowValue(*space("192.0.2.0/24"), ru, private, nil)
	if unknown["useful_net_new_v4_ips"] != nil || unknown["expansion_pr_eligible"] != false {
		t.Fatalf("missing hard mask treated as empty: %+v", unknown)
	}
	for _, prefix := range []string{"0.0.0.0/0", "192.0.2.1/24"} {
		if _, err := discoverIncrementalPrefixes([]incrementalObservation{{64512, "test", []string{prefix}}}, nil, nil, ru, private, hard); err == nil {
			t.Fatalf("accepted invalid prefix %s", prefix)
		}
	}
}

func TestIncrementalRIRSeedBoundsAndCursor(t *testing.T) {
	seeds := map[uint32]map[string]bool{}
	if err := scanIncrementalRIR(strings.NewReader("ripencc|RU|asn|64512|2|20200101|allocated\nripencc|US|asn|64514|1|20200101|assigned\n"), seeds); err != nil || len(seeds) != 2 {
		t.Fatalf("incorrect seeds: %v %v", seeds, err)
	}
	if err := scanIncrementalRIR(strings.NewReader("ripencc|RU|asn|4294967295|2|20200101|allocated\n"), seeds); err == nil {
		t.Fatal("overflowing ASN range accepted")
	}
	rows, next, errors := fetchIncrementalObservations(context.Background(), seeds, 0, 1, func(string) (map[string]any, error) {
		return nil, fmt.Errorf("unavailable")
	})
	if next == nil || *next != 1 || len(errors) != 1 || len(rows) != 2 || rows[1].Source != "ripestat:announced-prefixes-unavailable" || len(rows[1].Prefixes) != 0 {
		t.Fatalf("incorrect partial cursor: %v %v %v", rows, next, errors)
	}
}
