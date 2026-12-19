package maint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestScanIncrementalRIRIncludesLegacy(t *testing.T) {
	seeds := map[uint32]map[string]bool{}
	input := "ripencc|RU|asn|64501|2|20200101|legacy\n" +
		"ripencc|BY|asn|64503|1|20200101|assigned\n" +
		"ripencc|KZ|asn|64504|1|20200101|allocated\n" +
		"ripencc|US|asn|64505|1|20200101|legacy\n" +
		"ripencc|RU|asn|64506|1|20200101|available\n"
	if err := scanIncrementalRIR(strings.NewReader(input), seeds); err != nil {
		t.Fatal(err)
	}
	for _, asn := range []uint32{64501, 64502, 64503, 64504} {
		if len(seeds[asn]) == 0 {
			t.Fatalf("missing ASN %d", asn)
		}
	}
	if seeds[64505] != nil || seeds[64506] != nil {
		t.Fatal("unexpected seed")
	}
}

func TestKnownOperatorSeedNewPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operators.tsv")
	if err := os.WriteFile(path, []byte("country\tprefix\torigin_asn\nRU\t192.0.2.0/24\tAS64512\n"), 0600); err != nil {
		t.Fatal(err)
	}
	known := map[uint32]bool{64513: true}
	if err := readKnownOperatorSeeds(path, known); err != nil || !known[64512] || !known[64513] {
		t.Fatalf("invalid seeds %v: %v", known, err)
	}
	ru, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")})
	empty := ipset.Space{}
	report, err := discoverIncrementalPrefixes([]incrementalObservation{
		{64512, "ris", []string{"192.0.2.0/24", "192.0.3.0/24", "2001:db8:1::/48"}},
	}, known, nil, &ru, &empty, &empty)
	if err != nil {
		t.Fatal(err)
	}
	queue := report["expansion_review_queue"].([]map[string]any)
	if len(queue) != 2 || queue[0]["known_asn"] != true || queue[1]["net_new_v6_ips"] == "0" {
		t.Fatalf("missing known ASN gains: %v", queue)
	}
}

func TestImportedNetNewPriority(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	coverage := func(v4, v6 string) map[string]any {
		return map[string]any{"coverage_status": "EXACT", "dat_sha256": "dat", "masks_sha256": "masks", "uncovered_v4_ips": v4, "uncovered_v6_ips": v6}
	}
	entry := func(c map[string]any) map[string]any {
		return map[string]any{"coverage": c, "last_researched_at": now.Format(time.RFC3339)}
	}
	entries := map[string]any{"1": entry(coverage("0", "0")), "2": entry(coverage("0", "18446744073709551616")), "3": entry(coverage("1", "0")), "4": entry(coverage("0", "0"))}
	entries["4"].(map[string]any)["last_researched_at"] = now.AddDate(0, 0, -15).Format(time.RFC3339)
	q, zero := prioritizeImportedNetNew([]uint32{1, 4, 2, 3}, entries, researchCoverageMasks{datSHA: "dat", maskSHA: "masks"}, now)
	if fmt.Sprint(q) != "[2 3 4]" || fmt.Sprint(zero) != "[1]" {
		t.Fatalf("incorrect priority: %v, zero %v", q, zero)
	}
}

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

func TestExactResearchCoverage(t *testing.T) {
	space := func(rows ...string) *ipset.Space {
		t.Helper()
		var prefixes []netip.Prefix
		for _, row := range rows {
			prefixes = append(prefixes, netip.MustParsePrefix(row))
		}
		s, err := ipset.FromPrefixes(prefixes)
		if err != nil {
			t.Fatal(err)
		}
		return &s
	}
	masks := researchCoverageMasks{
		ru:        space("192.0.2.0/26", "2001:db8::/122"),
		private:   space("192.0.2.64/26", "2001:db8::40/122"),
		effective: space("192.0.2.128/26", "2001:db8::80/122"),
		mandatory: space("192.0.2.96/27", "192.0.2.128/27", "2001:db8::60/123", "2001:db8::80/123"),
		admission: space("192.0.2.192/27", "2001:db8::c0/123"),
	}
	v4 := []string{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.0/24", "192.0.2.0/26"}
	v6 := []string{"2001:db8::/120", "2001:db8::/121", "2001:db8::/122"}
	got, err := computeExactResearchCoverage(v4, v6, masks)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{"coverage_status": "EXACT", "announced_v4_cidrs": 3, "announced_v6_cidrs": 3, "fully_covered_prefixes": 2, "partially_covered_prefixes": 4, "uncovered_prefixes": 0, "announced_v4_ips": json.Number("256"), "announced_v6_ips": "256", "covered_v4_ips": json.Number("64"), "covered_v6_ips": "64", "uncovered_v4_ips": json.Number("192"), "uncovered_v6_ips": "192", "private_overlap_v4_ips": json.Number("64"), "mandatory_hard_overlap_v6_ips": "64", "potentially_admissible_v4_ips": json.Number("32"), "potentially_admissible_v6_ips": "32"} {
		if got[key] != want {
			t.Errorf("%s: got %v, want %v", key, got[key], want)
		}
	}
	masks.mandatory = nil
	got, err = computeExactResearchCoverage(v4, v6, masks)
	if err != nil || got["coverage_status"] != "PARTIAL_INPUTS" || got["potentially_admissible_v4_ips"] != nil || got["mandatory_hard_overlap_v6_ips"] != nil || got["covered_v6_ips"] != "64" {
		t.Fatalf("missing mask treated as empty: %v, %v", got, err)
	}
	if _, err := computeExactResearchCoverage([]string{"2001:db8::/120"}, nil, masks); err == nil {
		t.Fatal("wrong-family announcement accepted")
	}
}
