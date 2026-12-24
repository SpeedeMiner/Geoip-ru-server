package maint

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestKnownIncrementalShadowIncludesVerifiedOverlay(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	readMap := func(path string) map[string]any {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	telegram := filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")
	if err := os.WriteFile(telegram, []byte("91.108.4.0/22\n2001:67c:4e8::/48\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dmPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	dm := readMap(dmPath)
	dm["telegram_official"].(map[string]any)["input_sha256"] = sha256HexFile(t, telegram)
	ipv6 := filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv")
	if err := os.WriteFile(ipv6, []byte("prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dm["input_sha256"].(map[string]any)["reviewed_ipv6_admission_exclusions"] = sha256HexFile(t, ipv6)
	dm["regional_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	dm["reviewed_ipv6_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	dm["regional_admission_exclusions"].(map[string]any)["records"] = []map[string]string{{"prefix": "203.0.113.0/24", "delegated_country": "RU", "assignment_country": "DE", "origin_asn": "AS64599", "checked_on": "2026-12-01"}}
	if err := writeJSON(dmPath, dm); err != nil {
		t.Fatal(err)
	}
	relPath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	rel := readMap(relPath)
	asset, err := replay.DescribeAsset(dmPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	rel["assets"].(map[string]any)["geoip_RU_v41_manifest.json"] = asset
	if err := writeJSON(relPath, rel); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "v41-reviewed-operator-prefixes.tsv"), []byte("country\tprefix\torigin_asn\n"), 0600); err != nil {
		t.Fatal(err)
	}
	writeGzip := func(path string, data []byte) {
		t.Helper()
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		if _, err := z.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ris := t.TempDir()
	writeGzip(filepath.Join(ris, "riswhoisdump.IPv4.gz"), nil)
	writeGzip(filepath.Join(ris, "riswhoisdump.IPv6.gz"), nil)
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	raw := []byte(`{"asn":64514,"prefixes":{"ipv4":["198.51.102.0/24"],"ipv6":[]}}`)
	if err := w.WriteHeader(&tar.Header{Name: "as/64514/aggregated.json", Mode: 0600, Size: int64(len(raw))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "ipverse.tar.gz")
	writeGzip(archivePath, archive.Bytes())
	var out bytes.Buffer
	if err := RunKnownIncrementalShadow(dataDir, filepath.Join(releaseDir, "geoip_RU.dat"), ris, archivePath, "", time.Now().UTC(), &out); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Summaries []struct {
			ASN   uint32 `json:"asn"`
			Known bool   `json:"known_asn"`
		} `json:"asn_summaries"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	for _, row := range report.Summaries {
		if row.ASN == 64514 && row.Known {
			return
		}
	}
	t.Fatalf("verified overlay missing from known ASNs: %s", out.String())
}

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
		{ASN: 64512, Source: "ris", Prefixes: []string{"192.0.2.0/24", "192.0.3.0/24", "2001:db8:1::/48"}},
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
		{ASN: 64512, Source: "rir-delegated:ripe:RU", Prefixes: []string{}},
		{ASN: 64512, Source: "ripestat:announced-prefixes", Prefixes: []string{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.0/24"}},
		{ASN: 64512, Source: "independent", Prefixes: []string{"192.0.2.0/24"}},
		{ASN: 714, Source: "ripestat:announced-prefixes", Prefixes: []string{"2001:db8::/48"}},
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
		if _, err := discoverIncrementalPrefixes([]incrementalObservation{{ASN: 64512, Source: "test", Prefixes: []string{prefix}}}, nil, nil, ru, private, hard); err == nil {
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
