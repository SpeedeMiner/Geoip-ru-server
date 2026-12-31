package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/gate"
)

func TestCoreDiscoveryWithoutLegacyBlocks(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	}
	write("v41-reviewed-rkn-ip-records.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n8.8.8.8/32\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.org/evidence\n")
	tg := write("v41-telegram-official-cidrs.txt", "91.108.0.0/22\n2001:67c:4e8::/48\n")
	reg := write("v41-regional-admission-exclusions.tsv", "prefix\treason\n")
	v6 := write("v41-reviewed-ipv6-admission-exclusions.tsv", "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n")
	dat := strings.Repeat("a", 64)
	section := map[string]any{"role": gate.DirectAdmissionRole, "records": []any{}}
	manifest := map[string]any{
		"schema": 2, "core_blocks": true, "output_sha256": dat,
		"input_sha256":                  map[string]string{"regional_admission_exclusions": reg, "reviewed_ipv6_admission_exclusions": v6},
		"telegram_official":             map[string]string{"input_sha256": tg},
		"regional_admission_exclusions": section, "reviewed_ipv6_admission_exclusions": section,
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	write("geoip_RU_v41_manifest.json", string(raw))
	legacy := filepath.Join(dir, "geoip_RU_v41_blocked_ip_exclusions.txt")
	space, err := discoveryinput.ReadDiscoveryBlockFeed(dir, dir, legacy)
	if err != nil || space.V4.Count() != "1" {
		t.Fatalf("reviewed fallback: %v %v", space.V4.Count(), err)
	}
	write("antifilter-subnet.lst", "9.9.9.0/24\n11.0.0.0/8\n2001:db8:1::/112\n2001:db8:2::/64\n")
	space, err = discoveryinput.ReadDiscoveryBlockFeed(dir, dir, legacy)
	if err != nil || space.V4.Count() != "257" {
		t.Fatalf("subnet fallback: %v %v", space.V4.Count(), err)
	}
	hard, _, err := discoveryinput.ReadDiscoveryMasks(dir, dir, dat)
	if err != nil || hard.IsEmpty() {
		t.Fatalf("Core masks: %v", err)
	}
	if !hard.V4.ContainsAddr(netip.MustParseAddr("9.9.9.1")) || hard.V4.ContainsAddr(netip.MustParseAddr("11.0.0.1")) || !hard.V6.ContainsAddr(netip.MustParseAddr("2001:db8:1::1")) || hard.V6.ContainsAddr(netip.MustParseAddr("2001:db8:2::1")) {
		t.Fatal("Core masks do not respect subnet bounds")
	}
	if _, _, err := discoveryinput.ReadDiscoveryMasks(dir, dir, strings.Repeat("b", 64)); err == nil {
		t.Fatal("accepted wrong DAT")
	}
	write("v41-regional-admission-exclusions.tsv", "prefix\treason\n8.0.0.0/8\ttampered\n")
	if _, _, err := discoveryinput.ReadDiscoveryMasks(dir, dir, dat); err == nil {
		t.Fatal("accepted changed admission")
	}
}

func TestDiscoveryASNSummaryJSON(t *testing.T) {
	rows := []DiscoveryCandidate{
		{Prefix: netip.MustParsePrefix("198.18.0.0/25"), Origins: []uint32{64501}},
		{Prefix: netip.MustParsePrefix("198.18.0.128/25"), Origins: []uint32{64501}},
		{Prefix: netip.MustParsePrefix("198.19.0.0/24"), Origins: []uint32{64502}},
		{Prefix: netip.MustParsePrefix("198.20.0.0/25"), Origins: []uint32{64503}},
		{Prefix: netip.MustParsePrefix("198.21.0.0/24"), Origins: []uint32{64504, 64505}},
	}
	summary := summarizeDiscoveryASNs(rows, map[uint32]map[string]bool{64501: {"RU": true}, 64502: {"BY": true, "KZ": true}})
	raw, err := json.Marshal(PositiveDiscoveryResult{ASNSummary: summary})
	if err != nil {
		t.Fatal(err)
	}
	if len(summary) != 3 || summary[0].ASN != 64501 || summary[0].RIRCountry != "RU" || summary[0].Uncovered.IPv4 != "256" ||
		summary[1].RIRCountry != "UNKNOWN" || summary[2].ASN != 64503 ||
		!strings.Contains(string(raw), `"asn_summary"`) || strings.Contains(string(raw), "198.18.") {
		t.Fatalf("unexpected summary %s", raw)
	}
}

func TestDiscoveryRIRCountriesBoundInventory(t *testing.T) {
	dir := t.TempDir()
	inventory := []byte("AS64501\nAS64502\n")
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_registered_asns.txt"), inventory, 0600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf(`{"shared_infra_admission":{"input_sha256":{"rir_ru_asns":"%x"}}}`, sha256.Sum256(inventory))
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_v41_manifest.json"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	if got := discoveryRIRCountries(dir, dir); !got[64501]["RU"] || !got[64502]["RU"] {
		t.Fatalf("missing bound countries: %v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip_RU_registered_asns.txt"), []byte("AS64503\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := discoveryRIRCountries(dir, dir); len(got) != 0 {
		t.Fatalf("accepted unbound inventory: %v", got)
	}
}
