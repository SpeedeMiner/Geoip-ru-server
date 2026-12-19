package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"google.golang.org/protobuf/proto"
)

func TestComputeGlobalGuardProvidersReadsIPverseV4V6(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	replayDir := filepath.Join(tmp, "replay")
	idxDir := filepath.Join(replayDir, "loo-bgp-index")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}

	registry := "ASN\tPROVIDER\tPOLICY\n" +
		"AS16276\tOVH\tDENY_GEOIP_ONLY\n" +
		"AS99999\tIgnored\tADVISORY_ONLY\n"
	if err := os.WriteFile(filepath.Join(dataDir, "v41-global-infrastructure-asns.tsv"), []byte(registry), 0o644); err != nil {
		t.Fatal(err)
	}

	// global_asn_ipverse.jsonl uses {"asn": ..., "ipv4": [...], "ipv6": [...]}.
	// 37.235.154.0/24 is present only in ipverse (not in RIS >= 5 peers).
	// 0.0.0.0/0 and ::ffff:1.2.3.0/120 must be ignored, matching Python.
	jsonl := `{"asn":16276,"ipv4":["37.235.154.0/24","0.0.0.0/0"],"ipv6":["2001:41d0::/32","::ffff:1.2.3.0/120"]}` + "\n" +
		`{"asn":99999,"ipv4":["198.51.100.0/24"],"ipv6":[]}` + "\n"
	if err := os.WriteFile(filepath.Join(idxDir, "global_asn_ipverse.jsonl"), []byte(jsonl), 0o644); err != nil {
		t.Fatal(err)
	}

	risV4 := "cidr\tasn\tpeers\n51.38.0.0/24\t16276\t10\n"
	if err := os.WriteFile(filepath.Join(idxDir, "ris_routes_v4.tsv"), []byte(risV4), 0o644); err != nil {
		t.Fatal(err)
	}

	direct, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("37.235.154.0/24"),
		netip.MustParsePrefix("51.38.0.0/24"),
		netip.MustParsePrefix("2001:41d0::/48"),
		netip.MustParsePrefix("198.51.100.0/24"),
	})
	if err != nil {
		t.Fatal(err)
	}

	got := computeGlobalGuardProviders(dataDir, replayDir, direct, ipset.Space{}, ipset.Space{}, ipset.Space{}, readCompatRIS(replayDir, map[int]bool{16276: true, 99999: true}))
	if _, exists := got["Ignored"]; exists {
		t.Fatalf("non-DENY_GEOIP_ONLY provider should not be included in active guard providers")
	}

	for _, name := range []string{"OVH", "ALL_GLOBAL_UNION"} {
		entry, ok := got[name].(map[string]any)
		if !ok {
			t.Fatalf("missing provider %q", name)
		}
		raw := entry["direct_raw_overlap"].(map[string]any)
		v4 := raw["ipv4"].(map[string]any)
		if v4["addresses"] != "512" || v4["cidrs"] != 2 {
			t.Fatalf("%s ipv4 direct_raw_overlap = %v, want addresses=512 cidrs=2", name, v4)
		}
		v6 := raw["ipv6"].(map[string]any)
		if v6["cidrs"] != 1 {
			t.Fatalf("%s ipv6 direct_raw_overlap = %v, want cidrs=1", name, v6)
		}
	}
}

// Synthetic regression only: positive BYOIP and P10 do not establish a real
// production replay fixture. The policy mask and Hydra attribution have separate
// oracles, so a change in advisory coverage cannot silently change P10.
func TestGlobalGuardIndependentOfHydraAttribution(t *testing.T) {
	provider := policyTestSpace("192.0.2.0/24", "2001:db8::/120")
	v4 := risKey{prefix: netip.MustParsePrefix("192.0.2.0/25"), asn: 64500}
	v6 := risKey{prefix: netip.MustParsePrefix("2001:db8::/121"), asn: 64500}
	index := policyBGP{
		providers:    []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/120")},
		risProviders: []netip.Prefix{netip.MustParsePrefix("192.0.2.64/26"), netip.MustParsePrefix("2001:db8::40/122")},
		conflicts:    []risKey{v4, v6},
		ris:          map[risKey]risPeerCount{v4: {small: 5}, v6: {small: 5}},
	}
	providers, exceptions := index.guardInputs(true)
	requirePolicySpace(t, exceptions, "192.0.2.0/26", "2001:db8::/122")
	inputs := policyInputs{
		"selected-regional":        provider,
		"corporate-byoip":          policyTestSpace("192.0.2.128/27", "2001:db8::80/123"),
		"private":                  policyTestSpace("192.0.2.160/28", "2001:db8::a0/124"),
		"telegram":                 policyTestSpace("192.0.2.176/28", "2001:db8::b0/124"),
		"regional-exclusions":      policyTestSpace("192.0.2.192/28", "2001:db8::c0/124"),
		"verified-hold":            policyTestSpace("192.0.2.224/27", "2001:db8::e0/123"),
		"global-providers":         providers,
		"global-origin-exceptions": exceptions,
		"ipv6-ris":                 provider,
	}
	build := func() policyResult {
		t.Helper()
		result, err := computeAuthoritativePolicy(inputs, nil)
		if err != nil {
			t.Fatal(err)
		}
		requirePolicySpace(t, result.stages["P10"], "192.0.2.64/26", "192.0.2.208/28", "192.0.2.224/27", "2001:db8::40/122", "2001:db8::d0/124", "2001:db8::e0/123")
		requirePolicySpace(t, result.stages["P11"])
		requirePolicySpace(t, result.stages["P12"], "192.0.2.0/26", "192.0.2.128/27", "2001:db8::/122", "2001:db8::80/123")
		pre := result.stages["P05"].union(result.stages["P07"]).
			subtract(result.stages["P01"], result.stages["P08"], result.stages["P09"]).toIPSetSpace()
		masks := reconstructCoreGuardMasks(inputs, pre)
		added, removed := masks.P10.Diff(result.stages["P10"].toIPSetSpace())
		if !added.IsEmpty() || !removed.IsEmpty() || masks.P11Status != "APPLIED" || !masks.P11.IsEmpty() {
			t.Fatal("independent guard differs from the exact nonempty P10 fixture")
		}
		return result
	}
	baseline := build() // No Hydra file exists during the policy computation.
	root := t.TempDir()
	idxDir := filepath.Join(root, "loo-bgp-index")
	if err := os.Mkdir(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "v41-global-infrastructure-asns.tsv"), []byte("ASN\tPROVIDER\tPOLICY\nAS64501\tFixture\tDENY_GEOIP_ONLY\n"))
	write(filepath.Join(idxDir, "global_asn_ipverse.jsonl"), []byte(`{"asn":64501,"ipv4":["192.0.2.0/24"],"ipv6":["2001:db8::/120"]}`+"\n"))
	direct := policyTestSpace("192.0.2.64/26", "192.0.2.128/27", "2001:db8::40/122", "2001:db8::80/123").toIPSetSpace()
	whitelist := policyTestSpace("192.0.2.0/26", "192.0.2.208/28", "2001:db8::/122", "2001:db8::d0/124").toIPSetSpace()
	raw, err := marshalGeoIPProto(direct, whitelist)
	if err != nil {
		t.Fatal(err)
	}
	var dat router.GeoIPList
	if err := proto.Unmarshal(raw, &dat); err != nil {
		t.Fatal(err)
	}
	dat.Entry[0].CountryCode, dat.Entry[1].CountryCode = "DIRECT", "WHITELIST"
	raw, err = proto.Marshal(&dat)
	if err != nil {
		t.Fatal(err)
	}
	hydra := filepath.Join(root, "hydra-geoip.dat")
	write(hydra, raw)
	parsedDirect, parsedWhite, _, _, err := parseHydraGeoIP(hydra)
	if err != nil {
		t.Fatal(err)
	}
	mask := baseline.stages["P10"].toIPSetSpace()
	preGuard := baseline.stages["P12"].union(baseline.stages["P10"]).toIPSetSpace()
	report := computeGlobalGuardProviders(root, root, parsedDirect, parsedWhite, preGuard, mask, readCompatRIS(root, map[int]bool{64501: true}))
	for _, provider := range []string{"Fixture", "ALL_GLOBAL_UNION"} {
		stats := report[provider].(map[string]any)
		for category, want := range map[string]string{"direct_raw_overlap": "96", "direct_removed": "64", "direct_retained": "32", "whitelist_raw_overlap": "80", "whitelist_previous_ru_overlap": "64"} {
			for _, family := range []string{"ipv4", "ipv6"} {
				got := stats[category].(map[string]any)[family].(map[string]any)["addresses"]
				if got != want {
					t.Fatalf("%s %s %s = %v, want %s", provider, category, family, got, want)
				}
			}
		}
	}
	build() // Valid advisory present.
	write(hydra, []byte("invalid DAT"))
	if _, _, _, _, err := parseHydraGeoIP(hydra); err == nil {
		t.Fatal("invalid diagnostic accepted")
	}
	build() // Corrupt advisory has no authority over the native mask.
	if err := os.Remove(hydra); err != nil {
		t.Fatal(err)
	}
	build()
}

func TestReconstructCoreGuardMasksIPv6(t *testing.T) {
	pre := policyTestSpace("2001:db8::/124").toIPSetSpace()
	inputs := policyInputs{
		"global-providers": policyTestSpace("2001:db8::/126"),
		"ipv6-ris":         policyTestSpace("2001:db8::4/128"),
	}
	masks := reconstructCoreGuardMasks(inputs, pre)
	for name, pair := range map[string][2]ipset.Space{
		"P10": {masks.P10, policyTestSpace("2001:db8::/126").toIPSetSpace()},
		"P11": {masks.P11, policyTestSpace("2001:db8::8/125").toIPSetSpace()},
	} {
		added, removed := pair[0].Diff(pair[1])
		if !added.IsEmpty() || !removed.IsEmpty() {
			t.Fatalf("%s exact mask mismatch", name)
		}
	}
	if masks.P11Status != "APPLIED" {
		t.Fatal("healthy IPv6 evidence did not apply P11")
	}
	delete(inputs, "ipv6-ris")
	masks = reconstructCoreGuardMasks(inputs, pre)
	if masks.P11Status != "SKIPPED" || !masks.P11.IsEmpty() {
		t.Fatal("missing RIS was not visible as SKIPPED")
	}
}
