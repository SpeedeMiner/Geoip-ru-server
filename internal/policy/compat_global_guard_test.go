package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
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

	got := computeGlobalGuardProviders(dataDir, replayDir, direct, ipset.Space{}, ipset.Space{}, ipset.Space{})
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
