package audit

import (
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

func positiveFixtureSpace(t *testing.T, raw ...string) ipset.Space {
	t.Helper()
	var prefixes []netip.Prefix
	for _, s := range raw {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	space, err := ipset.FromPrefixes(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return space
}

func TestPositiveDiscoveryPinnedFixture(t *testing.T) {
	dir := t.TempDir()
	dat := makeTestDAT(t, map[string][]string{
		"DIRECT": {"198.18.0.0/24", "198.18.0.128/25", "2000::/3"},
		"WHITELIST": {"198.18.0.128/25"},
		"PRIVATE": {"192.0.2.0/24"},
	})
	name := "hydra-geoip.dat"
	if err := os.WriteFile(filepath.Join(dir, name), dat, 0600); err != nil {
		t.Fatal(err)
	}
	prov := []byte(fmt.Sprintf("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\nROLLING %s\t%s\thttps://github.com/hydraponique/roscomvpn-geoip/releases/download/test/geoip.dat\t%s\t%d\tdownloaded\n",
		name, name, testSHA256(dat), len(dat)))
	pins, ok := positiveProvenance(prov)
	if !ok {
		t.Fatal("fixture provenance rejected")
	}
	obs := loadPositiveDiscovery(dir, pins, time.Unix(100, 0).UTC())
	ru := positiveFixtureSpace(t, "198.18.0.0/26")
	private := positiveFixtureSpace(t, "198.18.0.64/27")
	hard := positiveFixtureSpace(t, "198.18.0.96/27")
	routesRaw := []byte("cidr\tasn\tpeers\n198.18.0.0/24\t64501\t20\n198.18.0.192/26\t64502\t20\n198.18.0.192/26\t64503\t20\n198.18.0.192/26\t64503\t20\n")
	routePath := filepath.Join(dir, "ris_routes_v4.tsv")
	if err := os.WriteFile(routePath, routesRaw, 0600); err != nil {
		t.Fatal(err)
	}
	routes, available := readDiscoveryRoutes(routePath, testSHA256(routesRaw), 32)
	if !available || len(routes) != 2 {
		t.Fatal("route fixture not deduplicated")
	}
	result := analyzePositiveDiscovery(obs, ru, private, hard, routes, available, false)
	d, w := result.Sources["hydra-direct"], result.Sources["hydra-whitelist"]
	if result.Complete || result.Sources["v2fly-ru"].Availability != "UNKNOWN" || result.Sources["v2fly-ru"].Full != nil {
		t.Fatal("missing source was treated as complete/empty")
	}
	if d.Full.IPv4 != "256" || d.Existing.IPv4 != "64" || d.Missing.IPv4 != "192" || d.Private.IPv4 != "32" || d.Hard.IPv4 != "32" || d.Eligible.IPv4 != "128" || d.Unique.IPv4 != "0" || w.Unique.IPv4 != "0" {
		t.Fatalf("unexpected exact IPv4 metrics: %+v", result.PositiveDiscoveryReport)
	}
	if result.CombinedMissing.IPv4 != "128" || result.ExcludedMissing.IPv4 != "64" || result.CombinedMissing.IPv6 != "42535295865117307932921825928971026432" || result.Tier2.IPv4 != "64" || result.Unknown.IPv4 != "64" || result.Unknown.IPv6 != result.CombinedMissing.IPv6 {
		t.Fatalf("unexpected aggregate: %+v", result.PositiveDiscoveryReport)
	}
	if len(result.Candidates) != 3 {
		t.Fatalf("expected 3 exact candidates, got %d", len(result.Candidates))
	}
	for _, c := range result.Candidates {
		if !c.NeedsReview || (c.Tier != "TIER_2" && c.Tier != "UNKNOWN") {
			t.Fatal("lead promoted without independent evidence")
		}
		if c.Prefix.String() == "198.18.0.128/26" && (c.Route.String() != "198.18.0.0/24" || c.Production != "PARTIAL" || len(c.Attribution) != 2 || c.Tier != "TIER_2") {
			t.Fatal("parent/partial source attribution lost")
		}
		if c.Prefix.String() == "198.18.0.192/26" && (len(c.Origins) != 2 || c.Tier != "UNKNOWN") {
			t.Fatal("MOAS was resolved without proof")
		}
	}
	// JSON is the public boundary, even if the result contains transient rows.
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"198.18.", "2000::", "64501", "64502", "geoip.dat", "Attribution", "Observations", "Candidates", testSHA256(dat)} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("review data leaked into public output: %s", secret)
		}
	}
	if result.ConfirmedGain != "NOT_MEASURED" {
		t.Fatal("fixture claimed production gain")
	}

	// Digest mismatch and URL credentials do not produce data or leak the URL.
	bad := pins[name]
	bad.url = "https://github.com/hydraponique/roscomvpn-geoip/releases/download/token?secret=credential/geoip.dat"
	pins[name] = bad
	obs = loadPositiveDiscovery(dir, pins, time.Unix(100, 0).UTC())
	for _, o := range obs {
		if o.Status != "UNKNOWN" {
			t.Fatal("untrusted source URL accepted")
		}
	}
}

func TestPositiveDiscoveryV2flyPairAndCorruption(t *testing.T) {
	dir := t.TempDir()
	dat := makeTestDAT(t, map[string][]string{"RU": {"198.18.0.0/25"}, "BY": {"198.18.0.0/24"}, "KZ": {"2001:db8::/32"}, "PRIVATE": {"10.0.0.0/8"}})
	sum := []byte(testSHA256(dat) + "  geoip.dat\n")
	url := "https://github.com/v2fly/geoip/releases/download/test/geoip.dat"
	pins := map[string]discoveryPin{}
	for name, data := range map[string][]byte{"v2fly-geoip.dat": dat, "v2fly-geoip.dat.sha256sum": sum} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		fetch := url
		if strings.HasSuffix(name, ".sha256sum") {
			fetch += ".sha256sum"
		}
		pins[name] = discoveryPin{fetch, testSHA256(data), int64(len(data))}
	}
	obs := loadPositiveDiscovery(dir, pins, time.Unix(100, 0))
	result := analyzePositiveDiscovery(obs, ipset.Space{}, ipset.Space{}, ipset.Space{}, nil, false, false)
	if result.Sources["v2fly-ru"].Eligible.IPv4 != "128" || result.Sources["v2fly-by"].Unique.IPv4 != "128" || result.CombinedMissing.IPv4 != "256" || result.Sources["v2fly-kz"].Eligible.IPv6 != "79228162514264337593543950336" {
		t.Fatal("v2fly categories/unique coverage not preserved")
	}
	if err := os.WriteFile(filepath.Join(dir, "v2fly-geoip.dat.sha256sum"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	obs = loadPositiveDiscovery(dir, pins, time.Unix(100, 0))
	for _, o := range obs {
		if o.Status != "UNKNOWN" {
			t.Fatal("corrupted pair accepted")
		}
	}
}
