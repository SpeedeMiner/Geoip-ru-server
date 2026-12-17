package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestGeositeCompatRoutePolicyModel(t *testing.T) {
	ru := []string{"198.51.100.0/24"}
	priv := []string{"10.0.0.0/8"}
	if got := RoutePolicyModel("10.1.2.3", true, true, ru, priv); got != "PRIVATE" {
		t.Fatalf("expected PRIVATE, got %s", got)
	}
	if got := RoutePolicyModel("198.51.100.1", true, true, ru, priv); got != "PROXY" {
		t.Fatalf("expected DOMAIN_PROXY to win over RU/DIRECT, got %s", got)
	}
	if got := RoutePolicyModel("198.51.100.1", false, false, ru, priv); got != "DIRECT" {
		t.Fatalf("expected IP_RU DIRECT, got %s", got)
	}
	if got := RoutePolicyModel("8.8.8.8", false, false, ru, priv); got != "PROXY" {
		t.Fatalf("expected fallback PROXY, got %s", got)
	}
}

func TestGeositeCompatFullFixture(t *testing.T) {
	dir := t.TempDir()
	artDir := filepath.Join(dir, "artifacts")
	if err := os.MkdirAll(artDir, 0755); err != nil {
		t.Fatal(err)
	}

	contractPath := filepath.Join(dir, "contract.json")
	cBytes, _ := json.MarshalIndent(ExpectedGeositeContract(), "", "  ")
	_ = os.WriteFile(contractPath, cBytes, 0644)

	ruSpace, _ := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	})
	privSpace, _ := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fc00::/7"),
	})
	datBytes, err := emit.EncodeDAT(privSpace, ruSpace)
	if err != nil {
		t.Fatal(err)
	}

	files := map[string][]byte{
		"geoip_RU.dat":      datBytes,
		"geoip_RU.srs":      []byte("SRS\x01dummy"),
		"geoip_PRIVATE.srs": []byte("SRS\x01dummy"),
		"geoip_RU.mrs":      {0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01},
	}
	assetsMap := make(map[string]map[string]any)
	for name, data := range files {
		_ = os.WriteFile(filepath.Join(artDir, name), data, 0644)
		sum := sha256.Sum256(data)
		hexSum := hex.EncodeToString(sum[:])
		assetsMap[name] = map[string]any{"bytes": len(data), "sha256": hexSum}
		sc := []byte(fmt.Sprintf("%s  %s\n", hexSum, name))
		_ = os.WriteFile(filepath.Join(artDir, name+".sha256sum"), sc, 0644)
		scSum := sha256.Sum256(sc)
		assetsMap[name+".sha256sum"] = map[string]any{"bytes": len(sc), "sha256": hex.EncodeToString(scSum[:])}
	}
	for _, extra := range []string{
		"geoip_RU_v41_manifest.json", "geoip_RU_quality_report.txt",
		"geoip_RU_input_provenance.tsv", "as-ip-blocks.tar.gz", "v41-registry-inputs.tar.gz",
		"v41-upstream-inputs.tar.gz", "v41-block-inputs.tar.gz", geositeRISAsset,
	} {
		assetsMap[extra] = map[string]any{"bytes": 10, "sha256": strings.Repeat("a", 64)}
	}

	manifestPath := filepath.Join(dir, "manifest.json")
	mDoc := map[string]any{
		"schema":        3,
		"source_commit": strings.Repeat("b", 40),
		"workflow_run":  "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/12345",
		"run_attempt":   1,
		"assets":        assetsMap,
	}
	mBytes, _ := json.MarshalIndent(mDoc, "", "  ")
	_ = os.WriteFile(manifestPath, mBytes, 0644)

	contract := ExpectedGeositeContract()
	geoipReadme := filepath.Join(dir, "geoip_README.md")
	_ = os.WriteFile(geoipReadme, []byte(strings.Join(contract["geoip_urls"].([]string), "\n")+"\n"), 0644)
	geositeReadme := filepath.Join(dir, "geosite_README.md")
	_ = os.WriteFile(geositeReadme, []byte(strings.Join(contract["geosite_urls"].([]string), "\n")+
		"\next:geosite_RU.dat:ru ext:geosite_RU.dat:block behavior: domain format: mrs\n"), 0644)

	ruJSON := filepath.Join(dir, "ru.srs.json")
	_ = os.WriteFile(ruJSON, []byte(`{"version":1,"rules":[{"ip_cidr":["198.51.100.0/24","2001:db8:1::/48"]}]}`), 0644)
	privJSON := filepath.Join(dir, "priv.srs.json")
	_ = os.WriteFile(privJSON, []byte(`{"version":1,"rules":[{"ip_cidr":["10.0.0.0/8","fc00::/7"]}]}`), 0644)
	ruMRS := filepath.Join(dir, "ru.mrs.txt")
	_ = os.WriteFile(ruMRS, []byte("198.51.100.0/24\n2001:db8:1::/48\n"), 0644)
	hardPath := filepath.Join(dir, "hard.txt")
	_ = os.WriteFile(hardPath, []byte("1.1.1.0/24\n"), 0644)

	panelPath := writeGTPanel(t, dir, []string{
		"ru_v4\t198.51.100.0/24\tipv4\tRU_CORE_SERVICES\tDIRECT\tPREFIX\tRU\tmanual\t2026-12-01T00:00:00Z\tr\t0",
		"cdn_v4\t1.1.1.0/24\tipv4\tGLOBAL_CDN_HARD_EXCLUDED\tPROXY\tPREFIX\tCF\tmanual\t2026-12-01T00:00:00Z\tc\t0",
		"cdn_v6\t2606:4700::/32\tipv6\tGLOBAL_CDN_HARD_EXCLUDED\tPROXY\tPREFIX\tCF6\tmanual\t2026-12-01T00:00:00Z\tc\t0",
		"priv_v4\t10.0.0.0/8\tipv4\tPRIVATE_AND_SPECIAL\tPRIVATE\tPREFIX\tP4\tiana\t2026-12-01T00:00:00Z\tp\t0",
		"priv_v6\tfc00::/7\tipv6\tPRIVATE_AND_SPECIAL\tPRIVATE\tPREFIX\tP6\tiana\t2026-12-01T00:00:00Z\tp\t0",
	})

	rep, err := RunGeositeCompat(GeositeCompatOptions{
		AsOf:           "2026-12-10T00:00:00Z",
		RollingTag:     geositeRollingTag,
		GeositeTag:     geositeTagDefault,
		Contract:       contractPath,
		Artifacts:      artDir,
		Manifest:       manifestPath,
		GeoIPReadme:    geoipReadme,
		GeositeReadme:  geositeReadme,
		Panel:          panelPath,
		HardCIDRs:      []string{hardPath},
		RUSRSJSON:      ruJSON,
		PrivateSRSJSON: privJSON,
		RUMRSCIDRs:     ruMRS,
		JSONOut:        filepath.Join(dir, "out.json"),
		MDOut:          filepath.Join(dir, "out.md"),
		FailOnBreaking: true,
	})
	// Without sing-box/mihomo binaries, UNBOUND_EQUIVALENT_EXPORTS returns ErrGeositeUnbound (exit 2).
	if !errors.Is(err, ErrGeositeUnbound) {
		t.Fatalf("expected ErrGeositeUnbound, got err=%v status=%s findings=%+v", err, rep.Status, rep.Findings)
	}
	if rep.Status != GeositeStatusDrift {
		t.Fatalf("expected ADVISORY_DRIFT, got %s", rep.Status)
	}
}
