package maint

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/audit/discoveryinput"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestDailyDueRecheckCoreRelease(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(dataDir, "v41-reviewed-rkn-ip-records.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n198.51.100.128/25\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.org/\n")
	write(dataDir, "v41-telegram-official-cidrs.txt", "91.108.4.0/22\n2001:b28:f23d::/48\n")
	write(dataDir, "v41-regional-admission-exclusions.tsv", "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n")
	write(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv", "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n")
	for _, name := range []string{"geoip_RU_v41_blocked_ip_exclusions.txt", "geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum", "geoip_RU_blocked_ip_exact_and_legacy_hard.txt", "v41-block-inputs.tar.gz"} {
		if err := os.Remove(filepath.Join(releaseDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	manifestPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	manifest, err := readJSONMap(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest["core_blocks"] = true
	manifest["regional_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	manifest["reviewed_ipv6_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	manifest["telegram_official"].(map[string]any)["input_sha256"] = sha256HexFile(t, filepath.Join(dataDir, "v41-telegram-official-cidrs.txt"))
	hashes := manifest["input_sha256"].(map[string]any)
	hashes["regional_admission_exclusions"] = sha256HexFile(t, filepath.Join(dataDir, "v41-regional-admission-exclusions.tsv"))
	hashes["reviewed_ipv6_admission_exclusions"] = sha256HexFile(t, filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv"))
	if err := writeJSON(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	releasePath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	release, err := readJSONMap(releasePath)
	if err != nil {
		t.Fatal(err)
	}
	asset, err := replay.DescribeAsset(manifestPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	release["assets"].(map[string]any)["geoip_RU_v41_manifest.json"] = asset
	if err := writeJSON(releasePath, release); err != nil {
		t.Fatal(err)
	}
	opts := ASNAuditOptions{
		DueRecheck: true, DataDir: dataDir, ReleaseDir: releaseDir,
		FindingsStatePath: filepath.Join(t.TempDir(), "findings.json"),
		OutPath:           filepath.Join(t.TempDir(), "report.json"), DryRun: true,
	}
	if _, _, err := readASNMonitorTargets(dataDir); err != nil {
		t.Fatalf("targets: %v", err)
	}
	hard, err := discoveryinput.ReadDiscoveryBlockFeed(releaseDir, dataDir, filepath.Join(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if masks := loadResearchCoverageFrom(releaseDir, dataDir, &hard); len(masks.errors) != 0 {
		t.Fatalf("coverage: %v", masks.errors)
	}
	if err := RunASNAuditWithOptions(opts); err != nil {
		t.Fatalf("Core release: %v", err)
	}
	if err := os.Remove(filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")); err != nil {
		t.Fatal(err)
	}
	if err := RunASNAuditWithOptions(opts); err == nil {
		t.Fatal("missing Core evidence accepted")
	}
}
