package planning

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/emit"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func sha256HexFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func setupQualityAuditFixtures(t *testing.T) (dataDir, releaseDir string) {
	t.Helper()
	root := t.TempDir()
	dataDir = filepath.Join(root, "data")
	releaseDir = filepath.Join(root, "release")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeText := func(dir, name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	writeText(dataDir, "v41-global-infrastructure-asns.tsv", "ASN\tPROVIDER\tPOLICY\tEVIDENCE_URL\tIPVERSE_OWNER\tIPVERSE_EVIDENCE\nAS13335\tCloudflare\tDENY_GEOIP_ONLY\thttps://rdap.org/autnum/13335\tCloudflare Inc.\thttps://example.invalid\n")
	writeText(dataDir, "geoip_RU_company_asns.tsv", "# ASN\tGROUP\tENTITY\tEVIDENCE\nAS64512\tAlpha\tAlpha Corp\tORG-ALPHA-RIPE\nAS64513\tBeta\tBeta Corp\tBETA-MNT\n")
	writeText(dataDir, "geoip_RU_company_asn_policy.tsv", "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS64512\tCORE_CORPORATE\tAlpha\tDedicated corporate/first-party origin\nAS64513\tCORE_CORPORATE\tBeta\tDedicated corporate/first-party origin\n")
	writeText(dataDir, "v42-verified-service-overlay.tsv", "asn\tservice\tcountry\treason\treviewed_at\tsource_evidence\texcluded_prefixes\nAS64514\tSvc\tRU\tVerified\t2026-12-01\thttps://example.invalid\t-\n")
	writeText(dataDir, "v42-dns-audit-domains.tsv", "domain\tcategory\texpected_policy\tnotes\ndirect.example\tfixture\tDIRECT_REQUIRED\t-\nproxy.example\tfixture\tPROXY_REQUIRED\t-\n")
	tgPath := writeText(dataDir, "v41-telegram-official-cidrs.txt", "91.108.4.0/22\n")
	writeText(dataDir, "v41-reviewed-rkn-ip-records.tsv", "cidr\tsource\tverified_on\n198.51.100.128/25\trkn\t2026-12-01\n")
	regPath := writeText(dataDir, "v41-regional-admission-exclusions.tsv", "prefix\tdelegated_country\tassignment_country\torigin_asn\tchecked_on\n203.0.113.0/24\tRU\tDE\tAS64599\t2026-12-01\n")
	v6Path := writeText(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv", "prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n2001:db8:ffff::/48\tAS64599\tDE\tRDAP\t2026-12-01\thttps://rdap.db.ripe.net/ip/2001:db8:ffff::/48\t-\n")
	writeText(dataDir, "v41-reviewed-unreachable.tsv", "cidr\tkind\tevidence\tverified_on\treview_after\n198.18.0.0/24\tunreachable\tprobe\t2026-12-01\t2027-06-01\n")

	ruSpace, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	})
	if err != nil {
		t.Fatal(err)
	}
	privSpace, err := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fc00::/7"),
	})
	if err != nil {
		t.Fatal(err)
	}
	datDigest, _, err := emit.WriteDAT(releaseDir, privSpace, ruSpace)
	if err != nil {
		t.Fatal(err)
	}

	effPath := writeText(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt", "198.51.100.128/25 # sources=reviewed-rkn-ip-record\n")
	effSHA := sha256HexFile(t, effPath)
	writeText(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum", effSHA+"  geoip_RU_v41_blocked_ip_exclusions.txt\n")
	hardPath := writeText(releaseDir, "geoip_RU_blocked_ip_exact_and_legacy_hard.txt", "198.51.100.128/25 # sources=reviewed-rkn-ip-record\n")

	dataManifest := map[string]any{
		"schema":        2,
		"output_sha256": datDigest.SHA256,
		"input_sha256": map[string]string{
			"blocked_exact_and_legacy":           sha256HexFile(t, hardPath),
			"regional_admission_exclusions":      sha256HexFile(t, regPath),
			"reviewed_ipv6_admission_exclusions": sha256HexFile(t, v6Path),
		},
		"telegram_official": map[string]any{
			"input_sha256": sha256HexFile(t, tgPath),
		},
		"regional_admission_exclusions": map[string]any{
			"role":    "admission_exclusion",
			"records": []any{},
		},
		"reviewed_ipv6_admission_exclusions": map[string]any{
			"role":    "admission_exclusion",
			"records": []any{},
		},
	}
	dmPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
	if err := writeJSON(dmPath, dataManifest); err != nil {
		t.Fatal(err)
	}
	dmAsset, err := replay.DescribeAsset(dmPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	datAsset, err := replay.DescribeAsset(filepath.Join(releaseDir, "geoip_RU.dat"), replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := replay.ExpectedInventory(replay.SchemaRIS, false)
	if err != nil {
		t.Fatal(err)
	}
	assets := map[string]replay.ReleaseAsset{
		"geoip_RU.dat":               datAsset,
		"geoip_RU_v41_manifest.json": dmAsset,
	}
	for _, name := range inv {
		if _, ok := assets[name]; ok {
			continue
		}
		p := filepath.Join(releaseDir, name)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if err := os.WriteFile(p, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, err := replay.DescribeAsset(p, replay.MaxAssetBytes)
		if err != nil {
			t.Fatal(err)
		}
		assets[name] = a
	}
	relManifest := replay.ReleaseManifest{
		Schema:       replay.SchemaRIS,
		SourceCommit: strings.Repeat("a", 40),
		RunAttempt:   1,
		WorkflowRun:  "https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/1",
		Assets:       assets,
	}
	if err := writeJSON(filepath.Join(releaseDir, replay.ReleaseManifestName), relManifest); err != nil {
		t.Fatal(err)
	}
	return dataDir, releaseDir
}

func makeAdmissionStateCandidate(asn uint32, stamp time.Time, org, group, class string, v4, v6 []string, uncoveredV4 uint64) map[string]any {
	candidate := planningCandidate(asn, stamp, org, v4, v6)
	candidate["proposed_group"] = group
	candidate["recommended_class"] = class
	candidate["false_direct_risk"] = "LOW"
	candidate["lifecycle_status"] = "AUTO_APPROVED"
	candidate["coverage"] = map[string]any{"coverage_status": "EXACT", "uncovered_v4_ips": uncoveredV4, "uncovered_v6_ips": "0", "announced_v4_ips": uncoveredV4}
	return candidate
}
