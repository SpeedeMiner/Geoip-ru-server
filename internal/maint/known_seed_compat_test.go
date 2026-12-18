package maint

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
)

func TestKnownShadowExclusionsAndGlobalGuard(t *testing.T) {
	dataDir, releaseDir := setupQualityAuditFixtures(t)
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSONFixture := func(path string, value any) {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		write(path, b)
	}
	// Bind a nonempty admission row to the release manifest.
	dmPath := filepath.Join(releaseDir, "geoip_RU_v41_manifest.json")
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
	dm := readMap(dmPath)
	dm["regional_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	dm["reviewed_ipv6_admission_exclusions"].(map[string]any)["role"] = "exact-foreign-admission-review"
	telegramPath := filepath.Join(dataDir, "v41-telegram-official-cidrs.txt")
	write(telegramPath, []byte("91.108.4.0/22\n2001:67c:4e8::/48\n"))
	dm["telegram_official"].(map[string]any)["input_sha256"] = sha256HexFile(t, telegramPath)
	ipv6Path := filepath.Join(dataDir, "v41-reviewed-ipv6-admission-exclusions.tsv")
	write(ipv6Path, []byte("prefix\torigin_asn\tassignment_country\tbasis\tchecked_on\trdap_url\tgeofeed_url\n"))
	dm["input_sha256"].(map[string]any)["reviewed_ipv6_admission_exclusions"] = sha256HexFile(t, ipv6Path)
	dm["regional_admission_exclusions"].(map[string]any)["records"] = []map[string]string{{
		"prefix": "203.0.113.0/24", "delegated_country": "RU", "assignment_country": "DE", "origin_asn": "AS64599", "checked_on": "2026-12-01",
	}}
	writeJSONFixture(dmPath, dm)
	relPath := filepath.Join(releaseDir, replay.ReleaseManifestName)
	rel := readMap(relPath)
	asset, err := replay.DescribeAsset(dmPath, replay.MaxAssetBytes)
	if err != nil {
		t.Fatal(err)
	}
	rel["assets"].(map[string]any)["geoip_RU_v41_manifest.json"] = asset
	writeJSONFixture(relPath, rel)
	effective := filepath.Join(releaseDir, "geoip_RU_v41_blocked_ip_exclusions.txt")
	write(effective, []byte("198.51.101.0/24\n"))
	write(effective+".sha256sum", []byte(sha256HexFile(t, effective)+"  "+filepath.Base(effective)+"\n"))
	write(filepath.Join(dataDir, "v41-reviewed-operator-prefixes.tsv"), []byte("country\tprefix\torigin_asn\nRU\t198.51.103.0/24\tAS13335\n"))
	gzipFile := func(path, content string) {
		t.Helper()
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		if _, err := z.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		write(path, buf.Bytes())
	}
	risDir := t.TempDir()
	gzipFile(filepath.Join(risDir, "riswhoisdump.IPv4.gz"), "64512 192.0.2.0/24 5\n")
	gzipFile(filepath.Join(risDir, "riswhoisdump.IPv6.gz"), "64512 2001:db8:1::/48 5\n")
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	tw := tar.NewWriter(z)
	for _, entry := range []struct {
		asn      uint32
		prefixes []string
	}{
		{64512, []string{"192.0.2.0/24", "10.0.0.0/8", "198.51.100.128/25", "91.108.4.0/22", "203.0.113.0/24", "198.51.101.0/24", "198.51.102.0/24"}},
		{13335, []string{"198.51.103.0/24"}},
	} {
		raw, err := json.Marshal(map[string]any{"asn": entry.asn, "prefixes": map[string]any{"ipv4": entry.prefixes, "ipv6": []string{}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("as/%d/aggregated.json", entry.asn), Mode: 0600, Size: int64(len(raw))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "ipverse.tar.gz")
	write(archive, buf.Bytes())
	var out bytes.Buffer
	if err := RunKnownIncrementalShadow(dataDir, filepath.Join(releaseDir, "geoip_RU.dat"), risDir, archive, "", time.Now().UTC(), &out); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Queue []struct {
			ASN   uint32   `json:"asn"`
			CIDRs []string `json:"net_new_cidrs"`
		} `json:"review_queue"`
		Summaries []struct {
			ASN    uint32 `json:"asn"`
			Status string `json:"status"`
		} `json:"asn_summaries"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Queue) != 1 || report.Queue[0].ASN != 64512 || len(report.Queue[0].CIDRs) != 1 || report.Queue[0].CIDRs[0] != "198.51.102.0/24" {
		t.Fatalf("unexpected review queue: %s", out.String())
	}
	for _, row := range report.Summaries {
		if row.ASN == 13335 && row.Status == "GLOBAL_GUARD" {
			return
		}
	}
	t.Fatalf("missing global guard: %s", out.String())
}

func TestKnownOperatorSeedFormats(t *testing.T) {
	for _, data := range []string{
		"country\tprefix\torigin_asn\nRU\t192.0.2.0/24\tAS64500\n",
		"country\tprefix\torigin_asn\tchecked_on\treview_after\tevidence_url\nRU\t192.0.2.0/24\tAS64500\t2026-12-01\t2027-01-01\thttps://example.org/\n",
	} {
		path := filepath.Join(t.TempDir(), "operators.tsv")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		seeds := map[uint32]bool{}
		if err := readKnownOperatorSeeds(path, seeds); err != nil || !seeds[64500] {
			t.Fatalf("seed parsing failed: %v, %v", seeds, err)
		}
	}
}

func TestUnreachableReviewRegistryFormats(t *testing.T) {
	spec := reviewSpec{"v41-reviewed-unreachable.tsv", "review_after", "cidr kind", "cidr kind evidence verified_on review_after", false, false}
	for _, extra := range []string{"", "\tlevel\tscope"} {
		rowExtra := ""
		if extra != "" {
			rowExtra = "\tVERIFIED_IP_LAYER\tHOST"
		}
		data := "cidr\tkind\tevidence\tverified_on\treview_after" + extra + "\n192.0.2.1/32\tIP_LAYER_BLOCK\thttps://example.org/\t2026-12-01\t2027-01-01" + rowExtra + "\n"
		path := filepath.Join(t.TempDir(), spec.file)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		_, count, err := readReviewRegistry(path, spec, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), nil)
		if err != nil || count != 1 {
			t.Fatalf("registry count %d: %v", count, err)
		}
	}
}
