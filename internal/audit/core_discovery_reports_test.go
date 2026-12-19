package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/replay"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/upstream"
	"google.golang.org/protobuf/proto"
)

func assertIntegrityCode2(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected integrity error, got nil")
	}
	var ec *replay.ExitCodeError
	if !errors.As(err, &ec) || ec.Code != 2 {
		t.Fatalf("expected ExitCodeError(2), got %T: %v", err, err)
	}
}

func makeTestDAT(t *testing.T, entries map[string][]string) []byte {
	t.Helper()
	list := &router.GeoIPList{}
	for code, cidrs := range entries {
		geo := &router.GeoIP{CountryCode: code}
		for _, raw := range cidrs {
			p := netip.MustParsePrefix(raw)
			geo.Cidr = append(geo.Cidr, &router.CIDR{
				Ip:     p.Addr().AsSlice(),
				Prefix: uint32(p.Bits()),
			})
		}
		list.Entry = append(list.Entry, geo)
	}
	data, err := proto.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func makeValidW1zardz(t *testing.T) []byte {
	t.Helper()
	var b strings.Builder
	for i := 0; i < 460; i++ {
		fmt.Fprintf(&b, "198.%d.%d.0/24\n", 18+(i/256), i%256)
	}
	return []byte(b.String())
}

func testSHA256(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

func TestBuildCoreReportReconciliation(t *testing.T) {
	rawDir := t.TempDir()
	privDAT := makeTestDAT(t, map[string][]string{
		"PRIVATE": {"10.0.0.0/8", "fd00::/8"},
	})
	if err := os.WriteFile(filepath.Join(rawDir, "loyalsoldier-private.dat"), privDAT, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "geoip_RU_iana_non_global_prefixes.txt"),
		[]byte("# comment line\n192.0.0.0/24\n2001:db8::/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "geoip_RU_iana_global_exceptions.txt"),
		[]byte("192.0.0.9/32\n2001:db8::1/128\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	normDir := filepath.Join(t.TempDir(), "normalized")
	if err := bgpindex.ExtractCoreNormalized(rawDir, normDir); err != nil {
		t.Fatal(err)
	}

	rep, err := BuildCoreReport(normDir, rawDir)
	if err != nil {
		t.Fatalf("BuildCoreReport failed: %v", err)
	}
	if rep.SchemaVersion != CoreReportSchema || rep.SourceProfile != upstream.CoreProfile {
		t.Fatalf("unexpected schema/profile: %+v", rep)
	}
	if len(rep.Sources) != 3 || rep.SourceRecordTotals.Sources != 3 || rep.SourceRecordTotals.Categories != 3 {
		t.Fatalf("unexpected source totals: %+v", rep.SourceRecordTotals)
	}
	if rep.SourceRecordTotals.Skipped != 1 || rep.SourceRecordTotals.Invalid != 0 {
		t.Fatalf("unexpected skipped/invalid totals: %+v", rep.SourceRecordTotals)
	}
	if rep.SourceRecordTotals.Before.IPv4.CIDRs != 3 || rep.SourceRecordTotals.Before.IPv6.CIDRs != 3 {
		t.Fatalf("unexpected before totals: %+v", rep.SourceRecordTotals.Before)
	}
	if rep.Private.SourceID != "private" || rep.Private.RawCategory != "PRIVATE" || rep.Private.After.IPv4.CIDRs == 0 || rep.Private.After.IPv6.CIDRs == 0 {
		t.Fatalf("unexpected private report: %+v", rep.Private)
	}

	// Reject missing rawDir or corrupted audit table or corrupted private set.
	_, err = BuildCoreReport(normDir, "")
	assertIntegrityCode2(t, err)

	countsPath := filepath.Join(normDir, "source-counts.tsv")
	origCounts, err := os.ReadFile(countsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(countsPath, append(origCounts, []byte("extra\t1\t1\t0\t0\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = BuildCoreReport(normDir, rawDir)
	assertIntegrityCode2(t, err)
	if err := os.WriteFile(countsPath, origCounts, 0o644); err != nil {
		t.Fatal(err)
	}

	// Tamper with manifest totals -> fail closed.
	manifestPath := filepath.Join(normDir, "manifest.json")
	origManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(origManifest), `"skipped": 1`, `"skipped": 0`, 1)
	if err := os.WriteFile(manifestPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = BuildCoreReport(normDir, rawDir)
	assertIntegrityCode2(t, err)
}

func buildValidDiscoveryFixture(t *testing.T, v2flyUnavailable bool) (string, string) {
	t.Helper()
	rawDir := t.TempDir()
	files := map[string][]byte{
		"hydra-geoip.dat":     makeTestDAT(t, map[string][]string{"RU": {"91.108.4.0/24"}}),
		"loyalsoldier-by.dat": makeTestDAT(t, map[string][]string{"BY": {"178.120.0.0/16"}}),
		"loyalsoldier-ru.dat": makeTestDAT(t, map[string][]string{"RU": {"5.188.0.0/16"}}),
		"w1zardz-ru-ipv4.txt": makeValidW1zardz(t),
	}
	v2flyDAT := makeTestDAT(t, map[string][]string{
		"RU":      {"5.188.0.0/16"},
		"PRIVATE": {"10.0.0.0/8", "fc00::/7"},
	})
	v2flySum := []byte(fmt.Sprintf("%s  geoip.dat\n", testSHA256(v2flyDAT)))
	if !v2flyUnavailable {
		files["v2fly-geoip.dat"] = v2flyDAT
		files["v2fly-geoip.dat.sha256sum"] = v2flySum
	}

	for name, body := range files {
		if err := os.WriteFile(filepath.Join(rawDir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var prov strings.Builder
	prov.WriteString("SOURCE\tLOCAL_FILE\tFETCH_URL\tSHA256\tBYTES\tSTATUS\n")
	writeRow := func(name, url string) {
		if body, ok := files[name]; ok {
			fmt.Fprintf(&prov, "ROLLING %s\t%s\t%s\t%s\t%d\tdownloaded\n", name, name, url, testSHA256(body), len(body))
		} else {
			fmt.Fprintf(&prov, "ROLLING %s\t%s\t%s\t-\t0\t%s\n", name, name, url, upstream.DiscoveryUnavailableStatus)
		}
	}
	writeRow("hydra-geoip.dat", "https://github.com/hydraponique/roscomvpn-geoip/releases/download/v1/geoip.dat")
	writeRow("loyalsoldier-by.dat", "https://raw.githubusercontent.com/Loyalsoldier/geoip/abc/dat/by.dat")
	writeRow("loyalsoldier-ru.dat", "https://raw.githubusercontent.com/Loyalsoldier/geoip/abc/dat/ru.dat")
	writeRow("v2fly-geoip.dat", "https://github.com/v2fly/geoip/releases/download/20261215/geoip.dat")
	writeRow("v2fly-geoip.dat.sha256sum", "https://github.com/v2fly/geoip/releases/download/20261215/geoip.dat.sha256sum")
	writeRow("w1zardz-ru-ipv4.txt", "https://raw.githubusercontent.com/w1zardz/amnezia-vpn-russia-split-tunneling/abc/dist/ru-direct-ipv4.txt")

	provPath := filepath.Join(t.TempDir(), "discovery-provenance.tsv")
	if err := os.WriteFile(provPath, []byte(prov.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return rawDir, provPath
}

func TestBuildDiscoveryReportAvailableAndUnavailable(t *testing.T) {
	rawDir, provPath := buildValidDiscoveryFixture(t, false)
	rep, err := BuildDiscoveryReport(rawDir, provPath)
	if err != nil {
		t.Fatalf("BuildDiscoveryReport (available) failed: %v", err)
	}
	if rep.SchemaVersion != DiscoveryReportSchema || rep.SourceProfile != upstream.DiscoveryProfile || len(rep.Sources) != 6 {
		t.Fatalf("unexpected Discovery report header: %+v", rep)
	}
	if rep.Sources["v2fly-geoip.dat"].Availability != "available" || rep.Sources["v2fly-geoip.dat"].Categories["RU"].IPv4.CIDRs != 1 {
		t.Fatalf("unexpected v2fly report: %+v", rep.Sources["v2fly-geoip.dat"])
	}
	if rep.Sources["w1zardz-ru-ipv4.txt"].Categories["text"].IPv4.CIDRs == 0 {
		t.Fatalf("expected w1zardz text category stats")
	}

	// Transport outage for v2fly group: typed unavailable, no files on disk.
	rawUnavail, provUnavail := buildValidDiscoveryFixture(t, true)
	repUnavail, err := BuildDiscoveryReport(rawUnavail, provUnavail)
	if err != nil {
		t.Fatalf("BuildDiscoveryReport (unavailable v2fly) failed: %v", err)
	}
	v2 := repUnavail.Sources["v2fly-geoip.dat"]
	if v2.Availability != "unavailable" || v2.SHA256 != nil || v2.Bytes != nil || v2.Categories != nil {
		t.Fatalf("unexpected unavailable v2fly entry: %+v", v2)
	}
	if repUnavail.Sources["v2fly-geoip.dat.sha256sum"].Availability != "unavailable" {
		t.Fatalf("expected unavailable v2fly sidecar")
	}
}

func TestBuildDiscoveryReportRejectsPlaceholdersAndCorruption(t *testing.T) {
	t.Run("unavailable_with_file_on_disk", func(t *testing.T) {
		rawDir, provPath := buildValidDiscoveryFixture(t, true)
		if err := os.WriteFile(filepath.Join(rawDir, "v2fly-geoip.dat"), []byte{}, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := BuildDiscoveryReport(rawDir, provPath)
		assertIntegrityCode2(t, err)
	})

	t.Run("downloaded_placeholder_dat", func(t *testing.T) {
		rawDir, provPath := buildValidDiscoveryFixture(t, false)
		placeholder := upstream.Placeholder("https://example.com/geoip.dat")
		if err := os.WriteFile(filepath.Join(rawDir, "hydra-geoip.dat"), placeholder, 0o644); err != nil {
			t.Fatal(err)
		}
		provBytes, _ := os.ReadFile(provPath)
		lines := strings.Split(string(provBytes), "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "ROLLING hydra-geoip.dat\t") {
				lines[i] = fmt.Sprintf("ROLLING hydra-geoip.dat\thydra-geoip.dat\thttps://github.com/hydraponique/roscomvpn-geoip/releases/download/v1/geoip.dat\t%s\t%d\tdownloaded", testSHA256(placeholder), len(placeholder))
			}
		}
		if err := os.WriteFile(provPath, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := BuildDiscoveryReport(rawDir, provPath)
		assertIntegrityCode2(t, err)
	})

	t.Run("fictitious_empty_dat", func(t *testing.T) {
		rawDir, provPath := buildValidDiscoveryFixture(t, false)
		emptyDAT, err := proto.Marshal(&router.GeoIPList{})
		if err != nil {
			t.Fatal(err)
		}
		// Even a 2-byte protobuf with empty GeoIP entry list or 0 CIDRs must fail.
		emptyDAT = append(emptyDAT, 0x0a, 0x04, 0x0a, 0x02, 'R', 'U')
		if err := os.WriteFile(filepath.Join(rawDir, "hydra-geoip.dat"), emptyDAT, 0o644); err != nil {
			t.Fatal(err)
		}
		provBytes, _ := os.ReadFile(provPath)
		lines := strings.Split(string(provBytes), "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "ROLLING hydra-geoip.dat\t") {
				lines[i] = fmt.Sprintf("ROLLING hydra-geoip.dat\thydra-geoip.dat\thttps://github.com/hydraponique/roscomvpn-geoip/releases/download/v1/geoip.dat\t%s\t%d\tdownloaded", testSHA256(emptyDAT), len(emptyDAT))
			}
		}
		if err := os.WriteFile(provPath, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = BuildDiscoveryReport(rawDir, provPath)
		assertIntegrityCode2(t, err)
	})

	t.Run("digest_corruption", func(t *testing.T) {
		rawDir, provPath := buildValidDiscoveryFixture(t, false)
		p := filepath.Join(rawDir, "loyalsoldier-ru.dat")
		data, _ := os.ReadFile(p)
		data[0] ^= 0xff
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := BuildDiscoveryReport(rawDir, provPath)
		assertIntegrityCode2(t, err)
	})

	t.Run("partial_v2fly_pair", func(t *testing.T) {
		rawDir, provPath := buildValidDiscoveryFixture(t, false)
		_ = os.Remove(filepath.Join(rawDir, "v2fly-geoip.dat.sha256sum"))
		provBytes, _ := os.ReadFile(provPath)
		lines := strings.Split(string(provBytes), "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "ROLLING v2fly-geoip.dat.sha256sum\t") {
				lines[i] = "ROLLING v2fly-geoip.dat.sha256sum\tv2fly-geoip.dat.sha256sum\thttps://github.com/v2fly/geoip/releases/download/20261215/geoip.dat.sha256sum\t-\t0\t" + upstream.DiscoveryUnavailableStatus
			}
		}
		if err := os.WriteFile(provPath, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := BuildDiscoveryReport(rawDir, provPath)
		assertIntegrityCode2(t, err)
	})

	t.Run("v2fly_sidecar_mismatch", func(t *testing.T) {
		rawDir, provPath := buildValidDiscoveryFixture(t, false)
		badSidecar := []byte(strings.Repeat("0", 64) + "  geoip.dat\n")
		if err := os.WriteFile(filepath.Join(rawDir, "v2fly-geoip.dat.sha256sum"), badSidecar, 0o644); err != nil {
			t.Fatal(err)
		}
		provBytes, _ := os.ReadFile(provPath)
		lines := strings.Split(string(provBytes), "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "ROLLING v2fly-geoip.dat.sha256sum\t") {
				lines[i] = fmt.Sprintf("ROLLING v2fly-geoip.dat.sha256sum\tv2fly-geoip.dat.sha256sum\thttps://github.com/v2fly/geoip/releases/download/20261215/geoip.dat.sha256sum\t%s\t%d\tdownloaded", testSHA256(badSidecar), len(badSidecar))
			}
		}
		if err := os.WriteFile(provPath, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := BuildDiscoveryReport(rawDir, provPath)
		assertIntegrityCode2(t, err)
	})
}

func TestBuildCoreReportIANAOnly(t *testing.T) {
	raw := t.TempDir()
	for name, body := range map[string]string{
		"geoip_RU_iana_non_global_prefixes.txt": "192.0.0.0/24\n2001:db8::/32\n",
		"geoip_RU_iana_global_exceptions.txt":   "192.0.0.9/32\n2001:db8::1/128\n",
	} {
		if err := os.WriteFile(filepath.Join(raw, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "normalized")
	if err := bgpindex.ExtractCoreNormalized(raw, out); err != nil {
		t.Fatal(err)
	}
	report, err := BuildCoreReport(out, raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Sources) != 2 || report.SourceRecordTotals.Sources != 2 {
		t.Fatalf("unexpected inventory: %+v", report.SourceRecordTotals)
	}
	if err := os.WriteFile(filepath.Join(raw, "unexpected.dat"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildCoreReport(out, raw); err == nil {
		t.Fatal("unexpected file accepted")
	}
}
