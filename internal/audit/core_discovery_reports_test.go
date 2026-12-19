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
