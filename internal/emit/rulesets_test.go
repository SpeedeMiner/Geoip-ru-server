package emit

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestVerifyDAT(t *testing.T) {
	dir := t.TempDir()
	ru, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("77.88.8.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	if err != nil {
		t.Fatal(err)
	}
	datBytes, err := EncodeDAT(priv, ru)
	if err != nil {
		t.Fatal(err)
	}
	datPath := filepath.Join(dir, "geoip_RU.dat")
	manPath := filepath.Join(dir, "geoip_RU_v41_manifest.json")
	if err := os.WriteFile(datPath, datBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	man, _ := json.Marshal(map[string]string{"output_sha256": sha256Hex(datBytes)})
	if err := os.WriteFile(manPath, man, 0o644); err != nil {
		t.Fatal(err)
	}
	cats, err := VerifyDAT(datPath, manPath)
	if err != nil {
		t.Fatalf("VerifyDAT valid: %v", err)
	}
	if len(cats) != 2 {
		t.Fatalf("expected 2 categories, got %d", len(cats))
	}

	// Wrong manifest hash fails.
	badMan, _ := json.Marshal(map[string]string{"output_sha256": "0000"})
	_ = os.WriteFile(manPath, badMan, 0o644)
	if _, err := VerifyDAT(datPath, manPath); err == nil {
		t.Fatal("expected SHA mismatch error")
	}

	// Overlapping RU and PRIVATE fails.
	ovDat, err := EncodeDAT(priv, priv)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(datPath, ovDat, 0o644)
	ovMan, _ := json.Marshal(map[string]string{"output_sha256": sha256Hex(ovDat)})
	_ = os.WriteFile(manPath, ovMan, 0o644)
	if _, err := VerifyDAT(datPath, manPath); err == nil {
		t.Fatal("expected overlap error")
	}
}

func TestParseMRSCIDRTextAndAssertEqual(t *testing.T) {
	sp, err := ParseMRSCIDRText("77.88.8.0/24\n2a02:6b8::/32\n", "geoip_RU.mrs")
	if err != nil {
		t.Fatalf("ParseMRSCIDRText: %v", err)
	}
	want, _ := ipset.FromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("77.88.8.0/24"),
		netip.MustParsePrefix("2a02:6b8::/32"),
	})
	if err := assertSpaceEqual(sp, want, "geoip_RU.mrs", "Full DAT"); err != nil {
		t.Fatalf("assertSpaceEqual: %v", err)
	}
	if _, err := ParseMRSCIDRText("77.88.8.8\n", "geoip_RU.mrs"); err == nil {
		t.Fatal("expected error for host without prefixlen")
	}
}

func TestParseDecompiledSRS(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ru.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"rules":[{"ip_cidr":["77.88.8.0/24"]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	sp, err := ParseDecompiledSRS(p)
	if err != nil || sp.V4.IsEmpty() {
		t.Fatalf("ParseDecompiledSRS: sp.V4.IsEmpty=%v err=%v", sp.V4.IsEmpty(), err)
	}
	_ = os.WriteFile(p, []byte(`{"version":2,"rules":[{"ip_cidr":["77.88.8.0/24"]}]}`), 0o644)
	if _, err := ParseDecompiledSRS(p); err == nil {
		t.Fatal("expected error for version 2")
	}
}
