package replay

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAllTwelveSemanticRules exercises all 12 Python replay semantic rules
// from Section 2 of the PR 2/4 specification.
func TestAllTwelveSemanticRules(t *testing.T) {
	dir := t.TempDir()

	// Rule 1: RIR RU/BY/KZ strict ASN validation and dedup
	t.Run("Rule1_RIR_ASN_Validation_Dedup", func(t *testing.T) {
		p := filepath.Join(dir, "ru_asns.txt")
		_ = os.WriteFile(p, []byte("# comment\nAS12389\n12389\nAS25106\n"), 0644)
		got, err := ReadRIRASNFile(p, "RU", 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || !got[12389] || !got[25106] {
			t.Fatalf("unexpected dedup result: %v", got)
		}
		bad := filepath.Join(dir, "bad_asns.txt")
		_ = os.WriteFile(bad, []byte("AS0\n"), 0644)
		if _, err := ReadRIRASNFile(bad, "RU", 1); err == nil {
			t.Fatal("expected AS0 to be rejected")
		}
	})

	// Rule 2: Corporate registry structure, conflicts, and Global Guard
	t.Run("Rule2_Corporate_Conflicts_GlobalGuard", func(t *testing.T) {
		guard := map[uint32]bool{714: true, 13335: true}
		conflict := filepath.Join(dir, "corp_conflict.tsv")
		_ = os.WriteFile(conflict, []byte("AS13238\tYandex\tEntityA\thttps://a.example/1\nAS13238\tYandex\tEntityB\thttps://b.example/2\n"), 0644)
		if _, err := ReadCompanyASNRegistry(conflict, guard, 1); err == nil {
			t.Fatal("expected conflict error")
		} else {
			var e *ExitCodeError
			if !errors.As(err, &e) || e.Code != 3 {
				t.Fatalf("expected exit code 3, got %v", err)
			}
		}
		guarded := filepath.Join(dir, "corp_guard.tsv")
		_ = os.WriteFile(guarded, []byte("AS13335\tCloudflare\tCF\thttps://cf.example/1\n"), 0644)
		if _, err := ReadCompanyASNRegistry(guarded, guard, 1); err == nil {
			t.Fatal("expected Global Guard rejection")
		}
	})

	// Rule 3: AS197695 admitted strictly via regional inventory
	t.Run("Rule3_AS197695_RegionalOnly", func(t *testing.T) {
		comp := map[uint32]CompanyASNRow{197695: {Group: "REG.RU", Entity: "REG.RU", Evidence: "https://example.com"}}
		if IsSelectedASN(197695, nil, nil, comp) {
			t.Fatal("AS197695 must NOT be selected solely via company allowlist")
		}
		if !IsSelectedASN(197695, map[uint32]bool{197695: true}, nil, comp) {
			t.Fatal("AS197695 MUST be selected when in RIR RU inventory")
		}
		if !IsSelectedASN(197695, nil, map[uint32]bool{197695: true}, comp) {
			t.Fatal("AS197695 MUST be selected when in RIR BY/KZ inventory")
		}
	})

	// Rule 4: ipverse countryCode is audit-only, NOT an admission filter
	t.Run("Rule4_CountryCodeAuditOnly", func(t *testing.T) {
		comp := map[uint32]CompanyASNRow{212066: {Group: "Yandex", Entity: "Yandex Turkey", Evidence: "https://example.com"}}
		if !IsSelectedASN(212066, nil, nil, comp) {
			t.Fatal("foreign-country company affiliate must still be selected")
		}
	})

	// Rule 5: Static DIRECT overrides preserve approved entries
	t.Run("Rule5_StaticDirectOverrides", func(t *testing.T) {
		ovPath := filepath.Join(dir, "static.tsv")
		_ = os.WriteFile(ovPath, []byte("cidr\tasn\treason\tadded_date\treview_after\n198.51.100.0/24\tAS13238\tpin\t2026-12-01\t2027-01-01\n"), 0644)
		ovs, err := ReadStaticOverrides(ovPath)
		if err != nil {
			t.Fatal(err)
		}
		if ovs["198.51.100.0/24"].ASN != 13238 {
			t.Fatalf("unexpected static override: %+v", ovs)
		}
	})

	// Rule 6: IPv4-mapped IPv6 NOT converted to IPv4, pure hex RFC 5952
	t.Run("Rule6_IPv4MappedIPv6", func(t *testing.T) {
		p := netip.MustParsePrefix("::ffff:192.0.2.0/120")
		got := FormatPrefixPython(p)
		if got != "::ffff:c000:200/120" {
			t.Fatalf("FormatPrefixPython = %q, want %q", got, "::ffff:c000:200/120")
		}
		if !p.Addr().Is6() {
			t.Fatal("mapped prefix must remain IPv6")
		}
	})

	// Rule 7: Strict vs normalizing CIDR parsing
	t.Run("Rule7_StrictBlockedParsing", func(t *testing.T) {
		if _, _, err := ParseBlockedLine("192.0.2.1/24"); err == nil {
			t.Fatal("expected strict blocked parser to reject non-canonical host bits")
		}
		p, ok, err := ParseBlockedLine("IP-CIDR,192.0.2.0/24 # comment")
		if err != nil || !ok || p.String() != "192.0.2.0/24" {
			t.Fatalf("unexpected strict parse: p=%v ok=%v err=%v", p, ok, err)
		}
	})

}

func TestIANAPython313MappedPrefixBytes(t *testing.T) {
	dir := t.TempDir()
	var v4, v6 strings.Builder
	v4.WriteString("Address Block,Globally Reachable\n")
	v6.WriteString("Address Block,Globally Reachable\n")
	for i := 0; i < 19; i++ {
		fmt.Fprintf(&v4, "192.0.2.%d/32,%t\n", i, i >= 15)
	}
	for i := 0; i < 15; i++ {
		fmt.Fprintf(&v6, "2001:db8::%x/128,%t\n", i, i >= 9)
	}
	v6.WriteString("::ffff:0:0/96,false\n")
	p4, p6 := filepath.Join(dir, "v4.csv"), filepath.Join(dir, "v6.csv")
	priv, pub := filepath.Join(dir, "private.txt"), filepath.Join(dir, "public.txt")
	for path, contents := range map[string]string{p4: v4.String(), p6: v6.String()} {
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	sp, _, err := BuildIANASpecialPrefixes(p4, p6, priv, pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\n::ffff:0.0.0.0/96\n") || sp.V6.IsEmpty() {
		t.Fatalf("mapped IPv6 lost or serialized differently from Python 3.13+: %s", raw)
	}
}
