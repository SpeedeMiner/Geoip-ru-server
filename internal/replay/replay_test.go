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

	// Rules 8, 9, 10, 11, 12: Blocked pipeline (hard blocks, advisory, empty ipresolve fallback, community review-only, provenance)
	t.Run("Rules8_to_12_BlockedPipeline", func(t *testing.T) {
		bdir := filepath.Join(dir, "blocked")
		_ = os.MkdirAll(bdir, 0755)
		write := func(name, content string) string {
			p := filepath.Join(bdir, name)
			_ = os.WriteFile(p, []byte(content), 0644)
			return p
		}
		ipList := write("ip.lst", "198.51.100.1\n198.51.100.2\n198.51.100.0/24\n")
		ipRes := write("ipresolve.lst", "")                           // Rule 10: empty fallback
		subnet := write("subnet.lst", "203.0.113.0/24\n10.0.0.0/8\n") // 10/8 too broad -> review
		comm := write("community.lst", "192.0.2.55\n")
		refilter := write("refilter.lst", "")
		base := write("v38-baseline.txt", "198.51.100.1/32\n203.0.113.1/32\n")
		confirmed := write("confirmed.tsv", "CIDR\tKIND\tCHECKED_ON\tEVIDENCE\n192.0.2.99/32\tDIRECT_IP_OR_SUBNET\t2026-12-01\thttps://example.com/rkn\n")

		res, err := PrepareBlockedSources(BlockedConfig{
			IPListPath:             ipList,
			ConfirmedIPRecordsPath: confirmed,
			IPResolvePath:          ipRes,
			BaselinePath:           base,
			SubnetPath:             subnet,
			CommunityPath:          comm,
			RefilterPath:           refilter,
			ApprovedOut:            filepath.Join(bdir, "approved.txt"),
			ExactApprovedOut:       filepath.Join(bdir, "exact.txt"),
			ResolvedApprovedOut:    filepath.Join(bdir, "resolved.txt"),
			ReviewOut:              filepath.Join(bdir, "review.tsv"),
			StatsOut:               filepath.Join(bdir, "stats.txt"),
			ChecksumsOut:           filepath.Join(bdir, "sums.txt"),
			MinHostApproved:        1,
			MinV38Baseline:         1,
			MinAccepted:            1,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Rule 10
		if res.FeedStatus["antifilter-ipresolve.lst"] != "EMPTY_FALLBACK_V38_PINNED_BASELINE" {
			t.Fatalf("unexpected ipresolve status: %s", res.FeedStatus["antifilter-ipresolve.lst"])
		}
		// Rule 11
		if res.FeedStatus["re-filter-ipsum.lst"] != "DEGRADED_DIAGNOSTIC" {
			t.Fatalf("unexpected refilter status: %s", res.FeedStatus["re-filter-ipsum.lst"])
		}
		if res.ApprovedSpace.V4.ContainsAddr(netip.MustParseAddr("192.0.2.55")) {
			t.Fatal("community candidate leaked into approved")
		}
		// Rule 8: hard blocks contain bounded subnet, reviewed IP, and Telegram
		if !res.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("203.0.113.10")) {
			t.Fatal("bounded subnet missing from hard blocks")
		}
		if !res.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("192.0.2.99")) {
			t.Fatal("reviewed direct IP missing from hard blocks")
		}
		if !res.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("91.105.192.1")) {
			t.Fatal("curated Telegram prefix missing from hard blocks")
		}
		if res.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("10.0.0.1")) {
			t.Fatal("broad /8 subnet leaked into hard blocks")
		}
		// Rule 9: DNS-derived and v38 baseline in advisory only
		if !res.ResolvedSpace.V4.ContainsAddr(netip.MustParseAddr("198.51.100.1")) {
			t.Fatal("DNS/v38 host missing from advisory layer")
		}
		if res.ExactSpace.V4.ContainsAddr(netip.MustParseAddr("198.51.100.2")) {
			t.Fatal("DNS host leaked into hard blocks")
		}
		// Rule 12: exact provenance labels & LF only
		exactBytes, _ := os.ReadFile(filepath.Join(bdir, "exact.txt"))
		if strings.Contains(string(exactBytes), "\r\n") {
			t.Fatal("CRLF detected in exact.txt")
		}
		if !strings.Contains(string(exactBytes), "sources=reviewed-rkn-ip-record") ||
			!strings.Contains(string(exactBytes), "sources=runetfreedom-static-telegram") {
			t.Fatalf("missing exact provenance labels in:\n%s", string(exactBytes))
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
