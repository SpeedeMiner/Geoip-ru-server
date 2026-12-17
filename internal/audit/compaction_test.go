package audit

import (
	"net/netip"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestCompactionFragmentBlocksAndSingleOrigin(t *testing.T) {
	// Create a /21 block (8 x /24s) with 6 /24s covered (75% fill, >=6 parts).
	// Use non-adjacent /25s or /24s with gaps so they don't collapse into fewer than 6 CIDRs.
	// 198.51.0.0/21 has 16 x /25s; pick 12 non-adjacent? No, 6 /24s would collapse if adjacent.
	// Use a /20 (16 x /24s) with 12 non-adjacent /25s? Better: 198.51.0.0/21 (2048 IPs)
	// with 6 /24s + holes? Let's use 198.51.0.0/21 with 6 /25s? 6/16 < 75%.
	// 198.51.0.0/22 (1024 IPs = 8 x /25s = 16 x /26s):
	// Remove 2 x /26s (128 IPs) at non-adjacent positions -> 6+ collapsed CIDRs covering 896/1024 = 87.5%!
	full, _ := ipset.FromPrefixes32([]netip.Prefix{netip.MustParsePrefix("198.51.0.0/22")})
	holes, _ := ipset.FromPrefixes32([]netip.Prefix{
		netip.MustParsePrefix("198.51.0.1/32"),
		netip.MustParsePrefix("198.51.1.1/32"),
		netip.MustParsePrefix("198.51.2.1/32"),
	})
	ru := full.Subtract(holes)
	blocks := FragmentBlocks(ru)
	target := netip.MustParsePrefix("198.51.0.0/22")
	if _, ok := blocks[target]; !ok {
		t.Fatalf("expected %s to be detected as fragment block, got %v", target, blocks)
	}

	// SingleOrigin: single covering ASN 64500 -> returns 64500 with empty unknown.
	asn, unk := SingleOrigin(target, ru, []CompactionObservation{
		{ASN: 64500, Prefix: target},
	})
	if asn != 64500 || !unk.IsEmpty() {
		t.Fatalf("expected AS64500 with empty unknown, got AS%d unk=%v", asn, unk.ToCIDRs())
	}

	// Competing equally specific ASN -> ambiguous (returns 0).
	asn2, _ := SingleOrigin(target, ru, []CompactionObservation{
		{ASN: 64500, Prefix: target},
		{ASN: 64501, Prefix: target},
	})
	if asn2 != 0 {
		t.Fatalf("expected ambiguous 0 for competing ASNs, got AS%d", asn2)
	}
}
