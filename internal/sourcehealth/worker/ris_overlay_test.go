package worker

import (
	"net/netip"
	"testing"
)

func TestOverlayRISRoute(t *testing.T) {
	guard := map[uint32]bool{64512: false, 64513: true}
	exclusions := map[uint32][]netip.Prefix{
		64512: {netip.MustParsePrefix("198.51.100.0/24")},
		64513: {netip.MustParsePrefix("203.0.113.0/24")},
	}
	for _, tc := range []struct {
		name   string
		prefix string
		asn    uint32
		peers  int64
		guard  map[uint32]bool
		want   bool
	}{
		{"strong route", "8.8.8.0/24", 64512, 5, guard, true},
		{"weak route", "8.8.8.0/24", 64512, 4, guard, false},
		{"guard ASN", "8.8.8.0/24", 64513, 20, guard, false},
		{"excluded exact prefix", "198.51.100.0/24", 64512, 10, guard, false},
		{"excluded more specific", "198.51.100.128/25", 64512, 10, guard, false},
		{"too broad IPv4", "8.0.0.0/7", 64512, 10, guard, false},
		{"too broad IPv6", "2001:4860::/23", 64512, 10, guard, false},
		{"private", "10.0.0.0/8", 64512, 10, guard, false},
		{"link local", "169.254.0.0/16", 64512, 10, guard, false},
		{"empty guard", "8.8.8.0/24", 64512, 10, nil, false},
		{"unregistered ASN", "8.8.8.0/24", 64514, 10, guard, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := risRow{prefix: netip.MustParsePrefix(tc.prefix), asn: tc.asn, peers: risPeerCount{small: tc.peers}}
			if got := overlayRISRoute(row, exclusions, tc.guard); got != tc.want {
				t.Fatalf("overlayRISRoute(%+v) = %t, want %t", row, got, tc.want)
			}
		})
	}
}

func TestOverlayPrefixExcludedOnAnyOverlap(t *testing.T) {
	excluded := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	for _, tc := range []struct {
		prefix string
		want   bool
	}{
		{"198.51.100.0/24", true},
		{"198.51.100.128/25", true},
		{"198.51.0.0/16", true},
		{"198.51.101.0/24", false},
	} {
		if got := overlayPrefixExcluded(netip.MustParsePrefix(tc.prefix), excluded); got != tc.want {
			t.Errorf("%s excluded = %t, want %t", tc.prefix, got, tc.want)
		}
	}
}
