package worker

import (
	"net/netip"
	"testing"
)

func TestRegionalRISRouteRequiresBoundRegionalOrigin(t *testing.T) {
	prefix := netip.MustParsePrefix("2.16.20.0/24")
	ranges := [][2]uint64{{12380, 12390}, {20000, 20010}}
	guard := map[uint32]bool{16509: true, 20001: true}
	for _, tc := range []struct {
		asn   uint32
		peers int64
		guard map[uint32]bool
		want  bool
	}{
		{12389, 5, guard, true},
		{12389, 4, guard, false},
		{0, 10, guard, false},
		{16509, 10, guard, false},
		{20001, 10, guard, false},
		{12389, 10, nil, false},
	} {
		row := risRow{prefix: prefix, asn: tc.asn, peers: risPeerCount{small: tc.peers}}
		if got := regionalRISRoute(row, ranges, tc.guard); got != tc.want {
			t.Errorf("AS%d peers=%d: got %v, want %v", tc.asn, tc.peers, got, tc.want)
		}
	}
}
