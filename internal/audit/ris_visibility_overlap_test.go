package audit

import (
	"net/netip"
	"testing"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

func TestRISVisibilityPartialLoss(t *testing.T) {
	for _, tc := range []struct{ before, retained, announcement string }{
		{"192.0.2.0/24", "192.0.2.0/32", "192.0.2.0/24"},
		{"2001:db8::/32", "2001:db8::/128", "2001:db8::/32"},
		{"192.0.2.0/24", "192.0.2.0/32", "192.0.2.0/32"},
	} {
		before, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix(tc.before)})
		retained, _ := ipset.FromPrefixes([]netip.Prefix{netip.MustParsePrefix(tc.retained)})
		lost := before.Subtract(retained).ToCIDRs()
		set := make(map[netip.Prefix]bool)
		for _, p := range lost {
			set[p] = true
		}
		want := tc.announcement == tc.before
		if got := overlapsLost(netip.MustParsePrefix(tc.announcement), lost, set); got != want {
			t.Errorf("%s: overlap = %v, want %v", tc.announcement, got, want)
		}
	}
}
