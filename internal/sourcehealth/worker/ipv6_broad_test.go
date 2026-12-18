package worker

import (
	"net/netip"
	"testing"
)

func TestNewIPv6BroadRISGroup(t *testing.T) {
	groups := [3]healthPrefixSet{{}, {}, {netip.MustParsePrefix("2000::/10"): {}}}
	delta, _, _, err := compareHealthPrefixes(nil, groups[2], false, healthRISBroadBits(1))
	if err != nil || !delta.NewBroad {
		t.Fatalf("expected broad IPv6 RIS delta: %+v, %v", delta, err)
	}
}
