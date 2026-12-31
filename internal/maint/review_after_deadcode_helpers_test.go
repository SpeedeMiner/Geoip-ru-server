package maint

import (
	"net/netip"
)

func rdapCoversPrefix(start, end string, p netip.Prefix) bool {
	a, e1 := netip.ParseAddr(start)
	b, e2 := netip.ParseAddr(end)
	if e1 != nil || e2 != nil || a.BitLen() != p.Addr().BitLen() || b.BitLen() != a.BitLen() {
		return false
	}
	return addrAtOrBefore(a, p.Masked().Addr()) && addrAtOrBefore(prefixLastAddress(p), b)
}
