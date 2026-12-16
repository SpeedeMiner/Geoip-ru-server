package policy

import "net/netip"

// Python's IANA special-purpose checks used by the reference registry readers.
// Network classification tests both ends against the same listed prefix.
var policyNonGlobal = policyPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0.0.0.0/96", "64:ff9b:1::/48",
	"100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10",
)
var policyPublicExceptions = policyPrefixes(
	"192.0.0.9/32", "192.0.0.10/32", "2001:1::1/128", "2001:1::2/128", "2001:3::/32",
	"2001:4:112::/48", "2001:20::/28", "2001:30::/28",
)
var policyReservedIPv6 = policyPrefixes(
	"::/8", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "4000::/3", "6000::/3",
	"8000::/3", "a000::/3", "c000::/3", "e000::/4", "f000::/5", "f800::/6", "fe00::/9",
)
var policySharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func policyPrefixes(values ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(values))
	for i, value := range values {
		prefixes[i] = netip.MustParsePrefix(value)
	}
	return prefixes
}

func policyWithin(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func policyGlobalPrefix(prefix netip.Prefix) bool {
	if prefix.Addr().Is4In6() || policyWithin(policySharedIPv4, prefix) ||
		policyWithin(netip.MustParsePrefix("224.0.0.0/4"), prefix) ||
		policyWithin(netip.MustParsePrefix("ff00::/8"), prefix) {
		return false
	}
	for _, reserved := range policyNonGlobal {
		if !policyWithin(reserved, prefix) {
			continue
		}
		last := prefixInterval(prefix).last
		for _, exception := range policyPublicExceptions {
			if prefix.Addr().BitLen() != exception.Addr().BitLen() {
				continue
			}
			bounds := prefixInterval(exception)
			if exception.Contains(prefix.Addr()) || (!last.Less(bounds.first) && !bounds.last.Less(last)) {
				return true
			}
		}
		return false
	}
	return true
}

func policyReservedPrefix(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return policyWithin(netip.MustParsePrefix("240.0.0.0/4"), prefix)
	}
	for _, reserved := range policyReservedIPv6 {
		if policyWithin(reserved, prefix) {
			return true
		}
	}
	return false
}
