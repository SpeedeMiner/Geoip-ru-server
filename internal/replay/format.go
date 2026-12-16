package replay

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// FormatPrefixPython formats a netip.Prefix identically to Python 3.12's str(ipaddress.ip_network(...)).
// Critically, IPv4-mapped IPv6 addresses are NEVER converted to IPv4 and are rendered in
// pure RFC 5952 hexadecimal form (e.g. "::ffff:c000:200/120" instead of Go's "::ffff:192.0.2.0/120"),
// matching Python 3.12 ipaddress.IPv6Network.__str__() byte-for-byte.
func FormatPrefixPython(p netip.Prefix) string {
	p = p.Masked()
	if p.Addr().Is4() {
		return p.String()
	}
	return formatIPv6Hex(p.Addr()) + "/" + strconv.Itoa(p.Bits())
}

// formatIPv6Hex implements RFC 5952 pure-hex IPv6 formatting (no dotted-quad for ::ffff:0:0/96).
func formatIPv6Hex(addr netip.Addr) string {
	b := addr.As16()
	var groups [8]uint16
	for i := 0; i < 8; i++ {
		groups[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	bestStart, bestLen := -1, 1
	curStart, curLen := -1, 0
	for i := 0; i < 8; i++ {
		if groups[i] == 0 {
			if curStart == -1 {
				curStart = i
				curLen = 1
			} else {
				curLen++
			}
			if curLen > bestLen {
				bestStart = curStart
				bestLen = curLen
			}
		} else {
			curStart = -1
			curLen = 0
		}
	}
	var sb strings.Builder
	for i := 0; i < 8; i++ {
		if i == bestStart {
			sb.WriteString("::")
			i += bestLen - 1
			continue
		}
		if i > 0 && i != bestStart+bestLen {
			sb.WriteByte(':')
		}
		sb.WriteString(strconv.FormatUint(uint64(groups[i]), 16))
	}
	return sb.String()
}

// prefixSortLess sorts prefixes identically to Python's
// (network.version, int(network.network_address), network.prefixlen).
func prefixSortLess(a, b netip.Prefix) bool {
	af, bf := 6, 6
	if a.Addr().Is4() {
		af = 4
	}
	if b.Addr().Is4() {
		bf = 4
	}
	if af != bf {
		return af < bf
	}
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}

func sortPrefixList(list []netip.Prefix) {
	sort.Slice(list, func(i, j int) bool {
		return prefixSortLess(list[i], list[j])
	})
}

func writeLF(path, content string) error {
	return writeFileLF(path, []byte(content))
}

func writeFileLF(path string, data []byte) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	return writeBytesAtomicLF(path, data)
}

func parsePrefixStringStrict(token string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(token)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("zone identifier not allowed: %q", token)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("non-canonical prefix (host bits set): %q", token)
	}
	return p, nil
}
