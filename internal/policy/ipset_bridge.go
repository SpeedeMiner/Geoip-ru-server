package policy

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	router "github.com/SpeedeMiner/Geoip-ru-server/internal/geoipproto"
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
)

type bgpIndexManifest = bgpindex.Manifest
type regionalASNObservation = bgpindex.RegionalASNObservation
type globalASNIPverseRecord = bgpindex.GlobalASNIPverseRecord

const bgpIndexSchemaVersion = bgpindex.SchemaVersion

func parseASNToken(raw string) (uint32, error) { return bgpindex.ParseASNToken(raw) }
func normalizeName(v string) string            { return bgpindex.NormalizeName(v) }

func cidrPrefix(cidr *router.CIDR) (netip.Prefix, bool) {
	if cidr == nil || cidr.Prefix > 128 {
		return netip.Prefix{}, false
	}
	var addr netip.Addr
	switch len(cidr.Ip) {
	case 4:
		var b [4]byte
		copy(b[:], cidr.Ip)
		addr = netip.AddrFrom4(b)
	case 16:
		var b [16]byte
		copy(b[:], cidr.Ip)
		addr = netip.AddrFrom16(b)
	default:
		return netip.Prefix{}, false
	}
	if int(cidr.Prefix) > addr.BitLen() {
		return netip.Prefix{}, false
	}
	prefix := netip.PrefixFrom(addr, int(cidr.Prefix))
	return prefix, prefix == prefix.Masked()
}

// ipTrie is a lightweight dual-family prefix collector backed by ipset.Space.
type ipTrie struct {
	v4 []netip.Prefix
	v6 []netip.Prefix
}

func newIPTrie() *ipTrie { return &ipTrie{} }

func (t *ipTrie) insert(p netip.Prefix) {
	p = p.Masked()
	if p.Addr().Is4() {
		t.v4 = append(t.v4, p)
	} else {
		t.v6 = append(t.v6, p)
	}
}

func (t *ipTrie) compress() {}

func (t *ipTrie) toPrefixes() []netip.Prefix {
	s4, _ := ipset.FromPrefixes32(t.v4)
	s6, _ := ipset.FromPrefixes128(t.v6)
	return (ipset.Space{V4: s4, V6: s6}).ToCIDRs()
}

func insertBuiltInPrivate(t *ipTrie) {
	for _, value := range bgpindex.BuiltInPrivatePrefixes() {
		if p, err := netip.ParsePrefix(value); err == nil {
			t.insert(p)
		}
	}
}

var curatedWideBlockedPrefixes = map[netip.Prefix]bool{
	netip.MustParsePrefix("91.105.192.0/23"):    true,
	netip.MustParsePrefix("91.108.4.0/22"):      true,
	netip.MustParsePrefix("91.108.8.0/21"):      true,
	netip.MustParsePrefix("91.108.16.0/21"):     true,
	netip.MustParsePrefix("91.108.56.0/22"):     true,
	netip.MustParsePrefix("95.161.64.0/20"):     true,
	netip.MustParsePrefix("149.154.160.0/20"):   true,
	netip.MustParsePrefix("185.76.151.0/24"):    true,
	netip.MustParsePrefix("2001:67c:4e8::/48"):  true,
	netip.MustParsePrefix("2001:b28:f23c::/47"): true,
	netip.MustParsePrefix("2001:b28:f23f::/48"): true,
	netip.MustParsePrefix("2a0a:f280::/32"):     true,
}

func isApprovedBlockedPrefix(prefix netip.Prefix) bool {
	prefix = prefix.Masked()
	if prefix.Bits() == prefix.Addr().BitLen() || curatedWideBlockedPrefixes[prefix] {
		return true
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() >= 16
	}
	return prefix.Bits() >= 112
}

type risKey struct {
	prefix netip.Prefix
	asn    uint32
}

type risPeerCount struct {
	small int64
	wide  *string
}

func parseRISPeerCount(token string) (risPeerCount, error) {
	if token == "" || strings.Contains(token, "_") {
		return risPeerCount{}, errors.New("invalid RIS peer count")
	}
	digits := strings.TrimPrefix(token, "+")
	if len(strings.TrimPrefix(digits, "-")) > 4300 {
		return risPeerCount{}, errors.New("RIS peer count is too long")
	}
	small, err := strconv.ParseInt(token, 10, 64)
	if errors.Is(err, strconv.ErrRange) {
		allDigits := len(digits) > 0
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			wide := strings.TrimLeft(digits, "0")
			return risPeerCount{small: small, wide: &wide}, nil
		}
	}
	return risPeerCount{small: small}, err
}

func (p risPeerCount) greater(other risPeerCount) bool {
	switch {
	case p.wide == nil:
		return other.wide == nil && p.small > other.small
	case other.wide == nil:
		return true
	case len(*p.wide) != len(*other.wide):
		return len(*p.wide) > len(*other.wide)
	default:
		return *p.wide > *other.wide
	}
}

// address128 bridges legacy policy call sites directly to ipset.Uint128.
type address128 = ipset.Uint128

func addressValue(addr netip.Addr) address128 {
	if addr.Is4() {
		v, _ := ipset.Uint32FromAddr(addr)
		return address128{Lo: uint64(v)}
	}
	v, _ := ipset.Uint128FromAddr(addr)
	return v
}

type addressInterval struct {
	first, last address128
}

type intervalSet []addressInterval

func prefixInterval(p netip.Prefix) addressInterval {
	first := addressValue(p.Masked().Addr())
	host := p.Addr().BitLen() - p.Bits()
	return addressInterval{first: first, last: first.BlockEnd(host)}
}

func toRanges128(set intervalSet) []ipset.Range128 {
	if len(set) == 0 {
		return nil
	}
	out := make([]ipset.Range128, len(set))
	for i, v := range set {
		out[i] = ipset.Range128{Start: v.first, End: v.last}
	}
	return out
}

func fromSet128(s ipset.Set128) intervalSet {
	rs := s.Ranges()
	if len(rs) == 0 {
		return nil
	}
	out := make(intervalSet, len(rs))
	for i, r := range rs {
		out[i] = addressInterval{first: r.Start, last: r.End}
	}
	return out
}

func mergeIntervals(values intervalSet) intervalSet {
	if len(values) == 0 {
		return nil
	}
	s, err := ipset.FromRanges128(toRanges128(values))
	if err != nil {
		return nil
	}
	return fromSet128(s)
}

func (set intervalSet) subtract(mask intervalSet) intervalSet {
	if len(set) == 0 || len(mask) == 0 {
		return set
	}
	a, _ := ipset.FromRanges128(toRanges128(set))
	b, _ := ipset.FromRanges128(toRanges128(mask))
	return fromSet128(a.Subtract(b))
}

func (set intervalSet) intersect(other intervalSet) intervalSet {
	if len(set) == 0 || len(other) == 0 {
		return nil
	}
	a, _ := ipset.FromRanges128(toRanges128(set))
	b, _ := ipset.FromRanges128(toRanges128(other))
	return fromSet128(a.Intersect(b))
}

func (set intervalSet) size() string {
	if len(set) == 0 {
		return "0"
	}
	s, _ := ipset.FromRanges128(toRanges128(set))
	return s.Count()
}

func (set intervalSet) contains(addr address128) bool {
	if len(set) == 0 {
		return false
	}
	s, _ := ipset.FromRanges128(toRanges128(set))
	return s.Contains(addr)
}

// toIPSetSpace converts a dual-family policySpace into canonical ipset.Space
// so that BinaryDigest() matches summarizePolicySpace() byte-for-byte.
func (space policySpace) toIPSetSpace() ipset.Space {
	var r4 []ipset.Range32
	if len(space[0]) > 0 {
		r4 = make([]ipset.Range32, len(space[0]))
		for i, v := range space[0] {
			r4[i] = ipset.Range32{Start: uint32(v.first.Lo), End: uint32(v.last.Lo)}
		}
	}
	s4, _ := ipset.FromRanges32(r4)
	s6, _ := ipset.FromRanges128(toRanges128(space[1]))
	return ipset.Space{V4: s4, V6: s6}
}
