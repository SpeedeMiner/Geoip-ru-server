package ipset

import (
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
)

// Uint128 represents an unsigned 128-bit integer stored in big-endian word order.
type Uint128 struct {
	Hi uint64
	Lo uint64
}

var (
	// ZeroUint128 is the minimum 128-bit address (::).
	ZeroUint128 = Uint128{Hi: 0, Lo: 0}
	// MaxUint128 is the maximum 128-bit address (ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff).
	MaxUint128 = Uint128{Hi: math.MaxUint64, Lo: math.MaxUint64}
)

// Cmp compares a and b, returning -1 if a < b, 0 if a == b, and +1 if a > b.
func (a Uint128) Cmp(b Uint128) int {
	switch {
	case a.Hi < b.Hi:
		return -1
	case a.Hi > b.Hi:
		return 1
	case a.Lo < b.Lo:
		return -1
	case a.Lo > b.Lo:
		return 1
	default:
		return 0
	}
}

// Less reports whether a < b.
func (a Uint128) Less(b Uint128) bool {
	return a.Hi < b.Hi || (a.Hi == b.Hi && a.Lo < b.Lo)
}

// Equal reports whether a == b.
func (a Uint128) Equal(b Uint128) bool {
	return a.Hi == b.Hi && a.Lo == b.Lo
}

// AddOne returns a+1 and true, or (ZeroUint128, false) if a == MaxUint128.
func (a Uint128) AddOne() (Uint128, bool) {
	lo, carry := bits.Add64(a.Lo, 1, 0)
	hi, hiCarry := bits.Add64(a.Hi, carry, 0)
	if hiCarry != 0 {
		return ZeroUint128, false
	}
	return Uint128{Hi: hi, Lo: lo}, true
}

// SubOne returns a-1 and true, or (MaxUint128, false) if a == ZeroUint128.
func (a Uint128) SubOne() (Uint128, bool) {
	lo, borrow := bits.Sub64(a.Lo, 1, 0)
	hi, hiBorrow := bits.Sub64(a.Hi, 0, borrow)
	if hiBorrow != 0 {
		return MaxUint128, false
	}
	return Uint128{Hi: hi, Lo: lo}, true
}

// BitLen returns the minimum number of bits required to represent a.
func (a Uint128) BitLen() int {
	if a.Hi != 0 {
		return 64 + bits.Len64(a.Hi)
	}
	return bits.Len64(a.Lo)
}

// TrailingZeros returns the number of trailing zero bits in a (128 for zero).
func (a Uint128) TrailingZeros() int {
	if a.Lo != 0 {
		return bits.TrailingZeros64(a.Lo)
	}
	return 64 + bits.TrailingZeros64(a.Hi)
}

// BlockEnd returns a with the lowest hostBits set to 1.
// hostBits must be in [0, 128]; out-of-range values are clamped.
func (a Uint128) BlockEnd(hostBits int) Uint128 {
	switch {
	case hostBits <= 0:
		return a
	case hostBits < 64:
		mask := (uint64(1) << hostBits) - 1
		return Uint128{Hi: a.Hi, Lo: a.Lo | mask}
	case hostBits == 64:
		return Uint128{Hi: a.Hi, Lo: math.MaxUint64}
	case hostBits < 128:
		hiMask := (uint64(1) << (hostBits - 64)) - 1
		return Uint128{Hi: a.Hi | hiMask, Lo: math.MaxUint64}
	default:
		return MaxUint128
	}
}

// BlockStart returns a with the lowest hostBits cleared to 0.
// hostBits must be in [0, 128]; out-of-range values are clamped.
func (a Uint128) BlockStart(hostBits int) Uint128 {
	switch {
	case hostBits <= 0:
		return a
	case hostBits < 64:
		mask := ^((uint64(1) << hostBits) - 1)
		return Uint128{Hi: a.Hi, Lo: a.Lo & mask}
	case hostBits == 64:
		return Uint128{Hi: a.Hi, Lo: 0}
	case hostBits < 128:
		hiMask := ^((uint64(1) << (hostBits - 64)) - 1)
		return Uint128{Hi: a.Hi & hiMask, Lo: 0}
	default:
		return ZeroUint128
	}
}

// Uint32FromAddr converts an IPv4 netip.Addr to uint32.
// IPv6 addresses (including IPv4-mapped IPv6) return (0, false).
func Uint32FromAddr(addr netip.Addr) (uint32, bool) {
	if !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

// Uint128FromAddr converts an IPv6 netip.Addr to Uint128.
// IPv4-mapped IPv6 addresses remain in IPv6 form and are never unmapped to IPv4.
func Uint128FromAddr(addr netip.Addr) (Uint128, bool) {
	if !addr.Is6() {
		return ZeroUint128, false
	}
	b := addr.As16()
	return Uint128{
		Hi: binary.BigEndian.Uint64(b[:8]),
		Lo: binary.BigEndian.Uint64(b[8:]),
	}, true
}

// AddrFromUint32 returns the IPv4 netip.Addr corresponding to v.
func AddrFromUint32(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// AddrFromUint128 returns the IPv6 netip.Addr corresponding to v.
func AddrFromUint128(v Uint128) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], v.Hi)
	binary.BigEndian.PutUint64(b[8:], v.Lo)
	return netip.AddrFrom16(b)
}
