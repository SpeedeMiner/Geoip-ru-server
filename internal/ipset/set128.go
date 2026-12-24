package ipset

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
)

// Range128 is an inclusive IPv6 interval [Start, End].
type Range128 struct {
	Start Uint128
	End   Uint128
}

// AddressValue128 maps an IP address into the shared 128-bit address space.
// IPv4 values use the low 32 bits, matching Set32 interval conversion.
func AddressValue128(addr netip.Addr) Uint128 {
	if addr.Is4() {
		v, _ := Uint32FromAddr(addr)
		return Uint128{Lo: uint64(v)}
	}
	v, _ := Uint128FromAddr(addr)
	return v
}

// PrefixRange128 returns the inclusive address interval covered by p.
func PrefixRange128(p netip.Prefix) Range128 {
	p = p.Masked()
	first := AddressValue128(p.Addr())
	return Range128{Start: first, End: first.BlockEnd(p.Addr().BitLen() - p.Bits())}
}

// MergeRanges128 canonicalizes arbitrary ranges, returning nil for invalid input.
func MergeRanges128(input []Range128) []Range128 {
	set, err := FromRanges128(input)
	if err != nil {
		return nil
	}
	return set.Ranges()
}

// Set128 is an immutable canonical set of IPv6 addresses represented as
// strictly sorted, disjoint, non-adjacent inclusive ranges.
type Set128 struct {
	ranges []Range128
}

// FromRanges128 builds a canonical Set128 from arbitrary inclusive ranges.
// It returns an error if any range has Start > End.
func FromRanges128(input []Range128) (Set128, error) {
	if len(input) == 0 {
		return Set128{}, nil
	}
	cp := make([]Range128, len(input))
	for i, r := range input {
		if r.End.Less(r.Start) {
			return Set128{}, fmt.Errorf("invalid Range128 [%v, %v]: start > end", r.Start, r.End)
		}
		cp[i] = r
	}
	slices.SortFunc(cp, func(a, b Range128) int {
		if c := a.Start.Cmp(b.Start); c != 0 {
			return c
		}
		return a.End.Cmp(b.End)
	})
	return Set128{ranges: coalesce128(cp)}, nil
}

// FromPrefixes128 builds a canonical Set128 from IPv6 prefixes.
// IPv4-mapped IPv6 prefixes remain in IPv6 form and are never converted to IPv4.
func FromPrefixes128(prefixes []netip.Prefix) (Set128, error) {
	if len(prefixes) == 0 {
		return Set128{}, nil
	}
	ranges := make([]Range128, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is6() {
			return Set128{}, errors.New("FromPrefixes128: expected valid IPv6 prefix")
		}
		start, _ := Uint128FromAddr(p.Masked().Addr())
		host := 128 - p.Bits()
		end := start.BlockEnd(host)
		ranges = append(ranges, Range128{Start: start, End: end})
	}
	return FromRanges128(ranges)
}

func areAdjacent128(prevEnd, nextStart Uint128) bool {
	if !prevEnd.Less(nextStart) {
		return true
	}
	adj, ok := prevEnd.AddOne()
	return ok && adj.Equal(nextStart)
}

func coalesce128(sorted []Range128) []Range128 {
	if len(sorted) == 0 {
		return nil
	}
	out := sorted[:1]
	for _, r := range sorted[1:] {
		last := &out[len(out)-1]
		if areAdjacent128(last.End, r.Start) {
			if last.End.Less(r.End) {
				last.End = r.End
			}
			continue
		}
		out = append(out, r)
	}
	return slices.Clip(out)
}

func appendCanonical128(out []Range128, r Range128) []Range128 {
	if len(out) > 0 {
		last := &out[len(out)-1]
		if areAdjacent128(last.End, r.Start) {
			if last.End.Less(r.End) {
				last.End = r.End
			}
			return out
		}
	}
	return append(out, r)
}

// Ranges returns a copy of the canonical intervals to preserve immutability.
func (s Set128) Ranges() []Range128 {
	if len(s.ranges) == 0 {
		return nil
	}
	return slices.Clone(s.ranges)
}

// Len returns the number of canonical intervals.
func (s Set128) Len() int { return len(s.ranges) }

// IsEmpty reports whether the set contains no addresses.
func (s Set128) IsEmpty() bool { return len(s.ranges) == 0 }

// Equal reports whether s and other represent the exact same address set.
func (s Set128) Equal(other Set128) bool {
	return slices.Equal(s.ranges, other.ranges)
}

// Contains reports whether v is in the set in O(log N) time.
func (s Set128) Contains(v Uint128) bool {
	i, found := slices.BinarySearchFunc(s.ranges, v, func(r Range128, key Uint128) int {
		if r.End.Less(key) {
			return -1
		}
		if key.Less(r.Start) {
			return 1
		}
		return 0
	})
	return found && i < len(s.ranges)
}

// ContainsAddr reports whether addr is an IPv6 address contained in the set.
func (s Set128) ContainsAddr(addr netip.Addr) bool {
	v, ok := Uint128FromAddr(addr)
	return ok && s.Contains(v)
}

// Union returns s ∪ other in O(N + M) time.
func (s Set128) Union(other Set128) Set128 {
	if len(s.ranges) == 0 {
		return Set128{ranges: slices.Clone(other.ranges)}
	}
	if len(other.ranges) == 0 {
		return Set128{ranges: slices.Clone(s.ranges)}
	}
	out := make([]Range128, 0, len(s.ranges)+len(other.ranges))
	i, j := 0, 0
	for i < len(s.ranges) && j < len(other.ranges) {
		a, b := s.ranges[i], other.ranges[j]
		c := a.Start.Cmp(b.Start)
		if c < 0 || (c == 0 && !b.End.Less(a.End)) {
			out = appendCanonical128(out, a)
			i++
		} else {
			out = appendCanonical128(out, b)
			j++
		}
	}
	for ; i < len(s.ranges); i++ {
		out = appendCanonical128(out, s.ranges[i])
	}
	for ; j < len(other.ranges); j++ {
		out = appendCanonical128(out, other.ranges[j])
	}
	return Set128{ranges: slices.Clip(out)}
}

// Subtract returns s \ mask in O(N + M) time without underflow/overflow at Zero/MaxUint128.
func (s Set128) Subtract(mask Set128) Set128 {
	if len(s.ranges) == 0 {
		return Set128{}
	}
	if len(mask.ranges) == 0 {
		return Set128{ranges: slices.Clone(s.ranges)}
	}
	var out []Range128
	j := 0
	for _, cur := range s.ranges {
		remaining := true
		for j < len(mask.ranges) && mask.ranges[j].End.Less(cur.Start) {
			j++
		}
		for j < len(mask.ranges) && !cur.End.Less(mask.ranges[j].Start) {
			cut := mask.ranges[j]
			if cur.Start.Less(cut.Start) {
				prev, _ := cut.Start.SubOne()
				out = append(out, Range128{Start: cur.Start, End: prev})
			}
			if !cut.End.Less(cur.End) {
				remaining = false
				break
			}
			next, ok := cut.End.AddOne()
			if !ok {
				remaining = false
				break
			}
			cur.Start = next
			j++
		}
		if remaining {
			out = append(out, cur)
		}
	}
	return Set128{ranges: slices.Clip(out)}
}

// Intersect returns s ∩ other in O(N + M) time.
func (s Set128) Intersect(other Set128) Set128 {
	if len(s.ranges) == 0 || len(other.ranges) == 0 {
		return Set128{}
	}
	var out []Range128
	i, j := 0, 0
	for i < len(s.ranges) && j < len(other.ranges) {
		a, b := s.ranges[i], other.ranges[j]
		start := a.Start
		if start.Less(b.Start) {
			start = b.Start
		}
		end := a.End
		if b.End.Less(end) {
			end = b.End
		}
		if !end.Less(start) {
			out = append(out, Range128{Start: start, End: end})
		}
		if a.End.Less(b.End) {
			i++
		} else {
			j++
		}
	}
	return Set128{ranges: slices.Clip(out)}
}

// SymDiff returns (s \ other) ∪ (other \ s) in O(N + M) time.
func (s Set128) SymDiff(other Set128) Set128 {
	return s.Subtract(other).Union(other.Subtract(s))
}

// Diff returns (added, removed) relative to baseline:
// added = s \ baseline, removed = baseline \ s.
func (s Set128) Diff(baseline Set128) (added, removed Set128) {
	return s.Subtract(baseline), baseline.Subtract(s)
}

// Count returns the exact decimal count of IPv6 addresses in the set.
func (s Set128) Count() string {
	var lo, hi, overflow uint64
	for _, r := range s.ranges {
		deltaLo, borrow := bits.Sub64(r.End.Lo, r.Start.Lo, 0)
		deltaHi, _ := bits.Sub64(r.End.Hi, r.Start.Hi, borrow)
		var carry uint64
		lo, carry = bits.Add64(lo, deltaLo, 1)
		hi, carry = bits.Add64(hi, deltaHi, carry)
		overflow += carry
	}
	if hi == 0 && overflow == 0 {
		return strconv.FormatUint(lo, 10)
	}
	var encoded [24]byte
	binary.BigEndian.PutUint64(encoded[:8], overflow)
	binary.BigEndian.PutUint64(encoded[8:16], hi)
	binary.BigEndian.PutUint64(encoded[16:], lo)
	return new(big.Int).SetBytes(encoded[:]).String()
}

// ToCIDRs decomposes the canonical intervals into the minimal sorted list of
// non-overlapping IPv6 CIDRs without overflow on ::/0 or ffff:...:ffff/128.
func (s Set128) ToCIDRs() []netip.Prefix {
	if len(s.ranges) == 0 {
		return nil
	}
	var out []netip.Prefix
	for _, r := range s.ranges {
		cur := r.Start
		for {
			host := cur.TrailingZeros()
			end := cur.BlockEnd(host)
			for r.End.Less(end) {
				host--
				end = cur.BlockEnd(host)
			}
			out = append(out, netip.PrefixFrom(AddrFromUint128(cur), 128-host))
			if end.Equal(r.End) {
				break
			}
			next, ok := end.AddOne()
			if !ok {
				break
			}
			cur = next
		}
	}
	return out
}

// CanonicalHexDigest returns the SHA-256 hex digest of the canonical LF-delimited
// interval encoding ("<32-hex>-<32-hex>\n").
func (s Set128) CanonicalHexDigest() string {
	h := sha256.New()
	var buf [66]byte
	var raw [32]byte
	for _, r := range s.ranges {
		binary.BigEndian.PutUint64(raw[:8], r.Start.Hi)
		binary.BigEndian.PutUint64(raw[8:16], r.Start.Lo)
		binary.BigEndian.PutUint64(raw[16:24], r.End.Hi)
		binary.BigEndian.PutUint64(raw[24:32], r.End.Lo)
		hex.Encode(buf[:32], raw[:16])
		buf[32] = '-'
		hex.Encode(buf[33:65], raw[16:32])
		buf[65] = '\n'
		h.Write(buf[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}
