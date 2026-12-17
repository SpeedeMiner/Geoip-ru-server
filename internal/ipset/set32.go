package ipset

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
)

// Range32 is an inclusive IPv4 interval [Start, End].
type Range32 struct {
	Start uint32
	End   uint32
}

// Set32 is an immutable canonical set of IPv4 addresses represented as
// strictly sorted, disjoint, non-adjacent inclusive ranges.
type Set32 struct {
	ranges []Range32
}

// FromRanges32 builds a canonical Set32 from arbitrary inclusive ranges.
// It returns an error if any range has Start > End.
func FromRanges32(input []Range32) (Set32, error) {
	if len(input) == 0 {
		return Set32{}, nil
	}
	cp := make([]Range32, len(input))
	for i, r := range input {
		if r.Start > r.End {
			return Set32{}, fmt.Errorf("invalid Range32 [%d, %d]: start > end", r.Start, r.End)
		}
		cp[i] = r
	}
	slices.SortFunc(cp, func(a, b Range32) int {
		if a.Start < b.Start {
			return -1
		}
		if a.Start > b.Start {
			return 1
		}
		if a.End < b.End {
			return -1
		}
		if a.End > b.End {
			return 1
		}
		return 0
	})
	return Set32{ranges: coalesce32(cp)}, nil
}

// FromPrefixes32 builds a canonical Set32 from IPv4 prefixes.
// Non-IPv4 or invalid prefixes (including IPv4-mapped IPv6) are rejected.
func FromPrefixes32(prefixes []netip.Prefix) (Set32, error) {
	if len(prefixes) == 0 {
		return Set32{}, nil
	}
	ranges := make([]Range32, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() {
			return Set32{}, errors.New("FromPrefixes32: expected valid IPv4 prefix")
		}
		start, _ := Uint32FromAddr(p.Masked().Addr())
		host := 32 - p.Bits()
		var mask uint32
		if host == 32 {
			mask = math.MaxUint32
		} else {
			mask = (uint32(1) << host) - 1
		}
		ranges = append(ranges, Range32{Start: start, End: start | mask})
	}
	return FromRanges32(ranges)
}

func coalesce32(sorted []Range32) []Range32 {
	if len(sorted) == 0 {
		return nil
	}
	out := sorted[:1]
	for _, r := range sorted[1:] {
		last := &out[len(out)-1]
		if r.Start <= last.End || (last.End < math.MaxUint32 && r.Start == last.End+1) {
			if r.End > last.End {
				last.End = r.End
			}
			continue
		}
		out = append(out, r)
	}
	return slices.Clip(out)
}

func appendCanonical32(out []Range32, r Range32) []Range32 {
	if len(out) > 0 {
		last := &out[len(out)-1]
		if r.Start <= last.End || (last.End < math.MaxUint32 && r.Start == last.End+1) {
			if r.End > last.End {
				last.End = r.End
			}
			return out
		}
	}
	return append(out, r)
}

// Ranges returns a copy of the canonical intervals to preserve immutability.
func (s Set32) Ranges() []Range32 {
	if len(s.ranges) == 0 {
		return nil
	}
	return slices.Clone(s.ranges)
}

// Len returns the number of canonical intervals.
func (s Set32) Len() int { return len(s.ranges) }

// IsEmpty reports whether the set contains no addresses.
func (s Set32) IsEmpty() bool { return len(s.ranges) == 0 }

// Equal reports whether s and other represent the exact same address set.
func (s Set32) Equal(other Set32) bool {
	return slices.Equal(s.ranges, other.ranges)
}

// Contains reports whether v is in the set in O(log N) time.
func (s Set32) Contains(v uint32) bool {
	i, found := slices.BinarySearchFunc(s.ranges, v, func(r Range32, key uint32) int {
		if r.End < key {
			return -1
		}
		if key < r.Start {
			return 1
		}
		return 0
	})
	return found && i < len(s.ranges)
}

// ContainsAddr reports whether addr is an IPv4 address contained in the set.
func (s Set32) ContainsAddr(addr netip.Addr) bool {
	v, ok := Uint32FromAddr(addr)
	return ok && s.Contains(v)
}

// Union returns s ∪ other in O(N + M) time.
func (s Set32) Union(other Set32) Set32 {
	if len(s.ranges) == 0 {
		return Set32{ranges: slices.Clone(other.ranges)}
	}
	if len(other.ranges) == 0 {
		return Set32{ranges: slices.Clone(s.ranges)}
	}
	out := make([]Range32, 0, len(s.ranges)+len(other.ranges))
	i, j := 0, 0
	for i < len(s.ranges) && j < len(other.ranges) {
		a, b := s.ranges[i], other.ranges[j]
		if a.Start < b.Start || (a.Start == b.Start && a.End <= b.End) {
			out = appendCanonical32(out, a)
			i++
		} else {
			out = appendCanonical32(out, b)
			j++
		}
	}
	for ; i < len(s.ranges); i++ {
		out = appendCanonical32(out, s.ranges[i])
	}
	for ; j < len(other.ranges); j++ {
		out = appendCanonical32(out, other.ranges[j])
	}
	return Set32{ranges: slices.Clip(out)}
}

// Subtract returns s \ mask in O(N + M) time without overflow at MaxUint32.
func (s Set32) Subtract(mask Set32) Set32 {
	if len(s.ranges) == 0 {
		return Set32{}
	}
	if len(mask.ranges) == 0 {
		return Set32{ranges: slices.Clone(s.ranges)}
	}
	var out []Range32
	j := 0
	for _, cur := range s.ranges {
		remaining := true
		for j < len(mask.ranges) && mask.ranges[j].End < cur.Start {
			j++
		}
		for j < len(mask.ranges) && mask.ranges[j].Start <= cur.End {
			cut := mask.ranges[j]
			if cur.Start < cut.Start {
				out = append(out, Range32{Start: cur.Start, End: cut.Start - 1})
			}
			if cut.End >= cur.End {
				remaining = false
				break
			}
			cur.Start = cut.End + 1
			j++
		}
		if remaining {
			out = append(out, cur)
		}
	}
	return Set32{ranges: slices.Clip(out)}
}

// Intersect returns s ∩ other in O(N + M) time.
func (s Set32) Intersect(other Set32) Set32 {
	if len(s.ranges) == 0 || len(other.ranges) == 0 {
		return Set32{}
	}
	var out []Range32
	i, j := 0, 0
	for i < len(s.ranges) && j < len(other.ranges) {
		a, b := s.ranges[i], other.ranges[j]
		start := a.Start
		if b.Start > start {
			start = b.Start
		}
		end := a.End
		if b.End < end {
			end = b.End
		}
		if start <= end {
			out = append(out, Range32{Start: start, End: end})
		}
		if a.End < b.End {
			i++
		} else {
			j++
		}
	}
	return Set32{ranges: slices.Clip(out)}
}

// SymDiff returns (s \ other) ∪ (other \ s) in O(N + M) time.
func (s Set32) SymDiff(other Set32) Set32 {
	return s.Subtract(other).Union(other.Subtract(s))
}

// Diff returns (added, removed) relative to baseline:
// added = s \ baseline, removed = baseline \ s.
func (s Set32) Diff(baseline Set32) (added, removed Set32) {
	return s.Subtract(baseline), baseline.Subtract(s)
}

// Count returns the exact decimal count of IPv4 addresses in the set.
func (s Set32) Count() string {
	var total uint64
	for _, r := range s.ranges {
		total += uint64(r.End) - uint64(r.Start) + 1
	}
	return strconv.FormatUint(total, 10)
}

// ToCIDRs decomposes the canonical intervals into the minimal sorted list of
// non-overlapping IPv4 CIDRs without overflow on 0.0.0.0/0 or 255.255.255.255/32.
func (s Set32) ToCIDRs() []netip.Prefix {
	if len(s.ranges) == 0 {
		return nil
	}
	var out []netip.Prefix
	for _, r := range s.ranges {
		cur := r.Start
		for {
			maxAlign := bits.TrailingZeros32(cur) // 32 when cur == 0
			span := uint64(r.End) - uint64(cur) + 1
			maxFit := bits.Len64(span) - 1 // 0..32
			host := maxAlign
			if maxFit < host {
				host = maxFit
			}
			prefixLen := 32 - host
			out = append(out, netip.PrefixFrom(AddrFromUint32(cur), prefixLen))
			var blockEnd uint32
			if host == 32 {
				blockEnd = math.MaxUint32
			} else {
				blockEnd = cur | ((uint32(1) << host) - 1)
			}
			if blockEnd == r.End {
				break
			}
			cur = blockEnd + 1
		}
	}
	return out
}

// CanonicalHexDigest returns the SHA-256 hex digest of the canonical LF-delimited
// interval encoding ("<8-hex>-<8-hex>\n").
func (s Set32) CanonicalHexDigest() string {
	h := sha256.New()
	var line [18]byte
	const hexDigits = "0123456789abcdef"
	for _, r := range s.ranges {
		for k := 7; k >= 0; k-- {
			line[k] = hexDigits[(r.Start>>(uint(7-k)*4))&0xf]
			line[9+k] = hexDigits[(r.End>>(uint(7-k)*4))&0xf]
		}
		line[8] = '-'
		line[17] = '\n'
		h.Write(line[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}
