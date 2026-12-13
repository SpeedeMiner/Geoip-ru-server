package main

import (
	"encoding/binary"
	"math/big"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
)

type address128 struct {
	hi, lo uint64
}

func addressValue(addr netip.Addr) address128 {
	if addr.Is4() {
		a := addr.As4()
		return address128{lo: uint64(binary.BigEndian.Uint32(a[:]))}
	}
	a := addr.As16()
	return address128{binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])}
}

func (a address128) less(b address128) bool {
	return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo
}

func (a address128) next() address128 {
	lo, carry := bits.Add64(a.lo, 1, 0)
	return address128{a.hi + carry, lo}
}

func (a address128) previous() address128 {
	lo, borrow := bits.Sub64(a.lo, 1, 0)
	return address128{a.hi - borrow, lo}
}

type addressInterval struct {
	first, last address128 // inclusive
}

type intervalSet []addressInterval

func prefixInterval(p netip.Prefix) addressInterval {
	first := addressValue(p.Masked().Addr())
	host := p.Addr().BitLen() - p.Bits()
	last := address128{first.hi, first.lo | (uint64(1)<<host - 1)}
	if host > 64 {
		last.hi |= uint64(1)<<(host-64) - 1
	}
	return addressInterval{first, last}
}

func mergeIntervals(values intervalSet) intervalSet {
	slices.SortFunc(values, func(a, b addressInterval) int {
		if a.first.less(b.first) {
			return -1
		}
		if b.first.less(a.first) {
			return 1
		}
		return 0
	})
	merged := values[:0]
	for _, value := range values {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			if !last.last.less(value.first) || last.last.next() == value.first {
				if last.last.less(value.last) {
					last.last = value.last
				}
				continue
			}
		}
		merged = append(merged, value)
	}
	return merged
}

// The inputs are sorted, disjoint and coalesced, and belong to one family.
func (set intervalSet) subtract(mask intervalSet) intervalSet {
	var result intervalSet
	for _, value := range set {
		for len(mask) > 0 && mask[0].last.less(value.first) {
			mask = mask[1:]
		}
		for len(mask) > 0 && !value.last.less(mask[0].first) {
			cut := mask[0]
			if value.first.less(cut.first) {
				result = append(result, addressInterval{value.first, cut.first.previous()})
			}
			if !cut.last.less(value.last) {
				break
			}
			value.first = cut.last.next()
			mask = mask[1:]
		}
		if len(mask) == 0 || value.last.less(mask[0].first) {
			result = append(result, value)
		}
	}
	return result
}

func (set intervalSet) size() string {
	return countIntervalSets(set)
}

func countIntervalSets(sets ...intervalSet) string {
	var lo, hi, overflow uint64
	for _, set := range sets {
		for _, value := range set {
			deltaLo, borrow := bits.Sub64(value.last.lo, value.first.lo, 0)
			deltaHi, _ := bits.Sub64(value.last.hi, value.first.hi, borrow)
			var carry uint64
			lo, carry = bits.Add64(lo, deltaLo, 1)
			hi, carry = bits.Add64(hi, deltaHi, carry)
			overflow += carry
		}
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

func (set intervalSet) contains(addr address128) bool {
	i, _ := slices.BinarySearchFunc(set, addr, func(value addressInterval, key address128) int {
		if value.last.less(key) {
			return -1
		}
		if key.less(value.first) {
			return 1
		}
		return 0
	})
	return i < len(set) && !addr.less(set[i].first)
}

// Run two independent inputs concurrently and report errors in input order.
func parallelPair[T any](work func(int) (T, error)) ([2]T, error) {
	var results [2]T
	var errs [2]error
	var workers sync.WaitGroup
	for i := range results {
		workers.Go(func() { results[i], errs[i] = work(i) })
	}
	workers.Wait()
	for _, err := range errs {
		if err != nil {
			return results, err
		}
	}
	return results, nil
}

func (set intervalSet) intersect(other intervalSet) intervalSet {
	var result intervalSet
	i, j := 0, 0
	for i < len(set) && j < len(other) {
		a, b := set[i], other[j]
		first, last := a.first, a.last
		if first.less(b.first) {
			first = b.first
		}
		if b.last.less(last) {
			last = b.last
		}
		if !last.less(first) {
			result = append(result, addressInterval{first, last})
		}
		if a.last.less(b.last) {
			i++
		} else {
			j++
		}
	}
	return result
}

// coveredSize clips only the first and last hits. The interior is already
// sorted and disjoint, so it can be counted without copying or re-normalizing.
func (set intervalSet) coveredSize(query addressInterval) string {
	first := sort.Search(len(set), func(i int) bool {
		return !set[i].last.less(query.first)
	})
	last := first + sort.Search(len(set)-first, func(i int) bool {
		return query.last.less(set[first+i].first)
	})
	if first == last {
		return "0"
	}
	left, right := set[first], set[last-1]
	if left.first.less(query.first) {
		left.first = query.first
	}
	if query.last.less(right.last) {
		right.last = query.last
	}
	if first+1 == last {
		return intervalSet{{left.first, right.last}}.size()
	}
	return countIntervalSets(intervalSet{left}, set[first+1:last-1], intervalSet{right})
}
