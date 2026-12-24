package worker

import (
	"github.com/SpeedeMiner/Geoip-ru-server/internal/ipset"
	"net/netip"
	"slices"
	"strconv"
	"sync"
)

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
	out := slices.Clone(values)
	for _, value := range out {
		if value.last.Less(value.first) {
			return nil
		}
	}
	slices.SortFunc(out, func(a, b addressInterval) int {
		if c := a.first.Cmp(b.first); c != 0 {
			return c
		}
		return a.last.Cmp(b.last)
	})
	n := 0
	for _, value := range out {
		if n != 0 {
			last := &out[n-1]
			next, ok := last.last.AddOne()
			if !last.last.Less(value.first) || (ok && next == value.first) {
				if last.last.Less(value.last) {
					last.last = value.last
				}
				continue
			}
		}
		out[n] = value
		n++
	}
	return out[:n]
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

// contains searches a canonical set returned by mergeIntervals or set operations.
func (set intervalSet) contains(addr address128) bool {
	_, found := slices.BinarySearchFunc(set, addr, func(interval addressInterval, key address128) int {
		if interval.last.Less(key) {
			return -1
		}
		if key.Less(interval.first) {
			return 1
		}
		return 0
	})
	return found
}

type bgpIndexRISCounts struct {
	ASSet         int `json:"as_set"`
	Excluded      int `json:"excluded"`
	LowVisibility int `json:"low_visibility"`
	Rows          int `json:"rows"`
}

type risKey struct {
	prefix netip.Prefix
	asn    uint32
}

type risPeerCount struct {
	small int64
	wide  *string
}

func (p risPeerCount) String() string {
	if p.wide != nil {
		return *p.wide
	}
	return strconv.FormatInt(p.small, 10)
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
