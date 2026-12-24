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
	return ipset.AddressValue128(addr)
}

type addressInterval struct {
	first, last address128
}

type intervalSet []addressInterval

func prefixInterval(p netip.Prefix) addressInterval {
	r := ipset.PrefixRange128(p)
	return addressInterval{first: r.Start, last: r.End}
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
	ranges := ipset.MergeRanges128(toRanges128(values))
	if len(ranges) == 0 {
		return nil
	}
	out := make(intervalSet, len(ranges))
	for i, r := range ranges {
		out[i] = addressInterval{first: r.Start, last: r.End}
	}
	return out
}

func (set intervalSet) subtract(mask intervalSet) intervalSet {
	if len(set) == 0 || len(mask) == 0 {
		return set
	}
	a, _ := ipset.FromRanges128(toRanges128(set))
	b, _ := ipset.FromRanges128(toRanges128(mask))
	return fromSet128(a.Subtract(b))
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
