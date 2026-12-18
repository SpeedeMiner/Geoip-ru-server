package worker

import (
	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
	"net/netip"
	"strconv"
)

type risRow struct {
	prefix netip.Prefix
	asn    uint32
	peers  risPeerCount
}
type risStats struct {
	SHA256 string
	Bytes  int64
	Counts bgpIndexRISCounts
}

func parseRISStream(path string, family, minPeers int, visit func(risRow)) (risStats, error) {
	s, err := bgpindex.ReadRISStream(path, family, minPeers, func(p netip.Prefix, asn uint32, count string) {
		small, err := strconv.ParseInt(count, 10, 64)
		peers := risPeerCount{small: small}
		if err != nil {
			peers.wide = &count
			peers.small = 1<<63 - 1
		}
		visit(risRow{p, asn, peers})
	})
	return risStats{s.SHA256, s.Bytes, bgpIndexRISCounts{s.ASSet, s.Excluded, s.LowVisibility, s.Rows}}, err
}
func keepMaxPeers(table map[risKey]risPeerCount, key risKey, peers risPeerCount) {
	if previous, found := table[key]; !found || peers.greater(previous) {
		table[key] = peers
	}
}
func (p risPeerCount) greater(other risPeerCount) bool {
	if p.wide == nil {
		return other.wide == nil && p.small > other.small
	}
	if other.wide == nil {
		return true
	}
	if len(*p.wide) != len(*other.wide) {
		return len(*p.wide) > len(*other.wide)
	}
	return *p.wide > *other.wide
}
