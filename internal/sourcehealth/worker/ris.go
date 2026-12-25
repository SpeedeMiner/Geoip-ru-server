package worker

import (
	"net/netip"
	"sort"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/bgpindex"
)

// regionalRISRoute accepts only a strong, non-set origin in the bound
// regional ASN inventory. A global guard match always takes precedence.
func regionalRISRoute(row risRow, ranges [][2]uint64, guard map[uint32]bool) bool {
	if row.asn == 0 || row.peers.small < healthMinPeers || len(guard) == 0 || guard[row.asn] {
		return false
	}
	asn := uint64(row.asn)
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i][1] >= asn })
	return i < len(ranges) && ranges[i][0] <= asn
}

// overlayRISRoute corroborates strong RIS routes for registered overlay ASNs.
// An excluded range blocks the whole overlapping route, including more-specifics.
func overlayRISRoute(row risRow, overlayExclusions map[uint32][]netip.Prefix, guard map[uint32]bool) bool {
	if row.asn == 0 || row.peers.small < healthMinPeers || len(guard) == 0 || guard[row.asn] {
		return false
	}
	excluded, ok := overlayExclusions[row.asn]
	if !ok || !validOverlayRISPrefix(row.prefix) {
		return false
	}
	for _, prefix := range excluded {
		if prefix.IsValid() && prefix.Overlaps(row.prefix) {
			return false
		}
	}
	return true
}

func validOverlayRISPrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || prefix != prefix.Masked() {
		return false
	}
	addr := prefix.Addr()
	minimum := 24
	if addr.Is4() {
		minimum = 8
	} else if !addr.Is6() {
		return false
	}
	return prefix.Bits() >= minimum && addr.IsGlobalUnicast() && !addr.IsPrivate() &&
		!addr.IsLinkLocalUnicast() && !addr.IsLoopback() && !addr.IsMulticast() && !addr.IsUnspecified()
}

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
		small, wide, err := bgpindex.ParseRISPeerCountParts(count)
		peers := risPeerCount{small: small, wide: wide}
		if err != nil {
			peers = risPeerCount{small: small, wide: &count}
		}
		visit(risRow{p, asn, peers})
	})
	return risStats{s.SHA256, s.Bytes, bgpIndexRISCounts{s.ASSet, s.Excluded, s.LowVisibility, s.Rows}}, err
}
func keepMaxPeers(table map[risKey]risPeerCount, key risKey, peers risPeerCount) {
	if previous, found := table[key]; !found || bgpindex.RISPeerCountGreater(peers.String(), previous.String()) {
		table[key] = peers
	}
}
func (p risPeerCount) greater(other risPeerCount) bool {
	return bgpindex.RISPeerCountGreater(p.String(), other.String())
}
