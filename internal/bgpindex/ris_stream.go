package bgpindex

import "net/netip"

// RISStreamStats describes the validated compressed RIS input.
type RISStreamStats struct {
	SHA256                               string
	Bytes                                int64
	ASSet, Excluded, LowVisibility, Rows int
}

// ReadRISStream validates the entire dump before returning its identity.
func ReadRISStream(path string, family, minPeers int, visit func(netip.Prefix, uint32, string)) (RISStreamStats, error) {
	stats, err := parseRISStream(path, family, minPeers, func(row risRow) {
		visit(row.prefix, row.asn, row.peers.String())
	})
	return RISStreamStats{stats.SHA256, stats.Bytes, stats.Counts.ASSet, stats.Counts.Excluded, stats.Counts.LowVisibility, stats.Counts.Rows}, err
}
