package bgpindex

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const operatorRISMinPeers = 5

// VisitRISVisibility streams exact RIS observations for advisory diagnostics.
func VisitRISVisibility(path string, family int, visit func(netip.Prefix, uint32, int64)) error {
	stats, err := parseRISStream(path, family, operatorRISMinPeers, func(row risRow) {
		if row.asn != 0 {
			visit(row.prefix, row.asn, row.peers.small)
		}
	})
	if err != nil {
		return err
	}
	if stats.Counts.Rows == 0 {
		return fmt.Errorf("empty RIS IPv%d", family)
	}
	return nil
}

// OperatorOrigins collects exact NLRI origins for a bounded set of prefixes.
// RIS is limited to routes visible to at least five peers.
type OperatorOrigins struct {
	IPverse map[netip.Prefix][]uint32
	RIS     map[netip.Prefix][]uint32
	// WeakRIS retains exact origins seen below the audit's peer threshold.
	WeakRIS map[netip.Prefix]map[uint32]int64
}

func ReadOperatorOrigins(archive, risDir string, targets map[netip.Prefix]bool) (OperatorOrigins, error) {
	out := OperatorOrigins{IPverse: make(map[netip.Prefix][]uint32), RIS: make(map[netip.Prefix][]uint32), WeakRIS: make(map[netip.Prefix]map[uint32]int64)}
	f, err := os.Open(archive)
	if err != nil {
		return out, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return out, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	members := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		if !h.FileInfo().Mode().IsRegular() || !strings.HasSuffix(h.Name, "/aggregated.json") {
			continue
		}
		if h.Size <= 0 || h.Size > maxIPverseMemberRead {
			return out, fmt.Errorf("invalid ipverse member size")
		}
		var row struct {
			ASN      uint32 `json:"asn"`
			Prefixes struct {
				IPv4 []string `json:"ipv4"`
				IPv6 []string `json:"ipv6"`
			} `json:"prefixes"`
		}
		if err := json.NewDecoder(io.LimitReader(tr, h.Size)).Decode(&row); err != nil || row.ASN == 0 {
			return out, fmt.Errorf("invalid ipverse member %s", h.Name)
		}
		members++
		for _, list := range [][]string{row.Prefixes.IPv4, row.Prefixes.IPv6} {
			for _, raw := range list {
				p, err := netip.ParsePrefix(raw)
				if err == nil && p == p.Masked() && targets[p] {
					out.IPverse[p] = append(out.IPverse[p], row.ASN)
				}
			}
		}
	}
	if members == 0 {
		return out, fmt.Errorf("empty ipverse archive")
	}
	for _, family := range []int{4, 6} {
		stats, err := parseRISStream(filepath.Join(risDir, fmt.Sprintf("riswhoisdump.IPv%d.gz", family)), family, operatorRISMinPeers, func(r risRow) {
			// parseRISStream visits weak routes and AS_SET rows as well.
			if r.asn == 0 || !targets[r.prefix] {
				return
			}
			if r.peers.small < operatorRISMinPeers {
				if r.peers.small > 0 {
					if out.WeakRIS[r.prefix] == nil {
						out.WeakRIS[r.prefix] = make(map[uint32]int64)
					}
					if r.peers.small > out.WeakRIS[r.prefix][r.asn] {
						out.WeakRIS[r.prefix][r.asn] = r.peers.small
					}
				}
				return
			}
			for _, existing := range out.RIS[r.prefix] {
				if existing == r.asn {
					return
				}
			}
			out.RIS[r.prefix] = append(out.RIS[r.prefix], r.asn)
		})
		if err != nil {
			return out, err
		}
		if stats.Counts.Rows == 0 {
			return out, fmt.Errorf("empty RIS IPv%d", family)
		}
	}
	return out, nil
}
