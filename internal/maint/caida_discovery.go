package maint

import (
	"fmt"
	"strconv"
	"time"

	"github.com/SpeedeMiner/Geoip-ru-server/internal/maint/asn"
)

const (
	caidaCompressedLimit = 16 << 20
	caidaExpandedLimit   = 64 << 20
)

type caidaCandidate = asn.CAIDACandidate

func parseCAIDACustomers(path string, seedProviders, exclude map[uint32]bool, minProviders int) ([]caidaCandidate, error) {
	return asn.ParseCAIDACustomers(path, seedProviders, exclude, minProviders)
}

func readCAIDASeedProviders(path string) (map[uint32]bool, error) {
	return asn.ReadCAIDASeedProviders(path)
}

func mergeCAIDADiscovery(discovery map[string]any, customers []caidaCandidate, progress map[string]any, now time.Time) {
	rows := discovery["candidates"].([]map[string]any)
	byASN := make(map[uint32]map[string]any, len(rows))
	for _, row := range rows {
		byASN[row["asn"].(uint32)] = row
	}
	added := make([]map[string]any, 0, len(customers))
	for _, c := range customers {
		reason := fmt.Sprintf("CAIDA customer of seed providers %v", c.Providers)
		row := map[string]any{"asn": c.ASN, "organization": "", "presumed_group": "", "discovery_sources": []string{"caida:as-rel"}, "discovery_reasons": []string{reason}, "evidence_status": "INSUFFICIENT", "automatic_admission": false}
		added = append(added, row)
		if existing := byASN[c.ASN]; existing != nil {
			existing["discovery_sources"] = researchStrings(existing["discovery_sources"], row["discovery_sources"])
			existing["discovery_reasons"] = researchStrings(existing["discovery_reasons"], row["discovery_reasons"])
		} else {
			rows = append(rows, row)
			byASN[c.ASN] = row
		}
	}
	discovery["candidates"] = rows
	if progress != nil {
		enqueueResearchCandidates(progress, added, now)
		entries := progress["candidates"].(map[string]any)
		for _, c := range customers {
			entry := entries[strconv.FormatUint(uint64(c.ASN), 10)].(map[string]any)
			if entry["lifecycle_status"] == "NEW" && entry["evidence_status"] == nil {
				entry["evidence_status"] = "INSUFFICIENT"
			}
		}
	}
}
