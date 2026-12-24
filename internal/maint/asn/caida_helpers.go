package asn

import (
	"fmt"
	"strconv"
	"time"
)

func mergeCAIDADiscovery(discovery map[string]any, customers []CAIDACandidate, progress map[string]any, now time.Time) {
	rows := discovery["candidates"].([]map[string]any)
	byASN := make(map[uint32]map[string]any, len(rows))
	for _, row := range rows {
		byASN[row["asn"].(uint32)] = row
	}
	added := make([]map[string]any, 0, len(customers))
	for _, customer := range customers {
		reason := fmt.Sprintf("CAIDA customer of seed providers %v", customer.Providers)
		row := map[string]any{"asn": customer.ASN, "organization": "", "presumed_group": "", "discovery_sources": []string{"caida:as-rel"}, "discovery_reasons": []string{reason}, "evidence_status": "INSUFFICIENT", "automatic_admission": false}
		added = append(added, row)
		if existing := byASN[customer.ASN]; existing != nil {
			existing["discovery_sources"] = researchStrings(existing["discovery_sources"], row["discovery_sources"])
			existing["discovery_reasons"] = researchStrings(existing["discovery_reasons"], row["discovery_reasons"])
		} else {
			rows = append(rows, row)
			byASN[customer.ASN] = row
		}
	}
	discovery["candidates"] = rows
	if progress != nil {
		enqueueResearchCandidates(progress, added, now)
		entries := progress["candidates"].(map[string]any)
		for _, customer := range customers {
			entry := entries[strconv.FormatUint(uint64(customer.ASN), 10)].(map[string]any)
			if entry["lifecycle_status"] == "NEW" && entry["evidence_status"] == nil {
				entry["evidence_status"] = "INSUFFICIENT"
			}
		}
	}
}
