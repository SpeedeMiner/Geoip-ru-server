package asn

import (
	"fmt"
	"net/netip"
	"strings"
)

func corporateGroups(targets []asnMonitorTarget) map[uint32]string {
	groups := map[uint32]string{}
	for _, target := range targets {
		if target.layer == "CORPORATE" && strings.TrimSpace(target.group) != "" {
			groups[target.asn] = target.group
		}
	}
	return groups
}

func sameCorporateOrigins(asn uint32, origins []uint32, groups map[uint32]string, guards map[uint32]bool) bool {
	group := groups[asn]
	if group == "" || len(origins) == 0 || guards[asn] {
		return false
	}
	for _, origin := range origins {
		if guards[origin] || groups[origin] != group {
			return false
		}
	}
	return true
}

// Legacy findings store the prefix in a sentence; newer snapshots store it
// explicitly. Do not treat an absent or malformed prefix as negative evidence.
func moasFindingPrefix(entry map[string]any) string {
	if snapshot, ok := entry["evidence_snapshot"].(map[string]any); ok {
		if p, err := netip.ParsePrefix(researchText(snapshot["prefix"])); err == nil {
			return p.Masked().String()
		}
	}
	for _, field := range []string{"evidence", "resolution"} {
		for _, word := range strings.Fields(researchText(entry[field])) {
			if p, err := netip.ParsePrefix(strings.Trim(word, ",;()[]")); err == nil {
				return p.Masked().String()
			}
		}
	}
	return ""
}

func moasFindingPrefixes(entry map[string]any) []string {
	if snapshot, ok := entry["evidence_snapshot"].(map[string]any); ok {
		switch values := snapshot["prefixes"].(type) {
		case []string:
			if len(values) > 0 {
				return values
			}
		case []any:
			var prefixes []string
			for _, value := range values {
				prefixes = append(prefixes, researchText(value))
			}
			if len(prefixes) > 0 {
				return prefixes
			}
		}
	}
	if prefix := moasFindingPrefix(entry); prefix != "" {
		return []string{prefix}
	}
	return nil
}

func recheckMOAS(target asnMonitorTarget, entry map[string]any, groups map[uint32]string, guards map[uint32]bool, fetch auditJSONFetcher) findingResult {
	if snapshot, ok := entry["evidence_snapshot"].(map[string]any); ok {
		var prefixes []string
		switch values := snapshot["prefixes"].(type) {
		case []string:
			prefixes = values
		case []any:
			for _, value := range values {
				prefixes = append(prefixes, researchText(value))
			}
		}
		if len(prefixes) > 1 {
			var chosen findingResult
			all := map[string]any{}
			for _, prefix := range prefixes {
				one := recheckMOAS(target, map[string]any{"evidence_snapshot": map[string]any{"prefix": prefix}}, groups, guards, fetch)
				if one.status == "SOURCE_UNAVAILABLE" || one.status == "EVIDENCE_INSUFFICIENT" {
					return one
				}
				all[prefix] = one.evidence
				if chosen.status == "" || (one.status == "CONFIRMED" && chosen.status != "CONFIRMED") || (one.status == "EXPECTED" && chosen.status == "RESOLVED") {
					chosen = one
				}
			}
			chosen.evidence = map[string]any{"asn": target.asn, "type": "MOAS_OR_ORIGIN_CHANGE", "prefixes": prefixes, "prefix_evidence": all}
			return chosen
		}
	}
	result := findingResult{status: "SOURCE_UNAVAILABLE", sub: "SOURCE_UNAVAILABLE", severity: "UNKNOWN", action: "RETRY_WHEN_SOURCE_AVAILABLE", days: 1}
	snap, err := fetchASNSnapshot(fetch, target.asn)
	if err != nil || snap == nil {
		return result
	}
	prefix := moasFindingPrefix(entry)
	if prefix == "" {
		return findingResult{status: "EVIDENCE_INSUFFICIENT", sub: "MISSING_CONFLICT_PREFIX", severity: "HIGH", action: "MANUAL_REVIEW_FINDING", days: 1}
	}
	evidence := map[string]any{"asn": target.asn, "type": "MOAS_OR_ORIGIN_CHANGE", "prefix": prefix}
	announced := false
	for _, raw := range append(append([]string{}, snap.IPv4...), snap.IPv6...) {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return result
		}
		if p.Masked().String() == prefix {
			announced = true
		}
	}
	if !announced {
		return findingResult{status: "RESOLVED", sub: "PREFIX_NOT_ANNOUNCED", severity: "INFO", action: "NONE", resolution: "Prefix no longer announced by target ASN", evidence: evidence}
	}
	obs := fetchPrefixOriginObservation(fetch, prefix)
	if obs.SourceStatus != "AVAILABLE" || len(obs.Origins) == 0 {
		return result
	}
	evidence["observed_origins"] = obs.Origins
	if len(obs.Origins) == 1 && obs.Origins[0] == target.asn {
		return findingResult{status: "RESOLVED", sub: "ORIGIN_CONFIRMED", severity: "INFO", action: "NONE", resolution: "Only target origin observed", evidence: evidence}
	}
	if sameCorporateOrigins(target.asn, obs.Origins, groups, guards) {
		return findingResult{status: "EXPECTED", sub: "SAME_CORPORATE_GROUP_MOAS", severity: "INFO", action: "PERIODIC_RECHECK", days: 30, resolution: fmt.Sprintf("Corporate group origins observed for %s", prefix), evidence: evidence}
	}
	return findingResult{status: "CONFIRMED", sub: "ROUTING_ANOMALY_CONFIRMED", severity: "HIGH", action: "PERIODIC_RECHECK", days: 7, resolution: fmt.Sprintf("Conflicting origins observed for %s", prefix), evidence: evidence}
}
